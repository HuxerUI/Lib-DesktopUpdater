#include "native_package.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <sstream>

namespace huxerui::desktopupdater::detail {
namespace {

constexpr auto dpkg = "/usr/bin/dpkg";
constexpr auto query = "/usr/bin/dpkg-query";
constexpr auto deb = "/usr/bin/dpkg-deb";
constexpr auto rpm = "/usr/bin/rpm";
constexpr auto pkexec = "/usr/bin/pkexec";
constexpr auto rpm_fields = "%{NAME}\t%{ARCH}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n";
constexpr auto deb_fields = "${Package}\\t${Architecture}\\t${Version}\\n";

struct Descriptor {
  int fd;
  ~Descriptor() { if (fd >= 0) close(fd); }
};

bool TrustedProgram(const char* path) {
  struct stat st{};
  return stat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
         !(st.st_mode & (S_IWGRP | S_IWOTH)) && access(path, X_OK) == 0;
}

struct Package {
  std::string name;
  std::string architecture;
  std::string version;
};

std::optional<Package> ParsePackage(const PackageCommandResult& result) {
  if (result.status != 0) return {};
  std::istringstream input(result.output);
  Package package;
  std::string extra;
  if (!(input >> package.name >> package.architecture >> package.version) || input >> extra ||
      package.name.starts_with('-') || package.version.starts_with('-')) return {};
  return package;
}

std::optional<Package> DebOwner(const std::string& exe, const PackageCommand& run) {
  auto owner = run({query, "-S", "--", exe});
  if (owner.status != 0) return {};
  const auto suffix = ": " + exe + "\n";
  if (!owner.output.ends_with(suffix)) return {};
  const auto name = owner.output.substr(0, owner.output.size() - suffix.size());
  if (name.empty() || name.starts_with('-') || name.find_first_of(" ,\n\t*?[]") != std::string::npos) return {};
  auto info = run({query, "-W", "-f=${db:Status-Status} " + std::string(deb_fields), "--", name});
  if (!info.output.starts_with("installed ")) return {};
  info.output.erase(0, 10);
  auto pkg = ParsePackage(info);
  if (pkg && (name == pkg->name || name == pkg->name + ":" + pkg->architecture)) return pkg;
  return {};
}

std::optional<Package> RpmOwner(const std::string& exe, const PackageCommand& run) {
  return ParsePackage(run({rpm, "-qf", exe, "--qf", rpm_fields}));
}

// Resolve the distribution's native EVR comparison without requiring RPM development headers on DEB hosts.
struct RpmVersionApi {
  void* library = nullptr;
  using Parse = void* (*)(const char*);
  using Compare = int (*)(void*, void*);
  using Free = void* (*)(void*);
  Parse parse = nullptr;
  Compare compare = nullptr;
  Free release = nullptr;

  RpmVersionApi() {
    for (auto name : {"librpmio.so.10", "librpmio.so.9", "librpmio.so"}) {
      library = dlopen(name, RTLD_NOW | RTLD_LOCAL);
      if (library) break;
    }
    if (!library) return;
    parse = reinterpret_cast<Parse>(dlsym(library, "rpmverParse"));
    compare = reinterpret_cast<Compare>(dlsym(library, "rpmverCmp"));
    release = reinterpret_cast<Free>(dlsym(library, "rpmverFree"));
  }

  RpmVersionApi(const RpmVersionApi&) = delete;
  RpmVersionApi& operator=(const RpmVersionApi&) = delete;
  ~RpmVersionApi() { if (library) dlclose(library); }

  bool Available() const { return parse && compare && release; }

  bool Newer(const std::string& a, const std::string& b) const {
    if (!Available()) return false;
    auto left = parse(a.c_str());
    auto right = parse(b.c_str());
    const bool newer = left && right && compare(left, right) > 0;
    if (left) release(left);
    if (right) release(right);
    return newer;
  }
};

bool MatchesVersion(std::string version, const SemVer& target, bool is_deb) {
  const auto epoch = version.find(':');
  if (epoch != std::string::npos) version.erase(0, epoch + 1);
  auto expected = target.ToString();
  if (target.IsPrerelease()) expected[expected.find('-')] = '~';
  if (const auto build = expected.find('+'); build != std::string::npos &&
      version != expected && !version.starts_with(expected + "-")) expected.resize(build);
  if (version == expected) return true;
  // Distribution revisions are independent of SemVer. Never match a version by numeric prefix.
  if (!version.starts_with(expected + "-")) return false;
  const auto revision = version.substr(expected.size() + 1);
  return !revision.empty() && (!is_deb || revision.find('-') == std::string::npos);
}

} // namespace

UpdateResult<void> SealPackage(const File& file, int fd, const PlatformHandoffRequest& request) {
  Descriptor input{open(file.Path().c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)};
  struct stat st{};
  if (fd < 0 || input.fd < 0 || fstat(input.fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
      st.st_nlink != 1 || st.st_size <= 0 || static_cast<std::uint64_t>(st.st_size) != request.verified_size) {
    return Fail<void>(UpdateErrorCode::PackageInvalid, "Unsafe or changed native package in staging");
  }
  std::array<std::byte, 65536> buffer;
  for (off_t remaining = st.st_size; remaining > 0;) {
    const auto n = read(input.fd, buffer.data(), std::min<off_t>(remaining, buffer.size()));
    if (n <= 0 || write(fd, buffer.data(), n) != n) {
      return Fail<void>(UpdateErrorCode::Io, "Cannot create private installation snapshot");
    }
    remaining -= n;
  }
  if (fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) < 0 ||
      lseek(fd, 0, SEEK_SET) < 0) {
    return Fail<void>(UpdateErrorCode::Io, "Cannot seal native installation snapshot");
  }
  Sha256Hasher hash;
  for (;;) {
    auto n = read(fd, buffer.data(), buffer.size());
    if (n < 0) return Fail<void>(UpdateErrorCode::Io, "Cannot read sealed package");
    if (!n) break;
    hash.Update(std::span(buffer.data(), n));
  }
  if (!ConstantTimeEquals(hash.FinalizeHex(), request.verified_sha256)) {
    return Fail<void>(UpdateErrorCode::HashMismatch, "Native package changed after verification");
  }
  return UpdateResult<void>::Success();
}

PackageCommandResult RunPackageCommand(std::vector<std::string> args) {
  if (args.empty() || !TrustedProgram(args.front().c_str())) return {};
  int pipe_fds[2];
  if (pipe2(pipe_fds, O_CLOEXEC) != 0) return {};
  Descriptor reader{pipe_fds[0]}, writer{pipe_fds[1]};
  const bool transaction = args.front() == pkexec;
  std::vector<char*> argv;
  for (auto& arg : args) argv.push_back(arg.data());
  argv.push_back(nullptr);
  char path[] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
  char locale[] = "LC_ALL=C";
  char* env[] = {path, locale, nullptr};
  posix_spawn_file_actions_t actions;
  if (posix_spawn_file_actions_init(&actions)) return {};
  pid_t pid = -1;
  const bool failed = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) ||
      posix_spawn_file_actions_adddup2(&actions, writer.fd, transaction ? STDERR_FILENO : STDOUT_FILENO) ||
      posix_spawn_file_actions_addopen(&actions, transaction ? STDOUT_FILENO : STDERR_FILENO, "/dev/null", O_WRONLY, 0) ||
      posix_spawn(&pid, argv.front(), &actions, nullptr, argv.data(), env);
  posix_spawn_file_actions_destroy(&actions);
  if (failed) return {};
  close(writer.fd);
  writer.fd = -1;
  PackageCommandResult result;
  auto& output = transaction ? result.diagnostic : result.output;
  char buffer[4096];
  for (;;) {
    auto n = read(reader.fd, buffer, sizeof(buffer));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    if (output.size() < 65536) output.append(buffer, n);
  }
  int status;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) return {};
  }
  if (WIFEXITED(status)) result.status = WEXITSTATUS(status);
  if (WIFSIGNALED(status)) result.status = 128 + WTERMSIG(status);
  return result;
}

bool ProbePackageOwner(UpdaterCapabilities& caps, const std::string& exe, const PackageCommand& run) {
  const auto dpkg_owner = DebOwner(exe, run);
  const auto rpm_owner = RpmOwner(exe, run);
  if (!dpkg_owner && !rpm_owner) return false;
  caps.install_origin = InstallOrigin::ExternallyManaged;
  if (dpkg_owner && rpm_owner) {
    caps.linux_source = LinuxInstallSource::External;
    caps.unsupported_reason = "Conflicting DEB and RPM ownership records";
    return true;
  }
  const auto& package = dpkg_owner ? *dpkg_owner : *rpm_owner;
  const auto format = dpkg_owner ? PackageFormat::LinuxDeb : PackageFormat::LinuxRpm;
  caps.linux_source = dpkg_owner ? LinuxInstallSource::Deb : LinuxInstallSource::Rpm;
  caps.installed_package = package.name;
  caps.installed_package_version = package.version;
  caps.requires_elevation_possible = true;
  caps.supported_formats = {format};
  if (ParseArchitecture(package.architecture) != caps.architecture) {
    caps.unsupported_reason = "Installed package architecture does not match the application";
  } else if (dpkg_owner ? !TrustedProgram(dpkg) || !TrustedProgram(deb) : !RpmVersionApi().Available()) {
    caps.unsupported_reason = "Native package verification tools are unavailable";
  } else if (!TrustedProgram(pkexec)) {
    caps.unsupported_reason = "System pkexec authorization is unavailable";
    caps.install_error = UpdateErrorCode::AuthorizationUnavailable;
  } else {
    Descriptor snapshot{memfd_create("desktop-update-probe", MFD_ALLOW_SEALING | MFD_CLOEXEC)};
    if (snapshot.fd < 0 || access("/proc/self/fd", X_OK) != 0) {
      caps.unsupported_reason = "Linux sealed package delivery is unavailable";
      caps.install_error = UpdateErrorCode::Unsupported;
      return true;
    }
    caps.can_install = true;
#ifdef SYS_pidfd_open
    Descriptor parent{static_cast<int>(syscall(SYS_pidfd_open, getpid(), 0))};
    caps.can_restart = parent.fd >= 0;
#endif
    caps.installable_formats = {format};
    return true;
  }
  if (!caps.install_error) {
    caps.can_verify = false;
    caps.install_error = UpdateErrorCode::Unsupported;
  }
  return true;
}

UpdateResult<void> PackageCommandOutcome(const PackageCommandResult& result) {
  using Code = UpdateErrorCode;
  if (!result.status) return UpdateResult<void>::Success();
  auto has = [&](std::string_view text) { return result.diagnostic.find(text) != std::string::npos; };
  if (result.status == 126) return Fail<void>(Code::Cancelled, "Authorization cancelled");
  if (result.status < 0 || has("No authentication agent") || has("No session") || has("Error getting authority") ||
      has("No polkit") || has("not setuid") || has("No authentication dialog")) {
    return Fail<void>(Code::AuthorizationUnavailable, "Polkit or desktop authorization agent unavailable");
  }
  if (result.status == 127) return Fail<void>(Code::AuthorizationFailed, "Polkit authorization failed");
  if (has("lock") && (has("held") || has("locked") || has("acquire") || has("temporarily unavailable") ||
                      has("another process"))) {
    return Fail<void>(Code::PackageManagerBusy, "Package database is locked");
  }
  if (has("dependenc") || has("Depends:") || has("is needed by")) {
    return Fail<void>(Code::DependenciesMissing, "Unsatisfied package dependencies");
  }
  return Fail<void>(Code::InstallFailed, "Native package transaction failed");
}

UpdateResult<void> CheckNativePackage(const File& file, const ReleaseInfo& release, const std::string& exe,
                                      const PackageCommand& run, const PlatformHandoffRequest* install) {
  const bool is_deb = release.asset.format == PackageFormat::LinuxDeb;
  if (!is_deb && release.asset.format != PackageFormat::LinuxRpm) {
    return Fail<void>(UpdateErrorCode::Unsupported, "Not a Linux system package");
  }
  const auto owner = is_deb ? DebOwner(exe, run) : RpmOwner(exe, run);
  if (!owner || exe.empty() || ParseArchitecture(owner->architecture) != release.asset.architecture ||
      release.asset.platform != PlatformKind::Linux) {
    return Fail<void>(UpdateErrorCode::PackageInvalid, "No compatible installed package owns the running executable");
  }
  Descriptor snapshot{install ? memfd_create("desktop-update", MFD_ALLOW_SEALING | MFD_CLOEXEC) : -1};
  auto path = file.Path();
  if (install) {
    auto sealed = SealPackage(file, snapshot.fd, *install);
    if (!sealed.Succeeded()) return sealed;
    path = "/proc/" + std::to_string(getpid()) + "/fd/" + std::to_string(snapshot.fd);
  }
  const auto package = ParsePackage(is_deb
      ? run({deb, "--show", "--showformat=" + std::string(deb_fields), path})
      : run({rpm, "-qp", "--qf", "%|SOURCEPACKAGE?{source }:{}|" + std::string(rpm_fields), path}));
  if (!package || package->name != owner->name || package->architecture != owner->architecture ||
      !MatchesVersion(package->version, release.version, is_deb)) {
    return Fail<void>(UpdateErrorCode::PackageInvalid, "Package name, architecture or release version mismatch");
  }
  if (is_deb ? run({dpkg, "--compare-versions", package->version, "gt", owner->version}).status != 0
             : !RpmVersionApi().Newer(package->version, owner->version)) {
    return Fail<void>(UpdateErrorCode::DowngradeRejected, "Native package must be newer than the installed version");
  }
  if ((is_deb ? run({deb, "--contents", path}) : run({rpm, "-K", path})).status != 0) {
    return Fail<void>(UpdateErrorCode::PackageInvalid, "System package validation failed");
  }
  if (!install) return UpdateResult<void>::Success();

  auto result = PackageCommandOutcome(is_deb
      ? run({pkexec, "--disable-internal-agent", dpkg, "--refuse-downgrade", "--install", path})
      : run({pkexec, "--disable-internal-agent", rpm, "--upgrade", path}));
  if (!result.Succeeded()) return result;
  const auto updated = is_deb ? DebOwner(exe, run) : RpmOwner(exe, run);
  if (!updated || updated->name != package->name || updated->version != package->version ||
      updated->architecture != package->architecture) {
    return Fail<void>(UpdateErrorCode::InstallFailed, "Installed package version could not be confirmed");
  }
  return result;
}

bool ScheduleRelaunch(const std::string& executable) {
#ifdef SYS_pidfd_open
  Descriptor parent{static_cast<int>(syscall(SYS_pidfd_open, getpid(), 0))};
  if (parent.fd < 0 || access(executable.c_str(), X_OK) != 0) return false;
  const char* path = executable.c_str();
  pid_t child = fork();
  if (child == 0) {
    // Only async-signal-safe operations until exec. Wait for the old process to release single-instance locks.
    pollfd watch{parent.fd, POLLIN, 0};
    int ready;
    do {
      ready = poll(&watch, 1, -1);
    } while (ready < 0 && errno == EINTR);
    if (ready > 0 && (watch.revents & POLLIN)) execl(path, path, static_cast<char*>(nullptr));
    _exit(1);
  }
  return child > 0;
#else
  return false;
#endif
}

} // namespace huxerui::desktopupdater::detail
