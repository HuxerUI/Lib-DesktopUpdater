#include "native_package.h"
#include "portable.h"

#include <fcntl.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <array>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

extern char** environ;

namespace huxerui::desktopupdater::detail {

namespace {

Architecture DetectLinuxArch() noexcept {
#if defined(__aarch64__)
  return Architecture::Arm64;
#elif defined(__x86_64__)
  return Architecture::X64;
#elif defined(__i386__)
  return Architecture::X86;
#else
  return Architecture::Unknown;
#endif
}

std::optional<std::string> GetAppImagePath() {
  const char* env = std::getenv("APPIMAGE");
  if (!env || *env == '\0') return std::nullopt;
  return std::string(env);
}

std::optional<std::string> CurrentExePathLinux() {
  char buf[4096] = {};
  const ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
  if (n <= 0) return std::nullopt;
  buf[n] = '\0';
  return std::string(buf);
}

bool HasElfMagic(const File& file) {
  auto opened = file.OpenRead();
  if (!opened.Succeeded()) return false;
  std::array<std::byte, 4> magic{};
  auto n = opened.Value().Read(magic);
  return n.Succeeded() && n.Value() == 4 &&
         static_cast<unsigned char>(magic[0]) == 0x7fu &&
         static_cast<unsigned char>(magic[1]) == 'E' &&
         static_cast<unsigned char>(magic[2]) == 'L' &&
         static_cast<unsigned char>(magic[3]) == 'F';
}

bool CopyAndFsyncExecutable(const std::filesystem::path& src, const std::filesystem::path& dst) {
  std::ifstream in(src, std::ios::binary);
  if (!in) return false;
  const int fd = open(dst.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0755);
  if (fd < 0) return false;

  char buf[65536];
  bool ok = true;
  while (in) {
    in.read(buf, sizeof(buf));
    const std::streamsize got = in.gcount();
    if (got <= 0) break;
    std::streamsize off = 0;
    while (off < got) {
      const ssize_t w = write(fd, buf + off, static_cast<std::size_t>(got - off));
      if (w <= 0) {
        ok = false;
        break;
      }
      off += w;
    }
    if (!ok) break;
  }
  if (ok) {
    fchmod(fd, 0755);
    fsync(fd);
  }
  close(fd);
  if (!ok) {
    std::error_code ec;
    std::filesystem::remove(dst, ec);
  }
  return ok;
}

std::string MakeStatusJson(std::string_view status, std::string_view from_ver, std::string_view to_ver,
                           std::string_view diagnostic, std::string_view backup_path = {}) {
  JsonValue::Object obj;
  obj["status"] = JsonValue{.data = std::string(status)};
  obj["from_version"] = JsonValue{.data = std::string(from_ver)};
  obj["to_version"] = JsonValue{.data = std::string(to_ver)};
  obj["diagnostic"] = JsonValue{.data = std::string(diagnostic)};
  if (!backup_path.empty()) {
    obj["backup_path"] = JsonValue{.data = std::string(backup_path)};
  }
  return SerializeJson(JsonValue{.data = std::move(obj)});
}

// Static POSIX sh handoff script for atomic AppImage swap + rollback + relaunch (zero interpolation).
constexpr const char* kLinuxAppImageSwapScript =
    "pid=\"$HUXERUI_UPDATER_PID\";"
    "target=\"$HUXERUI_UPDATER_TARGET\";"
    "staged=\"$HUXERUI_UPDATER_STAGED\";"
    "backup=\"$HUXERUI_UPDATER_BACKUP\";"
    "relaunch=\"$HUXERUI_UPDATER_RELAUNCH\";"
    "state=\"$HUXERUI_UPDATER_STATE_FILE\";"
    "i=0; while kill -0 \"$pid\" 2>/dev/null && [ $i -lt 300 ]; do sleep 0.2; i=$((i+1)); done;"
    "rm -f \"$backup\";"
    "if mv -f \"$target\" \"$backup\"; then "
    "  if mv -f \"$staged\" \"$target\"; then "
    "    chmod 0755 \"$target\" 2>/dev/null || true;"
    "    printf '%s' \"$HUXERUI_UPDATER_JSON_SUCCEEDED\" > \"$state\";"
    "    if [ \"$relaunch\" = \"1\" ]; then \"$target\" >/dev/null 2>&1 & fi;"
    "  else "
    "    if mv -f \"$backup\" \"$target\"; then "
    "      printf '%s' \"$HUXERUI_UPDATER_JSON_ROLLED_BACK\" > \"$state\";"
    "    else "
    "      printf '%s' \"$HUXERUI_UPDATER_JSON_ROLLBACK_FAILED\" > \"$state\";"
    "    fi;"
    "  fi;"
    "else "
    "  printf '%s' \"$HUXERUI_UPDATER_JSON_BACKUP_FAILED\" > \"$state\";"
    "fi";

} // namespace

UpdaterCapabilities PlatformProbeCapabilities() noexcept {
  UpdaterCapabilities caps;
  caps.platform = PlatformKind::Linux;
  caps.architecture = DetectLinuxArch();
  caps.supported_formats = {
      PackageFormat::LinuxAppImage,
      PackageFormat::TarGzip,
      PackageFormat::PortableZip,
  };
  caps.can_check = true;
  caps.can_download = true;
  caps.can_verify = true;
  caps.can_verify_os_code_sign = false;

  if (std::getenv("FLATPAK_ID") || access("/.flatpak-info", F_OK) == 0) {
    caps.linux_source = LinuxInstallSource::Flatpak;
    caps.install_origin = InstallOrigin::ExternallyManaged;
    caps.can_install = false;
    caps.unsupported_reason = "Application is managed by Flatpak";
    return caps;
  }
  if (std::getenv("SNAP") || std::getenv("SNAP_NAME")) {
    caps.linux_source = LinuxInstallSource::Snap;
    caps.install_origin = InstallOrigin::ExternallyManaged;
    caps.can_install = false;
    caps.unsupported_reason = "Application is managed by Snap";
    return caps;
  }

  const auto exe = CurrentExePathLinux();
  if (exe && ProbePackageOwner(caps, *exe, RunPackageCommand)) return caps;

  // A child application launched from an AppImage can inherit its parent's environment.
  const char* appdir = std::getenv("APPDIR");
  if (const auto appimage = GetAppImagePath(); appimage && exe &&
      (!appdir || !*appdir || exe->starts_with(std::string(appdir) + "/"))) {
    caps.linux_source = LinuxInstallSource::AppImage;
    const std::filesystem::path p(*appimage);
    const std::filesystem::path parent = p.parent_path();
    if (p.is_absolute() && HasElfMagic(File(*appimage)) &&
        access(p.c_str(), W_OK) == 0 && access(parent.c_str(), W_OK) == 0) {
      caps.installable_formats = {PackageFormat::LinuxAppImage};
      caps.can_restart = true;
      caps.install_origin = InstallOrigin::SelfManaged;
      caps.can_install = true;
    } else {
      caps.install_origin = InstallOrigin::ReadOnlyLocation;
      caps.can_install = false;
      caps.unsupported_reason = "AppImage path or its parent directory is not writable";
    }
    return caps;
  }

  if (exe) {
    const auto parent = std::filesystem::path(*exe).parent_path();
    if (access(parent.c_str(), W_OK) == 0 && !exe->starts_with("/nix/store/") &&
        !exe->starts_with("/gnu/store/")) {
      caps.install_origin = InstallOrigin::SelfManaged;
      caps.linux_source = LinuxInstallSource::Portable;
      ProbePortable(caps, *exe);
      return caps;
    }
  }
  caps.linux_source = LinuxInstallSource::External;
  caps.install_origin = InstallOrigin::ExternallyManaged;
  caps.unsupported_reason = "Unknown or externally managed executable, no confirmed package owner";
  return caps;
}

std::optional<std::uint64_t> PlatformAvailableDiskSpace(const File& directory) noexcept {
  struct statvfs st{};
  if (statvfs(directory.Path().c_str(), &st) != 0) return std::nullopt;
  return static_cast<std::uint64_t>(st.f_bavail) * static_cast<std::uint64_t>(st.f_frsize);
}

bool PlatformTightenDirectoryPermissions(const File& directory) noexcept {
  int fd = open(directory.Path().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st{};
  const bool ok = fstat(fd, &st) == 0 && st.st_uid == geteuid() && fchmod(fd, 0700) == 0;
  close(fd);
  return ok;
}

UpdateResult<PlatformVerificationResult> PlatformVerifyStagedPackage(
    const File& staged_file,
    const ReleaseInfo& release,
    const VerificationPolicy& policy,
    const File& staging_root) {
  if (release.asset.format == PackageFormat::LinuxDeb || release.asset.format == PackageFormat::LinuxRpm) {
    auto checked = CheckNativePackage(staged_file, release, CurrentExePathLinux().value_or(""), RunPackageCommand);
    if (!checked.Succeeded()) return UpdateResult<PlatformVerificationResult>::Failure(checked.Error());
    return UpdateResult<PlatformVerificationResult>::Success(PlatformVerificationResult{});
  }
  if (release.asset.format == PackageFormat::LinuxAppImage) {
    if (!HasElfMagic(staged_file)) {
      return Fail<PlatformVerificationResult>(UpdateErrorCode::PackageInvalid,
                                              "Staged Linux AppImage does not have a valid ELF header");
    }
    return UpdateResult<PlatformVerificationResult>::Success(
        PlatformVerificationResult{.os_signature_verified = false});
  }

  if (release.asset.format == PackageFormat::TarGzip || release.asset.format == PackageFormat::PortableZip) {
    return VerifyPortable(staged_file, release, policy, staging_root);
  }

  return Fail<PlatformVerificationResult>(UpdateErrorCode::Unsupported, "Unsupported package format on Linux");
}

UpdateResult<void> PlatformLaunchHandoff(const PlatformHandoffRequest& request) {
  const auto format = request.release.asset.format;
  if (format == PackageFormat::PortableZip || format == PackageFormat::TarGzip) {
    return LaunchPortable(request);
  }
  if (format == PackageFormat::LinuxDeb || format == PackageFormat::LinuxRpm) {
    const auto exe = CurrentExePathLinux().value_or("");
    auto result = CheckNativePackage(request.staged_file, request.release, exe, RunPackageCommand, &request);
    if (result.Succeeded() && request.restart_scheduled && request.options.quit_application &&
        request.options.relaunch_after_install) {
      *request.restart_scheduled = ScheduleRelaunch(exe);
    }
    return result;
  }
  if (request.release.asset.format != PackageFormat::LinuxAppImage) {
    return Fail<void>(UpdateErrorCode::Unsupported,
                      "Linux in-place atomic handoff currently requires PackageFormat::LinuxAppImage");
  }

  const auto appimage = GetAppImagePath();
  if (!appimage) {
    return Fail<void>(UpdateErrorCode::Unsupported, "APPIMAGE environment variable is not set");
  }

  const std::filesystem::path target_path(*appimage);
  const std::filesystem::path parent_dir = target_path.parent_path();
  const std::filesystem::path staged_tmp = parent_dir / ("." + target_path.filename().string() + ".huxerui-update.tmp");
  const std::filesystem::path backup_path = parent_dir / ("." + target_path.filename().string() + ".huxerui-backup");

  if (!CopyAndFsyncExecutable(request.staged_file.Path(), staged_tmp)) {
    return Fail<void>(UpdateErrorCode::Io,
                      "Failed to stage updated AppImage onto the target filesystem");
  }

  const std::string from_ver = request.current_version.ToString();
  const std::string to_ver = request.release.version.ToString();

  std::vector<std::string> env_strings;
  for (char** e = environ; e && *e; ++e) env_strings.emplace_back(*e);
  env_strings.push_back("HUXERUI_UPDATER_PID=" + std::to_string(getpid()));
  env_strings.push_back("HUXERUI_UPDATER_TARGET=" + target_path.string());
  env_strings.push_back("HUXERUI_UPDATER_STAGED=" + staged_tmp.string());
  env_strings.push_back("HUXERUI_UPDATER_BACKUP=" + backup_path.string());
  env_strings.push_back(std::string("HUXERUI_UPDATER_RELAUNCH=") + (request.options.relaunch_after_install ? "1" : "0"));
  env_strings.push_back("HUXERUI_UPDATER_STATE_FILE=" + request.state_file.Path());
  env_strings.push_back("HUXERUI_UPDATER_JSON_SUCCEEDED=" +
                        MakeStatusJson("succeeded", from_ver, to_ver, "AppImage atomically replaced", backup_path.string()));
  env_strings.push_back("HUXERUI_UPDATER_JSON_ROLLED_BACK=" +
                        MakeStatusJson("rolled_back", from_ver, to_ver,
                                       "Failed to move staged AppImage; restored backup"));
  env_strings.push_back("HUXERUI_UPDATER_JSON_ROLLBACK_FAILED=" +
                        MakeStatusJson("failed", from_ver, to_ver, "AppImage swap and rollback both failed"));
  env_strings.push_back("HUXERUI_UPDATER_JSON_BACKUP_FAILED=" +
                        MakeStatusJson("failed", from_ver, to_ver, "Failed to move existing AppImage to backup"));

  std::vector<char*> envp;
  envp.reserve(env_strings.size() + 1);
  for (auto& s : env_strings) envp.push_back(s.data());
  envp.push_back(nullptr);

  std::string sh = "/bin/sh";
  std::string flag = "-c";
  std::string script(kLinuxAppImageSwapScript);
  char* argv[] = {sh.data(), flag.data(), script.data(), nullptr};

  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
#ifdef POSIX_SPAWN_SETSID
  posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID);
#endif

  pid_t child = 0;
  const int rc = posix_spawn(&child, "/bin/sh", nullptr, &attr, argv, envp.data());
  posix_spawnattr_destroy(&attr);
  if (rc != 0) {
    std::error_code ec;
    std::filesystem::remove(staged_tmp, ec);
    return Fail<void>(UpdateErrorCode::InstallFailed, "Failed to spawn detached Linux AppImage update helper");
  }
  return UpdateResult<void>::Success();
}

void PlatformCleanupBackup(const PersistedUpdateState& state) noexcept {
  if (state.backup_path.empty()) return;
  try {
    const std::filesystem::path path(state.backup_path);
    if (path.filename().string().ends_with(".huxerui-backup")) {
      if (PlatformProbeCapabilities().portable_root) return;
      std::error_code ec;
      if (std::filesystem::is_regular_file(path, ec)) std::filesystem::remove(path, ec);
    } else if (state.status == PostUpdateStatus::Succeeded) {
      ConfirmPortable(state);
    }
  } catch (...) {
    // Leave an unverifiable backup untouched.
  }
}

} // namespace huxerui::desktopupdater::detail
