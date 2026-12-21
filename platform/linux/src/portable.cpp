#include "portable.h"
#include "native_package.h"

#include <elf.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>

namespace huxerui::desktopupdater::detail {

#if defined(SYS_pidfd_open) && defined(SYS_close_range) && defined(STATX_MNT_ID) && defined(SYS_renameat2)
namespace {

namespace fs = std::filesystem;
using Code = UpdateErrorCode;
constexpr auto marker = ".huxerui-portable.json";

struct Descriptor {
  int fd;
  ~Descriptor() { if (fd >= 0) close(fd); }
};

struct TemporaryDirectory {
  fs::path path;
  bool keep = false;

  explicit TemporaryDirectory(const fs::path& parent) {
    auto pattern = (parent / ".huxerui-update-XXXXXX").string();
    if (mkdtemp(pattern.data())) path = pattern;
  }

  ~TemporaryDirectory() {
    std::error_code ec;
    if (!keep && !path.empty()) fs::remove_all(path, ec);
  }
};

struct Distribution {
  fs::path root;
  std::string id;
  std::string entry;
  std::map<std::string, std::string> files;
  std::set<std::string> executables;
  std::string marker_hash;
};

bool SafeRelative(std::string_view name) {
  if (name.empty() || name.front() == '/' || name.find("//") != name.npos || name.find('\\') != name.npos ||
      name.find('\0') != name.npos) return false;
  for (const auto& part : fs::path(name)) {
    if (part.empty() || part == "." || part == ".." || part == marker) return false;
  }
  return true;
}

std::optional<Distribution> ReadDistribution(const fs::path& root) {
  const auto file = root / marker;
  struct stat st{};
  if (lstat(file.c_str(), &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
      st.st_nlink != 1 || st.st_size > (16 << 20) || (st.st_mode & 0022)) return {};
  auto text = File(file.string()).ReadString();
  if (!text.Succeeded()) return {};
  auto parsed = ParseJson(text.Value());
  if (!parsed.Succeeded()) return {};
  const auto* id = parsed.Value().Find("id");
  const auto* entry = parsed.Value().Find("executable");
  const auto* files = parsed.Value().Find("files");
  if (!id || !id->AsString() || id->AsString()->empty() || !entry || !entry->AsString() ||
      !SafeRelative(*entry->AsString()) || !files || !files->IsObject()) return {};
  Distribution dist;
  dist.root = root;
  dist.marker_hash = ComputeSha256Hex(std::as_bytes(std::span(text.Value())));
  dist.id = *id->AsString();
  dist.entry = *entry->AsString();
  for (const auto& [name, value] : std::get<JsonValue::Object>(files->data)) {
    const auto hash = value.AsString();
    if (!SafeRelative(name) || !hash || hash->size() != 64 || !HexToBytes(*hash)) return {};
    dist.files.emplace(name, *hash);
  }
  if (!dist.files.contains(dist.entry)) return {};
  dist.executables.insert(dist.entry);
  if (const auto* executables = parsed.Value().Find("executables")) {
    if (!executables->IsArray()) return {};
    for (const auto& item : std::get<JsonValue::Array>(executables->data)) {
      if (!item.AsString() || !dist.files.contains(std::string(*item.AsString()))) return {};
      dist.executables.emplace(*item.AsString());
    }
  }
  return dist;
}

std::optional<Distribution> Locate(const fs::path& executable) {
  auto root = executable.parent_path();
  for (int depth = 0; depth < 3 && root != root.root_path(); ++depth, root = root.parent_path()) {
    if (!fs::exists(fs::symlink_status(root / marker))) continue;
    auto dist = ReadDistribution(root);
    if (!dist || root / dist->entry != executable || root.parent_path() == "/" ||
        root == fs::temp_directory_path() || root == "/usr/local" || root == "/usr/bin" ||
        root == "/usr/lib" || root == "/usr/share") return {};
    if (const auto* home = std::getenv("HOME"); home && *home) {
      const auto base = fs::weakly_canonical(home);
      if (root == base || root == base / ".local" || root == base / ".local/bin" ||
          root == base / "Desktop" || root == base / "Downloads" || root == base / "Documents") return {};
    }
    struct stat directory{}, parent{}, binary{}, self{};
    if (lstat(root.c_str(), &directory) || lstat(root.parent_path().c_str(), &parent) ||
        lstat(executable.c_str(), &binary) || stat("/proc/self/exe", &self) ||
        self.st_ino != binary.st_ino || self.st_dev != binary.st_dev ||
        !S_ISDIR(directory.st_mode) || directory.st_uid != geteuid() ||
        parent.st_uid != geteuid() || (directory.st_mode & 0022) || (parent.st_mode & 0022) || parent.st_dev != directory.st_dev ||
        access(root.c_str(), W_OK | X_OK) || access(root.parent_path().c_str(), W_OK | X_OK)) return {};
    return dist;
  }
  return {};
}

bool CompatibleElf(const fs::path& file, Architecture architecture) {
  std::ifstream input(file, std::ios::binary);
  Elf64_Ehdr header{};
  if (!input.read(reinterpret_cast<char*>(&header), sizeof(header)) ||
      !std::equal(ELFMAG, ELFMAG + SELFMAG, header.e_ident) ||
      header.e_ident[EI_DATA] != ELFDATA2LSB || header.e_version != EV_CURRENT ||
      (header.e_type != ET_EXEC && header.e_type != ET_DYN)) return false;
  if (header.e_ident[EI_CLASS] == ELFCLASS32) {
    return architecture == Architecture::X86 && header.e_machine == EM_386;
  }
  return header.e_ident[EI_CLASS] == ELFCLASS64 &&
         ((architecture == Architecture::X64 && header.e_machine == EM_X86_64) ||
          (architecture == Architecture::Arm64 && header.e_machine == EM_AARCH64));
}

struct Stamp {
  std::string path;
  struct stat value{};
  std::uint64_t mount = 0;

  bool Unchanged() const noexcept {
    struct stat now{};
    return !lstat(path.c_str(), &now) && value.st_dev == now.st_dev && value.st_ino == now.st_ino &&
           value.st_size == now.st_size && value.st_ctim.tv_sec == now.st_ctim.tv_sec &&
           value.st_ctim.tv_nsec == now.st_ctim.tv_nsec;
  }
};

bool Record(const fs::path& path, std::vector<Stamp>& stamps) {
  Stamp stamp{path.string()};
  if (lstat(path.c_str(), &stamp.value) || stamp.value.st_uid != geteuid() ||
      (!S_ISDIR(stamp.value.st_mode) && !S_ISREG(stamp.value.st_mode)) ||
      (stamp.value.st_mode & (0022 | S_ISUID | S_ISGID)) ||
      (S_ISREG(stamp.value.st_mode) && stamp.value.st_nlink != 1)) return false;
  // Same-device bind mounts must not be copied or recursively cleaned up either.
  struct statx extended{};
  if (statx(AT_FDCWD, path.c_str(), AT_SYMLINK_NOFOLLOW, STATX_MNT_ID, &extended) ||
      !(extended.stx_mask & STATX_MNT_ID)) return false;
  stamp.mount = extended.stx_mnt_id;
  if (!stamps.empty() && stamps.front().mount != stamp.mount) return false;
  stamps.push_back(std::move(stamp));
  return true;
}

// All incoming files must be inventoried. Only inventoried, unmodified files in the old tree may be replaced.
UpdateResult<void> InspectTree(const Distribution& dist, bool incoming, std::vector<Stamp>& stamps,
                               const fs::path& destination = {}) {
  if (!Record(dist.root, stamps)) return Fail<void>(Code::PackageInvalid, "Unsafe portable root");
  const auto device = stamps.back().value.st_dev;
  std::size_t found = 0;
  for (const auto& item : fs::recursive_directory_iterator(dist.root)) {
    const auto& path = item.path();
    const auto relative = path.lexically_relative(dist.root);
    const auto name = relative.string();
    if (!Record(path, stamps) || device != stamps.back().value.st_dev) {
      return Fail<void>(Code::PackageInvalid, "Portable tree contains a link, mount or unsafe file");
    }
    if (name == marker) {
      const auto hash = ComputeFileSha256Sync(File(path.string()));
      if (!hash.Succeeded() || hash.Value() != dist.marker_hash) {
        return Fail<void>(Code::HashMismatch, "Portable inventory changed during validation");
      }
      continue;
    }
    const auto target = destination / relative;
    if (item.is_directory()) {
      if (!destination.empty()) {
        if (fs::exists(target) && !fs::is_directory(target)) {
          return Fail<void>(Code::PackageInvalid, "Portable update conflicts with a local directory");
        }
        fs::create_directory(target, path);
        fs::permissions(target, fs::status(path).permissions());
      }
      continue;
    }
    const auto owned = dist.files.find(name);
    if (owned != dist.files.end()) {
      auto hash = ComputeFileSha256Sync(File(path.string()));
      if (!hash.Succeeded() || !ConstantTimeEquals(hash.Value(), owned->second)) {
        return Fail<void>(Code::HashMismatch, incoming ? "Invalid portable file digest" :
                          "Locally modified application file, refusing replacement");
      }
      ++found;
    } else if (incoming) {
      return Fail<void>(Code::PackageInvalid, "Unlisted file in portable distribution");
    } else if (!destination.empty()) {
      if (fs::exists(target)) {
        return Fail<void>(Code::PackageInvalid, "Portable update would overwrite user data");
      }
      fs::copy_file(path, target);
      fs::permissions(target, fs::status(path).permissions());
      fs::last_write_time(target, fs::last_write_time(path));
    }
  }
  if (found != dist.files.size()) return Fail<void>(Code::PackageInvalid, "Missing portable distribution file");
  return UpdateResult<void>::Success();
}

UpdateResult<Distribution> ReadPayload(const File& payload, const Distribution& installed, Architecture arch) {
  // Extracted files are private to this transaction. Remove group write
  // introduced by a permissive umask before evaluating the distribution.
  const auto restrict = [](const fs::path& path) {
    fs::permissions(path, fs::perms::group_write | fs::perms::others_write,
                    fs::perm_options::remove | fs::perm_options::nofollow);
  };
  restrict(payload.Path());
  for (const auto& item : fs::recursive_directory_iterator(payload.Path())) restrict(item.path());
  auto incoming = ReadDistribution(payload.Path());
  if (!incoming || incoming->id != installed.id || incoming->entry != installed.entry) {
    return Fail<Distribution>(Code::PackageInvalid, "Portable application identity or entry point mismatch");
  }
  std::vector<Stamp> stamps;
  auto checked = InspectTree(*incoming, true, stamps);
  if (!checked.Succeeded()) return UpdateResult<Distribution>::Failure(checked.Error());
  if (!CompatibleElf(incoming->root / incoming->entry, arch)) {
    return Fail<Distribution>(Code::PackageInvalid, "Missing or incompatible portable ELF executable");
  }
  return UpdateResult<Distribution>::Success(std::move(*incoming));
}

bool Exchange(const char* a, const char* b) noexcept {
  return syscall(SYS_renameat2, AT_FDCWD, a, AT_FDCWD, b, RENAME_EXCHANGE) == 0;
}

bool SupportsExchange(const fs::path& parent) {
  TemporaryDirectory test(parent);
  if (test.path.empty()) return false;
  auto a = test.path / "a";
  auto b = test.path / "b";
  return fs::create_directory(a) && fs::create_directory(b) && Exchange(a.c_str(), b.c_str());
}

} // namespace

void ProbePortable(UpdaterCapabilities& caps, const std::string& executable) {
  caps.unsupported_reason = "Portable installation needs a dedicated writable root and matching .huxerui-portable.json";
  try {
    const auto dist = Locate(executable);
    if (!dist) return;
    caps.portable_root = File(dist->root.string());
    caps.portable_id = dist->id;
    caps.supported_formats = {PackageFormat::PortableZip, PackageFormat::TarGzip};
    Descriptor process{static_cast<int>(syscall(SYS_pidfd_open, getpid(), 0))};
    Descriptor snapshot{memfd_create("portable-probe", MFD_ALLOW_SEALING | MFD_CLOEXEC)};
    std::vector<Stamp> directories;
    if (process.fd < 0 || snapshot.fd < 0 || syscall(SYS_close_range, ~0u, ~0u, 0u) ||
        !Record(dist->root.parent_path(), directories) || !Record(dist->root, directories) ||
        !SupportsExchange(dist->root.parent_path())) {
      caps.unsupported_reason = "Portable updates need pidfd, close_range, mount IDs, sealed files and atomic directory exchange";
      return;
    }
    caps.can_install = caps.can_restart = true;
    caps.installable_formats = caps.supported_formats;
    caps.unsupported_reason.clear();
  } catch (const fs::filesystem_error&) {
    caps.unsupported_reason = "Cannot inspect portable installation";
  }
}

UpdateResult<PlatformVerificationResult> VerifyPortable(const File& archive, const ReleaseInfo& release,
                                                      const VerificationPolicy& policy, const File& staging) {
  using Result = UpdateResult<PlatformVerificationResult>;
  try {
    TemporaryDirectory temporary(staging.Path());
    if (temporary.path.empty()) return Fail<PlatformVerificationResult>(Code::Io, "Cannot stage portable preflight");
    auto payload = ExtractPortablePayload(archive, File((temporary.path / "contents").string()),
                                          policy.max_package_bytes, release.asset.format);
    if (!payload.Succeeded()) return Result::Failure(payload.Error());
    if (auto installed = Locate(fs::canonical("/proc/self/exe"))) {
      auto incoming = ReadPayload(payload.Value(), *installed, release.asset.architecture);
      if (!incoming.Succeeded()) return Result::Failure(incoming.Error());
    }
    return Result::Success(PlatformVerificationResult{});
  } catch (const fs::filesystem_error&) {
    return Fail<PlatformVerificationResult>(Code::Io, "Cannot inspect portable archive");
  }
}

namespace {

// Bind cleanup to this exchange, including the exact backup contents. Directory
// exchange changes the root ctime, but leaves descendant identities unchanged.
std::string Ticket(const fs::path& root, const struct stat& updated, const std::vector<Stamp>& old) {
  Sha256Hasher hash;
  hash.Update(root.string());
  hash.Update(":" + std::to_string(updated.st_dev) + ":" + std::to_string(updated.st_ino));
  std::map<std::string, const struct stat*> entries;
  for (const auto& item : old) entries.emplace(item.path.substr(old.front().path.size()), &item.value);
  for (const auto& [name, st] : entries) {
    hash.Update(std::to_string(name.size()) + ":" + name + ":" + std::to_string(st->st_dev) + ":" +
                std::to_string(st->st_ino) + ":" + std::to_string(st->st_size));
    if (!name.empty()) hash.Update(":" + std::to_string(st->st_ctim.tv_sec) + ":" + std::to_string(st->st_ctim.tv_nsec));
  }
  return hash.FinalizeHex();
}

bool SameDirectory(const char* path, const struct stat& expected) noexcept {
  struct stat st{};
  return !lstat(path, &st) && st.st_dev == expected.st_dev && st.st_ino == expected.st_ino;
}

// Prepare all strings and reports before fork. The detached process uses only
// system calls and async-signal-safe operations until exec or _exit.
struct Handoff {
  std::string root, previous, executable, state, temporary;
  std::string success, failed, rolled_back, changed;
  bool restart;
  int ticks;

  bool Report(const std::string& json) const noexcept {
    int fd = open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    std::size_t written = 0;
    while (written < json.size()) {
      const auto n = write(fd, json.data() + written, json.size() - written);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) break;
      written += n;
    }
    const bool ok = written == json.size() && fsync(fd) == 0;
    const int result = close(fd);
    if (ok && !result && !rename(temporary.c_str(), state.c_str())) return true;
    unlink(temporary.c_str());
    return false;
  }

  void Exec() const noexcept {
    char* args[] = {const_cast<char*>(executable.c_str()), nullptr};
    if (chdir(root.c_str()) == 0) execv(args[0], args);
  }

  bool Start() const noexcept {
    int pipe_fds[2];
    if (pipe2(pipe_fds, O_CLOEXEC)) return false;
    const auto pid = syscall(SYS_clone, SIGCHLD, 0, nullptr, nullptr, 0);
    if (!pid) {
      close(pipe_fds[0]);
      Exec();
      const char error = 1;
      (void)write(pipe_fds[1], &error, 1);
      _exit(127);
    }
    close(pipe_fds[1]);
    char error;
    ssize_t n;
    do { n = read(pipe_fds[0], &error, 1); } while (n < 0 && errno == EINTR);
    close(pipe_fds[0]);
    if (pid < 0 || n > 0) return false;
    for (int i = 0; i < ticks; ++i) {
      int status{};
      if (waitpid(pid, &status, WNOHANG) == pid) return WIFEXITED(status) && WEXITSTATUS(status) == 0;
      if (access(previous.c_str(), F_OK) && errno == ENOENT) break; // Health confirmed.
      poll(nullptr, 0, 100);
    }
    return true;
  }

  [[noreturn]] void Run(int parent, int lock, int transaction, int directory, int ready,
                        const std::vector<Stamp>& installed, const std::vector<Stamp>& incoming) const noexcept {
    if (setsid() < 0 || chdir("/")) _exit(1);
    struct sigaction action{};
    action.sa_handler = SIG_DFL;
    if (sigaction(SIGCHLD, &action, nullptr)) _exit(1);
    int null = open("/dev/null", O_RDWR);
    if (null < 0) _exit(1);
    for (int fd = 0; fd < 3; ++fd) {
      if (dup2(null, fd) < 0) _exit(1);
    }
    // These descriptors were duplicated above the reserved range.
    if (dup2(parent, 3) < 0 || dup2(lock, 4) < 0 || dup2(transaction, 5) < 0 || dup2(directory, 6) < 0 ||
        dup2(ready, 7) < 0 || syscall(SYS_close_range, 8u, ~0u, 0u)) _exit(1);
    for (int fd = 3; fd <= 6; ++fd) {
      if (fcntl(fd, F_SETFD, FD_CLOEXEC)) _exit(1);
    }
    if (write(7, "R", 1) != 1) _exit(1);
    close(7);
    pollfd wait{3, POLLIN, 0};
    int rc;
    do { rc = poll(&wait, 1, -1); } while (rc < 0 && errno == EINTR);
    if (rc <= 0 || !(wait.revents & POLLIN)) _exit(1);
    close(3);
    for (const auto* tree : {&installed, &incoming}) {
      for (const auto& stamp : *tree) {
        if (!stamp.Unchanged()) {
          Report(changed);
          _exit(1);
        }
      }
    }
    if (!Exchange(root.c_str(), previous.c_str())) {
      Report(failed);
      if (restart && SameDirectory(root.c_str(), installed.front().value)) Exec();
      _exit(1);
    }
    fsync(5);
    fsync(6);
    if (Report(success) && (!restart || Start())) _exit(0);

    // Serialize rollback with acknowledgement by the new process.
    if (flock(5, LOCK_EX)) _exit(1);
    if (access(previous.c_str(), F_OK) && errno == ENOENT) _exit(0);
    if (!SameDirectory(root.c_str(), incoming.front().value) ||
        !SameDirectory(previous.c_str(), installed.front().value) ||
        !Exchange(root.c_str(), previous.c_str())) {
      Report(failed);
      _exit(1);
    }
    fsync(5);
    fsync(6);
    Report(rolled_back);
    if (restart) Exec();
    _exit(1);
  }
};

UpdateResult<void> Prepare(const PlatformHandoffRequest& request, const Distribution& installed) {
  const auto& root = installed.root;
  constexpr int directory_flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
  Descriptor lock{open(root.c_str(), directory_flags)};
  if (lock.fd < 0 || flock(lock.fd, LOCK_EX | LOCK_NB)) {
    return Fail<void>(Code::Busy, "Portable installation is locked");
  }
  Descriptor snapshot{memfd_create("portable", MFD_ALLOW_SEALING | MFD_CLOEXEC)};
  auto sealed = SealPackage(request.staged_file, snapshot.fd, request);
  if (!sealed.Succeeded()) return sealed;
  TemporaryDirectory transaction(root.parent_path());
  if (transaction.path.empty()) return Fail<void>(Code::Io, "Cannot create private portable staging directory");
  const auto previous = transaction.path / "previous";
  const auto contents = transaction.path / "contents";
  File archive("/proc/self/fd/" + std::to_string(snapshot.fd));
  auto payload = ExtractPortablePayload(archive, File(contents.string()), request.max_package_bytes,
                                        request.release.asset.format);
  if (!payload.Succeeded()) return UpdateResult<void>::Failure(payload.Error());
  fs::rename(payload.Value().Path(), previous);
  if (fs::exists(contents)) fs::remove(contents);
  auto incoming = ReadPayload(File(previous.string()), installed, request.release.asset.architecture);
  if (!incoming.Succeeded()) return UpdateResult<void>::Failure(incoming.Error());
  for (const auto& file : incoming.Value().executables) {
    fs::permissions(previous / file, fs::perms::owner_exec, fs::perm_options::add);
  }
  fs::permissions(previous, fs::status(root).permissions());
  std::vector<Stamp> old, next;
  auto ready = InspectTree(installed, false, old, previous);
  if (!ready.Succeeded()) return ready;
  // Bind the final timestamps to a second inventory check after copying local data.
  // Only files from the old tree may be present outside the publisher's inventory.
  std::set<std::string> preserved;
  for (const auto& stamp : old) {
    if (S_ISREG(stamp.value.st_mode)) {
      const auto name = fs::path(stamp.path).lexically_relative(root).string();
      if (!installed.files.contains(name) && name != marker) preserved.insert(name);
    }
  }
  auto merged = InspectTree(incoming.Value(), false, next);
  if (!merged.Succeeded()) return merged;
  for (const auto& stamp : next) {
    if (!S_ISREG(stamp.value.st_mode)) continue;
    const auto name = fs::path(stamp.path).lexically_relative(previous).string();
    if (name != marker && !incoming.Value().files.contains(name) && !preserved.erase(name)) {
      return Fail<void>(Code::PackageInvalid, "Unexpected file in prepared update");
    }
  }
  if (!preserved.empty()) return Fail<void>(Code::PackageInvalid, "Missing user file in prepared update");
  // Surface deferred write errors before accepting the handoff.
  for (auto item = next.rbegin(); item != next.rend(); ++item) {
    Descriptor file{open(item->path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)};
    if (file.fd < 0 || fsync(file.fd)) return Fail<void>(Code::Io, "Cannot sync replacement contents");
  }
  if (!File((transaction.path / "owner").string()).WriteString(Ticket(root, next.front().value, old))) {
    return Fail<void>(Code::Io, "Cannot write portable transaction identity");
  }

  const auto report = [&](PostUpdateStatus status, std::string message) {
    return SerializeState({.status = status, .from_version = request.current_version,
        .to_version = request.release.version, .diagnostic = std::move(message),
        .backup_path = transaction.path.string(), .staged_path = request.staged_file.Path()});
  };
  const auto state = fs::absolute(request.state_file.Path()).string();
  Handoff task{
    root.string(), previous.string(), (root / installed.entry).string(), state,
    state + transaction.path.filename().string(),
    report(PostUpdateStatus::Succeeded, "Portable directory exchanged"),
    report(PostUpdateStatus::Failed, "Portable exchange or rollback failed. Inspect " + transaction.path.string()),
    report(PostUpdateStatus::RolledBack, "Portable update rolled back. Failed version retained in " + transaction.path.string()),
    report(PostUpdateStatus::Failed, "Files changed during shutdown. Update abandoned in " + transaction.path.string()),
    request.options.relaunch_after_install, static_cast<int>(request.options.portable_startup_timeout.count() * 10)
  };
  Descriptor process{static_cast<int>(syscall(SYS_pidfd_open, getpid(), 0))};
  Descriptor txn{open(transaction.path.c_str(), directory_flags)};
  Descriptor parent{open(root.parent_path().c_str(), directory_flags)};
  int channel[2];
  if (pipe2(channel, O_CLOEXEC)) return Fail<void>(Code::Io, "Cannot create portable handshake");
  Descriptor reader{channel[0]};
  pid_t pid;
  {
    Descriptor writer{channel[1]};
    Descriptor exit_event{fcntl(process.fd, F_DUPFD_CLOEXEC, 8)};
    Descriptor exclusive{fcntl(lock.fd, F_DUPFD_CLOEXEC, 8)};
    Descriptor backup{fcntl(txn.fd, F_DUPFD_CLOEXEC, 8)};
    Descriptor base{fcntl(parent.fd, F_DUPFD_CLOEXEC, 8)};
    Descriptor ready{fcntl(writer.fd, F_DUPFD_CLOEXEC, 8)};
    if (exit_event.fd < 0 || exclusive.fd < 0 || backup.fd < 0 || base.fd < 0 || ready.fd < 0) {
      return Fail<void>(Code::Io, "Cannot prepare portable handoff descriptors");
    }
    pid = fork();
    if (pid < 0) return Fail<void>(Code::InstallFailed, "Cannot launch portable update helper");
    if (!pid) task.Run(exit_event.fd, exclusive.fd, backup.fd, base.fd, ready.fd, old, next);
  }
  // Do not request GUI shutdown until the helper has detached and closed unrelated descriptors.
  char reply;
  ssize_t n;
  do { n = read(reader.fd, &reply, 1); } while (n < 0 && errno == EINTR);
  if (n != 1 || reply != 'R') {
    waitpid(pid, nullptr, 0);
    return Fail<void>(Code::InstallFailed, "Cannot initialize portable update helper");
  }
  transaction.keep = true;
  return UpdateResult<void>::Success();
}

} // namespace

UpdateResult<void> LaunchPortable(const PlatformHandoffRequest& request) {
  try {
    const auto host = PlatformProbeCapabilities();
    const auto installed = Locate(fs::canonical("/proc/self/exe"));
    if (!host.can_install || !host.portable_root || !request.portable_root || !installed ||
        installed->root != request.portable_root->Path() || installed->id != request.portable_id ||
        request.release.asset.architecture != host.architecture) {
      return Fail<void>(Code::Unsupported, "No matching portable installation");
    }
    return Prepare(request, *installed);
  } catch (const fs::filesystem_error&) {
    return Fail<void>(Code::Io, "Cannot prepare portable replacement or preserve local data");
  }
}

void ConfirmPortable(const PersistedUpdateState& state) {
  const auto installed = Locate(fs::canonical("/proc/self/exe"));
  const fs::path txn(state.backup_path);
  constexpr std::string_view prefix = ".huxerui-update-";
  const auto name = txn.filename().string();
  if (!installed || txn.parent_path() != installed->root.parent_path() || txn == installed->root ||
      !name.starts_with(prefix) || name.size() != prefix.size() + 6) return;
  Descriptor directory{open(txn.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)};
  struct stat info{}, current{};
  if (directory.fd < 0 || flock(directory.fd, LOCK_EX) || fstat(directory.fd, &info) ||
      info.st_uid != geteuid() || (info.st_mode & 0077) || lstat(installed->root.c_str(), &current)) return;
  const auto previous = txn / "previous";
  const auto confirmed = txn / "confirmed";
  std::vector<Stamp> old;
  if (!Record(previous, old) || !S_ISDIR(old.front().value.st_mode)) return;
  const auto dist = ReadDistribution(previous);
  if (!dist || dist->id != installed->id || dist->entry != installed->entry) return;
  for (const auto& file : fs::recursive_directory_iterator(previous)) {
    if (!Record(file.path(), old)) return;
  }
  std::vector<Stamp> owner;
  if (!Record(txn / "owner", owner) || !S_ISREG(owner.front().value.st_mode) ||
      owner.front().value.st_size != 64) return;
  auto ticket = File((txn / "owner").string()).ReadString();
  if (!ticket.Succeeded() || ticket.Value() != Ticket(installed->root, current, old)) return;
  if (syscall(SYS_renameat2, AT_FDCWD, previous.c_str(), AT_FDCWD, confirmed.c_str(), RENAME_NOREPLACE)) return;
  fs::remove_all(confirmed);
  fs::remove(txn / "owner");
  fs::remove(txn);
}

#else
// Older Linux SDKs can still verify archives and run the other installation backends.
void ProbePortable(UpdaterCapabilities& caps, const std::string&) {
  caps.unsupported_reason = "Linux system headers lack portable handoff support";
}

UpdateResult<PlatformVerificationResult> VerifyPortable(const File& archive, const ReleaseInfo& release,
                                                       const VerificationPolicy& policy, const File& staging) {
  auto destination = staging.Child("verify-extract");
  if (destination.IsDirectory()) destination.DeleteRecursively();
  const auto payload = ExtractPortablePayload(archive, destination, policy.max_package_bytes, release.asset.format);
  destination.DeleteRecursively();
  if (!payload.Succeeded()) return UpdateResult<PlatformVerificationResult>::Failure(payload.Error());
  return UpdateResult<PlatformVerificationResult>::Success(PlatformVerificationResult{});
}

UpdateResult<void> LaunchPortable(const PlatformHandoffRequest&) {
  return Fail<void>(UpdateErrorCode::Unsupported, "Linux system headers lack portable handoff support");
}

void ConfirmPortable(const PersistedUpdateState&) {}
#endif

} // namespace huxerui::desktopupdater::detail
