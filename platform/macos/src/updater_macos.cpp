#include "updater_internal.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include <spawn.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

#include <climits>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

extern char** environ;

namespace huxerui::desktopupdater::detail {

namespace {

std::string CfStringToStdString(CFStringRef cf) {
  if (!cf) return {};
  const CFIndex len = CFStringGetLength(cf);
  const CFIndex max_size = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
  std::string out(static_cast<std::size_t>(max_size), '\0');
  if (!CFStringGetCString(cf, out.data(), max_size, kCFStringEncodingUTF8)) return {};
  out.resize(std::strlen(out.c_str()));
  return out;
}

std::optional<std::string> CurrentAppBundlePath() {
  CFBundleRef bundle = CFBundleGetMainBundle();
  if (!bundle) return std::nullopt;
  CFURLRef url = CFBundleCopyBundleURL(bundle);
  if (!url) return std::nullopt;
  char path[PATH_MAX] = {};
  const Boolean ok = CFURLGetFileSystemRepresentation(url, true, reinterpret_cast<UInt8*>(path), sizeof(path));
  CFRelease(url);
  if (!ok) return std::nullopt;
  std::string p(path);
  if (!p.ends_with(".app")) return std::nullopt;
  return p;
}

std::string CurrentAppBundleId() {
  CFBundleRef bundle = CFBundleGetMainBundle();
  if (!bundle) return {};
  return CfStringToStdString(CFBundleGetIdentifier(bundle));
}

struct CodeSignIdentity {
  std::string bundle_id;
  std::string team_id;
  bool valid = false;
};

CodeSignIdentity InspectBundleCodeSign(const std::string& app_path, bool verify_validity) {
  CodeSignIdentity id;
  CFURLRef url = CFURLCreateFromFileSystemRepresentation(
      kCFAllocatorDefault,
      reinterpret_cast<const UInt8*>(app_path.data()),
      static_cast<CFIndex>(app_path.size()),
      true);
  if (!url) return id;

  SecStaticCodeRef static_code = nullptr;
  OSStatus st = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &static_code);
  CFRelease(url);
  if (st != errSecSuccess || !static_code) return id;

  if (verify_validity) {
    st = SecStaticCodeCheckValidity(static_code, kSecCSCheckAllArchitectures, nullptr);
    id.valid = (st == errSecSuccess);
  } else {
    id.valid = true;
  }

  CFDictionaryRef info = nullptr;
  if (SecCodeCopySigningInformation(static_code, kSecCSSigningInformation, &info) == errSecSuccess && info) {
    if (const auto* ident = static_cast<CFStringRef>(CFDictionaryGetValue(info, kSecCodeInfoIdentifier))) {
      id.bundle_id = CfStringToStdString(ident);
    }
    if (const auto* team = static_cast<CFStringRef>(CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier))) {
      id.team_id = CfStringToStdString(team);
    }
    CFRelease(info);
  }

  CFRelease(static_code);
  return id;
}

std::string ReadBundleInfoIdentifier(const std::string& app_path) {
  CFURLRef url = CFURLCreateFromFileSystemRepresentation(
      kCFAllocatorDefault,
      reinterpret_cast<const UInt8*>(app_path.data()),
      static_cast<CFIndex>(app_path.size()),
      true);
  if (!url) return {};
  CFBundleRef bundle = CFBundleCreate(kCFAllocatorDefault, url);
  CFRelease(url);
  if (!bundle) return {};
  std::string bid = CfStringToStdString(CFBundleGetIdentifier(bundle));
  CFRelease(bundle);
  return bid;
}

int RunCommandSync(const std::string& program, const std::vector<std::string>& args) {
  std::vector<char*> argv;
  argv.reserve(args.size() + 2);
  argv.push_back(const_cast<char*>(program.c_str()));
  for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
  argv.push_back(nullptr);

  pid_t pid = 0;
  if (posix_spawn(&pid, program.c_str(), nullptr, nullptr, argv.data(), environ) != 0) {
    return -1;
  }
  int status = 0;
  if (waitpid(pid, &status, 0) < 0) return -1;
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

std::optional<std::string> FindSingleAppInDir(const std::filesystem::path& dir) {
  std::optional<std::string> found;
  std::error_code ec;
  for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
    if (entry.is_directory(ec) && entry.path().extension() == ".app") {
      if (found) return std::nullopt; // Ambiguous multiple .app bundles
      found = entry.path().string();
    }
  }
  return found;
}

UpdateResult<bool> ValidateAppBundle(
    const std::string& candidate_app_path,
    const ReleaseInfo& release,
    const VerificationPolicy& policy) {
  const std::string candidate_bid = ReadBundleInfoIdentifier(candidate_app_path);
  const std::string expected_bid =
      release.asset.expected_bundle_id.value_or(CurrentAppBundleId());

  if (policy.require_matching_app_identity && !expected_bid.empty() && candidate_bid != expected_bid) {
    return Fail<bool>(UpdateErrorCode::PackageInvalid,
                      "macOS .app bundle identifier mismatch: expected '" + expected_bid + "', got '" +
                          candidate_bid + "'");
  }

  if (!policy.verify_os_code_signature) {
    return UpdateResult<bool>::Success(false);
  }

  const CodeSignIdentity candidate_sig = InspectBundleCodeSign(candidate_app_path, /*verify_validity=*/true);
  if (!candidate_sig.valid) {
    return Fail<bool>(UpdateErrorCode::CodeSignatureInvalid,
                      "macOS SecStaticCodeCheckValidity failed on candidate .app bundle");
  }

  if (policy.require_matching_app_identity) {
    if (const auto current_app = CurrentAppBundlePath()) {
      const CodeSignIdentity running_sig = InspectBundleCodeSign(*current_app, /*verify_validity=*/false);
      if (!running_sig.team_id.empty() && candidate_sig.team_id != running_sig.team_id) {
        return Fail<bool>(UpdateErrorCode::CodeSignatureInvalid,
                          "macOS candidate .app Team ID does not match the running application's Team ID");
      }
    }
  }
  return UpdateResult<bool>::Success(true);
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

// Static POSIX sh handoff script reading ALL paths and JSON payloads from environment variables.
constexpr const char* kMacOsSwapScript =
    "pid=\"$HUXERUI_UPDATER_PID\";"
    "target=\"$HUXERUI_UPDATER_TARGET\";"
    "staged=\"$HUXERUI_UPDATER_STAGED\";"
    "backup=\"$HUXERUI_UPDATER_BACKUP\";"
    "relaunch=\"$HUXERUI_UPDATER_RELAUNCH\";"
    "state=\"$HUXERUI_UPDATER_STATE_FILE\";"
    "i=0; while kill -0 \"$pid\" 2>/dev/null && [ $i -lt 300 ]; do sleep 0.2; i=$((i+1)); done;"
    "rm -rf \"$backup\";"
    "if mv \"$target\" \"$backup\"; then "
    "  if mv \"$staged\" \"$target\"; then "
    "    /usr/bin/xattr -dr com.apple.quarantine \"$target\" 2>/dev/null || true;"
    "    printf '%s' \"$HUXERUI_UPDATER_JSON_SUCCEEDED\" > \"$state\";"
    "    if [ \"$relaunch\" = \"1\" ]; then /usr/bin/open -n \"$target\"; fi;"
    "  else "
    "    if mv \"$backup\" \"$target\"; then "
    "      printf '%s' \"$HUXERUI_UPDATER_JSON_ROLLED_BACK\" > \"$state\";"
    "    else "
    "      printf '%s' \"$HUXERUI_UPDATER_JSON_ROLLBACK_FAILED\" > \"$state\";"
    "    fi;"
    "  fi;"
    "else "
    "  printf '%s' \"$HUXERUI_UPDATER_JSON_BACKUP_FAILED\" > \"$state\";"
    "fi";

Architecture DetectMacArch() noexcept {
#if defined(__aarch64__) || defined(__arm64__)
  return Architecture::Arm64;
#elif defined(__x86_64__)
  return Architecture::X64;
#else
  return Architecture::Unknown;
#endif
}

} // namespace

UpdaterCapabilities PlatformProbeCapabilities() noexcept {
  UpdaterCapabilities caps;
  caps.platform = PlatformKind::MacOS;
  caps.architecture = DetectMacArch();
  caps.supported_formats = {
      PackageFormat::MacOsDmg,
      PackageFormat::MacOsAppZip,
      PackageFormat::TarGzip,
  };
  caps.can_check = true;
  caps.can_download = true;
  caps.can_verify = true;
  caps.can_verify_os_code_sign = true;

  const auto app_path = CurrentAppBundlePath();
  if (!app_path) {
    caps.install_origin = InstallOrigin::ReadOnlyLocation;
    caps.can_install = false;
    caps.unsupported_reason = "Process is not running from a macOS .app bundle";
    return caps;
  }

  if (app_path->find("/AppTranslocation/") != std::string::npos) {
    caps.install_origin = InstallOrigin::ReadOnlyLocation;
    caps.can_install = false;
    caps.unsupported_reason = "Application is running under macOS App Translocation; move it to /Applications first";
    return caps;
  }

  std::error_code ec;
  if (std::filesystem::exists(std::filesystem::path(*app_path) / "Contents" / "_MASReceipt" / "receipt", ec)) {
    caps.install_origin = InstallOrigin::ExternallyManaged;
    caps.can_install = false;
    caps.unsupported_reason = "Application is installed from the Mac App Store";
    return caps;
  }

  const std::filesystem::path parent = std::filesystem::path(*app_path).parent_path();
  if (access(parent.c_str(), W_OK) != 0) {
    caps.install_origin = InstallOrigin::ReadOnlyLocation;
    caps.can_install = false;
    caps.requires_elevation_possible = true;
    caps.unsupported_reason = "Parent directory of the .app bundle is not writable by the current user";
    return caps;
  }

  caps.install_origin = InstallOrigin::SelfManaged;
  caps.can_restart = true;
  caps.installable_formats = {PackageFormat::MacOsDmg, PackageFormat::MacOsAppZip};
  caps.can_install = true;
  return caps;
}

std::optional<std::uint64_t> PlatformAvailableDiskSpace(const File& directory) noexcept {
  struct statvfs st{};
  if (statvfs(directory.Path().c_str(), &st) != 0) return std::nullopt;
  return static_cast<std::uint64_t>(st.f_bavail) * static_cast<std::uint64_t>(st.f_frsize);
}

bool PlatformTightenDirectoryPermissions(const File& directory) noexcept {
  return chmod(directory.Path().c_str(), 0700) == 0;
}

UpdateResult<PlatformVerificationResult> PlatformVerifyStagedPackage(
    const File& staged_file,
    const ReleaseInfo& release,
    const VerificationPolicy& policy,
    const File& staging_root) {
  if (release.asset.format == PackageFormat::MacOsDmg) {
    const File mount_dir = staging_root.Child("dmg-verify-mount");
    mount_dir.CreateDirectories();
    struct DetachGuard {
      File dir;
      bool mounted = false;
      ~DetachGuard() {
        if (mounted) {
          RunCommandSync("/usr/bin/hdiutil", {"detach", "-quiet", "-force", dir.Path()});
        }
        dir.DeleteRecursively();
      }
    } guard{mount_dir, false};

    const int rc = RunCommandSync("/usr/bin/hdiutil",
                                  {"attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint",
                                   mount_dir.Path(), staged_file.Path()});
    if (rc != 0) {
      return Fail<PlatformVerificationResult>(UpdateErrorCode::PackageInvalid,
                                              "Failed to mount macOS .dmg image for verification");
    }
    guard.mounted = true;

    const auto app_bundle = FindSingleAppInDir(mount_dir.Path());
    if (!app_bundle) {
      return Fail<PlatformVerificationResult>(UpdateErrorCode::PackageInvalid,
                                              "macOS .dmg must contain exactly one top-level .app bundle");
    }

    auto valid = ValidateAppBundle(*app_bundle, release, policy);
    if (!valid.Succeeded()) return UpdateResult<PlatformVerificationResult>::Failure(valid.Error());
    return UpdateResult<PlatformVerificationResult>::Success(
        PlatformVerificationResult{.os_signature_verified = valid.Value()});
  }

  if (release.asset.format == PackageFormat::MacOsAppZip) {
    const File extract_dir = staging_root.Child("zip-verify");
    if (extract_dir.IsDirectory()) extract_dir.DeleteRecursively();
    extract_dir.CreateDirectories();
    struct CleanGuard {
      File dir;
      ~CleanGuard() { dir.DeleteRecursively(); }
    } guard{extract_dir};

    // Use macOS native ditto to preserve symlinks, executable bits, and bundle code signature structure.
    const int rc = RunCommandSync("/usr/bin/ditto", {"-xk", staged_file.Path(), extract_dir.Path()});
    if (rc != 0) {
      return Fail<PlatformVerificationResult>(UpdateErrorCode::PackageInvalid,
                                              "Failed to extract macOS .zip update bundle via ditto");
    }
    const auto app_bundle = FindSingleAppInDir(extract_dir.Path());
    if (!app_bundle) {
      return Fail<PlatformVerificationResult>(UpdateErrorCode::PackageInvalid,
                                              "macOS .zip must contain exactly one top-level .app bundle");
    }
    auto valid = ValidateAppBundle(*app_bundle, release, policy);
    if (!valid.Succeeded()) return UpdateResult<PlatformVerificationResult>::Failure(valid.Error());
    return UpdateResult<PlatformVerificationResult>::Success(
        PlatformVerificationResult{.os_signature_verified = valid.Value()});
  }

  if (release.asset.format == PackageFormat::TarGzip) {
    const File extract_dir = staging_root.Child("tar-verify");
    if (extract_dir.IsDirectory()) extract_dir.DeleteRecursively();
    auto extracted = ExtractArchiveSafely(staged_file, extract_dir, policy.max_package_bytes);
    extract_dir.DeleteRecursively();
    if (!extracted.Succeeded()) return UpdateResult<PlatformVerificationResult>::Failure(extracted.Error());
    return UpdateResult<PlatformVerificationResult>::Success(
        PlatformVerificationResult{.os_signature_verified = false});
  }

  return Fail<PlatformVerificationResult>(UpdateErrorCode::Unsupported, "Unsupported package format on macOS");
}

UpdateResult<void> PlatformLaunchHandoff(const PlatformHandoffRequest& request) {
  const auto running_app = CurrentAppBundlePath();
  if (!running_app) {
    return Fail<void>(UpdateErrorCode::Unsupported, "Cannot apply macOS update outside a .app bundle");
  }
  const std::filesystem::path target_path(*running_app);
  const std::filesystem::path parent_dir = target_path.parent_path();
  const std::filesystem::path staged_app = parent_dir / ("." + target_path.filename().string() + ".huxerui-update.app");
  const std::filesystem::path backup_app = parent_dir / ("." + target_path.filename().string() + ".huxerui-backup.app");

  std::error_code ec;
  std::filesystem::remove_all(staged_app, ec);

  if (request.release.asset.format == PackageFormat::MacOsDmg) {
    const File mount_dir = request.staging_root.Child("dmg-install-mount");
    mount_dir.CreateDirectories();
    struct DetachGuard {
      File dir;
      bool mounted = false;
      ~DetachGuard() {
        if (mounted) RunCommandSync("/usr/bin/hdiutil", {"detach", "-quiet", "-force", dir.Path()});
        dir.DeleteRecursively();
      }
    } guard{mount_dir, false};

    if (RunCommandSync("/usr/bin/hdiutil",
                       {"attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint",
                        mount_dir.Path(), request.staged_file.Path()}) != 0) {
      return Fail<void>(UpdateErrorCode::InstallFailed, "Failed to mount macOS .dmg for installation");
    }
    guard.mounted = true;

    const auto src_app = FindSingleAppInDir(mount_dir.Path());
    if (!src_app) {
      return Fail<void>(UpdateErrorCode::PackageInvalid, "Mounted .dmg does not contain a single .app bundle");
    }
    if (RunCommandSync("/usr/bin/ditto", {*src_app, staged_app.string()}) != 0) {
      return Fail<void>(UpdateErrorCode::InstallFailed, "Failed to copy staged .app onto destination volume");
    }
  } else if (request.release.asset.format == PackageFormat::MacOsAppZip) {
    const File tmp_dir = request.staging_root.Child("zip-install");
    if (tmp_dir.IsDirectory()) tmp_dir.DeleteRecursively();
    tmp_dir.CreateDirectories();
    struct CleanGuard {
      File dir;
      ~CleanGuard() { dir.DeleteRecursively(); }
    } guard{tmp_dir};

    if (RunCommandSync("/usr/bin/ditto", {"-xk", request.staged_file.Path(), tmp_dir.Path()}) != 0) {
      return Fail<void>(UpdateErrorCode::InstallFailed, "Failed to extract macOS .zip for installation");
    }
    const auto src_app = FindSingleAppInDir(tmp_dir.Path());
    if (!src_app) {
      return Fail<void>(UpdateErrorCode::PackageInvalid, "Extracted .zip does not contain a single .app bundle");
    }
    if (RunCommandSync("/usr/bin/ditto", {*src_app, staged_app.string()}) != 0) {
      return Fail<void>(UpdateErrorCode::InstallFailed, "Failed to stage .app onto destination volume");
    }
  } else {
    return Fail<void>(UpdateErrorCode::Unsupported, "Unsupported package format for macOS bundle handoff");
  }

  const std::string from_ver = request.current_version.ToString();
  const std::string to_ver = request.release.version.ToString();

  // Build environment for detached helper (no string interpolation in shell script).
  std::vector<std::string> env_strings;
  for (char** e = environ; e && *e; ++e) env_strings.emplace_back(*e);
  env_strings.push_back("HUXERUI_UPDATER_PID=" + std::to_string(getpid()));
  env_strings.push_back("HUXERUI_UPDATER_TARGET=" + target_path.string());
  env_strings.push_back("HUXERUI_UPDATER_STAGED=" + staged_app.string());
  env_strings.push_back("HUXERUI_UPDATER_BACKUP=" + backup_app.string());
  env_strings.push_back(std::string("HUXERUI_UPDATER_RELAUNCH=") + (request.options.relaunch_after_install ? "1" : "0"));
  env_strings.push_back("HUXERUI_UPDATER_STATE_FILE=" + request.state_file.Path());
  env_strings.push_back("HUXERUI_UPDATER_JSON_SUCCEEDED=" +
                        MakeStatusJson("succeeded", from_ver, to_ver, "macOS bundle replaced", backup_app.string()));
  env_strings.push_back("HUXERUI_UPDATER_JSON_ROLLED_BACK=" +
                        MakeStatusJson("rolled_back", from_ver, to_ver,
                                       "Failed to move staged bundle; restored previous version"));
  env_strings.push_back("HUXERUI_UPDATER_JSON_ROLLBACK_FAILED=" +
                        MakeStatusJson("failed", from_ver, to_ver, "Bundle swap and rollback both failed"));
  env_strings.push_back("HUXERUI_UPDATER_JSON_BACKUP_FAILED=" +
                        MakeStatusJson("failed", from_ver, to_ver, "Failed to move running bundle to backup"));

  std::vector<char*> envp;
  envp.reserve(env_strings.size() + 1);
  for (auto& s : env_strings) envp.push_back(s.data());
  envp.push_back(nullptr);

  std::string sh = "/bin/sh";
  std::string flag = "-c";
  std::string script(kMacOsSwapScript);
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
    std::filesystem::remove_all(staged_app, ec);
    return Fail<void>(UpdateErrorCode::InstallFailed, "Failed to spawn detached macOS update helper");
  }
  return UpdateResult<void>::Success();
}

void PlatformCleanupBackup(const PersistedUpdateState& state) noexcept {
  if (state.backup_path.empty()) return;
  std::error_code ec;
  std::filesystem::remove_all(state.backup_path, ec);
}

} // namespace huxerui::desktopupdater::detail
