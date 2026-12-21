#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#if defined(HUXERUI_DESKTOPUPDATER_FORCE_UNSUPPORTED) || \
    (!defined(_WIN32) && !(defined(__linux__) && !defined(__ANDROID__)) && !(defined(__APPLE__) && !TARGET_OS_IPHONE))

#include "updater_internal.h"

namespace huxerui::desktopupdater::detail {

UpdaterCapabilities PlatformProbeCapabilities() noexcept {
  UpdaterCapabilities caps;
#if defined(__ANDROID__)
  caps.platform = PlatformKind::Android;
  caps.unsupported_reason = "Desktop auto-updating is not supported on Android (updates are delivered via app stores)";
#elif defined(__APPLE__) && TARGET_OS_IOS
  caps.platform = PlatformKind::IOS;
  caps.unsupported_reason = "Desktop auto-updating is not supported on iOS (updates are delivered via the App Store)";
#elif defined(__EMSCRIPTEN__)
  caps.platform = PlatformKind::Web;
  caps.unsupported_reason = "Desktop auto-updating is not supported on Web";
#else
  caps.platform = PlatformKind::Unknown;
  caps.unsupported_reason = "Desktop auto-updating is not supported on this platform";
#endif
  caps.architecture = Architecture::Unknown;
  caps.install_origin = InstallOrigin::UnsupportedHost;
  caps.can_check = false;
  caps.can_download = false;
  caps.can_install = false;
  caps.can_verify_os_code_sign = false;
  return caps;
}

std::optional<std::uint64_t> PlatformAvailableDiskSpace(const File&) noexcept {
  return std::nullopt;
}

bool PlatformTightenDirectoryPermissions(const File&) noexcept { return false; }

UpdateResult<PlatformVerificationResult> PlatformVerifyStagedPackage(
    const File&,
    const ReleaseInfo&,
    const VerificationPolicy&,
    const File&) {
  return Fail<PlatformVerificationResult>(UpdateErrorCode::Unsupported,
                                          "DesktopUpdater is only supported on Windows, macOS, and Linux");
}

UpdateResult<void> PlatformLaunchHandoff(const PlatformHandoffRequest&) {
  return Fail<void>(UpdateErrorCode::Unsupported,
                    "DesktopUpdater is only supported on Windows, macOS, and Linux");
}

void PlatformCleanupBackup(const PersistedUpdateState&) noexcept {}

} // namespace huxerui::desktopupdater::detail

#endif
