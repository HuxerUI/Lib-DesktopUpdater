#include <huxerui/desktopupdater.h>
#include "updater_internal.h"

#include <filesystem>
#include <iostream>

using namespace huxerui;
using namespace huxerui::desktopupdater;
using namespace huxerui::desktopupdater::detail;

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] unsupported_platform_test.cpp:" << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check(static_cast<bool>(expr), #expr, __LINE__)

} // namespace

int main() {
  const auto caps = PlatformProbeCapabilities();
  CHECK(caps.install_origin == InstallOrigin::UnsupportedHost);
  CHECK(caps.supported_formats.empty());
  CHECK(!caps.can_check);
  CHECK(!caps.can_download);
  CHECK(!caps.can_install);
  CHECK(!caps.can_restart && !caps.can_verify);
  CHECK(caps.installable_formats.empty());
  CHECK(!caps.can_verify_os_code_sign);
  CHECK(!caps.requires_elevation_possible);
  CHECK(!caps.unsupported_reason.empty());

  const File tmp(std::filesystem::temp_directory_path().string());
  CHECK(!PlatformAvailableDiskSpace(tmp).has_value());
  PlatformTightenDirectoryPermissions(tmp);

  ReleaseInfo rel;
  rel.version = *SemVer::Parse("1.0.0");
  VerificationPolicy policy;
  auto verify_res = PlatformVerifyStagedPackage(tmp, rel, policy, tmp);
  CHECK(!verify_res.Succeeded() && verify_res.Error().code == UpdateErrorCode::Unsupported);

  PlatformHandoffRequest req{
      .staged_file = tmp,
      .release = rel,
      .current_version = *SemVer::Parse("0.9.0"),
      .staging_root = tmp,
      .state_file = tmp,
  };
  auto handoff_res = PlatformLaunchHandoff(req);
  CHECK(!handoff_res.Succeeded() && handoff_res.Error().code == UpdateErrorCode::Unsupported);

  PersistedUpdateState state;
  PlatformCleanupBackup(state);

  if (g_failures > 0) {
    std::cerr << g_failures << " unsupported-host assertion(s) failed.\n";
    return 1;
  }
  std::cout << "All DesktopUpdater unsupported-host contract tests passed.\n";
  return 0;
}
