#include "updater_internal.h"

#include <pthread.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace huxerui;
using namespace huxerui::desktopupdater;
using namespace huxerui::desktopupdater::detail;
namespace fs = std::filesystem;

#define REQUIRE(expr) do { if (!(expr)) { std::cerr << __LINE__ << ": " #expr "\n"; return 2; } } while (false)

// Executed from a copy in a disposable application directory, including after restart.
int main(int argc, char** argv) {
  const fs::path base(std::getenv("PORTABLE_TEST_DIRECTORY"));
  const auto root = base / "Test app";
  const File state((base / "state.json").string());
  const auto caps = PlatformProbeCapabilities();
  const std::string mode = argc > 1 ? argv[1] : "restart";
  if (mode == "unmarked") {
    REQUIRE(!caps.can_install && !caps.portable_root);
    return 0;
  }
  REQUIRE(caps.linux_source == LinuxInstallSource::Portable && caps.can_install && caps.can_restart);
  REQUIRE(caps.portable_root && caps.portable_root->Path() == root && caps.portable_id == "org.example.test");
  REQUIRE(caps.installable_formats.size() == 2);
  if (mode == "confirm") {
    auto report = LoadPersistedState(state);
    REQUIRE(report.status == PostUpdateStatus::Succeeded);
    PlatformCleanupBackup(report);
    return 0;
  }
  if (mode == "restart") {
    const bool updated = fs::exists(root / "new");
    std::ofstream(base / "launched", std::ios::app) << (updated ? "new" : "old") << "\n";
    if (updated && std::getenv("PORTABLE_TEST_CRASH")) {
      std::ofstream(root / "startup.log") << "new data";
      return 7;
    }
    return 0;
  }
  const bool zip = fs::exists(base / "package.zip");
  PlatformHandoffRequest request{
      .staged_file = File((base / (zip ? "package.zip" : "package.tar.gz")).string()),
      .current_version = *SemVer::Parse("1.0.0"), .staging_root = File(base.string()), .state_file = state,
      .options = {.relaunch_after_install = mode != "manual", .portable_startup_timeout = std::chrono::seconds(mode == "exec" ? 0 : 4)},
      .portable_root = caps.portable_root, .portable_id = caps.portable_id};
  request.release.version = *SemVer::Parse("2.0.0");
  request.release.asset.architecture = caps.architecture;
  request.release.asset.format = zip ? PackageFormat::PortableZip : PackageFormat::TarGzip;
  if (mode == "format") request.release.asset.format = PackageFormat::TarGzip;
  const auto verified = PlatformVerifyStagedPackage(request.staged_file, request.release, {}, request.staging_root);
  if (mode == "invalid" || mode == "format") {
    REQUIRE(!verified.Succeeded() && verified.Error().code == UpdateErrorCode::PackageInvalid);
    return 0;
  }
  if (!verified.Succeeded()) std::cerr << verified.Error().message << "\n";
  REQUIRE(verified.Succeeded());
  request.verified_size = fs::file_size(request.staged_file.Path());
  request.verified_sha256 = ComputeFileSha256Sync(request.staged_file).Value();
  if (mode == "tamper") std::fstream(request.staged_file.Path(), std::ios::in | std::ios::out).put('!');
  if (mode == "helper") {
    // Fail before the child acknowledges readiness. The caller must remain usable.
    REQUIRE(!pthread_atfork(nullptr, nullptr, [] { _exit(3); }));
  }
  auto result = PlatformLaunchHandoff(request);
  REQUIRE(fs::exists(root / "obsolete") && !fs::exists(root / "new"));
  if (mode == "helper") {
    REQUIRE(!result.Succeeded() && result.Error().code == UpdateErrorCode::InstallFailed);
    REQUIRE(PlatformProbeCapabilities().can_install);
  } else if (mode == "collision" || mode == "symlink") {
    REQUIRE(!result.Succeeded() && result.Error().code == UpdateErrorCode::PackageInvalid);
  } else if (mode == "tamper" || mode == "modified") {
    REQUIRE(!result.Succeeded() && result.Error().code == UpdateErrorCode::HashMismatch);
  } else {
    if (!result.Succeeded()) std::cerr << result.Error().message << "\n";
    REQUIRE(result.Succeeded());
    auto duplicate = PlatformLaunchHandoff(request);
    REQUIRE(!duplicate.Succeeded() && duplicate.Error().code == UpdateErrorCode::Busy);
    if (mode == "late") std::ofstream(root / ".local" / "prefs") << "late write";
  }
  return 0;
}
