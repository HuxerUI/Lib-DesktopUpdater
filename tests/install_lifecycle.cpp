#include "updater_internal.h"

#include <huxerui/huxerui.h>
#include <gio/gio.h>

#include <cstdlib>
#include <iostream>
#include <stdexcept>

using namespace huxerui;
using namespace huxerui::desktopupdater;

namespace {

using Code = UpdateErrorCode;
bool passed = false;
int attempts = 0;

void Require(bool ok, const char* reason) {
  if (!ok) throw std::runtime_error(reason);
}

Task<void> Exercise() {
  auto updater = UseService<DesktopUpdater>();
  UpdaterConfig cfg;
  cfg.preferred_format = PackageFormat::LinuxDeb;
  cfg.source = GitHubReleasesSource{.owner = "fixture", .repo = "session", .api_base_url = std::getenv("TEST_API"),
                                    .bearer_token = std::getenv("TEST_BEARER")};
  cfg.verification.public_keys = {*Ed25519PublicKey::FromHex(std::getenv("TEST_KEY"))};
  cfg.staging_directory = File(std::getenv("TEST_CACHE"));
  cfg.proxy.mode = HttpProxyMode::Direct;
  Require(updater->Configure(cfg).Succeeded(), "configure");
  auto check = co_await updater->CheckForUpdateAsync();
  Require(check.Succeeded() && check.Value().release, "check");
  auto staged = co_await updater->DownloadAndVerifyAsync(*check.Value().release);
  Require(staged.Succeeded(), "stage");

  auto modified = staged.Value();
  modified.release.asset.sha256_hex[0] ^= 1;
  auto forged = co_await updater->InstallAndRestartAsync(modified);
  Require(!forged.Succeeded() && forged.Error().code == Code::InvalidState, "modified release rejected");
  Require(updater->Configure(cfg).Succeeded(), "reconfigure");
  auto expired = co_await updater->InstallAndRestartAsync(staged.Value());
  Require(!expired.Succeeded() && expired.Error().code == Code::InvalidState, "old handle rejected");
  staged = co_await updater->DownloadAndVerifyAsync(*check.Value().release);
  Require(staged.Succeeded(), "restage");
  InstallOptions options;
  bool prepared = false;
  bool confirmed = false;
  bool restored = false;
  std::optional<InstallStatus> status;
  options.before_install = [&]() -> Task<bool> {
    prepared = true;
    co_return confirmed;
  };
  options.after_install = [&](const UpdateResult<InstallStatus>& result) {
    Require(prepared, "completion without preparation");
    prepared = false;
    if (result.Succeeded()) status = result.Value();
    else restored = true;
  };
  for (auto expected : {Code::Cancelled, Code::Cancelled, Code::AuthorizationUnavailable, Code::AuthorizationFailed,
                        Code::PackageManagerBusy, Code::DependenciesMissing, Code::InstallFailed}) {
    restored = false;
    auto result = co_await updater->InstallAndRestartAsync(staged.Value(), options);
    Require(!result.Succeeded() && result.Error().code == expected && restored && !prepared, "recoverable failure");
    if (!confirmed) Require(attempts == 0, "unconfirmed handoff");
    confirmed = true;
  }
  options.quit_application = false;
  auto installed = co_await updater->InstallAndRestartAsync(staged.Value(), options);
  Require(installed.Succeeded() && status == InstallStatus::RestartRequired &&
          updater->Phase() == UpdaterPhase::RestartRequired && !staged.Value().staged_file.Exists() &&
          updater->LastUpdateReport().status == PostUpdateStatus::Succeeded, "manual restart");
  auto fresh = co_await updater->DownloadAndVerifyAsync(*check.Value().release);
  Require(fresh.Succeeded(), "second stage");
  options.quit_application = true;
  options.after_install = [&](const UpdateResult<InstallStatus>& result) {
    passed = result.Succeeded() && result.Value() == InstallStatus::Installed && attempts == 8 &&
             updater->Phase() == UpdaterPhase::Installed;
  };
  auto final = co_await updater->InstallAndRestartAsync(fresh.Value(), options);
  Require(final.Succeeded(), "automatic restart");
}

Task<void> RunChecks() {
  try {
    co_await Exercise();
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    UseApplication().Quit();
  }
}

View App() {
  Lifecycle([] { UseApplicationTaskScope().Launch([] { return RunChecks(); }); });
  return Text("Install lifecycle test");
}

const Application application{App, {.application_hooks = {huxerui::desktopupdater::Install}}};

} // namespace

// This executable supplies a deterministic platform backend. Native commands are tested separately.
namespace huxerui::desktopupdater::detail {

UpdaterCapabilities PlatformProbeCapabilities() noexcept {
  return {.platform = PlatformKind::Linux,
          .architecture = *ParseArchitecture(std::getenv("TEST_ARCH")),
          .install_origin = InstallOrigin::ExternallyManaged,
          .supported_formats = {PackageFormat::LinuxDeb},
          .can_check = true, .can_download = true, .can_install = true, .can_verify = true, .can_restart = true,
          .installable_formats = {PackageFormat::LinuxDeb}};
}

bool PlatformTightenDirectoryPermissions(const File&) noexcept { return true; }

std::optional<std::uint64_t> PlatformAvailableDiskSpace(const File&) noexcept { return std::nullopt; }

void PlatformCleanupBackup(const PersistedUpdateState&) noexcept {}

UpdateResult<PlatformVerificationResult> PlatformVerifyStagedPackage(
    const File&, const ReleaseInfo&, const VerificationPolicy&, const File&) {
  return UpdateResult<PlatformVerificationResult>::Success(PlatformVerificationResult{});
}

UpdateResult<void> PlatformLaunchHandoff(const PlatformHandoffRequest& request) {
  constexpr Code failures[]{Code::Cancelled, Code::AuthorizationUnavailable, Code::AuthorizationFailed,
                            Code::PackageManagerBusy, Code::DependenciesMissing, Code::InstallFailed};
  if (++attempts <= 6) return Fail<void>(failures[attempts - 1], "Simulated transaction failure");
  *request.restart_scheduled = request.options.quit_application && request.options.relaunch_after_install;
  return UpdateResult<void>::Success();
}

} // namespace huxerui::desktopupdater::detail

int main() {
  auto* database = g_tls_file_database_new(std::getenv("TEST_CA"), nullptr);
  if (!database) return 2;
  g_tls_backend_set_default_database(g_tls_backend_get_default(), database);
  g_object_unref(database);
  return RunApplication() == 0 && passed ? 0 : 1;
}
