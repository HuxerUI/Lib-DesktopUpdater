#include <huxerui/desktopupdater.h>
#include <huxerui/huxerui.h>
#include <gio/gio.h>

#include <cstdlib>
#include <iostream>
#include <stdexcept>

using namespace huxerui;
using namespace huxerui::desktopupdater;

namespace {

bool passed = false;

void Require(bool ok, const char* reason) {
  if (!ok) throw std::runtime_error(reason);
}

Task<void> Exercise() {
  auto updater = UseService<DesktopUpdater>();
  const auto caps = updater->Capabilities();
  Require(caps.can_install && caps.portable_root && caps.portable_id == "org.example.fixture", "portable root");
  auto root = *caps.portable_root;
  const bool restarted = root.Child("updated").Exists();
  UpdaterConfig cfg;
  cfg.current_version = *SemVer::Parse(restarted ? "2.0.0" : "1.0.0");
  cfg.preferred_format = PackageFormat::PortableZip;
  cfg.source = GitHubReleasesSource{.owner = "fixture", .repo = "portable", .api_base_url = std::getenv("TEST_API"),
                                    .bearer_token = std::getenv("TEST_BEARER")};
  cfg.verification.public_keys = {*Ed25519PublicKey::FromHex(std::getenv("TEST_KEY"))};
  cfg.proxy.mode = HttpProxyMode::Direct;
  cfg.staging_directory = root.Child("cache");
  Require(!updater->Configure(cfg).Succeeded(), "nested cache accepted");
  cfg.staging_directory = File(std::getenv("TEST_CACHE"));
  Require(updater->Configure(cfg).Succeeded(), "configuration");
  const auto report = updater->LastUpdateReport();
  if (restarted) {
    Require(report.status == PostUpdateStatus::Succeeded && report.to_version == cfg.current_version, "report");
    Require(root.Child("settings").ReadString().Value() == "saved", "missing user settings");
    co_await updater->ConfirmUpdateHealthAsync();
    Require(updater->LastUpdateReport().status == PostUpdateStatus::None, "health confirmation");
    passed = root.Child("healthy").WriteString("ok");
    UseApplication().Quit();
    co_return;
  }
  Require(report.status == PostUpdateStatus::None, "unexpected previous update");
  auto check = co_await updater->CheckForUpdateAsync();
  Require(check.Succeeded() && check.Value().release, "release");
  auto staged = co_await updater->DownloadAndVerifyAsync(*check.Value().release);
  if (!staged.Succeeded()) throw std::runtime_error(staged.Error().message);
  InstallOptions options;
  options.before_quit = [root]() -> Task<bool> { co_return root.Child("settings").WriteString("saved"); };
  options.after_install = [](const UpdateResult<InstallStatus>& result) {
    passed = result.Succeeded() && result.Value() == InstallStatus::HandoffStarted;
  };
  auto handoff = co_await updater->InstallAndRestartAsync(staged.Value(), options);
  if (!handoff.Succeeded()) throw std::runtime_error(handoff.Error().message);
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
  return Text("Portable lifecycle test");
}

const Application application{App, {.application_hooks = {huxerui::desktopupdater::Install}}};

} // namespace

int main() {
  auto* database = g_tls_file_database_new(std::getenv("TEST_CA"), nullptr);
  if (!database) return 2;
  g_tls_backend_set_default_database(g_tls_backend_get_default(), database);
  g_object_unref(database);
  return RunApplication() == 0 && passed ? 0 : 1;
}
