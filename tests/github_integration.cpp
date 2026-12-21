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

void Require(bool condition, std::string reason) {
  if (!condition) throw std::runtime_error(reason);
}

Task<void> Exercise() {
  auto updater = UseService<DesktopUpdater>();
  const File root(std::getenv("TEST_CACHE"));
  const auto key = Ed25519PublicKey::FromHex(std::getenv("TEST_KEY"));
  const std::string token = std::getenv("TEST_BEARER");
  auto configure = [&](std::string repo, bool auth = true) {
    UpdaterConfig config;
    GitHubReleasesSource source{.owner = "fixture", .repo = repo, .api_base_url = std::getenv("TEST_API")};
    if (auth) source.bearer_token = token;
    if (repo == "manifest") source.manifest_asset_name = "custom.json";
    if (repo == "custom") {
      source.checksums_asset_name = "custom.txt";
      source.checksums_signature_asset_name = "custom.sig";
      source.asset_filter = [](auto name, auto, auto, auto) { return name == "payload.AppImage"; };
    }
    config.source = std::move(source);
    config.verification.public_keys = {*key};
    config.staging_directory = root.Child(repo);
    config.proxy.mode = HttpProxyMode::Direct;
    Require(updater->Configure(std::move(config)).Succeeded(), "configure " + repo);
  };
  using Code = UpdateErrorCode;
  UpdaterConfig json;
  json.proxy.mode = HttpProxyMode::Direct;
  json.verification.public_keys = {*key};
  json.source = JsonManifestSource{
      .manifest_url = std::string(std::getenv("TEST_API")) + "/cookie",
      .headers = {{"Cookie", "private=1"}, {"Authorization", "Bearer " + token}}};
  Require(updater->Configure(json).Succeeded(), "JSON configuration");
  auto redirect = co_await updater->CheckForUpdateAsync();
  Require(redirect.Succeeded() && !redirect.Value().update_available, "credential stripping");
  json.verification.require_https = false;
  json.source = GitHubReleasesSource{.owner = "fixture", .repo = "test", .api_base_url = "http://localhost",
                                    .bearer_token = token};
  Require(!updater->Configure(json).Succeeded(), "cleartext token rejected");
  for (auto [repo, code] : {std::pair{"unauthorized", Code::AuthenticationFailed},
                            {"forbidden", Code::AuthenticationFailed}, {"hidden", Code::RepositoryUnavailable},
                            {"anonymous", Code::AuthenticationRequired}, {"missing", Code::ReleaseUnavailable},
                            {"limited", Code::RateLimited}, {"secondary", Code::RateLimited},
                            {"badsig", Code::SignatureInvalid}, {"conflict", Code::HashMismatch},
                            {"sidecar404", Code::AssetUnavailable}}) {
    configure(repo, std::string_view(repo) != "anonymous");
    auto result = co_await updater->CheckForUpdateAsync();
    Require(!result.Succeeded() && result.Error().code == code && result.Error().message.find(token) == std::string::npos,
            std::string(repo) + " unexpected result " + (result.Succeeded() ? "success" : result.Error().message));
  }
  for (std::string repo : {"public", "untrusted", "downgrade", "manifest", "custom", "external", "single", "cdn", "expired", "badhash",
                           "resume", "range416", "changed", "ignored", "offset"}) {
    configure(repo, repo != "public");
    auto check = co_await updater->CheckForUpdateAsync();
    Require(check.Succeeded() && check.Value().release, repo + " check " +
            (check.Succeeded() ? "no release" : check.Error().message));
    const auto& release = *check.Value().release;
    if (repo != "external") {
      Require(release.asset.github_asset && release.asset.github_asset->id == 1, "missing asset identity");
    }
    bool resumed = false;
    auto progress = [&](DownloadProgress p) { resumed |= p.resumed_from_partial; };
    auto result = co_await updater->DownloadAndVerifyAsync(release, progress);
    if (repo == "downgrade") {
      Require(!result.Succeeded() && result.Error().code == Code::Network, "HTTPS downgrade");
      continue;
    }
    if (repo == "expired" || repo == "badhash") {
      Require(!result.Succeeded() && result.Error().code ==
              (repo == "expired" ? Code::DownloadUrlExpired : Code::HashMismatch), repo + " failure expected");
      continue;
    }
    if (repo == "resume" || repo == "range416" || repo == "changed" || repo == "ignored" || repo == "offset") {
      Require(!result.Succeeded() && result.Error().code == Code::DownloadInterrupted, "expected interruption " + repo);
      result = co_await updater->DownloadAndVerifyAsync(release, progress);
      Require(resumed == (repo == "resume"), "unexpected append " + repo);
    }
    Require(result.Succeeded(), repo + " download " + (result.Succeeded() ? "" : result.Error().message));
    Require(result.Value().verified_sha256_hex == release.asset.sha256_hex, "final hash");
  }
}

Task<void> RunChecks() {
  try {
    co_await Exercise();
    passed = true;
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
  }
  UseApplication().Quit();
}

View App() {
  Lifecycle([] { UseApplicationTaskScope().Launch([] { return RunChecks(); }); });
  return Text("Updater integration test");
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
