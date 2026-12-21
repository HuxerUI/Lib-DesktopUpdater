#include <huxerui/desktopupdater.h>
#include <huxerui/huxerui.h>

#include <cstdlib>
#include <memory>
#include <string>

using namespace huxerui;
using namespace huxerui::desktopupdater;

namespace {

std::string FormatOrigin(InstallOrigin origin) {
  switch (origin) {
    case InstallOrigin::SelfManaged: return "SelfManaged";
    case InstallOrigin::ExternallyManaged: return "ExternallyManaged";
    case InstallOrigin::ReadOnlyLocation: return "ReadOnlyLocation";
    case InstallOrigin::UnsupportedHost: return "UnsupportedHost";
  }
  return "Unknown";
}

std::string FormatLinuxSource(LinuxInstallSource source) {
  switch (source) {
    case LinuxInstallSource::AppImage: return "AppImage";
    case LinuxInstallSource::Deb: return "DEB";
    case LinuxInstallSource::Rpm: return "RPM";
    case LinuxInstallSource::Portable: return "Portable directory";
    case LinuxInstallSource::Flatpak: return "Flatpak";
    case LinuxInstallSource::Snap: return "Snap";
    case LinuxInstallSource::External: return "External";
    case LinuxInstallSource::Unknown: return "";
  }
  return "";
}

std::string FormatSupportedFormats(const std::vector<PackageFormat>& formats) {
  if (formats.empty()) return "None";
  std::string out;
  for (std::size_t i = 0; i < formats.size(); ++i) {
    if (i > 0) out += ", ";
    out += ToString(formats[i]);
  }
  return out;
}

std::string FormatReport(const PostUpdateReport& report) {
  switch (report.status) {
    case PostUpdateStatus::None: return "No recent update record";
    case PostUpdateStatus::Succeeded:
      return "Updated successfully" +
             (report.to_version ? " to v" + report.to_version->ToString() : "");
    case PostUpdateStatus::RolledBack:
      return "Rolled back: " + report.diagnostic;
    case PostUpdateStatus::Failed:
      return "Last update failed: " + report.diagnostic;
  }
  return "Unknown";
}

} // namespace

View App() {
  auto updater = UseService<DesktopUpdater>();
  auto tasks = UseTaskScope();
  const auto caps = updater->Capabilities();

  const char* organization = std::getenv("UPDATER_PREVIEW_OWNER");
  const char* repository = std::getenv("UPDATER_PREVIEW_REPO");
  auto owner = UseState(std::string(organization ? organization : "HuxerUI"));
  auto repo = UseState(std::string(repository ? repository : "HuxerUI"));
  auto current_ver = UseState(std::string("0.1.0"));
  const char* key_hex = std::getenv("UPDATER_PREVIEW_PUBLIC_KEY");
  const auto key = key_hex ? Ed25519PublicKey::FromHex(key_hex) : std::nullopt;
  const bool portable = key.has_value() && caps.portable_root && caps.can_install;
  auto ready = UseState(std::shared_ptr<StagedUpdate>{});
  auto busy = UseState(false);
  auto status = UseState(std::string("Ready"));
  auto report_text = UseState(FormatReport(updater->LastUpdateReport()));

  return ScrollView(
      Column {
        Text("HuxerUI DesktopUpdater Preview", TextRole::Title),
        Text("Platform: " + std::string(ToString(caps.platform)) + " (" +
             std::string(ToString(caps.architecture)) + ")"),
        Text("Install Origin: " + FormatOrigin(caps.install_origin) + " " + FormatLinuxSource(caps.linux_source)),
        Text(caps.portable_root ? "Portable application: " + caps.portable_id + " in " + caps.portable_root->Path()
                                : "No portable distribution detected"),
        Text("Package: " + caps.installed_package + " " + caps.installed_package_version),
        Text("Installable Formats: " + FormatSupportedFormats(caps.installable_formats)),
        Text("Supported Formats: " + FormatSupportedFormats(caps.supported_formats)),
        Text(std::string("Capabilities: check=") + (caps.can_check ? "yes" : "no") +
             ", download=" + (caps.can_download ? "yes" : "no") +
             ", verify=" + (caps.can_verify ? "yes" : "no") +
             ", restart=" + (caps.can_restart ? "yes" : "no") +
             ", install=" + (caps.can_install ? "yes" : "no") +
             ", os_codesign=" + (caps.can_verify_os_code_sign ? "yes" : "no")),
        Text(caps.unsupported_reason.empty() ? "Self-update host status: Ready"
                                             : "Note: " + caps.unsupported_reason),
        Text("Last Update Report: " + report_text.Get()),
        Text(portable ? "Signed portable updates can be staged here. Confirm to install and restart."
                      : "Check only. No package will be installed."),
        Row {
          Button(portable ? "Check and verify download" : "Check GitHub Releases")
              .OnClick([updater, tasks, owner, repo, current_ver, busy, status, portable, key, ready] {
                busy = true;
                ready = std::shared_ptr<StagedUpdate>{};
                tasks.Launch([updater, owner, repo, current_ver, busy, status, portable, key, ready]() -> Task<void> {
                  const auto parsed_ver = SemVer::Parse(current_ver.Get());
                  if (!parsed_ver) {
                    status = "Invalid current version SemVer";
                    busy = false;
                    co_return;
                  }
                  UpdaterConfig cfg;
                  cfg.current_version = *parsed_ver;
                  GitHubReleasesSource source{
                      .owner = owner.Get(),
                      .repo = repo.Get(),
                  };
                  if (const char* token = std::getenv("UPDATER_PREVIEW_TOKEN")) source.bearer_token = token;
                  cfg.source = std::move(source);
                  if (portable) {
                    cfg.verification.public_keys = {*key};
                  } else {
                    // The metadata-only demo never stages an unsigned release.
                    cfg.verification.require_ed25519_signature = false;
                    cfg.verification.require_sha256 = false;
                  }

                  auto configured = updater->Configure(std::move(cfg));
                  if (!configured.Succeeded()) {
                    status = "Configure error: " + configured.Error().message;
                    busy = false;
                    co_return;
                  }

                  status = "Checking GitHub Releases...";
                  auto check = co_await updater->CheckForUpdateAsync();
                  if (!check.Succeeded()) {
                    status = "Check failed: " + check.Error().message;
                    busy = false;
                    co_return;
                  }
                  if (!check.Value().update_available) {
                    status = "Up to date (no newer compatible desktop asset)";
                    busy = false;
                    co_return;
                  }
                  const auto& rel = *check.Value().release;
                  status = "Update available: v" + rel.version.ToString() + " (" +
                           std::string(ToString(rel.asset.format)) + ")";
                  if (portable) {
                    auto staged = co_await updater->DownloadAndVerifyAsync(rel);
                    if (staged.Succeeded()) {
                      ready = std::make_shared<StagedUpdate>(staged.Value());
                      status = "Verified v" + rel.version.ToString() + ". Ready for confirmation.";
                    } else {
                      status = staged.Error().message;
                    }
                  }
                  busy = false;
                });
              })
              .With(Enabled{!busy}),
          Button("Install and restart")
              .OnClick([updater, tasks, ready, busy, status] {
                auto staged = ready.Get();
                if (!staged) return;
                busy = true;
                tasks.Launch([updater, staged, busy, status]() -> Task<void> {
                  auto result = co_await updater->InstallAndRestartAsync(*staged);
                  status = result.Succeeded() ? "Update scheduled" : result.Error().message;
                  busy = false;
                });
              })
              .With(Enabled{portable && !busy && static_cast<bool>(ready.Get())}),
          Button("Confirm Health")
              .OnClick([updater, tasks, report_text] {
                tasks.Launch([updater, report_text]() -> Task<void> {
                  co_await updater->ConfirmUpdateHealthAsync();
                  report_text = FormatReport(updater->LastUpdateReport());
                });
              })
              .With(Enabled{!busy}),
          Button("Cleanup Staging")
              .OnClick([updater, tasks, status, ready] {
                ready = std::shared_ptr<StagedUpdate>{};
                tasks.Launch([updater, status]() -> Task<void> {
                  co_await updater->CleanupStagingAsync();
                  status = "Staging directory cleaned";
                });
              })
              .With(Enabled{!busy}),
        }.With(Spacing(8.0F)),
        Text("Status: " + status.Get()),
      }.With(Spacing(10.0F)).With(Padding(20.0F))
  );
}

const Application application{
    App,
    {
        .window = {
            .title = "Lib-DesktopUpdater Preview",
        },
        .application_hooks = {huxerui::desktopupdater::Install},
    },
};
