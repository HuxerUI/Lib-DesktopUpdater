#include <huxerui/desktopupdater.h>
#include <huxerui/huxerui.h>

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

  auto owner = UseState(std::string("HuxerUI"));
  auto repo = UseState(std::string("HuxerUI"));
  auto current_ver = UseState(std::string("0.1.0"));
  auto busy = UseState(false);
  auto status = UseState(std::string("Ready"));
  auto report_text = UseState(FormatReport(updater->LastUpdateReport()));

  return ScrollView(
      Column {
        Text("HuxerUI DesktopUpdater Preview", TextRole::Title),
        Text("Platform: " + std::string(ToString(caps.platform)) + " (" +
             std::string(ToString(caps.architecture)) + ")"),
        Text("Install Origin: " + FormatOrigin(caps.install_origin)),
        Text("Supported Formats: " + FormatSupportedFormats(caps.supported_formats)),
        Text(std::string("Capabilities: check=") + (caps.can_check ? "yes" : "no") +
             ", download=" + (caps.can_download ? "yes" : "no") +
             ", install=" + (caps.can_install ? "yes" : "no") +
             ", os_codesign=" + (caps.can_verify_os_code_sign ? "yes" : "no")),
        Text(caps.unsupported_reason.empty() ? "Self-update host status: Ready"
                                             : "Note: " + caps.unsupported_reason),
        Text("Last Update Report: " + report_text.Get()),
        Row {
          Button("Check GitHub Releases")
              .OnClick([updater, tasks, owner, repo, current_ver, busy, status] {
                busy = true;
                tasks.Launch([updater, owner, repo, current_ver, busy, status]() -> Task<void> {
                  const auto parsed_ver = SemVer::Parse(current_ver.Get());
                  if (!parsed_ver) {
                    status = "Invalid current version SemVer";
                    busy = false;
                    co_return;
                  }
                  UpdaterConfig cfg;
                  cfg.current_version = *parsed_ver;
                  cfg.source = GitHubReleasesSource{
                      .owner = owner.Get(),
                      .repo = repo.Get(),
                  };
                  // Demo check disables Ed25519 signature requirement since no release key is bundled here.
                  cfg.verification.require_ed25519_signature = false;
                  cfg.verification.require_sha256 = false;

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
                  busy = false;
                });
              })
              .With(Enabled{!busy}),
          Button("Confirm Health")
              .OnClick([updater, tasks, report_text] {
                tasks.Launch([updater, report_text]() -> Task<void> {
                  co_await updater->ConfirmUpdateHealthAsync();
                  report_text = FormatReport(updater->LastUpdateReport());
                });
              })
              .With(Enabled{!busy}),
          Button("Cleanup Staging")
              .OnClick([updater, tasks, status] {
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
