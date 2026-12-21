// Re-export the public header under the stable DesktopUpdater module name.

module;

#include <typeinfo>
#include <huxerui/desktopupdater.h>

export module DesktopUpdater;

export import huxerui;

export namespace huxerui::desktopupdater {
    using huxerui::desktopupdater::UpdateErrorCode;
    using huxerui::desktopupdater::UpdateError;
    using huxerui::desktopupdater::UpdateResult;
    using huxerui::desktopupdater::SemVer;
    using huxerui::desktopupdater::PlatformKind;
    using huxerui::desktopupdater::Architecture;
    using huxerui::desktopupdater::PackageFormat;
    using huxerui::desktopupdater::ToString;
    using huxerui::desktopupdater::InstallOrigin;
    using huxerui::desktopupdater::LinuxInstallSource;
    using huxerui::desktopupdater::GitHubAsset;
    using huxerui::desktopupdater::InstallStatus;
    using huxerui::desktopupdater::UpdaterCapabilities;
    using huxerui::desktopupdater::JsonManifestSource;
    using huxerui::desktopupdater::GitHubReleasesSource;
    using huxerui::desktopupdater::ReleaseAsset;
    using huxerui::desktopupdater::ReleaseInfo;
    using huxerui::desktopupdater::CustomFeedSource;
    using huxerui::desktopupdater::UpdateSource;
    using huxerui::desktopupdater::Ed25519PublicKey;
    using huxerui::desktopupdater::VerificationPolicy;
    using huxerui::desktopupdater::UpdaterConfig;
    using huxerui::desktopupdater::CheckResult;
    using huxerui::desktopupdater::DownloadStage;
    using huxerui::desktopupdater::DownloadProgress;
    using huxerui::desktopupdater::DownloadOptions;
    using huxerui::desktopupdater::StagedUpdate;
    using huxerui::desktopupdater::WindowsInstallerUiMode;
    using huxerui::desktopupdater::InstallOptions;
    using huxerui::desktopupdater::PostUpdateStatus;
    using huxerui::desktopupdater::PostUpdateReport;
    using huxerui::desktopupdater::UpdaterPhase;
    using huxerui::desktopupdater::ComputeSha256Hex;
    using huxerui::desktopupdater::CanonicalSignaturePayload;
    using huxerui::desktopupdater::VerifyEd25519Signature;
    using huxerui::desktopupdater::DesktopUpdater;
    using huxerui::desktopupdater::Install;
    using huxerui::desktopupdater::MakeInstallHook;
}
