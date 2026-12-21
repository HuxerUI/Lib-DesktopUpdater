#pragma once

/// @file
/// @brief Desktop auto-updater service, manifest adapters, and cryptographic verification for HuxerUI.
///
/// Include <huxerui/desktopupdater.h> and link HuxerUI::DesktopUpdater. Register desktopupdater::Install or
/// desktopupdater::MakeInstallHook in AppOptions::application_hooks, then acquire DesktopUpdater with
/// UseService<DesktopUpdater>(). The DesktopUpdater C++ module exports the same API.
///
/// Create and await Tasks on the application's thread from an event handler or committed Lifecycle setup.
/// Progress callbacks run on the application's thread and may update HuxerUI State directly.
/// Windows, macOS, and Linux support desktop self-updating for HuxerUI's native desktop packages and supported
/// archives. Android, iOS, and Web report unavailable capabilities and return UpdateErrorCode::Unsupported.

#include <array>
#include <chrono>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <huxerui/app.h>
#include <huxerui/data.h>
#include <huxerui/file.h>
#include <huxerui/http.h>
#include <huxerui/task.h>

namespace huxerui::desktopupdater {

namespace detail {
class UpdaterService;
} // namespace detail

/// @brief Portable failure categories for desktop auto-update operations.
///
/// Task cancellation suppresses result delivery following the SDK TaskScope contract and is not represented here.
enum class UpdateErrorCode {
  /// The host platform (such as Android, iOS, or Web) or install origin (such as MSIX, Mac App Store,
  /// Flatpak, or Snap) does not support self-updating.
  Unsupported,
  /// A caller-supplied configuration, URL, public key, version, or option violates API requirements.
  InvalidArgument,
  /// DesktopUpdater has not been configured yet, or the supplied StagedUpdate handle is expired or missing.
  InvalidState,
  /// Another check, download, or install operation is already in flight on this service instance.
  Busy,
  /// An HTTP transport, DNS, TLS, redirect-downgrade, or stream read failure occurred.
  Network,
  /// The update server returned a non-2xx HTTP status code. Inspect UpdateError::http_status for the code.
  HttpStatus,
  /// A manifest fetch or package download exceeded its configured timeout.
  Timeout,
  /// The update manifest or GitHub Releases payload is malformed, uses an unsupported schema, or exceeds size limits.
  ManifestInvalid,
  /// The release contains no asset matching the host desktop platform, architecture, and supported formats.
  NoCompatibleAsset,
  /// The candidate version is not newer than the current version and VerificationPolicy::allow_downgrade is false.
  DowngradeRejected,
  /// The downloaded or staged file did not match its expected SHA-256 digest.
  HashMismatch,
  /// The Ed25519 signature is missing, malformed, or did not verify against any pinned public key.
  SignatureInvalid,
  /// Native OS code signature verification (Windows Authenticode or macOS CodeSign/Team ID) failed.
  CodeSignatureInvalid,
  /// The install location is not writable, administrator elevation was denied, or macOS App Translocation is active.
  PermissionDenied,
  /// The staging or target volume does not have enough available disk space for the update.
  InsufficientSpace,
  /// The downloaded installer, disk image, AppImage, or archive has invalid, ambiguous, or unsafe contents.
  PackageInvalid,
  /// Launching the platform installer or arming the detached replacement helper failed.
  InstallFailed,
  /// Applying the update failed and restoring the previous version backup also failed.
  RollbackFailed,
  /// A local filesystem or stream I/O operation failed.
  Io,
  /// Installation was declined by the user or the application.
  Cancelled,
  /// Polkit denied the requested operation.
  AuthorizationFailed,
  /// pkexec or a desktop authorization agent is unavailable.
  AuthorizationUnavailable,
  /// Another transaction holds the system package database lock.
  PackageManagerBusy,
  /// The package manager reported unsatisfied dependencies.
  DependenciesMissing,
  /// The requested GitHub resource may require a token.
  AuthenticationRequired,
  /// The server rejected the token or denied access.
  AuthenticationFailed,
  /// GitHub hid the repository or it does not exist.
  RepositoryUnavailable,
  /// The repository is visible but the requested release is missing or hidden.
  ReleaseUnavailable,
  /// A GitHub release asset is missing or hidden.
  AssetUnavailable,
  /// The API reported a rate limit.
  RateLimited,
  /// A redirected asset URL remained unavailable after renewal.
  DownloadUrlExpired,
  /// The transfer was incomplete or its response range was inconsistent.
  DownloadInterrupted,
};

/// @brief An updater failure with a portable category and optional underlying SDK diagnostics.
struct UpdateError {
  /// Portable category suitable for application error handling.
  UpdateErrorCode code = UpdateErrorCode::Io;
  /// Human-readable English diagnostic text; do not parse it as a stable machine identifier.
  std::string message;
  /// HTTP response status code for server errors.
  std::optional<int> http_status;
  /// Underlying SDK filesystem or stream error when available.
  std::optional<IoError> io_error;
  /// Underlying SDK HTTP transport error when available.
  std::optional<HttpError> http_error;

  bool operator==(const UpdateError&) const = default;
};

/// @brief Owned outcome of an updater operation using the shared HuxerUI Result contract.
///
/// Check Succeeded() before calling Value() or Error(); accessing the unavailable branch throws std::logic_error.
/// @tparam T Owned success payload type, or void when success carries no value.
template <class T> using UpdateResult = huxerui::Result<T, UpdateError>;

/// @brief Semantic Version 2.0.0 value with strict precedence comparison.
///
/// Prerelease versions sort before their corresponding normal release. Build metadata is preserved in ToString()
/// and ignored in precedence comparisons per SemVer 2.0.0.
/// @code{.cpp}
/// using huxerui::desktopupdater::SemVer;
/// const auto current = SemVer::Parse("1.2.0");
/// const auto candidate = SemVer::Parse("v1.3.0-beta.1");
/// const bool newer = current && candidate && (*candidate > *current);
/// @endcode
struct SemVer {
  /// Major version number.
  std::uint32_t major = 0;
  /// Minor version number.
  std::uint32_t minor = 0;
  /// Patch version number.
  std::uint32_t patch = 0;
  /// Dot-separated prerelease identifiers (for example {"beta", "1"}). Empty for stable releases.
  std::vector<std::string> prerelease;
  /// Optional build metadata following '+'. Ignored during precedence comparisons.
  std::string build_metadata;

  /// @brief Parses a SemVer 2.0.0 string without throwing.
  /// @param text Input text such as "1.4.2" or "v1.4.2-beta.1+build.9".
  /// @param allow_v_prefix When true, strips a single leading 'v' or 'V' commonly used in Git tags.
  /// @return The parsed SemVer on valid input, or std::nullopt if syntax or numeric rules are violated.
  static std::optional<SemVer> Parse(std::string_view text, bool allow_v_prefix = true);

  /// @brief Reports whether this version carries prerelease identifiers.
  /// @return True when prerelease is nonempty; false for a normal release.
  bool IsPrerelease() const noexcept {
    return !prerelease.empty();
  }

  /// @brief Formats the version in canonical SemVer 2.0.0 form without a leading 'v'.
  /// @return Formatted version string including any prerelease identifiers and build metadata.
  std::string ToString() const;

  std::strong_ordering operator<=>(const SemVer& other) const noexcept;
  bool operator==(const SemVer& other) const noexcept;
};

/// @brief Operating system family identified by host probing or declared in an update manifest.
enum class PlatformKind { Windows, MacOS, Linux, Android, IOS, Web, Unknown };

/// @brief Target CPU architecture identified by host probing or declared in an update manifest.
enum class Architecture { X64, Arm64, X86, Unknown };

/// @brief Update artifact packaging formats handled by DesktopUpdater.
enum class PackageFormat {
  /// Windows WiX Burn Setup executable (.exe), the default output of `huxerui package windows`.
  WindowsSetupExe,
  /// macOS disk image (.dmg) containing a single top-level .app bundle, the default output of `huxerui package macos`.
  MacOsDmg,
  /// Linux AppImage (.AppImage), the default output of `huxerui package linux`.
  LinuxAppImage,
  /// macOS ZIP archive (.zip) containing a single top-level .app bundle.
  MacOsAppZip,
  /// Portable ZIP archive (.zip) safely extracted via HuxerUI::Archive.
  PortableZip,
  /// Compressed TAR.GZ archive (.tar.gz or .tgz) safely extracted via HuxerUI::Archive.
  TarGzip,
  /// Debian binary package upgraded by dpkg.
  LinuxDeb,
  /// RPM binary package upgraded by rpm.
  LinuxRpm,
};

/// @brief Converts a PlatformKind to its canonical lowercase manifest identifier.
/// @param platform Platform enumerator to format.
/// @return Borrowed lowercase ASCII name such as "windows", "macos", "linux", or "unknown".
std::string_view ToString(PlatformKind platform) noexcept;

/// @brief Converts an Architecture to its canonical lowercase manifest identifier.
/// @param architecture Architecture enumerator to format.
/// @return Borrowed lowercase ASCII name such as "x64", "arm64", "x86", or "unknown".
std::string_view ToString(Architecture architecture) noexcept;

/// @brief Converts a PackageFormat to its canonical lowercase manifest identifier.
/// @param format Package format enumerator to format.
/// @return Borrowed lowercase ASCII name such as "windows_setup_exe", "macos_dmg", or "linux_appimage".
std::string_view ToString(PackageFormat format) noexcept;

/// @brief How the currently running application installation is managed on this host.
enum class InstallOrigin {
  /// Self-managed desktop installation eligible for installer handoff or atomic in-place replacement.
  SelfManaged,
  /// Managed externally by an OS store or package manager (MSIX, Mac App Store, Flatpak, or Snap).
  ExternallyManaged,
  /// Running from a read-only location or under macOS App Translocation.
  ReadOnlyLocation,
  /// Running on an unsupported non-desktop host (Android, iOS, or Web).
  UnsupportedHost,
};

/// Linux installation evidence, independent of write permissions or authorization availability.
enum class LinuxInstallSource { Unknown, AppImage, Deb, Rpm, Portable, Flatpak, Snap, External };

/// @brief Snapshot of runtime capabilities and host environment detected for the running application.
///
/// Obtain via DesktopUpdater::Capabilities(). Modifying a returned copy does not alter library behavior.
struct UpdaterCapabilities {
  /// Detected host operating system family.
  PlatformKind platform = PlatformKind::Unknown;
  /// Detected host CPU architecture.
  Architecture architecture = Architecture::Unknown;
  /// Detected installation management model for the running binary.
  InstallOrigin install_origin = InstallOrigin::UnsupportedHost;
  /// Artifact formats accepted by this desktop host in preference order.
  std::vector<PackageFormat> supported_formats;
  /// Whether CheckForUpdateAsync() is supported on this host.
  bool can_check = false;
  /// Whether DownloadAndVerifyAsync() is supported on this host.
  bool can_download = false;
  /// Whether InstallAndRestartAsync() can apply updates on this host.
  bool can_install = false;
  /// Whether OS-native code signature verification is available on this host.
  bool can_verify_os_code_sign = false;
  /// Whether applying an update may require administrator elevation such as Windows UAC.
  bool requires_elevation_possible = false;
  /// Human-readable explanation when self-updating or installation is unavailable; empty when fully supported.
  std::string unsupported_reason;
  /// Whether download verification is implemented.
  bool can_verify = false;
  /// Whether the platform can schedule an application relaunch.
  bool can_restart = false;
  /// Subset of supported_formats with installation support for this running application.
  std::vector<PackageFormat> installable_formats;
  /// Linux-specific installation type, Unknown elsewhere.
  LinuxInstallSource linux_source = LinuxInstallSource::Unknown;
  /// System package owning the running executable, when positively identified.
  std::string installed_package;
  /// Installed native version, including package revision and epoch where applicable.
  std::string installed_package_version;
  /// Machine-readable reason for unavailable installation.
  std::optional<UpdateErrorCode> install_error;
  /// Validated Linux portable installation root. Unmarked directories remain download-only.
  std::optional<File> portable_root;
  /// Application identity declared by the local portable distribution.
  std::string portable_id;

  bool operator==(const UpdaterCapabilities&) const = default;
};

/// @brief Feed source pointing at a canonical HuxerUI JSON update manifest.
struct JsonManifestSource {
  /// Absolute HTTPS URL of the manifest document. Plain HTTP is rejected unless VerificationPolicy::require_https is false.
  std::string manifest_url;
  /// Optional extra HTTP headers sent with the manifest request. Credentials are stripped across cross-origin redirects.
  std::vector<HttpHeader> headers;
};

/// @brief Feed source adapting GitHub Releases for desktop auto-updates.
///
/// When a GitHub Release includes an asset named manifest_asset_name, DesktopUpdater fetches and parses that
/// canonical HuxerUI JSON manifest. Otherwise it matches platform assets directly and inspects optional sidecar
/// checksum and signature assets.
struct GitHubReleasesSource {
  /// GitHub repository owner or organization name. Must be nonempty.
  std::string owner;
  /// GitHub repository name. Must be nonempty.
  std::string repo;
  /// GitHub REST API base URL; override for GitHub Enterprise Server deployments.
  std::string api_base_url = "https://api.github.com";
  /// Optional personal access or fine-grained token for private repositories or higher rate limits.
  std::optional<std::string> bearer_token;
  /// Optional canonical manifest asset name checked first in each release (defaults to "update-manifest.json").
  std::optional<std::string> manifest_asset_name = "update-manifest.json";
  /// Optional sidecar checksum asset name used in fallback mode (standard sha256sum format).
  std::optional<std::string> checksums_asset_name = "SHA256SUMS";
  /// Optional sidecar signature file name associated with checksums_asset_name.
  std::optional<std::string> checksums_signature_asset_name = "SHA256SUMS.sig";
  /// Optional predicate overriding default asset filename matching in fallback mode.
  std::function<bool(std::string_view asset_name, PlatformKind, Architecture, PackageFormat)> asset_filter;
};

/// Stable release asset identity from GitHub metadata. Contains no credentials or redirect URLs.
struct GitHubAsset {
  /// Numeric GitHub asset identifier.
  std::uint64_t id = 0;
  /// API endpoint derived from the configured repository and id.
  std::string api_url;
  /// Original filename.
  std::string name;
  /// GitHub-reported size, independent of the signed manifest size.
  std::optional<std::uint64_t> size;
  /// GitHub-reported digest including algorithm prefix, when present.
  std::string digest;

  bool operator==(const GitHubAsset&) const = default;
};

/// @brief Metadata describing one downloadable update artifact matched to a desktop target.
struct ReleaseAsset {
  /// Target desktop operating system.
  PlatformKind platform = PlatformKind::Unknown;
  /// Target CPU architecture.
  Architecture architecture = Architecture::Unknown;
  /// Packaging format of the downloadable artifact.
  PackageFormat format = PackageFormat::WindowsSetupExe;
  /// Absolute download URL validated against VerificationPolicy before transfer.
  std::string url;
  /// Expected artifact byte size when declared by the feed.
  std::optional<std::uint64_t> size_bytes;
  /// 64-character lowercase hex SHA-256 digest of the artifact.
  std::string sha256_hex;
  /// Base64-encoded 64-byte Ed25519 signature over CanonicalSignaturePayload(version, asset).
  std::optional<std::string> ed25519_sig;
  /// Optional key identifier hinting which pinned Ed25519PublicKey signed this asset.
  std::optional<std::string> key_id;
  /// Optional macOS CFBundleIdentifier override; defaults to the running application's bundle identifier.
  std::optional<std::string> expected_bundle_id;
  /// Populated for assets resolved through GitHub Releases.
  std::optional<GitHubAsset> github_asset;

  bool operator==(const ReleaseAsset&) const = default;
};

/// @brief Parsed release metadata and matched desktop artifact produced by CheckForUpdateAsync().
struct ReleaseInfo {
  /// Semantic version of the candidate release.
  SemVer version;
  /// Release channel name (for example "stable" or "beta").
  std::string channel = "stable";
  /// Optional ISO-8601 UTC publication timestamp reported by the feed.
  std::optional<std::string> published_at;
  /// Human-readable release notes (plain text or Markdown).
  std::string release_notes;
  /// Optional web page URL for full release notes.
  std::optional<std::string> release_notes_url;
  /// True when the release is mandatory or when current_version is below minimum_supported_version.
  bool mandatory = false;
  /// Optional version floor below which updates are automatically marked mandatory.
  std::optional<SemVer> minimum_supported_version;
  /// Matched artifact selected for the running desktop platform and architecture.
  ReleaseAsset asset;

  bool operator==(const ReleaseInfo&) const = default;
};

/// @brief Custom feed source whose raw HTTP response body is parsed by application-supplied code.
struct CustomFeedSource {
  /// Absolute URL fetched through HuxerUI's HttpClient with VerificationPolicy checks applied.
  std::string url;
  /// Optional extra HTTP request headers.
  std::vector<HttpHeader> headers;
  /// Callback translating response bytes into an optional ReleaseInfo (std::nullopt means no release).
  /// Must be nonempty when passed to Configure().
  std::function<UpdateResult<std::optional<ReleaseInfo>>(const Bytes& body, const UpdaterCapabilities& env)> parser;
};

/// @brief Supported update feed source declarations.
using UpdateSource = std::variant<JsonManifestSource, GitHubReleasesSource, CustomFeedSource>;

/// @brief 32-byte RFC 8032 Ed25519 public key used to verify release signatures.
struct Ed25519PublicKey {
  /// Optional label matched against ReleaseAsset::key_id when selecting a key during rotation.
  std::string key_id;
  /// Raw 32-byte Ed25519 public key bytes.
  std::array<std::byte, 32> bytes{};

  /// @brief Decodes a Base64-encoded 32-byte Ed25519 public key without throwing.
  /// @param base64 Standard Base64 text encoding exactly 32 bytes.
  /// @param key_id Optional key identifier stored on the returned key.
  /// @return The decoded key on success, or std::nullopt if the input is malformed or has the wrong length.
  static std::optional<Ed25519PublicKey> FromBase64(std::string_view base64, std::string key_id = {});

  /// @brief Decodes a 64-character hexadecimal Ed25519 public key without throwing.
  /// @param hex 64 ASCII hex characters encoding 32 bytes (case-insensitive).
  /// @param key_id Optional key identifier stored on the returned key.
  /// @return The decoded key on success, or std::nullopt if the input is malformed or has the wrong length.
  static std::optional<Ed25519PublicKey> FromHex(std::string_view hex, std::string key_id = {});

  bool operator==(const Ed25519PublicKey&) const = default;
};

/// @brief Transport, cryptographic, and package-integrity boundaries enforced across all updater stages.
///
/// Defaults favor production safety: HTTPS is required, SHA-256 and Ed25519 verification are enabled,
/// OS-native code signing is checked, and version downgrades are rejected. Supply multiple entries in
/// public_keys to rotate signing keys without breaking existing installations.
struct VerificationPolicy {
  /// Require HTTPS URLs and reject HTTPS-to-HTTP protocol downgrade redirects.
  bool require_https = true;
  /// Optional hostname allowlist (case-insensitive) enforced on every request and redirect hop; empty permits any host.
  std::vector<std::string> allowed_hosts;
  /// Require a valid 64-character SHA-256 digest and verify downloaded bytes against it.
  bool require_sha256 = true;
  /// Require a valid Ed25519 signature verified by one of public_keys. Defaults to true.
  bool require_ed25519_signature = true;
  /// Pinned Ed25519 public keys trusted to sign release assets. Must be nonempty when require_ed25519_signature is true.
  std::vector<Ed25519PublicKey> public_keys;
  /// Verify OS-native code signatures where available (Windows Authenticode and macOS SecStaticCode).
  bool verify_os_code_signature = true;
  /// On macOS, require the candidate .app bundle identifier and Team ID to match the running application.
  bool require_matching_app_identity = true;
  /// Optional Windows Authenticode signer certificate SHA-256 thumbprint pinning (64 hex characters).
  std::optional<std::string> windows_expected_cert_sha256;
  /// Reject candidate versions less than or equal to current_version unless set to true.
  bool allow_downgrade = false;
  /// Maximum accepted manifest or API payload size in bytes. Defaults to 2 MiB.
  std::uint64_t max_manifest_bytes = 2ull << 20;
  /// Maximum accepted package download and extraction size in bytes. Defaults to 1 GiB.
  std::uint64_t max_package_bytes = 1024ull << 20;
};

/// @brief Complete runtime configuration for DesktopUpdater.
struct UpdaterConfig {
  /// Semantic version of the currently running application.
  SemVer current_version;
  /// Release channel filter matched against canonical JSON manifests (for example "stable" or "beta").
  std::string channel = "stable";
  /// Whether prerelease versions may be offered by CheckForUpdateAsync().
  bool allow_prerelease = false;
  /// Update feed source queried for available releases.
  UpdateSource source;
  /// Transport, signature, and package verification rules.
  VerificationPolicy verification;
  /// Optional staging directory override; defaults to AppDirectories::cache_directory / "huxerui-updater".
  std::optional<File> staging_directory;
  /// Optional HTTP proxy routing applied to manifest and download requests.
  HttpProxy proxy{};
  /// Positive deadline for manifest and API metadata requests. Defaults to 30 seconds.
  std::chrono::milliseconds request_timeout = std::chrono::seconds{30};
  /// Positive maximum idle interval between response chunks during package download. Defaults to 60 seconds.
  std::chrono::milliseconds download_idle_timeout = std::chrono::seconds{60};
  /// Restrict feed selection to one supported format. Cannot override installation ownership.
  std::optional<PackageFormat> preferred_format;
};

/// @brief Outcome of CheckForUpdateAsync().
struct CheckResult {
  /// True when a compatible candidate release passed version and policy validation.
  bool update_available = false;
  /// Release metadata populated when update_available is true; empty otherwise.
  std::optional<ReleaseInfo> release;

  bool operator==(const CheckResult&) const = default;
};

/// @brief Sub-stages reported through DownloadProgress during DownloadAndVerifyAsync().
enum class DownloadStage {
  /// Establishing the HTTP connection and following safe redirects.
  Connecting,
  /// Streaming response bytes into the staging file.
  Downloading,
  /// Computing and comparing the SHA-256 digest of the downloaded file.
  VerifyingHash,
  /// Verifying the Ed25519 release signature.
  VerifyingSignature,
  /// Running platform code-signature and package structure validation.
  VerifyingPackage,
  /// All checks succeeded and the staged update is ready for handoff.
  Ready,
};

/// @brief Monotonic download and verification progress snapshot delivered on the application thread.
struct DownloadProgress {
  /// Current download or verification sub-stage.
  DownloadStage stage = DownloadStage::Connecting;
  /// Total bytes written to staging so far, including any bytes resumed from a partial file.
  std::uint64_t downloaded_bytes = 0;
  /// Expected total package byte count when known from the manifest or HTTP headers.
  std::optional<std::uint64_t> total_bytes;
  /// Average transfer rate in bytes per second for the current download session.
  double bytes_per_second = 0.0;
  /// True when the transfer resumed from an existing partial download via HTTP 206 Partial Content.
  bool resumed_from_partial = false;

  bool operator==(const DownloadProgress&) const = default;
};

/// @brief Options controlling package download behavior in DownloadAndVerifyAsync().
struct DownloadOptions {
  /// Attempt HTTP Range/If-Range resume when a matching partial download exists in staging.
  bool allow_resume = true;
};

/// @brief Verified local update package handle returned by DownloadAndVerifyAsync().
///
/// Pass the returned value to InstallAndRestartAsync() on the same DesktopUpdater instance.
struct StagedUpdate {
  /// Verified release metadata corresponding to staged_file.
  ReleaseInfo release;
  /// Local path to the verified staged installer, disk image, AppImage, or archive.
  File staged_file;
  /// Computed 64-character lowercase hex SHA-256 digest of staged_file.
  std::string verified_sha256_hex;
  /// True when OS-native code signature verification ran and succeeded.
  bool os_signature_verified = false;
  /// Service-assigned staging token used to validate ownership before installation handoff.
  std::uint64_t staging_token = 0;
};

/// @brief Whitelisted Windows WiX Burn Setup UI modes.
///
/// Arbitrary command-line arguments from remote manifests are never accepted or executed.
enum class WindowsInstallerUiMode {
  /// Show the interactive WiX Burn installer UI.
  Interactive,
  /// Show unattended progress UI without user prompts (`/passive /norestart`).
  Passive,
  /// Run silently without installer UI (`/quiet /norestart`).
  Quiet,
};

/// Successful outcome delivered to InstallOptions::after_install.
enum class InstallStatus {
  /// A detached installer or swap helper has been launched.
  HandoffStarted,
  /// The package manager completed successfully and relaunch is scheduled.
  Installed,
  /// The package manager completed successfully. Restart manually to use the new version.
  RestartRequired,
};

/// @brief Options controlling installation trigger, application shutdown, and restart handoff.
struct InstallOptions {
  /// Automatically relaunch the application after installation or atomic replacement succeeds.
  bool relaunch_after_install = true;
  /// Automatically invoke ApplicationHandle::Quit() after successful native installation or detached handoff.
  bool quit_application = true;
  /// UI mode passed to the Windows WiX Burn setup executable. Ignored on macOS and Linux.
  WindowsInstallerUiMode windows_ui_mode = WindowsInstallerUiMode::Interactive;
  /// Optional async callback invoked on the application thread before arming the platform handoff and quitting.
  /// Flush unsaved state here; returning false cancels the handoff without modifying files or exiting.
  std::function<Task<bool>()> before_quit;
  /// Application-thread preparation before before_quit and authorization. Return false to cancel.
  std::function<Task<bool>()> before_install;
  /// Application-thread completion after preparation begins, before any Quit request.
  /// Restore paused work here on failure. Must not throw.
  std::function<void(const UpdateResult<InstallStatus>&)> after_install;
  /// Linux portable startup observation window in seconds (0 to 3600). Early abnormal exit rolls back unless health was confirmed.
  /// Zero observes exec failure only. A running application is never killed on timeout.
  std::chrono::seconds portable_startup_timeout{30};
};

/// @brief Persisted outcome of the previous update attempt, observed after restart.
enum class PostUpdateStatus {
  /// No recent update attempt is recorded.
  None,
  /// The previous update completed. A native system upgrade may still need an application restart.
  Succeeded,
  /// The update failed during replacement and the previous version was restored automatically.
  RolledBack,
  /// The update or installer exited with an error. Inspect PostUpdateReport::diagnostic for detail.
  Failed,
};

/// @brief Summary of the most recent update handoff persisted across application restarts.
struct PostUpdateReport {
  /// Terminal status recorded by the handoff helper or inferred on restart.
  PostUpdateStatus status = PostUpdateStatus::None;
  /// Application version prior to the update attempt, when recorded.
  std::optional<SemVer> from_version;
  /// Target version attempted, when recorded.
  std::optional<SemVer> to_version;
  /// Human-readable diagnostic detail recorded during handoff or rollback.
  std::string diagnostic;

  bool operator==(const PostUpdateReport&) const = default;
};

/// @brief Coarse lifecycle phase of the DesktopUpdater service.
enum class UpdaterPhase {
  /// No operation is running and no pending update is selected.
  Idle,
  /// Querying the configured update source.
  Checking,
  /// A newer compatible release was found by CheckForUpdateAsync().
  UpdateAvailable,
  /// Streaming the release asset to staging.
  Downloading,
  /// Verifying SHA-256, Ed25519 signature, and platform package integrity.
  Verifying,
  /// A verified StagedUpdate is ready for InstallAndRestartAsync().
  ReadyToInstall,
  /// Arming the platform installer or detached atomic-swap helper.
  Installing,
  /// The most recent operation ended with an UpdateError.
  Failed,
  /// A native system package transaction completed successfully.
  Installed,
  /// The running application needs a manual restart.
  RestartRequired,
};

/// @brief Computes the lowercase 64-character hexadecimal SHA-256 digest of an in-memory buffer.
/// @param data Borrowed byte span to hash.
/// @return 64-character lowercase hex SHA-256 digest.
std::string ComputeSha256Hex(std::span<const std::byte> data);

/// @brief Builds the canonical UTF-8 message signed by Ed25519 for a release asset.
///
/// The canonical format binds version, platform, architecture, package format, lowercase SHA-256 digest, and size:
/// `huxerui-update-v1\n<version>\n<platform>\n<arch>\n<format>\n<sha256_hex>\n<size_or_0>`
/// Binding these fields prevents cross-platform substitution and version-replay attacks.
/// @param version Candidate release semantic version.
/// @param asset Candidate release asset metadata.
/// @return Canonical UTF-8 payload string whose bytes are signed and verified with Ed25519.
/// @code{.cpp}
/// const std::string payload = huxerui::desktopupdater::CanonicalSignaturePayload(release.version, release.asset);
/// @endcode
std::string CanonicalSignaturePayload(const SemVer& version, const ReleaseAsset& asset);

/// @brief Verifies a Base64-encoded RFC 8032 Ed25519 signature over arbitrary message bytes.
///
/// Rejects malformed Base64, non-64-byte signatures, non-canonical S scalars, and invalid curve points.
/// @param message Borrowed message bytes that were signed.
/// @param signature_base64 Standard Base64 encoding of the 64-byte Ed25519 signature.
/// @param public_key 32-byte Ed25519 public key to verify against.
/// @return True if and only if the signature is valid for message under public_key.
bool VerifyEd25519Signature(std::span<const std::byte> message, std::string_view signature_base64,
                            const Ed25519PublicKey& public_key) noexcept;

/// @brief Application service orchestrating desktop update checks, verified downloads, and install handoff.
///
/// Register once with desktopupdater::Install or desktopupdater::MakeInstallHook in AppOptions::application_hooks
/// and acquire through UseService<DesktopUpdater>(). Call and await all methods on the application's thread.
/// At most one check, download, or install operation may be active at a time; overlapping calls return
/// UpdateErrorCode::Busy.
///
/// @code{.cpp}
/// #include <huxerui/desktopupdater.h>
/// #include <huxerui/huxerui.h>
///
/// using namespace huxerui;
/// using namespace huxerui::desktopupdater;
///
/// Task<void> CheckAndApplyUpdate(State<std::string> status) {
///   auto updater = UseService<DesktopUpdater>();
///   auto check = co_await updater->CheckForUpdateAsync();
///   if (!check.Succeeded()) {
///     status = check.Error().message;
///     co_return;
///   }
///   if (!check.Value().update_available) {
///     status = "Up to date";
///     co_return;
///   }
///   auto staged = co_await updater->DownloadAndVerifyAsync(
///       *check.Value().release,
///       [status](DownloadProgress p) {
///         status = "Downloaded " + std::to_string(p.downloaded_bytes) + " bytes";
///       });
///   if (!staged.Succeeded()) {
///     status = staged.Error().message;
///     co_return;
///   }
///   auto applied = co_await updater->InstallAndRestartAsync(staged.Value());
///   if (!applied.Succeeded()) {
///     status = applied.Error().message;
///   }
/// }
/// @endcode
/// @see Install(), MakeInstallHook()
class DesktopUpdater final {
public:
  ~DesktopUpdater();
  DesktopUpdater(const DesktopUpdater&) = delete;
  DesktopUpdater& operator=(const DesktopUpdater&) = delete;
  DesktopUpdater(DesktopUpdater&&) = delete;
  DesktopUpdater& operator=(DesktopUpdater&&) = delete;

  /// @brief Reports host platform, architecture, install origin, and supported operations without performing I/O.
  /// @return Host capabilities restricted by the current preferred format.
  UpdaterCapabilities Capabilities() const noexcept;

  /// @brief Returns the current coarse lifecycle phase of the updater state machine.
  /// @return The current UpdaterPhase value.
  UpdaterPhase Phase() const noexcept;

  /// @brief Validates and applies an updater configuration, replacing any previous configuration.
  ///
  /// Use this after installing with Install(), or later at runtime to switch release channels or feed settings.
  /// @param config Complete version, source, and verification policy configuration.
  /// @return Success when configuration is valid and idle; UpdateErrorCode::Busy if an operation is in flight,
  /// or UpdateErrorCode::InvalidArgument if timeouts, URLs, public keys, or source fields are invalid.
  UpdateResult<void> Configure(UpdaterConfig config);

  /// @brief Queries the configured update source for a newer compatible desktop release.
  ///
  /// Enforces HTTPS, redirect safety, channel/prerelease filtering, SemVer comparison, and Ed25519 signature
  /// verification according to VerificationPolicy. Releases not newer than current_version succeed with
  /// CheckResult::update_available set to false unless VerificationPolicy::allow_downgrade is true.
  /// @return A lazy Task yielding CheckResult on success or an UpdateError. Mobile and Web hosts return
  /// UpdateErrorCode::Unsupported; an unconfigured service returns UpdateErrorCode::InvalidState.
  /// @pre Call and await on the application's thread after Configure() or MakeInstallHook().
  Task<UpdateResult<CheckResult>> CheckForUpdateAsync() const;

  /// @brief Downloads, verifies, and stages a release artifact for installation.
  ///
  /// Streams the package over HttpClient with optional HTTP Range resume, verifies SHA-256 and Ed25519 signatures,
  /// and runs platform package and native code-signature validation (Windows Authenticode, macOS SecStaticCode and
  /// Bundle/Team ID check, Linux ELF or native package checks, or HuxerUI::Archive verification).
  /// @param release Candidate release obtained from CheckForUpdateAsync().
  /// @param progress Optional application-thread callback receiving monotonic DownloadProgress snapshots.
  /// @param options Download behavior such as enabling partial-file resume.
  /// @return A lazy Task yielding a verified StagedUpdate handle or an UpdateError. Failed verification deletes
  /// the untrusted staged artifact before returning.
  /// @pre Call and await on the application's thread.
  Task<UpdateResult<StagedUpdate>> DownloadAndVerifyAsync(ReleaseInfo release,
                                                          std::function<void(DownloadProgress)> progress = {},
                                                          DownloadOptions options = {}) const;

  /// @brief Re-verifies a staged package, arms platform installation or atomic replacement, and exits the app.
  ///
  /// Recomputes SHA-256 and rechecks the Ed25519 signature immediately before handoff to guard against local TOCTOU
  /// modification. Executes options.before_quit on the application thread before spawning the detached handoff
  /// helper; returning false from before_quit aborts handoff without modifying files or quitting.
  /// @param staged Verified StagedUpdate handle produced by DownloadAndVerifyAsync() on this service instance.
  /// @param options Relaunch, shutdown, Windows installer UI mode, and lifecycle callbacks.
  /// @return Success once native installation completes or detached handoff is armed. On failure the process
  /// stays alive. Inspect after_install for restart status before an automatic Quit request.
  /// @pre Call and await on the application's thread.
  Task<UpdateResult<void>> InstallAndRestartAsync(const StagedUpdate& staged, InstallOptions options = {}) const;

  /// @brief Reads the persisted status report from the previous update handoff after application restart.
  /// @return PostUpdateReport describing whether the last update succeeded, rolled back, failed, or was absent.
  PostUpdateReport LastUpdateReport() const;

  /// @brief Marks the current launch as healthy and asynchronously removes previous-version backups and staging state.
  ///
  /// Call after application startup succeeds. On Linux portable installations this ends startup
  /// observation and releases the previous directory. Failed versions remain available for recovery.
  /// @return A lazy Task that completes once backup and state cleanup finishes.
  Task<void> ConfirmUpdateHealthAsync() const;

  /// @brief Asynchronously removes stale downloaded packages and temporary extraction directories while idle.
  ///
  /// Returns immediately without deleting files if an update operation is currently in progress.
  /// @return A lazy Task that completes once staging cleanup finishes.
  Task<void> CleanupStagingAsync() const;

private:
  explicit DesktopUpdater(std::shared_ptr<detail::UpdaterService> service);
  std::shared_ptr<detail::UpdaterService> service_;

  friend void Install(ApplicationContext& context);
  friend std::function<void(ApplicationContext&)> MakeInstallHook(UpdaterConfig config);
};

/// @brief Installs the DesktopUpdater application service without an initial configuration.
///
/// Register once in AppOptions::application_hooks, then call UseService<DesktopUpdater>()->Configure(...)
/// before checking for updates.
/// @param context Application installation context provided by the HuxerUI Runtime.
/// @pre Register once in AppOptions::application_hooks.
/// @code{.cpp}
/// const huxerui::Application application{
///     App,
///     {.application_hooks = {huxerui::desktopupdater::Install}},
/// };
/// @endcode
/// @see MakeInstallHook(), DesktopUpdater::Configure()
void Install(ApplicationContext& context);

/// @brief Creates an application hook that installs DesktopUpdater pre-configured with config.
/// @param config Initial updater configuration validated when the application hook executes.
/// @return An ApplicationHook callable suitable for AppOptions::application_hooks.
/// @throws std::invalid_argument When the returned hook executes if config fails validation.
/// @code{.cpp}
/// huxerui::desktopupdater::UpdaterConfig config{
///     .current_version = *huxerui::desktopupdater::SemVer::Parse("1.0.0"),
///     .source = huxerui::desktopupdater::GitHubReleasesSource{.owner = "acme", .repo = "app"},
///     .verification = {.public_keys = {*huxerui::desktopupdater::Ed25519PublicKey::FromBase64(kPubKey)}},
/// };
/// const huxerui::Application application{
///     App,
///     {.application_hooks = {huxerui::desktopupdater::MakeInstallHook(std::move(config))}},
/// };
/// @endcode
/// @see Install()
std::function<void(ApplicationContext&)> MakeInstallHook(UpdaterConfig config);

} // namespace huxerui::desktopupdater
