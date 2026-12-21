#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <huxerui/desktopupdater.h>

namespace huxerui::desktopupdater::detail {

inline UpdateError MakeError(UpdateErrorCode code, std::string message) {
  return UpdateError{.code = code, .message = std::move(message)};
}

template <class T>
inline UpdateResult<T> Fail(UpdateErrorCode code, std::string message) {
  return UpdateResult<T>::Failure(MakeError(code, std::move(message)));
}

class Sha256Hasher final {
public:
  Sha256Hasher() noexcept { Reset(); }

  void Reset() noexcept;
  void Update(std::span<const std::byte> data) noexcept;
  void Update(std::string_view text) noexcept {
    Update(std::as_bytes(std::span{text.data(), text.size()}));
  }
  std::array<std::uint8_t, 32> Finalize() noexcept;
  std::string FinalizeHex();

private:
  void ProcessBlock(const std::uint8_t block[64]) noexcept;

  std::array<std::uint32_t, 8> state_{};
  std::array<std::uint8_t, 64> buffer_{};
  std::size_t buffer_len_ = 0;
  std::uint64_t total_bits_ = 0;
};

class Sha512Hasher final {
public:
  Sha512Hasher() noexcept { Reset(); }

  void Reset() noexcept;
  void Update(std::span<const std::byte> data) noexcept;
  std::array<std::uint8_t, 64> Finalize() noexcept;

private:
  void ProcessBlock(const std::uint8_t block[128]) noexcept;

  std::array<std::uint64_t, 8> state_{};
  std::array<std::uint8_t, 128> buffer_{};
  std::size_t buffer_len_ = 0;
  std::uint64_t total_bytes_lo_ = 0;
  std::uint64_t total_bytes_hi_ = 0;
};

std::string BytesToHexLower(std::span<const std::uint8_t> bytes);
std::optional<std::vector<std::uint8_t>> HexToBytes(std::string_view hex);
std::string Base64Encode(std::span<const std::uint8_t> bytes);
std::optional<std::vector<std::uint8_t>> Base64Decode(std::string_view input);

bool Ed25519VerifyRaw(std::span<const std::byte> message,
                      std::span<const std::uint8_t, 64> signature,
                      std::span<const std::uint8_t, 32> public_key) noexcept;

/// Derives a 32-byte Ed25519 public key from a 32-byte seed (used by unit tests and tooling).
std::array<std::uint8_t, 32> Ed25519DerivePublicKey(std::span<const std::uint8_t, 32> seed) noexcept;

/// Produces a 64-byte RFC 8032 Ed25519 signature from a 32-byte seed (used by unit tests and tooling).
std::array<std::uint8_t, 64> Ed25519SignRaw(std::span<const std::byte> message,
                                            std::span<const std::uint8_t, 32> seed) noexcept;

/// Constant-time comparison for equal-length hex/digest strings.
bool ConstantTimeEquals(std::string_view a, std::string_view b) noexcept;

struct JsonValue {
  using Array = std::vector<JsonValue>;
  using Object = std::map<std::string, JsonValue, std::less<>>;

  std::variant<std::nullptr_t, bool, std::int64_t, double, std::string, Array, Object> data = nullptr;

  bool IsNull() const noexcept { return std::holds_alternative<std::nullptr_t>(data); }
  bool IsBool() const noexcept { return std::holds_alternative<bool>(data); }
  bool IsInt() const noexcept { return std::holds_alternative<std::int64_t>(data); }
  bool IsNumber() const noexcept {
    return std::holds_alternative<std::int64_t>(data) || std::holds_alternative<double>(data);
  }
  bool IsString() const noexcept { return std::holds_alternative<std::string>(data); }
  bool IsArray() const noexcept { return std::holds_alternative<Array>(data); }
  bool IsObject() const noexcept { return std::holds_alternative<Object>(data); }

  const JsonValue* Find(std::string_view key) const noexcept {
    const auto* obj = std::get_if<Object>(&data);
    if (!obj) return nullptr;
    const auto it = obj->find(key);
    return it == obj->end() ? nullptr : &it->second;
  }

  std::optional<std::string_view> AsString() const noexcept {
    if (const auto* s = std::get_if<std::string>(&data)) return *s;
    return std::nullopt;
  }

  std::optional<bool> AsBool() const noexcept {
    if (const auto* b = std::get_if<bool>(&data)) return *b;
    return std::nullopt;
  }

  std::optional<std::uint64_t> AsUInt64() const noexcept {
    if (const auto* i = std::get_if<std::int64_t>(&data)) {
      if (*i >= 0) return static_cast<std::uint64_t>(*i);
    }
    return std::nullopt;
  }
};

UpdateResult<JsonValue> ParseJson(std::string_view text);
std::string SerializeJson(const JsonValue& value);

UpdateResult<void> ValidateUrlAgainstPolicy(std::string_view url, const VerificationPolicy& policy);

std::optional<PlatformKind> ParsePlatformKind(std::string_view text) noexcept;
std::optional<Architecture> ParseArchitecture(std::string_view text) noexcept;
std::optional<PackageFormat> ParsePackageFormat(std::string_view text) noexcept;

/// Parses a canonical HuxerUI JSON update manifest and selects the matching asset for env.
UpdateResult<std::optional<ReleaseInfo>> ParseCanonicalManifest(
    std::string_view json_text,
    const UpdaterCapabilities& env,
    std::string_view expected_channel,
    bool allow_prerelease);

struct GitHubReleaseCandidate {
  SemVer version;
  std::string tag_name;
  bool prerelease = false;
  std::optional<std::string> published_at;
  std::string release_notes;
  std::optional<std::string> html_url;

  struct AssetEntry : GitHubAsset {
    std::string download_url;
  };
  std::vector<AssetEntry> assets;
};

/// Parses a GitHub Releases API response (either a single release object or an array of releases).
UpdateResult<std::optional<GitHubReleaseCandidate>> ParseGitHubReleasesResponse(
    std::string_view json_text,
    bool allow_prerelease);

/// Selects a matching asset from a GitHub Release in fallback mode (when no manifest asset exists).
std::optional<std::pair<GitHubReleaseCandidate::AssetEntry, PackageFormat>> MatchGitHubReleaseAsset(
    const GitHubReleaseCandidate& candidate,
    const UpdaterCapabilities& env,
    const GitHubReleasesSource& source);

/// Parses a `SHA256SUMS` file and returns the lowercase SHA-256 hex matching asset_name.
std::optional<std::string> LookupSha256InChecksumsFile(std::string_view checksums_text, std::string_view asset_name);

/// Validates a ReleaseInfo against VerificationPolicy (version, URL, hash format, Ed25519 signature).
UpdateResult<void> ValidateReleaseCandidate(
    const ReleaseInfo& release,
    const SemVer& current_version,
    const VerificationPolicy& policy);

/// Verifies Ed25519 signature of a release asset against VerificationPolicy::public_keys.
UpdateResult<void> VerifyReleaseAssetSignature(
    const ReleaseInfo& release,
    const VerificationPolicy& policy);

UpdateResult<void> ExtractArchiveSafely(
    const File& archive_file,
    const File& destination_directory,
    std::uint64_t max_output_bytes);

UpdateResult<std::string> ComputeFileSha256Sync(const File& file, std::stop_token stop = {});

/// Extract a flat portable distribution or one enclosing directory using the configured size limit.
UpdateResult<File> ExtractPortablePayload(const File& archive, const File& destination, std::uint64_t limit,
                                           PackageFormat format);

struct PersistedUpdateState {
  PostUpdateStatus status = PostUpdateStatus::None;
  std::optional<SemVer> from_version;
  std::optional<SemVer> to_version;
  std::string diagnostic;
  std::string backup_path;
  std::string staged_path;
};

File DefaultStateFile(const File& staging_root);
PersistedUpdateState LoadPersistedState(const File& state_file);
std::string SerializeState(const PersistedUpdateState& state);
bool SavePersistedState(const File& state_file, const PersistedUpdateState& state);

struct PlatformVerificationResult {
  bool os_signature_verified = false;
  /// On macOS .dmg/.zip, optional extracted/staged .app path prepared during preflight.
  std::optional<File> prepared_payload_path;
};

struct PlatformHandoffRequest {
  File staged_file;
  ReleaseInfo release;
  SemVer current_version;
  File staging_root;
  File state_file;
  InstallOptions options;
  std::string verified_sha256;
  std::uint64_t verified_size = 0;
  bool* restart_scheduled = nullptr;
  std::uint64_t max_package_bytes = 1024ull << 20;
  std::optional<File> portable_root;
  std::string portable_id;
};

/// Probes host OS, CPU arch, install origin, supported formats, and permissions.
UpdaterCapabilities PlatformProbeCapabilities() noexcept;

/// Checks available disk space (in bytes) for the volume hosting `directory`.
std::optional<std::uint64_t> PlatformAvailableDiskSpace(const File& directory) noexcept;

/// Restricts permissions on a staging directory (e.g., 0700 on POSIX).
bool PlatformTightenDirectoryPermissions(const File& directory) noexcept;

/// Verifies OS-native code signature and package structure (WinVerifyTrust / macOS DMG+CodeSign / Linux ELF / Archive).
UpdateResult<PlatformVerificationResult> PlatformVerifyStagedPackage(
    const File& staged_file,
    const ReleaseInfo& release,
    const VerificationPolicy& policy,
    const File& staging_root);

/// Waits for a native transaction or launches a detached installer / swapper.
/// The caller owns lifecycle callbacks and requests Quit only after success.
UpdateResult<void> PlatformLaunchHandoff(const PlatformHandoffRequest& request);

/// Cleans up platform backup artifacts after ConfirmUpdateHealthAsync().
void PlatformCleanupBackup(const PersistedUpdateState& state) noexcept;

} // namespace huxerui::desktopupdater::detail
