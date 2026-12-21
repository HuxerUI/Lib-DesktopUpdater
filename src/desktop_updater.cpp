#include "updater_internal.h"
#include "github.h"

#include <charconv>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <limits>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace huxerui::desktopupdater {

namespace detail {

namespace {

constexpr int kMaxRedirects = 10;
constexpr std::size_t kDownloadChunkSize = 64 * 1024;
constexpr std::uint64_t kMinFreeSpaceFloor = 16ull << 20; // 16 MiB safety margin

std::string ToLowerAscii(std::string_view s) {
  std::string out(s);
  for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

bool EqualsInsensitive(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
      return false;
    }
  }
  return true;
}

std::optional<std::string_view> FindHeaderValue(std::span<const HttpHeader> headers, std::string_view name) {
  for (const auto& h : headers) {
    if (EqualsInsensitive(h.name, name)) return h.value;
  }
  return std::nullopt;
}

bool SameOrigin(const Uri& a, const Uri& b) {
  if (!EqualsInsensitive(a.Scheme(), b.Scheme())) return false;
  const auto auth_a = a.Authority();
  const auto auth_b = b.Authority();
  if (!auth_a || !auth_b) return false;
  return EqualsInsensitive(*auth_a, *auth_b);
}

std::optional<std::string> ResolveRedirectUrl(std::string_view base_url, std::string_view location) {
  if (location.empty()) return std::nullopt;
  if (auto absolute = Uri::Parse(location)) {
    return absolute->ToString();
  }
  const auto base = Uri::Parse(base_url);
  if (!base || !base->Authority()) return std::nullopt;

  if (location.starts_with("//")) {
    std::string candidate = std::string(base->Scheme()) + ":" + std::string(location);
    if (auto parsed = Uri::Parse(candidate)) return parsed->ToString();
    return std::nullopt;
  }

  std::string origin = std::string(base->Scheme()) + "://" + std::string(*base->Authority());
  if (location.front() == '/') {
    std::string candidate = origin + std::string(location);
    if (auto parsed = Uri::Parse(candidate)) return parsed->ToString();
    return std::nullopt;
  }

  std::string_view base_path = base->Path();
  const std::size_t slash = base_path.rfind('/');
  std::string prefix = slash == std::string_view::npos ? "/" : std::string(base_path.substr(0, slash + 1));
  std::string candidate = origin + prefix + std::string(location);
  if (auto parsed = Uri::Parse(candidate)) return parsed->ToString();
  return std::nullopt;
}

std::string SafeFileExtension(PackageFormat fmt) {
  switch (fmt) {
    case PackageFormat::WindowsSetupExe: return ".exe";
    case PackageFormat::MacOsDmg: return ".dmg";
    case PackageFormat::LinuxDeb: return ".deb";
    case PackageFormat::LinuxRpm: return ".rpm";
    case PackageFormat::LinuxAppImage: return ".AppImage";
    case PackageFormat::MacOsAppZip: return ".zip";
    case PackageFormat::PortableZip: return ".zip";
    case PackageFormat::TarGzip: return ".tar.gz";
  }
  return ".bin";
}

std::string SanitizeFilenameToken(std::string_view token) {
  std::string out;
  out.reserve(token.size());
  for (char c : token) {
    const bool safe = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                      c == '.' || c == '-' || c == '_';
    out.push_back(safe ? c : '_');
  }
  if (out.empty()) out = "pkg";
  return out;
}

std::optional<std::uint64_t> ParseContentLengthHeader(std::span<const HttpHeader> headers) {
  const auto val = FindHeaderValue(headers, "Content-Length");
  if (!val || val->empty()) return std::nullopt;
  std::uint64_t out = 0;
  for (char c : *val) {
    if (c < '0' || c > '9') return std::nullopt;
    const std::uint64_t digit = static_cast<std::uint64_t>(c - '0');
    if (out > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) return std::nullopt;
    out = out * 10 + digit;
  }
  return out;
}

bool StrongEtag(std::string_view tag) {
  return tag.size() >= 2 && tag.size() <= 1024 && tag.front() == '"' && tag.back() == '"' &&
         std::all_of(tag.begin() + 1, tag.end() - 1, [](unsigned char c) { return c > 32 && c < 127 && c != '"'; });
}

std::optional<std::uint64_t> ValidRange(std::span<const HttpHeader> headers, std::uint64_t offset,
                                        std::string_view etag, std::optional<std::uint64_t> size) {
  auto value = FindHeaderValue(headers, "Content-Range").value_or("");
  if (!value.starts_with("bytes ") || FindHeaderValue(headers, "ETag") != etag) return std::nullopt;
  value.remove_prefix(6);
  auto number = [&](std::uint64_t& out, char delimiter) {
    const auto* end = value.data() + value.size();
    const auto [ptr, ec] = std::from_chars(value.data(), end, out);
    if (ec != std::errc{}) return false;
    if (!delimiter) return ptr == end;
    if (ptr == end || *ptr != delimiter) return false;
    value.remove_prefix(ptr - value.data() + 1);
    return true;
  };
  std::uint64_t first, last, total;
  if (!number(first, '-') || !number(last, '/') || !number(total, 0) || first != offset ||
      total <= first || last != total - 1 || (size && total != *size)) return std::nullopt;
  if (auto length = ParseContentLengthHeader(headers); length && *length != total - offset) return std::nullopt;
  return total;
}

} // namespace

UpdateResult<std::string> ComputeFileSha256Sync(const File& file, std::stop_token stop) {
  auto opened = file.OpenRead();
  if (!opened.Succeeded()) {
    return UpdateResult<std::string>::Failure(UpdateError{
        .code = UpdateErrorCode::Io,
        .message = "Failed to open staged file for SHA-256 verification: " + opened.Error().message,
        .io_error = opened.Error(),
    });
  }
  InputStream stream = std::move(opened).Value();
  Sha256Hasher hasher;
  std::array<std::byte, 65536> buf{};
  while (true) {
    if (stop.stop_requested()) {
      return Fail<std::string>(UpdateErrorCode::Io, "SHA-256 verification canceled");
    }
    auto n = stream.Read(buf);
    if (!n.Succeeded()) {
      return UpdateResult<std::string>::Failure(UpdateError{
          .code = UpdateErrorCode::Io,
          .message = "Failed while reading staged file for SHA-256: " + n.Error().message,
          .io_error = n.Error(),
      });
    }
    if (n.Value() == 0) break;
    hasher.Update(std::span<const std::byte>(buf.data(), n.Value()));
  }
  return UpdateResult<std::string>::Success(hasher.FinalizeHex());
}

namespace {

bool DisjointCache(const File& cache, const File& root) {
  std::error_code ec;
  const auto absolute = std::filesystem::absolute(cache.Path(), ec);
  if (ec) return false;
  const auto resolved = std::filesystem::weakly_canonical(absolute, ec);
  if (ec) return false;
  const auto relative = resolved.lexically_relative(root.Path());
  const auto reverse = std::filesystem::path(root.Path()).lexically_relative(resolved);
  return !relative.empty() && !reverse.empty() && *relative.begin() == ".." && *reverse.begin() == "..";
}

std::string PostUpdateStatusToString(PostUpdateStatus s) {
  switch (s) {
    case PostUpdateStatus::None: return "none";
    case PostUpdateStatus::Succeeded: return "succeeded";
    case PostUpdateStatus::RolledBack: return "rolled_back";
    case PostUpdateStatus::Failed: return "failed";
  }
  return "none";
}

PostUpdateStatus ParsePostUpdateStatus(std::string_view s) {
  if (s == "succeeded") return PostUpdateStatus::Succeeded;
  if (s == "rolled_back") return PostUpdateStatus::RolledBack;
  if (s == "failed") return PostUpdateStatus::Failed;
  return PostUpdateStatus::None;
}

UpdateResult<void> ValidateConfig(const UpdaterConfig& config) {
  if (config.request_timeout <= std::chrono::milliseconds::zero() ||
      config.download_idle_timeout <= std::chrono::milliseconds::zero()) {
    return Fail<void>(UpdateErrorCode::InvalidArgument, "Updater timeouts must be positive");
  }
  if (config.verification.max_manifest_bytes == 0 || config.verification.max_package_bytes == 0) {
    return Fail<void>(UpdateErrorCode::InvalidArgument, "Maximum manifest and package byte limits must be positive");
  }
  if (config.verification.require_ed25519_signature && config.verification.public_keys.empty()) {
    return Fail<void>(UpdateErrorCode::InvalidArgument,
                      "VerificationPolicy::require_ed25519_signature is true, so at least one Ed25519PublicKey must be configured");
  }
  if (config.verification.windows_expected_cert_sha256) {
    const auto& fp = *config.verification.windows_expected_cert_sha256;
    if (!HexToBytes(fp) || fp.size() != 64) {
      return Fail<void>(UpdateErrorCode::InvalidArgument,
                        "VerificationPolicy::windows_expected_cert_sha256 must be a 64-character hex SHA-256 thumbprint");
    }
  }

  if (const auto* json_src = std::get_if<JsonManifestSource>(&config.source)) {
    return ValidateUrlAgainstPolicy(json_src->manifest_url, config.verification);
  }
  if (const auto* gh_src = std::get_if<GitHubReleasesSource>(&config.source)) {
    auto valid = ValidateGitHubSource(*gh_src);
    if (!valid.Succeeded()) return valid;
    return ValidateUrlAgainstPolicy(gh_src->api_base_url, config.verification);
  }
  if (const auto* custom_src = std::get_if<CustomFeedSource>(&config.source)) {
    if (!custom_src->parser) {
      return Fail<void>(UpdateErrorCode::InvalidArgument, "CustomFeedSource requires a non-empty parser callback");
    }
    return ValidateUrlAgainstPolicy(custom_src->url, config.verification);
  }
  return Fail<void>(UpdateErrorCode::InvalidArgument, "Unknown UpdateSource variant");
}

} // namespace

File DefaultStateFile(const File& staging_root) {
  return staging_root.Child("last-update.json");
}

PersistedUpdateState LoadPersistedState(const File& state_file) {
  PersistedUpdateState state;
  if (!state_file.IsFile()) return state;
  auto text = state_file.ReadString();
  if (!text.Succeeded()) return state;
  auto parsed = ParseJson(text.Value());
  if (!parsed.Succeeded() || !parsed.Value().IsObject()) return state;
  const JsonValue& root = parsed.Value();
  if (const auto* st = root.Find("status"); st && st->AsString()) {
    state.status = ParsePostUpdateStatus(*st->AsString());
  }
  if (const auto* fv = root.Find("from_version"); fv && fv->AsString()) {
    state.from_version = SemVer::Parse(*fv->AsString(), true);
  }
  if (const auto* tv = root.Find("to_version"); tv && tv->AsString()) {
    state.to_version = SemVer::Parse(*tv->AsString(), true);
  }
  if (const auto* diag = root.Find("diagnostic"); diag && diag->AsString()) {
    state.diagnostic = std::string(*diag->AsString());
  }
  if (const auto* bak = root.Find("backup_path"); bak && bak->AsString()) {
    state.backup_path = std::string(*bak->AsString());
  }
  if (const auto* stg = root.Find("staged_path"); stg && stg->AsString()) {
    state.staged_path = std::string(*stg->AsString());
  }
  return state;
}

std::string SerializeState(const PersistedUpdateState& state) {
  JsonValue::Object obj;
  obj["status"] = JsonValue{.data = PostUpdateStatusToString(state.status)};
  if (state.from_version) {
    obj["from_version"] = JsonValue{.data = state.from_version->ToString()};
  }
  if (state.to_version) {
    obj["to_version"] = JsonValue{.data = state.to_version->ToString()};
  }
  obj["diagnostic"] = JsonValue{.data = state.diagnostic};
  if (!state.backup_path.empty()) {
    obj["backup_path"] = JsonValue{.data = state.backup_path};
  }
  if (!state.staged_path.empty()) {
    obj["staged_path"] = JsonValue{.data = state.staged_path};
  }
  return SerializeJson(JsonValue{.data = std::move(obj)});
}

bool SavePersistedState(const File& state_file, const PersistedUpdateState& state) {
  if (auto parent = state_file.Parent()) parent->CreateDirectories();
  const std::string json = SerializeState(state);
  const File tmp = state_file.Parent() ? state_file.Parent()->Child("last-update.json.tmp") : state_file;
  if (!tmp.WriteString(json)) return false;
  if (tmp == state_file) return true;
  if (!tmp.MoveTo(state_file, /*overwrite=*/true)) {
    const bool ok = state_file.WriteString(json);
    tmp.Delete();
    return ok;
  }
  return true;
}

class UpdaterService final : public std::enable_shared_from_this<UpdaterService> {
public:
  UpdaterService() : host_(PlatformProbeCapabilities()), capabilities_(host_) {}

  UpdaterCapabilities Capabilities() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return capabilities_;
  }

  UpdaterPhase Phase() const noexcept {
    return phase_.load(std::memory_order_relaxed);
  }

  UpdateResult<void> Configure(UpdaterConfig config) {
    if (in_flight_.load(std::memory_order_acquire)) {
      return Fail<void>(UpdateErrorCode::Busy, "Cannot reconfigure DesktopUpdater while an operation is active");
    }
    auto valid = ValidateConfig(config);
    if (!valid.Succeeded()) return valid;

    std::lock_guard<std::mutex> lock(mutex_);
    auto caps = host_;
    if (caps.portable_root && config.staging_directory &&
        !DisjointCache(*config.staging_directory, *caps.portable_root)) {
      return Fail<void>(UpdateErrorCode::InvalidArgument, "Staging and portable installation directories must be disjoint");
    }
    if (config.preferred_format && caps.can_check) {
      if (std::find(caps.supported_formats.begin(), caps.supported_formats.end(), *config.preferred_format) ==
          caps.supported_formats.end()) {
        return Fail<void>(UpdateErrorCode::Unsupported, "Preferred format is unavailable for this installation");
      }
      caps.supported_formats = {*config.preferred_format};
      std::erase_if(caps.installable_formats, [&](auto format) { return format != *config.preferred_format; });
      if (caps.can_install && caps.installable_formats.empty()) {
        caps.can_install = caps.can_restart = false;
        caps.unsupported_reason = "Preferred format supports verification only";
      }
    }
    capabilities_ = std::move(caps);
    last_staged_token_ = 0;
    config_ = std::move(config);
    phase_.store(UpdaterPhase::Idle, std::memory_order_relaxed);
    return UpdateResult<void>::Success();
  }

  std::optional<File> ResolveStagingRoot() const {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (config_ && config_->staging_directory) {
        if (host_.portable_root && !DisjointCache(*config_->staging_directory, *host_.portable_root)) return std::nullopt;
        return *config_->staging_directory;
      }
    }
    try {
      const auto app = UseApplication();
      const auto cache = app.Directories().cache_directory.Child("huxerui-updater");
      if (host_.portable_root && !DisjointCache(cache, *host_.portable_root)) return std::nullopt;
      return cache;
    } catch (...) {
      return std::nullopt;
    }
  }

  PostUpdateReport LastUpdateReport() const {
    PostUpdateReport report;
    const auto root = ResolveStagingRoot();
    if (!root) return report;
    const PersistedUpdateState state = LoadPersistedState(DefaultStateFile(*root));
    report.status = state.status;
    report.from_version = state.from_version;
    report.to_version = state.to_version;
    report.diagnostic = state.diagnostic;

    // If the persisted state recorded an in-progress update and we are now running to_version,
    // upgrade the observed status to Succeeded.
    std::optional<SemVer> cur;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (config_) cur = config_->current_version;
    }
    if (!host_.portable_root && cur && report.to_version && *cur == *report.to_version &&
        report.status == PostUpdateStatus::None) {
      report.status = PostUpdateStatus::Succeeded;
    }
    return report;
  }

  Task<void> ConfirmUpdateHealthAsync() {
    if (in_flight_.load(std::memory_order_acquire)) co_return;
    const auto root = ResolveStagingRoot();
    if (!root) co_return;
    const File state_file = DefaultStateFile(*root);
    co_await workers_.Run([state_file, portable = host_.portable_root.has_value()](std::stop_token) {
      PersistedUpdateState state = LoadPersistedState(state_file);
      if (portable && state.status != PostUpdateStatus::Succeeded) return;
      PlatformCleanupBackup(state);
      if (portable && !state.backup_path.empty() && File(state.backup_path).Exists()) return;
      if (!state.staged_path.empty()) {
        try {
          const File staged(state.staged_path);
          if (staged.Parent() == state_file.Parent()->Child("downloads")) staged.Delete();
        } catch (...) {
        }
      }
      state_file.Delete();
    });
  }

  Task<void> CleanupStagingAsync() {
    if (in_flight_.load(std::memory_order_acquire)) co_return;
    const auto root = ResolveStagingRoot();
    if (!root) co_return;
    const File downloads = root->Child("downloads");
    const File extracted = root->Child("extracted");
    co_await workers_.Run([downloads, extracted](std::stop_token) {
      if (downloads.IsDirectory()) downloads.DeleteRecursively();
      if (extracted.IsDirectory()) extracted.DeleteRecursively();
    });
  }

  Task<UpdateResult<CheckResult>> CheckForUpdateAsync() {
    if (!capabilities_.can_check) {
      co_return Fail<CheckResult>(
          UpdateErrorCode::Unsupported,
          capabilities_.unsupported_reason.empty()
              ? "DesktopUpdater is not supported on this platform"
              : capabilities_.unsupported_reason);
    }

    std::optional<UpdaterConfig> cfg;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      cfg = config_;
    }
    if (!cfg) {
      co_return Fail<CheckResult>(UpdateErrorCode::InvalidState,
                                  "DesktopUpdater is not configured; call Configure() first");
    }

    bool expected = false;
    if (!in_flight_.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
      co_return Fail<CheckResult>(UpdateErrorCode::Busy, "Another updater operation is already running");
    }
    struct Guard {
      std::atomic<bool>& flag;
      ~Guard() { flag.store(false, std::memory_order_release); }
    } guard{in_flight_};

    phase_.store(UpdaterPhase::Checking, std::memory_order_relaxed);

    UpdateResult<std::optional<ReleaseInfo>> candidate =
        UpdateResult<std::optional<ReleaseInfo>>::Success(std::nullopt);

    if (const auto* json_src = std::get_if<JsonManifestSource>(&cfg->source)) {
      candidate = co_await FetchJsonManifestAsync(json_src->manifest_url, json_src->headers, *cfg);
    } else if (const auto* gh_src = std::get_if<GitHubReleasesSource>(&cfg->source)) {
      candidate = co_await FetchGitHubReleaseAsync(*gh_src, *cfg);
    } else if (const auto* custom_src = std::get_if<CustomFeedSource>(&cfg->source)) {
      auto body = co_await FetchSmallBytesAsync(custom_src->url, custom_src->headers, *cfg);
      if (!body.Succeeded()) {
        candidate = UpdateResult<std::optional<ReleaseInfo>>::Failure(body.Error());
      } else {
        candidate = custom_src->parser(body.Value(), capabilities_);
      }
    }

    if (!candidate.Succeeded()) {
      phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
      co_return UpdateResult<CheckResult>::Failure(candidate.Error());
    }

    if (!candidate.Value().has_value()) {
      phase_.store(UpdaterPhase::Idle, std::memory_order_relaxed);
      co_return UpdateResult<CheckResult>::Success(CheckResult{.update_available = false, .release = std::nullopt});
    }

    ReleaseInfo rel = std::move(*candidate.Value());

    // If not newer (and downgrade disallowed), treat as up-to-date cleanly during CheckForUpdateAsync.
    if (!cfg->verification.allow_downgrade && rel.version <= cfg->current_version) {
      phase_.store(UpdaterPhase::Idle, std::memory_order_relaxed);
      co_return UpdateResult<CheckResult>::Success(CheckResult{.update_available = false, .release = std::nullopt});
    }

    if (rel.minimum_supported_version && cfg->current_version < *rel.minimum_supported_version) {
      rel.mandatory = true;
    }

    auto validated = ValidateReleaseCandidate(rel, cfg->current_version, cfg->verification);
    if (cfg->preferred_format && rel.asset.format != *cfg->preferred_format) {
      phase_ = UpdaterPhase::Failed;
      co_return Fail<CheckResult>(UpdateErrorCode::NoCompatibleAsset, "Release does not match preferred format");
    }
    if (!validated.Succeeded()) {
      phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
      co_return UpdateResult<CheckResult>::Failure(validated.Error());
    }

    phase_.store(UpdaterPhase::UpdateAvailable, std::memory_order_relaxed);
    co_return UpdateResult<CheckResult>::Success(
        CheckResult{.update_available = true, .release = std::move(rel)});
  }

  Task<UpdateResult<StagedUpdate>> DownloadAndVerifyAsync(
      ReleaseInfo release,
      std::function<void(DownloadProgress)> progress,
      DownloadOptions options) {
    if (!capabilities_.can_download || !capabilities_.can_verify) {
      co_return Fail<StagedUpdate>(
          UpdateErrorCode::Unsupported,
          capabilities_.unsupported_reason.empty()
              ? "DesktopUpdater download is not supported on this platform"
              : capabilities_.unsupported_reason);
    }

    std::optional<UpdaterConfig> cfg;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      cfg = config_;
    }
    if (!cfg) {
      co_return Fail<StagedUpdate>(UpdateErrorCode::InvalidState,
                                   "DesktopUpdater is not configured; call Configure() first");
    }

    bool expected = false;
    if (!in_flight_.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
      co_return Fail<StagedUpdate>(UpdateErrorCode::Busy, "Another updater operation is already running");
    }
    struct Guard {
      std::atomic<bool>& flag;
      ~Guard() { flag.store(false, std::memory_order_release); }
    } guard{in_flight_};

    const auto& formats = capabilities_.supported_formats;
    if (release.asset.platform != capabilities_.platform || release.asset.architecture != capabilities_.architecture ||
        std::find(formats.begin(), formats.end(), release.asset.format) == formats.end()) {
      co_return Fail<StagedUpdate>(UpdateErrorCode::NoCompatibleAsset, "Release does not match this installation");
    }
    auto pre_valid = ValidateReleaseCandidate(release, cfg->current_version, cfg->verification);
    if (!pre_valid.Succeeded()) {
      phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
      co_return UpdateResult<StagedUpdate>::Failure(pre_valid.Error());
    }

    const auto root_opt = ResolveStagingRoot();
    if (!root_opt) {
      phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
      co_return Fail<StagedUpdate>(UpdateErrorCode::Io, "Unable to resolve application cache staging directory");
    }
    const File staging_root = *root_opt;
    const File downloads_dir = staging_root.Child("downloads");
    if (!co_await staging_root.CreateDirectoriesAsync() || !PlatformTightenDirectoryPermissions(staging_root) ||
        !co_await downloads_dir.CreateDirectoriesAsync() || !PlatformTightenDirectoryPermissions(downloads_dir)) {
      phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
      co_return Fail<StagedUpdate>(UpdateErrorCode::Io, "Failed to create updater staging directory");
    }

    // Check available disk space before starting download.
    const std::uint64_t required_space =
        std::max<std::uint64_t>(release.asset.size_bytes.value_or(0) * 2, kMinFreeSpaceFloor);
    if (const auto avail = PlatformAvailableDiskSpace(downloads_dir); avail && *avail < required_space) {
      phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
      co_return Fail<StagedUpdate>(UpdateErrorCode::InsufficientSpace,
                                   "Insufficient disk space in staging directory for update package");
    }

    const std::string base_name =
        SanitizeFilenameToken(release.version.ToString()) + "-" +
        SanitizeFilenameToken(release.asset.sha256_hex.size() >= 12 ? release.asset.sha256_hex.substr(0, 12) : "pkg") +
        SafeFileExtension(release.asset.format);
    const File final_file = downloads_dir.Child(base_name);
    const File part_file = downloads_dir.Child(base_name + ".part");
    const File meta_file = downloads_dir.Child(base_name + ".meta");
    for (const auto* file : {&final_file, &part_file, &meta_file}) {
      std::error_code ec;
      const auto utf8 = file->Path();
      const auto path = std::filesystem::path(std::u8string(utf8.begin(), utf8.end()));
      const auto status = std::filesystem::symlink_status(path, ec);
      if (status.type() != std::filesystem::file_type::not_found &&
          (!std::filesystem::is_regular_file(status) || std::filesystem::hard_link_count(path, ec) != 1 || ec)) {
        phase_ = UpdaterPhase::Failed;
        co_return Fail<StagedUpdate>(UpdateErrorCode::PermissionDenied, "Unsafe staging file");
      }
    }

    auto emit_progress = [&](DownloadProgress p) {
      if (progress) progress(p);
    };

    phase_.store(UpdaterPhase::Downloading, std::memory_order_relaxed);
    emit_progress(DownloadProgress{.stage = DownloadStage::Connecting, .total_bytes = release.asset.size_bytes});

    // Check if an identical already-verified file exists in staging.
    bool already_downloaded = false;
    if (final_file.IsFile() && !release.asset.sha256_hex.empty()) {
      auto existing_hash = co_await workers_.Run([final_file](std::stop_token stop) {
        return ComputeFileSha256Sync(final_file, stop);
      });
      if (existing_hash.Succeeded() &&
          ConstantTimeEquals(existing_hash.Value(), ToLowerAscii(release.asset.sha256_hex))) {
        already_downloaded = true;
      } else {
        final_file.Delete();
      }
    }

    const auto& github = release.asset.github_asset;
    const auto expected_size = release.asset.size_bytes ? release.asset.size_bytes : github ? github->size : std::nullopt;
    if (!already_downloaded) {
      const auto identity = ComputeSha256Hex(std::as_bytes(std::span{release.asset.url}));
      std::uint64_t resume_offset = 0;
      std::string resume_etag;
      if (options.allow_resume && part_file.IsFile() && meta_file.IsFile()) {
        auto meta_text = co_await meta_file.ReadStringAsync();
        auto part_stat = co_await part_file.StatAsync();
        if (meta_text.Succeeded() && part_stat.Succeeded() && part_stat.Value().size > 0) {
          auto meta_json = ParseJson(meta_text.Value());
          if (meta_json.Succeeded() && meta_json.Value().IsObject()) {
            const auto* saved_url = meta_json.Value().Find("identity");
            const auto* saved_sha = meta_json.Value().Find("sha256");
            const auto* saved_etag = meta_json.Value().Find("etag");
            if (saved_url && saved_url->AsString() == identity &&
                saved_sha && saved_sha->AsString() == ToLowerAscii(release.asset.sha256_hex)) {
              resume_offset = part_stat.Value().size;
              if (saved_etag && saved_etag->AsString()) {
                resume_etag = std::string(*saved_etag->AsString());
              }
            }
          }
        }
      }

      if (!StrongEtag(resume_etag) || resume_offset >= cfg->verification.max_package_bytes ||
          (expected_size && resume_offset >= *expected_size)) resume_offset = 0;

      std::optional<HttpResponse> received;
      std::optional<std::uint64_t> total_bytes = expected_size;
      bool resumed = false;
      for (;;) {
        std::vector<HttpHeader> headers{{"Accept-Encoding", "identity"}};
        if (resume_offset) {
          headers.push_back({"Range", "bytes=" + std::to_string(resume_offset) + "-"});
          headers.push_back({"If-Range", resume_etag});
        }
        auto result = co_await SendWithSafeRedirectsAsync(
            release.asset.url, std::move(headers), *cfg, true, github ? GitHubRequest::Asset : GitHubRequest::None,
            github ? github->id : 0);
        if (!result.Succeeded()) {
          phase_ = UpdaterPhase::Failed;
          co_return UpdateResult<StagedUpdate>::Failure(result.Error());
        }
        auto& reply = result.Value();
        const auto status = reply.StatusCode();
        if (auto encoding = FindHeaderValue(reply.Headers(), "Content-Encoding");
            encoding && !EqualsInsensitive(*encoding, "identity")) {
          phase_ = UpdaterPhase::Failed;
          co_return Fail<StagedUpdate>(UpdateErrorCode::DownloadInterrupted, "Unexpected encoded package response");
        }
        if (resume_offset && (status == 416 || status == 206)) {
          const auto total = ValidRange(reply.Headers(), resume_offset, resume_etag, expected_size);
          if (status == 416 || !total) {
            resume_offset = 0;
            meta_file.Delete();
            part_file.Delete();
            continue;
          }
          resumed = true;
          total_bytes = total;
        } else if (status == 200) {
          resume_offset = 0;
          if (auto length = ParseContentLengthHeader(reply.Headers())) {
            if (expected_size && length != expected_size) {
              phase_ = UpdaterPhase::Failed;
              co_return Fail<StagedUpdate>(UpdateErrorCode::DownloadInterrupted, "Unexpected package size");
            }
            total_bytes = length;
          }
        } else {
          phase_ = UpdaterPhase::Failed;
          co_return UpdateResult<StagedUpdate>::Failure(UpdateError{
              .code = status == 206 ? UpdateErrorCode::DownloadInterrupted : UpdateErrorCode::HttpStatus,
              .message = "Unexpected package HTTP status " + std::to_string(status), .http_status = status});
        }
        received.emplace(std::move(reply));
        break;
      }
      auto& response = *received;
      if (total_bytes && *total_bytes > cfg->verification.max_package_bytes) {
        phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
        co_return Fail<StagedUpdate>(UpdateErrorCode::ManifestInvalid,
                                     "Server response size exceeds VerificationPolicy::max_package_bytes");
      }

      // Invalidate stale validators before truncation, including on cancellation.
      if (!resumed && meta_file.Exists() && !meta_file.Delete()) {
        phase_ = UpdaterPhase::Failed;
        co_return Fail<StagedUpdate>(UpdateErrorCode::Io, "Cannot invalidate cached download validators");
      }
      auto writer_res = co_await part_file.OpenWriteAsync(
          resumed ? FileWriteMode::Append : FileWriteMode::Truncate);
      if (!writer_res.Succeeded()) {
        phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
        co_return UpdateResult<StagedUpdate>::Failure(UpdateError{
            .code = UpdateErrorCode::Io,
            .message = "Failed to open staged partial file for writing: " + writer_res.Error().message,
            .io_error = writer_res.Error(),
        });
      }
      AsyncOutputStream writer = std::move(writer_res).Value();

      const auto etag = FindHeaderValue(response.Headers(), "ETag").value_or("");
      const auto* gh = std::get_if<GitHubReleasesSource>(&cfg->source);
      if (options.allow_resume && StrongEtag(etag) &&
          !(gh && gh->bearer_token && !gh->bearer_token->empty() && etag.find(*gh->bearer_token) != std::string_view::npos)) {
        JsonValue::Object meta;
        meta["identity"].data = identity;
        meta["sha256"].data = ToLowerAscii(release.asset.sha256_hex);
        meta["etag"].data = std::string(etag);
        co_await meta_file.WriteStringAsync(SerializeJson(JsonValue{.data = std::move(meta)}));
      }

      std::uint64_t downloaded = resume_offset;
      std::uint64_t session_bytes = 0;
      const auto started_at = std::chrono::steady_clock::now();
      auto last_report = started_at;

      emit_progress(DownloadProgress{
          .stage = DownloadStage::Downloading,
          .downloaded_bytes = downloaded,
          .total_bytes = total_bytes,
          .bytes_per_second = 0.0,
          .resumed_from_partial = resumed,
      });

      while (true) {
        auto chunk = co_await response.Body().ReadAsync(kDownloadChunkSize);
        if (!chunk.Succeeded()) {
          co_await writer.CloseAsync();
          phase_ = UpdaterPhase::Failed;
          co_return Fail<StagedUpdate>(UpdateErrorCode::DownloadInterrupted, "Package download interrupted");
        }
        if (chunk.Value().empty()) break;

        const std::size_t n = chunk.Value().size();
        if (downloaded + n > cfg->verification.max_package_bytes) {
          std::string message = "Downloaded bytes exceeded VerificationPolicy::max_package_bytes";
          if (auto closed = co_await writer.CloseAsync(); !closed.Succeeded()) {
            message += "; close also failed: " + closed.Error().message;
          }
          part_file.Delete();
          meta_file.Delete();
          phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
          co_return Fail<StagedUpdate>(UpdateErrorCode::ManifestInvalid, std::move(message));
        }

        auto write_ok = co_await writer.WriteAsync(std::move(chunk).Value());
        if (!write_ok.Succeeded()) {
          std::string message = "Failed to write update chunk to staging file: " + write_ok.Error().message;
          if (auto closed = co_await writer.CloseAsync(); !closed.Succeeded()) {
            message += "; close also failed: " + closed.Error().message;
          }
          phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
          co_return UpdateResult<StagedUpdate>::Failure(UpdateError{
              .code = UpdateErrorCode::Io,
              .message = std::move(message),
              .io_error = write_ok.Error(),
          });
        }

        downloaded += n;
        session_bytes += n;
        const auto now = std::chrono::steady_clock::now();
        if (now - last_report >= std::chrono::milliseconds{100} || (total_bytes && downloaded >= *total_bytes)) {
          const double secs = std::chrono::duration<double>(now - started_at).count();
          const double bps = secs > 0.001 ? static_cast<double>(session_bytes) / secs : 0.0;
          last_report = now;
          emit_progress(DownloadProgress{
              .stage = DownloadStage::Downloading,
              .downloaded_bytes = downloaded,
              .total_bytes = total_bytes,
              .bytes_per_second = bps,
              .resumed_from_partial = resumed,
          });
        }
      }

      auto close_res = co_await writer.CloseAsync();
      if (!close_res.Succeeded()) {
        phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
        co_return UpdateResult<StagedUpdate>::Failure(UpdateError{
            .code = UpdateErrorCode::Io,
            .message = "Failed to flush staged update file: " + close_res.Error().message,
            .io_error = close_res.Error(),
        });
      }

      if (total_bytes && downloaded != *total_bytes) {
        phase_ = UpdaterPhase::Failed;
        co_return Fail<StagedUpdate>(UpdateErrorCode::DownloadInterrupted, "Incomplete package response");
      }
      if (!part_file.MoveTo(final_file, /*overwrite=*/true)) {
        phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
        co_return Fail<StagedUpdate>(UpdateErrorCode::Io, "Failed to finalize staged update file");
      }
      meta_file.Delete();
    }

    // Step 1: SHA-256 verification.
    phase_.store(UpdaterPhase::Verifying, std::memory_order_relaxed);
    const auto final_stat = co_await final_file.StatAsync();
    const std::uint64_t actual_size = final_stat.Succeeded() ? final_stat.Value().size : 0;
    if (!final_stat.Succeeded() || (expected_size && actual_size != *expected_size) ||
        actual_size > cfg->verification.max_package_bytes) {
      final_file.Delete();
      phase_ = UpdaterPhase::Failed;
      co_return Fail<StagedUpdate>(UpdateErrorCode::PackageInvalid, "Staged package size is invalid");
    }
    emit_progress(DownloadProgress{
        .stage = DownloadStage::VerifyingHash,
        .downloaded_bytes = actual_size,
        .total_bytes = actual_size,
    });

    auto computed_sha = co_await workers_.Run([final_file](std::stop_token stop) {
      return ComputeFileSha256Sync(final_file, stop);
    });
    if (!computed_sha.Succeeded()) {
      phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
      co_return UpdateResult<StagedUpdate>::Failure(computed_sha.Error());
    }

    if (cfg->verification.require_sha256 || !release.asset.sha256_hex.empty()) {
      if (!ConstantTimeEquals(computed_sha.Value(), ToLowerAscii(release.asset.sha256_hex))) {
        final_file.Delete();
        phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
        co_return Fail<StagedUpdate>(
            UpdateErrorCode::HashMismatch,
            "SHA-256 mismatch: expected " + ToLowerAscii(release.asset.sha256_hex) + ", got " + computed_sha.Value());
      }
    }

    // Step 2: Ed25519 cryptographic signature verification.
    emit_progress(DownloadProgress{
        .stage = DownloadStage::VerifyingSignature,
        .downloaded_bytes = actual_size,
        .total_bytes = actual_size,
    });
    auto sig_ok = VerifyReleaseAssetSignature(release, cfg->verification);
    if (!sig_ok.Succeeded()) {
      final_file.Delete();
      phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
      co_return UpdateResult<StagedUpdate>::Failure(sig_ok.Error());
    }

    // Step 3: Platform code signature & package structure preflight.
    emit_progress(DownloadProgress{
        .stage = DownloadStage::VerifyingPackage,
        .downloaded_bytes = actual_size,
        .total_bytes = actual_size,
    });
    auto plat_verify = co_await workers_.Run(
        [final_file, release, policy = cfg->verification, staging_root](std::stop_token) {
          return PlatformVerifyStagedPackage(final_file, release, policy, staging_root);
        });
    if (!plat_verify.Succeeded()) {
      final_file.Delete();
      phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
      co_return UpdateResult<StagedUpdate>::Failure(plat_verify.Error());
    }

    const std::uint64_t token = next_token_.fetch_add(1, std::memory_order_relaxed);
    StagedUpdate staged{
        .release = std::move(release),
        .staged_file = final_file,
        .verified_sha256_hex = std::move(computed_sha).Value(),
        .os_signature_verified = plat_verify.Value().os_signature_verified,
        .staging_token = token,
    };

    {
      std::lock_guard<std::mutex> lock(mutex_);
      last_staged_token_ = token;
      last_staged_path_ = final_file.Path();
      last_staged_sha256_ = staged.verified_sha256_hex;
      last_staged_size_ = actual_size;
      last_release_ = staged.release;
    }

    phase_.store(UpdaterPhase::ReadyToInstall, std::memory_order_relaxed);
    emit_progress(DownloadProgress{
        .stage = DownloadStage::Ready,
        .downloaded_bytes = actual_size,
        .total_bytes = actual_size,
    });
    co_return UpdateResult<StagedUpdate>::Success(std::move(staged));
  }

  Task<UpdateResult<void>> InstallAndRestartAsync(StagedUpdate staged, InstallOptions options) {
    const auto& formats = capabilities_.installable_formats;
    if (!capabilities_.can_install || std::find(formats.begin(), formats.end(), staged.release.asset.format) ==
                                         formats.end()) {
      co_return Fail<void>(
          capabilities_.install_error.value_or(UpdateErrorCode::Unsupported),
          capabilities_.unsupported_reason.empty()
              ? "Self-update installation is not supported in this runtime environment"
              : capabilities_.unsupported_reason);
    }

    std::optional<UpdaterConfig> cfg;
    std::uint64_t valid_token = 0;
    std::string valid_path;
    std::string valid_sha;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      cfg = config_;
      valid_token = last_staged_token_;
      valid_path = last_staged_path_;
      valid_sha = last_staged_sha256_;
    }
    if (!cfg) {
      co_return Fail<void>(UpdateErrorCode::InvalidState, "DesktopUpdater is not configured");
    }
    if (staged.staging_token == 0 || staged.staging_token != valid_token ||
        staged.release != last_release_ || staged.release.version.ToString() != last_release_.version.ToString() ||
        staged.staged_file.Path() != valid_path || !staged.staged_file.IsFile()) {
      co_return Fail<void>(UpdateErrorCode::InvalidState,
                           "StagedUpdate is invalid, expired, or its staged file is missing");
    }

    bool expected = false;
    if (!in_flight_.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
      co_return Fail<void>(UpdateErrorCode::Busy, "Another updater operation is already running");
    }
    struct Guard {
      std::atomic<bool>& flag;
      ~Guard() { flag.store(false, std::memory_order_release); }
    } guard{in_flight_};

    phase_.store(UpdaterPhase::Installing, std::memory_order_relaxed);

    // TOCTOU protection: re-verify SHA-256 and Ed25519 immediately before handoff.
    auto rehash = co_await workers_.Run([file = staged.staged_file](std::stop_token stop) {
      return ComputeFileSha256Sync(file, stop);
    });
    if (!rehash.Succeeded()) {
      phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
      co_return UpdateResult<void>::Failure(rehash.Error());
    }
    if (!ConstantTimeEquals(rehash.Value(), valid_sha)) {
      phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
      co_return Fail<void>(UpdateErrorCode::HashMismatch,
                           "Staged update file changed on disk since verification (TOCTOU protection)");
    }

    auto sig_ok = VerifyReleaseAssetSignature(staged.release, cfg->verification);
    if (!sig_ok.Succeeded()) {
      phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
      co_return sig_ok;
    }

    if (capabilities_.portable_root && (options.portable_startup_timeout.count() < 0 ||
        options.portable_startup_timeout > std::chrono::hours(1))) {
      phase_ = UpdaterPhase::ReadyToInstall;
      co_return Fail<void>(UpdateErrorCode::InvalidArgument, "Portable startup timeout must be between 0 and 3600 seconds");
    }
    auto finish = [&](UpdateResult<InstallStatus> status) {
      if (options.after_install) options.after_install(status);
      return status.Succeeded() ? UpdateResult<void>::Success() : UpdateResult<void>::Failure(status.Error());
    };
    bool proceed = true;
    try {
      if (options.before_install) proceed = co_await options.before_install();
      if (proceed && options.before_quit) proceed = co_await options.before_quit();
    } catch (...) {
      phase_ = UpdaterPhase::Failed;
      co_return finish(Fail<InstallStatus>(UpdateErrorCode::InstallFailed, "Installation preparation failed"));
    }
    if (!proceed) {
      phase_ = UpdaterPhase::ReadyToInstall;
      co_return finish(Fail<InstallStatus>(UpdateErrorCode::Cancelled, "Installation cancelled by application"));
    }

    const auto root_opt = ResolveStagingRoot();
    if (!root_opt) {
      phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
      co_return finish(Fail<InstallStatus>(UpdateErrorCode::Io, "Unable to resolve updater staging root"));
    }
    const File state_file = DefaultStateFile(*root_opt);

    PersistedUpdateState pending{
        .status = PostUpdateStatus::None,
        .from_version = cfg->current_version,
        .to_version = staged.release.version,
        .diagnostic = "Update handoff initiated",
        .staged_path = staged.staged_file.Path(),
    };
    const bool portable = capabilities_.portable_root.has_value();
    const auto previous = portable ? LoadPersistedState(state_file) : PersistedUpdateState{};
    if (previous.status == PostUpdateStatus::Succeeded && !previous.backup_path.empty()) {
      phase_ = UpdaterPhase::ReadyToInstall;
      co_return finish(Fail<InstallStatus>(UpdateErrorCode::Busy, "Confirm the previous portable update first"));
    }
    if (!portable) SavePersistedState(state_file, pending);

    PlatformHandoffRequest req{
        .staged_file = staged.staged_file,
        .release = staged.release,
        .current_version = cfg->current_version,
        .staging_root = *root_opt,
        .state_file = state_file,
        .options = {.relaunch_after_install = options.relaunch_after_install,
                    .quit_application = options.quit_application, .windows_ui_mode = options.windows_ui_mode,
                    .portable_startup_timeout = options.portable_startup_timeout},
        .verified_sha256 = valid_sha,
        .verified_size = last_staged_size_,
        .max_package_bytes = cfg->verification.max_package_bytes,
        .portable_root = capabilities_.portable_root,
        .portable_id = capabilities_.portable_id,
    };

    auto job = [req](std::stop_token) mutable {
      bool scheduled = false;
      req.restart_scheduled = &scheduled;
      auto result = PlatformLaunchHandoff(req);
      return std::make_pair(std::move(result), scheduled);
    };
    auto [launched, scheduled] = co_await workers_.Run(std::move(job));
    if (!launched.Succeeded()) {
      pending.status = PostUpdateStatus::Failed;
      pending.diagnostic = launched.Error().message;
      if (!portable) SavePersistedState(state_file, pending);
      phase_.store(UpdaterPhase::Failed, std::memory_order_relaxed);
      co_return finish(UpdateResult<InstallStatus>::Failure(launched.Error()));
    }

    if (portable) {
      last_staged_token_ = 0;
      SavePersistedState(state_file, pending);
    }
    InstallStatus status = InstallStatus::HandoffStarted;
    if (staged.release.asset.format == PackageFormat::LinuxDeb ||
        staged.release.asset.format == PackageFormat::LinuxRpm) {
      pending.status = PostUpdateStatus::Succeeded;
      pending.diagnostic = scheduled ? "System package installed, restart scheduled" :
                                       "System package installed, manual restart required";
      SavePersistedState(state_file, pending);
      last_staged_token_ = 0;
      staged.staged_file.Delete();
      status = scheduled ? InstallStatus::Installed : InstallStatus::RestartRequired;
      phase_ = scheduled ? UpdaterPhase::Installed : UpdaterPhase::RestartRequired;
    }
    if (options.after_install) options.after_install(UpdateResult<InstallStatus>::Success(status));
    if (options.quit_application) {
      try {
        UseApplication().Quit();
      } catch (...) {
      }
    }

    co_return UpdateResult<void>::Success();
  }

private:
  Task<UpdateResult<HttpResponse>> SendWithSafeRedirectsAsync(
      std::string url,
      std::vector<HttpHeader> headers,
      const UpdaterConfig& cfg,
      bool is_download, GitHubRequest kind = GitHubRequest::None, std::uint64_t id = 0) {
    const auto* gh = std::get_if<GitHubReleasesSource>(&cfg.source);
    if (kind != GitHubRequest::None) {
      if (!gh || (kind == GitHubRequest::Asset && id && url != AssetUrl(*gh, id))) {
        co_return Fail<HttpResponse>(UpdateErrorCode::InvalidArgument, "Invalid GitHub asset endpoint");
      }
      if (kind != GitHubRequest::Asset || id) {
        auto api_headers = GitHubHeaders(*gh, kind);
        headers.insert(headers.end(), api_headers.begin(), api_headers.end());
      }
    }
    std::string current_url = url;
    auto current_headers = headers;
    bool renewed = false;
    bool redirected = false;

    for (int hop = 0; hop <= kMaxRedirects; ++hop) {
      auto url_ok = ValidateUrlAgainstPolicy(current_url, cfg.verification);
      if (!url_ok.Succeeded()) {
        co_return UpdateResult<HttpResponse>::Failure(url_ok.Error());
      }

      HttpRequest req;
      req.url = current_url;
      req.method = HttpMethod::Get;
      req.headers = current_headers;
      req.redirect_policy = HttpRedirectPolicy::Manual;
      req.proxy = cfg.proxy;
      if (is_download) {
        req.timeout = std::nullopt;
        req.read_idle_timeout = cfg.download_idle_timeout;
        req.max_response_bytes = cfg.verification.max_package_bytes;
      } else {
        req.timeout = cfg.request_timeout;
        req.max_response_bytes = cfg.verification.max_manifest_bytes;
      }

      std::optional<Task<HttpResult<HttpResponse>>> operation;
      try {
        operation.emplace(http_.SendAsync(std::move(req)));
      } catch (const std::invalid_argument&) {
        co_return Fail<HttpResponse>(UpdateErrorCode::InvalidArgument, "Invalid HTTP request");
      }
      auto sent = co_await std::move(*operation);
      if (!sent.Succeeded()) {
        const auto& err = sent.Error();
        UpdateErrorCode code = UpdateErrorCode::Network;
        if (err.code == HttpErrorCode::Timeout) code = UpdateErrorCode::Timeout;
        else if (err.code == HttpErrorCode::Unsupported) code = UpdateErrorCode::Unsupported;
        if (gh) co_return Fail<HttpResponse>(code, "GitHub transport request failed");
        co_return UpdateResult<HttpResponse>::Failure(UpdateError{
            .code = code,
            .message = "HTTP request failed: " + err.message,
            .http_error = err,
        });
      }

      HttpResponse resp = std::move(sent).Value();
      const int status = resp.StatusCode();
      if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
        const auto loc = FindHeaderValue(resp.Headers(), "Location");
        if (!loc) {
          co_return Fail<HttpResponse>(UpdateErrorCode::Network, "HTTP redirect missing Location header");
        }
        const auto next_url = ResolveRedirectUrl(current_url, *loc);
        if (!next_url) {
          co_return Fail<HttpResponse>(UpdateErrorCode::Network, "HTTP redirect Location URL is invalid");
        }
        const auto old_uri = Uri::Parse(current_url);
        const auto new_uri = Uri::Parse(*next_url);
        if (!old_uri || !new_uri) {
          co_return Fail<HttpResponse>(UpdateErrorCode::Network, "Failed to parse redirect URI");
        }
        // Never allow HTTPS -> HTTP protocol downgrade on redirect.
        if (EqualsInsensitive(old_uri->Scheme(), "https") && !EqualsInsensitive(new_uri->Scheme(), "https")) {
          co_return Fail<HttpResponse>(UpdateErrorCode::Network,
                                       "Rejected insecure HTTPS-to-HTTP redirect downgrade");
        }
        // Strip Authorization / Cookie credentials when crossing origins.
        redirected = true;
        if (!SameOrigin(*old_uri, *new_uri) || kind == GitHubRequest::Asset) {
          std::erase_if(current_headers, [](const HttpHeader& h) {
            return EqualsInsensitive(h.name, "Authorization") || EqualsInsensitive(h.name, "Cookie") ||
                   EqualsInsensitive(h.name, "Proxy-Authorization") || EqualsInsensitive(h.name, "Cookie2");
          });
        }
        current_url = *next_url;
        continue;
      }

      if (kind != GitHubRequest::None && status >= 400 && !(is_download && status == 416)) {
        const bool limited = FindHeaderValue(resp.Headers(), "X-RateLimit-Remaining") == "0" ||
                             FindHeaderValue(resp.Headers(), "Retry-After").has_value();
        if (kind == GitHubRequest::Asset && id && redirected && !limited &&
            (status == 401 || status == 403 || status == 410 || status == 618)) {
          if (renewed) {
            co_return UpdateResult<HttpResponse>::Failure(UpdateError{
                .code = UpdateErrorCode::DownloadUrlExpired, .message = "Redirected GitHub download URL expired",
                .http_status = status});
          }
          current_url = url;
          current_headers = headers;
          renewed = true;
          redirected = false;
          continue;
        }
        co_return UpdateResult<HttpResponse>::Failure(
            GitHubFailure(kind, gh->bearer_token && !gh->bearer_token->empty(), status, limited));
      }
      co_return UpdateResult<HttpResponse>::Success(std::move(resp));
    }

    co_return Fail<HttpResponse>(UpdateErrorCode::Network, "Exceeded maximum HTTP redirect limit");
  }

  Task<UpdateResult<Bytes>> FetchSmallBytesAsync(
      std::string url,
      std::vector<HttpHeader> headers,
      const UpdaterConfig& cfg, GitHubRequest kind = GitHubRequest::None, std::uint64_t id = 0) {
    auto resp_res = co_await SendWithSafeRedirectsAsync(std::move(url), std::move(headers), cfg, false, kind, id);
    if (!resp_res.Succeeded()) {
      co_return UpdateResult<Bytes>::Failure(resp_res.Error());
    }
    HttpResponse resp = std::move(resp_res).Value();
    if (resp.StatusCode() < 200 || resp.StatusCode() >= 300) {
      co_return UpdateResult<Bytes>::Failure(UpdateError{
          .code = UpdateErrorCode::HttpStatus,
          .message = "Update feed request returned HTTP " + std::to_string(resp.StatusCode()),
          .http_status = resp.StatusCode(),
      });
    }
    auto body = co_await resp.ReadBytesAsync();
    if (!body.Succeeded()) {
      if (kind != GitHubRequest::None) co_return Fail<Bytes>(UpdateErrorCode::DownloadInterrupted, "Asset read failed");
      co_return UpdateResult<Bytes>::Failure(UpdateError{
          .code = UpdateErrorCode::Network,
          .message = "Failed to read update feed response body: " + body.Error().message,
          .io_error = body.Error(),
      });
    }
    co_return UpdateResult<Bytes>::Success(std::move(body).Value());
  }

  Task<UpdateResult<std::optional<ReleaseInfo>>> FetchJsonManifestAsync(
      std::string url,
      std::vector<HttpHeader> headers,
      const UpdaterConfig& cfg) {
    auto body = co_await FetchSmallBytesAsync(std::move(url), std::move(headers), cfg);
    if (!body.Succeeded()) {
      co_return UpdateResult<std::optional<ReleaseInfo>>::Failure(body.Error());
    }
    const std::string_view text(reinterpret_cast<const char*>(body.Value().data()), body.Value().size());
    co_return ParseCanonicalManifest(text, capabilities_, cfg.channel, cfg.allow_prerelease);
  }

  Task<UpdateResult<Bytes>> FetchGitHubAssetAsync(
      const GitHubReleaseCandidate::AssetEntry& entry, const GitHubReleasesSource& gh, const UpdaterConfig& cfg) {
    ReleaseAsset asset;
    auto bound = BindGitHubAsset(asset, entry, gh, false);
    if (!bound.Succeeded()) co_return UpdateResult<Bytes>::Failure(bound.Error());
    auto result = co_await FetchSmallBytesAsync(asset.url, {}, cfg, GitHubRequest::Asset, entry.id);
    if (!result.Succeeded()) co_return result;
    if (entry.size && *entry.size != result.Value().size()) {
      co_return Fail<Bytes>(UpdateErrorCode::DownloadInterrupted, "Incomplete GitHub asset");
    }
    if (!asset.sha256_hex.empty() && ComputeSha256Hex(result.Value()) != asset.sha256_hex) {
      co_return Fail<Bytes>(UpdateErrorCode::HashMismatch, "GitHub sidecar digest mismatch");
    }
    co_return result;
  }

  Task<UpdateResult<std::optional<ReleaseInfo>>> FetchGitHubReleaseAsync(
      const GitHubReleasesSource& gh, const UpdaterConfig& cfg) {
    using Result = UpdateResult<std::optional<ReleaseInfo>>;
    const auto repo = RepositoryUrl(gh);
    const auto url = repo + (cfg.allow_prerelease ? "/releases?per_page=15" : "/releases/latest");
    auto body = co_await FetchSmallBytesAsync(url, {}, cfg, GitHubRequest::Release);
    if (!body.Succeeded()) {
      if (body.Error().code == UpdateErrorCode::ReleaseUnavailable) {
        // GitHub uses the same 404 for a hidden repository and a missing release.
        auto probe = co_await FetchSmallBytesAsync(repo, {}, cfg, GitHubRequest::Repository);
        if (!probe.Succeeded()) co_return Result::Failure(probe.Error());
      }
      co_return Result::Failure(body.Error());
    }
    auto text = [](const Bytes& bytes) {
      return std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    };
    auto candidate = ParseGitHubReleasesResponse(text(body.Value()), cfg.allow_prerelease);
    if (!candidate.Succeeded()) co_return Result::Failure(candidate.Error());
    if (!candidate.Value()) co_return Result::Success(std::nullopt);
    const auto& rel = *candidate.Value();
    using Entry = GitHubReleaseCandidate::AssetEntry;
    auto find = [&](std::string_view name) -> const Entry* {
      for (const auto& item : rel.assets) {
        if (item.name == name) return &item;
      }
      return nullptr;
    };

    ReleaseInfo info;
    const Entry* package = nullptr;
    const auto* manifest = gh.manifest_asset_name ? find(*gh.manifest_asset_name) : nullptr;
    if (manifest) {
      auto bytes = co_await FetchGitHubAssetAsync(*manifest, gh, cfg);
      if (!bytes.Succeeded()) co_return Result::Failure(bytes.Error());
      auto parsed = ParseCanonicalManifest(text(bytes.Value()), capabilities_, cfg.channel, cfg.allow_prerelease);
      if (!parsed.Succeeded() || !parsed.Value()) co_return parsed;
      info = std::move(*parsed.Value());
      for (const auto& item : rel.assets) {
        if ((!item.download_url.empty() && info.asset.url == item.download_url) ||
            (item.id && (info.asset.url == AssetUrl(gh, item.id) || info.asset.url == item.api_url))) {
          package = &item;
          break;
        }
      }
      // External manifests may reference an independent host. Never attach GitHub credentials there.
      if (!package) co_return Result::Success(std::move(info));
    } else {
      auto matched = MatchGitHubReleaseAsset(rel, capabilities_, gh);
      if (!matched) {
        co_return Fail<std::optional<ReleaseInfo>>(UpdateErrorCode::NoCompatibleAsset,
                                                  "No compatible asset found in GitHub release");
      }
      package = find(matched->first.name);
      info.version = rel.version;
      info.channel = rel.prerelease ? "prerelease" : cfg.channel;
      info.published_at = rel.published_at;
      info.release_notes = rel.release_notes;
      info.release_notes_url = rel.html_url;
      info.asset.platform = capabilities_.platform;
      info.asset.architecture = capabilities_.architecture;
      info.asset.format = matched->second;
    }

    auto& asset = info.asset;
    auto bound = BindGitHubAsset(asset, *package, gh, manifest != nullptr);
    if (!bound.Succeeded()) co_return Result::Failure(bound.Error());
    if (manifest && !asset.sha256_hex.empty() && asset.ed25519_sig) co_return Result::Success(std::move(info));

    const Entry* sums = nullptr;
    if (gh.checksums_asset_name && !gh.checksums_asset_name->empty()) {
      sums = find(*gh.checksums_asset_name);
      if (!sums && *gh.checksums_asset_name == "SHA256SUMS") sums = find("SHA256SUMS.txt");
    }
    for (const auto* sidecar : {sums, find(package->name + ".sha256")}) {
      if (!sidecar) continue;
      auto bytes = co_await FetchGitHubAssetAsync(*sidecar, gh, cfg);
      if (!bytes.Succeeded()) co_return Result::Failure(bytes.Error());
      auto value = text(bytes.Value());
      auto digest = LookupSha256InChecksumsFile(value, package->name);
      if (!digest && sidecar != sums) {
        while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back()))) value.remove_suffix(1);
        if (value.size() == 64 && HexToBytes(value)) digest = ToLowerAscii(value);
        else co_return Fail<std::optional<ReleaseInfo>>(UpdateErrorCode::ManifestInvalid, "Invalid SHA-256 sidecar");
      }
      if (digest) {
        if (!asset.sha256_hex.empty() && *digest != asset.sha256_hex) {
          co_return Fail<std::optional<ReleaseInfo>>(UpdateErrorCode::HashMismatch, "Asset checksums disagree");
        }
        asset.sha256_hex = *digest;
      }
    }
    if (!asset.ed25519_sig) {
      const auto* sig = find(package->name + ".sig");
      if (!sig && gh.checksums_signature_asset_name) sig = find(*gh.checksums_signature_asset_name);
      if (sig) {
        auto bytes = co_await FetchGitHubAssetAsync(*sig, gh, cfg);
        if (!bytes.Succeeded()) co_return Result::Failure(bytes.Error());
        auto value = text(bytes.Value());
        while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back()))) value.remove_suffix(1);
        asset.ed25519_sig = std::string(value);
      }
    }
    co_return Result::Success(std::move(info));
  }

  const UpdaterCapabilities host_;
  UpdaterCapabilities capabilities_;
  HttpClient http_;
  WorkerSequence workers_;

  mutable std::mutex mutex_;
  std::optional<UpdaterConfig> config_;
  std::uint64_t last_staged_token_ = 0;
  std::string last_staged_path_;
  std::string last_staged_sha256_;
  std::uint64_t last_staged_size_ = 0;
  ReleaseInfo last_release_;

  std::atomic<bool> in_flight_{false};
  std::atomic<UpdaterPhase> phase_{UpdaterPhase::Idle};
  std::atomic<std::uint64_t> next_token_{1};
};

} // namespace detail

DesktopUpdater::DesktopUpdater(std::shared_ptr<detail::UpdaterService> service)
    : service_(std::move(service)) {}

DesktopUpdater::~DesktopUpdater() = default;

UpdaterCapabilities DesktopUpdater::Capabilities() const noexcept {
  return service_->Capabilities();
}

UpdaterPhase DesktopUpdater::Phase() const noexcept {
  return service_->Phase();
}

UpdateResult<void> DesktopUpdater::Configure(UpdaterConfig config) {
  return service_->Configure(std::move(config));
}

Task<UpdateResult<CheckResult>> DesktopUpdater::CheckForUpdateAsync() const {
  return service_->CheckForUpdateAsync();
}

Task<UpdateResult<StagedUpdate>> DesktopUpdater::DownloadAndVerifyAsync(
    ReleaseInfo release,
    std::function<void(DownloadProgress)> progress,
    DownloadOptions options) const {
  return service_->DownloadAndVerifyAsync(std::move(release), std::move(progress), options);
}

Task<UpdateResult<void>> DesktopUpdater::InstallAndRestartAsync(
    const StagedUpdate& staged,
    InstallOptions options) const {
  return service_->InstallAndRestartAsync(staged, std::move(options));
}

PostUpdateReport DesktopUpdater::LastUpdateReport() const {
  return service_->LastUpdateReport();
}

Task<void> DesktopUpdater::ConfirmUpdateHealthAsync() const {
  return service_->ConfirmUpdateHealthAsync();
}

Task<void> DesktopUpdater::CleanupStagingAsync() const {
  return service_->CleanupStagingAsync();
}

void Install(ApplicationContext& context) {
  auto service = std::make_shared<detail::UpdaterService>();
  context.Provide(std::shared_ptr<DesktopUpdater>(new DesktopUpdater(std::move(service))));
}

std::function<void(ApplicationContext&)> MakeInstallHook(UpdaterConfig config) {
  return [config = std::move(config)](ApplicationContext& context) mutable {
    auto service = std::make_shared<detail::UpdaterService>();
    auto configured = service->Configure(std::move(config));
    if (!configured.Succeeded()) {
      throw std::invalid_argument(configured.Error().message);
    }
    context.Provide(std::shared_ptr<DesktopUpdater>(new DesktopUpdater(std::move(service))));
  };
}

} // namespace huxerui::desktopupdater
