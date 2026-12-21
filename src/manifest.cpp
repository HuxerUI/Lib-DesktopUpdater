#include "updater_internal.h"

#include <algorithm>
#include <cctype>

namespace huxerui::desktopupdater {

std::string CanonicalSignaturePayload(const SemVer& version, const ReleaseAsset& asset) {
  std::string sha_lower = asset.sha256_hex;
  for (char& c : sha_lower) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  const std::uint64_t size = asset.size_bytes.value_or(0);
  return "huxerui-update-v1\n" + version.ToString() + "\n" +
         std::string(ToString(asset.platform)) + "\n" +
         std::string(ToString(asset.architecture)) + "\n" +
         std::string(ToString(asset.format)) + "\n" +
         sha_lower + "\n" + std::to_string(size);
}

namespace detail {

namespace {

std::string ToLowerAscii(std::string_view s) {
  std::string out(s);
  for (char& c : out) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return out;
}

bool EndsWithInsensitive(std::string_view text, std::string_view suffix) {
  if (text.size() < suffix.size()) return false;
  const std::size_t off = text.size() - suffix.size();
  for (std::size_t i = 0; i < suffix.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(text[off + i])) !=
        std::tolower(static_cast<unsigned char>(suffix[i]))) {
      return false;
    }
  }
  return true;
}

bool ContainsInsensitive(std::string_view text, std::string_view needle) {
  if (needle.empty()) return true;
  const std::string t = ToLowerAscii(text);
  const std::string n = ToLowerAscii(needle);
  return t.find(n) != std::string::npos;
}

std::string ExtractLowerHost(const Uri& uri) {
  const auto auth = uri.Authority();
  if (!auth || auth->empty()) return {};
  std::string_view host = *auth;
  if (const std::size_t at = host.rfind('@'); at != std::string_view::npos) {
    host = host.substr(at + 1);
  }
  if (!host.empty() && host.front() == '[') {
    const std::size_t close = host.find(']');
    if (close != std::string_view::npos) {
      return ToLowerAscii(host.substr(1, close - 1));
    }
    return {};
  }
  if (const std::size_t colon = host.rfind(':'); colon != std::string_view::npos) {
    host = host.substr(0, colon);
  }
  return ToLowerAscii(host);
}

bool IsValidSha256Hex(std::string_view hex) noexcept {
  if (hex.size() != 64) return false;
  for (char c : hex) {
    const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    if (!ok) return false;
  }
  return true;
}

bool FormatSupportedByEnv(PackageFormat fmt, const UpdaterCapabilities& env) {
  return std::find(env.supported_formats.begin(), env.supported_formats.end(), fmt) != env.supported_formats.end();
}

std::optional<PackageFormat> InferFormatFromAssetName(std::string_view name, PlatformKind platform) {
  switch (platform) {
    case PlatformKind::Windows:
      if (EndsWithInsensitive(name, ".exe")) return PackageFormat::WindowsSetupExe;
      if (EndsWithInsensitive(name, ".zip")) return PackageFormat::PortableZip;
      if (EndsWithInsensitive(name, ".tar.gz") || EndsWithInsensitive(name, ".tgz")) return PackageFormat::TarGzip;
      return std::nullopt;
    case PlatformKind::MacOS:
      if (EndsWithInsensitive(name, ".dmg")) return PackageFormat::MacOsDmg;
      if (EndsWithInsensitive(name, ".zip")) return PackageFormat::MacOsAppZip;
      if (EndsWithInsensitive(name, ".tar.gz") || EndsWithInsensitive(name, ".tgz")) return PackageFormat::TarGzip;
      return std::nullopt;
    case PlatformKind::Linux:
      if (EndsWithInsensitive(name, ".deb")) return PackageFormat::LinuxDeb;
      if (EndsWithInsensitive(name, ".rpm") && !EndsWithInsensitive(name, ".src.rpm")) return PackageFormat::LinuxRpm;
      if (EndsWithInsensitive(name, ".appimage")) return PackageFormat::LinuxAppImage;
      if (EndsWithInsensitive(name, ".tar.gz") || EndsWithInsensitive(name, ".tgz")) return PackageFormat::TarGzip;
      if (EndsWithInsensitive(name, ".zip")) return PackageFormat::PortableZip;
      return std::nullopt;
    default:
      return std::nullopt;
  }
}

bool NameMatchesArch(std::string_view name, Architecture arch) {
  const bool has_arm64 = ContainsInsensitive(name, "arm64") || ContainsInsensitive(name, "aarch64");
  const bool has_x64 = ContainsInsensitive(name, "x86_64") || ContainsInsensitive(name, "amd64") ||
                       ContainsInsensitive(name, "x64");
  const bool has_x86 = ContainsInsensitive(name, "i386") || ContainsInsensitive(name, "i686") ||
                       ContainsInsensitive(name, "win32") || ContainsInsensitive(name, "x86");
  const bool has_universal = ContainsInsensitive(name, "universal");

  if (has_universal) return true;
  if (!has_arm64 && !has_x64 && !has_x86) return true; // No arch token -> neutral candidate

  switch (arch) {
    case Architecture::Arm64: return has_arm64;
    case Architecture::X64: return has_x64;
    case Architecture::X86: return has_x86 && !has_x64;
    case Architecture::Unknown: return false;
  }
  return false;
}

bool NameConflictsWithPlatform(std::string_view name, PlatformKind platform) {
  const bool mentions_win = ContainsInsensitive(name, "win") || ContainsInsensitive(name, "windows");
  const bool mentions_mac = ContainsInsensitive(name, "mac") || ContainsInsensitive(name, "macos") ||
                            ContainsInsensitive(name, "darwin") || ContainsInsensitive(name, "osx");
  const bool mentions_linux = ContainsInsensitive(name, "linux");
  switch (platform) {
    case PlatformKind::Windows: return (mentions_mac || mentions_linux) && !mentions_win;
    case PlatformKind::MacOS: return (mentions_win || mentions_linux) && !mentions_mac;
    case PlatformKind::Linux: return (mentions_win || mentions_mac) && !mentions_linux;
    default: return true;
  }
}

int FormatPriorityForPlatform(PackageFormat fmt, PlatformKind platform) {
  if (platform == PlatformKind::Windows) {
    if (fmt == PackageFormat::WindowsSetupExe) return 100;
    if (fmt == PackageFormat::PortableZip) return 50;
    if (fmt == PackageFormat::TarGzip) return 20;
  } else if (platform == PlatformKind::MacOS) {
    if (fmt == PackageFormat::MacOsDmg) return 100;
    if (fmt == PackageFormat::MacOsAppZip) return 70;
    if (fmt == PackageFormat::TarGzip) return 20;
  } else if (platform == PlatformKind::Linux) {
    if (fmt == PackageFormat::LinuxDeb || fmt == PackageFormat::LinuxRpm) return 120;
    if (fmt == PackageFormat::LinuxAppImage) return 100;
    if (fmt == PackageFormat::TarGzip) return 40;
    if (fmt == PackageFormat::PortableZip) return 20;
  }
  return 0;
}

std::optional<GitHubReleaseCandidate> ParseSingleGitHubRelease(const JsonValue& obj) {
  if (!obj.IsObject()) return std::nullopt;
  if (const auto* draft = obj.Find("draft"); draft && draft->AsBool().value_or(false)) {
    return std::nullopt;
  }
  const auto* tag_val = obj.Find("tag_name");
  if (!tag_val || !tag_val->AsString()) return std::nullopt;
  const auto ver = SemVer::Parse(*tag_val->AsString(), /*allow_v_prefix=*/true);
  if (!ver) return std::nullopt;

  GitHubReleaseCandidate c;
  c.version = *ver;
  c.tag_name = std::string(*tag_val->AsString());
  if (const auto* pre = obj.Find("prerelease"); pre && pre->AsBool()) {
    c.prerelease = *pre->AsBool();
  }
  if (ver->IsPrerelease()) {
    c.prerelease = true;
  }
  if (const auto* pub = obj.Find("published_at"); pub && pub->AsString()) {
    c.published_at = std::string(*pub->AsString());
  }
  if (const auto* body = obj.Find("body"); body && body->AsString()) {
    c.release_notes = std::string(*body->AsString());
  }
  if (const auto* html = obj.Find("html_url"); html && html->AsString()) {
    c.html_url = std::string(*html->AsString());
  }
  if (const auto* assets = obj.Find("assets"); assets && assets->IsArray()) {
    for (const auto& item : std::get<JsonValue::Array>(assets->data)) {
      if (!item.IsObject()) continue;
      const auto* name = item.Find("name");
      const auto* url = item.Find("browser_download_url");
      if (!name || !name->AsString() || name->AsString()->empty()) continue;
      GitHubReleaseCandidate::AssetEntry entry;
      entry.name = std::string(*name->AsString());
      if (url && url->AsString()) entry.download_url = *url->AsString();
      if (const auto* id = item.Find("id")) entry.id = id->AsUInt64().value_or(0);
      if (const auto* api = item.Find("url"); api && api->AsString()) entry.api_url = *api->AsString();
      if (const auto* digest = item.Find("digest"); digest && digest->AsString()) entry.digest = *digest->AsString();
      if (entry.download_url.empty() && !entry.id) continue;
      if (const auto* sz = item.Find("size"); sz && sz->AsUInt64()) {
        entry.size = *sz->AsUInt64();
      }
      c.assets.push_back(std::move(entry));
    }
  }
  return c;
}

} // namespace

UpdateResult<void> ValidateUrlAgainstPolicy(std::string_view url, const VerificationPolicy& policy) {
  const auto parsed = Uri::Parse(url);
  if (!parsed || !parsed->Authority() || parsed->Authority()->find('@') != std::string_view::npos ||
      url.find_first_of("\\\r\n\t ") != std::string_view::npos || url.find('\0') != std::string_view::npos) {
    return Fail<void>(UpdateErrorCode::InvalidArgument, "Invalid update URL");
  }
  const std::string scheme = ToLowerAscii(parsed->Scheme());
  if (scheme != "https" && scheme != "http") {
    return Fail<void>(UpdateErrorCode::InvalidArgument, "Update URL must use http or https scheme");
  }
  if (policy.require_https && scheme != "https") {
    return Fail<void>(UpdateErrorCode::InvalidArgument, "Update URL must use HTTPS under current VerificationPolicy");
  }
  const std::string host = ExtractLowerHost(*parsed);
  if (host.empty()) {
    return Fail<void>(UpdateErrorCode::InvalidArgument, "Update URL is missing a valid host");
  }
  if (!policy.allowed_hosts.empty()) {
    bool allowed = false;
    for (const auto& h : policy.allowed_hosts) {
      if (ToLowerAscii(h) == host) {
        allowed = true;
        break;
      }
    }
    if (!allowed) {
      return Fail<void>(UpdateErrorCode::InvalidArgument,
                        "Update URL host is not in VerificationPolicy::allowed_hosts");
    }
  }
  return UpdateResult<void>::Success();
}

std::optional<PlatformKind> ParsePlatformKind(std::string_view text) noexcept {
  const std::string s = ToLowerAscii(text);
  if (s == "windows" || s == "win") return PlatformKind::Windows;
  if (s == "macos" || s == "darwin" || s == "osx") return PlatformKind::MacOS;
  if (s == "linux") return PlatformKind::Linux;
  if (s == "android") return PlatformKind::Android;
  if (s == "ios") return PlatformKind::IOS;
  if (s == "web") return PlatformKind::Web;
  return std::nullopt;
}

std::optional<Architecture> ParseArchitecture(std::string_view text) noexcept {
  const std::string s = ToLowerAscii(text);
  if (s == "x64" || s == "x86_64" || s == "amd64") return Architecture::X64;
  if (s == "arm64" || s == "aarch64") return Architecture::Arm64;
  if (s == "x86" || s == "i386" || s == "i686") return Architecture::X86;
  return std::nullopt;
}

std::optional<PackageFormat> ParsePackageFormat(std::string_view text) noexcept {
  const std::string s = ToLowerAscii(text);
  if (s == "windows_setup_exe" || s == "setup_exe" || s == "exe") return PackageFormat::WindowsSetupExe;
  if (s == "macos_dmg" || s == "dmg") return PackageFormat::MacOsDmg;
  if (s == "linux_deb" || s == "deb") return PackageFormat::LinuxDeb;
  if (s == "linux_rpm" || s == "rpm") return PackageFormat::LinuxRpm;
  if (s == "linux_appimage" || s == "appimage") return PackageFormat::LinuxAppImage;
  if (s == "macos_app_zip" || s == "app_zip") return PackageFormat::MacOsAppZip;
  if (s == "portable_zip" || s == "zip") return PackageFormat::PortableZip;
  if (s == "tar_gzip" || s == "tar.gz" || s == "tgz") return PackageFormat::TarGzip;
  return std::nullopt;
}

UpdateResult<std::optional<ReleaseInfo>> ParseCanonicalManifest(
    std::string_view json_text,
    const UpdaterCapabilities& env,
    std::string_view expected_channel,
    bool allow_prerelease) {
  auto parsed = ParseJson(json_text);
  if (!parsed.Succeeded()) return UpdateResult<std::optional<ReleaseInfo>>::Failure(parsed.Error());

  const JsonValue& root = parsed.Value();
  if (!root.IsObject()) {
    return Fail<std::optional<ReleaseInfo>>(UpdateErrorCode::ManifestInvalid, "Manifest root must be a JSON object");
  }

  if (const auto* schema = root.Find("schema_version")) {
    const auto sv = schema->AsUInt64();
    if (!sv || *sv != 1) {
      return Fail<std::optional<ReleaseInfo>>(UpdateErrorCode::ManifestInvalid,
                                              "Unsupported manifest schema_version (expected 1)");
    }
  }

  const auto* version_val = root.Find("version");
  if (!version_val || !version_val->AsString()) {
    return Fail<std::optional<ReleaseInfo>>(UpdateErrorCode::ManifestInvalid, "Manifest missing 'version' string");
  }
  const auto version = SemVer::Parse(*version_val->AsString(), /*allow_v_prefix=*/true);
  if (!version) {
    return Fail<std::optional<ReleaseInfo>>(UpdateErrorCode::ManifestInvalid, "Manifest 'version' is not valid SemVer");
  }

  std::string channel = "stable";
  if (const auto* ch = root.Find("channel"); ch && ch->AsString()) {
    channel = std::string(*ch->AsString());
  }
  if (!expected_channel.empty() && ToLowerAscii(channel) != ToLowerAscii(expected_channel)) {
    return UpdateResult<std::optional<ReleaseInfo>>::Success(std::nullopt);
  }
  if (version->IsPrerelease() && !allow_prerelease) {
    return UpdateResult<std::optional<ReleaseInfo>>::Success(std::nullopt);
  }

  const auto* assets_val = root.Find("assets");
  if (!assets_val || !assets_val->IsArray()) {
    return Fail<std::optional<ReleaseInfo>>(UpdateErrorCode::ManifestInvalid, "Manifest missing 'assets' array");
  }

  std::optional<ReleaseAsset> best_asset;
  int best_priority = -1;

  for (const auto& item : std::get<JsonValue::Array>(assets_val->data)) {
    if (!item.IsObject()) continue;
    const auto* plat_v = item.Find("platform");
    const auto* arch_v = item.Find("arch");
    const auto* fmt_v = item.Find("format");
    const auto* url_v = item.Find("url");
    if (!plat_v || !plat_v->AsString() || !arch_v || !arch_v->AsString() || !fmt_v || !fmt_v->AsString() ||
        !url_v || !url_v->AsString()) {
      continue;
    }

    const auto plat = ParsePlatformKind(*plat_v->AsString());
    const auto arch = ParseArchitecture(*arch_v->AsString());
    const auto fmt = ParsePackageFormat(*fmt_v->AsString());
    if (!plat || !arch || !fmt) continue;

    const bool universal_mac =
        (*plat == PlatformKind::MacOS && ToLowerAscii(*arch_v->AsString()) == "universal");
    if (*plat != env.platform) continue;
    if (!universal_mac && *arch != env.architecture) continue;
    if (!FormatSupportedByEnv(*fmt, env)) continue;

    ReleaseAsset asset;
    asset.platform = *plat;
    asset.architecture = *arch;
    asset.format = *fmt;
    asset.url = std::string(*url_v->AsString());
    if (const auto* sz = item.Find("size"); sz && sz->AsUInt64()) {
      asset.size_bytes = *sz->AsUInt64();
    }
    if (const auto* sha = item.Find("sha256"); sha && sha->AsString()) {
      asset.sha256_hex = ToLowerAscii(*sha->AsString());
    }
    if (const auto* sig = item.Find("ed25519_sig"); sig && sig->AsString() && !sig->AsString()->empty()) {
      asset.ed25519_sig = std::string(*sig->AsString());
    }
    if (const auto* kid = item.Find("key_id"); kid && kid->AsString() && !kid->AsString()->empty()) {
      asset.key_id = std::string(*kid->AsString());
    }
    if (const auto* bid = item.Find("bundle_id"); bid && bid->AsString() && !bid->AsString()->empty()) {
      asset.expected_bundle_id = std::string(*bid->AsString());
    }

    const int priority = FormatPriorityForPlatform(*fmt, env.platform);
    if (priority > best_priority) {
      best_priority = priority;
      best_asset = std::move(asset);
    }
  }

  if (!best_asset) {
    return Fail<std::optional<ReleaseInfo>>(
        UpdateErrorCode::NoCompatibleAsset,
        "No compatible asset found in manifest for " + std::string(ToString(env.platform)) + "/" +
            std::string(ToString(env.architecture)));
  }

  ReleaseInfo info;
  info.version = *version;
  info.channel = std::move(channel);
  if (const auto* pub = root.Find("published_at"); pub && pub->AsString()) {
    info.published_at = std::string(*pub->AsString());
  }
  if (const auto* notes = root.Find("release_notes"); notes && notes->AsString()) {
    info.release_notes = std::string(*notes->AsString());
  }
  if (const auto* notes_url = root.Find("release_notes_url"); notes_url && notes_url->AsString()) {
    info.release_notes_url = std::string(*notes_url->AsString());
  }
  if (const auto* mand = root.Find("mandatory"); mand && mand->AsBool()) {
    info.mandatory = *mand->AsBool();
  }
  if (const auto* min_v = root.Find("minimum_supported_version"); min_v && min_v->AsString()) {
    if (auto parsed_min = SemVer::Parse(*min_v->AsString(), true)) {
      info.minimum_supported_version = *parsed_min;
    } else {
      return Fail<std::optional<ReleaseInfo>>(UpdateErrorCode::ManifestInvalid,
                                              "Invalid 'minimum_supported_version' in manifest");
    }
  }
  info.asset = std::move(*best_asset);
  return UpdateResult<std::optional<ReleaseInfo>>::Success(std::move(info));
}

UpdateResult<std::optional<GitHubReleaseCandidate>> ParseGitHubReleasesResponse(
    std::string_view json_text,
    bool allow_prerelease) {
  auto parsed = ParseJson(json_text);
  if (!parsed.Succeeded()) return UpdateResult<std::optional<GitHubReleaseCandidate>>::Failure(parsed.Error());

  const JsonValue& root = parsed.Value();
  if (root.IsObject()) {
    auto candidate = ParseSingleGitHubRelease(root);
    if (!candidate) {
      return UpdateResult<std::optional<GitHubReleaseCandidate>>::Success(std::nullopt);
    }
    if (candidate->prerelease && !allow_prerelease) {
      return UpdateResult<std::optional<GitHubReleaseCandidate>>::Success(std::nullopt);
    }
    return UpdateResult<std::optional<GitHubReleaseCandidate>>::Success(std::move(candidate));
  }

  if (root.IsArray()) {
    std::optional<GitHubReleaseCandidate> best;
    for (const auto& item : std::get<JsonValue::Array>(root.data)) {
      auto c = ParseSingleGitHubRelease(item);
      if (!c) continue;
      if (c->prerelease && !allow_prerelease) continue;
      if (!best || c->version > best->version) {
        best = std::move(c);
      }
    }
    return UpdateResult<std::optional<GitHubReleaseCandidate>>::Success(std::move(best));
  }

  return Fail<std::optional<GitHubReleaseCandidate>>(UpdateErrorCode::ManifestInvalid,
                                                     "Unexpected GitHub Releases JSON root type");
}

std::optional<std::pair<GitHubReleaseCandidate::AssetEntry, PackageFormat>> MatchGitHubReleaseAsset(
    const GitHubReleaseCandidate& candidate,
    const UpdaterCapabilities& env,
    const GitHubReleasesSource& source) {
  std::optional<std::pair<GitHubReleaseCandidate::AssetEntry, PackageFormat>> best;
  int best_score = -1;

  for (const auto& asset : candidate.assets) {
    const auto fmt = InferFormatFromAssetName(asset.name, env.platform);
    if (!fmt || !FormatSupportedByEnv(*fmt, env)) continue;

    if (source.asset_filter) {
      if (!source.asset_filter(asset.name, env.platform, env.architecture, *fmt)) continue;
    } else {
      if (*fmt != PackageFormat::LinuxDeb && *fmt != PackageFormat::LinuxRpm &&
          NameConflictsWithPlatform(asset.name, env.platform)) continue;
      if (!NameMatchesArch(asset.name, env.architecture)) continue;
    }

    int score = FormatPriorityForPlatform(*fmt, env.platform);
    if (ContainsInsensitive(asset.name, ToString(env.architecture)) ||
        (env.architecture == Architecture::X64 &&
         (ContainsInsensitive(asset.name, "amd64") || ContainsInsensitive(asset.name, "x86_64"))) ||
        (env.architecture == Architecture::Arm64 && ContainsInsensitive(asset.name, "aarch64"))) {
      score += 10;
    }
    if (ContainsInsensitive(asset.name, ToString(env.platform))) score += 5;

    if (score > best_score) {
      best_score = score;
      best = std::make_pair(asset, *fmt);
    }
  }
  return best;
}

std::optional<std::string> LookupSha256InChecksumsFile(std::string_view checksums_text, std::string_view asset_name) {
  std::size_t pos = 0;
  while (pos < checksums_text.size()) {
    const std::size_t nl = checksums_text.find('\n', pos);
    std::string_view line =
        nl == std::string_view::npos ? checksums_text.substr(pos) : checksums_text.substr(pos, nl - pos);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    pos = nl == std::string_view::npos ? checksums_text.size() : nl + 1;

    while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) line.remove_prefix(1);
    if (line.size() < 66 || line.front() == '#') continue;

    const std::string_view hash_part = line.substr(0, 64);
    if (!IsValidSha256Hex(hash_part)) continue;

    std::string_view rest = line.substr(64);
    if (rest.empty() || (rest.front() != ' ' && rest.front() != '\t')) continue;
    while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) rest.remove_prefix(1);
    if (!rest.empty() && rest.front() == '*') rest.remove_prefix(1); // Binary mode marker in sha256sum
    if (rest.starts_with("./")) rest.remove_prefix(2);

    // Strip any directory prefix on filename column to match asset basename safely.
    if (const std::size_t slash = rest.find_last_of("/\\"); slash != std::string_view::npos) {
      rest = rest.substr(slash + 1);
    }
    if (rest == asset_name) {
      return ToLowerAscii(hash_part);
    }
  }
  return std::nullopt;
}

UpdateResult<void> VerifyReleaseAssetSignature(const ReleaseInfo& release, const VerificationPolicy& policy) {
  if (!policy.require_ed25519_signature) {
    return UpdateResult<void>::Success();
  }
  if (policy.public_keys.empty()) {
    return Fail<void>(UpdateErrorCode::InvalidArgument,
                      "VerificationPolicy requires Ed25519 signatures but no public_keys are configured");
  }
  if (!release.asset.ed25519_sig || release.asset.ed25519_sig->empty()) {
    return Fail<void>(UpdateErrorCode::SignatureInvalid, "Release asset is missing required Ed25519 signature");
  }

  const std::string payload = CanonicalSignaturePayload(release.version, release.asset);
  const auto payload_bytes = std::as_bytes(std::span{payload.data(), payload.size()});

  // First try keys matching key_id (if declared), then fall back to all pinned keys for smooth rotation.
  if (release.asset.key_id && !release.asset.key_id->empty()) {
    for (const auto& key : policy.public_keys) {
      if (key.key_id == *release.asset.key_id) {
        if (VerifyEd25519Signature(payload_bytes, *release.asset.ed25519_sig, key)) {
          return UpdateResult<void>::Success();
        }
      }
    }
  }
  for (const auto& key : policy.public_keys) {
    if (VerifyEd25519Signature(payload_bytes, *release.asset.ed25519_sig, key)) {
      return UpdateResult<void>::Success();
    }
  }

  return Fail<void>(UpdateErrorCode::SignatureInvalid,
                    "Ed25519 signature verification failed against all pinned public keys");
}

UpdateResult<void> ValidateReleaseCandidate(
    const ReleaseInfo& release,
    const SemVer& current_version,
    const VerificationPolicy& policy) {
  if (!policy.allow_downgrade && release.version <= current_version) {
    return Fail<void>(UpdateErrorCode::DowngradeRejected,
                      "Candidate version " + release.version.ToString() +
                          " is not newer than current version " + current_version.ToString());
  }

  auto url_ok = ValidateUrlAgainstPolicy(release.asset.url, policy);
  if (!url_ok.Succeeded()) return url_ok;

  if (release.asset.size_bytes && *release.asset.size_bytes > policy.max_package_bytes) {
    return Fail<void>(UpdateErrorCode::ManifestInvalid, "Declared update package size exceeds max_package_bytes");
  }

  if (policy.require_sha256 || release.asset.format == PackageFormat::LinuxDeb ||
      release.asset.format == PackageFormat::LinuxRpm) {
    if (!IsValidSha256Hex(release.asset.sha256_hex)) {
      return Fail<void>(UpdateErrorCode::ManifestInvalid, "Release asset is missing a valid 64-char SHA-256 digest");
    }
  } else if (!release.asset.sha256_hex.empty() && !IsValidSha256Hex(release.asset.sha256_hex)) {
    return Fail<void>(UpdateErrorCode::ManifestInvalid, "Release asset SHA-256 digest has invalid hex format");
  }

  return VerifyReleaseAssetSignature(release, policy);
}

} // namespace detail
} // namespace huxerui::desktopupdater
