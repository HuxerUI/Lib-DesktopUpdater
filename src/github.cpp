#include "github.h"

#include <algorithm>

namespace huxerui::desktopupdater::detail {

std::string RepositoryUrl(const GitHubReleasesSource& source) {
  auto base = source.api_base_url;
  while (base.ends_with('/')) base.pop_back();
  return base + "/repos/" + source.owner + "/" + source.repo;
}

std::string AssetUrl(const GitHubReleasesSource& source, std::uint64_t id) {
  return RepositoryUrl(source) + "/releases/assets/" + std::to_string(id);
}

UpdateResult<void> ValidateGitHubSource(const GitHubReleasesSource& source) {
  auto valid_segment = [](std::string_view value) {
    return !value.empty() && value != "." && value != ".." &&
           value.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") ==
               std::string_view::npos;
  };
  const auto base = Uri::Parse(source.api_base_url);
  if (!valid_segment(source.owner) || !valid_segment(source.repo) || !base ||
      source.api_base_url.find_first_of("?#") != std::string::npos) {
    return Fail<void>(UpdateErrorCode::InvalidArgument, "Invalid GitHub API base, owner or repository");
  }
  if (source.bearer_token && !source.bearer_token->empty() &&
      (base->Scheme() != "https" || std::any_of(source.bearer_token->begin(), source.bearer_token->end(),
                                                [](unsigned char c) { return c <= 32 || c >= 127; }))) {
    return Fail<void>(UpdateErrorCode::InvalidArgument, "GitHub authentication requires HTTPS and a valid bearer token");
  }
  return UpdateResult<void>::Success();
}

std::vector<HttpHeader> GitHubHeaders(const GitHubReleasesSource& source, GitHubRequest kind) {
  std::vector<HttpHeader> headers{
      {"Accept", kind == GitHubRequest::Asset ? "application/octet-stream" : "application/vnd.github+json"},
      {"X-GitHub-Api-Version", "2022-11-28"},
      {"User-Agent", "HuxerUI-DesktopUpdater/0.1"},
  };
  if (source.bearer_token && !source.bearer_token->empty()) {
    headers.push_back({"Authorization", "Bearer " + *source.bearer_token});
  }
  return headers;
}

UpdateError GitHubFailure(GitHubRequest kind, bool authenticated, int status, bool limited) {
  using Code = UpdateErrorCode;
  auto error = MakeError(Code::HttpStatus, "Update request returned HTTP " + std::to_string(status));
  if (status == 429 || (status == 403 && limited)) {
    error = MakeError(Code::RateLimited, "GitHub API rate limit exceeded");
  } else if (status == 401 || status == 403) {
    error = authenticated ? MakeError(Code::AuthenticationFailed, "GitHub rejected credentials or denied access")
                          : MakeError(Code::AuthenticationRequired, "No GitHub credentials supplied, access denied");
  } else if (status == 404) {
    if (kind == GitHubRequest::Asset) {
      error = MakeError(Code::AssetUnavailable, "GitHub release asset is missing or inaccessible");
    } else if (kind == GitHubRequest::Release) {
      error = MakeError(Code::ReleaseUnavailable, "GitHub release is missing or invisible");
    } else {
      error = authenticated ? MakeError(Code::RepositoryUnavailable, "GitHub repository is missing or inaccessible")
                            : MakeError(Code::AuthenticationRequired, "Repository missing or private, no token supplied");
    }
  }
  error.http_status = status;
  return error;
}

UpdateResult<void> BindGitHubAsset(ReleaseAsset& asset, const GitHubReleaseCandidate::AssetEntry& entry,
                                   const GitHubReleasesSource& source, bool manifest) {
  if (entry.id) {
    // The metadata URL may use a different hostname or repository alias. Only use the configured API.
    asset.github_asset = entry;
    asset.url = AssetUrl(source, entry.id);
    asset.github_asset->api_url = asset.url;
  } else {
    if (source.bearer_token && !source.bearer_token->empty()) {
      return Fail<void>(UpdateErrorCode::AssetUnavailable, "Authenticated GitHub asset has no stable ID");
    }
    asset.url = entry.download_url;
  }
  if (asset.size_bytes && entry.size && asset.size_bytes != entry.size) {
    return Fail<void>(UpdateErrorCode::ManifestInvalid, "GitHub and manifest asset sizes disagree");
  }
  // An omitted manifest size is signed as zero, even if GitHub knows the length.
  if (!manifest) asset.size_bytes = entry.size;
  if (entry.digest.starts_with("sha256:")) {
    const auto bytes = HexToBytes(entry.digest.substr(7));
    if (!bytes || bytes->size() != 32) {
      return Fail<void>(UpdateErrorCode::ManifestInvalid, "Invalid GitHub SHA-256 digest");
    }
    const auto hash = BytesToHexLower(*bytes);
    if (!asset.sha256_hex.empty() && asset.sha256_hex != hash) {
      return Fail<void>(UpdateErrorCode::HashMismatch, "GitHub and manifest SHA-256 digests disagree");
    }
    asset.sha256_hex = hash;
  }
  return UpdateResult<void>::Success();
}

} // namespace huxerui::desktopupdater::detail
