#pragma once

#include "updater_internal.h"

namespace huxerui::desktopupdater::detail {

enum class GitHubRequest { None, Repository, Release, Asset };

std::string RepositoryUrl(const GitHubReleasesSource& source);
std::string AssetUrl(const GitHubReleasesSource& source, std::uint64_t id);
UpdateResult<void> ValidateGitHubSource(const GitHubReleasesSource& source);
std::vector<HttpHeader> GitHubHeaders(const GitHubReleasesSource& source, GitHubRequest kind);
UpdateError GitHubFailure(GitHubRequest kind, bool authenticated, int status, bool limited);
UpdateResult<void> BindGitHubAsset(ReleaseAsset& asset, const GitHubReleaseCandidate::AssetEntry& entry,
                                   const GitHubReleasesSource& source, bool manifest);

} // namespace huxerui::desktopupdater::detail
