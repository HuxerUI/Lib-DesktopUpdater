#pragma once

#include "updater_internal.h"

namespace huxerui::desktopupdater::detail {

UpdateResult<void> SealPackage(const File& file, int fd, const PlatformHandoffRequest& request);

struct PackageCommandResult {
  int status = -1;
  std::string output;
  std::string diagnostic;
};

using PackageCommand = std::function<PackageCommandResult(std::vector<std::string>)>;

PackageCommandResult RunPackageCommand(std::vector<std::string> args);
bool ProbePackageOwner(UpdaterCapabilities& caps, const std::string& exe, const PackageCommand& run);
UpdateResult<void> CheckNativePackage(const File& file, const ReleaseInfo& release, const std::string& exe,
                                      const PackageCommand& run, const PlatformHandoffRequest* install = nullptr);
UpdateResult<void> PackageCommandOutcome(const PackageCommandResult& result);
bool ScheduleRelaunch(const std::string& executable);

} // namespace huxerui::desktopupdater::detail
