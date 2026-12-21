#pragma once

#include "updater_internal.h"

namespace huxerui::desktopupdater::detail {

void ProbePortable(UpdaterCapabilities& caps, const std::string& executable);
UpdateResult<PlatformVerificationResult> VerifyPortable(const File& archive, const ReleaseInfo& release,
                                                      const VerificationPolicy& policy, const File& staging);
UpdateResult<void> LaunchPortable(const PlatformHandoffRequest& request);
void ConfirmPortable(const PersistedUpdateState& state);

} // namespace huxerui::desktopupdater::detail
