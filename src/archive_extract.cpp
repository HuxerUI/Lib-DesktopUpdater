#include "updater_internal.h"

#include <huxerui/archive.h>

namespace huxerui::desktopupdater::detail {

UpdateResult<void> ExtractArchiveSafely(
    const File& archive_file,
    const File& destination_directory,
    std::uint64_t max_output_bytes) {
  if (!destination_directory.CreateDirectories()) {
    return Fail<void>(UpdateErrorCode::Io, "Failed to create archive extraction directory");
  }

  archive::ArchiveReadOptions opts;
  opts.max_entries = 100000;
  opts.max_output_bytes = max_output_bytes;

  const auto extracted = archive::ExtractArchive(archive_file, destination_directory, opts);
  if (!extracted.Succeeded()) {
    const auto& err = extracted.Error();
    UpdateErrorCode code = UpdateErrorCode::PackageInvalid;
    if (err.code == archive::ArchiveErrorCode::Io) {
      code = UpdateErrorCode::Io;
    }
    return UpdateResult<void>::Failure(UpdateError{
        .code = code,
        .message = "Archive extraction failed: " + err.message,
        .io_error = err.io_error,
    });
  }

  return UpdateResult<void>::Success();
}

} // namespace huxerui::desktopupdater::detail
