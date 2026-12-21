#include "updater_internal.h"

#include <huxerui/archive.h>

#include <array>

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

UpdateResult<File> ExtractPortablePayload(const File& archive, const File& destination, std::uint64_t limit,
                                           PackageFormat format) {
  // ArchiveReader auto-detects other codecs too. Bind the container to the signed format.
  auto stream = archive.OpenRead();
  if (!stream.Succeeded()) return Fail<File>(UpdateErrorCode::Io, "Cannot open portable archive");
  std::array<std::byte, 4> prefix{};
  const auto bytes = stream.Value().Read(prefix);
  const bool zip = prefix == std::array{std::byte{'P'}, std::byte{'K'}, std::byte{3}, std::byte{4}};
  const bool gzip = prefix[0] == std::byte{0x1f} && prefix[1] == std::byte{0x8b} && prefix[2] == std::byte{8};
  if (!bytes.Succeeded() || bytes.Value() != prefix.size() ||
      !((format == PackageFormat::PortableZip && zip) || (format == PackageFormat::TarGzip && gzip))) {
    return Fail<File>(UpdateErrorCode::PackageInvalid, "Portable archive does not match the declared format");
  }
  auto result = ExtractArchiveSafely(archive, destination, limit);
  if (!result.Succeeded()) return UpdateResult<File>::Failure(result.Error());
  auto children = destination.ListChildren();
  if (!children.Succeeded() || children.Value().empty()) {
    return Fail<File>(UpdateErrorCode::PackageInvalid, "Missing portable archive contents");
  }
  if (children.Value().size() == 1 && children.Value().front().IsDirectory()) {
    return UpdateResult<File>::Success(children.Value().front());
  }
  return UpdateResult<File>::Success(destination);
}

} // namespace huxerui::desktopupdater::detail
