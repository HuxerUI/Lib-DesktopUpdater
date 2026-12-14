#include <huxerui/archive.h>
#include <huxerui/desktopupdater.h>
#include "updater_internal.h"

#include <algorithm>
#include <filesystem>
#include <iostream>

using namespace huxerui;
using namespace huxerui::desktopupdater;
using namespace huxerui::desktopupdater::detail;

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] windows_platform_test.cpp:" << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check(static_cast<bool>(expr), #expr, __LINE__)

void TestWindowsCapabilitiesAndDiskSpace(const File& root) {
  const auto caps = PlatformProbeCapabilities();
  CHECK(caps.platform == PlatformKind::Windows);
  CHECK(caps.architecture != Architecture::Unknown);
  CHECK(caps.can_check);
  CHECK(caps.can_download);
  CHECK(caps.can_verify_os_code_sign);
  CHECK(caps.requires_elevation_possible);
  CHECK(std::find(caps.supported_formats.begin(), caps.supported_formats.end(), PackageFormat::WindowsSetupExe) !=
        caps.supported_formats.end());
  CHECK(std::find(caps.supported_formats.begin(), caps.supported_formats.end(), PackageFormat::PortableZip) !=
        caps.supported_formats.end());
  CHECK(std::find(caps.supported_formats.begin(), caps.supported_formats.end(), PackageFormat::TarGzip) !=
        caps.supported_formats.end());

  const auto free_bytes = PlatformAvailableDiskSpace(root);
  CHECK(free_bytes.has_value() && *free_bytes > 0);
}

void TestWindowsPackageVerification(const File& root) {
  const auto caps = PlatformProbeCapabilities();
  ReleaseInfo rel;
  rel.version = *SemVer::Parse("2.0.0");
  rel.asset.platform = PlatformKind::Windows;
  rel.asset.architecture = caps.architecture;
  rel.asset.format = PackageFormat::WindowsSetupExe;

  VerificationPolicy no_codesign;
  no_codesign.verify_os_code_signature = false;

  // Reject non-PE binary
  const File non_pe = root.Child("not-a-pe.exe");
  CHECK(non_pe.WriteString("NOT_A_PE_HEADER"));
  auto bad_pe = PlatformVerifyStagedPackage(non_pe, rel, no_codesign, root);
  CHECK(!bad_pe.Succeeded() && bad_pe.Error().code == UpdateErrorCode::PackageInvalid);

  // Accept MZ/PE header when OS code-sign check is disabled, reject unsigned PE when enabled
  const File unsigned_pe = root.Child("unsigned-setup.exe");
  const Bytes pe_bytes{
      std::byte{'M'}, std::byte{'Z'}, std::byte{0x90}, std::byte{0x00},
      std::byte{0x03}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00},
  };
  CHECK(unsigned_pe.WriteBytes(pe_bytes));
  auto ok_unsigned = PlatformVerifyStagedPackage(unsigned_pe, rel, no_codesign, root);
  CHECK(ok_unsigned.Succeeded() && !ok_unsigned.Value().os_signature_verified);

  VerificationPolicy require_codesign;
  require_codesign.verify_os_code_signature = true;
  auto bad_sig = PlatformVerifyStagedPackage(unsigned_pe, rel, require_codesign, root);
  CHECK(!bad_sig.Succeeded() && bad_sig.Error().code == UpdateErrorCode::CodeSignatureInvalid);

  // Validate PortableZip and TarGzip via HuxerUI::Archive
  const File payload = root.Child("win-payload");
  CHECK(payload.CreateDirectories());
  CHECK(payload.Child("app.txt").WriteString("windows portable release"));

  const File zip_file = root.Child("portable.zip");
  CHECK(archive::CreateArchive(payload, zip_file, archive::ArchiveFormat::Zip).Succeeded());
  ReleaseInfo zip_rel = rel;
  zip_rel.asset.format = PackageFormat::PortableZip;
  CHECK(PlatformVerifyStagedPackage(zip_file, zip_rel, no_codesign, root).Succeeded());

  const File tgz_file = root.Child("portable.tar.gz");
  CHECK(archive::CreateArchive(payload, tgz_file, archive::ArchiveFormat::TarGzip).Succeeded());
  ReleaseInfo tgz_rel = rel;
  tgz_rel.asset.format = PackageFormat::TarGzip;
  CHECK(PlatformVerifyStagedPackage(tgz_file, tgz_rel, no_codesign, root).Succeeded());

  // Reject corrupted archive
  auto bad_zip = PlatformVerifyStagedPackage(non_pe, zip_rel, no_codesign, root);
  CHECK(!bad_zip.Succeeded() && bad_zip.Error().code == UpdateErrorCode::PackageInvalid);

  // Reject non-Windows formats
  ReleaseInfo dmg_rel = rel;
  dmg_rel.asset.format = PackageFormat::MacOsDmg;
  auto unsupported_dmg = PlatformVerifyStagedPackage(non_pe, dmg_rel, no_codesign, root);
  CHECK(!unsupported_dmg.Succeeded() && unsupported_dmg.Error().code == UpdateErrorCode::Unsupported);

  ReleaseInfo appimage_rel = rel;
  appimage_rel.asset.format = PackageFormat::LinuxAppImage;
  auto unsupported_ai = PlatformVerifyStagedPackage(non_pe, appimage_rel, no_codesign, root);
  CHECK(!unsupported_ai.Succeeded() && unsupported_ai.Error().code == UpdateErrorCode::Unsupported);
}

void TestWindowsBackupCleanup(const File& root) {
  const File bak_dir = root.Child("backup-1.0.0");
  CHECK(bak_dir.CreateDirectories());
  CHECK(bak_dir.Child("old.dll").WriteString("old binary"));

  PersistedUpdateState state{.backup_path = bak_dir.Path()};
  PlatformCleanupBackup(state);
  CHECK(!bak_dir.Exists());

  const File bak_file = root.Child("old.bak");
  CHECK(bak_file.WriteString("backup"));
  PersistedUpdateState file_state{.backup_path = bak_file.Path()};
  PlatformCleanupBackup(file_state);
  CHECK(!bak_file.Exists());
}

} // namespace

int main() {
  const std::filesystem::path tmp_root =
      std::filesystem::temp_directory_path() / "huxerui-desktopupdater-windows-tests";
  std::error_code ec;
  std::filesystem::remove_all(tmp_root, ec);

  const File root(tmp_root.string());
  CHECK(root.CreateDirectories());

  TestWindowsCapabilitiesAndDiskSpace(root);
  TestWindowsPackageVerification(root);
  TestWindowsBackupCleanup(root);

  std::filesystem::remove_all(tmp_root, ec);

  if (g_failures > 0) {
    std::cerr << g_failures << " Windows platform assertion(s) failed.\n";
    return 1;
  }
  std::cout << "All DesktopUpdater Windows platform tests passed.\n";
  return 0;
}
