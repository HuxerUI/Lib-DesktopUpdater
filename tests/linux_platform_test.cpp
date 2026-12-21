#include <huxerui/archive.h>
#include <huxerui/desktopupdater.h>
#include "updater_internal.h"

#include <sys/stat.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>

using namespace huxerui;
using namespace huxerui::desktopupdater;
using namespace huxerui::desktopupdater::detail;

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] linux_platform_test.cpp:" << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check(static_cast<bool>(expr), #expr, __LINE__)

class ScopedEnvVar final {
public:
  ScopedEnvVar(std::string name, std::optional<std::string> value) : name_(std::move(name)) {
    if (const char* prev = std::getenv(name_.c_str())) {
      previous_ = std::string(prev);
    }
    if (value) {
      setenv(name_.c_str(), value->c_str(), 1);
    } else {
      unsetenv(name_.c_str());
    }
  }

  ~ScopedEnvVar() {
    if (previous_) {
      setenv(name_.c_str(), previous_->c_str(), 1);
    } else {
      unsetenv(name_.c_str());
    }
  }

private:
  std::string name_;
  std::optional<std::string> previous_;
};

void TestLinuxCapabilitiesAndOriginDetection(const File& root) {
  ScopedEnvVar clear_appdir("APPDIR", std::nullopt);
  {
    ScopedEnvVar clear_flatpak("FLATPAK_ID", std::nullopt);
    ScopedEnvVar clear_snap("SNAP", std::nullopt);
    ScopedEnvVar clear_appimage("APPIMAGE", std::nullopt);

    const auto caps = PlatformProbeCapabilities();
    CHECK(caps.platform == PlatformKind::Linux);
    CHECK(caps.architecture != Architecture::Unknown);
    CHECK(caps.can_check);
    CHECK(caps.can_download);
    CHECK(caps.can_verify);
    CHECK(!caps.can_install && !caps.can_restart && caps.installable_formats.empty());
    CHECK(!caps.can_verify_os_code_sign);
    CHECK(std::find(caps.supported_formats.begin(), caps.supported_formats.end(), PackageFormat::LinuxAppImage) !=
          caps.supported_formats.end());
    CHECK(std::find(caps.supported_formats.begin(), caps.supported_formats.end(), PackageFormat::TarGzip) !=
          caps.supported_formats.end());
    CHECK(std::find(caps.supported_formats.begin(), caps.supported_formats.end(), PackageFormat::PortableZip) !=
          caps.supported_formats.end());
  }

  {
    ScopedEnvVar set_flatpak("FLATPAK_ID", "org.huxerui.demo");
    ScopedEnvVar clear_snap("SNAP", std::nullopt);
    const auto caps = PlatformProbeCapabilities();
    CHECK(caps.install_origin == InstallOrigin::ExternallyManaged);
    CHECK(!caps.can_install);
  }

  {
    ScopedEnvVar clear_flatpak("FLATPAK_ID", std::nullopt);
    ScopedEnvVar set_snap("SNAP", "/snap/demo/current");
    const auto caps = PlatformProbeCapabilities();
    CHECK(caps.install_origin == InstallOrigin::ExternallyManaged);
    CHECK(!caps.can_install);
  }

  {
    const File fake_ai = root.Child("Demo.AppImage");
    const Bytes elf_bytes{std::byte{0x7f}, std::byte{'E'}, std::byte{'L'}, std::byte{'F'}, std::byte{0x02}};
    CHECK(fake_ai.WriteBytes(elf_bytes));
    ScopedEnvVar clear_flatpak("FLATPAK_ID", std::nullopt);
    ScopedEnvVar clear_snap("SNAP", std::nullopt);
    ScopedEnvVar set_ai("APPIMAGE", fake_ai.Path());

    const auto caps = PlatformProbeCapabilities();
    CHECK(caps.install_origin == InstallOrigin::SelfManaged);
    CHECK(caps.can_install);
    CHECK(caps.can_restart);
    CHECK(caps.installable_formats == std::vector{PackageFormat::LinuxAppImage});
  }

  const auto free_bytes = PlatformAvailableDiskSpace(root);
  CHECK(free_bytes.has_value() && *free_bytes > 0);

  const File private_dir = root.Child("private-staging");
  CHECK(private_dir.CreateDirectories());
  CHECK(PlatformTightenDirectoryPermissions(private_dir));
  auto alias = root.Child("alias");
  std::filesystem::create_directory_symlink(private_dir.Path(), alias.Path());
  CHECK(!PlatformTightenDirectoryPermissions(alias));
  struct stat st{};
  CHECK(stat(private_dir.Path().c_str(), &st) == 0);
  CHECK((st.st_mode & 0777) == 0700);
}

void TestLinuxPackageVerification(const File& root) {
  const auto caps = PlatformProbeCapabilities();
  ReleaseInfo rel;
  rel.version = *SemVer::Parse("2.0.0");
  rel.asset.platform = PlatformKind::Linux;
  rel.asset.architecture = caps.architecture;
  rel.asset.format = PackageFormat::LinuxAppImage;

  VerificationPolicy policy;
  policy.verify_os_code_signature = false;

  // Reject non-ELF AppImage
  const File non_elf = root.Child("invalid.AppImage");
  CHECK(non_elf.WriteString("NOT_AN_ELF_FILE"));
  auto bad_elf = PlatformVerifyStagedPackage(non_elf, rel, policy, root);
  CHECK(!bad_elf.Succeeded() && bad_elf.Error().code == UpdateErrorCode::PackageInvalid);

  // Accept valid ELF header
  const File valid_elf = root.Child("valid.AppImage");
  const Bytes elf_bytes{std::byte{0x7f}, std::byte{'E'}, std::byte{'L'}, std::byte{'F'}, std::byte{0x02}};
  CHECK(valid_elf.WriteBytes(elf_bytes));
  auto ok_elf = PlatformVerifyStagedPackage(valid_elf, rel, policy, root);
  CHECK(ok_elf.Succeeded() && !ok_elf.Value().os_signature_verified);

  // Validate TarGzip and PortableZip via HuxerUI::Archive
  const File payload = root.Child("linux-payload");
  CHECK(payload.CreateDirectories());
  CHECK(payload.Child("app.txt").WriteString("linux release"));

  const File tgz_file = root.Child("linux.tar.gz");
  CHECK(archive::CreateArchive(payload, tgz_file, archive::ArchiveFormat::TarGzip).Succeeded());
  ReleaseInfo tgz_rel = rel;
  tgz_rel.asset.format = PackageFormat::TarGzip;
  CHECK(PlatformVerifyStagedPackage(tgz_file, tgz_rel, policy, root).Succeeded());

  const File zip_file = root.Child("linux.zip");
  CHECK(archive::CreateArchive(payload, zip_file, archive::ArchiveFormat::Zip).Succeeded());
  ReleaseInfo zip_rel = rel;
  zip_rel.asset.format = PackageFormat::PortableZip;
  CHECK(PlatformVerifyStagedPackage(zip_file, zip_rel, policy, root).Succeeded());

  // Reject non-Linux formats
  ReleaseInfo exe_rel = rel;
  exe_rel.asset.format = PackageFormat::WindowsSetupExe;
  auto unsupported_exe = PlatformVerifyStagedPackage(valid_elf, exe_rel, policy, root);
  CHECK(!unsupported_exe.Succeeded() && unsupported_exe.Error().code == UpdateErrorCode::Unsupported);

  ReleaseInfo dmg_rel = rel;
  dmg_rel.asset.format = PackageFormat::MacOsDmg;
  auto unsupported_dmg = PlatformVerifyStagedPackage(valid_elf, dmg_rel, policy, root);
  CHECK(!unsupported_dmg.Succeeded() && unsupported_dmg.Error().code == UpdateErrorCode::Unsupported);
}

void TestLinuxBackupCleanup(const File& root) {
  const File bak = root.Child(".Demo.AppImage.huxerui-backup");
  CHECK(bak.WriteString("old appimage"));
  PersistedUpdateState state{.backup_path = bak.Path()};
  PlatformCleanupBackup(state);
  CHECK(!bak.Exists());
}

} // namespace

int main() {
  const std::filesystem::path tmp_root =
      std::filesystem::temp_directory_path() / "huxerui-desktopupdater-linux-tests";
  std::error_code ec;
  std::filesystem::remove_all(tmp_root, ec);

  const File root(tmp_root.string());
  CHECK(root.CreateDirectories());

  TestLinuxCapabilitiesAndOriginDetection(root);
  TestLinuxPackageVerification(root);
  TestLinuxBackupCleanup(root);

  std::filesystem::remove_all(tmp_root, ec);

  if (g_failures > 0) {
    std::cerr << g_failures << " Linux platform assertion(s) failed.\n";
    return 1;
  }
  std::cout << "All DesktopUpdater Linux platform tests passed.\n";
  return 0;
}
