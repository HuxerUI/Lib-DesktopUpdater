#include <huxerui/archive.h>
#include <huxerui/desktopupdater.h>
#include "updater_internal.h"

#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <algorithm>
#include <filesystem>
#include <iostream>
#include <vector>

extern char** environ;

using namespace huxerui;
using namespace huxerui::desktopupdater;
using namespace huxerui::desktopupdater::detail;

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] macos_platform_test.cpp:" << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check(static_cast<bool>(expr), #expr, __LINE__)

int RunSync(const std::string& program, const std::vector<std::string>& args) {
  std::vector<char*> argv;
  argv.reserve(args.size() + 2);
  argv.push_back(const_cast<char*>(program.c_str()));
  for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
  argv.push_back(nullptr);

  pid_t pid = 0;
  if (posix_spawn(&pid, program.c_str(), nullptr, nullptr, argv.data(), environ) != 0) return -1;
  int status = 0;
  if (waitpid(pid, &status, 0) < 0) return -1;
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

void TestMacOsCapabilitiesAndPermissions(const File& root) {
  const auto caps = PlatformProbeCapabilities();
  CHECK(caps.platform == PlatformKind::MacOS);
  CHECK(caps.architecture == Architecture::Arm64 || caps.architecture == Architecture::X64);
  CHECK(caps.can_check);
  CHECK(caps.can_download);
  CHECK(caps.can_verify_os_code_sign);
  CHECK(std::find(caps.supported_formats.begin(), caps.supported_formats.end(), PackageFormat::MacOsDmg) !=
        caps.supported_formats.end());
  CHECK(std::find(caps.supported_formats.begin(), caps.supported_formats.end(), PackageFormat::MacOsAppZip) !=
        caps.supported_formats.end());
  CHECK(std::find(caps.supported_formats.begin(), caps.supported_formats.end(), PackageFormat::TarGzip) !=
        caps.supported_formats.end());

  // Standalone test binary is outside a .app bundle, so in-place install must be disabled.
  CHECK(caps.install_origin == InstallOrigin::ReadOnlyLocation);
  CHECK(!caps.can_install);
  CHECK(!caps.unsupported_reason.empty());

  const auto free_bytes = PlatformAvailableDiskSpace(root);
  CHECK(free_bytes.has_value() && *free_bytes > 0);

  const File private_dir = root.Child("private-staging");
  CHECK(private_dir.CreateDirectories());
  PlatformTightenDirectoryPermissions(private_dir);
  struct stat st{};
  CHECK(stat(private_dir.Path().c_str(), &st) == 0);
  CHECK((st.st_mode & 0777) == 0700);
}

void TestMacOsPackageVerification(const File& root) {
  const auto caps = PlatformProbeCapabilities();
  ReleaseInfo rel;
  rel.version = *SemVer::Parse("2.0.0");
  rel.asset.platform = PlatformKind::MacOS;
  rel.asset.architecture = caps.architecture;
  rel.asset.format = PackageFormat::MacOsDmg;

  VerificationPolicy no_codesign;
  no_codesign.verify_os_code_signature = false;

  // Reject corrupt DMG
  const File bad_dmg = root.Child("corrupt.dmg");
  CHECK(bad_dmg.WriteString("not a disk image"));
  auto dmg_res = PlatformVerifyStagedPackage(bad_dmg, rel, no_codesign, root);
  CHECK(!dmg_res.Succeeded() && dmg_res.Error().code == UpdateErrorCode::PackageInvalid);

  // Build minimal .app bundle and package it as MacOsAppZip via ditto
  const File app_bundle = root.Child("Sample.app");
  const File contents = app_bundle.Child("Contents");
  CHECK(contents.CreateDirectories());
  CHECK(contents.Child("Info.plist").WriteString(
      "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
      "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
      "<plist version=\"1.0\"><dict>\n"
      "<key>CFBundleIdentifier</key><string>org.huxerui.test.sample</string>\n"
      "<key>CFBundleShortVersionString</key><string>2.0.0</string>\n"
      "</dict></plist>\n"));

  const File app_zip = root.Child("Sample.app.zip");
  CHECK(RunSync("/usr/bin/ditto", {"-ck", "--keepParent", app_bundle.Path(), app_zip.Path()}) == 0);

  ReleaseInfo zip_rel = rel;
  zip_rel.asset.format = PackageFormat::MacOsAppZip;
  zip_rel.asset.expected_bundle_id = "org.huxerui.test.sample";
  CHECK(PlatformVerifyStagedPackage(app_zip, zip_rel, no_codesign, root).Succeeded());

  // Bundle identifier mismatch must fail
  ReleaseInfo wrong_bid = zip_rel;
  wrong_bid.asset.expected_bundle_id = "org.huxerui.test.other";
  auto bid_res = PlatformVerifyStagedPackage(app_zip, wrong_bid, no_codesign, root);
  CHECK(!bid_res.Succeeded() && bid_res.Error().code == UpdateErrorCode::PackageInvalid);

  // Unsigned .app must fail when OS code signature verification is enabled
  VerificationPolicy require_codesign;
  require_codesign.verify_os_code_signature = true;
  auto codesign_res = PlatformVerifyStagedPackage(app_zip, zip_rel, require_codesign, root);
  CHECK(!codesign_res.Succeeded() && codesign_res.Error().code == UpdateErrorCode::CodeSignatureInvalid);

  // Validate TarGzip via HuxerUI::Archive
  const File tgz_file = root.Child("sample.tar.gz");
  CHECK(archive::CreateArchive(app_bundle, tgz_file, archive::ArchiveFormat::TarGzip).Succeeded());
  ReleaseInfo tgz_rel = rel;
  tgz_rel.asset.format = PackageFormat::TarGzip;
  CHECK(PlatformVerifyStagedPackage(tgz_file, tgz_rel, no_codesign, root).Succeeded());

  // Reject non-macOS formats
  ReleaseInfo exe_rel = rel;
  exe_rel.asset.format = PackageFormat::WindowsSetupExe;
  auto unsupported_exe = PlatformVerifyStagedPackage(bad_dmg, exe_rel, no_codesign, root);
  CHECK(!unsupported_exe.Succeeded() && unsupported_exe.Error().code == UpdateErrorCode::Unsupported);

  ReleaseInfo ai_rel = rel;
  ai_rel.asset.format = PackageFormat::LinuxAppImage;
  auto unsupported_ai = PlatformVerifyStagedPackage(bad_dmg, ai_rel, no_codesign, root);
  CHECK(!unsupported_ai.Succeeded() && unsupported_ai.Error().code == UpdateErrorCode::Unsupported);
}

void TestMacOsBackupCleanup(const File& root) {
  const File bak_app = root.Child(".Sample.app.huxerui-backup.app");
  CHECK(bak_app.Child("Contents").CreateDirectories());
  PersistedUpdateState state{.backup_path = bak_app.Path()};
  PlatformCleanupBackup(state);
  CHECK(!bak_app.Exists());
}

} // namespace

int main() {
  const std::filesystem::path tmp_root =
      std::filesystem::temp_directory_path() / "huxerui-desktopupdater-macos-tests";
  std::error_code ec;
  std::filesystem::remove_all(tmp_root, ec);

  const File root(tmp_root.string());
  CHECK(root.CreateDirectories());

  TestMacOsCapabilitiesAndPermissions(root);
  TestMacOsPackageVerification(root);
  TestMacOsBackupCleanup(root);

  std::filesystem::remove_all(tmp_root, ec);

  if (g_failures > 0) {
    std::cerr << g_failures << " macOS platform assertion(s) failed.\n";
    return 1;
  }
  std::cout << "All DesktopUpdater macOS platform tests passed.\n";
  return 0;
}
