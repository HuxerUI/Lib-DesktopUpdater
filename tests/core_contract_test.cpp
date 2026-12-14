#include <huxerui/archive.h>
#include <huxerui/desktopupdater.h>
#include "updater_internal.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace huxerui;
using namespace huxerui::desktopupdater;
using namespace huxerui::desktopupdater::detail;

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] core_contract_test.cpp:" << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check(static_cast<bool>(expr), #expr, __LINE__)

std::array<std::uint8_t, 32> Hex32(std::string_view hex) {
  auto bytes = HexToBytes(hex);
  if (!bytes || bytes->size() != 32) throw std::runtime_error("Invalid 32-byte hex vector");
  std::array<std::uint8_t, 32> out{};
  std::memcpy(out.data(), bytes->data(), 32);
  return out;
}

std::array<std::uint8_t, 64> Hex64(std::string_view hex) {
  auto bytes = HexToBytes(hex);
  if (!bytes || bytes->size() != 64) throw std::runtime_error("Invalid 64-byte hex vector");
  std::array<std::uint8_t, 64> out{};
  std::memcpy(out.data(), bytes->data(), 64);
  return out;
}

void TestSemVer() {
  auto v1 = SemVer::Parse("1.2.3");
  CHECK(v1.has_value());
  CHECK(v1->major == 1 && v1->minor == 2 && v1->patch == 3);
  CHECK(!v1->IsPrerelease());
  CHECK(v1->ToString() == "1.2.3");

  auto v_prefixed = SemVer::Parse("v2.0.0-beta.1+exp.sha.5114f85", true);
  CHECK(v_prefixed.has_value());
  CHECK(v_prefixed->IsPrerelease());
  CHECK(v_prefixed->ToString() == "2.0.0-beta.1+exp.sha.5114f85");
  CHECK(!SemVer::Parse("v2.0.0", false).has_value());

  CHECK(!SemVer::Parse("").has_value());
  CHECK(!SemVer::Parse("1.2").has_value());
  CHECK(!SemVer::Parse("01.2.3").has_value());
  CHECK(!SemVer::Parse("1.02.3").has_value());
  CHECK(!SemVer::Parse("1.2.3-01").has_value());
  CHECK(!SemVer::Parse("1.2.3-").has_value());
  CHECK(!SemVer::Parse("1.2.3+").has_value());

  const std::vector<std::string> ordered = {
      "1.0.0-alpha",
      "1.0.0-alpha.1",
      "1.0.0-alpha.beta",
      "1.0.0-beta",
      "1.0.0-beta.2",
      "1.0.0-beta.11",
      "1.0.0-rc.1",
      "1.0.0",
      "1.0.1",
      "1.1.0",
      "2.0.0",
  };
  for (std::size_t i = 0; i + 1 < ordered.size(); ++i) {
    auto a = SemVer::Parse(ordered[i]);
    auto b = SemVer::Parse(ordered[i + 1]);
    CHECK(a && b);
    CHECK(*a < *b);
    CHECK(*b > *a);
    CHECK(!(*a == *b));
  }

  auto b1 = SemVer::Parse("1.0.0+build.1");
  auto b2 = SemVer::Parse("1.0.0+build.2");
  CHECK(b1 && b2 && *b1 == *b2);
}

void TestSha256() {
  CHECK(ComputeSha256Hex({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

  const std::string_view abc = "abc";
  CHECK(ComputeSha256Hex(std::as_bytes(std::span{abc.data(), abc.size()})) ==
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

  const std::string msg(1000, 'a');
  Sha256Hasher hasher;
  for (std::size_t i = 0; i < msg.size(); i += 17) {
    const std::size_t n = std::min<std::size_t>(17, msg.size() - i);
    hasher.Update(std::string_view(msg.data() + i, n));
  }
  const std::string single = ComputeSha256Hex(std::as_bytes(std::span{msg.data(), msg.size()}));
  CHECK(hasher.FinalizeHex() == single);
}

void TestEd25519Rfc8032Vectors() {
  {
    const auto seed = Hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    const auto expected_pk = Hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    const auto expected_sig = Hex64(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

    CHECK(Ed25519DerivePublicKey(seed) == expected_pk);
    CHECK(Ed25519SignRaw({}, seed) == expected_sig);
    CHECK(Ed25519VerifyRaw({}, expected_sig, expected_pk));

    auto flipped = expected_sig;
    flipped[10] ^= 0x01u;
    CHECK(!Ed25519VerifyRaw({}, flipped, expected_pk));

    auto non_canonical_s = expected_sig;
    non_canonical_s[63] = 0xffu;
    CHECK(!Ed25519VerifyRaw({}, non_canonical_s, expected_pk));
  }

  {
    const auto seed = Hex32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    const auto expected_pk = Hex32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    const auto expected_sig = Hex64(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    const std::array<std::byte, 1> msg{std::byte{0x72}};

    CHECK(Ed25519DerivePublicKey(seed) == expected_pk);
    CHECK(Ed25519SignRaw(msg, seed) == expected_sig);
    CHECK(Ed25519VerifyRaw(msg, expected_sig, expected_pk));

    const std::array<std::byte, 1> wrong_msg{std::byte{0x73}};
    CHECK(!Ed25519VerifyRaw(wrong_msg, expected_sig, expected_pk));

    auto pk_obj = Ed25519PublicKey::FromHex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "k1");
    CHECK(pk_obj.has_value());
    const std::string sig_b64 = Base64Encode(expected_sig);
    CHECK(VerifyEd25519Signature(msg, sig_b64, *pk_obj));
    CHECK(!VerifyEd25519Signature(wrong_msg, sig_b64, *pk_obj));
    CHECK(!Ed25519PublicKey::FromBase64("not-valid-b64!").has_value());
    CHECK(!Ed25519PublicKey::FromHex("abcd").has_value());
  }

  {
    const auto seed = Hex32("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
    const auto expected_pk = Hex32("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    const auto expected_sig = Hex64(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
    const std::array<std::byte, 2> msg{std::byte{0xaf}, std::byte{0x82}};

    CHECK(Ed25519DerivePublicKey(seed) == expected_pk);
    CHECK(Ed25519SignRaw(msg, seed) == expected_sig);
    CHECK(Ed25519VerifyRaw(msg, expected_sig, expected_pk));
  }
}

void TestJson() {
  auto parsed = ParseJson(R"({"a":123,"b":"hello\nworld","c":[true,false,null],"u":"\u0041"})");
  CHECK(parsed.Succeeded());
  CHECK(parsed.Value().Find("a")->AsUInt64() == 123);
  CHECK(parsed.Value().Find("b")->AsString() == "hello\nworld");
  CHECK(parsed.Value().Find("u")->AsString() == "A");

  const std::string serialized = SerializeJson(parsed.Value());
  auto reparsed = ParseJson(serialized);
  CHECK(reparsed.Succeeded());
  CHECK(reparsed.Value().Find("b")->AsString() == "hello\nworld");

  CHECK(!ParseJson("{\"unterminated").Succeeded());
  CHECK(!ParseJson("123 trailing").Succeeded());
  CHECK(!ParseJson("{\"a\":}").Succeeded());
}

void TestCanonicalManifestAcrossAllDesktopTargets() {
  const auto seed1 = Hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
  const auto seed2 = Hex32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
  auto pk1 = Ed25519PublicKey::FromBase64(Base64Encode(Ed25519DerivePublicKey(seed1)), "prod-2026");
  auto pk2 = Ed25519PublicKey::FromBase64(Base64Encode(Ed25519DerivePublicKey(seed2)), "prod-2027");
  CHECK(pk1 && pk2);

  const std::string sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
  const SemVer target_ver = *SemVer::Parse("1.5.0");

  auto sign_asset = [&](PlatformKind plat, Architecture arch, PackageFormat fmt, std::uint64_t size,
                        std::span<const std::uint8_t, 32> seed) {
    ReleaseAsset a{.platform = plat, .architecture = arch, .format = fmt, .size_bytes = size, .sha256_hex = sha};
    const std::string payload = CanonicalSignaturePayload(target_ver, a);
    return Base64Encode(Ed25519SignRaw(std::as_bytes(std::span{payload.data(), payload.size()}), seed));
  };

  const std::string win_sig = sign_asset(PlatformKind::Windows, Architecture::X64, PackageFormat::WindowsSetupExe, 42000000, seed1);
  const std::string mac_sig = sign_asset(PlatformKind::MacOS, Architecture::Arm64, PackageFormat::MacOsDmg, 38000000, seed2);
  const std::string linux_sig = sign_asset(PlatformKind::Linux, Architecture::X64, PackageFormat::LinuxAppImage, 41000000, seed1);

  const std::string manifest_json =
      R"({"schema_version":1,"version":"1.5.0","channel":"stable","mandatory":false,)"
      R"("minimum_supported_version":"1.2.0","release_notes":"Multi-platform release",)"
      R"("assets":[)"
      R"({"platform":"windows","arch":"x64","format":"windows_setup_exe",)"
      R"("url":"https://releases.example.com/App-1.5.0-win-x64-setup.exe",)"
      R"("size":42000000,"sha256":")" + sha + R"(","ed25519_sig":")" + win_sig + R"(","key_id":"prod-2026"},)"
      R"({"platform":"macos","arch":"arm64","format":"macos_dmg",)"
      R"("url":"https://releases.example.com/App-1.5.0-macos-arm64.dmg",)"
      R"("size":38000000,"sha256":")" + sha + R"(","ed25519_sig":")" + mac_sig + R"(","key_id":"prod-2027","bundle_id":"org.huxerui.demo"},)"
      R"({"platform":"linux","arch":"x64","format":"linux_appimage",)"
      R"("url":"https://releases.example.com/App-1.5.0-linux-x64.AppImage",)"
      R"("size":41000000,"sha256":")" + sha + R"(","ed25519_sig":")" + linux_sig + R"(","key_id":"prod-2026"})"
      R"(]})";

  VerificationPolicy policy;
  policy.public_keys = {*pk1, *pk2};
  policy.allowed_hosts = {"releases.example.com"};

  const UpdaterCapabilities win_env{
      .platform = PlatformKind::Windows,
      .architecture = Architecture::X64,
      .install_origin = InstallOrigin::SelfManaged,
      .supported_formats = {PackageFormat::WindowsSetupExe, PackageFormat::PortableZip, PackageFormat::TarGzip},
      .can_check = true,
      .can_download = true,
      .can_install = true,
  };
  auto win_parsed = ParseCanonicalManifest(manifest_json, win_env, "stable", false);
  CHECK(win_parsed.Succeeded() && win_parsed.Value().has_value());
  CHECK(win_parsed.Value()->asset.format == PackageFormat::WindowsSetupExe);
  CHECK(ValidateReleaseCandidate(*win_parsed.Value(), *SemVer::Parse("1.4.0"), policy).Succeeded());

  const UpdaterCapabilities mac_env{
      .platform = PlatformKind::MacOS,
      .architecture = Architecture::Arm64,
      .install_origin = InstallOrigin::SelfManaged,
      .supported_formats = {PackageFormat::MacOsDmg, PackageFormat::MacOsAppZip, PackageFormat::TarGzip},
      .can_check = true,
      .can_download = true,
      .can_install = true,
  };
  auto mac_parsed = ParseCanonicalManifest(manifest_json, mac_env, "stable", false);
  CHECK(mac_parsed.Succeeded() && mac_parsed.Value().has_value());
  CHECK(mac_parsed.Value()->asset.format == PackageFormat::MacOsDmg);
  CHECK(mac_parsed.Value()->asset.expected_bundle_id == "org.huxerui.demo");
  CHECK(ValidateReleaseCandidate(*mac_parsed.Value(), *SemVer::Parse("1.4.0"), policy).Succeeded());

  const UpdaterCapabilities linux_env{
      .platform = PlatformKind::Linux,
      .architecture = Architecture::X64,
      .install_origin = InstallOrigin::SelfManaged,
      .supported_formats = {PackageFormat::LinuxAppImage, PackageFormat::TarGzip, PackageFormat::PortableZip},
      .can_check = true,
      .can_download = true,
      .can_install = true,
  };
  auto linux_parsed = ParseCanonicalManifest(manifest_json, linux_env, "stable", false);
  CHECK(linux_parsed.Succeeded() && linux_parsed.Value().has_value());
  CHECK(linux_parsed.Value()->asset.format == PackageFormat::LinuxAppImage);
  CHECK(ValidateReleaseCandidate(*linux_parsed.Value(), *SemVer::Parse("1.4.0"), policy).Succeeded());

  // Channel mismatch yields no release cleanly
  auto beta_parsed = ParseCanonicalManifest(manifest_json, win_env, "beta", false);
  CHECK(beta_parsed.Succeeded() && !beta_parsed.Value().has_value());

  // Unmatched architecture returns NoCompatibleAsset
  UpdaterCapabilities linux_arm64 = linux_env;
  linux_arm64.architecture = Architecture::Arm64;
  auto missing_arch = ParseCanonicalManifest(manifest_json, linux_arm64, "stable", false);
  CHECK(!missing_arch.Succeeded() && missing_arch.Error().code == UpdateErrorCode::NoCompatibleAsset);

  // Downgrade and tamper rejection
  auto same_ver = ValidateReleaseCandidate(*win_parsed.Value(), *SemVer::Parse("1.5.0"), policy);
  CHECK(!same_ver.Succeeded() && same_ver.Error().code == UpdateErrorCode::DowngradeRejected);

  ReleaseInfo tampered = *win_parsed.Value();
  tampered.version = *SemVer::Parse("1.5.1");
  auto tamper_res = ValidateReleaseCandidate(tampered, *SemVer::Parse("1.4.0"), policy);
  CHECK(!tamper_res.Succeeded() && tamper_res.Error().code == UpdateErrorCode::SignatureInvalid);

  ReleaseInfo http_rel = *win_parsed.Value();
  http_rel.asset.url = "http://releases.example.com/App-1.5.0-win-x64-setup.exe";
  auto http_res = ValidateReleaseCandidate(http_rel, *SemVer::Parse("1.4.0"), policy);
  CHECK(!http_res.Succeeded() && http_res.Error().code == UpdateErrorCode::InvalidArgument);

  VerificationPolicy wrong_host = policy;
  wrong_host.allowed_hosts = {"other.example.com"};
  auto host_res = ValidateReleaseCandidate(*win_parsed.Value(), *SemVer::Parse("1.4.0"), wrong_host);
  CHECK(!host_res.Succeeded() && host_res.Error().code == UpdateErrorCode::InvalidArgument);
}

void TestGitHubReleasesAndChecksums() {
  const std::string gh_json = R"([
    {"tag_name":"v2.0.0-rc.1","draft":false,"prerelease":true,"body":"RC notes","assets":[]},
    {"tag_name":"v1.9.0","draft":true,"prerelease":false,"body":"Draft","assets":[]},
    {"tag_name":"v1.8.0","draft":false,"prerelease":false,"body":"Stable release",
     "html_url":"https://github.com/HuxerUI/Demo/releases/tag/v1.8.0",
     "assets":[
       {"name":"Demo-1.8.0-windows-x64.zip","browser_download_url":"https://github.com/HuxerUI/Demo/releases/download/v1.8.0/Demo-1.8.0-windows-x64.zip","size":1000},
       {"name":"Demo-1.8.0-windows-x64-setup.exe","browser_download_url":"https://github.com/HuxerUI/Demo/releases/download/v1.8.0/Demo-1.8.0-windows-x64-setup.exe","size":2000},
       {"name":"Demo-1.8.0-macos-arm64.zip","browser_download_url":"https://github.com/HuxerUI/Demo/releases/download/v1.8.0/Demo-1.8.0-macos-arm64.zip","size":2500},
       {"name":"Demo-1.8.0-macos-arm64.dmg","browser_download_url":"https://github.com/HuxerUI/Demo/releases/download/v1.8.0/Demo-1.8.0-macos-arm64.dmg","size":3000},
       {"name":"Demo-1.8.0-linux-x86_64.tar.gz","browser_download_url":"https://github.com/HuxerUI/Demo/releases/download/v1.8.0/Demo-1.8.0-linux-x86_64.tar.gz","size":3500},
       {"name":"Demo-1.8.0-linux-x86_64.AppImage","browser_download_url":"https://github.com/HuxerUI/Demo/releases/download/v1.8.0/Demo-1.8.0-linux-x86_64.AppImage","size":4000}
     ]}
  ])";

  auto stable = ParseGitHubReleasesResponse(gh_json, false);
  CHECK(stable.Succeeded() && stable.Value().has_value());
  CHECK(stable.Value()->version == *SemVer::Parse("1.8.0"));

  auto pre = ParseGitHubReleasesResponse(gh_json, true);
  CHECK(pre.Succeeded() && pre.Value().has_value());
  CHECK(pre.Value()->version == *SemVer::Parse("2.0.0-rc.1"));

  GitHubReleasesSource src{.owner = "HuxerUI", .repo = "Demo"};

  const UpdaterCapabilities win_env{
      .platform = PlatformKind::Windows,
      .architecture = Architecture::X64,
      .supported_formats = {PackageFormat::WindowsSetupExe, PackageFormat::PortableZip},
  };
  auto win_match = MatchGitHubReleaseAsset(*stable.Value(), win_env, src);
  CHECK(win_match && win_match->second == PackageFormat::WindowsSetupExe);

  const UpdaterCapabilities mac_env{
      .platform = PlatformKind::MacOS,
      .architecture = Architecture::Arm64,
      .supported_formats = {PackageFormat::MacOsDmg, PackageFormat::MacOsAppZip},
  };
  auto mac_match = MatchGitHubReleaseAsset(*stable.Value(), mac_env, src);
  CHECK(mac_match && mac_match->second == PackageFormat::MacOsDmg);

  const UpdaterCapabilities linux_env{
      .platform = PlatformKind::Linux,
      .architecture = Architecture::X64,
      .supported_formats = {PackageFormat::LinuxAppImage, PackageFormat::TarGzip},
  };
  auto linux_match = MatchGitHubReleaseAsset(*stable.Value(), linux_env, src);
  CHECK(linux_match && linux_match->second == PackageFormat::LinuxAppImage);

  const std::string sums =
      "# Checksums\n"
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad *./Demo-1.8.0-windows-x64-setup.exe\n"
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  Demo-1.8.0-linux-x86_64.AppImage\n";
  CHECK(LookupSha256InChecksumsFile(sums, "Demo-1.8.0-windows-x64-setup.exe") ==
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  CHECK(LookupSha256InChecksumsFile(sums, "Demo-1.8.0-linux-x86_64.AppImage") ==
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  CHECK(!LookupSha256InChecksumsFile(sums, "missing.exe").has_value());
}

void TestArchiveFormatsAndPersistedState() {
  const std::filesystem::path tmp_root =
      std::filesystem::temp_directory_path() / "huxerui-desktopupdater-core-tests";
  std::error_code ec;
  std::filesystem::remove_all(tmp_root, ec);

  const File root(tmp_root.string());
  CHECK(root.CreateDirectories());

  const File payload_dir = root.Child("payload");
  CHECK(payload_dir.CreateDirectories());
  CHECK(payload_dir.Child("hello.txt").WriteString("HuxerUI Updater Payload"));

  // ZIP round-trip via HuxerUI::Archive
  const File zip_file = root.Child("update.zip");
  CHECK(archive::CreateArchive(payload_dir, zip_file, archive::ArchiveFormat::Zip).Succeeded());
  const File zip_out = root.Child("zip-out");
  CHECK(ExtractArchiveSafely(zip_file, zip_out, 16ull << 20).Succeeded());
  auto zip_text = zip_out.Child("payload").Child("hello.txt").ReadString();
  CHECK(zip_text.Succeeded() && zip_text.Value() == "HuxerUI Updater Payload");

  // TAR.GZ round-trip via HuxerUI::Archive
  const File tgz_file = root.Child("update.tar.gz");
  CHECK(archive::CreateArchive(payload_dir, tgz_file, archive::ArchiveFormat::TarGzip).Succeeded());
  const File tgz_out = root.Child("tgz-out");
  CHECK(ExtractArchiveSafely(tgz_file, tgz_out, 16ull << 20).Succeeded());
  auto tgz_text = tgz_out.Child("payload").Child("hello.txt").ReadString();
  CHECK(tgz_text.Succeeded() && tgz_text.Value() == "HuxerUI Updater Payload");

  // Output byte limit enforcement
  const File limit_out = root.Child("limit-out");
  auto too_big = ExtractArchiveSafely(zip_file, limit_out, 4);
  CHECK(!too_big.Succeeded() && too_big.Error().code == UpdateErrorCode::PackageInvalid);

  // Corrupt archive rejection
  const File bad_zip = root.Child("corrupt.zip");
  CHECK(bad_zip.WriteString("not a valid archive"));
  const File bad_out = root.Child("bad-out");
  auto bad_res = ExtractArchiveSafely(bad_zip, bad_out, 16ull << 20);
  CHECK(!bad_res.Succeeded() && bad_res.Error().code == UpdateErrorCode::PackageInvalid);

  // Persisted PostUpdateState round-trip
  const File state_file = DefaultStateFile(root);
  PersistedUpdateState state{
      .status = PostUpdateStatus::RolledBack,
      .from_version = SemVer::Parse("1.0.0"),
      .to_version = SemVer::Parse("1.1.0"),
      .diagnostic = "Simulated swap failure",
      .backup_path = root.Child("old.bak").Path(),
      .staged_path = zip_file.Path(),
  };
  CHECK(SavePersistedState(state_file, state));
  const PersistedUpdateState loaded = LoadPersistedState(state_file);
  CHECK(loaded.status == PostUpdateStatus::RolledBack);
  CHECK(loaded.from_version == SemVer::Parse("1.0.0"));
  CHECK(loaded.to_version == SemVer::Parse("1.1.0"));
  CHECK(loaded.diagnostic == "Simulated swap failure");
  CHECK(loaded.backup_path == state.backup_path);
  CHECK(loaded.staged_path == state.staged_path);

  std::filesystem::remove_all(tmp_root, ec);
}

} // namespace

int main() {
  TestSemVer();
  TestSha256();
  TestEd25519Rfc8032Vectors();
  TestJson();
  TestCanonicalManifestAcrossAllDesktopTargets();
  TestGitHubReleasesAndChecksums();
  TestArchiveFormatsAndPersistedState();

  if (g_failures > 0) {
    std::cerr << g_failures << " core contract assertion(s) failed.\n";
    return 1;
  }
  std::cout << "All DesktopUpdater core contract tests passed.\n";
  return 0;
}
