#include "native_package.h"

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <filesystem>
#include <iostream>
#include <stdexcept>

using namespace huxerui;
using namespace huxerui::desktopupdater;
using namespace huxerui::desktopupdater::detail;

namespace {

void Require(bool ok, const std::string& reason) {
  if (!ok) throw std::runtime_error(reason);
}

using Code = UpdateErrorCode;
using Format = PackageFormat;

void CheckResultCode(const UpdateResult<void>& result, Code code) {
  Require(!result.Succeeded() && result.Error().code == code, "unexpected native result");
}

void TestMetadata(const File& path, bool deb, bool arm) {
  const std::string arch = arm ? (deb ? "arm64" : "aarch64") : (deb ? "amd64" : "x86_64");
  const std::string exe = "/opt/desktop fixture/bin/app";
  const auto format = deb ? Format::LinuxDeb : Format::LinuxRpm;
  const auto cpu = arm ? Architecture::Arm64 : Architecture::X64;
  Require(ParseArchitecture(arch) == cpu, "architecture alias");
  const auto manifest = std::string(R"({"version":"2.0.0","assets":[{"platform":"linux","arch":")") +
                        arch + R"(","format":")" + std::string(ToString(format)) + R"(","url":"https://fixture.test/p"}]})";
  UpdaterCapabilities caps{.platform = PlatformKind::Linux, .architecture = cpu};
  bool installed = false;
  int transactions = 0;
  int outcome = 126;
  auto fields = [&](std::string version) { return "fixture " + arch + " " + version; };
  std::string candidate = fields("2.0.0-1");
  PackageCommand run = [&](std::vector<std::string> args) -> PackageCommandResult {
    auto ok = [](std::string output) { return PackageCommandResult{0, std::move(output)}; };
    if (args[1] == "-S") return deb ? ok("fixture: " + exe + "\n") : PackageCommandResult{};
    if (args[1] == "-W") return ok("installed " + fields(installed ? "2.0.0-1" : "1.0.0-1"));
    if (args[1] == "-qf") return deb ? PackageCommandResult{} : ok(fields(installed ? "2.0.0-1" : "1.0.0-1"));
    if (args[1] == "--show" || args[1] == "-qp") return ok(candidate);
    if (args[1] == "--compare-versions") return {args[2] > args[4] ? 0 : 1};
    if (args[1] == "--contents" || args[1] == "-K") return {0};
    Require(args[0] == "/usr/bin/pkexec" && args[1] == "--disable-internal-agent" &&
            args[2] == (deb ? "/usr/bin/dpkg" : "/usr/bin/rpm"), "unsafe command");
    ++transactions;
    Require(path.WriteString("changed"), "replace cache during authorization");
    Require(File(args.back()).ReadString().Value() == "package", "sealed snapshot changed");
    int fd = open(args.back().c_str(), O_WRONLY);
    Require(fd < 0 || write(fd, "x", 1) < 0, "snapshot writable");
    if (fd >= 0) close(fd);
    installed = outcome == 0;
    return {outcome};
  };
  Require(ProbePackageOwner(caps, exe, run), "owner");
  Require(caps.installed_package == "fixture" && caps.supported_formats == std::vector{format}, "format");
  Require(caps.linux_source == (deb ? LinuxInstallSource::Deb : LinuxInstallSource::Rpm), "origin");
  auto parsed = ParseCanonicalManifest(manifest, caps, "stable", false);
  Require(parsed.Succeeded() && parsed.Value() && parsed.Value()->asset.format == format, "manifest");
  auto release = *parsed.Value();
  GitHubReleaseCandidate gh;
  for (auto token : {"neutral", arm ? "amd64" : "arm64", arch.c_str()}) {
    GitHubReleaseCandidate::AssetEntry entry;
    entry.name = std::string("fixture-") + token + (deb ? ".deb" : ".rpm");
    gh.assets.push_back(entry);
  }
  auto match = MatchGitHubReleaseAsset(gh, caps, {});
  Require(match && match->first.name == gh.assets.back().name, "GitHub architecture");
  for (auto invalid : {std::string{}, fields("3.0.0-1"), "other " + arch + " 2.0.0-1", std::string("fixture x86 2.0.0-1")}) {
    candidate = invalid;
    CheckResultCode(CheckNativePackage(path, release, exe, run), Code::PackageInvalid);
  }
  if (!deb && !caps.can_verify) return; // RPM runtime is optional on DEB-only hosts.
  candidate = fields("1.0.0-1");
  release.version = *SemVer::Parse("1.0.0");
  CheckResultCode(CheckNativePackage(path, release, exe, run), Code::DowngradeRejected);
  candidate = fields("2.0.0-1");
  release.version = *SemVer::Parse("2.0.0");
  Require(path.WriteString("package"), "stage package");
  PlatformHandoffRequest request{.staged_file = path, .release = release, .staging_root = path, .state_file = path,
                                 .verified_sha256 = ComputeSha256Hex(path.ReadBytes().Value()), .verified_size = 7};
  Require(path.WriteString("changed"), "replace cache");
  CheckResultCode(CheckNativePackage(path, release, exe, run, &request), Code::HashMismatch);
  Require(transactions == 0, "unsafe transaction");
  for (int status : {126, 127, 1, 0}) {
    outcome = status;
    Require(path.WriteString("package"), "restage");
    auto result = CheckNativePackage(path, release, exe, run, &request);
    if (status == 0) Require(result.Succeeded(), "upgrade");
    else CheckResultCode(result, status == 126 ? Code::Cancelled : status == 127 ? Code::AuthorizationFailed : Code::InstallFailed);
  }
  Require(installed && transactions == 4, "session did not survive failed authorization");
}

void TestSystemPackage(const std::string& kind, const File& file) {
  const auto exe = "/opt/" + kind + "/payload";
  UpdaterCapabilities caps{.platform = PlatformKind::Linux, .architecture = Architecture::X64};
  auto run = [](std::vector<std::string> args) {
    auto result = RunPackageCommand(args);
    std::cerr << args[0] << " " << args[1] << " " << result.status << " " << result.output.substr(0, 100)
              << result.diagnostic.substr(0, 200) << "\n";
    return result;
  };
  Require(ProbePackageOwner(caps, exe, run) && caps.installed_package == "fixture-" + kind,
          "real owner lookup");
  ReleaseInfo release{.version = *SemVer::Parse("2.0.0")};
  release.asset.platform = caps.platform;
  release.asset.architecture = caps.architecture;
  release.asset.format = kind == "deb" ? Format::LinuxDeb : Format::LinuxRpm;
  auto invalid = CheckNativePackage(File("/opt/" + kind + "/payload"), release, exe, RunPackageCommand);
  CheckResultCode(invalid, Code::PackageInvalid);
  PlatformHandoffRequest request{.staged_file = file, .release = release, .staging_root = file, .state_file = file,
                                .verified_sha256 = ComputeSha256Hex(file.ReadBytes().Value()),
                                .verified_size = file.Stat().Value().size};
  auto result = CheckNativePackage(file, release, exe, run, &request);
  Require(result.Succeeded(), result.Succeeded() ? "" : result.Error().message);
  Require(File(exe).ReadString().Value() == "2.0.0", "incorrect installed bytes");
}

} // namespace

int main(int argc, char** argv) {
  if (argc == 3 && getuid() == 0 && getpid() == 1 && File("/container-fixture").IsFile()) {
    TestSystemPackage(argv[1], File(argv[2]));
    return 0;
  }
  char name[] = "/tmp/desktopupdater-native-XXXXXX";
  Require(mkdtemp(name) != nullptr, "temporary directory");
  File root(name);
  for (bool deb : {true, false}) {
    for (bool arm : {true, false}) TestMetadata(root.Child("test"), deb, arm);
  }
  CheckResultCode(PackageCommandOutcome({127, {}, "No authentication agent found"}), Code::AuthorizationUnavailable);
  CheckResultCode(PackageCommandOutcome({1, {}, "database lock was locked by another process"}), Code::PackageManagerBusy);
  CheckResultCode(PackageCommandOutcome({1, {}, "Failed dependencies:"}), Code::DependenciesMissing);
  auto script = root.Child("relaunch");
  Require(script.WriteString("#!/bin/sh\nprintf success > " + root.Child("started").Path()), "restart marker");
  std::filesystem::permissions(script.Path(), std::filesystem::perms::owner_all);
  pid_t pid = fork();
  if (pid == 0) _exit(ScheduleRelaunch(script.Path()) ? 0 : 1);
  int status = 0;
  Require(pid > 0 && waitpid(pid, &status, 0) == pid && status == 0, "schedule");
  for (int i = 0; i < 200 && !root.Child("started").IsFile(); ++i) usleep(10000);
  Require(root.Child("started").ReadString().Value() == "success", "relaunch on exit");
  root.DeleteRecursively();
}
