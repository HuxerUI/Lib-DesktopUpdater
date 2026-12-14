#include "updater_internal.h"

#include <windows.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <vector>

namespace huxerui::desktopupdater::detail {

namespace {

std::wstring Utf8ToWide(std::string_view utf8) {
  if (utf8.empty()) return {};
  const int len = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
  if (len <= 0) return {};
  std::wstring out(static_cast<std::size_t>(len), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), len);
  return out;
}

std::wstring CurrentExePathWide() {
  std::wstring buf(MAX_PATH, L'\0');
  while (true) {
    const DWORD n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    if (n == 0) return {};
    if (n < buf.size() - 1) {
      buf.resize(n);
      return buf;
    }
    buf.resize(buf.size() * 2);
  }
}

bool IsRunningInMsixPackage() noexcept {
  using GetCurrentPackageFullNameFn = LONG(WINAPI*)(UINT32*, PWSTR);
  HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
  if (!kernel32) return false;
  const auto fn = reinterpret_cast<GetCurrentPackageFullNameFn>(
      GetProcAddress(kernel32, "GetCurrentPackageFullName"));
  if (!fn) return false;
  UINT32 length = 0;
  const LONG rc = fn(&length, nullptr);
  return rc == ERROR_INSUFFICIENT_BUFFER;
}

Architecture DetectWindowsArch() noexcept {
#if defined(_M_ARM64) || defined(__aarch64__)
  return Architecture::Arm64;
#elif defined(_M_X64) || defined(__x86_64__)
  return Architecture::X64;
#elif defined(_M_IX86) || defined(__i386__)
  return Architecture::X86;
#else
  return Architecture::Unknown;
#endif
}

bool HasPeMagic(const File& file) {
  auto opened = file.OpenRead();
  if (!opened.Succeeded()) return false;
  std::array<std::byte, 2> magic{};
  auto n = opened.Value().Read(magic);
  return n.Succeeded() && n.Value() == 2 &&
         static_cast<unsigned char>(magic[0]) == 'M' &&
         static_cast<unsigned char>(magic[1]) == 'Z';
}

UpdateResult<std::string> ExtractAuthenticodeCertSha256(const std::wstring& file_path) {
  HCERTSTORE store = nullptr;
  HCRYPTMSG msg = nullptr;
  DWORD encoding = 0;
  DWORD content_type = 0;
  DWORD format_type = 0;

  const BOOL ok = CryptQueryObject(
      CERT_QUERY_OBJECT_FILE,
      file_path.c_str(),
      CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
      CERT_QUERY_FORMAT_FLAG_BINARY,
      0,
      &encoding,
      &content_type,
      &format_type,
      &store,
      &msg,
      nullptr);
  if (!ok || !store || !msg) {
    if (store) CertCloseStore(store, 0);
    if (msg) CryptMsgClose(msg);
    return Fail<std::string>(UpdateErrorCode::CodeSignatureInvalid,
                             "Unable to read Authenticode signer certificate from Windows executable");
  }

  struct Cleanup {
    HCERTSTORE s;
    HCRYPTMSG m;
    ~Cleanup() {
      if (s) CertCloseStore(s, 0);
      if (m) CryptMsgClose(m);
    }
  } cleanup{store, msg};

  DWORD signer_size = 0;
  if (!CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signer_size) || signer_size == 0) {
    return Fail<std::string>(UpdateErrorCode::CodeSignatureInvalid,
                             "Missing Authenticode signer info in Windows executable");
  }
  std::vector<std::uint8_t> signer_buf(signer_size);
  if (!CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, signer_buf.data(), &signer_size)) {
    return Fail<std::string>(UpdateErrorCode::CodeSignatureInvalid,
                             "Failed to read Authenticode signer info");
  }

  auto* signer_info = reinterpret_cast<PCMSG_SIGNER_INFO>(signer_buf.data());
  CERT_INFO cert_info{};
  cert_info.Issuer = signer_info->Issuer;
  cert_info.SerialNumber = signer_info->SerialNumber;

  PCCERT_CONTEXT cert = CertFindCertificateInStore(
      store,
      X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
      0,
      CERT_FIND_SUBJECT_CERT,
      &cert_info,
      nullptr);
  if (!cert) {
    return Fail<std::string>(UpdateErrorCode::CodeSignatureInvalid,
                             "Signer certificate not found in Authenticode PKCS#7 store");
  }

  const auto der = std::as_bytes(std::span{cert->pbCertEncoded, cert->cbCertEncoded});
  std::string fp = ComputeSha256Hex(der);
  CertFreeCertificateContext(cert);
  return UpdateResult<std::string>::Success(std::move(fp));
}

UpdateResult<bool> VerifyWindowsAuthenticode(const File& exe_file, const VerificationPolicy& policy) {
  if (!policy.verify_os_code_signature) {
    return UpdateResult<bool>::Success(false);
  }
  const std::wstring wide_path = Utf8ToWide(exe_file.Path());
  if (wide_path.empty()) {
    return Fail<bool>(UpdateErrorCode::InvalidArgument, "Invalid Windows executable path");
  }

  WINTRUST_FILE_INFO file_info{};
  file_info.cbStruct = sizeof(file_info);
  file_info.pcwszFilePath = wide_path.c_str();

  WINTRUST_DATA trust_data{};
  trust_data.cbStruct = sizeof(trust_data);
  trust_data.dwUIChoice = WTD_UI_NONE;
  trust_data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
  trust_data.dwUnionChoice = WTD_CHOICE_FILE;
  trust_data.pFile = &file_info;
  trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
  trust_data.dwProvFlags = WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL;

  GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
  const LONG status = WinVerifyTrust(nullptr, &action, &trust_data);

  trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
  WinVerifyTrust(nullptr, &action, &trust_data);

  if (status != ERROR_SUCCESS) {
    return Fail<bool>(UpdateErrorCode::CodeSignatureInvalid,
                      "Windows Authenticode verification failed (WinVerifyTrust status " +
                          std::to_string(static_cast<unsigned long>(status)) + ")");
  }

  if (policy.windows_expected_cert_sha256) {
    auto cert_fp = ExtractAuthenticodeCertSha256(wide_path);
    if (!cert_fp.Succeeded()) return UpdateResult<bool>::Failure(cert_fp.Error());
    std::string expected = *policy.windows_expected_cert_sha256;
    for (char& c : expected) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (!ConstantTimeEquals(cert_fp.Value(), expected)) {
      return Fail<bool>(UpdateErrorCode::CodeSignatureInvalid,
                        "Windows Authenticode signer certificate SHA-256 did not match pinned thumbprint");
    }
  }

  return UpdateResult<bool>::Success(true);
}

std::vector<wchar_t> BuildEnvironmentBlockWithOverrides(const std::map<std::wstring, std::wstring>& overrides) {
  std::map<std::wstring, std::wstring> merged;
  if (LPWCH raw = GetEnvironmentStringsW()) {
    const wchar_t* p = raw;
    while (*p != L'\0') {
      std::wstring entry(p);
      p += entry.size() + 1;
      const std::size_t eq = entry.find(L'=');
      if (eq != std::wstring::npos && eq > 0) {
        merged[entry.substr(0, eq)] = entry.substr(eq + 1);
      }
    }
    FreeEnvironmentStringsW(raw);
  }
  for (const auto& [k, v] : overrides) {
    merged[k] = v;
  }

  std::vector<wchar_t> block;
  for (const auto& [k, v] : merged) {
    block.insert(block.end(), k.begin(), k.end());
    block.push_back(L'=');
    block.insert(block.end(), v.begin(), v.end());
    block.push_back(L'\0');
  }
  block.push_back(L'\0');
  return block;
}

bool LaunchDetachedProcess(
    const std::wstring& application_path,
    std::wstring command_line,
    const std::map<std::wstring, std::wstring>& env_overrides) {
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  PROCESS_INFORMATION pi{};

  std::vector<wchar_t> env_block = BuildEnvironmentBlockWithOverrides(env_overrides);
  const DWORD flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;

  const BOOL ok = CreateProcessW(
      application_path.empty() ? nullptr : application_path.c_str(),
      command_line.data(),
      nullptr,
      nullptr,
      FALSE,
      flags,
      env_block.data(),
      nullptr,
      &si,
      &pi);
  if (!ok) return false;
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return true;
}

std::wstring LocatePowerShellExe() {
  wchar_t sys_dir[MAX_PATH] = {};
  const UINT n = GetSystemDirectoryW(sys_dir, MAX_PATH);
  if (n > 0 && n < MAX_PATH) {
    std::filesystem::path ps = std::filesystem::path(sys_dir) / L"WindowsPowerShell" / L"v1.0" / L"powershell.exe";
    if (std::filesystem::exists(ps)) return ps.wstring();
  }
  return L"powershell.exe";
}

// Static, zero-interpolation PowerShell script reading ALL paths and parameters from environment variables.
constexpr const wchar_t* kWindowsBurnHandoffScript =
    L"$pidVal = [int]$env:HUXERUI_UPDATER_PID;"
    L"$installer = $env:HUXERUI_UPDATER_INSTALLER;"
    L"$mode = $env:HUXERUI_UPDATER_UI_MODE;"
    L"$relaunch = $env:HUXERUI_UPDATER_RELAUNCH;"
    L"$appExe = $env:HUXERUI_UPDATER_APP_EXE;"
    L"$stateFile = $env:HUXERUI_UPDATER_STATE_FILE;"
    L"$fromVer = $env:HUXERUI_UPDATER_FROM_VER;"
    L"$toVer = $env:HUXERUI_UPDATER_TO_VER;"
    L"try { Wait-Process -Id $pidVal -Timeout 60 -ErrorAction SilentlyContinue } catch {};"
    L"$args = @();"
    L"if ($mode -eq 'passive') { $args = @('/passive', '/norestart') }"
    L"elseif ($mode -eq 'quiet') { $args = @('/quiet', '/norestart') };"
    L"try {"
    L"  if ($args.Count -gt 0) { $p = Start-Process -FilePath $installer -ArgumentList $args -Wait -PassThru }"
    L"  else { $p = Start-Process -FilePath $installer -Wait -PassThru };"
    L"  $code = $p.ExitCode;"
    L"  if ($code -eq 0 -or $code -eq 3010) {"
    L"    @{ status='succeeded'; from_version=$fromVer; to_version=$toVer; diagnostic='Installer completed'; staged_path=$installer } | ConvertTo-Json -Compress | Set-Content -LiteralPath $stateFile -Encoding UTF8;"
    L"    if ($relaunch -eq '1' -and $appExe -and (Test-Path -LiteralPath $appExe)) { Start-Process -FilePath $appExe }"
    L"  } else {"
    L"    @{ status='failed'; from_version=$fromVer; to_version=$toVer; diagnostic=('Installer exited with code ' + $code); staged_path=$installer } | ConvertTo-Json -Compress | Set-Content -LiteralPath $stateFile -Encoding UTF8"
    L"  }"
    L"} catch {"
    L"  @{ status='failed'; from_version=$fromVer; to_version=$toVer; diagnostic=$_.Exception.Message; staged_path=$installer } | ConvertTo-Json -Compress | Set-Content -LiteralPath $stateFile -Encoding UTF8"
    L"}";

constexpr const wchar_t* kWindowsPortableSwapScript =
    L"$pidVal = [int]$env:HUXERUI_UPDATER_PID;"
    L"$srcDir = $env:HUXERUI_UPDATER_EXTRACTED_DIR;"
    L"$dstDir = $env:HUXERUI_UPDATER_APP_DIR;"
    L"$bakDir = $env:HUXERUI_UPDATER_BACKUP_DIR;"
    L"$relaunch = $env:HUXERUI_UPDATER_RELAUNCH;"
    L"$appExe = $env:HUXERUI_UPDATER_APP_EXE;"
    L"$stateFile = $env:HUXERUI_UPDATER_STATE_FILE;"
    L"$fromVer = $env:HUXERUI_UPDATER_FROM_VER;"
    L"$toVer = $env:HUXERUI_UPDATER_TO_VER;"
    L"try { Wait-Process -Id $pidVal -Timeout 60 -ErrorAction SilentlyContinue } catch {};"
    L"$moved = @();"
    L"try {"
    L"  New-Item -ItemType Directory -Force -Path $bakDir | Out-Null;"
    L"  $items = Get-ChildItem -LiteralPath $srcDir -Force;"
    L"  foreach ($it in $items) {"
    L"    $dst = Join-Path $dstDir $it.Name;"
    L"    $bak = Join-Path $bakDir $it.Name;"
    L"    if (Test-Path -LiteralPath $dst) { Move-Item -LiteralPath $dst -Destination $bak -Force; $moved += $it.Name };"
    L"    Move-Item -LiteralPath $it.FullName -Destination $dst -Force;"
    L"  };"
    L"  @{ status='succeeded'; from_version=$fromVer; to_version=$toVer; diagnostic='Portable update applied'; backup_path=$bakDir } | ConvertTo-Json -Compress | Set-Content -LiteralPath $stateFile -Encoding UTF8;"
    L"  if ($relaunch -eq '1' -and $appExe -and (Test-Path -LiteralPath $appExe)) { Start-Process -FilePath $appExe }"
    L"} catch {"
    L"  $err = $_.Exception.Message;"
    L"  try {"
    L"    foreach ($name in $moved) {"
    L"      $dst = Join-Path $dstDir $name;"
    L"      $bak = Join-Path $bakDir $name;"
    L"      if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Recurse -Force -ErrorAction SilentlyContinue };"
    L"      if (Test-Path -LiteralPath $bak) { Move-Item -LiteralPath $bak -Destination $dst -Force }"
    L"    };"
    L"    @{ status='rolled_back'; from_version=$fromVer; to_version=$toVer; diagnostic=$err } | ConvertTo-Json -Compress | Set-Content -LiteralPath $stateFile -Encoding UTF8"
    L"  } catch {"
    L"    @{ status='failed'; from_version=$fromVer; to_version=$toVer; diagnostic=($err + '; rollback failed: ' + $_.Exception.Message) } | ConvertTo-Json -Compress | Set-Content -LiteralPath $stateFile -Encoding UTF8"
    L"  }"
    L"}";

} // namespace

UpdaterCapabilities PlatformProbeCapabilities() noexcept {
  UpdaterCapabilities caps;
  caps.platform = PlatformKind::Windows;
  caps.architecture = DetectWindowsArch();
  caps.supported_formats = {
      PackageFormat::WindowsSetupExe,
      PackageFormat::PortableZip,
      PackageFormat::TarGzip,
  };
  caps.can_check = true;
  caps.can_download = true;
  caps.can_verify_os_code_sign = true;
  caps.requires_elevation_possible = true;

  if (IsRunningInMsixPackage()) {
    caps.install_origin = InstallOrigin::ExternallyManaged;
    caps.can_install = false;
    caps.unsupported_reason = "Application is packaged as MSIX / Microsoft Store and managed externally";
  } else {
    caps.install_origin = InstallOrigin::SelfManaged;
    caps.can_install = true;
  }
  return caps;
}

std::optional<std::uint64_t> PlatformAvailableDiskSpace(const File& directory) noexcept {
  const std::wstring path = Utf8ToWide(directory.Path());
  if (path.empty()) return std::nullopt;
  ULARGE_INTEGER free_avail{};
  if (!GetDiskFreeSpaceExW(path.c_str(), &free_avail, nullptr, nullptr)) {
    return std::nullopt;
  }
  return static_cast<std::uint64_t>(free_avail.QuadPart);
}

void PlatformTightenDirectoryPermissions(const File&) noexcept {
  // User-profile AppData\Local cache already inherits per-user ACLs on Windows.
}

UpdateResult<PlatformVerificationResult> PlatformVerifyStagedPackage(
    const File& staged_file,
    const ReleaseInfo& release,
    const VerificationPolicy& policy,
    const File& staging_root) {
  if (release.asset.format == PackageFormat::WindowsSetupExe) {
    if (!HasPeMagic(staged_file)) {
      return Fail<PlatformVerificationResult>(UpdateErrorCode::PackageInvalid,
                                              "Staged Windows installer does not have a valid PE/MZ header");
    }
    auto auth = VerifyWindowsAuthenticode(staged_file, policy);
    if (!auth.Succeeded()) {
      return UpdateResult<PlatformVerificationResult>::Failure(auth.Error());
    }
    return UpdateResult<PlatformVerificationResult>::Success(
        PlatformVerificationResult{.os_signature_verified = auth.Value()});
  }

  if (release.asset.format == PackageFormat::PortableZip || release.asset.format == PackageFormat::TarGzip) {
    const File verify_dir = staging_root.Child("verify-extract");
    if (verify_dir.IsDirectory()) verify_dir.DeleteRecursively();
    auto extracted = ExtractArchiveSafely(staged_file, verify_dir, policy.max_package_bytes);
    verify_dir.DeleteRecursively();
    if (!extracted.Succeeded()) {
      return UpdateResult<PlatformVerificationResult>::Failure(extracted.Error());
    }
    return UpdateResult<PlatformVerificationResult>::Success(
        PlatformVerificationResult{.os_signature_verified = false});
  }

  return Fail<PlatformVerificationResult>(UpdateErrorCode::Unsupported,
                                          "Unsupported package format on Windows");
}

UpdateResult<void> PlatformLaunchHandoff(const PlatformHandoffRequest& request) {
  const std::wstring exe_path = CurrentExePathWide();
  const DWORD current_pid = GetCurrentProcessId();

  if (request.release.asset.format == PackageFormat::WindowsSetupExe) {
    const std::wstring installer_wide = Utf8ToWide(request.staged_file.Path());
    const std::wstring ui_mode =
        request.options.windows_ui_mode == WindowsInstallerUiMode::Quiet     ? L"quiet"
        : request.options.windows_ui_mode == WindowsInstallerUiMode::Passive ? L"passive"
                                                                             : L"interactive";

    // Direct Burn launch when interactive and no relaunch wrapper is requested.
    if (!request.options.relaunch_after_install &&
        request.options.windows_ui_mode == WindowsInstallerUiMode::Interactive) {
      std::wstring cmd = L"\"" + installer_wide + L"\"";
      STARTUPINFOW si{};
      si.cb = sizeof(si);
      PROCESS_INFORMATION pi{};
      if (!CreateProcessW(installer_wide.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                          DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP, nullptr, nullptr, &si, &pi)) {
        return Fail<void>(UpdateErrorCode::InstallFailed,
                          "Failed to launch Windows setup executable (Win32 error " +
                              std::to_string(GetLastError()) + ")");
      }
      CloseHandle(pi.hThread);
      CloseHandle(pi.hProcess);
      return UpdateResult<void>::Success();
    }

    const std::wstring ps_exe = LocatePowerShellExe();
    std::wstring ps_cmd = L"\"" + ps_exe +
                          L"\" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command \"" +
                          kWindowsBurnHandoffScript + L"\"";
    std::map<std::wstring, std::wstring> env{
        {L"HUXERUI_UPDATER_PID", std::to_wstring(current_pid)},
        {L"HUXERUI_UPDATER_INSTALLER", installer_wide},
        {L"HUXERUI_UPDATER_UI_MODE", ui_mode},
        {L"HUXERUI_UPDATER_RELAUNCH", request.options.relaunch_after_install ? L"1" : L"0"},
        {L"HUXERUI_UPDATER_APP_EXE", exe_path},
        {L"HUXERUI_UPDATER_STATE_FILE", Utf8ToWide(request.state_file.Path())},
        {L"HUXERUI_UPDATER_FROM_VER", Utf8ToWide(request.current_version.ToString())},
        {L"HUXERUI_UPDATER_TO_VER", Utf8ToWide(request.release.version.ToString())},
    };
    if (LaunchDetachedProcess(ps_exe, std::move(ps_cmd), env)) {
      return UpdateResult<void>::Success();
    }

    // Fallback: direct CreateProcessW on Burn installer with whitelisted arguments.
    std::wstring fallback_cmd = L"\"" + installer_wide + L"\"";
    if (request.options.windows_ui_mode == WindowsInstallerUiMode::Passive) {
      fallback_cmd += L" /passive /norestart";
    } else if (request.options.windows_ui_mode == WindowsInstallerUiMode::Quiet) {
      fallback_cmd += L" /quiet /norestart";
    }
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(installer_wide.c_str(), fallback_cmd.data(), nullptr, nullptr, FALSE,
                        DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP, nullptr, nullptr, &si, &pi)) {
      return Fail<void>(UpdateErrorCode::InstallFailed,
                        "Failed to launch Windows installer handoff (Win32 error " +
                            std::to_string(GetLastError()) + ")");
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return UpdateResult<void>::Success();
  }

  if (request.release.asset.format == PackageFormat::PortableZip ||
      request.release.asset.format == PackageFormat::TarGzip) {
    if (exe_path.empty()) {
      return Fail<void>(UpdateErrorCode::InstallFailed, "Unable to locate running Windows executable path");
    }
    const File extract_dir = request.staging_root.Child("extracted").Child(request.release.version.ToString());
    if (extract_dir.IsDirectory()) extract_dir.DeleteRecursively();
    auto extracted = ExtractArchiveSafely(request.staged_file, extract_dir, 1024ull << 20);
    if (!extracted.Succeeded()) return extracted;

    // Unwrap single top-level directory inside archive if present.
    File payload_root = extract_dir;
    if (auto children = extract_dir.ListChildren();
        children.Succeeded() && children.Value().size() == 1 && children.Value()[0].IsDirectory()) {
      payload_root = children.Value()[0];
    }

    const std::filesystem::path app_dir = std::filesystem::path(exe_path).parent_path();
    const File backup_dir = request.staging_root.Child("backup-" + request.current_version.ToString());
    if (backup_dir.IsDirectory()) backup_dir.DeleteRecursively();

    const std::wstring ps_exe = LocatePowerShellExe();
    std::wstring ps_cmd = L"\"" + ps_exe +
                          L"\" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command \"" +
                          kWindowsPortableSwapScript + L"\"";
    std::map<std::wstring, std::wstring> env{
        {L"HUXERUI_UPDATER_PID", std::to_wstring(current_pid)},
        {L"HUXERUI_UPDATER_EXTRACTED_DIR", Utf8ToWide(payload_root.Path())},
        {L"HUXERUI_UPDATER_APP_DIR", app_dir.wstring()},
        {L"HUXERUI_UPDATER_BACKUP_DIR", Utf8ToWide(backup_dir.Path())},
        {L"HUXERUI_UPDATER_RELAUNCH", request.options.relaunch_after_install ? L"1" : L"0"},
        {L"HUXERUI_UPDATER_APP_EXE", exe_path},
        {L"HUXERUI_UPDATER_STATE_FILE", Utf8ToWide(request.state_file.Path())},
        {L"HUXERUI_UPDATER_FROM_VER", Utf8ToWide(request.current_version.ToString())},
        {L"HUXERUI_UPDATER_TO_VER", Utf8ToWide(request.release.version.ToString())},
    };
    if (!LaunchDetachedProcess(ps_exe, std::move(ps_cmd), env)) {
      return Fail<void>(UpdateErrorCode::InstallFailed, "Failed to spawn Windows portable update handoff process");
    }
    return UpdateResult<void>::Success();
  }

  return Fail<void>(UpdateErrorCode::Unsupported, "Unsupported package format for Windows handoff");
}

void PlatformCleanupBackup(const PersistedUpdateState& state) noexcept {
  if (state.backup_path.empty()) return;
  try {
    File bak(state.backup_path);
    if (bak.IsDirectory()) {
      bak.DeleteRecursively();
    } else if (bak.Exists()) {
      bak.Delete();
    }
  } catch (...) {
  }
}

} // namespace huxerui::desktopupdater::detail
