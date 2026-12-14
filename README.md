# Lib-DesktopUpdater

Lib-DesktopUpdater is a C++20 desktop auto-updater library for [HuxerUI](https://github.com/HuxerUI/HuxerUI). It provides canonical JSON manifest and GitHub Releases feed adapters, strict SemVer 2.0.0 comparison, resumable streaming downloads over `HttpClient`, SHA-256 and RFC 8032 Ed25519 signature verification, OS-native code signature checks, safe archive extraction via `HuxerUI::Archive`, and detached install/restart handoff with automatic rollback on Windows, macOS, and Linux. Applications link `HuxerUI::DesktopUpdater` and use the `huxerui::desktopupdater` namespace.

## Integration

Use CMake 3.20 or later (C++20) or `mcpp` (C++23) with HuxerUI 0.7.0. Load the HuxerUI SDK with `find_package(HuxerUI CONFIG REQUIRED)` and add **one** of the following declarations after creating your application target.

### CMake (Git tag)

Set `LIB_DESKTOPUPDATER_TAG` to an existing [Lib-DesktopUpdater Git tag](https://github.com/HuxerUI/Lib-DesktopUpdater/tags), such as a release tag. Pass the plain tag name without `refs/tags/`.

```cmake
huxerui_use_library(my_app
    TARGET HuxerUI::DesktopUpdater
    URL "https://github.com/HuxerUI/Lib-DesktopUpdater.git"
    TAG "${LIB_DESKTOPUPDATER_TAG}"
)
```

### CMake (Git commit)

Pin an exact 40-character commit SHA for reproducible builds when targeting a specific revision.

```cmake
huxerui_use_library(my_app
    TARGET HuxerUI::DesktopUpdater
    URL "https://github.com/HuxerUI/Lib-DesktopUpdater.git"
    COMMIT "<40-character-commit-sha>"
)
```

CMake consumers include `<huxerui/desktopupdater.h>`.

### mcpp

Add the repository dependency to your application's `mcpp.toml` and import the `DesktopUpdater` module:

```toml
[dependencies]
Lib-DesktopUpdater = { git = "https://github.com/HuxerUI/Lib-DesktopUpdater.git", rev = "<40-character-commit-sha>" }
```

```cpp
import huxerui;
import DesktopUpdater;
```

## Quick start

Register `huxerui::desktopupdater::MakeInstallHook` (or `huxerui::desktopupdater::Install` followed by `Configure()`) once in `AppOptions::application_hooks`. Acquire `UseService<DesktopUpdater>()` from a composable view or startup task on the application thread.

```cpp
#include <huxerui/desktopupdater.h>
#include <huxerui/huxerui.h>

#include <string>

using namespace huxerui;
using namespace huxerui::desktopupdater;

constexpr std::string_view kReleasePublicKeyBase64 = "<base64-32-byte-ed25519-public-key>";

[[huxerui::composable]]
View UpdaterPane() {
  auto updater = UseService<DesktopUpdater>();
  auto tasks = UseTaskScope();
  auto status = UseState(std::string("Idle"));

  return Column {
    Text(status),
    Button("Check and install update").OnClick([updater, tasks, status] {
      tasks.Launch([updater, status]() -> Task<void> {
        if (!updater->Capabilities().can_check) {
          status = "Auto-update is not supported on this host.";
          co_return;
        }

        auto check = co_await updater->CheckForUpdateAsync();
        if (!check.Succeeded()) {
          status = check.Error().message;
          co_return;
        }
        if (!check.Value().update_available) {
          status = "Application is up to date.";
          co_return;
        }

        auto staged = co_await updater->DownloadAndVerifyAsync(
            *check.Value().release,
            [status](DownloadProgress progress) {
              status = "Downloaded " + std::to_string(progress.downloaded_bytes) + " bytes";
            });
        if (!staged.Succeeded()) {
          status = staged.Error().message;
          co_return;
        }

        auto applied = co_await updater->InstallAndRestartAsync(staged.Value(), {
            .relaunch_after_install = true,
            .quit_application = true,
            .before_quit = []() -> Task<bool> {
              co_return true;
            },
        });
        if (!applied.Succeeded()) {
          status = applied.Error().message;
        }
      });
    }),
  }.With(Spacing(8.0F));
}

View App() { return UpdaterPane(); }

UpdaterConfig MakeUpdaterConfig() {
  return UpdaterConfig{
      .current_version = *SemVer::Parse("1.0.0"),
      .channel = "stable",
      .source = JsonManifestSource{.manifest_url = "https://updates.example.com/manifest.json"},
      .verification = {
          .allowed_hosts = {"updates.example.com"},
          .public_keys = {*Ed25519PublicKey::FromBase64(kReleasePublicKeyBase64, "prod-2026")},
      },
  };
}

const Application application{
    App,
    {.application_hooks = {MakeInstallHook(MakeUpdaterConfig())}},
};
```

After restarting into an updated release, inspect `DesktopUpdater::LastUpdateReport()` and call `ConfirmUpdateHealthAsync()` once startup completes cleanly to remove rollback backups and obsolete staging files.

## Capabilities

| Use case | Public API |
| --- | --- |
| Inspect host OS, architecture, install origin, and supported formats | `DesktopUpdater::Capabilities()`, `UpdaterCapabilities`, `InstallOrigin`. [Public header](include/huxerui/desktopupdater.h) |
| Parse and compare semantic versions | `SemVer::Parse()`, `SemVer::ToString()`, `SemVer::operator<=>`. |
| Check canonical JSON manifests, GitHub Releases, or custom feeds | `JsonManifestSource`, `GitHubReleasesSource`, `CustomFeedSource`, `DesktopUpdater::CheckForUpdateAsync()`. |
| Stream resumable downloads with SHA-256, Ed25519, and OS code-sign checks | `DesktopUpdater::DownloadAndVerifyAsync()`, `VerificationPolicy`, `Ed25519PublicKey`, `StagedUpdate`. |
| Trigger installer or atomic replacement with pre-quit hook and rollback | `DesktopUpdater::InstallAndRestartAsync()`, `InstallOptions`, `WindowsInstallerUiMode`. |
| Report post-update outcome and clean up backups after healthy launch | `DesktopUpdater::LastUpdateReport()`, `ConfirmUpdateHealthAsync()`, `CleanupStagingAsync()`. |

## Update manifest and signing

### Canonical JSON manifest (`schema_version = 1`)

```json
{
  "schema_version": 1,
  "version": "1.4.0",
  "channel": "stable",
  "published_at": "2026-12-14T10:00:00Z",
  "mandatory": false,
  "minimum_supported_version": "1.1.0",
  "release_notes": "## What's New\n- Improved rendering performance",
  "release_notes_url": "https://github.com/org/app/releases/tag/v1.4.0",
  "assets": [
    {
      "platform": "windows",
      "arch": "x64",
      "format": "windows_setup_exe",
      "url": "https://releases.example.com/MyApp-1.4.0-windows-x64-setup.exe",
      "size": 42184920,
      "sha256": "<64-char-lowercase-sha256>",
      "ed25519_sig": "<base64-64-byte-ed25519-signature>",
      "key_id": "prod-2026"
    }
  ]
}
```

### Canonical Ed25519 signature payload

`ed25519_sig` signs the exact UTF-8 bytes returned by `CanonicalSignaturePayload(version, asset)`:

```text
huxerui-update-v1\n<version>\n<platform>\n<arch>\n<format>\n<sha256_hex>\n<size_or_0>
```

Binding version, platform, architecture, format, SHA-256 digest, and size prevents cross-platform substitution and replay attacks. Supply multiple entries in `VerificationPolicy::public_keys` to rotate keys cleanly.

### GitHub Releases adapter

When `GitHubReleasesSource::manifest_asset_name` (default `update-manifest.json`) is attached to a release, Lib-DesktopUpdater downloads and validates it using the canonical manifest pipeline above. Otherwise it matches assets by platform, architecture, and extension (or custom `asset_filter`) and reads optional `SHA256SUMS` / `<asset>.sha256` and `<asset>.sig` sidecar assets.

## Platform support

| Platform | Primary HuxerUI package | Additional formats | Verification and handoff |
| --- | --- | --- | --- |
| Windows | WiX Burn Setup `.exe` | Portable `.zip`, `.tar.gz` | PE header check, Authenticode (`WinVerifyTrust` + optional certificate SHA-256 pinning), MSIX detection, whitelisted Burn UI modes, transactional Burn/MSI rollback or portable backup rollback |
| macOS | `.dmg` containing `.app` | `.app.zip`, `.tar.gz` | Read-only `hdiutil` mount, `SecStaticCodeCheckValidity`, `CFBundleIdentifier` and Team ID consistency, App Translocation and Mac App Store detection, atomic `.app` swap with rollback |
| Linux | `.AppImage` | `.tar.gz`, Portable `.zip` | ELF header check, `$APPIMAGE` / Flatpak / Snap / `/usr` package detection, same-filesystem `fsync` + atomic rename with `.bak` rollback |
| Android, iOS, Web | — | — | Compiled stub reporting `InstallOrigin::UnsupportedHost` and returning `UpdateErrorCode::Unsupported` |

### Security defaults

- `require_https = true` with hop-by-hop redirect checks rejecting HTTPS-to-HTTP downgrades and stripping `Authorization` and `Cookie` headers across origins.
- `require_sha256 = true`, verified after download and re-verified immediately before installation handoff (TOCTOU protection).
- `require_ed25519_signature = true` by default; explicit opt-out is required for unsigned local development builds.
- `verify_os_code_signature = true`, `require_matching_app_identity = true`, and `allow_downgrade = false`.
- Remote manifests cannot supply executable command-line flags; detached handoff helpers pass dynamic paths exclusively through process environment variables without shell string interpolation.

## Preview and tests

The [preview app](examples/preview) displays host capabilities, install origin, supported formats, last update reports, and interactive update checks.

Build and run the unit test suite from the library root with the installed HuxerUI SDK:

```sh
cmake -S . -B build -G Ninja \
    -DHuxerUI_DIR=/path/to/huxerui-sdk/lib/cmake/HuxerUI \
    -DHUXERUI_DESKTOPUPDATER_BUILD_TESTS=ON \
    -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
```

## License

Lib-DesktopUpdater is distributed under the [MIT License](LICENSE).
