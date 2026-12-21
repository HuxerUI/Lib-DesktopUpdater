# Lib-DesktopUpdater

Lib-DesktopUpdater is a C++20 desktop auto-updater library for [HuxerUI](https://github.com/HuxerUI/HuxerUI). It provides canonical JSON manifest and GitHub Releases feed adapters, strict SemVer 2.0.0 comparison, resumable streaming downloads over `HttpClient`, SHA-256 and RFC 8032 Ed25519 signature verification, OS-native code signature checks, safe archive extraction via `HuxerUI::Archive`, native DEB/RPM upgrades through Polkit, Linux portable directory updates, and detached installer or file replacement on supported desktop hosts. Applications link `HuxerUI::DesktopUpdater` and use the `huxerui::desktopupdater` namespace.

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
huxerui.huxerui = { version = "0.7.0", override = true }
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
  auto tasks = UseApplicationTaskScope();
  auto ready = UseState(std::optional<StagedUpdate>{});
  auto status = UseState(std::string("Idle"));

  return Column {
    Text(status),
    Button("Check and download").OnClick([updater, tasks, status, ready] {
      tasks.Launch([updater, status, ready]() -> Task<void> {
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

        ready = std::optional{staged.Value()};
        status = "Verified " + staged.Value().release.version.ToString();
      });
    }),
    Button("Confirm install").OnClick([updater, tasks, status, ready] {
      const std::optional<StagedUpdate> update = ready;
      if (!update || !updater->Capabilities().can_install) return;
      tasks.Launch([updater, status, update]() -> Task<void> {
        auto applied = co_await updater->InstallAndRestartAsync(*update);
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
| Run a native transaction or launch a detached handoff with lifecycle callbacks | `DesktopUpdater::InstallAndRestartAsync()`, `InstallOptions`, `WindowsInstallerUiMode`. |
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

### Private and public GitHub Releases

Use a short-lived credential supplied by the application at runtime. Grant read access to repository contents and pin the publisher's Ed25519 public key separately. Never ship a shared token in an executable, manifest or application resource. Omit the token for anonymous releases.

```cpp
UpdaterConfig GitHubConfig(std::string owner, std::string repo, SemVer current,
                           Ed25519PublicKey publisher, std::optional<std::string> runtime_token) {
  return UpdaterConfig{
      .current_version = current,
      .source = GitHubReleasesSource{
          .owner = std::move(owner),
          .repo = std::move(repo),
          .bearer_token = std::move(runtime_token),
      },
      .verification = {.public_keys = {publisher}},
  };
}
```

For Enterprise, set `api_base_url` to the trusted HTTPS API root including its path prefix, for example `https://git.example.org/api/v3`. The library derives [asset endpoints](https://docs.github.com/en/rest/releases/assets#get-a-release-asset) from that root, repository and numeric ID. It requests binary content for every asset, accepts a direct response or follows a redirect, and strips credentials before contacting storage. If you configure `allowed_hosts`, include the API, the actual storage hosts and any independent manifest hosts. TLS verification remains enabled.

- Attach `update-manifest.json` or set `manifest_asset_name`. Use the exact browser or API URL of an attached asset in the manifest. An independent URL is fetched without GitHub credentials.
- Without a manifest, use platform and architecture filenames or supply `asset_filter`. The adapter compares the API digest with available checksums from `SHA256SUMS`, `SHA256SUMS.txt`, a configured `checksums_asset_name` and `<asset>.sha256`. Conflicting values fail verification. Supply `<asset>.sig` as a Base64 signature of the canonical payload. A configured fallback `checksums_signature_asset_name` must also contain this signature. Signing only the checksum list does not bind the release version.
- Retry an interrupted download with the same `ReleaseInfo`. The partial cache records a hash of the stable URL, SHA-256 and a strong ETag. A fresh API request renews storage redirects. A valid 206 must match offset, total length and ETag. A 200 replaces partial data, a 416 or inconsistent range triggers a full request, and final length, hash, signature and package checks still apply.
- Inspect `UpdateError::code` and `http_status`. A release 404 triggers a repository visibility check. GitHub can conceal private resources, so `RepositoryUnavailable`, `ReleaseUnavailable` and `AssetUnavailable` include hidden resources. Anonymous denial, invalid credentials, rate limits, expired storage links and interrupted transfers have distinct error codes.

### Linux system packages

The updater identifies the executable through `/proc/self/exe` and checks ownership and installed metadata with `dpkg-query` and `rpm`. A confirmed owner selects the matching format. Query `linux_source`, `installed_package`, `installed_package_version` and `installable_formats` before offering installation. Set `preferred_format` before checking if the application accepts only one strategy. It cannot turn a portable binary into a system package.

Publish one entry per architecture. The canonical signing names are `linux_deb`, `linux_rpm`, `x64` and `arm64`. The manifest parser accepts `deb`, `rpm`, `amd64`, `x86_64` and `aarch64` aliases. Use the installed package's native architecture in the binary package.

```json
[
  {"platform":"linux","arch":"amd64","format":"linux_deb","url":"https://updates.example.org/product_2.0.0-1_amd64.deb","sha256":"<hex>","ed25519_sig":"<base64>"},
  {"platform":"linux","arch":"aarch64","format":"linux_rpm","url":"https://updates.example.org/product-2.0.0-1.aarch64.rpm","sha256":"<hex>","ed25519_sig":"<base64>"}
]
```

Use an application task scope that survives window closure. Present the verified release to the user, then call this function from the confirmation action. The application owns saving and resuming work. Keep the session alive through authorization and the transaction.

```cpp
Task<UpdateResult<void>> InstallConfirmed(StagedUpdate staged,
                                          std::function<Task<bool>()> save_and_pause,
                                          std::function<void()> resume) {
  auto updater = UseService<DesktopUpdater>();
  InstallOptions options;
  options.before_install = std::move(save_and_pause);
  options.after_install = [resume = std::move(resume)](const UpdateResult<InstallStatus>& outcome) {
    if (!outcome.Succeeded() || outcome.Value() == InstallStatus::RestartRequired) resume();
  };
  co_return co_await updater->InstallAndRestartAsync(staged, std::move(options));
}
```

- The native package name and architecture must match the installed owner exactly. Use a SemVer upstream version such as `2.0.0`, an optional epoch and distribution revision such as `1:2.0.0-3`, or `~` for the prerelease separator. Native upgrades always require a SHA-256 digest and a strictly newer package version, even when feed downgrades are enabled. DEB uses `dpkg --compare-versions`. RPM uses the system librpmio EVR API.
- A private user-owned cache holds downloads. Linux rejects linked staging files and restricts directories to mode 0700. Immediately before authorization the worker copies the package to a [sealed memfd](https://man7.org/linux/man-pages/man2/memfd_create.2.html), rehashes it and validates native metadata again. The package manager reads that snapshot through procfs while the worker holds the descriptor. The descriptor closes on completion or failure. Budget enough memory or swap for one package. Successful native installation removes the cached file. On failure it remains available for retry or `CleanupStagingAsync()`.
- Only the fixed system commands `dpkg --refuse-downgrade --install` and `rpm --upgrade` run via [pkexec](https://polkit.pages.freedesktop.org/polkit/pkexec.1.html) with the internal terminal agent disabled. A registered desktop agent and system policy determine authorization at install time. Keep maintainer scripts noninteractive. The application never handles passwords. Package manager checks remain in effect. An unsuccessful transaction can leave changes on disk, especially with dpkg. There is no updater rollback for system packages.
- `before_install` runs before the legacy `before_quit`. Either may cancel. After preparation starts, `after_install` receives success or failure before any requested quit. Callbacks run on the application thread. As with other HuxerUI Tasks, cancelling the scope suppresses continuations and cannot undo an active system transaction.
- On cancellation, authorization failure, lock contention, missing dependencies or installation failure, the service returns a typed error and keeps the process running. Success requires a matching package database entry after the transaction. With both default options enabled, the unprivileged relaunch process waits for the current process to exit using a pidfd. `Installed` means the restart was scheduled. `RestartRequired` means a manual restart is needed, including when relaunch is disabled or unavailable. Set `quit_application = false` to keep the session running after success.

### Linux portable ZIP and TAR.GZ

Ship a dedicated directory containing the application, libraries and resources. Both supported packaging paths automatically create `.huxerui-portable.json` **after** staging the final executables, runtime libraries and resources. They use [the same packaging script](buildtools/portable/Package.cmake) and require a Linux host with CMake 3.20+, GNU find and mktemp. No Python interpreter is needed for packaging. Signing and publishing the resulting archives are separate release steps.

#### CMake

A HuxerUI application that directly links the source dependency `HuxerUI::DesktopUpdater` automatically gets a `<target>-portable` target in Linux packaging builds. Keep your [existing CMake integration](examples/preview/CMakeLists.txt). No packaging call is required. Explicitly registered targets take precedence.

```sh
cmake -S . -B build-portable -DHUXERUI_PACKAGE=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build-portable --config Release --target my_app-portable
```

The target produces both `my_app-linux-<arch>.zip` and `my_app-linux-<arch>.tar.gz` in `portable/Release` under the app's build directory. It uses HuxerUI's application install component, runtime deployment (including patchelf) and bundle identifier. The default payload is the staged `usr/` subtree with entry `bin/<target-file-name>`. Install application data into that subtree using the same component. The default target is available in Linux packaging builds with `HUXERUI_LINUX_SYSTEM_PACKAGE` disabled. The regular install, AppImage, DEB and RPM targets remain unchanged.

For an existing custom CMake install layout, pass `COMPONENT` to select your application's install rules, `ID` to set a stable identity, `SUBTREE` to select a directory relative to the staged prefix (default `.` for custom components), and `ENTRY` for the relative ELF path. A custom component must install the complete runtime into a fresh prefix.

```cmake
huxerui_desktopupdater_add_portable_package(my_app
    COMPONENT PortableRuntime ID org.example.product SUBTREE product ENTRY bin/product)
```

#### mcpp

Adding `Lib-DesktopUpdater` to the application's dependencies registers both portable formats through the library's own [build program](build.mcpp). Leave the application's `build.mcpp` unchanged. An application without a build program also works.

```sh
mcpp pack --pkg-format portable-zip
mcpp pack --pkg-format portable-tgz
```

Use the artifact path printed by mcpp, or read `data.artifacts[].path` with `--message-format json`. The packager reads the standard quoted `[package.metadata.huxerui].id` in the application's `mcpp.toml` enclosing the staging directory. It verifies `[package].name` against the staged package and reads the ELF entry from `mcpp-package.json`. The executable and package may have different names. For multiple programs pass the program to `mcpp pack`. For a custom staging layout without a matching manifest, the optional `desktopupdater.packaging` module still supports `huxerui::desktopupdater::packaging::configure("my_target", "org.example.product")`. The built-in mcpp `zip` and `tar` formats remain unchanged.

The default mode bundles runtime libraries. On Linux desktop, mcpp uses the published `huxerui.archive` 0.1.1 package with native codec targets. This avoids introducing a CMake `prepare` action that triggers the [mcpp #702 ordering guard](https://github.com/mcpp-community/mcpp/pull/702) when a resource path starts with the executable name. Other dependencies that add their own `prepare` actions can still trigger this engine bug. CMake and other platforms retain their existing Archive dependency.

For native x86_64 and AArch64 GNU/Linux packages, the packager uses GNU `readelf` and system `getconf` to compare the program and bundled libraries' glibc requirements with the build host. A runtime requiring a newer glibc fails packaging with the file and version. One known case is repaired automatically. The toolchain's SQLite 3.53.4 can require GLIBC_2.44 through `sinh` and `cosh`. If incompatible, the packager rebuilds that same release in a private tree with the native C compiler and development headers, checks its exported symbols with GNU `nm`, checks its dependencies and glibc requirements, and refreshes both inventories. The mcpp stage stays intact.

The first repair fetches [SQLite's amalgamation](https://www.sqlite.org/2026/sqlite-amalgamation-3530400.zip) over verified HTTPS. The source archive is cached under `.portable-sources` in the output directory. Offline builds may set `HUXERUI_SQLITE_AMALGAMATION` to the local ZIP path. Both paths check the pinned archive SHA-256 and [published source SHA3-256](https://www.sqlite.org/releaselog/3_53_4.html). Compatible builds skip this step.

Build and launch-test on the oldest supported distribution. The application and GTK can impose their own glibc floors. Cross builds skip host ABI repair. Use `--mode system` only for deployments that intentionally rely on system libraries.

#### Inventory and migration

For existing external release pipelines, [the optional Python tool](tools/portable_manifest.py) remains available. Only run it on a clean distribution tree. Never inventory an installation containing user data. To migrate from an unmarked version, distribute a fresh marked build and move user files across separately.

The local inventory binds a stable `id`, an `executable` relative to the root, a `files` object mapping every shipped regular file to lowercase SHA-256, and an `executables` array for restoring owner-execute permission. Keep the ID and entry path stable across releases. This inventory describes file ownership. Sign the **finished archive** with the canonical release payload using `linux`, the target arch and `portable_zip` or `tar_gzip`. Use the same feed and keys as for other platforms.

The Linux probe walks from the real executable through at most two parent levels, supporting layouts such as `product`, `bin/product` and `usr/bin/product`. It checks the running inode against the declared entry. Both the dedicated directory and its parent must be writable, owned by the current user and protected against writes by others. System packages, Flatpak, Snap, AppImage and unmarked directories do not opt in. The installation filesystem must support [atomic directory exchange](https://man7.org/linux/man-pages/man2/rename.2.html). The helper also needs procfs, sealed memfd, pidfd, close_range and mount IDs. When these are unavailable, display `unsupported_reason` and offer manual installation.

```cpp
// After Configure(), DownloadAndVerifyAsync() and user confirmation.
Task<UpdateResult<void>> ApplyPortable(StagedUpdate staged, std::function<Task<bool>()> save) {
  auto updater = UseService<DesktopUpdater>();
  const auto caps = updater->Capabilities();
  if (!caps.portable_root || !caps.can_install) {
    co_return UpdateResult<void>::Failure(UpdateError{
        .code = UpdateErrorCode::Unsupported, .message = caps.unsupported_reason});
  }
  InstallOptions options;
  options.before_quit = std::move(save);
  options.portable_startup_timeout = std::chrono::seconds(30);
  co_return co_await updater->InstallAndRestartAsync(staged, std::move(options));
}
```

Set `cfg.preferred_format = PackageFormat::PortableZip` or `PackageFormat::TarGzip` before configuring to restrict the feed. Leave it unset to accept both. Keep the staging cache outside the installation, at a stable path unique to the application. The two directories must not contain one another.

- **Before exit**, stop other writers and save settings in the preparation callbacks. Windows and Linux share archive type checks, bounded extraction and wrapper handling. Linux rehashes a sealed snapshot, validates the inventory, matches the ELF architecture and prepares a complete sibling tree. Budget space for the archive snapshot, the new distribution and a copy of local data. Modified or missing shipped files, unlisted incoming files, links, nested mounts, special files, unsafe permissions and collisions with user files block installation.
- **Local data** includes unlisted regular files, even dotfiles. The updater copies their contents, permissions and modification times. Obsolete shipped files disappear. Use separate application data directories for databases, ACLs, extended attributes or files shared with other processes. The updater does not migrate data schemas. Coordinate all instances before updating.
- **HandoffStarted** means the helper is armed. It waits for the old process to exit, including when `quit_application = false`. A late change to either tree aborts the exchange. After the atomic swap the helper launches the declared entry from the new root without command-line arguments unless `relaunch_after_install = false`.
- **Recovery** covers failed exec and abnormal exit during the observation window (default 30 seconds, configurable from 0 to 3600). Zero checks exec only. A clean exit or a process still running at timeout ends observation. No process is killed on timeout. Manual launch has no startup observer. On rollback the old version is relaunched and the failed tree is retained for data recovery. Inspect `LastUpdateReport().diagnostic` for the recovery directory. Check its contents before removing it. A power interruption or termination of the helper may also require manual recovery from the sibling `.huxerui-update-*` directory.
- **Healthy startup** ends observation early. Call `ConfirmUpdateHealthAsync()` after startup checks succeed to clean up the verified previous tree and cached archive. The next installation waits for this acknowledgement. A changed backup is retained for inspection. The service does not delete failed trees automatically.

## Platform support

| Host or installation | Check | Download and verify | Automatic install | Relaunch |
| --- | --- | --- | --- | --- |
| Windows desktop | Yes | Setup EXE, ZIP, TAR.GZ | Burn or portable swap | Yes, subject to handoff |
| macOS writable application | Yes | DMG, app ZIP, TAR.GZ | DMG and app ZIP | Yes |
| Linux writable AppImage | Yes | AppImage, TAR.GZ, ZIP | AppImage swap with backup | Yes |
| Linux installed DEB or RPM | Yes | Matching native format with system tools | Matching manager and Polkit | After successful transaction |
| Linux marked portable directory with required filesystem support | Yes | ZIP, TAR.GZ | Atomic directory exchange | Yes, with startup observation |
| Linux unmarked portable, Flatpak, Snap, read-only or unknown | Yes | AppImage, TAR.GZ, ZIP | No | No |
| MSIX, Mac App Store, translocated or read-only macOS application | Yes | Host formats | No | No |
| Android, iOS, Web | No | No | Unsupported | No |

### Migration

Rebuild all consumers against the new header and module. Existing enum ordinals and `InstallAndRestartAsync` return type are preserved. Appended aggregate fields change binary layout. Use `can_verify`, `can_install`, `installable_formats` and `can_restart` separately. An externally managed DEB/RPM may support a native upgrade. A writable Linux directory alone no longer enables automatic installation. Successful reconfiguration invalidates old staged handles. Refresh the release and stage it again after switching sources. GitHub 404 responses now return errors. Existing partial downloads without a stable identity and strong validator restart from zero.

### Security defaults

- `require_https = true` with hop-by-hop redirect checks rejecting HTTPS-to-HTTP downgrades and stripping `Authorization` and `Cookie` headers across origins.
- `require_sha256 = true`, verified after download and re-verified immediately before installation handoff (TOCTOU protection).
- `require_ed25519_signature = true` by default; explicit opt-out is required for unsigned local development builds.
- `verify_os_code_signature = true`, `require_matching_app_identity = true`, and `allow_downgrade = false`.
- Remote manifests cannot supply executable command-line flags; native upgrades use fixed executable paths and separate arguments.

## Preview and tests

The [preview app](examples/preview) displays host capabilities, install origin, supported formats, last update reports, and interactive update checks.

The preview defaults to metadata checks. Set `UPDATER_PREVIEW_OWNER` and `UPDATER_PREVIEW_REPO` to select a repository. The optional `UPDATER_PREVIEW_TOKEN` is for local testing. Use a runtime credential provider in production. To exercise an actual portable installation, package a disposable copy of the preview with its resources and local inventory. Set `UPDATER_PREVIEW_PUBLIC_KEY` to the hex Ed25519 release public key. An eligible preview can then download and verify the release, ask for explicit installation confirmation and acknowledge health on restart.

Build and run the unit test suite from the library root with the installed HuxerUI SDK.

```sh
cmake -S . -B build -G Ninja \
    -DHuxerUI_DIR=/path/to/huxerui-sdk/lib/cmake/HuxerUI \
    -DHUXERUI_DESKTOPUPDATER_BUILD_TESTS=ON \
    -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
```

On Linux, `desktopupdater_packaging` checks both CMake archives and failed repackaging. With an installed mcpp toolchain, run `python3 tests/packaging_test.py --mcpp` to exercise both mcpp formats and metadata-only changes. Run `python3 tests/packaging_test.py --mcpp-dependency` to build, package and launch a consumer of the actual library with no application build program in both default and system modes. In a Linux desktop session, run `python3 tests/packaging_test.py --mcpp-preview` to build both default archives from the official preview, verify resources and both digest inventories, and check the launched processes load their bundled GTK, libsoup and SQLite. `desktopupdater_portable` uses Python 3 to build ZIP and TAR.GZ fixtures, run a copied test executable and wait for real handoffs, relaunches and rollbacks. It requires an executable temporary filesystem supporting directory exchange. `desktopupdater_portable_lifecycle` also runs the public service from a private simulated GitHub Release through signature verification, installation, GUI restart and health confirmation.

Linux HTTPS and lifecycle tests use Python 3, OpenSSL, an isolated test certificate and a running display. CTest skips these cases without a display. The optional native tests below use a disposable user, mount, PID and network namespace with a temporary root filesystem on an x86_64 Fedora-style host. They run real package transactions with a simulated authorization decision. Install rpm-build and provide an unpacked Debian dpkg tree for the DEB fixture.

```sh
DPKG_ROOT=/path/to/unpacked-dpkg tests/linux_container.sh deb
tests/linux_container.sh rpm
```

## License

Lib-DesktopUpdater is distributed under the [MIT License](LICENSE).
