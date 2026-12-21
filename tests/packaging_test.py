"""Verify the actual archives emitted by the CMake target and mcpp pack provider."""
import hashlib
import itertools
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

fixture = Path(__file__).resolve().parent / "packaging"
marker = ".huxerui-portable.json"


def inspect(archive, identity, entry):
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as z:
            files = {i.filename.split("/", 1)[1]: z.read(i) for i in z.infolist() if not i.is_dir()}
    else:
        with tarfile.open(archive, "r:gz") as tar:
            files = {i.name.split("/", 1)[1]: tar.extractfile(i).read() for i in tar if i.isfile()}
    manifest = json.loads(files.pop(marker))
    assert manifest["id"] == identity and manifest["executable"] == entry
    assert entry in manifest["executables"] and files[entry].startswith(b"\x7fELF")
    assert manifest["files"] == {name: hashlib.sha256(body).hexdigest() for name, body in files.items()}
    if "mcpp-package.json" in files:
        package = json.loads(files["mcpp-package.json"])
        assert all(manifest["files"][item["path"]] == item["sha256"] for item in package["files"])
    return manifest


def package(tree, build):
    subprocess.run(["cmake", "-S", fixture, "-B", build, f"-DTREE={tree}"], check=True)
    subprocess.run(["cmake", "--build", build, "--target", "fixture-portable"], check=True)
    return [next((build / "portable").rglob(f"*.{ext}")) for ext in ("zip", "tar.gz")]


def cmake_test(tmp):
    automatic = tmp / "automatic"
    for packaging, system in (("OFF", "OFF"), ("ON", "ON"), ("ON", "OFF")):
        subprocess.run(["cmake", "-S", fixture / "auto", "-B", automatic,
                        f"-DHUXERUI_PACKAGE={packaging}", f"-DHUXERUI_LINUX_SYSTEM_PACKAGE={system}"], check=True)
    subprocess.run(["cmake", "--build", automatic, "--target", "product-portable"], check=True)
    for ext in ("zip", "tar.gz"):
        auto = next((automatic / "app/portable").rglob(f"*.{ext}"))
        inventory = inspect(auto, "org.example.auto", "bin/different-entry")
        assert list(inventory["files"]) == ["bin/different-entry"]

    app = tmp / "application files"
    app.mkdir()
    shutil.copy("/bin/true", app / "fixture")
    shutil.copy("/bin/true", app / "helper")
    data = app / "project data"
    data.write_text("version 1")
    build = tmp / "build dir"
    archives = package(app, build)
    inventories = [inspect(path, "org.example.fixture", "fixture") for path in archives]
    assert inventories[0] == inventories[1]
    assert "helper" in inventories[0]["executables"] and ".installed" in inventories[0]["files"]
    assert not (app / marker).exists()
    data.write_text("version 2")
    for path in package(app, build):
        assert inspect(path, "org.example.fixture", "fixture") != inventories[0]
    before = [path.read_bytes() for path in archives]
    for path in (app / "link", app / marker):
        if path.name == marker:
            path.write_text("do not overwrite")
        else:
            path.symlink_to(data)
        result = subprocess.run(["cmake", "--build", build, "--target", "fixture-portable"],
                                capture_output=True, text=True)
        assert result.returncode != 0 and "Unsafe or already inventoried" in result.stderr, result
        assert not list(build.rglob(".portable-*"))
        assert [a.read_bytes() for a in archives] == before
        path.unlink()


def vendored_failure_test(tmp):
    """An unknown runtime requiring a newer libc must never produce a release."""
    arch = os.uname().machine
    if arch not in ("x86_64", "aarch64") or not os.confstr("CS_GNU_LIBC_VERSION"):
        return
    stage = tmp / "stage"
    stage.mkdir()
    shutil.copy("/bin/true", stage / "app")
    # Create an actual versioned ELF import, without executing either test DSO.
    (tmp / "symbols.map").write_text("GLIBC_99.0 { global: example; };")
    subprocess.run(["cc", "-shared", "-fPIC", "-x", "c", "-", "-Wl,--version-script=symbols.map",
                    "-o", "provider.so"], cwd=tmp, input=b"void example(void) {}", check=True)
    subprocess.run(["cc", "-shared", "-fPIC", "-x", "c", "-", "-x", "none", "provider.so",
                    "-o", "stage/other.so"], cwd=tmp,
                   input=b"extern void example(void); void use(void) { example(); }", check=True)
    (stage / "mcpp-package.json").write_text(json.dumps({
        "name": "fixture", "launch": {"program": "app"}, "mode": "vendored", "legs": [f"{arch}-linux-gnu"],
        "files": [{"path": "app", "role": "program"}, {"path": "other.so", "role": "library"}],
    }))
    output = tmp / "previous.zip"
    output.write_bytes(b"previous")
    command = ["cmake", f"-DSTAGE={stage}", f"-DOUTPUT={output}", "-DGRAPH=unused",
               "-DAPP_ID=org.example.fixture", "-DPROGRAM=app", "-P",
               fixture.parents[1] / "buildtools/portable/Package.cmake"]
    result = subprocess.run(command, capture_output=True, text=True)
    assert result.returncode and "other.so requires GLIBC_99.0" in result.stderr, result
    assert output.read_bytes() == b"previous" and not list(tmp.glob(".portable-*"))
    assert not (stage / marker).exists()


def mcpp_test(tmp):
    rules = fixture.parents[1] / "buildtools" / "portable"
    (tmp / "main.cpp").write_text("int main() { return 0; }\n")
    (tmp / "build.mcpp").write_text("""import desktopupdater.packaging;
int main() { return huxerui::desktopupdater::packaging::configure() ? 0 : 1; }
""")
    for fmt, identity in (("portable-zip", "org.example.pack"), ("portable-tgz", "org.example.pack"),
                          ("portable-zip", "org.example.changed")):
        (tmp / "mcpp.toml").write_text(f"""
[package]
name = "portable-fixture"
version = "1.0.0"
standard = "c++23"
[package.metadata.huxerui]
id = "{identity}"
[targets.portable-fixture]
kind = "app"
main = "main.cpp"
[build-dependencies]
desktopupdater-packaging = {{ path = "{os.path.relpath(rules, tmp)}", host-module = true }}
""")
        result = subprocess.check_output(["mcpp", "pack", "--dev", "--pkg-format", fmt,
                                          "--message-format", "json"], cwd=tmp)
        artifact, = json.loads(result)["data"]["artifacts"]
        assert artifact["format"] == fmt
        manifest = inspect(Path(artifact["path"]), identity, "bin/portable-fixture")
        assert "mcpp-package.json" in manifest["files"]
        assert not list((tmp / "target/dist").rglob(marker))


def mcpp_preview_test():
    """The actual application deploys bin/<name>.resources alongside its ELF (mcpp#702)."""
    preview = fixture.parents[1] / "examples/preview"
    name = "example_lib_desktop_updater"
    env = {**os.environ, "LD_BIND_NOW": "1"}
    for variable in ("LD_LIBRARY_PATH", "LD_PRELOAD", "GTK_IM_MODULE"):
        env.pop(variable, None)
    for fmt in ("portable-zip", "portable-tgz"):
        result = subprocess.check_output(["mcpp", "pack", "--pkg-format", fmt, "--message-format", "json"],
                                         cwd=preview)
        artifact, = json.loads(result)["data"]["artifacts"]
        assert artifact["format"] == fmt
        archive = preview / artifact["path"]
        inventory = inspect(archive, "org.huxerui.lib.desktopupdater.preview", f"bin/{name}")
        assert f"bin/{name}.resources/huxerui/resources.bin" in inventory["files"]
        with tempfile.TemporaryDirectory() as folder:
            subprocess.run(["cmake", "-E", "tar", "xf", archive], cwd=folder, check=True)
            root = Path(folder) / name
            assert json.loads((root / "mcpp-package.json").read_text())["mode"] == "vendored"
            with subprocess.Popen([root / name], cwd="/", env=env) as proc:
                try:
                    proc.wait(timeout=4)
                    raise AssertionError(f"Preview exited during startup with status {proc.returncode}")
                except subprocess.TimeoutExpired:
                    mappings = Path(f"/proc/{proc.pid}/maps").read_text()
                    for library in ("libgtk-4.so.1", "libsqlite3.so.0", "libsoup-3.0.so.0"):
                        assert str(root / "lib" / library) in mappings, library
                finally:
                    proc.terminate()
        print(f"{fmt} launched with bundled libraries, verified {len(inventory['files'])} files", flush=True)


def mcpp_dependency_test(tmp):
    """Use the real updater dependency without any application build program."""
    library = fixture.parents[1]
    (tmp / "main.cpp").write_text("""import DesktopUpdater;
int main() {
    return huxerui::desktopupdater::SemVer::Parse("1.0.0").has_value() ? 0 : 1;
}
""")
    (tmp / "mcpp.toml").write_text(f"""
[package]
name = "test-product"
version = "1.0.0"
standard = "c++23"
[package.metadata.huxerui]
id = "org.example.product"
[targets.application]
kind = "app"
main = "main.cpp"
[dependencies]
huxerui.huxerui = {{ version = "0.7.0", override = true }}
Lib-DesktopUpdater = {{ path = "{os.path.relpath(library, tmp)}" }}
""")
    modes = ([], ["--dev", "--mode", "system"])
    for flags, fmt in itertools.product(modes, ("portable-zip", "portable-tgz")):
        assert not (tmp / "build.mcpp").exists()
        result = subprocess.check_output(["mcpp", "pack", *flags, "--pkg-format", fmt,
                                          "--message-format", "json"], cwd=tmp)
        artifact, = json.loads(result)["data"]["artifacts"]
        assert artifact["format"] == fmt
        package_path = Path(artifact["path"])
        inspect(package_path, "org.example.product", "bin/application")
        with tempfile.TemporaryDirectory(dir=tmp) as directory:
            subprocess.run(["cmake", "-E", "tar", "xf", package_path], cwd=directory, check=True)
            root = Path(directory) / "application"
            package = json.loads((root / "mcpp-package.json").read_text())
            assert package["mode"] == ("system" if flags else "vendored")
            env = {**os.environ, "LD_BIND_NOW": "1"}
            env.pop("LD_LIBRARY_PATH", None)
            subprocess.run([root / "bin/application"], env=env, cwd=directory, check=True)
    assert not list((tmp / "target/dist").rglob(marker))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        if "--mcpp-preview" in sys.argv:
            mcpp_preview_test()
        elif "--mcpp-dependency" in sys.argv:
            mcpp_dependency_test(Path(directory))
        elif "--mcpp" in sys.argv:
            mcpp_test(Path(directory))
        else:
            cmake_test(Path(directory))
            vendored_failure_test(Path(directory))
