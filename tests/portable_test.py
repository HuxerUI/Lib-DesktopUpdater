"""Install real ZIP and TAR.GZ updates into disposable Linux application trees."""
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

binary = Path(sys.argv[1]).resolve()
generator = Path(__file__).resolve().parents[1] / "tools" / "portable_manifest.py"
marker = ".huxerui-portable.json"
entry = "bin/test app"
identity = "org.example.test"


def distribute(root, updated, case):
    (root / "bin").mkdir(parents=True)
    executable = root / entry
    shutil.copy(binary if not updated or case in ("success", "manual", "crash") else "/bin/true", executable)
    if updated and case == "exec":
        # Valid ELF identity, truncated program headers. The kernel must reject exec.
        executable.write_bytes(executable.read_bytes()[:64])
    if updated and case == "architecture":
        data = bytearray(executable.read_bytes())
        data[18:20] = bytes(2)
        executable.write_bytes(data)
    (root / ("new" if updated else "obsolete")).write_text("distribution")
    if updated:
        shutil.copy("/bin/true", root / "bin/helper")
        if case == "collision":
            (root / ".local").mkdir()
            (root / ".local/prefs").write_text("replace")
    app_id = "wrong" if updated and case == "identity" else identity
    subprocess.run([sys.executable, generator, root, "--id", app_id, "--executable", entry], check=True)


def run(base, case, zip_package):
    print(case, flush=True)
    root = base / "Test app"
    exe = root / entry
    env = {**os.environ, "PORTABLE_TEST_DIRECTORY": str(base)}
    for key in ("FLATPAK_ID", "SNAP", "APPIMAGE", "APPDIR", "PORTABLE_TEST_CRASH"):
        env.pop(key, None)
    if case == "crash":
        env["PORTABLE_TEST_CRASH"] = "1"
    distribute(root, False, case)
    prefs = root / ".local/prefs"
    prefs.parent.mkdir(mode=0o700)
    prefs.write_text("user")
    prefs.chmod(0o600)
    if case == "unmarked":
        (root / marker).unlink()
        subprocess.run([exe, case], env=env, check=True)
        return
    if case == "modified":
        (root / "obsolete").write_text("changed")
    if case == "symlink":
        (root / "link").symlink_to(prefs)
    payload = base / "payload"
    distribute(payload, True, case)
    if case == "extra":
        (payload / "unlisted").write_text("unlisted")
    if zip_package:
        with zipfile.ZipFile(base / "package.zip", "w") as archive:
            for file in payload.rglob("*"):
                archive.write(file, file.relative_to(payload))
    else:
        with tarfile.open(base / "package.tar.gz", "w:gz", compresslevel=1) as archive:
            archive.add(payload, arcname="wrapper")
    mode = "invalid" if case in ("identity", "architecture", "extra") else case
    subprocess.run([exe, mode], env=env, check=True, timeout=90)
    # We are a Linux child subreaper. Wait for the helper and restarted applications too.
    while True:
        try:
            os.wait()
        except ChildProcessError:
            break
    assert prefs.read_text() == ("late write" if case == "late" else "user")
    assert prefs.parent.stat().st_mode & 0o777 == 0o700
    assert prefs.stat().st_mode & 0o777 == 0o600
    launched = base / "launched"
    log = launched.read_text().splitlines() if launched.exists() else []
    state = base / "state.json"
    if case in ("success", "manual", "crash", "exec", "late"):
        report = json.loads(state.read_text())
        backup = Path(report["backup_path"])
        assert backup.is_dir() and backup.parent == base
        assert report["to_version"] == "2.0.0" and report["from_version"] == "1.0.0"
        if case in ("success", "manual"):
            assert report["status"] == "succeeded", report
            assert log == (["new"] if case == "success" else [])
            assert (root / "new").is_file() and not (root / "obsolete").exists()
            assert os.access(root / "bin/helper", os.X_OK)
            assert (backup / "previous/obsolete").exists()
            # A forged report cannot remove a directory selected by the caller.
            other = base / ".huxerui-update-ABCDEF"
            other.mkdir(mode=0o700)
            (other / "previous").mkdir()
            state.write_text(json.dumps({**report, "backup_path": str(other)}))
            subprocess.run([exe, "confirm"], env=env, check=True)
            assert (other / "previous").exists() and backup.exists()
            state.write_text(json.dumps(report))
            if case == "manual":
                # Even a valid report cannot discard files written to the backup after the swap.
                (backup / "previous/late").write_text("new user data")
                subprocess.run([exe, "confirm"], env=env, check=True)
                assert (backup / "previous/late").read_text() == "new user data"
                return
            subprocess.run([exe, "confirm"], env=env, check=True)
            assert not backup.exists() and prefs.read_text() == "user"
            return
        if case == "late":
            assert report["status"] == "failed" and not log
        else:
            assert report["status"] == "rolled_back", report
            assert log == (["new", "old"] if case == "crash" else ["old"]), log
            if case == "crash":
                assert (backup / "previous/startup.log").read_text() == "new data"
    else:
        assert not log and not state.exists() and not list(base.glob(".huxerui-update-*"))
    assert (root / "obsolete").exists() and not (root / "new").exists()


if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):  # PR_SET_CHILD_SUBREAPER
    raise OSError("Cannot wait for detached portable installer")
os.umask(0o022)
for scenario in ("success", "manual", "crash", "exec", "late", "unmarked", "identity",
                 "architecture", "format", "extra", "helper", "tamper", "collision", "modified", "symlink"):
    with tempfile.TemporaryDirectory(prefix="portable test ") as directory:
        run(Path(directory), scenario, scenario not in ("manual", "crash", "collision"))
