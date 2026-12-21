#!/usr/bin/env python3
"""Create a Linux portable inventory in a clean, unpublished application tree."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat


def generate(root, identity, executable):
    marker = root / ".huxerui-portable.json"
    if not identity.strip() or marker.exists() or root.stat().st_mode & 0o6022 or root.is_symlink() or not root.is_dir():
        raise ValueError("Supply a nonempty application ID and a fresh distribution directory")
    files = {}
    executables = []
    device = root.stat().st_dev
    for base, dirs, names in os.walk(root, onerror=raise_io):
        for name in dirs + names:
            file = Path(base) / name
            relative = file.relative_to(root).as_posix()
            info = file.lstat()
            if name == marker.name or info.st_dev != device or "\\" in relative or info.st_mode & 0o6022:
                raise ValueError(f"Unsafe path, permissions or mounted directory: {relative}")
            if stat.S_ISDIR(info.st_mode):
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError(f"Expected an unlinked regular file: {relative}")
            digest = hashlib.sha256()
            with file.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            files[relative] = digest.hexdigest()
            if info.st_mode & stat.S_IXUSR:
                executables.append(relative)
    if executable not in executables or len(Path(executable).parts) > 3:
        raise ValueError("Supply an owner-executable relative entry within two subdirectories")
    with (root / executable).open("rb") as entry:
        if entry.read(4) != b"\x7fELF":
            raise ValueError("The portable Linux entry must be an ELF executable")
    manifest = json.dumps(dict(id=identity, executable=executable, files=files,
                               executables=sorted(executables)), sort_keys=True)
    if len(manifest) > 16 * 1024 * 1024:
        raise ValueError("Portable inventory exceeds 16 MiB")
    with marker.open("x", encoding="utf-8") as output:
        output.write(manifest)
    marker.chmod(0o644)


def raise_io(error):
    raise error


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--id", required=True)
    parser.add_argument("--executable", required=True)
    args = parser.parse_args()
    try:
        generate(args.root, args.id, args.executable)
    except (ValueError, OSError) as error:
        parser.error(str(error))
