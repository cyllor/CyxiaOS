#!/usr/bin/env python3
"""Verify and restore historical design inputs without overlaying the current design."""
from __future__ import annotations

import argparse
import atexit
from functools import lru_cache
import hashlib
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = Path("docs/archive/design/pre-consolidation-v0.30.3.zip")
EXPECTED_SHA256 = "b6e60c21e4a07d820829abdb0a98fd5f05956789ff774f2573cba6fdcbb6a5fc"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def checked_zip(raw):
    # Use exactly the bytes authenticated here, including for Git-bound historical replays.
    if digest(raw) != EXPECTED_SHA256:
        raise ValueError("design archive SHA-256 mismatch")
    return zipfile.ZipFile(io.BytesIO(raw))


def read_member(raw, name):
    with checked_zip(raw) as archive:
        try:
            return archive.read(str(name))
        except KeyError as exc:
            raise ValueError(f"missing design archive member: {name}") from exc


def verify(root, destination=None):
    path = root / ARCHIVE
    manifest = path.with_name("manifest.json").read_bytes()
    checksums = f"{EXPECTED_SHA256}  {path.name}\n{digest(manifest)}  manifest.json\n"
    if path.with_name("SHA256SUMS.txt").read_bytes() != checksums.encode():
        raise ValueError("design archive checksum list mismatch")
    index = json.loads(manifest)
    with checked_zip(path.read_bytes()) as archive:
        if index["archive"] != path.name or index["sha256"] != EXPECTED_SHA256:
            raise ValueError("wrong design archive identity")
        files = index["files"]
        names = {row["path"] for row in files}
        if not (len(names) == len(files) == index["file_count"] == len(archive.infolist())
                and names == set(archive.namelist())):
            raise ValueError("design archive inventory mismatch")
        for row in files:
            name = row["path"]
            info = archive.getinfo(name)
            if ("\\" in name or any(part in ("", ".", "..") for part in name.split("/"))
                    or not stat.S_ISREG(info.external_attr >> 16)):
                raise ValueError(f"invalid design archive member: {name}")
            if info.file_size != row["bytes"] or digest(archive.read(info)) != row["sha256"]:
                raise ValueError(f"design archive content mismatch: {name}")
        if destination is not None:
            if destination.resolve().is_relative_to((root / "docs/design").resolve()):
                raise ValueError("extract outside the active design directory")
            destination.mkdir(exist_ok=False)
            for name in sorted(names):
                target = destination / name
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as output:
                    output.write(archive.read(name))
    return index


@lru_cache(maxsize=None)
def _restore(root, _archive_identity):
    # Legacy validators expect original relative paths. Share one private copy per
    # process and remove it on exit. git cyx-run sets TMPDIR on the external volume.
    workspace = tempfile.TemporaryDirectory(prefix="cyxia-design-")
    atexit.register(workspace.cleanup)
    history = Path(workspace.name).resolve() / "history"
    verify(root, history)
    return history


def archived_root(root):
    """Resolve the current repository or an explicitly supplied raw historical snapshot."""
    root = root.resolve()
    path = root / ARCHIVE
    if not path.is_file() and root != ROOT and not (root / "docs/design/v0.30.3/manifest.json").exists():
        return root
    inputs = (path, path.with_name("manifest.json"), path.with_name("SHA256SUMS.txt"))
    return _restore(root, tuple((s.st_ino, s.st_size, s.st_mtime_ns) for s in map(Path.stat, inputs)))


def legacy_file(root, relative):
    """Only historical design documents move. Read code, lockfiles and evidence in place."""
    return (archived_root(root) if Path(relative).is_relative_to("docs/design") else root) / relative


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--extract", type=Path, metavar="NEW_DIRECTORY")
    mode.add_argument("--read", metavar="MEMBER")
    args = parser.parse_args()
    try:
        if args.read:
            sys.stdout.buffer.write(read_member((ROOT / ARCHIVE).read_bytes(), args.read))
        else:
            index = verify(ROOT, args.extract)
            print(f'{index["file_count"]} files verified, SHA-256 {EXPECTED_SHA256}')
    except (ValueError, KeyError, OSError, zipfile.BadZipFile) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
