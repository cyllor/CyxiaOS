#!/usr/bin/env python3
"""Verify archived bytes, without executing guests or changing verdicts."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import tarfile


def digest(stream):
    h = hashlib.sha256()
    size = 0
    while data := stream.read(1024 * 1024):
        h.update(data)
        size += len(data)
    return size, h.hexdigest()


def main():
    root = Path(__file__).resolve().parent
    manifest = json.loads((root / 'manifest.json').read_text())
    verified = 0
    for archive in manifest['archives']:
        name = archive['file']
        if Path(name).name != name:
            raise ValueError('Archive must be a local filename')
        with (root / name).open('rb') as stream:
            size, sha = digest(stream)
        if (size, sha) != (archive['bytes'], archive['sha256']):
            raise ValueError('Archive identity mismatch: ' + name)
        entries = [r for r in manifest['members'] if r['archive'] == name]
        expected = {r['path']: r for r in entries}
        if len(expected) != len(entries):
            raise ValueError('Duplicate manifest entry: ' + name)
        seen = set()
        with tarfile.open(root / name, 'r|xz') as tar:
            for item in tar:
                if item.isdir():
                    continue
                path = PurePosixPath(item.name)
                if not item.isfile() or path.is_absolute() or '..' in path.parts:
                    raise ValueError('Unexpected archive member: ' + item.name)
                if item.name not in expected or item.name in seen:
                    raise ValueError('Unexpected or repeated member: ' + item.name)
                with tar.extractfile(item) as stream:
                    size, sha = digest(stream)
                record = expected[item.name]
                if (size, sha) != (record['bytes'], record['sha256']):
                    raise ValueError('Member identity mismatch: ' + item.name)
                seen.add(item.name)
                verified += 1
        if seen != set(expected):
            raise ValueError('Missing archive members: ' + name)
    print(json.dumps({'status': 'PASS_ARCHIVE_INTEGRITY_ONLY',
                      'archives': len(manifest['archives']),
                      'verified_members': verified,
                      'guest_execution': False,
                      'verdicts_changed': False}, indent=2))


if __name__ == '__main__':
    main()
