"""Recover byte-exact original Actions ZIPs. Only the committed pins confer trust."""
import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

BRANCH = 'ci/resume-content-shell-3d694279-j10'
# Original producer identity remains frozen; only byte-verified renewal copies may
# be produced by the current trusted integration main as well as its predecessor.
MIRROR_BRANCHES = frozenset((BRANCH, 'work/v0.4.0-20261225'))
REPO = 'cyllor/CyxiaOS'
ARCHIVE_TAG = 'cyxia-l1-ci-inputs-v1'
API = f'repos/{REPO}/actions/artifacts'
SOURCE = 'e408a41f61053db804996c070c41145980d0a15e'


def manifest():
    rows = json.loads(Path(__file__).with_suffix('.json').read_text())
    for key, row in rows.items():
        run = row['producer']
        if not (run['status'] == 'completed' and run['head_branch'] == BRANCH
                and re.fullmatch('sha256:[a-f0-9]{64}', row['digest'])
                and 0 < row['bytes'] < 2**31):
            raise ValueError('invalid pin for ' + key)
        if key == 'shell':
            if not (run['path'] == '.github/workflows/chromium-content-shell.yml'
                    and run['head_sha'] == SOURCE and run['conclusion'] == 'success'
                    and row['name'] == f'content-shell-wayland-aarch64-{SOURCE}-4'):
                raise ValueError('unexpected content_shell producer')
        elif not (run == rows['static']['producer']
                  and run['path'] == '.github/workflows/chromium-cosmic-compositor.yml'
                  and {s['name'] for s in run['steps'] if s['conclusion'] == 'success'} == {
                      'Compile static native COSMIC and client independently of historical assets',
                      'Retain genuine static AArch64 compositor binaries'}):
            raise ValueError('missing successful producer steps')
    return rows


def check(path, row):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != row['bytes']:
        raise ValueError('wrong pinned file type or length')
    with path.open('rb') as stream:
        if 'sha256:' + hashlib.file_digest(stream, 'sha256').hexdigest() != row['digest']:
            raise ValueError('wrong pinned SHA-256')


def unwrap(archive, row, target):
    with zipfile.ZipFile(archive) as z:
        if z.namelist() != ['input.zip'] or z.getinfo('input.zip').file_size != row['bytes']:
            raise ValueError('invalid outer archive')
        with z.open('input.zip') as src, target.open('wb') as dst:
            shutil.copyfileobj(src, dst, 1 << 20)
    check(target, row)


def unpack(archive, row, dest):
    check(archive, row)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp, zipfile.ZipFile(archive) as z:
        root = Path(tmp) / 'extracted'
        paths = z.infolist()
        if not 0 < len(paths) <= 1024 or sum(m.file_size for m in paths) > 2**31:
            raise ValueError('unbounded input')
        for m in paths:
            rel = Path(m.filename)
            if (rel.is_absolute() or '..' in rel.parts or str(rel) != m.filename
                    or '\\' in m.filename or stat.S_IFMT(m.external_attr >> 16) not in (0, stat.S_IFREG)):
                raise ValueError('unsafe archive member')
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            with z.open(m) as src, path.open('xb') as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
        root.rename(dest)


def renew(expiry):
    return not expiry or datetime.fromisoformat(expiry.replace('Z', '+00:00')) <= (
        datetime.now(timezone.utc) + timedelta(days=14))


def name(row):
    return 'ci-pin-' + row['digest'].split(':')[1]


def copies(row):
    data = json.loads(subprocess.check_output(
        ['gh', 'api', f'{API}?name={name(row)}&per_page=100'], timeout=60))
    return sorted((a for a in data['artifacts'] if not a['expired'] and a['name'] == name(row)
                   and a['workflow_run']['head_branch'] in MIRROR_BRANCHES
                   and a['workflow_run']['head_repository_id'] == 1431204720
                   and a['size_in_bytes'] <= row['bytes'] + (2 << 20)),
                  key=lambda a: a['expires_at'], reverse=True)


def download(url, path):
    with path.open('wb') as stream:
        subprocess.run(['gh', 'api', url], check=True, stdout=stream, timeout=900)


def original(row, path):
    # Recheck live provenance while the original exists. Restored mirrors
    # carry identical bytes and retain the committed producer record.
    endpoint = f"{API}/{row['artifact_id']}"
    upstream = json.loads(subprocess.check_output(['gh', 'api', endpoint], timeout=60))
    run = row['producer']
    if (upstream['expired'] or upstream['id'] != row['artifact_id']
            or upstream['name'] != row['name'] or upstream['digest'] != row['digest']
            or upstream['size_in_bytes'] != row['bytes']
            or any(upstream['workflow_run'][k] != run[k] for k in ('id', 'head_branch', 'head_sha'))):
        raise ValueError('original artifact metadata mismatch')
    download(endpoint + '/zip', path)
    check(path, row)


def archived(row, path):
    # Optional long-lived backup for branches dormant longer than retention.
    # This reader never publishes releases or requests contents:write.
    subprocess.run(['gh', 'release', 'download', ARCHIVE_TAG, '--repo', REPO,
                    '--pattern', f"{row['artifact_id']}.zip", '--output', str(path)],
                   check=True, timeout=900)
    check(path, row)


def obtain(row, target):
    try:
        candidates = copies(row)
    except subprocess.SubprocessError as exc:
        print('Mirror lookup failed', exc, file=sys.stderr)
        candidates = []
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        path = Path(tmp) / 'download'
        for copy in candidates:
            try:
                download(f"{API}/{copy['id']}/zip", path)
                unwrap(path, row, target)
                return f"mirror-{copy['id']}", copy['expires_at']
            except (subprocess.SubprocessError, ValueError, zipfile.BadZipFile, OSError) as exc:
                print('Rejected mirror', copy['id'], exc, file=sys.stderr)
        try:
            original(row, path)
            origin = 'seed'
        except (subprocess.SubprocessError, ValueError) as exc:
            print('Seed unavailable, checking archive', exc, file=sys.stderr)
            path.unlink(missing_ok=True)
            archived(row, path)
            origin = ARCHIVE_TAG
        path.replace(target)
        return origin, None


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('key', choices=manifest())
    ap.add_argument('--local', type=Path, help='offline original ZIP, still checked against the pin')
    ap.add_argument('--dest', type=Path, help='unpack into a new directory')
    ap.add_argument('--output', type=Path, required=True, help='new working directory')
    ap.add_argument('--maintain', action='store_true', help='skip healthy mirrors outside the renewal window')
    args = ap.parse_args()
    row = manifest()[args.key]
    if args.maintain:
        if args.local or args.dest:
            ap.error('maintenance is separate from offline verification and extraction')
        active = copies(row)
        if active and not renew(active[0]['expires_at']):
            print('Mirror valid until', active[0]['expires_at'])
            if 'GITHUB_STEP_SUMMARY' in os.environ:
                with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as out:
                    print(f"* {args.key} · mirror expiry {active[0]['expires_at']} · metadata only", file=out)
            return
    args.output.mkdir(parents=True, exist_ok=False)
    archive = args.output / 'input.zip'
    if args.local:
        check(args.local, row)
        archive = args.local
        origin, expiry = 'offline', None
    else:
        origin, expiry = obtain(row, archive)
    if args.dest:
        unpack(archive, row, args.dest)
    proof = dict(row, source=row['producer']['head_sha'], run_id=row['producer']['id'],
                 media_source=os.getenv('GITHUB_SHA'), origin=origin, mirror_expires_at=expiry)
    (args.output / 'provenance.json').write_text(json.dumps(proof, indent=2) + '\n')
    print(json.dumps(proof))
    if 'GITHUB_OUTPUT' in os.environ and not args.local:
        with open(os.environ['GITHUB_OUTPUT'], 'a') as out:
            print('name=' + name(row), 'renew=' + str(renew(expiry)).lower(), sep='\n', file=out)
    if 'GITHUB_STEP_SUMMARY' in os.environ:
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as out:
            print(f"* {args.key} · {origin} · mirror expiry {expiry or 'no verified mirror'}", file=out)


if __name__ == '__main__':
    main()
