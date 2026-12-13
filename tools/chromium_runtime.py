#!/usr/bin/env python3
"""Prepare exact upstream JIT/launcher adapters as a bounded SOURCE_PORT slice.

The slice is intentionally not a full checkout or a native runtime receipt.
Only fetch downloads data; prepare verifies and applies already pinned patches.
No upstream build script, gclient hook, compiler, or target program is executed.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.request import Request, build_opener

if __package__:
    from . import chromium_port as port
    from .range_download import retry_delay
else:
    import chromium_port as port
    from range_download import retry_delay

RuntimeError = port.PortError
sha256 = port.sha256
require = port.require
ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ADAPTERS = ('ports/chromium/jit_adapter.json', 'ports/chromium/content_shell_adapter.json')
MAX_ADAPTER_FILES = 256
SOURCE_OPEN_ATTEMPTS = 4
SOURCE_FETCH_SECONDS = 600


def flat_path(entry):
    key = port.entry_key(entry)
    return key[len('chromium/'):] if key.startswith('chromium/') else key


def checked_row(entry, contract, *, source=False):
    path = flat_path(entry)
    port.digest_value(entry.get('sha256'))
    require(type(entry.get('bytes')) is int and 0 <= entry['bytes'] <= port.MAX_FILE_BYTES,
            'Invalid adapter file bound: ' + path)
    if source:
        require(entry.get('commit') == contract.lock[entry['repository']]['commit'],
                'Adapter source is not the fixed upstream commit: ' + path)
        port.digest_value(entry.get('git_blob_sha'), 40)
    return path


def patch_paths(raw):
    """Only ordinary edits of declared paths; reject rename/binary/mode changes."""
    try:
        lines = raw.decode('utf-8').splitlines()
    except UnicodeError as error:
        raise RuntimeError('Adapter patch is not UTF-8') from error
    seen, current, header = set(), None, False
    for line in lines:
        if line.startswith('diff --git '):
            fields = line.split()
            require(len(fields) == 4 and fields[2].startswith('a/') and fields[3].startswith('b/'),
                    'Invalid patch path header')
            before, after = fields[2][2:], fields[3][2:]
            port.relative_path(before)
            require(before == after and before not in seen, 'Renamed or repeated patch path')
            current, header = before, True
            seen.add(before)
        elif line.startswith('@@'):
            require(current is not None, 'Hunk without a declared file')
            header = False
        elif header:
            require(not line.startswith(('rename ', 'copy ', 'new file ', 'deleted file ',
                                         'old mode ', 'new mode ', 'GIT binary patch', 'Binary files')),
                    'Adapter patches may only edit existing text files')
            if line.startswith(('--- ', '+++ ')):
                prefix = 'a/' if line.startswith('--- ') else 'b/'
                require(line[4:] == prefix + current, 'Patch content path differs from header')
    require(seen, 'Empty adapter patch')
    return seen


def load_adapter(path, contract):
    path = Path(path).absolute()
    data, raw = port.read_json(path.parent, path.name)
    require(data.get('schema_version') == 1 and data.get('kind') == 'cyxiaos.chromium_runtime_adapter',
            'Unsupported runtime adapter manifest')
    require(data.get('adapter') in ('v8_jit', 'content_shell'), 'Unknown runtime adapter')
    for repo in ('chromium', 'v8'):
        require(data.get(repo + '_commit') == contract.lock[repo]['commit'], 'Adapter upstream mismatch')
    inputs, postimages = {}, {}
    for name, output in (('inputs', inputs), ('postimages', postimages)):
        rows = data.get(name)
        require(isinstance(rows, list) and 0 < len(rows) <= MAX_ADAPTER_FILES, 'Invalid ' + name)
        for row in rows:
            dest = checked_row(row, contract, source=name == 'inputs')
            require(dest not in output, 'Duplicate ' + name + ': ' + dest)
            output[dest] = row
    require(set(postimages) <= set(inputs), 'Postimage without upstream source')
    preimages = {}
    if 'preimages' in data:
        require(isinstance(data['preimages'], list), 'Invalid prepared preimages')
        for row in data['preimages']:
            dest = checked_row(row, contract)
            require(dest not in preimages, 'Duplicate prepared preimage')
            preimages[dest] = row
        require(set(preimages) == set(postimages), 'Prepared preimages do not cover the patch')
    # All file references resolve from the source-port directory, not the cwd.
    config_root = contract.path.parent
    patch = data.get('patch')
    require(isinstance(patch, dict), 'Missing adapter patch')
    port.digest_value(patch.get('sha256'))
    patch_raw = port.checked_file(config_root, patch.get('path'))
    require(sha256(patch_raw) == patch['sha256'], 'Adapter patch digest mismatch')
    require(patch_paths(patch_raw) == set(postimages), 'Patch modifies undeclared files')
    overlays, seen = [], set()
    rows = data.get('overlays', [])
    require(isinstance(rows, list) and len(rows) <= MAX_ADAPTER_FILES, 'Invalid overlays')
    for row in rows:
        require(isinstance(row, dict), 'Overlay is not an object')
        dest = str(port.relative_path(row.get('destination')))
        require(dest not in inputs and dest not in seen, 'Overlay overwrites an upstream/duplicate path')
        port.digest_value(row.get('sha256'))
        require(type(row.get('bytes')) is int and 0 <= row['bytes'] <= port.MAX_FILE_BYTES,
                'Invalid overlay size')
        content = port.checked_file(config_root, row.get('source'))
        require(len(content) == row['bytes'] and sha256(content) == row['sha256'], 'Overlay digest mismatch')
        overlays.append({**row, '_raw': content})
        seen.add(dest)
    require(sum(r['bytes'] for r in inputs.values()) <= port.MAX_SLICE_BYTES, 'Adapter source too large')
    return {**data, '_path': path, '_sha256': sha256(raw), '_inputs': inputs,
            '_postimages': postimages, '_preimages': preimages, '_patch': patch_raw, '_overlays': overlays}


def source_rows(contract, adapters):
    rows = dict(contract.entries)
    for adapter in adapters:
        for entry in adapter['_inputs'].values():
            key = port.entry_key(entry)
            if key in rows:
                require(all(rows[key][k] == entry[k] for k in ('commit', 'sha256', 'bytes', 'git_blob_sha')),
                        'Adapters disagree on upstream bytes: ' + key)
            else:
                rows[key] = entry
    require(sum(row['bytes'] for row in rows.values()) <= port.MAX_SLICE_BYTES,
            'Combined runtime source slice exceeds 64 MiB')
    return rows


def fetch(contract, adapters, output, *, origin='gitiles'):
    require(origin in ('gitiles', 'github-mirror'), 'Unknown source origin')
    rows = source_rows(contract, adapters)
    host = 'chromium.googlesource.com' if origin == 'gitiles' else 'raw.githubusercontent.com'
    client = build_opener(port.FixedHTTPSRedirects(host))
    # All files share one origin. Stop issuing requests during its cooldown,
    # and cap the combined wait across the whole slice, not just each file.
    wait_left = 180
    deadline = time.monotonic() + SOURCE_FETCH_SECONDS
    output, stage = port.new_stage(output)

    def remaining():
        seconds = deadline - time.monotonic()
        require(seconds > 0, 'Runtime source fetch deadline exceeded')
        return seconds

    def open_source(url):
        nonlocal wait_left
        for attempt in range(SOURCE_OPEN_ATTEMPTS):
            request = Request(url, headers={'User-Agent': 'CyxiaOS-runtime-source/1'})
            try:
                return client.open(request, timeout=min(30, remaining()))
            except HTTPError as error:
                error.close()
                if error.code != 429 or attempt + 1 == SOURCE_OPEN_ATTEMPTS:
                    raise
                header = error.headers.get('Retry-After') if error.headers else None
                delay = retry_delay(header, attempt, time.time()) if header else 15 * 2 ** attempt
                if delay > wait_left or delay >= remaining():
                    raise
                wait_left -= delay
                print(f'{host} returned HTTP 429, waiting {delay:g}s before retrying', file=sys.stderr)
                time.sleep(delay)

    def download(row):
        if origin == 'gitiles':
            url = ('https://chromium.googlesource.com/' + port.REPOSITORIES[row['repository']]
                   + '/+/' + row['commit'] + '/' + row['path'] + '?format=TEXT')
            limit = 4 * ((row['bytes'] + 2) // 3) + 4096
        else:
            url = ('https://raw.githubusercontent.com/' + port.GITHUB_MIRRORS[row['repository']]
                   + '/' + row['commit'] + '/' + row['path'])
            limit = row['bytes']
        with open_source(url) as res:
            content = res.read(limit + 1)
        remaining()
        require(len(content) <= limit, 'Source response exceeds bound')
        if origin == 'gitiles':
            try:
                content = base64.b64decode(b''.join(content.split()), validate=True)
            except ValueError as error:
                raise RuntimeError('Invalid Gitiles source encoding') from error
        port.validate_bytes(row, content, git_blob=True)
        return content

    try:
        for key, row in rows.items():
            content = download(row)
            dest = stage / 'source' / key
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)
        report = {**port.base_report(contract, 'RUNTIME_SOURCE_FETCHED_NOT_BUILT'),
                  'file_count': len(rows), 'network': True, 'source_origin': origin,
                  'source_root': str(output / 'source'), 'adapters': identities(adapters)}
        remaining()
        return port.publish(stage, output, report)
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def identities(adapters):
    return [{'adapter': a['adapter'], 'manifest_sha256': a['_sha256'], 'patch': a['patch']} for a in adapters]


def verify_tree(root, expected):
    require(port.slice_files(root) == set(expected), 'Prepared file closure differs from declaration')
    for path, entry in expected.items():
        raw = port.checked_file(root, path)
        require(len(raw) == entry['bytes'] and sha256(raw) == entry['sha256'], 'Prepared byte mismatch: ' + path)


def apply_adapter(tree, adapter, expected):
    """Mutate a private stage only; callers publish it after all checks pass."""
    tree = Path(tree)
    verify_tree(tree, expected)
    for dest in adapter['_inputs']:
        require(dest in expected, 'Missing adapter input: ' + dest)
    for dest, preimage in adapter['_preimages'].items():
        require(expected[dest]['sha256'] == preimage['sha256']
                and expected[dest]['bytes'] == preimage['bytes'],
                'Patch preimage differs from the prepared foundation: ' + dest)
    for overlay in adapter['_overlays']:
        dest = overlay['destination']
        if dest in expected:
            # Shared native header may be referenced by both adapters, with
            # exactly the same bytes. It can never shadow an upstream input.
            require(expected[dest].get('destination') == dest
                    and expected[dest].get('source') is not None
                    and dest not in adapter['_inputs'] and expected[dest]['sha256'] == overlay['sha256']
                    and expected[dest]['bytes'] == overlay['bytes'], 'Conflicting shared overlay: ' + dest)
            continue
        path = tree / dest
        require(not path.exists() and not path.is_symlink(), 'Overlay destination exists')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(overlay['_raw'])
        expected[dest] = overlay
    git = shutil.which('git')
    require(git is not None, 'git is required for runtime patch application')
    env = {**port.git_environment(), 'GIT_CEILING_DIRECTORIES': str(tree.parent)}
    command = [git, '-c', 'core.hooksPath=' + str(Path('/dev/null')), 'apply', '--no-index',
               '--whitespace=error-all', '-p1']
    for args in (['--check'], []):
        result = subprocess.run(command + args + ['-'], input=adapter['_patch'], cwd=tree,
                                env=env, capture_output=True, timeout=30)
        require(result.returncode == 0, 'Runtime patch failed: ' + result.stderr.decode(errors='replace').strip())
    expected.update(adapter['_postimages'])
    verify_tree(tree, expected)


def prepare(contract, adapters, source_root, output):
    source_root = Path(source_root).absolute()
    rows = source_rows(contract, adapters)
    require(port.slice_files(source_root) == set(rows), 'Raw runtime source closure is incomplete or has extra files')
    raw_files = {}
    for key, row in rows.items():
        content = port.checked_file(source_root, key)
        port.validate_bytes(row, content, git_blob=True)
        raw_files[key] = content
    output, stage = port.new_stage(output, source_root)
    try:
        foundation = stage / 'foundation-input'
        for key in contract.entries:
            path = foundation / key
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw_files[key])
        port.prepare_slice(contract, foundation, stage / 'foundation')
        tree, expected = stage / 'src', {}
        for key, row in rows.items():
            dest = flat_path(row)
            path = tree / dest
            path.parent.mkdir(parents=True, exist_ok=True)
            if key in contract.entries:
                content = (stage / 'foundation/source' / key).read_bytes()
                expected[dest] = contract.postimages.get(key, row)
            else:
                content, expected[dest] = raw_files[key], row
            path.write_bytes(content)
        for adapter in adapters:
            apply_adapter(tree, adapter, expected)
        verify_tree(tree, expected)
        shutil.rmtree(foundation)
        shutil.rmtree(stage / 'foundation')
        report = {**port.base_report(contract, 'RUNTIME_ADAPTER_SLICE_PREPARED_NOT_BUILT'),
                  'source_root': str(output / 'src'), 'network': False,
                  'adapters': identities(adapters),
                  'outputs': [{'path': p, 'bytes': e['bytes'], 'sha256': e['sha256']}
                              for p, e in sorted(expected.items())],
                  'native_provider': 'UNBOUND', 'normal_v8_jit': 'NOT_RUN',
                  'multiprocess_content_shell': 'NOT_RUN', 'runtime_bundle': 'UNBOUND',
                  'execution_note': 'Prepared source and strong provider contracts grant no execution authority.'}
        return port.publish(stage, output, report)
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('inventory', 'fetch', 'prepare'))
    parser.add_argument('--lock', type=Path, default=port.DEFAULT_LOCK)
    parser.add_argument('--adapter', type=Path, action='append')
    parser.add_argument('--source-root', type=Path)
    parser.add_argument('--origin', choices=('gitiles', 'github-mirror'), default='gitiles')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    try:
        contract = port.load_contract(args.lock)
        adapters = [load_adapter(p, contract) for p in (args.adapter or [ROOT / p for p in DEFAULT_ADAPTERS])]
        require(len(adapters) == len({a['adapter'] for a in adapters}), 'Repeated adapter')
        require([a['adapter'] for a in adapters] == sorted([a['adapter'] for a in adapters],
                key=lambda x: ('v8_jit', 'content_shell').index(x)), 'Adapter order must be V8 then content_shell')
        if args.command == 'inventory':
            report = {**port.base_report(contract, 'RUNTIME_ADAPTER_INPUTS_VERIFIED'),
                      'adapters': identities(adapters), 'file_count': len(source_rows(contract, adapters)),
                      'native_provider': 'UNBOUND'}
        else:
            require(args.output is not None, '--output is required')
            if args.command == 'fetch':
                report = fetch(contract, adapters, args.output, origin=args.origin)
            else:
                require(args.source_root is not None, '--source-root is required')
                report = prepare(contract, adapters, args.source_root, args.output)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        print('chromium-runtime: ' + str(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
