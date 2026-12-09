#!/usr/bin/env python3
"""Generate receipt-bound Linux 6.18 UAPI headers for the OpenSSH cross build.

Consumes a pinned local --archive, or downloads it only with --fetch. Runs the
upstream `make headers` sanitization in a fresh output tree and exports only its
generated .h files. No target executable is run and no SDK is modified.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import sys
import tarfile
import tempfile
from urllib.parse import urlparse
from urllib.request import urlopen

if __package__:
    from .build_bash import (build_environment, check_inputs_unchanged, fresh_output,
                            run, snapshot_inputs, source_files)
    from .build_openssh import LINUX_SOURCE_LOCK, check_linux_headers, linux_uapi_source
    from .build_sysroot import BuildError, digest, unpack
    from .target_profile import profile_for
else:
    from build_bash import (build_environment, check_inputs_unchanged, fresh_output,
                           run, snapshot_inputs, source_files)
    from build_openssh import LINUX_SOURCE_LOCK, check_linux_headers, linux_uapi_source
    from build_sysroot import BuildError, digest, unpack
    from target_profile import profile_for

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_ROOT = 'linux-6.18'
MAX_EXPANDED_BYTES = 256 * 1024 * 1024
SUBTREES = ('include', 'scripts', 'LICENSES', 'arch/x86', 'arch/arm64')
TOP_FILES = ('Makefile', 'Kbuild', 'Kconfig', 'COPYING')
PRODUCERS = tuple(ROOT / ('tools/' + name) for name in (
    'prepare_openssh_uapi.py', 'build_openssh.py', 'build_bash.py',
    'build_sysroot.py', 'desktop_ports.py', 'target_profile.py'))


def source_pin():
    pin = linux_uapi_source()
    if (pin['version'] != '6.18'
            or pin['url'] != 'https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.18.tar.xz'
            or not re.fullmatch(r'[0-9a-f]{64}', str(pin['sha256']))
            or type(pin['bytes']) is not int or not 0 < pin['bytes'] <= 200 * 1024 * 1024):
        raise BuildError('Unsupported Linux UAPI source pin')
    return pin


def verify_archive(path, pin):
    path = Path(path).absolute()
    if (path.is_symlink() or not path.is_file()
            or path.stat().st_size != pin['bytes'] or digest(path) != pin['sha256']):
        raise BuildError('Linux source archive differs from the repository pin: ' + str(path))
    return path


def fetch_archive(pin, output):
    inputs = output / 'inputs'
    inputs.mkdir()
    temporary = inputs / '.linux-download'
    archive = inputs / (ARCHIVE_ROOT + '.tar.xz')
    try:
        with urlopen(pin['url'], timeout=30) as response, temporary.open('wb') as stream:
            location = urlparse(response.geturl())
            if location.scheme != 'https' or location.hostname != 'cdn.kernel.org':
                raise BuildError('Unexpected Linux distribution redirect')
            remaining = pin['bytes']
            while remaining:
                data = response.read(min(1024 * 1024, remaining))
                if not data:
                    raise BuildError('Truncated Linux source download')
                stream.write(data)
                remaining -= len(data)
            if response.read(1):
                raise BuildError('Linux source download exceeds its locked size')
        if digest(temporary) != pin['sha256']:
            raise BuildError('Downloaded Linux source checksum mismatch')
        temporary.rename(archive)
        return verify_archive(archive, pin)
    finally:
        temporary.unlink(missing_ok=True)


def selected_member(name):
    path = PurePosixPath(name)
    if not path.parts or path.parts[0] != ARCHIVE_ROOT:
        return False
    relative = '/'.join(path.parts[1:])
    return (relative in ('', 'arch', *TOP_FILES)
            or any(relative == prefix or relative.startswith(prefix + '/') for prefix in SUBTREES))


def extract_subset(archive, output):
    """Bound the large Linux archive to the unchanged header-generation inputs.

    The caller first verifies the complete official archive. A derived local
    tar retains the selected original members; the repository's existing safe
    unpacker then applies its path/link/type/size/license checks to that tar.
    The full Linux tree exceeds that unpacker's 256 MiB bound; this explicit
    subset fits without changing the existing extraction policy.
    """
    subset = output / 'source-subset'
    subset.mkdir()
    derived = subset / 'source.archive'
    count = expanded = 0
    with tarfile.open(archive, 'r|*') as original, tarfile.open(derived, 'w') as reduced:
        for member in original:
            if not selected_member(member.name):
                continue
            expanded += member.size
            count += 1
            if expanded > MAX_EXPANDED_BYTES or count > 50000:
                raise BuildError('Linux header-generation subset exceeds its extraction bound')
            data = original.extractfile(member) if member.isfile() else None
            try:
                reduced.addfile(member, data)
            finally:
                if data is not None:
                    data.close()
    parent = output / 'source'
    parent.mkdir()
    package = dict(archive_root=ARCHIVE_ROOT, license_file='COPYING', expected_sha256=digest(derived))
    source = unpack(package, {'directory': str(subset)}, parent)
    return source, dict(archive_sha256=package['expected_sha256'], member_count=count,
                        expanded_bytes=expanded, subtrees=list(SUBTREES), top_files=list(TOP_FILES))


def export_headers(generated, include):
    generated, include = Path(generated), Path(include)
    if not generated.is_dir() or generated.is_symlink():
        raise BuildError('Upstream generated UAPI directory is missing or linked')
    files = {}
    include.mkdir()
    for path in sorted(generated.rglob('*')):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise BuildError('Unsupported generated UAPI entry: ' + str(path))
        if not path.is_file() or path.suffix != '.h':
            continue
        relative = path.relative_to(generated)
        target = include / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        files[str(relative)] = digest(target)
        if files[str(relative)] != digest(path):
            raise BuildError('Generated UAPI changed while being exported')
    if not files:
        raise BuildError('Upstream headers target produced no public headers')
    return files


def preparation_environment():
    env = build_environment()
    for name in list(env):
        if (name.startswith(('KBUILD_', 'HOSTC', 'HOSTL', 'LLVM_', 'CROSS_COMPILE'))
                or name in ('ARCH', 'SUBARCH', 'KCFLAGS', 'KCPPFLAGS', 'INSTALL_HDR_PATH')):
            env.pop(name, None)
    return env


def prepare(target, output, *, archive=None, fetch=False, jobs=2):
    selected = profile_for(target)
    pin = source_pin()
    producers = snapshot_inputs([*PRODUCERS, LINUX_SOURCE_LOCK])
    (output / 'linux-source-lock.json').write_bytes(LINUX_SOURCE_LOCK.read_bytes())
    archive = fetch_archive(pin, output) if fetch else verify_archive(archive, pin)
    source, subset = extract_subset(archive, output)
    before = source_files(source)
    source_manifest = json.dumps(before, sort_keys=True, separators=(',', ':')).encode()
    make, cc = shutil.which('make'), shutil.which('cc')
    if not make or not cc:
        raise BuildError('Host GNU make and C compiler are required to sanitize Linux UAPI')
    env = preparation_environment()
    version = run([make, '--version'], output, 'make-version', env=env, timeout=30).read_text().splitlines()[0]
    architecture = {'x86_64': 'x86', 'aarch64': 'arm64'}[selected.architecture]
    build = output / 'build'
    build.mkdir()
    command = [make, '-C', str(source), 'O=' + str(build), 'ARCH=' + architecture,
               'HOSTCC=' + shlex.quote(cc), '-j' + str(jobs), 'headers']
    log = run(command, output, 'make-headers', env=env, timeout=600)
    files = export_headers(build / 'usr/include', output / 'include')
    if source_files(source) != before:
        raise BuildError('Linux source changed during out-of-tree header generation')
    verify_archive(archive, pin)
    check_inputs_unchanged(producers)
    (output / 'licenses').mkdir()
    shutil.copyfile(source / 'COPYING', output / 'licenses/Linux-COPYING')
    shutil.copytree(source / 'LICENSES', output / 'licenses/LICENSES')
    report = dict(schema_version=1, status='PASS', evidence_class='TARGET_UAPI_HEADERS',
                  architecture=selected.architecture, source=dict(pin, local_archive=str(archive),
                                                               pin_source=str(LINUX_SOURCE_LOCK)),
                  generation=dict(argv=command, exit_code=0,
                                  method='Upstream make headers sanitizes UAPI; only generated .h files are exported.',
                                  make_version=version, build_log_sha256=digest(log), source_patches=[]),
                  source_subset=subset, source_manifest_sha256=hashlib.sha256(source_manifest).hexdigest(),
                  producer_inputs_sha256=producers, files=files, guest_execution='NOT_RUN',
                  target_execution='NOT_RUN', sdk_modified=False)
    (output / 'headers-report.json').write_text(json.dumps(report, indent=2) + '\n')
    # Validate the exact format consumed by the existing, frozen build recipe.
    check_linux_headers(output, selected)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--archive', type=Path, help='existing exact Linux 6.18 tar.xz')
    source.add_argument('--fetch', action='store_true', help='explicitly download the pinned official archive')
    parser.add_argument('--target', required=True, choices=('x86_64', 'aarch64'))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=2)
    args = parser.parse_args(argv)
    if not 1 <= args.jobs <= 16:
        parser.error('--jobs must be in 1..16')
    output = None
    try:
        output = fresh_output(args.output)
        result = prepare(args.target, output, archive=args.archive, fetch=args.fetch, jobs=args.jobs)
        print(json.dumps(dict(status=result['status'], evidence_class=result['evidence_class'],
                              architecture=args.target, header_count=len(result['files']),
                              output=str(output), guest_execution='NOT_RUN')))
        return 0
    except (BuildError, OSError, ValueError, KeyError, tarfile.TarError) as error:
        failure = dict(status='FAIL', error=str(error), target=args.target, guest_execution='NOT_RUN')
        if output is not None:
            (output / 'failure.json').write_text(json.dumps(failure, indent=2) + '\n')
        print(json.dumps(failure), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
