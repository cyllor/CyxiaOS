#!/usr/bin/env python3
"""Build and inspect five source-bound single-device user images.

Run only with the controller's compiler grant. The CLI acquires the shared
native lease; callers already holding it may call build() directly.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from build_sources import code_source_map
from doctor import env as tool_environment
from native_session import DEFAULT_NATIVE_LOCK, idle_native_host, native_lease

ROLES = ('prototype-runtime', 'prototype-learning', 'prototype-governance',
         'prototype-task', 'prototype-client')
ARCHES = {'aarch64': (183, 4, 'aarch64-unknown-none-softfloat'),
          'x86_64': (62, 1, 'x86_64-unknown-none')}
# Exact existing address/permission budgets, independent of target machine bytes.
WINDOWS = {'prototype-runtime': (0x80000, 0xa0000, 512 * 1024),
           'prototype-learning': (0x80000, 0x100000, 512 * 1024),
           'prototype-governance': (0x80000, 0x100000, 512 * 1024),
           'prototype-task': (0x10000, 0x11000, 512 * 1024),
           'prototype-client': (0x10000, 0x14000, 512 * 1024)}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_image(data, role, arch):
    """Inspect actual emitted ELF bytes, including permissions and backing."""
    require(arch in ARCHES and role in WINDOWS, 'unsupported image architecture/role')
    machine, alignment, _ = ARCHES[arch]
    base, limit, cap = WINDOWS[role]
    require(64 <= len(data) <= cap and data[:7] == b'\x7fELF\x02\x01\x01', 'invalid ELF header/size')
    kind, actual_machine, version, entry, phoff = struct.unpack_from('<HHIQQ', data, 16)
    ehsize, phsize, count = struct.unpack_from('<HHH', data, 52)
    require((kind, actual_machine, version, ehsize, phsize) == (2, machine, 1, 64, 56),
            'ELF type/machine/version mismatch')
    require(0 < count <= 8 and phoff + count * 56 <= len(data), 'invalid ELF program table')
    ranges, executable_entry = [], False
    for index in range(count):
        kind, flags, offset, address, _, filesz, memsz, align = struct.unpack_from('<IIQQQQQQ', data, phoff + index * 56)
        if kind in (0, 4, 6, 0x6474e551):
            continue
        require(kind == 1, 'unsupported dynamic/interpreter/TLS segment')
        require(flags in (4, 5) and 0 < memsz and filesz <= memsz, 'invalid segment permission/size')
        require(base <= address < limit and address + memsz <= limit and
                address % 4096 == offset % 4096 == 0 and align == 4096 and
                offset + filesz <= len(data), 'invalid segment mapping/backing')
        end = (address + memsz + 4095) // 4096 * 4096
        require(all(end <= start or address >= old_end for start, old_end in ranges), 'overlapping mapped segments')
        ranges.append((address, end))
        executable_entry |= flags == 5 and address <= entry < address + filesz and entry % alignment == 0
    require(executable_entry, 'entry is not aligned file-backed executable code')
    return dict(machine=machine, entry=entry, bytes=len(data), segments=len(ranges),
                sha256=hashlib.sha256(data).hexdigest())


def run_logged(command, environment, output, name):
    result = subprocess.run(command, cwd=ROOT, env=environment,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
    log = output / (name + '.log')
    log.write_bytes(result.stdout)
    log.chmod(0o600)
    require(result.returncode == 0, f'image build failed; inspect {log}')


def build(arch, output):
    """Caller owns the unified native lease and has frozen the source checkout."""
    require(arch in ARCHES, 'unsupported user architecture')
    output = Path(output).expanduser()
    require(not output.exists() and not output.is_symlink(), 'output must be a fresh directory')
    output = output.resolve()
    before = code_source_map()
    output.mkdir(parents=True, mode=0o700)
    output.chmod(0o700)
    environment = tool_environment()
    environment.pop('CARGO_ENCODED_RUSTFLAGS', None)
    environment.pop('RUSTFLAGS', None)
    environment.pop('CYXIA_CLUSTER_IDENTITY', None)
    environment.update(CARGO_TARGET_DIR=str(output / 'target'), CARGO_NET_OFFLINE='true')
    _, _, target = ARCHES[arch]
    rustc = environment.get('RUSTC', 'rustc')
    cargo = environment.get('CARGO', 'cargo')
    helper_files = (ROOT / 'tools/build_sources.py', ROOT / 'tools/doctor.py', ROOT / 'tools/native_session.py')
    helpers = {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in helper_files}
    versions = {}
    for name, command in [('rustc', [rustc, '--version', '--verbose']), ('cargo', [cargo, '--version'])]:
        result = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, text=True, timeout=15)
        require(result.returncode == 0, f'cannot identify {name}')
        versions[name] = result.stdout.strip()
    contracts = output / 'libcyxia_contracts.rlib'
    command = [rustc, str(ROOT / 'crates/contracts/src/lib.rs'), '--edition=2024',
               '--target', target, '--crate-name', 'cyxia_contracts', '--crate-type=rlib',
               '-C', 'opt-level=2', '-C', 'panic=abort', '-C', 'overflow-checks=yes',
               '-o', str(contracts)]
    run_logged(command, environment, output, 'contracts')
    dependencies = {'cyxia-contracts': hashlib.sha256(contracts.read_bytes()).hexdigest()}
    commands, images = [dict(library='cyxia-contracts', argv=command)], {}
    for role in ROLES:
        source = ROOT / 'user' / role
        image = output / (role + '.elf')
        if role in ('prototype-learning', 'prototype-governance'):
            command = [cargo, 'rustc', '--locked', '--offline', '--release', '--target', target,
                       '--manifest-path', str(source / 'Cargo.toml'), '--', '-C', 'relocation-model=static',
                       '-C', 'strip=debuginfo',
                       '-C', 'link-arg=--build-id=none', '-C', 'link-arg=-zmax-page-size=4096',
                       '-C', 'link-arg=-T' + str(source / 'linker.ld')]
            produced = output / 'target' / target / 'release' / role
        else:
            command = [rustc, str(source / 'main.rs'), '--edition=2024', '--target', target,
                       '--crate-name', role.replace('-', '_'), '-C', 'opt-level=2', '-C', 'panic=abort',
                       '-C', 'strip=debuginfo',
                       '-C', 'overflow-checks=yes', '-C', 'relocation-model=static',
                       '-C', 'link-arg=--build-id=none', '-C', 'link-arg=-zmax-page-size=4096',
                       '-C', 'link-arg=-T' + str(source / 'linker.ld'), '-o', str(image)]
            if role == 'prototype-runtime':
                command += ['--extern', f'cyxia_contracts={contracts}']
            if arch == 'x86_64':
                command += ['-C', 'code-model=small', '-C', 'no-redzone=yes']
            produced = image
        commands.append(dict(role=role, argv=command))
        run_logged(command, environment, output, role)
        if produced != image:
            shutil.copyfile(produced, image)
        image.chmod(0o600)
        images[role] = validate_image(image.read_bytes(), role, arch)
        images[role]['file'] = image.name
    require(code_source_map() == before, 'source changed while building; retain failed output')
    require(all(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest for name, digest in helpers.items()),
            'build helper changed while building; retain failed output')
    report = dict(version=2, status='BUILT_NOT_RUN', architecture=arch,
                  sources=before, helpers=helpers, tools=versions, images=images, commands=commands,
                  dependencies=dependencies, scope='Five single-device user ELF images inspected.')
    manifest = output / 'user-images.json'
    manifest.write_text(json.dumps(report, indent=2) + '\n')
    manifest.chmod(0o600)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--arch', choices=tuple(ARCHES), required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    with native_lease(DEFAULT_NATIVE_LOCK):
        idle_native_host()
        build(args.arch, args.output)


if __name__ == '__main__':
    main()
