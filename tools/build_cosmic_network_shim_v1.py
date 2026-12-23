#!/usr/bin/env python3
"""Cross-build the CyxiaOS read-only NetworkManager shim as a static musl ELF.

The shim source is the tracked zbus prototype under
`ports/cosmic/native-network-applet-v1/nm-shim/`. This driver uses the same pinned
x86_64-unknown-linux-musl SDK, rustc, musl CRT and link flags as the network
applet build (build_cosmic_time_applet_v2 / base.cargo_environment) but only
compiles this small standalone crate; it does not build the network applet.

It is offline: `--locked --offline`, CARGO_HOME is the clean cargo cache. The
output directory must not exist. `git cyx-run` sets umask 077, so main()
restores 022 (the network applet driver does the same for the same reason).
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / 'tools') not in sys.path:
    sys.path.insert(0, str(ROOT / 'tools'))

import build_cosmic as base  # noqa: E402
import cosmic_notifications_toolchain as toolchain  # noqa: E402
import cosmic_ports as ports  # noqa: E402

KIND = 'cosmic-network-shim-v1'
BINARY = 'cyxia-nm-shim'
TARGET = 'x86_64-unknown-linux-musl'
MACHINE = 62  # EM_X86_64
MAX_ELF_BYTES = 67108864
DEFAULT_SOURCE = ROOT / 'ports/cosmic/native-network-applet-v1/nm-shim'
DEFAULT_SYSROOT = Path('/Volumes/VirtualHost/CyxiaOS-V0.30/artifacts/sysroot/x86_64-musl')
DEFAULT_CARGO_CACHE = Path('/Volumes/MacData/CyxiaOS/v0.30.3/tmp/cosmic-network-clean-cache')
DEFAULT_RUST_ROOT = Path('/Users/robin/.rustup/toolchains/stable-aarch64-apple-darwin')
DEFAULT_HOST_CC = Path('/usr/bin/clang')

# Exactly the five musl/CRT inputs the shim's static link needs. These hashes
# are the same values as the x86_64 network applet recipe (which re-pinned the
# restored SDK); the applet-only Mesa/Wayland/XKB archives are NOT linked or
# hashed here.
NATIVE_INPUTS = {
    'sysroot/usr/lib/libc.a':
        '6403740f0bb48d398258893dc7b89fc2bafdf157f09f66663f512075a8c61ca2',
    'sysroot/usr/lib/libclang_rt.builtins-x86_64.a':
        '13d9a21203e8d0e358cad67eb6b547a03957dc74a9ba2aa186aa80a6b4fefb62',
    'sysroot/usr/lib/crt1.o':
        'f8cade33f5bbf4c84cbd8ac23f9ad7570c0ec2aec3b010c9f5963f8b4a824755',
    'sysroot/usr/lib/crti.o':
        'db272440036cb7259bc88fc94b34e5d4966e7cd72ad778995688607c95d58455',
    'sysroot/usr/lib/crtn.o':
        '4455d3ab8b9893624eebf605495c610f1b7156684118d394b0278bbea6c2f250',
}
NATIVE_SDK_ORIGIN = {
    'path': 'runtime-sdk-origin.json',
    'sha256': 'fe4cf7582574330243ed579488ee44a9da580fb73242f6b2ef3ca52bdb8ce5a4',
}
STATIC_LINK_INPUTS = []  # the shim uses no Mesa/Wayland/XKB static archives


def recipe():
    """The minimal pinned-sysroot recipe passed to tools_and_sysroot()."""
    return {
        'target': TARGET,
        'native_inputs': [dict(path=p, sha256=d) for p, d in NATIVE_INPUTS.items()],
        'static_link_inputs': list(STATIC_LINK_INPUTS),
        'native_sdk_origin': dict(NATIVE_SDK_ORIGIN),
    }


def cargo_command(cargo, source, jobs):
    manifest = Path(source) / 'Cargo.toml'
    return [str(cargo), 'build', '--release', '--locked', '--offline',
            '--target', TARGET, '--jobs', str(jobs),
            '--manifest-path', str(manifest), '--bin', BINARY]


def _u16(data, offset):
    return struct.unpack_from('<H', data, offset)[0]


def _u32(data, offset):
    return struct.unpack_from('<I', data, offset)[0]


def _u64(data, offset):
    return struct.unpack_from('<Q', data, offset)[0]


def _cstring(data, offset, limit):
    if offset >= limit:
        raise base.CosmicBuildError('ELF string offset outside dynamic string table')
    end = data.find(b'\0', offset, limit)
    if end < 0:
        raise base.CosmicBuildError('unterminated ELF dynamic string')
    return data[offset:end].decode('ascii', 'replace')


def inspect_static_elf(data):
    """Parse an ELF64-LE x86-64 image and report whether it is static.

    "Static" means: no PT_INTERP and no DT_NEEDED entry. A static PIE still has
    a PT_DYNAMIC segment (relocations/no loader), which is allowed.
    """
    if len(data) < 64 or data[:4] != b'\x7fELF':
        raise base.CosmicBuildError('not an ELF file')
    if data[4] != 2 or data[5] != 1 or data[6] != 1:
        raise base.CosmicBuildError('not an ELF64 little-endian file')
    e_type, e_machine = struct.unpack_from('<HH', data, 16)
    if e_machine != MACHINE:
        raise base.CosmicBuildError('not an x86_64 ELF: e_machine=%d' % e_machine)
    if e_type not in (2, 3):
        raise base.CosmicBuildError('not an executable ELF: e_type=%d' % e_type)
    e_phoff = _u64(data, 32)
    e_ehsize, e_phentsize, e_phnum = struct.unpack_from('<HHH', data, 52)
    if e_ehsize != 64 or e_phentsize != 56 or e_phnum == 0:
        raise base.CosmicBuildError('unexpected ELF header geometry')
    if e_phoff + e_phentsize * e_phnum > len(data):
        raise base.CosmicBuildError('ELF program headers exceed the file')

    program_headers = []
    for index in range(e_phnum):
        offset = e_phoff + index * e_phentsize
        fields = struct.unpack_from('<IIQQQQQQ', data, offset)
        p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = fields
        if p_offset + p_filesz > len(data):
            raise base.CosmicBuildError('ELF segment exceeds the file')
        program_headers.append(dict(type=p_type, offset=p_offset, vaddr=p_vaddr,
                                    filesz=p_filesz, flags=p_flags))

    has_interp = any(row['type'] == 3 for row in program_headers)
    dynamic = [row for row in program_headers if row['type'] == 2]

    needed = []
    strtab_vaddr = None
    strtab_size = None
    for segment in dynamic:
        count = segment['filesz'] // 16
        for index in range(count):
            offset = segment['offset'] + index * 16
            d_tag, d_value = struct.unpack_from('<qQ', data, offset)
            if d_tag == 0:
                break
            if d_tag == 1:  # DT_NEEDED
                needed.append(d_value)
            elif d_tag == 5:  # DT_STRTAB
                strtab_vaddr = d_value
            elif d_tag == 10:  # DT_STRSZ
                strtab_size = d_value

    names = []
    if needed:
        if strtab_vaddr is None or strtab_size is None:
            raise base.CosmicBuildError('ELF has DT_NEEDED without DT_STRTAB/DT_STRSZ')
        load = next((row for row in program_headers if row['type'] == 1
                     and row['vaddr'] <= strtab_vaddr < row['vaddr'] + row['filesz']), None)
        if load is None:
            raise base.CosmicBuildError('ELF dynamic string table has no file mapping')
        strtab_file = load['offset'] + (strtab_vaddr - load['vaddr'])
        limit = strtab_file + strtab_size
        for value in needed:
            names.append(_cstring(data, strtab_file + value, limit))

    return {
        'class': 'ELF64',
        'endian': 'little',
        'type': 'ET_EXEC' if e_type == 2 else 'ET_DYN',
        'machine': 'x86_64',
        'e_machine': e_machine,
        'program_headers': len(program_headers),
        'has_interpreter': has_interp,
        'has_dynamic_segment': bool(dynamic),
        'needed': names,
        'static': (not has_interp) and not names,
        'sha256': hashlib.sha256(data).hexdigest(),
        'bytes': len(data),
    }


def validate_source(source):
    """Check the prototype directory is complete and pins zbus 5.19.0."""
    source = base.no_symlink_path(Path(source))
    for relative in ('Cargo.toml', 'Cargo.lock', 'src/main.rs'):
        path = source / relative
        if not path.is_file() or path.is_symlink():
            raise base.CosmicBuildError('missing shim source file: ' + relative)
    manifest = (source / 'Cargo.toml').read_text()
    lock = (source / 'Cargo.lock').read_text()
    if '[workspace]' not in manifest or 'zbus = ' not in manifest:
        raise base.CosmicBuildError('shim Cargo.toml is not the standalone zbus crate')
    if 'name = "zbus"\nversion = "5.19.0"' not in lock:
        raise base.CosmicBuildError('shim Cargo.lock no longer pins zbus 5.19.0')
    if 'name = "cyxia-nm-shim"' not in lock:
        raise base.CosmicBuildError('shim Cargo.lock lacks the cyxia-nm-shim root')
    return source


def source_identity(source):
    identity = base.tree_identity(source)
    return {'path': str(source), 'tree_sha256': identity['sha256'],
            'files': identity['files']}


def build(output, source=DEFAULT_SOURCE, sysroot=DEFAULT_SYSROOT,
          cargo_cache=DEFAULT_CARGO_CACHE, rust_root=DEFAULT_RUST_ROOT,
          host_cc=DEFAULT_HOST_CC, jobs=4, keep_target=False, timeout=1800):
    output = base.no_symlink_path(Path(output))
    source = validate_source(source)
    sysroot = base.no_symlink_path(Path(sysroot))
    cargo_cache = base.no_symlink_path(Path(cargo_cache))
    rust_root = base.no_symlink_path(Path(rust_root))
    host_cc = base.no_symlink_path(Path(host_cc))
    if output.exists() or output.is_symlink():
        raise base.CosmicBuildError('refusing to reuse an existing output: ' + str(output))
    for value in (source, sysroot, cargo_cache, rust_root):
        if output.is_relative_to(value) or value.is_relative_to(output):
            raise base.CosmicBuildError('output overlaps an input: ' + str(value))

    started = time.monotonic()
    report = {
        'kind': KIND, 'status': 'building', 'binary': BINARY, 'target': TARGET,
        'producer_sha256': base.digest(Path(__file__)),
        'producer': str(Path(__file__).resolve()),
        'source': source_identity(source),
        'recipe': recipe(),
        'resource_profile': {'jobs_max': jobs, 'max_elf_bytes': MAX_ELF_BYTES,
                             'timeout_seconds': timeout,
                             'purpose': 'read-only NM D-Bus shim; host-only static build, no runtime claim'},
        'cargo_offline': True, 'rust_root': str(rust_root), 'sysroot': str(sysroot),
        'cargo_cache': str(cargo_cache), 'host_cc': str(host_cc),
    }
    output.mkdir(parents=True)

    try:
        with tempfile.TemporaryDirectory(prefix='cyxia-nm-shim-') as temporary:
            control = Path(temporary).resolve()
            for ancestor in (control, *control.parents):
                if (ancestor / 'Cargo.toml').exists() or any(
                        (ancestor / '.cargo' / name).exists() for name in ('config', 'config.toml')):
                    raise base.CosmicBuildError('inherited Cargo configuration in control path')
            stage = control / 'source'
            shutil.copytree(source, stage)
            (control / 'empty-pkg-config').mkdir(exist_ok=True)

            tools, identities = toolchain.tools_and_sysroot(
                sysroot, recipe(), rust_root=rust_root, host_cc=host_cc)
            if base.digest(sysroot / recipe()['native_sdk_origin']['path']) != \
                    recipe()['native_sdk_origin']['sha256']:
                raise base.CosmicBuildError('pinned runtime-sdk-origin.json changed')
            report['toolchain'] = identities
            environment = base.cargo_environment(
                tools, identities, sysroot, output, cargo_cache, control)
            environment['CARGO_NET_OFFLINE'] = 'true'
            command = cargo_command(tools['cargo'], stage, jobs)
            report['command'] = command
            report['cargo_environment'] = {
                key: environment[key] for key in
                ('CARGO_HOME', 'CARGO_TARGET_DIR', 'CARGO_INCREMENTAL', 'RUSTC',
                 'CARGO_NET_OFFLINE', 'CARGO_ENCODED_RUSTFLAGS', 'CC',
                 'CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER',
                 'CARGO_PROFILE_RELEASE_OPT_LEVEL', 'CARGO_PROFILE_RELEASE_LTO',
                 'CARGO_PROFILE_RELEASE_PANIC', 'CARGO_PROFILE_RELEASE_DEBUG')
                if key in environment
            }
            with (output / 'cargo.log').open('w') as log:
                result = subprocess.run(command, cwd=control, env=environment,
                                        stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
            if result.returncode != 0:
                raise base.CosmicBuildError('cargo build failed; see cargo.log')

            linked = output / 'target' / TARGET / 'release' / BINARY
            if not linked.is_file() or linked.is_symlink():
                raise base.CosmicBuildError('cargo did not produce the shim executable')
            data = linked.read_bytes()
            inspection = inspect_static_elf(data)
            if not inspection['static'] or inspection['has_interpreter']:
                raise base.CosmicBuildError('shim is not a static ELF: ' + json.dumps(inspection))
            if not 0 < len(data) <= MAX_ELF_BYTES:
                raise base.CosmicBuildError('shim ELF size is outside the bound')
            final = output / (BINARY + '.elf')
            shutil.copyfile(linked, final)
            final.chmod(0o755)
            if base.digest(final) != inspection['sha256']:
                raise base.CosmicBuildError('published shim differs from the linked binary')

            # Keep a small snapshot of the exact source used for the build.
            shutil.copytree(source, output / 'source')
            report.update({
                'status': 'cross-built',
                'elf': dict(inspection, path=str(final), mode='0755'),
                'linked_binary': {'path': str(linked), 'bytes': linked.stat().st_size,
                                  'sha256': base.digest(linked)},
                'catalog_entry': {'name': BINARY + '.elf', 'path': str(final),
                                  'sha256': inspection['sha256'],
                                  'bytes': inspection['bytes'], 'mode': '0755'},
                'cargo_log': base.digest(output / 'cargo.log'),
                'source_preserved': base.tree_identity(output / 'source')['sha256']
                    == report['source']['tree_sha256'],
            })
            if not report['source_preserved']:
                raise base.CosmicBuildError('source snapshot changed during the build')
    except BaseException as error:
        report.update(status='failed', error=str(error))
        raise
    finally:
        report['elapsed_seconds'] = round(time.monotonic() - started, 3)
        if report.get('status') == 'cross-built' and not keep_target:
            target = output / 'target'
            if target.is_dir():
                report['target_bytes'] = base.directory_bytes(target)
                shutil.rmtree(target)
                report['target_removed'] = True
        report['report_sha256'] = None
        payload = dict(report)
        payload.pop('report_sha256')
        report['report_sha256'] = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        (output / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source', type=Path, default=DEFAULT_SOURCE)
    parser.add_argument('--sysroot', type=Path, default=DEFAULT_SYSROOT)
    parser.add_argument('--cargo-cache', type=Path, default=DEFAULT_CARGO_CACHE)
    parser.add_argument('--rust-root', type=Path, default=DEFAULT_RUST_ROOT)
    parser.add_argument('--host-cc', type=Path, default=DEFAULT_HOST_CC)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--keep-target', action='store_true')
    args = parser.parse_args()
    # `git cyx-run` sets umask 077; cargo/rustc and copytree outputs need the
    # canonical 0644/0755 modes for a catalog-consumable artifact.
    os.umask(0o022)
    report = build(args.output, source=args.source, sysroot=args.sysroot,
                   cargo_cache=args.cargo_cache, rust_root=args.rust_root,
                   host_cc=args.host_cc, jobs=args.jobs, keep_target=args.keep_target)
    print(json.dumps({'status': report['status'], 'elapsed_seconds': report['elapsed_seconds'],
                      'elf': report['elf']}, indent=2))


if __name__ == '__main__':
    main()
