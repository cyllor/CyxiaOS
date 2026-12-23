#!/usr/bin/env python3
"""Cross-build the guest-side `net-tls-probe` x86_64-musl static ELF.

Uses the same pinned sysroot/linker/rustc and clean cargo cache as the
network shim driver. The probe is a host-test artifact until an OS image
embeds it; this driver does not install anything into a catalog.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / 'tools') not in sys.path:
    sys.path.insert(0, str(ROOT / 'tools'))

import build_cosmic as base
import build_cosmic_network_shim_v1 as shim
import cosmic_notifications_toolchain as toolchain

KIND = 'cosmic-net-tls-probe-v1'
BINARY = 'net-tls-probe'
TARGET = 'x86_64-unknown-linux-musl'
SOURCE = ROOT / 'user/net-tls-probe'
DEFAULT_SYSROOT = shim.DEFAULT_SYSROOT
DEFAULT_CARGO_CACHE = shim.DEFAULT_CARGO_CACHE
DEFAULT_RUST_ROOT = shim.DEFAULT_RUST_ROOT
DEFAULT_HOST_CC = shim.DEFAULT_HOST_CC


def validate_source(source):
    source = base.no_symlink_path(Path(source))
    for relative in ('Cargo.toml', 'Cargo.lock', 'src/main.rs'):
        path = source / relative
        if not path.is_file() or path.is_symlink():
            raise base.CosmicBuildError('missing net-tls-probe source: ' + relative)
    manifest = (source / 'Cargo.toml').read_text()
    if '[workspace]' not in manifest or 'cyxia-net-transport' not in manifest \
            or 'name = "net-tls-probe"' not in manifest:
        raise base.CosmicBuildError('net-tls-probe manifest changed')
    return source


def build(output, source=SOURCE, sysroot=DEFAULT_SYSROOT, cargo_cache=DEFAULT_CARGO_CACHE,
          rust_root=DEFAULT_RUST_ROOT, host_cc=DEFAULT_HOST_CC, jobs=2, timeout=1800):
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
    source_tree = base.tree_identity(source)
    report = {
        'kind': KIND, 'status': 'building', 'binary': BINARY, 'target': TARGET,
        'producer_sha256': base.digest(Path(__file__)),
        'source': {'path': str(source), 'tree_sha256': source_tree['sha256'],
                   'files': source_tree['files']},
        'recipe': shim.recipe(), 'sysroot': str(sysroot), 'cargo_cache': str(cargo_cache),
        'rust_root': str(rust_root), 'host_cc': str(host_cc),
        'cargo_offline': True, 'guest_verified': False,
        'purpose': 'guest-side TLS probe; host build only until embedded and run in QEMU',
    }
    started = time.monotonic()
    output.mkdir(parents=True)
    try:
        with tempfile.TemporaryDirectory(prefix='cyxia-net-tls-probe-') as temporary:
            control = Path(temporary).resolve()
            for ancestor in (control, *control.parents):
                if (ancestor / 'Cargo.toml').exists() or any(
                        (ancestor / '.cargo' / name).exists() for name in ('config', 'config.toml')):
                    raise base.CosmicBuildError('inherited Cargo configuration in control path')
            stage = control / 'source'
            shutil.copytree(source, stage)
            # The standalone probe crate is copied outside the worktree for the build.
            # Its one path dependency must therefore point at the original crate.
            manifest_path = stage / 'Cargo.toml'
            manifest_path.write_text(manifest_path.read_text().replace(
                '"../../crates/net-transport"', '"' + str(ROOT / 'crates/net-transport') + '"'))
            (control / 'empty-pkg-config').mkdir(exist_ok=True)
            tools, identities = toolchain.tools_and_sysroot(
                sysroot, shim.recipe(), rust_root=rust_root, host_cc=host_cc)
            if base.digest(sysroot / shim.recipe()['native_sdk_origin']['path']) != \
                    shim.recipe()['native_sdk_origin']['sha256']:
                raise base.CosmicBuildError('pinned runtime-sdk-origin.json changed')
            report['toolchain'] = identities
            environment = base.cargo_environment(
                tools, identities, sysroot, output, cargo_cache, control)
            environment['CARGO_NET_OFFLINE'] = 'true'
            command = [str(tools['cargo']), 'build', '--release', '--locked', '--offline',
                       '--target', TARGET, '--jobs', str(jobs),
                       '--manifest-path', str(stage / 'Cargo.toml'), '--bin', BINARY]
            report['command'] = command
            with (output / 'cargo.log').open('w') as log:
                proc = subprocess.run(command, cwd=control, env=environment,
                                      stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
            if proc.returncode != 0:
                raise base.CosmicBuildError('cargo build failed; see cargo.log')
            linked = output / 'target' / TARGET / 'release' / BINARY
            if not linked.is_file() or linked.is_symlink():
                raise base.CosmicBuildError('cargo did not produce the probe executable')
            data = linked.read_bytes()
            inspection = shim.inspect_static_elf(data)
            if not inspection['static'] or inspection['has_interpreter']:
                raise base.CosmicBuildError('probe is not static ET_EXEC: ' + json.dumps(inspection))
            final = output / (BINARY + '.elf')
            shutil.copyfile(linked, final)
            final.chmod(0o755)
            report.update(status='cross-built', elf=dict(inspection, path=str(final), mode='0755'),
                          linked_binary={'path': str(linked), 'bytes': linked.stat().st_size,
                                         'sha256': base.digest(linked)},
                          catalog_entry={'name': BINARY + '.elf', 'path': str(final),
                                         'sha256': inspection['sha256'],
                                         'bytes': inspection['bytes'], 'mode': '0755'},
                          source_preserved=base.tree_identity(output / 'source')['sha256']
                          == source_tree['sha256'] if (output / 'source').exists() else None)
            shutil.copytree(source, output / 'source')
            report['source_preserved'] = base.tree_identity(output / 'source')['sha256'] \
                == source_tree['sha256']
    except BaseException as error:
        report.update(status='failed', error=str(error))
        raise
    finally:
        report['elapsed_seconds'] = round(time.monotonic() - started, 3)
        target = output / 'target'
        if report.get('status') == 'cross-built' and target.is_dir():
            report['target_bytes'] = base.directory_bytes(target)
            shutil.rmtree(target)
            report['target_removed'] = True
        (output / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source', type=Path, default=SOURCE)
    parser.add_argument('--sysroot', type=Path, default=DEFAULT_SYSROOT)
    parser.add_argument('--cargo-cache', type=Path, default=DEFAULT_CARGO_CACHE)
    parser.add_argument('--rust-root', type=Path, default=DEFAULT_RUST_ROOT)
    parser.add_argument('--host-cc', type=Path, default=DEFAULT_HOST_CC)
    parser.add_argument('--jobs', type=int, default=2)
    args = parser.parse_args()
    os.umask(0o022)
    report = build(args.output, source=args.source, sysroot=args.sysroot,
                   cargo_cache=args.cargo_cache, rust_root=args.rust_root,
                   host_cc=args.host_cc, jobs=args.jobs)
    print(json.dumps({'status': report['status'], 'elapsed_seconds': report['elapsed_seconds'],
                      'elf': report['elf']}, indent=2))


if __name__ == '__main__':
    main()
