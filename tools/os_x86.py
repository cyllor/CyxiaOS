#!/usr/bin/env python3
"""Build and launch the long-running x86 CyxiaOS; no prototype acceptance claim."""
from __future__ import annotations
import argparse
import ast
import os
from pathlib import Path
import subprocess
import cdcf_dpt
import x86_64 as pc
import cosmic_applet_object_profile_v1 as applet_objects
from build_sources import code_source_map, build_cache_context
from native_session import native_lease, idle_native_host, DEFAULT_NATIVE_LOCK

ROOT = pc.ROOT
VERSION = 4
CONTROL_PLANE_ENV = 'CYXIA_CONTROL_PLANE'
# The high-half image needs the large code model, but encoded flags replace
# Cargo's tracked target rustflags, including its required serial crypto backend.
RUSTFLAGS = ['-C', 'relocation-model=static', '-C', 'code-model=large',
             '-C', 'no-redzone=yes', '-C', 'lto=off',
             '--cfg', 'curve25519_dalek_backend="serial"']
WALLPAPER_FEATURES = frozenset(('cosmic-bg-v1', 'cosmic-app-library-v1'))
# The network applet is installed over the notification-profile catalog
# (shared_objects=48); it does not widen the object contract itself.
NOTIFICATIONS_OBJECT_FEATURES = WALLPAPER_FEATURES | {
    applet_objects.NOTIFICATIONS_FEATURE, 'cosmic-network-applet-v1'}
APPLET_OBJECT_FEATURES = NOTIFICATIONS_OBJECT_FEATURES | {'cosmic-workspace-applets-v1'}
DESKTOP_FEATURES = APPLET_OBJECT_FEATURES | frozenset(('large-memory', 'full-os', 'cosmic-desktop', 'cosmic-session', 'cosmic-core-services-v1', 'cosmic-time-applet-v1', 'rust-reactor-probe', 'rust-egl-probe',
    'mesa-probe', 'smithay-probe', 'smithay-wayland-probe', 'smithay-xdg-probe',
    'smithay-multi-probe', 'smithay-interactive-probe', 'smithay-resize-probe',
    'smithay-dynamic-probe', 'wayland-shm-probe', 'abi-trace'))
# x86-only read-only network state slice: compiles the F07 native network
# service without the openssh-server socket authority. It can be combined with
# cosmic-network-applet-v1 but implies neither the desktop nor applet sets.
NETWORK_STATE_FEATURE = 'v0303-cosmic-net-state'
# Opt-in x86 DHCPv4 for the same narrow slice. Cargo makes it imply the state
# feature (and only adds smoltcp's DHCPv4 client); the default static `--net
# user` profile stays unchanged unless this feature is selected.
NETWORK_DHCP_FEATURE = 'v0303-cosmic-net-dhcp'
# Opt-in writable network-config proposal: bounded store + launch authority +
# the protected /proc/cyxia/network-config control path. It does not perform a
# live-stack apply; only authorized kernel-launched consumers can write it.
NETWORK_CONFIG_FEATURE = 'v0303-cosmic-net-config'
# Opt-in x86 internet for the trusted net-web-probe: general AF_INET/TCP plus
# DNS-only UDP via the shared InternetClient authority, without openssh-server.
NETWORK_INTERNET_FEATURE = 'v0303-cosmic-net-internet'
OS_FEATURES = DESKTOP_FEATURES | {'v0302-candidate', 'openssh-server',
                                  NETWORK_STATE_FEATURE, NETWORK_DHCP_FEATURE,
                                  NETWORK_CONFIG_FEATURE, NETWORK_INTERNET_FEATURE}

def select_features(*, graphics=False, ported=False, extras=()):
    extras = sorted(set(extras))
    desktop = DESKTOP_FEATURES.intersection(extras)
    pc.require(set(extras) <= OS_FEATURES, 'unsupported OS feature')
    pc.require(not desktop or ported, 'desktop features require the ported catalog')
    pc.require(not desktop.difference({'large-memory', 'full-os'}) or graphics,
               'desktop compositor features require graphics')
    return ['os-runtime'] + (['graphics'] if graphics else []) + (['ported'] if ported else []) + extras

def catalog_inputs(prefix):
    """Bind bytes which the kernel build can embed, excluding mutable SDK caches."""
    prefix = Path(prefix)
    pc.require(prefix.is_dir() and not prefix.is_symlink() and prefix.resolve() == prefix.absolute(),
               'invalid or linked OS sysroot')
    pending = [p for p in prefix.glob('*.elf') if not p.name.endswith('.symbols.elf')]
    rootfs = prefix / 'rootfs'
    if rootfs.exists() or rootfs.is_symlink(): pending.append(rootfs)
    result = {}; total = 0
    while pending:
        path = pending.pop()
        pc.require(not path.is_symlink(), 'linked OS image/asset')
        if path.is_dir():
            pending.extend(path.iterdir()); continue
        pc.require(path.is_file(), 'OS catalog input is not a regular file')
        raw = pc.bounded_bytes(path, 64 * 1024 * 1024)
        total += len(raw)
        pc.require(total <= 256 * 1024 * 1024 and len(result) < 1024, 'OS input catalog budget')
        result[str(path.relative_to(prefix))] = pc.sha_bytes(raw)
    pc.require('probe.elf' in result, 'missing real ported probe ELF')
    return dict(sorted(result.items()))

def cache_sources(sources, features, prefix, inputs, control_plane):
    return {**sources, '@os-build-config': pc.digest_map(dict(
                features=features, sysroot=prefix, control_plane=control_plane)),
            **{'@os-input/' + name: digest for name, digest in inputs.items()}}

def build_argv(cargo, profile, features, *, version=VERSION):
    pc.require(profile in ('dev', 'release'), 'unsupported OS build profile')
    command = [cargo, 'build', '--locked', '--offline', '-p', 'cyxia-kernel',
               '--bin', 'cyxia-kernel', '--target', pc.TARGET, '--no-default-features',
               '--features', ','.join(features)]
    if version >= 4:
        command.append('--message-format=json-render-diagnostics')
    return command + (['--release'] if profile == 'release' else [])

def build_environment(cache, cc, prefix, *, control_plane='on'):
    environment = pc.build_environment(cache)
    pc.require(not any(name.startswith('CYXIA_') and (name.endswith('_ELF') or
               name in ('CYXIA_SYSROOT', 'CYXIA_CC')) for name in environment),
               'use explicit OS build inputs instead of ambient image/compiler overrides')
    environment['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join(RUSTFLAGS)
    environment[CONTROL_PLANE_ENV] = control_plane
    environment['CYXIA_CC'] = cc
    if prefix is not None: environment['CYXIA_SYSROOT'] = prefix
    return environment

def kernel_file_limit(features):
    # The ELF contains immutable catalog bytes and initialized kernel storage.
    # This is a file-read bound; QEMU RAM and process grants remain unchanged.
    return (384 if APPLET_OBJECT_FEATURES.intersection(features) else 256) * 1024**2

def producer_sources(entry=None):
    """Bind the selected producer and its transitive local Python imports."""
    pending = [Path(entry or __file__).resolve()]
    result = {}
    while pending:
        path = pending.pop()
        key = str(path.relative_to(ROOT))
        if key in result: continue
        raw = path.read_bytes(); result[key] = pc.sha_bytes(raw)
        for node in ast.walk(ast.parse(raw)):
            names = ([i.name for i in node.names] if isinstance(node, ast.Import) else
                     [node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            for name in names:
                local = ROOT / 'tools' / (name.split('.')[0] + '.py')
                if local.is_file(): pending.append(local)
    return dict(sorted(result.items()))

def build(output, *, profile='dev', graphics=False, ported=False, extras=(), sysroot=None,
          cargo='cargo', cc='clang', native_lock=DEFAULT_NATIVE_LOCK):
    pc.require(profile in ('dev', 'release'), 'unsupported OS build profile')
    control_plane = os.environ.get(CONTROL_PLANE_ENV, 'on')
    pc.require(control_plane in ('on', 'off'), f'{CONTROL_PLANE_ENV} must be on or off')
    features = select_features(graphics=graphics, ported=ported, extras=extras)
    pc.require(ported or sysroot is None, 'sysroot requires ported images')
    prefix = str(Path(sysroot or ROOT / 'artifacts/sysroot/x86_64-musl').absolute()) if ported else None
    with native_lease(pc.prepare_native_lock(native_lock)):
        idle_native_host()
        output = pc.fresh_output(output)
        sources = code_source_map(ROOT); producer = producer_sources()
        inputs = catalog_inputs(prefix) if ported else {}
        if APPLET_OBJECT_FEATURES.intersection(features):
            applet_objects.validate(prefix, inputs, notifications=bool(NOTIFICATIONS_OBJECT_FEATURES.intersection(features)))
        cache = build_cache_context(ROOT / 'target' / 'x86-os', ROOT,
                                    cache_sources(sources, features, prefix, inputs, control_plane))
        cargo = pc.executable(cargo); rustc = pc.executable('rustc')
        cc = pc.executable(cc)
        environment = build_environment(cache, cc, prefix, control_plane=control_plane)
        command = build_argv(cargo, profile, features)
        versions, binaries = pc.compiler_tools(cargo, rustc)
        with (output / 'build.log').open('wb') as log:
            result = subprocess.run(command, cwd=ROOT, env=environment, stdout=log,
                                    stderr=subprocess.STDOUT, timeout=900)
        pc.require(result.returncode == 0, f'OS build failed: {output / "build.log"}')
        elf = Path(cache['effective']) / pc.TARGET / ('debug' if profile == 'dev' else 'release') / 'cyxia-kernel'
        pc.require(elf.resolve(strict=True).is_relative_to(Path(cache['effective']).resolve()),
                   'OS artifact outside selected Cargo cache')
        raw = pc.bounded_bytes(elf, kernel_file_limit(features))
        flat = pc.boot_image(raw, runtime=True, max_file_bytes=kernel_file_limit(features))
        (output / 'kernel.elf').write_bytes(raw); (output / 'boot.bin').write_bytes(flat)
        pc.require(code_source_map(ROOT) == sources and producer_sources() == producer,
                   'source changed during compilation; artifacts are unbound development outputs')
        pc.require((catalog_inputs(prefix) if ported else {}) == inputs,
                   'OS user images/assets changed during compilation')
        manifest = dict(version=VERSION, status='BUILT_NOT_RUN', target=pc.TARGET,
                        profile=profile, features=features, control_plane=control_plane,
                        rustflags=RUSTFLAGS,
                        source_root=str(ROOT), sources=sources, source_sha256=pc.digest_map(sources),
                        producer_sources=producer, tool_versions=versions, compiler_binaries=binaries,
                        cargo=dict(path=cargo, sha256=pc.sha(cargo)), rustc=dict(path=rustc, sha256=pc.sha(rustc)),
                        cc=dict(path=cc, sha256=pc.sha(cc), version=pc.version(cc)),
                        sysroot=prefix, external_inputs=inputs,
                        build_argv=command, cache=cache, ram_mib=1024, cpus=4,
                        elf=pc.inspect_elf(raw, runtime=True, max_file_bytes=kernel_file_limit(features)),
                        artifacts={'kernel.elf': pc.sha_bytes(raw), 'boot.bin': pc.sha_bytes(flat)},
                        cdcf=cdcf_dpt.package_receipt(raw, ROOT, cdcf_dpt.compiler(rustc),
                                                     output / 'build.log', expected_control_plane=control_plane),
                        full_os_verified=False, cosmic_session_verified=False)
        pc.write_json(output / 'build-manifest.json', manifest)
        return manifest

def validate_driver_evidence(raw, manifest, rustc):
    if manifest['version'] == 3:
        # Historical evidence may predate the stamp. The caller requires the
        # exact original source, producer, toolchain, command and artifact bytes.
        pc.require('cdcf' not in manifest and cdcf_dpt.POLICY not in manifest['sources']
                   and not cdcf_dpt.has_stamp(raw),
                   'legacy OS manifest cannot claim or downgrade CDCF evidence')
        return
    pc.require(manifest['version'] == VERSION, 'unsupported OS build contract')
    cdcf_dpt.verify_receipt(raw, ROOT, cdcf_dpt.compiler(rustc), manifest.get('cdcf'),
                            expected_control_plane=manifest['control_plane'])

def validate_build(directory, *, cc='clang'):
    directory = Path(directory).resolve(strict=True)
    manifest = pc.read_json(directory / 'build-manifest.json')
    version = manifest.get('version')
    pc.require(version in (3, VERSION) and manifest.get('target') == pc.TARGET
               and manifest.get('status') == 'BUILT_NOT_RUN' and manifest.get('rustflags') == RUSTFLAGS
               and manifest.get('ram_mib') == 1024 and manifest.get('cpus') == 4,
               'unsupported OS build contract')
    features = manifest.get('features')
    control_plane = manifest.get('control_plane')
    pc.require(control_plane in ('on', 'off'), 'OS control plane mode missing or invalid')
    pc.require(isinstance(features, list) and all(isinstance(f, str) for f in features), 'OS features missing')
    pc.require(features == select_features(graphics='graphics' in features, ported='ported' in features,
               extras=[f for f in features if f not in ('os-runtime', 'graphics', 'ported')]), 'OS feature mismatch')
    pc.require(manifest.get('source_root') == str(ROOT) and manifest.get('full_os_verified') is False
               and manifest.get('cosmic_session_verified') is False, 'unsupported OS verification claim')
    sources = code_source_map(ROOT)
    pc.require(manifest.get('sources') == sources and manifest.get('source_sha256') == pc.digest_map(sources),
               'OS source identity mismatch')
    pc.require(manifest.get('producer_sources') == producer_sources(), 'OS producer identity mismatch')
    prefix = manifest.get('sysroot')
    pc.require(isinstance(prefix, str) if 'ported' in features else prefix is None, 'OS sysroot contract')
    inputs = catalog_inputs(prefix) if prefix else {}
    pc.require(manifest.get('external_inputs') == inputs, 'OS embedded input identity mismatch')
    if APPLET_OBJECT_FEATURES.intersection(features):
        applet_objects.validate(prefix, inputs, notifications=bool(NOTIFICATIONS_OBJECT_FEATURES.intersection(features)))
    cache = build_cache_context(ROOT / 'target' / 'x86-os', ROOT,
                                cache_sources(sources, features, prefix, inputs, control_plane))
    pc.require(manifest.get('cache') == cache, 'OS cache identity mismatch')
    cargo = pc.executable('cargo'); rustc = pc.executable('rustc')
    for name, path in [('cargo', cargo), ('rustc', rustc)]:
        pc.require(manifest.get(name) == dict(path=path, sha256=pc.sha(path)), 'OS compiler executable mismatch')
    versions, binaries = pc.compiler_tools(cargo, rustc)
    pc.require(manifest.get('tool_versions') == versions and manifest.get('compiler_binaries') == binaries,
               'OS compiler toolchain mismatch')
    cc_path = pc.executable(cc)
    pc.require(manifest.get('cc') == dict(path=cc_path, sha256=pc.sha(cc_path), version=pc.version(cc_path)),
               'OS C compiler mismatch')
    build_environment(cache, cc_path, prefix, control_plane=control_plane)
    pc.require(manifest.get('build_argv') == build_argv(cargo, manifest.get('profile'), features, version=version),
               'OS build argv mismatch')
    raw = pc.bounded_bytes(directory / 'kernel.elf', kernel_file_limit(features))
    flat = pc.boot_image(raw, runtime=True, max_file_bytes=kernel_file_limit(features))
    pc.require(pc.bounded_bytes(directory / 'boot.bin', 512 * 1024 * 1024) == flat, 'OS load image mismatch')
    pc.require(manifest.get('elf') == pc.inspect_elf(raw, runtime=True, max_file_bytes=kernel_file_limit(features)) and
               manifest.get('artifacts') == {'kernel.elf': pc.sha_bytes(raw), 'boot.bin': pc.sha_bytes(flat)},
               'OS ELF identity mismatch')
    validate_driver_evidence(raw, manifest, rustc)
    return manifest

# One optional virtio-net PCI function for the read-only network-state slice.
# `none` keeps the historical no-NIC argv unchanged; `user` attaches QEMU user
# networking, whose static address is the stack's 10.0.2.15/24 gateway 10.0.2.2.
NIC_MAC = '52:54:00:12:34:56'

def nic_argv(nic):
    pc.require(nic in ('none', 'user'), 'unsupported NIC mode')
    if nic == 'none':
        return ['-nic', 'none']
    return ['-netdev', 'user,id=net0',
            '-device', f'virtio-net-pci,netdev=net0,disable-legacy=on,mac={NIC_MAC}']

def launch_argv(qemu, image, *, accel='tcg', display='none', disk=None, qmp=None,
                cpus=4, ram_mib=1024, nic='none'):
    pc.require(display in ('none', 'cocoa', 'gtk', 'sdl'), 'unsupported display')
    pc.require(type(cpus) is int and 1 <= cpus <= 8, 'PC runtime supports 1–8 CPUs')
    pc.require(type(ram_mib) is int and 256 <= ram_mib <= 1024, 'PC runtime supports 256–1024 MiB')
    nic_args = nic_argv(nic)
    firmware = pc.pinned_qemu_firmware()
    command = [str(qemu)] + (['-L', str(firmware)] if firmware is not None else [])
    command += ['-machine', 'pc-i440fx-10.2', '-cpu', 'qemu64',
               '-smp', f'cpus={cpus},sockets=1,cores={cpus},threads=1', '-m', f'{ram_mib}M',
               '-accel', pc.accelerator(accel), '-display', display,
               '-vga', 'none',
               '-serial', 'stdio', '-monitor', 'none', '-no-reboot',
               '-device', 'isa-debug-exit,iobase=0xf4,iosize=4',
               '-object', 'rng-random,id=rng0,filename=/dev/urandom',
               '-device', 'virtio-rng-pci,rng=rng0,disable-legacy=on',
               '-device', 'virtio-gpu-pci,disable-legacy=on',
               '-device', 'virtio-keyboard-pci,disable-legacy=on',
               '-device', 'virtio-mouse-pci,disable-legacy=on']
    command += nic_args
    command += ['-kernel', str(image)]
    if disk is not None:
        disk = Path(disk).resolve(strict=True)
        pc.require(disk.is_file() and ',' not in str(disk), 'invalid dedicated OS disk')
        command += ['-drive', f'if=none,id=osdisk,format=raw,file={disk}',
                    '-device', 'virtio-blk-pci,drive=osdisk,disable-legacy=on']
    if qmp is not None:
        pc.require(',' not in str(qmp), 'invalid QMP path')
        command += ['-qmp', f'unix:{qmp},server=on,wait=off']
    return command

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    b = commands.add_parser('build'); b.add_argument('--output', type=Path, required=True)
    b.add_argument('--profile', choices=['dev', 'release'], default='dev')
    b.add_argument('--graphics', action='store_true')
    b.add_argument('--ported', action='store_true'); b.add_argument('--sysroot', type=Path)
    b.add_argument('--feature', choices=sorted(OS_FEATURES), action='append', default=[])
    b.add_argument('--cc', default='clang')
    r = commands.add_parser('run'); r.add_argument('--build', type=Path, required=True)
    r.add_argument('--disk', type=Path); r.add_argument('--qemu', default='qemu-system-x86_64')
    r.add_argument('--cc', default='clang', help='explicit compiler used to produce this build')
    r.add_argument('--accel', choices=['tcg', 'kvm'], default='tcg')
    r.add_argument('--display', choices=['none', 'cocoa', 'gtk', 'sdl'], default='none')
    r.add_argument('--cpus', type=int, default=4)
    r.add_argument('--ram-mib', type=int, default=1024)
    r.add_argument('--net', choices=['none', 'user'], default='none',
                   help='user: attach one virtio-net NIC on QEMU user networking')
    args = parser.parse_args()
    if args.command == 'build':
        build(args.output, profile=args.profile, graphics=args.graphics, ported=args.ported,
              extras=args.feature, sysroot=args.sysroot, cc=args.cc)
        print(args.output / 'kernel.elf')
    else:
        validate_build(args.build, cc=args.cc)
        with native_lease(pc.prepare_native_lock(DEFAULT_NATIVE_LOCK)):
            idle_native_host()
            subprocess.run(launch_argv(pc.executable(args.qemu), args.build / 'boot.bin',
                           accel=args.accel, display=args.display, disk=args.disk,
                           cpus=args.cpus, ram_mib=args.ram_mib, nic=args.net), check=True)

if __name__ == '__main__': main()
