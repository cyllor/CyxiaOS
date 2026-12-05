"""Check the installed tools for M1 or a V0.30.2 development profile."""
import argparse
from functools import partial
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
RUST_BIN = Path(os.environ.get('CARGO_HOME', str(Path.home() / '.cargo'))).expanduser().resolve() / 'bin'
TARGET = 'aarch64-unknown-none-softfloat'
PINNED_RUST = '1.95.0'
PINNED_QEMU = '10.2.2'
V0302_TARGETS = {
    'host': (),
    'aarch64': (TARGET,),
    'aarch64-echo': (TARGET, 'aarch64-unknown-none'),
    'aarch64-echo-runtime': (),
    'x86_64': ('x86_64-unknown-none',),
}


def env():
    return dict(os.environ, PATH=str(RUST_BIN) + os.pathsep + os.environ.get('PATH', ''))


def run(args, *, environment=None):
    try:
        result = subprocess.run(args, env=env() if environment is None else environment,
                                capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return ''
    return result.stdout.strip() if result.returncode == 0 else ''


def pinned(value, prefix):
    return value == prefix or value.startswith(prefix + ' ')


def qemu_pinned(version):
    header = 'QEMU emulator version ' + PINNED_QEMU
    return version.splitlines()[0:1] in ([header], [header + f' (v{PINNED_QEMU})'])


def assess(facts):
    checks = {
        'rust': {'ready': pinned(facts.get('rust', ''), 'rustc ' + PINNED_RUST)},
        'cargo': {'ready': pinned(facts.get('cargo', ''), 'cargo ' + PINNED_RUST)},
        'qemu': {'ready': qemu_pinned(facts.get('qemu', ''))},
        'baremetal_target': {'ready': TARGET in facts.get('targets', [])},
        'llvm': {'ready': bool(facts.get('llvm'))},
    }
    checks['ready'] = all(check['ready'] for check in checks.values())
    checks['facts'] = facts
    return checks


def llvm_dir(*, rustc=(str(RUST_BIN / 'rustc'),), probe=None):
    probe = run if probe is None else probe
    sysroot = probe([*rustc, '--print', 'sysroot'])
    host = next((line.split(': ', 1)[1] for line in probe(
        [*rustc, '-vV']).splitlines() if line.startswith('host: ')), '')
    if (not sysroot or not Path(sysroot).is_absolute() or not host
            or any(char not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-. ' for char in host)
            or host in ('.', '..') or ' ' in host):
        raise RuntimeError('Rust sysroot/host metadata is unavailable or invalid')
    return Path(sysroot) / 'lib/rustlib' / host / 'bin'


def inspect():
    qemu = shutil.which('qemu-system-aarch64', path=env()['PATH'])
    try:
        directory = llvm_dir()
    except RuntimeError:
        directory = None
    return assess(dict(
        rust=run([str(RUST_BIN / 'rustc'), '--version']),
        cargo=run([str(RUST_BIN / 'cargo'), '--version']),
        qemu=run([qemu, '--version']) if qemu else '',
        targets=run([str(RUST_BIN / 'rustup'), 'target', 'list', '--installed']).splitlines(),
        llvm=directory is not None and all((directory / name).is_file()
             for name in ('llvm-readobj', 'llvm-objdump', 'rust-lld')),
        rust_path=str(RUST_BIN / 'rustc'),
        llvm_dir=str(directory) if directory is not None else None,
        project=str(ROOT)))


def v0302_env():
    return dict(env(), RUSTUP_TOOLCHAIN=PINNED_RUST)


def temporary_workspace():
    try:
        with tempfile.TemporaryDirectory(prefix='cyx-doctor-') as directory:
            probe = Path(directory) / 'probe'
            probe.write_bytes(b'cyxia')
            if probe.read_bytes() != b'cyxia':
                raise OSError('temporary file readback differs')
            base = probe.parent.parent.resolve()
            return {'ready': True, 'path': str(base), 'free_bytes': shutil.disk_usage(base).free}
    except OSError as error:
        return {'ready': False, 'error': str(error)}


def cache_workspace(path):
    cache = {'path': str(path), 'present': path.is_dir()}
    base = next(parent for parent in (path, *path.parents) if parent.is_dir())
    cache['free_bytes'] = shutil.disk_usage(base).free
    return cache


def inspect_v0302(profile, *, environment=None):
    targets = V0302_TARGETS[profile]
    environment = v0302_env() if environment is None else environment
    probe = partial(run, environment=environment)
    temporary = temporary_workspace()
    facts = {'project': str(ROOT), 'python': sys.version.split()[0], 'temporary': temporary}
    checks = {'temporary': {'ready': temporary['ready']}}
    if profile != 'aarch64-echo-runtime':
        rustup = shutil.which('rustup', path=environment['PATH'])
        # rustup run requires the toolchain to be installed already.
        rust = [rustup, 'run', PINNED_RUST] if rustup else None
        facts.update(
            toolchain=PINNED_RUST,
            rustup=rustup,
            rust=probe([*rust, 'rustc', '--version']) if rust else '',
            cargo=probe([*rust, 'cargo', '--version']) if rust else '',
            targets=probe([rustup, 'target', 'list', '--installed',
                           '--toolchain', PINNED_RUST]).splitlines() if rust else [],
            cargo_home=str(RUST_BIN.parent),
            cargo_registry_cached=(RUST_BIN.parent / 'registry' / 'cache').is_dir(),
        )
        checks['rust'] = {'ready': pinned(facts['rust'], 'rustc ' + PINNED_RUST)}
        checks['cargo'] = {'ready': pinned(facts['cargo'], 'cargo ' + PINNED_RUST)}
        missing = sorted(set(targets).difference(facts['targets']))
        checks['targets'] = {'ready': not missing, 'required': list(targets), 'missing': missing}
        cache = ROOT / 'target'
        if profile == 'x86_64':
            cache /= 'x86-os'
        elif profile != 'aarch64-echo' and environment.get('CARGO_TARGET_DIR'):
            cache = ROOT / Path(environment['CARGO_TARGET_DIR']).expanduser()
        facts['cargo_target'] = cache_workspace(cache)
        if targets:
            try:
                linker = llvm_dir(rustc=(*rust, 'rustc'), probe=probe) / 'rust-lld' if rust else None
            except RuntimeError:
                linker = None
            clang = shutil.which('clang', path=environment['PATH'])
            facts.update(linker=str(linker) if linker else None, clang=clang)
            checks['linker'] = {'ready': linker is not None and linker.is_file()
                                and os.access(linker, os.X_OK)}
            checks['clang'] = {'ready': clang is not None}
    if profile != 'host':
        emulator = 'qemu-system-x86_64' if profile == 'x86_64' else 'qemu-system-aarch64'
        binary = shutil.which(emulator, path=environment['PATH'])
        facts.update(qemu_path=binary, qemu=probe([binary, '--version']) if binary else '')
        checks['qemu'] = {'ready': qemu_pinned(facts['qemu'])}
    if profile in ('aarch64-echo', 'aarch64-echo-runtime'):
        facts['python_ssl'] = ssl.OPENSSL_VERSION
        checks['python_tls'] = {'ready': ssl.HAS_TLSv1_3 and ssl.HAS_ALPN
                                and hasattr(ssl.SSLContext, '_msg_callback')}
    if profile == 'aarch64-echo':
        facts['openssl'] = shutil.which('openssl', path=environment['PATH'])
        checks['openssl'] = {'ready': facts['openssl'] is not None}
    return {**checks, 'ready': all(check['ready'] for check in checks.values()),
            'profile': profile, 'facts': facts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=V0302_TARGETS)
    parser.add_argument('--json', action='store_true', help='emit the JSON environment report')
    args = parser.parse_args()
    result = inspect_v0302(args.profile) if args.profile else inspect()
    print(json.dumps(result, indent=2))
    return int(not result['ready'])


if __name__ == '__main__':
    sys.exit(main())
