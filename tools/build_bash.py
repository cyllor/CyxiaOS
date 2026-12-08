#!/usr/bin/env python3
"""Prepare GNU Bash 5.3.20 and cross-build with an existing CyxiaOS musl SDK.

Inventory is read-only. Sources are downloaded only with --fetch. Every build
uses a new output directory; no system installation or guest activation occurs.
This recipe produces a LINUX_REBUILD candidate, not a native ABI-v3 package.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen

if __package__:
    from .build_sysroot import BuildError, clean_env, digest, inspect_elf, unpack
    from .desktop_ports import unique_object
    from .target_profile import profile_for
else:
    from build_sysroot import BuildError, clean_env, digest, inspect_elf, unpack
    from desktop_ports import unique_object
    from target_profile import profile_for

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'ports/bash/sources.lock.json'
STATUS = ROOT / 'ports/bash/target-status.json'
RUNTIME_PROFILE = ROOT / 'ports/bash/runtime-profile.json'
PATCH_LOCK = ROOT / 'ports/bash/patches.lock.json'
DEFAULT_CACHE = ROOT / 'artifacts/bash/sources'
PRODUCER_FILES = (
    ROOT / 'tools/build_bash.py', ROOT / 'tools/build_sysroot.py',
    ROOT / 'tools/desktop_ports.py', ROOT / 'tools/target_profile.py',
)
RUNTIME_CONTRACT = 'cyxia-devfd-stream-dup-v1'
HEREDOC_CONTRACT = 'cyxia-heredoc-sealed-memfd-v1'
RUNTIME_CACHE = {'bash_cv_dev_fd': 'standard', 'bash_cv_dev_stdin': 'present'}
TARGET_CPPFLAGS = '-DCYXIA_HEREDOC_MEMFD=1'
FEATURES = (
    '--without-bash-malloc', '--enable-job-control', '--disable-readline',
    '--disable-nls', '--disable-net-redirections',
)


def parse_lock(data):
    try:
        lock = json.loads(data, object_pairs_hook=unique_object)
    except (UnicodeError, ValueError) as error:
        raise BuildError('Cannot read Bash source lock: ' + str(error)) from error
    if (lock.get('schema_version'), lock.get('version'), lock.get('patchlevel'),
            lock.get('archive_root')) != (1, '5.3.20', 20, 'bash-5.3'):
        raise BuildError('Unsupported Bash source lock identity')
    expected = ['bash-5.3.tar.gz', 'bash-5.3.tar.gz.sig']
    for number in range(1, 21):
        expected.extend([f'bash53-{number:03}', f'bash53-{number:03}.sig'])
    files = lock.get('files', [])
    if [entry.get('name') for entry in files] != expected:
        raise BuildError('Source lock must contain the archive and all 20 ordered patches/signatures')
    for entry in files:
        prefix = 'https://ftp.gnu.org/gnu/bash/'
        if entry['name'].startswith('bash53-'):
            prefix += 'bash-5.3-patches/'
        if (entry.get('url') != prefix + entry['name']
                or not re.fullmatch(r'[0-9a-f]{64}', str(entry.get('sha256', '')))
                or type(entry.get('bytes')) is not int
                or not 0 < entry['bytes'] <= 16 * 1024 * 1024):
            raise BuildError('Invalid locked input: ' + entry['name'])
    return lock


def load_lock(path=None):
    try:
        return parse_lock(Path(path or LOCK).read_bytes())
    except OSError as error:
        raise BuildError('Cannot read Bash source lock: ' + str(error)) from error


def load_local_patches(path=None, *, data=None):
    try:
        lock = json.loads(data if data is not None else Path(path or PATCH_LOCK).read_bytes(),
                          object_pairs_hook=unique_object)
        if (lock.get('schema_version'), lock.get('id'), lock.get('upstream_version'),
                lock.get('port_patchlevel')) != (1, 'cyxia-bash-local-v1', '5.3.20', 1):
            raise BuildError('Unsupported Bash local patch identity')
        patches = lock.get('patches', [])
        if [entry.get('name') for entry in patches] != ['0001-sealed-memfd-heredocs.patch']:
            raise BuildError('Unexpected Bash local patch set/order')
        for entry in patches:
            if (entry.get('path') != 'ports/bash/patches/' + entry['name']
                    or not re.fullmatch(r'[0-9a-f]{64}', str(entry.get('sha256', '')))
                    or type(entry.get('bytes')) is not int
                    or not 0 < entry['bytes'] <= 128 * 1024 or entry.get('strip') != 1):
                raise BuildError('Invalid Bash local patch entry')
            verify_input(entry, ROOT / 'ports/bash/patches')
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise BuildError('Cannot read Bash local patch lock: ' + str(error)) from error
    return lock


def snapshot_inputs(paths):
    return {str(path.resolve()): digest(path) for path in paths}


def check_inputs_unchanged(before):
    for name, expected in before.items():
        path = Path(name)
        if not path.is_file() or digest(path) != expected:
            raise BuildError('A Bash producer input changed during the operation: ' + name)


def source_files(source):
    return {str(path.relative_to(source)): digest(path)
            for path in sorted(source.rglob('*')) if path.is_file()}


def load_runtime_profile(target, path=None, *, data=None):
    """Bind explicit target requirements, never auto-detect the host /dev tree."""
    selected = profile_for(target)
    try:
        profile = json.loads(data if data is not None else Path(path or RUNTIME_PROFILE).read_bytes(),
                             object_pairs_hook=unique_object)
        if (profile.get('schema_version') != 1
                or profile.get('id') != 'cyxia-bash-script-runtime-v1'
                or profile.get('descriptor_contract') != RUNTIME_CONTRACT
                or profile.get('heredoc_contract') != HEREDOC_CONTRACT
                or profile.get('heredoc_max_bytes') != 8 * 1024 * 1024
                or profile.get('configure_cache') != RUNTIME_CACHE
                or selected.architecture not in profile.get('architectures', [])
                or profile.get('evidence_class') != 'TARGET_REQUIREMENTS_AND_SOURCE_BINDING'
                or profile.get('guest_execution') != 'NOT_RUN'):
            raise BuildError('Unsupported Bash target runtime profile')
        entries = profile.get('source_files', [])
        expected = {
            'crates/posix/src/devfd.rs', 'crates/posix/src/lib.rs',
            'kernel/src/desktop/user/files.rs', 'kernel/src/desktop/user/linux.rs',
            'kernel/src/desktop/user/shared_memory.rs', 'kernel/src/desktop/memory/shared_memory.rs',
            'crates/posix/src/shared_memory.rs',
        }
        if (len(entries) != len(expected)
                or {entry['path'] for entry in entries} != expected):
            raise BuildError('Runtime profile must bind the descriptor contract implementation')
        for entry in entries:
            source = ROOT / entry['path']
            if (not re.fullmatch(r'[0-9a-f]{64}', str(entry.get('sha256', '')))
                    or not source.is_file() or digest(source) != entry['sha256']):
                raise BuildError('Runtime profile source binding changed: ' + entry['path'])
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise BuildError('Cannot validate Bash target runtime profile: ' + str(error)) from error
    return profile


def verify_input(entry, cache):
    path = Path(cache) / entry['name']
    if (path.is_symlink() or not path.is_file()
            or path.stat().st_size != entry['bytes'] or digest(path) != entry['sha256']):
        raise BuildError('Missing or mismatched pinned input: ' + str(path))
    return path


def fetch_input(entry, cache):
    """Retrieve only a locked file, with bounded bytes and atomic publication."""
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    final = cache / entry['name']
    if final.exists() or final.is_symlink():
        return verify_input(entry, cache)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=cache, prefix='.fetch-', delete=False) as stream:
            temporary = Path(stream.name)
            with urlopen(entry['url'], timeout=30) as response:
                if not response.geturl().startswith('https://ftp.gnu.org/gnu/bash/'):
                    raise BuildError('Unexpected GNU distribution redirect')
                remaining = entry['bytes']
                while remaining:
                    chunk = response.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise BuildError('Truncated source: ' + entry['name'])
                    stream.write(chunk)
                    remaining -= len(chunk)
                if response.read(1):
                    raise BuildError('Source exceeds its locked size: ' + entry['name'])
        if digest(temporary) != entry['sha256']:
            raise BuildError('Downloaded source hash mismatch: ' + entry['name'])
        temporary.replace(final)
        return verify_input(entry, cache)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def fresh_output(output):
    output = Path(output)
    if output.is_symlink() or output.exists():
        raise BuildError('Use a new output directory; existing output is preserved: ' + str(output))
    output.mkdir(parents=True)
    (output / 'logs').mkdir()
    return output.resolve()


def build_environment():
    env = clean_env()
    for key in list(env):
        if (key.startswith(('ac_cv_', 'bash_cv_', 'gt_cv_', 'gl_cv_', 'BASH_FUNC_'))
                or key in {'BASH_ENV', 'ENV', 'SHELLOPTS', 'BASHOPTS', 'CDPATH',
                           'LD_PRELOAD', 'LD_LIBRARY_PATH', 'LIBS', 'CONFIG_SHELL',
                           'CONFIG_SITE', 'CC_FOR_BUILD', 'CFLAGS_FOR_BUILD',
                           'CPPFLAGS_FOR_BUILD', 'LDFLAGS_FOR_BUILD', 'LIBS_FOR_BUILD',
                           'CPP', 'MAKE', 'MAKEFILES', 'MFLAGS', 'MAKEOVERRIDES',
                           'GNUMAKEFLAGS'}):
            env.pop(key, None)
    env.update(CONFIG_SITE='/dev/null', LC_ALL='C')
    return env


def run(command, output, label, *, cwd=None, env=None, timeout=600):
    started = time.monotonic()
    log = output / 'logs' / (label + '.log')
    with log.open('wb') as stream:
        process = subprocess.Popen(command, cwd=cwd, env=env, stdout=stream,
                                   stderr=subprocess.STDOUT, start_new_session=True)
        try:
            code = process.wait(timeout=timeout)
            status = 'PASS' if code == 0 else 'FAIL'
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            code = process.wait()
            status = 'TIMEOUT'
    record = dict(argv=[str(x) for x in command], cwd=str(cwd) if cwd else None,
                  exit_code=code, status=status, seconds=time.monotonic() - started,
                  log=str(log.relative_to(output)), log_sha256=digest(log))
    with (output / 'commands.jsonl').open('a') as stream:
        stream.write(json.dumps(record) + '\n')
    if status != 'PASS':
        raise BuildError(f'{label}: {status}, exit {code}; see {log}')
    return log


def prepare_sources(cache, output, *, fetch=False):
    # Keep the exact bytes consumed at the start, even if the live lock changes
    # while downloading. Such changes fail the operation before publication.
    lock_bytes = LOCK.read_bytes()
    lock = parse_lock(lock_bytes)
    lock_digest = hashlib.sha256(lock_bytes).hexdigest()
    patch_lock_bytes = PATCH_LOCK.read_bytes()
    local = load_local_patches(data=patch_lock_bytes)
    patch_lock_digest = hashlib.sha256(patch_lock_bytes).hexdigest()
    producers = snapshot_inputs(PRODUCER_FILES)
    producers[str(LOCK.resolve())] = lock_digest
    producers[str(PATCH_LOCK.resolve())] = patch_lock_digest
    producers.update({str((ROOT / entry['path']).resolve()): entry['sha256']
                      for entry in local['patches']})
    (output / 'sources.lock.json').write_bytes(lock_bytes)
    (output / 'patches.lock.json').write_bytes(patch_lock_bytes)
    # Patches are executed from private, verified copies, never mutable cache
    # paths. This also retains every exact input used to reproduce the source.
    inputs = output / 'inputs'
    inputs.mkdir()
    paths = []
    for entry in lock['files']:
        cached = fetch_input(entry, cache) if fetch else verify_input(entry, cache)
        shutil.copyfile(cached, inputs / entry['name'])
        paths.append(verify_input(entry, inputs))
    for entry in local['patches']:
        shutil.copyfile(ROOT / entry['path'], inputs / entry['name'])
        verify_input(entry, inputs)
    patch = shutil.which('patch')
    if not patch:
        raise BuildError('Host patch is required to apply the locked GNU patches')
    source_parent = output / 'source'
    source_parent.mkdir()
    # Reuse the repository's bounded archive/path/link and license validation.
    with tempfile.TemporaryDirectory(dir=output, prefix='.archive-') as temporary:
        shutil.copyfile(paths[0], Path(temporary) / 'source.archive')
        package = dict(archive_root='bash-5.3', license_file='COPYING',
                       expected_sha256=lock['files'][0]['sha256'])
        source = unpack(package, {'directory': temporary}, source_parent)
    env = build_environment()
    for index, path in enumerate(paths[2::2], 1):
        # Refuse patch drift, reverse patches or fuzzy context matching.
        command = [patch, '--batch', '--forward', '--fuzz=0', '-p0', '-i', str(path.resolve())]
        run(command, output, f'patch-{index:03}', cwd=source, env=env, timeout=30)
    if not re.search(r'^#define\s+PATCHLEVEL\s+20\s*$',
                     (source / 'patchlevel.h').read_text(), re.MULTILINE):
        raise BuildError('Patched source does not report PATCHLEVEL 20')
    for index, entry in enumerate(local['patches'], 1):
        run([patch, '--batch', '--forward', '--fuzz=0', '-p' + str(entry['strip']),
             '-i', str(inputs / entry['name'])], output, f'local-patch-{index:03}',
            cwd=source, env=env, timeout=30)
    licenses = output / 'licenses'
    licenses.mkdir()
    shutil.copyfile(source / 'COPYING', licenses / 'Bash-COPYING')
    # Every extracted source file is tracked; build products go elsewhere.
    files = source_files(source)
    check_inputs_unchanged(producers)
    report = dict(status='PASS', evidence_class='SOURCE_PREPARATION', version='5.3.20',
                  source_lock_sha256=lock_digest, files=files,
                  port_patchlevel=local['port_patchlevel'], local_patches=local['patches'],
                  local_patch_lock_sha256=patch_lock_digest,
                  producer_inputs_sha256=producers,
                  signature_verification=lock['signature_verification'],
                  guest_execution='NOT_RUN')
    (output / 'source-report.json').write_text(json.dumps(report, indent=2) + '\n')
    return source


def check_sdk(sdk, target):
    sdk = Path(sdk).resolve()
    selected = profile_for(target)
    report_path = sdk / 'build-report.json'
    try:
        report = json.loads(report_path.read_text(), object_pairs_hook=unique_object)
        selected.require_report(report)
        lib = sdk / 'sysroot/usr/lib'
        libc = selected.inspect_archive(lib / 'libc.a')
        builtins = selected.inspect_archive(lib / selected.builtins_archive)
        for key, actual in [('libc_sha256', libc['sha256']),
                            ('builtins_sha256', builtins['sha256'])]:
            if report.get(key) != actual:
                raise BuildError('SDK receipt mismatch: ' + key)
        driver = selected.cc(sdk)
        if report.get('driver_sha256') != digest(driver) or not os.access(driver, os.X_OK):
            raise BuildError('SDK compiler driver identity/executable bit mismatch')
        required = [lib / name for name in ('crt1.o', 'crti.o', 'crtn.o')]
        required += [sdk / 'bin' / (selected.c_target + suffix) for suffix in ('-ar', '-ranlib')]
        for path in required:
            if not path.is_file():
                raise BuildError('SDK file missing: ' + str(path))
        headers = sdk / 'sysroot/usr/include'
        if not (headers / 'unistd.h').is_file():
            raise BuildError('SDK target C headers missing')
        # musl's installed header tree consists of ordinary files/directories.
        # Reject links so a changed external tree cannot evade the before/after
        # SDK binding, and include every file (including additions/deletions).
        header_files = []
        if headers.is_symlink():
            raise BuildError('SDK target header directory must not be a symlink')
        for path in sorted(headers.rglob('*')):
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                raise BuildError('Unsupported SDK header entry: ' + str(path))
            if path.is_file():
                header_files.append(path)
    except (OSError, ValueError, KeyError) as error:
        raise BuildError('SDK is unavailable or invalid: ' + str(error)) from error
    bound = [report_path, driver, lib / 'libc.a', lib / selected.builtins_archive,
             *required, *header_files]
    return dict(root=str(sdk), target=selected.c_target,
                files={str(path.relative_to(sdk)): digest(path) for path in bound},
                libc=libc, builtins=builtins)


def configure_options(target, build_triplet):
    return ['--prefix=/usr', '--bindir=/bin', '--host=' + profile_for(target).c_target,
            '--build=' + build_triplet, '--enable-static-link', *FEATURES]


def check_configuration(config):
    if not re.search(r'^#define\s+JOB_CONTROL\s+1\s*$', config, re.MULTILINE):
        raise BuildError('Bash configured without required job tracking; do not drop PIPESTATUS/pipefail')


def check_runtime_configuration(config):
    for name, value in (('HAVE_DEV_FD', '1'), ('HAVE_DEV_STDIN', '1'),
                        ('DEV_FD_PREFIX', '"/dev/fd/"'), ('PROCESS_SUBSTITUTION', '1'),
                        ('HAVE_MEMFD_CREATE', '1'), ('HAVE_SYS_MMAN_H', '1')):
        if not re.search(r'^#define\s+' + name + r'\s+' + re.escape(value) + r'\s*$',
                         config, re.MULTILINE):
            raise BuildError('Bash configuration does not match target runtime requirement: ' + name)


def link_interface_probe(cc, selected, output, env):
    # Bash 5.3 has no HAVE_WORKING_FORK configure macro. Compile/link the real
    # interfaces instead; libc symbol presence never proves guest semantics.
    source = output / 'process-interface.c'
    source.write_text('''#define _POSIX_C_SOURCE 200809L
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    pid_t pid = fork();
    if (pid < 0) return 2;
    if (pid == 0) {
        char *const argv[] = {"bash", "--version", 0};
        char *const envp[] = {0};
        execve("/bin/bash", argv, envp);
        _exit(127);
    }
    int status = 0;
    return waitpid(pid, &status, 0) == pid ? 0 : 3;
}
''')
    binary = output / 'process-interface.elf'
    run([str(cc), '-std=c11', '-O0', '-Wall', '-Wextra', '-Werror',
         str(source), '-o', str(binary)], output, 'process-interface-link', env=env)
    return dict(status='PASS', evidence_class='COMPILE_LINK_ONLY',
                source_sha256=digest(source), layout=inspect_elf(binary, selected),
                guest_execution='NOT_RUN')


def inventory(target):
    result = json.loads(STATUS.read_text(), object_pairs_hook=unique_object)
    local = load_local_patches()
    mismatches = [entry['path'] for entry in result['source_files']
                  if not (ROOT / entry['path']).is_file()
                  or digest(ROOT / entry['path']) != entry['sha256']]
    result['reviewed_source_matches'] = not mismatches
    result['changed_source_files'] = mismatches
    if mismatches:
        result['support_status'] = 'UNKNOWN'
    # This read-only source inventory cannot grant runtime support, even if a
    # status file is edited to contain a successful guest label.
    if result.get('support_status') not in ('BLOCKED', 'UNKNOWN'):
        result['support_status'] = 'UNKNOWN'
    result.update(guest_execution='NOT_RUN', evidence_class='SOURCE_REVIEW',
                  target=profile_for(target).identity(), source_lock_sha256=digest(LOCK),
                  version=load_lock()['version'], configure_features=list(FEATURES),
                  port_patchlevel=local['port_patchlevel'], local_patches=local['patches'],
                  local_patch_lock_sha256=digest(PATCH_LOCK), target_cppflags=TARGET_CPPFLAGS,
                  cross_build_status='NOT_RUN_BY_INVENTORY',
                  sdk_default=str(profile_for(target).default_output(ROOT)))
    return result


def cross_build(sdk, target, cache, output, *, fetch=False, jobs=2):
    selected = profile_for(target)
    sdk = Path(sdk).resolve()
    # Validation precedes execution of both upstream code and the target driver.
    before = check_sdk(sdk, selected)
    runtime_bytes = RUNTIME_PROFILE.read_bytes()
    runtime = load_runtime_profile(selected, data=runtime_bytes)
    probe = ROOT / 'user/ported/bash_probe.c'
    producers = snapshot_inputs([*PRODUCER_FILES, LOCK, PATCH_LOCK, STATUS, RUNTIME_PROFILE, probe,
                                 *(ROOT / entry['path'] for entry in runtime['source_files'])])
    producers[str(RUNTIME_PROFILE.resolve())] = hashlib.sha256(runtime_bytes).hexdigest()
    for entry in runtime['source_files']:
        producers[str((ROOT / entry['path']).resolve())] = entry['sha256']
    (output / 'runtime-profile.json').write_bytes(runtime_bytes)
    make, host_cc = shutil.which('make'), shutil.which('cc')
    if not make or not host_cc:
        raise BuildError('Host make and C compiler are required for Bash build generators')
    source = prepare_sources(cache, output, fetch=fetch)
    directory = output / 'build'
    directory.mkdir()
    env = build_environment()
    env.update(CC=str(selected.cc(sdk)),
               AR=str(sdk / 'bin' / (selected.c_target + '-ar')),
               RANLIB=str(sdk / 'bin' / (selected.c_target + '-ranlib')),
               CC_FOR_BUILD=host_cc, CFLAGS='-Os -fno-pie', CFLAGS_FOR_BUILD='-O2',
               CPPFLAGS=TARGET_CPPFLAGS,
               CPPFLAGS_FOR_BUILD='', LDFLAGS_FOR_BUILD='', LIBS_FOR_BUILD='',
               PKG_CONFIG_LIBDIR=str(sdk / 'sysroot/usr/lib/pkgconfig'),
               PKG_CONFIG_PATH='', PKG_CONFIG_SYSROOT_DIR=str(sdk / 'sysroot'))
    env.update(runtime['configure_cache'])
    guess = run(['sh', str(source / 'support/config.guess')], output, 'build-triplet',
                env=env, timeout=30).read_text().strip()
    if not re.fullmatch(r'[A-Za-z0-9_.+-]+', guess):
        raise BuildError('Invalid build triplet from upstream config.guess')
    run(['sh', str(source / 'configure'), *configure_options(target, guess)], output,
        'configure', cwd=directory, env=env)
    config = (directory / 'config.h').read_text()
    check_configuration(config)
    check_runtime_configuration(config)
    interface = link_interface_probe(selected.cc(sdk), selected, output, env)
    run([make, '-j' + str(jobs), 'bash'], output, 'make', cwd=directory, env=env, timeout=1800)
    run([str(selected.cc(sdk)), '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
         str(probe), '-o', str(output / 'bash-probe.elf')], output,
        'probe-compile', env=env)
    # Use the same static ET_EXEC/ISA/W^X/load-window checks as existing ports.
    layouts = {name: inspect_elf(path, selected) for name, path in
               [('bash', directory / 'bash'), ('probe', output / 'bash-probe.elf')]}
    if check_sdk(sdk, selected) != before:
        raise BuildError('SDK changed while Bash was being built')
    source_report = json.loads((output / 'source-report.json').read_text())
    if source_report['source_lock_sha256'] != producers[str(LOCK.resolve())]:
        raise BuildError('Bash source preparation consumed a different source lock')
    if source_report['local_patch_lock_sha256'] != producers[str(PATCH_LOCK.resolve())]:
        raise BuildError('Bash source preparation consumed a different local patch lock')
    check_inputs_unchanged(source_report['producer_inputs_sha256'])
    if source_files(source) != source_report['files']:
        raise BuildError('Upstream source changed during out-of-tree compilation')
    check_inputs_unchanged(producers)
    staged = output / 'rootfs/bin/bash'
    staged.parent.mkdir(parents=True)
    shutil.copyfile(directory / 'bash', staged)
    staged.chmod(0o755)
    report = dict(status='PASS', evidence_class='CROSS_BUILD', version='5.3.20',
                  classification='LINUX_REBUILD', target=selected.identity(), sdk=before,
                  target_runtime_requirements=runtime, producer_inputs_sha256=producers,
                  source_lock_sha256=source_report['source_lock_sha256'],
                  port_patchlevel=source_report['port_patchlevel'],
                  local_patches=source_report['local_patches'],
                  local_patch_lock_sha256=source_report['local_patch_lock_sha256'],
                  source_report_sha256=digest(output / 'source-report.json'),
                  process_interface=interface,
                  layouts=layouts, staged_file=str(staged), staged_sha256=digest(staged),
                  configure_options=configure_options(target, guess),
                  target_cppflags=TARGET_CPPFLAGS,
                  config_h_sha256=digest(directory / 'config.h'),
                  recipe_sha256=producers[str(Path(__file__).resolve())],
                  probe_source_sha256=producers[str(probe.resolve())],
                  guest_execution='NOT_RUN', runtime_support=inventory(target)['support_status'],
                  activation='NOT_PERFORMED')
    (output / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('inventory', 'prepare', 'build'), nargs='?', default='inventory')
    parser.add_argument('--target', choices=('aarch64', 'x86_64'), default='aarch64')
    parser.add_argument('--cache', type=Path, default=DEFAULT_CACHE)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--sdk', type=Path)
    parser.add_argument('--fetch', action='store_true')
    parser.add_argument('--jobs', type=int, default=2)
    args = parser.parse_args(argv)
    if args.command == 'inventory':
        if args.fetch:
            parser.error('inventory never fetches sources')
        print(json.dumps(inventory(args.target), indent=2))
        return 0
    if not args.output or not 1 <= args.jobs <= 16:
        parser.error('prepare/build require a new --output directory and --jobs in 1..16')
    output = None
    try:
        # No recursive deletes or reuse of stale outputs. Caller chooses a new run.
        output = fresh_output(args.output)
        if args.command == 'prepare':
            source = prepare_sources(args.cache.resolve(), output, fetch=args.fetch)
            print(json.dumps(dict(status='PASS', source=str(source), guest_execution='NOT_RUN')))
        else:
            sdk = (args.sdk or profile_for(args.target).default_output(ROOT)).resolve()
            # The SDK builder and port builders share this advisory lock.
            check_sdk(sdk, args.target)
            with (sdk / '.build.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                print(json.dumps(cross_build(sdk, args.target, args.cache.resolve(), output,
                                             fetch=args.fetch, jobs=args.jobs), indent=2))
        return 0
    except (BuildError, OSError, ValueError) as error:
        failure = dict(status='BLOCKED' if 'SDK' in str(error) else 'FAIL',
                       command=args.command, error=str(error), guest_execution='NOT_RUN')
        if output:
            (output / 'failure.json').write_text(json.dumps(failure, indent=2) + '\n')
        print(json.dumps(failure), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
