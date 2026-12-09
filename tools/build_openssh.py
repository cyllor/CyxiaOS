#!/usr/bin/env python3
"""Prepare OpenSSH 10.6p2 and cross-build static musl candidates.

Uses an existing, receipt-bound CyxiaOS SDK and separately receipt-bound Linux
UAPI headers. Downloads require --fetch. No installation, host-key generation,
service start or guest execution occurs. CROSS_BUILD is not runtime support.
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
import sys
import tarfile
import tempfile
from urllib.parse import urlparse
from urllib.request import urlopen

if __package__:
    from .build_bash import (build_environment as bash_environment, check_sdk,
                            check_inputs_unchanged, fresh_output, run,
                            snapshot_inputs, source_files, verify_input)
    from .build_sysroot import BuildError, digest, inspect_elf, unpack
    from .desktop_ports import unique_object
    from .target_profile import profile_for
else:
    from build_bash import (build_environment as bash_environment, check_sdk,
                           check_inputs_unchanged, fresh_output, run,
                           snapshot_inputs, source_files, verify_input)
    from build_sysroot import BuildError, digest, inspect_elf, unpack
    from desktop_ports import unique_object
    from target_profile import profile_for

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'ports/openssh/sources.lock.json'
PATCH_LOCK = ROOT / 'ports/openssh/patches.lock.json'
RUNTIME_PROFILE = ROOT / 'ports/openssh/runtime-profile.json'
LINUX_SOURCE_LOCK = ROOT / 'ports/cosmic/native-input-sdk-v1/sources.json'
DEFAULT_CACHE = ROOT / 'artifacts/openssh/sources'
PROGRAMS = ('sshd', 'sshd-session', 'sshd-auth', 'ssh-keygen', 'sftp-server')
PRODUCER_FILES = tuple(ROOT / ('tools/' + name) for name in (
    'build_openssh.py', 'build_bash.py', 'build_sysroot.py',
    'desktop_ports.py', 'target_profile.py'))
FEATURES = (
    '--without-zlib', '--without-pam', '--without-kerberos5', '--without-selinux',
    '--without-libedit', '--without-ldns', '--disable-security-key',
    '--disable-pkcs11', '--disable-lastlog', '--disable-utmp', '--disable-utmpx',
    '--disable-wtmp', '--disable-wtmpx', '--without-pie', '--without-rpath',
    '--with-sandbox=seccomp_filter', '--with-privsep-user=sshd',
    '--with-privsep-path=/var/empty', '--with-pid-dir=/run',
)
OPENSSL_FEATURES = (
    'no-shared', 'no-module', 'no-dso', 'no-engine', 'no-async', 'no-threads',
    'no-tests', 'no-apps', 'no-docs', 'no-autoload-config',
    '--with-rand-seed=getrandom',
)


def openssl_features(target):
    selected = profile_for(target)
    # On musl, upstream Arm CPU dispatch probes optional instructions using
    # SIGILL + siglongjmp. CyxiaOS v0.30.3 explicitly lacks siglongjmp frame
    # unwinding; a fifth unsupported feature exhausts its four-frame bound.
    # Use upstream's C implementation for this Arm bring-up profile, keeping
    # real libcrypto and getrandom. Do not invent HWCAP bits or suppress traps.
    return [*OPENSSL_FEATURES, *(['no-asm'] if selected.architecture == 'aarch64' else [])]


def check_crypto_backend(config, target):
    expected = profile_for(target).architecture == 'aarch64'
    if config.get('asm_disabled') is not expected:
        raise BuildError('OpenSSL assembler configuration differs from the target recipe')
    return dict(asm_disabled=expected,
                implementation='upstream-no-asm' if expected else 'upstream-asm-dispatch',
                production_validation='NOT_RUN')


def parse_lock(data):
    try:
        lock = json.loads(data, object_pairs_hook=unique_object)
        if (lock.get('schema_version'), lock.get('name'), lock.get('version'),
                lock.get('classification')) != (1, 'openssh-portable', '10.6p2', 'LINUX_REBUILD'):
            raise BuildError('Unsupported OpenSSH source lock identity')
        expected = (
            ('openssh', '10.6p2', 'https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/', 'LICENCE'),
            ('openssl', '3.5.10', 'https://www.openssl.org/source/', 'LICENSE.txt'),
        )
        packages = lock['packages']
        if len(packages) != len(expected):
            raise BuildError('OpenSSH source lock requires exactly OpenSSH and OpenSSL')
        for entry, (identity, version, origin, license_file) in zip(packages, expected):
            root = identity + '-' + version
            if (entry.get('id') != identity or entry.get('version') != version
                    or entry.get('name') != root + '.tar.gz'
                    or entry.get('url') != origin + root + '.tar.gz'
                    or entry.get('archive_root') != root
                    or entry.get('license_file') != license_file
                    or not re.fullmatch(r'[0-9a-f]{64}', str(entry.get('sha256', '')))
                    or type(entry.get('bytes')) is not int
                    or not 0 < entry['bytes'] <= 64 * 1024 * 1024):
                raise BuildError('Invalid locked OpenSSH dependency input')
        return lock
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise BuildError('Cannot read OpenSSH source lock: ' + str(error)) from error


def load_lock(path=None):
    try:
        return parse_lock(Path(path or LOCK).read_bytes())
    except OSError as error:
        raise BuildError('Cannot read OpenSSH source lock: ' + str(error)) from error


def load_local_patches(path=None, *, data=None):
    try:
        lock = json.loads(data if data is not None else Path(path or PATCH_LOCK).read_bytes(),
                          object_pairs_hook=unique_object)
        if (lock.get('schema_version'), lock.get('id'), lock.get('upstream_version'),
                lock.get('port_patchlevel')) != (1, 'cyxia-openssh-local-v1', '10.6p2', 1):
            raise BuildError('Unsupported OpenSSH local patch identity')
        patches = lock.get('patches', [])
        if [entry.get('name') for entry in patches] != ['0001-ttymodes-include-unistd.patch']:
            raise BuildError('Unexpected OpenSSH local patch set/order')
        for entry in patches:
            if (entry.get('path') != 'ports/openssh/patches/' + entry['name']
                    or not re.fullmatch(r'[0-9a-f]{64}', str(entry.get('sha256', '')))
                    or type(entry.get('bytes')) is not int
                    or not 0 < entry['bytes'] <= 128 * 1024
                    or type(entry.get('strip')) is not int or entry['strip'] != 1):
                raise BuildError('Invalid OpenSSH local patch entry')
            verify_input(entry, ROOT / 'ports/openssh/patches')
        return lock
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise BuildError('Cannot read OpenSSH local patch lock: ' + str(error)) from error


def apply_local_patches(source, local, inputs, output, *, label='local-patch'):
    patch = shutil.which('patch')
    if not patch:
        raise BuildError('Host patch is required to apply the locked OpenSSH patches')
    for index, entry in enumerate(local['patches'], 1):
        private = verify_input(entry, inputs)
        run([patch, '--batch', '--forward', '--fuzz=0', '-p' + str(entry['strip']),
             '-i', str(private.resolve())], output, f'{label}-{index:03}',
            cwd=source, env=build_environment(), timeout=30)


def build_environment():
    env = bash_environment()
    for name in list(env):
        if ('_cv_' in name or name.startswith(('PERL', 'OPENSSL_', 'SSLEAY_', 'OSSL_'))
                or name in ('CROSS_COMPILE', 'CROSS_COMPILE_PREFIX', 'LD_RUN_PATH',
                            'LDFLAGS', 'LDCMD', 'RC', 'RANLIB', 'ARFLAGS')):
            env.pop(name, None)
    return env


def fetch_input(entry, cache):
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    final = cache / entry['name']
    if final.exists() or final.is_symlink():
        return verify_input(entry, cache)
    allowed = {'cdn.openbsd.org'} if entry['id'] == 'openssh' else {
        'openssl.org', 'www.openssl.org', 'openssl-library.org',
        'www.openssl-library.org', 'github.com', 'release-assets.githubusercontent.com',
    }
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=cache, prefix='.fetch-', delete=False) as stream:
            temporary = Path(stream.name)
            with urlopen(entry['url'], timeout=30) as response:
                location = urlparse(response.geturl())
                if location.scheme != 'https' or location.hostname not in allowed:
                    raise BuildError('Unexpected upstream distribution redirect')
                remaining = entry['bytes']
                while remaining:
                    chunk = response.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise BuildError('Truncated source: ' + entry['name'])
                    stream.write(chunk)
                    remaining -= len(chunk)
                if response.read(1):
                    raise BuildError('Source exceeds locked size: ' + entry['name'])
        if digest(temporary) != entry['sha256']:
            raise BuildError('Downloaded source checksum mismatch: ' + entry['name'])
        temporary.replace(final)
        return verify_input(entry, cache)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def prepare_sources(cache, output, *, fetch=False):
    lock_bytes = LOCK.read_bytes()
    lock = parse_lock(lock_bytes)
    patch_lock_bytes = PATCH_LOCK.read_bytes()
    local = load_local_patches(data=patch_lock_bytes)
    producers = snapshot_inputs(PRODUCER_FILES)
    producers[str(LOCK.resolve())] = hashlib.sha256(lock_bytes).hexdigest()
    producers[str(PATCH_LOCK.resolve())] = hashlib.sha256(patch_lock_bytes).hexdigest()
    producers.update({str((ROOT / entry['path']).resolve()): entry['sha256']
                      for entry in local['patches']})
    (output / 'sources.lock.json').write_bytes(lock_bytes)
    (output / 'patches.lock.json').write_bytes(patch_lock_bytes)
    inputs, parent, licenses = (output / name for name in ('inputs', 'source', 'licenses'))
    for path in (inputs, parent, licenses):
        path.mkdir()
    # Execute only verified private patch copies and retain them with the
    # original archives; the upstream source pins remain unchanged.
    for entry in local['patches']:
        shutil.copyfile(ROOT / entry['path'], inputs / entry['name'])
        verify_input(entry, inputs)
    sources = {}
    for entry in lock['packages']:
        cached = fetch_input(entry, cache) if fetch else verify_input(entry, cache)
        shutil.copyfile(cached, inputs / entry['name'])
        private = verify_input(entry, inputs)
        with tempfile.TemporaryDirectory(dir=output, prefix='.archive-') as temporary:
            shutil.copyfile(private, Path(temporary) / 'source.archive')
            source = unpack(dict(archive_root=entry['archive_root'],
                                 license_file=entry['license_file'],
                                 expected_sha256=entry['sha256']),
                            {'directory': temporary}, parent)
        sources[entry['id']] = source
        shutil.copyfile(source / entry['license_file'], licenses / (entry['id'] + '-LICENSE'))
    if not re.search(r'^#define\s+SSH_PORTABLE\s+"p2"\s*$',
                     (sources['openssh'] / 'version.h').read_text(), re.MULTILINE):
        raise BuildError('OpenSSH archive does not identify the selected portable release')
    apply_local_patches(sources['openssh'], local, inputs, output)
    files = {name: source_files(path) for name, path in sources.items()}
    check_inputs_unchanged(producers)
    report = dict(status='PASS', evidence_class='SOURCE_PREPARATION', version='10.6p2',
                  source_lock_sha256=producers[str(LOCK.resolve())], packages=lock['packages'],
                  port_patchlevel=local['port_patchlevel'], local_patches=local['patches'],
                  local_patch_lock_sha256=producers[str(PATCH_LOCK.resolve())],
                  files=files, producer_inputs_sha256=producers,
                  signature_verification=lock['signature_verification'],
                  guest_execution='NOT_RUN')
    (output / 'source-report.json').write_text(json.dumps(report, indent=2) + '\n')
    return sources


def linux_uapi_source():
    data = json.loads(LINUX_SOURCE_LOCK.read_text(), object_pairs_hook=unique_object)
    pinned = data['sources']['linux-6.18.tar.xz']
    return dict(version='6.18', url=pinned['url'], sha256=pinned['sha256'], bytes=pinned['bytes'])


def use_prepared_sources(prepared, output):
    """Reuse a source preparation only after comparing it with pinned archives.

    A rewritten source-report alone cannot bless edited code: expected file
    bytes are independently read from the checksum-verified official tarballs
    and the locked local patches are replayed in a separate temporary tree.
    This supports separate source storage without duplicating large trees.
    """
    prepared = Path(prepared).resolve()
    lock_bytes = LOCK.read_bytes()
    lock = parse_lock(lock_bytes)
    patch_lock_bytes = PATCH_LOCK.read_bytes()
    local = load_local_patches(data=patch_lock_bytes)
    report_path = prepared / 'source-report.json'
    try:
        report_bytes = report_path.read_bytes()
        report = json.loads(report_bytes, object_pairs_hook=unique_object)
        if (report.get('status') != 'PASS' or report.get('evidence_class') != 'SOURCE_PREPARATION'
                or report.get('version') != '10.6p2'
                or report.get('source_lock_sha256') != hashlib.sha256(lock_bytes).hexdigest()
                or report.get('packages') != lock['packages']
                or report.get('port_patchlevel') != local['port_patchlevel']
                or report.get('local_patches') != local['patches']
                or report.get('local_patch_lock_sha256') != hashlib.sha256(patch_lock_bytes).hexdigest()
                or (prepared / 'sources.lock.json').read_bytes() != lock_bytes
                or (prepared / 'patches.lock.json').read_bytes() != patch_lock_bytes):
            raise BuildError('Prepared source identity differs from the current lock')
        sources = {}
        bindings = {str(report_path): hashlib.sha256(report_bytes).hexdigest(),
                    str(prepared / 'sources.lock.json'): hashlib.sha256(lock_bytes).hexdigest(),
                    str(prepared / 'patches.lock.json'): hashlib.sha256(patch_lock_bytes).hexdigest(),
                    str(LOCK.resolve()): hashlib.sha256(lock_bytes).hexdigest(),
                    str(PATCH_LOCK.resolve()): hashlib.sha256(patch_lock_bytes).hexdigest()}
        for entry in local['patches']:
            private = verify_input(entry, prepared / 'inputs')
            bindings[str(private)] = entry['sha256']
            bindings[str((ROOT / entry['path']).resolve())] = entry['sha256']
        for entry in lock['packages']:
            archive = verify_input(entry, prepared / 'inputs')
            bindings[str(archive)] = entry['sha256']
            source = prepared / 'source' / entry['archive_root']
            if entry['id'] == 'openssh':
                with tempfile.TemporaryDirectory(dir=output, prefix='.source-replay-') as temporary:
                    parent = Path(temporary)
                    shutil.copyfile(archive, parent / 'source.archive')
                    expected_source = unpack(dict(archive_root=entry['archive_root'],
                                                  license_file=entry['license_file'],
                                                  expected_sha256=entry['sha256']),
                                             {'directory': temporary}, parent)
                    apply_local_patches(expected_source, local, prepared / 'inputs', output,
                                        label='replay-local-patch')
                    expected = source_files(expected_source)
            else:
                expected = {}
                with tarfile.open(archive) as bundle:
                    for member in bundle.getmembers():
                        if not (member.isfile() or member.islnk() or member.issym()):
                            continue
                        stream = bundle.extractfile(member)
                        if stream is not None:
                            relative = str(Path(member.name).relative_to(entry['archive_root']))
                            expected[relative] = hashlib.file_digest(stream, 'sha256').hexdigest()
            actual = source_files(source)
            if actual != expected or actual != report.get('files', {}).get(entry['id']):
                raise BuildError('Prepared source bytes differ from pinned archive and patches: '
                                 + entry['id'])
            sources[entry['id']] = source
        check_inputs_unchanged(bindings)
        (output / 'source-report.json').write_bytes(report_bytes)
        (output / 'sources.lock.json').write_bytes(lock_bytes)
        (output / 'patches.lock.json').write_bytes(patch_lock_bytes)
        (output / 'licenses').mkdir()
        for entry in lock['packages']:
            shutil.copyfile(sources[entry['id']] / entry['license_file'],
                            output / 'licenses' / (entry['id'] + '-LICENSE'))
        return sources, bindings
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
        raise BuildError('Prepared sources unavailable or invalid: ' + str(error)) from error


def check_linux_headers(root, target):
    root = Path(root).resolve()
    selected = profile_for(target)
    try:
        path = root / 'headers-report.json'
        report = json.loads(path.read_bytes(), object_pairs_hook=unique_object)
        if (report.get('schema_version') != 1
                or report.get('evidence_class') != 'TARGET_UAPI_HEADERS'
                or report.get('architecture') != selected.architecture
                or any(report.get('source', {}).get(key) != value
                       for key, value in linux_uapi_source().items())):
            raise BuildError('Linux UAPI target/source receipt mismatch')
        include = root / 'include'
        if not include.is_dir() or include.is_symlink():
            raise BuildError('Linux UAPI include tree is missing or linked')
        files = {}
        for file in sorted(include.rglob('*')):
            if file.is_symlink() or not (file.is_file() or file.is_dir()):
                raise BuildError('Unsupported Linux UAPI entry: ' + str(file))
            if file.is_file():
                files[str(file.relative_to(include))] = digest(file)
        if files != report.get('files'):
            raise BuildError('Linux UAPI files differ from their source-bound receipt')
        for name in ('linux/audit.h', 'linux/filter.h', 'linux/seccomp.h', 'asm/unistd.h'):
            if name not in files:
                raise BuildError('Linux UAPI sandbox header missing: ' + name)
        return dict(root=str(root), report_sha256=digest(path), source=report['source'],
                    architecture=selected.architecture, files=files)
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise BuildError('Linux UAPI headers unavailable or invalid: ' + str(error)) from error


def configure_options(target, build_triplet, crypto):
    return ['--prefix=/usr', '--bindir=/bin', '--sbindir=/bin', '--libexecdir=/bin',
            '--sysconfdir=/etc/ssh', '--host=' + profile_for(target).c_target,
            '--build=' + build_triplet, '--with-ssl-dir=' + str(crypto), *FEATURES]


def check_configuration(config):
    for name in ('WITH_OPENSSL', 'SANDBOX_SECCOMP_FILTER'):
        if not re.search(r'^#define\s+' + name + r'\s+1\s*$', config, re.MULTILINE):
            raise BuildError('OpenSSH requires real crypto and fail-closed sandbox: ' + name)
    for name in ('SANDBOX_NULL', 'SANDBOX_RLIMIT', 'SKIP_PRIVDROP', 'NO_UID_RESTORATION_TEST'):
        if re.search(r'^#define\s+' + name + r'\b', config, re.MULTILINE):
            raise BuildError('OpenSSH configuration weakened the required isolation: ' + name)


def compiler_headers(cc, output, env):
    # Ask the already validated SDK driver, not an unrelated host compiler.
    # -E keeps the repository driver on its compile-only path.
    resource = run([str(cc), '-E', '-print-resource-dir'], output,
                   'compiler-resource-directory', env=env, timeout=30).read_text().strip()
    root = Path(resource) / 'include'
    if not Path(resource).is_absolute() or not (root / 'stdatomic.h').is_file():
        raise BuildError('SDK compiler resource headers are unavailable')
    for path in root.rglob('*'):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise BuildError('Unsupported compiler resource-header entry: ' + str(path))
    return dict(include=str(root.resolve()), files=source_files(root))


def inventory(target):
    lock = load_lock()
    local = load_local_patches()
    return dict(version=lock['version'], target=profile_for(target).identity(),
                classification='LINUX_REBUILD', evidence_class='BUILD_RECIPE_INVENTORY',
                source_lock_sha256=digest(LOCK), packages=lock['packages'],
                port_patchlevel=local['port_patchlevel'], local_patches=local['patches'],
                local_patch_lock_sha256=digest(PATCH_LOCK),
                programs=list(PROGRAMS), sandbox='seccomp_filter',
                openssl_features=openssl_features(target), configure_features=list(FEATURES),
                cross_build_status='NOT_RUN_BY_INVENTORY', guest_execution='NOT_RUN',
                runtime_support='NOT_VERIFIED', activation='NOT_PERFORMED')


def build_crypto(source, sdk, selected, output, env, jobs):
    directory = output / 'build-crypto'
    directory.mkdir()
    staged = output / 'dependencies/openssl'
    target = {'x86_64': 'linux-x86_64', 'aarch64': 'linux-aarch64'}[selected.architecture]
    perl, make = shutil.which('perl'), shutil.which('make')
    if not perl or not make:
        raise BuildError('Host Perl and make are required by OpenSSL')
    options = [target, '--prefix=' + str(staged), '--openssldir=/etc/ssl',
               '--libdir=lib', *openssl_features(selected)]
    run([perl, str(source / 'Configure'), *options], output, 'openssl-configure',
        cwd=directory, env=env)
    # Read the generated upstream configuration on the host. This does not
    # execute target code or inject a configure result.
    configuration = run([perl, '-I.', '-Mconfigdata', '-MJSON::PP', '-e',
                         'print JSON::PP->new->canonical->encode({asm_disabled => '
                         'exists($configdata::disabled{"asm"}) ? JSON::PP::true : JSON::PP::false});'],
                        output, 'openssl-backend', cwd=directory, env=env, timeout=30)
    backend = check_crypto_backend(json.loads(configuration.read_text()), selected)
    run([make, '-j' + str(jobs), 'build_generated', 'libcrypto.a'], output,
        'openssl-build', cwd=directory, env=env, timeout=1800)
    archive = selected.inspect_archive(directory / 'libcrypto.a')
    (staged / 'lib').mkdir(parents=True)
    shutil.copyfile(directory / 'libcrypto.a', staged / 'lib/libcrypto.a')
    headers = staged / 'include/openssl'
    headers.mkdir(parents=True)
    # The configured headers override upstream .h templates. Nothing is
    # installed into the SDK or the host; both remain unchanged.
    for origin in (source / 'include/openssl', directory / 'include/openssl'):
        for header in sorted(origin.glob('*.h')):
            shutil.copyfile(header, headers / header.name)
    if not (headers / 'configuration.h').is_file() or not (headers / 'opensslv.h').is_file():
        raise BuildError('Configured OpenSSL public headers are missing')
    return staged, dict(version='3.5.10', archive=archive, configure_options=options,
                        backend=backend,
                        configdata_sha256=digest(directory / 'configdata.pm'),
                        staged_files=source_files(staged), crypto_tests='NOT_RUN',
                        guest_execution='NOT_RUN')


def cross_build(sdk, target, cache, output, *, linux_headers, prepared=None, fetch=False, jobs=2):
    selected = profile_for(target)
    sdk = Path(sdk).resolve()
    before = check_sdk(sdk, selected)
    headers_before = check_linux_headers(linux_headers, selected)
    local = load_local_patches()
    producers = snapshot_inputs([*PRODUCER_FILES, LOCK, PATCH_LOCK, LINUX_SOURCE_LOCK,
                                 *(ROOT / entry['path'] for entry in local['patches'])])
    if prepared is None:
        sources = prepare_sources(cache, output, fetch=fetch)
    else:
        sources, bindings = use_prepared_sources(prepared, output)
        if any(producers.get(name, expected) != expected for name, expected in bindings.items()):
            raise BuildError('Prepared source producer inputs changed after build started')
        producers.update(bindings)
    env = build_environment()
    env.update(CC=str(selected.cc(sdk)),
               AR=str(sdk / 'bin' / (selected.c_target + '-ar')),
               RANLIB=str(sdk / 'bin' / (selected.c_target + '-ranlib')),
               CFLAGS='-Os -fno-pie', LDFLAGS='-static',
               CPPFLAGS='-idirafter ' + str(Path(linux_headers).resolve() / 'include'),
               PKG_CONFIG_LIBDIR=str(sdk / 'sysroot/usr/lib/pkgconfig'),
               PKG_CONFIG_PATH='', PKG_CONFIG_SYSROOT_DIR=str(sdk / 'sysroot'))
    builtins = compiler_headers(selected.cc(sdk), output, env)
    env['CPPFLAGS'] = '-isystem ' + builtins['include'] + ' ' + env['CPPFLAGS']
    crypto, dependency = build_crypto(sources['openssl'], sdk, selected, output, env, jobs)
    directory = output / 'build'
    directory.mkdir()
    # Put UAPI after libc headers so no kernel header replaces libc's types.
    # The SDK driver already excludes all host include and library directories.
    source = sources['openssh']
    guess = run(['sh', str(source / 'config.guess')], output, 'build-triplet',
                env=env, timeout=30).read_text().strip()
    if not re.fullmatch(r'[A-Za-z0-9_.+-]+', guess):
        raise BuildError('Invalid build triplet from upstream config.guess')
    options = configure_options(selected, guess, crypto)
    run(['sh', str(source / 'configure'), *options], output, 'openssh-configure',
        cwd=directory, env=env)
    check_configuration((directory / 'config.h').read_text())
    make = shutil.which('make')
    if not make:
        raise BuildError('Host make is required for OpenSSH')
    run([make, '-j' + str(jobs), *PROGRAMS], output, 'openssh-build',
        cwd=directory, env=env, timeout=1800)
    layouts = {name: inspect_elf(directory / name, selected) for name in PROGRAMS}
    if check_sdk(sdk, selected) != before:
        raise BuildError('SDK changed while OpenSSH was being built')
    if check_linux_headers(linux_headers, selected) != headers_before:
        raise BuildError('Linux UAPI headers changed while OpenSSH was being built')
    if source_files(Path(builtins['include'])) != builtins['files']:
        raise BuildError('Compiler resource headers changed during OpenSSH compilation')
    if source_files(crypto) != dependency['staged_files']:
        raise BuildError('OpenSSL dependency changed during OpenSSH compilation')
    source_report = json.loads((output / 'source-report.json').read_text())
    if source_report['source_lock_sha256'] != producers[str(LOCK.resolve())]:
        raise BuildError('Source preparation consumed a different source lock')
    if source_report['local_patch_lock_sha256'] != producers[str(PATCH_LOCK.resolve())]:
        raise BuildError('Source preparation consumed a different local patch lock')
    if prepared is None:
        check_inputs_unchanged(source_report['producer_inputs_sha256'])
    if {name: source_files(path) for name, path in sources.items()} != source_report['files']:
        raise BuildError('Pinned upstream source changed during out-of-tree compilation')
    check_inputs_unchanged(producers)
    staged_files = {}
    (output / 'rootfs/bin').mkdir(parents=True)
    for name in PROGRAMS:
        path = output / 'rootfs/bin' / name
        shutil.copyfile(directory / name, path)
        path.chmod(0o755)
        staged_files[name] = dict(path=str(path.relative_to(output)),
                                  sha256=digest(path), bytes=path.stat().st_size)
    report = dict(schema_version=1, status='PASS', evidence_class='CROSS_BUILD',
                  version='10.6p2', classification='LINUX_REBUILD',
                  target=selected.identity(), sdk=before, linux_headers=headers_before,
                  compiler_headers=builtins,
                  uapi=dict(include=str(Path(linux_headers).resolve() / 'include'),
                            **headers_before),
                  dependency=dependency, producer_inputs_sha256=producers,
                  source_lock_sha256=source_report['source_lock_sha256'],
                  port_patchlevel=source_report['port_patchlevel'],
                  local_patches=source_report['local_patches'],
                  local_patch_lock_sha256=source_report['local_patch_lock_sha256'],
                  source_report_sha256=digest(output / 'source-report.json'),
                  configure_options=options, config_h_sha256=digest(directory / 'config.h'),
                  target_cppflags=env['CPPFLAGS'], layouts=layouts, staged_files=staged_files,
                  recipe_sha256=producers[str(Path(__file__).resolve())],
                  sandbox='seccomp_filter', guest_execution='NOT_RUN',
                  runtime_support='NOT_VERIFIED', activation='NOT_PERFORMED')
    (output / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('inventory', 'prepare', 'build'), nargs='?', default='inventory')
    parser.add_argument('--target', choices=('aarch64', 'x86_64'), default='aarch64')
    parser.add_argument('--cache', type=Path, default=DEFAULT_CACHE)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--sdk', type=Path)
    parser.add_argument('--linux-headers', type=Path)
    parser.add_argument('--prepared', type=Path,
                        help='reuse a verified SOURCE_PREPARATION; archives and every source byte are rechecked')
    parser.add_argument('--fetch', action='store_true')
    parser.add_argument('--jobs', type=int, default=2)
    args = parser.parse_args(argv)
    if args.command == 'inventory':
        if args.fetch:
            parser.error('inventory never fetches sources')
        print(json.dumps(inventory(args.target), indent=2))
        return 0
    if not args.output or not 1 <= args.jobs <= 16:
        parser.error('prepare/build require a fresh --output and --jobs in 1..16')
    if args.command == 'build' and args.linux_headers is None:
        parser.error('build requires --linux-headers with target headers-report.json')
    if args.prepared and (args.command != 'build' or args.fetch):
        parser.error('--prepared is only for build and cannot be combined with --fetch')
    output = None
    try:
        output = fresh_output(args.output)
        if args.command == 'prepare':
            sources = prepare_sources(args.cache.resolve(), output, fetch=args.fetch)
            print(json.dumps(dict(status='PASS', sources={k: str(v) for k, v in sources.items()},
                                  evidence_class='SOURCE_PREPARATION', guest_execution='NOT_RUN')))
        else:
            sdk = (args.sdk or profile_for(args.target).default_output(ROOT)).resolve()
            check_sdk(sdk, args.target)
            with (sdk / '.build.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                print(json.dumps(cross_build(sdk, args.target, args.cache.resolve(), output,
                                             linux_headers=args.linux_headers, fetch=args.fetch,
                                             prepared=args.prepared, jobs=args.jobs), indent=2))
        return 0
    except (BuildError, OSError, ValueError) as error:
        failure = dict(status='BLOCKED' if any(x in str(error) for x in ('SDK', 'UAPI')) else 'FAIL',
                       command=args.command, error=str(error), guest_execution='NOT_RUN',
                       activation='NOT_PERFORMED')
        if output:
            (output / 'failure.json').write_text(json.dumps(failure, indent=2) + '\n')
        print(json.dumps(failure), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
