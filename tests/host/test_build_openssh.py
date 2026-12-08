"""OpenSSH source/SDK isolation tests; these are not guest SSH tests."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import tarfile
import unittest
from unittest.mock import patch

from tools import build_openssh as build


class OpenSSHSourceTests(unittest.TestCase):
    # Deliberately tiny fixture archives exercise real extraction and patching;
    # they never stand in for release archives or guest-execution evidence.
    TTY_FIXTURE = ('/* source fixture */\n' * 50 +
                   '#include <string.h>\n#include <termios.h>\n#include <stdarg.h>\n\n'
                   '#include "packet.h"\n#include "log.h"\n')

    def make_source_cache(self, root, *, tty_source=None):
        cache = root / 'cache'
        cache.mkdir()
        lock = build.load_lock()
        for entry in lock['packages']:
            files = {entry['license_file']: b'original source license'}
            if entry['id'] == 'openssh':
                files.update({'version.h': b'#define SSH_PORTABLE "p2"\n',
                              'ttymodes.c': (self.TTY_FIXTURE if tty_source is None
                                             else tty_source).encode()})
            archive = cache / entry['name']
            with tarfile.open(archive, 'w:gz') as bundle:
                for name, data in files.items():
                    member = tarfile.TarInfo(entry['archive_root'] + '/' + name)
                    member.size = len(data)
                    bundle.addfile(member, io.BytesIO(data))
            entry.update(sha256=build.digest(archive), bytes=archive.stat().st_size)
        lock_path = root / 'sources.lock.json'
        lock_path.write_text(json.dumps(lock))
        return cache, lock_path

    def test_locked_versions_and_official_origins(self):
        lock = build.load_lock()
        self.assertEqual(lock['version'], '10.6p2')
        self.assertEqual([p['version'] for p in lock['packages']], ['10.6p2', '3.5.10'])
        for change in ('version', 'url', 'name', 'duplicate'):
            bad = copy.deepcopy(lock)
            if change == 'version':
                bad['packages'][0]['version'] = '9.9p2'
            elif change == 'url':
                bad['packages'][1]['url'] = 'https://example.invalid/source.tar.gz'
            elif change == 'name':
                bad['packages'][0]['name'] = '../outside.tar.gz'
            else:
                bad['packages'].append(copy.deepcopy(bad['packages'][0]))
            with self.subTest(change=change), self.assertRaises(build.BuildError):
                build.parse_lock(json.dumps(bad))

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaises(build.BuildError):
            build.parse_lock('{"version":"10.6p2","version":"wrong"}')

    def test_wrong_source_hash_and_symlink_rejected_without_fetch(self):
        entry = build.load_lock()['packages'][0]
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            source = cache / entry['name']
            source.write_bytes(b'wrong source')
            with self.assertRaises(build.BuildError):
                build.verify_input(entry, cache)
            source.unlink()
            source.symlink_to('/etc/hosts')
            with self.assertRaises(build.BuildError):
                build.verify_input(entry, cache)

    def test_existing_output_is_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'out'
            out.mkdir()
            (out / 'keep').write_text('unchanged')
            with self.assertRaises(build.BuildError):
                build.fresh_output(out)
            self.assertEqual((out / 'keep').read_text(), 'unchanged')

    def test_local_patch_identity_is_separate_from_upstream_source_pins(self):
        local = build.load_local_patches()
        self.assertEqual(local['port_patchlevel'], 1)
        self.assertEqual(build.load_lock()['packages'][0]['sha256'],
                         '9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b')
        for change in ('hash', 'bytes', 'path', 'strip', 'version', 'missing', 'duplicate'):
            bad = copy.deepcopy(local)
            if change == 'hash':
                bad['patches'][0]['sha256'] = '0' * 64
            elif change == 'bytes':
                bad['patches'][0]['bytes'] += 1
            elif change == 'path':
                bad['patches'][0]['path'] = '../outside.patch'
            elif change == 'strip':
                bad['patches'][0]['strip'] = True
            elif change == 'version':
                bad['upstream_version'] = '10.6p1'
            elif change == 'missing':
                bad['patches'].clear()
            else:
                bad['patches'].append(copy.deepcopy(bad['patches'][0]))
            with self.subTest(change=change), self.assertRaises(build.BuildError):
                build.load_local_patches(data=json.dumps(bad))

    def test_prepare_and_reuse_apply_the_exact_patch_from_verified_private_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache, lock_path = self.make_source_cache(root)
            prepared = build.fresh_output(root / 'prepared')
            with patch.object(build, 'LOCK', lock_path):
                sources = build.prepare_sources(cache, prepared)
                expected = self.TTY_FIXTURE.replace('#include <stdarg.h>\n',
                                                    '#include <stdarg.h>\n#include <unistd.h>\n')
                self.assertEqual((sources['openssh'] / 'ttymodes.c').read_text(), expected)
                report = json.loads((prepared / 'source-report.json').read_text())
                local = build.load_local_patches()
                self.assertEqual(report['local_patches'], local['patches'])
                self.assertEqual(report['local_patch_lock_sha256'], build.digest(build.PATCH_LOCK))
                self.assertEqual(report['port_patchlevel'], 1)
                self.assertEqual(report['files'], {k: build.source_files(v) for k, v in sources.items()})
                for entry in local['patches']:
                    self.assertEqual(build.digest(prepared / 'inputs' / entry['name']), entry['sha256'])
                    self.assertEqual(report['producer_inputs_sha256'][str(build.ROOT / entry['path'])],
                                     entry['sha256'])
                output = build.fresh_output(root / 'reuse')
                reused, bindings = build.use_prepared_sources(prepared, output)
                self.assertEqual(reused, sources)
                self.assertEqual((output / 'source-report.json').read_bytes(),
                                 (prepared / 'source-report.json').read_bytes())
                self.assertEqual((output / 'patches.lock.json').read_bytes(), build.PATCH_LOCK.read_bytes())
                self.assertEqual(bindings[str(prepared / 'inputs' / local['patches'][0]['name'])],
                                 local['patches'][0]['sha256'])
                self.assertEqual((sources['openssl'] / 'LICENSE.txt').read_bytes(), b'original source license')

    def test_prepared_source_report_cannot_bless_modified_upstream_bytes(self):
        for package, name in (('openssh', 'LICENCE'), ('openssl', 'LICENSE.txt'),
                              ('openssh', 'ttymodes.c')):
            with self.subTest(package=package, name=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                cache, lock_path = self.make_source_cache(root)
                prepared = build.fresh_output(root / 'prepared')
                with patch.object(build, 'LOCK', lock_path):
                    sources = build.prepare_sources(cache, prepared)
                    changed = sources[package] / name
                    # Also reject restoring the unpatched source and then
                    # rewriting a report to claim that it is patchlevel 1.
                    changed.write_text(self.TTY_FIXTURE if name == 'ttymodes.c' else 'modified source')
                    report_path = prepared / 'source-report.json'
                    report = json.loads(report_path.read_text())
                    report['files'][package][name] = build.digest(changed)
                    report_path.write_text(json.dumps(report))
                    with self.assertRaisesRegex(build.BuildError, 'pinned archive'):
                        build.use_prepared_sources(prepared, build.fresh_output(root / 'bad'))

    def test_prepared_source_requires_current_patch_identity_and_saved_lock(self):
        for change in ('legacy', 'lock', 'level', 'patches', 'saved_lock'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                cache, lock_path = self.make_source_cache(root)
                prepared = build.fresh_output(root / 'prepared')
                with patch.object(build, 'LOCK', lock_path):
                    build.prepare_sources(cache, prepared)
                    report_path = prepared / 'source-report.json'
                    report = json.loads(report_path.read_text())
                    if change == 'legacy':
                        for field in ('local_patch_lock_sha256', 'local_patches', 'port_patchlevel'):
                            report.pop(field)
                    elif change == 'lock':
                        report['local_patch_lock_sha256'] = '0' * 64
                    elif change == 'level':
                        report['port_patchlevel'] = 0
                    elif change == 'patches':
                        report['local_patches'] = []
                    else:
                        with (prepared / 'patches.lock.json').open('a') as stream:
                            stream.write('\n')
                    report_path.write_text(json.dumps(report))
                    with self.assertRaisesRegex(build.BuildError, 'identity differs'):
                        build.use_prepared_sources(prepared, build.fresh_output(root / 'bad'))

    def test_prepared_private_patch_cannot_be_edited_linked_or_omitted(self):
        for change in ('edit', 'symlink', 'missing'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                cache, lock_path = self.make_source_cache(root)
                prepared = build.fresh_output(root / 'prepared')
                with patch.object(build, 'LOCK', lock_path):
                    build.prepare_sources(cache, prepared)
                    entry = build.load_local_patches()['patches'][0]
                    private = prepared / 'inputs' / entry['name']
                    private.unlink()
                    if change == 'edit':
                        private.write_text('changed patch')
                    elif change == 'symlink':
                        private.symlink_to(build.ROOT / entry['path'])
                    with self.assertRaises(build.BuildError):
                        build.use_prepared_sources(prepared, build.fresh_output(root / 'bad'))

    def test_patch_context_mismatch_cannot_publish_a_preparation_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache, lock_path = self.make_source_cache(root, tty_source='unmatched source context\n')
            output = build.fresh_output(root / 'prepared')
            with patch.object(build, 'LOCK', lock_path):
                with self.assertRaisesRegex(build.BuildError, 'local-patch-001: FAIL'):
                    build.prepare_sources(cache, output)
            self.assertFalse((output / 'source-report.json').exists())

    def test_prepare_freezes_patch_lock_bytes_and_rejects_mid_operation_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache, lock_path = self.make_source_cache(root)
            original = build.PATCH_LOCK.read_bytes()
            live_patch_lock = root / 'patches.lock.json'
            live_patch_lock.write_bytes(original)
            output = build.fresh_output(root / 'prepared')
            apply_patch = build.apply_local_patches

            def apply_and_change(*args, **kwargs):
                apply_patch(*args, **kwargs)
                live_patch_lock.write_bytes(original + b'\n')

            with patch.object(build, 'LOCK', lock_path), \
                 patch.object(build, 'PATCH_LOCK', live_patch_lock), \
                 patch.object(build, 'apply_local_patches', side_effect=apply_and_change):
                with self.assertRaisesRegex(build.BuildError, 'producer input changed'):
                    build.prepare_sources(cache, output)
            self.assertEqual((output / 'patches.lock.json').read_bytes(), original)
            self.assertFalse((output / 'source-report.json').exists())


class OpenSSHBuildTests(unittest.TestCase):
    def test_arm_crypto_avoids_unsupported_siglongjmp_probe_without_weakening_crypto(self):
        arm = build.openssl_features('aarch64')
        x86 = build.openssl_features('x86_64')
        self.assertEqual(arm, [*x86, 'no-asm'])
        self.assertIn('--with-rand-seed=getrandom', arm)
        self.assertNotIn('no-asm', x86)
        self.assertNotIn('no-crypto', arm)
        self.assertTrue(build.check_crypto_backend({'asm_disabled': True}, 'aarch64')['asm_disabled'])
        self.assertFalse(build.check_crypto_backend({'asm_disabled': False}, 'x86_64')['asm_disabled'])
        for target, config in (('aarch64', {'asm_disabled': False}),
                               ('x86_64', {'asm_disabled': True}),
                               ('aarch64', {'asm_disabled': 'true'}),
                               ('aarch64', {})):
            with self.subTest(target=target, config=config), self.assertRaises(build.BuildError):
                build.check_crypto_backend(config, target)

    def test_cross_options_use_registered_triplet_and_all_bin_helpers(self):
        for target in ('aarch64', 'x86_64'):
            options = build.configure_options(target, 'x86_64-pc-linux-gnu', Path('/tmp/crypto'))
            self.assertIn('--host=' + target + '-linux-musl', options)
            for option in ('--bindir=/bin', '--sbindir=/bin', '--libexecdir=/bin',
                           '--with-sandbox=seccomp_filter', '--without-zlib', '--without-pie'):
                self.assertIn(option, options)
            self.assertNotIn('--without-openssl', options)
            self.assertFalse(any('cyxiaos' in item for item in options))
            self.assertFalse(any('ac_cv_' in item for item in options))

    def test_no_sandbox_or_no_crypto_configuration_is_rejected(self):
        valid = '#define WITH_OPENSSL 1\n#define SANDBOX_SECCOMP_FILTER 1\n'
        build.check_configuration(valid)
        for bad in (valid.replace('SANDBOX_SECCOMP_FILTER', 'SANDBOX_NULL'),
                    valid.replace('#define WITH_OPENSSL 1', '#undef WITH_OPENSSL'),
                    valid + '#define NO_UID_RESTORATION_TEST 1\n',
                    valid + '#define SKIP_PRIVDROP 1\n'):
            with self.subTest(config=bad), self.assertRaises(build.BuildError):
                build.check_configuration(bad)

    def test_configure_and_perl_environment_cannot_supply_host_guesses(self):
        bad = {'ac_cv_func_fork_works': 'yes', 'foo_cv_have_seccomp_filter': 'yes',
               'PERL5OPT': '-MUnexpected', 'OPENSSL_CONF': '/outside/config',
               'CFLAGS': '-I/usr/include', 'LIBS': '-L/usr/lib',
               'CONFIG_SITE': '/outside/site', 'BASH_ENV': '/outside/bashrc'}
        with patch.dict(os.environ, bad):
            env = build.build_environment()
        for key in bad.keys() - {'CONFIG_SITE'}:
            self.assertNotIn(key, env)
        self.assertEqual(env['CONFIG_SITE'], '/dev/null')

    def test_missing_sdk_fails_before_any_build_commands(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(build, 'run') as run:
            with self.assertRaises(build.BuildError):
                build.check_sdk(Path(tmp), 'aarch64')
            run.assert_not_called()

    def test_inventory_never_promotes_cross_or_guest_execution(self):
        report = build.inventory('x86_64')
        self.assertEqual(report['guest_execution'], 'NOT_RUN')
        self.assertEqual(report['activation'], 'NOT_PERFORMED')
        self.assertEqual(report['cross_build_status'], 'NOT_RUN_BY_INVENTORY')


class LinuxHeaderTests(unittest.TestCase):
    def make_headers(self, root):
        include = root / 'include'
        names = ('linux/audit.h', 'linux/filter.h', 'linux/seccomp.h', 'asm/unistd.h')
        for name in names:
            file = include / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text('/* target UAPI */\n')
        report = dict(schema_version=1, evidence_class='TARGET_UAPI_HEADERS',
                      architecture='aarch64', source=build.linux_uapi_source(),
                      files={name: build.digest(include / name) for name in names})
        (root / 'headers-report.json').write_text(json.dumps(report))
        return include, report

    def test_headers_bound_to_target_source_and_exact_file_set(self):
        for change in ('foreign', 'pin', 'edit', 'addition', 'symlink'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                include, report = self.make_headers(root)
                build.check_linux_headers(root, 'aarch64')
                if change == 'foreign':
                    report['architecture'] = 'x86_64'
                elif change == 'pin':
                    report['source']['sha256'] = '0' * 64
                elif change == 'edit':
                    (include / 'linux/audit.h').write_text('changed')
                elif change == 'addition':
                    (include / 'outside.h').write_text('new')
                else:
                    (include / 'linux/audit.h').unlink()
                    (include / 'linux/audit.h').symlink_to('/usr/include/linux/audit.h')
                (root / 'headers-report.json').write_text(json.dumps(report))
                with self.assertRaises(build.BuildError):
                    build.check_linux_headers(root, 'aarch64')


if __name__ == '__main__':
    unittest.main()
