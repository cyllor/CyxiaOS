"""Bash port input isolation and target identity tests (host tooling only)."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import build_bash as build
from tests.host.sdk_fixtures import object_archive


class SourceIdentityTests(unittest.TestCase):
    def test_lock_requires_all_twenty_ordered_patches_and_signature_inputs(self):
        lock = build.load_lock()
        self.assertEqual(len(lock['files']), 42)
        for edit in ('missing', 'reordered', 'duplicate', 'remote'):
            candidate = copy.deepcopy(lock)
            if edit == 'missing':
                candidate['files'].pop()
            elif edit == 'reordered':
                candidate['files'][2], candidate['files'][4] = candidate['files'][4], candidate['files'][2]
            elif edit == 'duplicate':
                candidate['files'][2]['name'] = candidate['files'][0]['name']
            else:
                candidate['files'][0]['url'] = 'https://example.invalid/bash.tar.gz'
            with self.subTest(edit=edit), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / 'lock.json'
                path.write_text(json.dumps(candidate))
                with self.assertRaises(build.BuildError):
                    build.load_lock(path)

    def test_wrong_source_bytes_and_symlinks_are_rejected_offline(self):
        entry = build.load_lock()['files'][2]
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            target = cache / entry['name']
            target.write_bytes(b'bad patch')
            with self.assertRaises(build.BuildError):
                build.verify_input(entry, cache)
            target.unlink()
            elsewhere = cache / 'elsewhere'
            elsewhere.write_bytes(b'bad patch')
            target.symlink_to(elsewhere)
            with self.assertRaises(build.BuildError):
                build.verify_input(entry, cache)

    def test_local_patches_have_a_separate_exact_identity(self):
        lock = build.load_local_patches()
        self.assertEqual(len(build.load_lock()['files']), 42)
        self.assertEqual(lock['port_patchlevel'], 1)
        for change in ('hash', 'escape', 'version'):
            candidate = copy.deepcopy(lock)
            if change == 'hash':
                candidate['patches'][0]['sha256'] = '0' * 64
            elif change == 'escape':
                candidate['patches'][0]['path'] = '../../external.patch'
            else:
                candidate['upstream_version'] = '5.3.19'
            with self.subTest(change=change), self.assertRaises(build.BuildError):
                build.load_local_patches(data=json.dumps(candidate))

    def test_prepare_does_not_overwrite_existing_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'output'
            out.mkdir()
            marker = out / 'keep.txt'
            marker.write_text('user data')
            with self.assertRaises(build.BuildError):
                build.fresh_output(out)
            self.assertEqual(marker.read_text(), 'user data')

    def test_prepare_freezes_lock_bytes_and_refuses_mid_operation_input_changes(self):
        original = build.LOCK.read_bytes()
        lock = build.parse_lock(original)
        for changed in ('lock', 'recipe'):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                live_lock = root / 'sources.lock.json'
                live_lock.write_bytes(original)
                recipe = root / 'recipe.py'
                recipe.write_text('# original\n')
                cache = root / 'cache'
                cache.mkdir()
                for entry in lock['files']:
                    (cache / entry['name']).write_bytes(b'fixture input')
                output = build.fresh_output(root / 'out')

                def fetch(entry, directory):
                    if changed == 'lock':
                        live_lock.write_bytes(original + b'\n')
                    else:
                        recipe.write_text('# changed\n')
                    return directory / entry['name']

                def unpack(package, record, parent):
                    source = parent / package['archive_root']
                    source.mkdir()
                    (source / 'COPYING').write_text('fixture license')
                    (source / 'patchlevel.h').write_text('#define PATCHLEVEL 20\n')
                    return source

                with patch.object(build, 'LOCK', live_lock), \
                     patch.object(build, 'PRODUCER_FILES', (recipe,)), \
                     patch.object(build, 'fetch_input', side_effect=fetch), \
                     patch.object(build, 'verify_input', side_effect=lambda e, p: p / e['name']), \
                     patch.object(build, 'unpack', side_effect=unpack), \
                     patch.object(build, 'run'), \
                     patch.object(build.shutil, 'which', return_value='/usr/bin/patch'):
                    with self.assertRaisesRegex(build.BuildError, 'producer input changed'):
                        build.prepare_sources(cache, output, fetch=True)
                self.assertEqual((output / 'sources.lock.json').read_bytes(), original)
                self.assertFalse((output / 'source-report.json').exists())


class TargetContractTests(unittest.TestCase):
    def make_sdk(self, root):
        lib = root / 'sysroot/usr/lib'
        lib.mkdir(parents=True)
        for name in ('libc.a', 'libclang_rt.builtins-aarch64.a'):
            (lib / name).write_bytes(object_archive([183]))
        for name in ('crt1.o', 'crti.o', 'crtn.o'):
            (lib / name).write_bytes(b'fixture CRT')
        binary = root / 'bin'
        binary.mkdir()
        for name in ('cc', 'ar', 'ranlib'):
            driver = binary / ('aarch64-linux-musl-' + name)
            driver.write_text('#!/bin/sh\nexit 99\n')
            driver.chmod(0o755)
        headers = root / 'sysroot/usr/include'
        (headers / 'bits').mkdir(parents=True)
        (headers / 'unistd.h').write_text('/* unistd fixture */\n')
        (headers / 'bits/alltypes.h').write_text('/* type fixture */\n')
        report = {'target': 'aarch64-linux-musl',
                  'libc_sha256': build.digest(lib / 'libc.a'),
                  'builtins_sha256': build.digest(lib / 'libclang_rt.builtins-aarch64.a'),
                  'driver_sha256': build.digest(binary / 'aarch64-linux-musl-cc')}
        (root / 'build-report.json').write_text(json.dumps(report))
        return headers

    def test_missing_sdk_is_reported_before_any_compiler_execution(self):
        with tempfile.TemporaryDirectory() as tmp, patch('subprocess.run') as run:
            with self.assertRaisesRegex(build.BuildError, 'SDK'):
                build.check_sdk(Path(tmp), 'aarch64')
            run.assert_not_called()

    def test_foreign_isa_and_changed_libc_receipt_rejected(self):
        for machine, expected_digest in ((62, None), (183, '0' * 64)):
            with self.subTest(machine=machine), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                lib = root / 'sysroot/usr/lib'
                lib.mkdir(parents=True)
                for name in ('libc.a', 'libclang_rt.builtins-aarch64.a'):
                    (lib / name).write_bytes(object_archive([machine]))
                report = {'target': 'aarch64-linux-musl',
                          'libc_sha256': expected_digest or build.digest(lib / 'libc.a')}
                (root / 'build-report.json').write_text(json.dumps(report))
                with self.assertRaises(build.BuildError):
                    build.check_sdk(root, 'aarch64')

    def test_sdk_receipt_binds_header_content_additions_and_deletions(self):
        for change in ('edit', 'add', 'delete'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                headers = self.make_sdk(root)
                before = build.check_sdk(root, 'aarch64')
                if change == 'edit':
                    (headers / 'bits/alltypes.h').write_text('/* changed ABI */\n')
                elif change == 'add':
                    (headers / 'extra.h').write_text('/* newly included */\n')
                else:
                    (headers / 'bits/alltypes.h').unlink()
                self.assertNotEqual(build.check_sdk(root, 'aarch64'), before)

    def test_sdk_headers_cannot_escape_to_host_via_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            headers = self.make_sdk(root)
            (headers / 'extra.h').symlink_to('/usr/include/stdio.h')
            with self.assertRaisesRegex(build.BuildError, 'header entry'):
                build.check_sdk(root, 'aarch64')

    def test_configure_preserves_job_tracking_and_does_not_invent_cyxia_triple(self):
        options = build.configure_options('aarch64', 'x86_64-pc-linux-gnu')
        self.assertIn('--host=aarch64-linux-musl', options)
        self.assertIn('--enable-job-control', options)
        self.assertIn('--disable-readline', options)
        self.assertNotIn('--enable-minimal-config', options)
        self.assertNotIn('--disable-job-control', options)
        self.assertNotIn('--disable-process-substitution', options)

    def test_real_bash_configuration_does_not_require_nonexistent_fork_macro(self):
        # Bash 5.3 config.h.in has JOB_CONTROL, but no HAVE_WORKING_FORK.
        build.check_configuration('/* Bash 5.3 configuration */\n#define JOB_CONTROL 1\n')
        with self.assertRaises(build.BuildError):
            build.check_configuration('/* #undef JOB_CONTROL */\n')

    def test_cross_environment_drops_runtime_guesses_and_host_startup_hooks(self):
        poisoned = {'bash_cv_job_control_missing': 'present', 'ac_cv_func_fork_works': 'yes',
                    'BASH_ENV': '/tmp/poison', 'ENV': '/tmp/poison', 'CONFIG_SITE': '/tmp/poison',
                    'CPATH': '/usr/include', 'LD_PRELOAD': '/tmp/poison.so', 'MAKEFLAGS': '-e',
                    'BASH_FUNC_poison%%': '() { false; }',
                    'CPP': 'cc -E -I/usr/include', 'MAKEFILES': '/tmp/poison.mk',
                    'MFLAGS': '-e', 'MAKEOVERRIDES': 'CC=host-cc',
                    'GNUMAKEFLAGS': '-e', 'MAKE': '/tmp/poison-make',
                    'bash_cv_dev_fd': 'absent', 'bash_cv_dev_stdin': 'absent'}
        with patch.dict(os.environ, poisoned):
            env = build.build_environment()
        for key in poisoned:
            if key == 'CONFIG_SITE':
                self.assertEqual(env[key], '/dev/null')
            else:
                self.assertNotIn(key, env)

    def test_actual_configuration_must_match_the_descriptor_runtime_profile(self):
        config = ('#define HAVE_DEV_FD 1\n#define HAVE_DEV_STDIN 1\n'
                  '#define DEV_FD_PREFIX "/dev/fd/"\n#define PROCESS_SUBSTITUTION 1\n'
                  '#define HAVE_MEMFD_CREATE 1\n#define HAVE_SYS_MMAN_H 1\n')
        build.check_runtime_configuration(config)
        for old, new in (('/dev/fd/', '/proc/self/fd/'),
                         ('#define HAVE_DEV_FD 1', '/* #undef HAVE_DEV_FD */'),
                         ('#define PROCESS_SUBSTITUTION 1', '/* disabled */')):
            with self.subTest(change=old), self.assertRaisesRegex(build.BuildError, 'runtime requirement'):
                build.check_runtime_configuration(config.replace(old, new))

    def test_inventory_never_promotes_source_review_to_guest_pass(self):
        report = build.inventory('aarch64')
        self.assertEqual(report['guest_execution'], 'NOT_RUN')
        self.assertIn(report['support_status'], ('BLOCKED', 'UNKNOWN'))
        self.assertEqual(report['evidence_class'], 'SOURCE_REVIEW')
        self.assertTrue(report['blockers'])

    def test_inventory_downgrades_stale_or_promoted_source_review(self):
        reviewed = json.loads(build.STATUS.read_text())
        reviewed.update(support_status='PASS', guest_execution='PASS')
        reviewed['source_files'][0]['sha256'] = '0' * 64
        with tempfile.TemporaryDirectory() as tmp:
            status = Path(tmp) / 'status.json'
            status.write_text(json.dumps(reviewed))
            with patch.object(build, 'STATUS', status):
                report = build.inventory('aarch64')
        self.assertEqual(report['support_status'], 'UNKNOWN')
        self.assertEqual(report['guest_execution'], 'NOT_RUN')
        self.assertFalse(report['reviewed_source_matches'])

    def test_runtime_profile_uses_bound_target_requirements_and_rejects_drift(self):
        paths = ('crates/posix/src/devfd.rs', 'crates/posix/src/lib.rs',
                 'kernel/src/desktop/user/files.rs', 'kernel/src/desktop/user/linux.rs',
                 'kernel/src/desktop/user/shared_memory.rs', 'kernel/src/desktop/memory/shared_memory.rs',
                 'crates/posix/src/shared_memory.rs')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in paths:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('// source fixture\n')
            profile = dict(schema_version=1, id='cyxia-bash-script-runtime-v1',
                           descriptor_contract=build.RUNTIME_CONTRACT,
                           heredoc_contract=build.HEREDOC_CONTRACT,
                           heredoc_max_bytes=8 * 1024 * 1024,
                           architectures=['x86_64', 'aarch64'],
                           configure_cache=dict(build.RUNTIME_CACHE),
                           evidence_class='TARGET_REQUIREMENTS_AND_SOURCE_BINDING',
                           guest_execution='NOT_RUN',
                           source_files=[dict(path=name, sha256=build.digest(root / name))
                                         for name in paths])
            manifest = root / 'runtime-profile.json'
            manifest.write_text(json.dumps(profile))
            with patch.object(build, 'ROOT', root):
                actual = build.load_runtime_profile('aarch64', manifest)
                self.assertEqual(actual['configure_cache'],
                                 {'bash_cv_dev_fd': 'standard', 'bash_cv_dev_stdin': 'present'})
                self.assertEqual(actual['guest_execution'], 'NOT_RUN')
                (root / paths[0]).write_text('// changed descriptor semantics\n')
                with self.assertRaisesRegex(build.BuildError, 'source binding changed'):
                    build.load_runtime_profile('aarch64', manifest)
                (root / paths[0]).write_text('// source fixture\n')
                profile['configure_cache']['bash_cv_dev_fd'] = 'absent'
                manifest.write_text(json.dumps(profile))
                with self.assertRaisesRegex(build.BuildError, 'runtime profile'):
                    build.load_runtime_profile('aarch64', manifest)


if __name__ == '__main__':
    unittest.main()
