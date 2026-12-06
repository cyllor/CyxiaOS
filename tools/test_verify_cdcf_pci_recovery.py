import unittest

from verify_cdcf_pci_recovery import require_pinned_qemu_version, verify_block_stats


class BlockStatsTests(unittest.TestCase):
    def setUp(self):
        self.before = dict(rd_operations=3, wr_operations=0, wr_bytes=0,
                           flush_operations=0, failed_flush_operations=0,
                           failed_wr_operations=0, failed_rd_operations=0)
        self.verified = dict(self.before, rd_operations=6, wr_operations=1,
                             wr_bytes=512, failed_flush_operations=1)

    def test_single_failed_payload_barrier_with_read_only_verification(self):
        verify_block_stats(self.before, self.verified, dict(self.verified), 440, 310)

    def test_replayed_flush_missing_error_extra_write_and_missing_reads_rejected(self):
        for change in [dict(flush_operations=1), dict(failed_flush_operations=0),
                       dict(wr_operations=2), dict(wr_bytes=1024), dict(rd_operations=5),
                       dict(failed_rd_operations=1), dict(failed_wr_operations=1)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                mutated = dict(self.verified, **change)
                verify_block_stats(self.before, mutated, mutated, 440, 310)

    def test_read_only_operator_checkpoint_cannot_publish_io(self):
        with self.assertRaises(ValueError):
            verify_block_stats(self.before, self.verified,
                               dict(self.verified, failed_flush_operations=2), 440, 310)


class QemuVersionTests(unittest.TestCase):
    def test_exact_pinned_release_banner(self):
        for banner in (
            'QEMU emulator version 10.2.2',
            'QEMU emulator version 10.2.2 (v10.2.2)\nCopyright (c) 2003-2026',
            'QEMU emulator version 10.2.2 (v10.2.2)\r\nCopyright',
        ):
            with self.subTest(banner=banner):
                require_pinned_qemu_version(banner)

    def test_reject_other_versions_and_malformed_banners(self):
        for banner in (
            'QEMU emulator version 10.2.20',
            'QEMU emulator version 10.2.3 (v10.2.3)',
            'QEMU emulator version 10.2.2 (v10.2.3)',
            'QEMU emulator version 10.2.2-rc0',
            'QEMU emulator version 10.2.2 (v10.2.2-dirty)',
            'other program 10.2.2',
            'QEMU emulator version 9.0.0\nQEMU emulator version 10.2.2',
            '',
            '\nQEMU emulator version 10.2.2',
            'QEMU emulator version 10.2.2 (v10.2.2) extra',
            'QEMU emulator version 10.2.2 (v10.2.2-1-gabcdef)',
            'QEMU emulator version 10.2.2 (v10.2.2)\x00',
        ):
            with self.subTest(banner=banner), self.assertRaises(ValueError):
                require_pinned_qemu_version(banner)


class SeedCustodyTests(unittest.TestCase):
    def exercise(self, mode, *, exit_unknown=False, summary_failure=False):
        from contextlib import contextmanager, nullcontext
        import hashlib
        import json
        from pathlib import Path
        import tempfile
        from unittest.mock import Mock, patch
        import verify_cdcf_pci_recovery as pci

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build, output = root / 'build', root / 'output'
            build.mkdir()
            output.mkdir()
            for filename in ('build-manifest.json', 'kernel.elf'):
                (build / filename).write_bytes(filename.encode())
            console, qmp = Mock(), object()
            seed_bytes = bytes(512) + b'partial-payload'
            failure = ValueError('checkpoint did not complete')
            disconnected = OSError('QMP disconnected')
            later_failure = ValueError('snapshot failure')
            before = dict.fromkeys(pci.COUNTERS, 0)
            after = dict(before, wr_operations=1, wr_bytes=512)
            successful_receipt = mode in ('success', 'success_missing_stats')
            if successful_receipt:
                after = dict(after, flush_operations=2)

            @contextmanager
            def guest(*args, **kwargs):
                try:
                    yield console, qmp
                finally:
                    if 'exit_observation' in kwargs and not exit_unknown:
                        kwargs['exit_observation'].update(status='OBSERVED', returncode=0)

            def create_seed(path):
                path.write_bytes(seed_bytes)
                return path

            def require(value, message):
                if not value:
                    raise ValueError(message)

            checkpoint = Mock(return_value=dict(generation=1, flushes=2, reused=False)) if successful_receipt else Mock(side_effect=failure)
            def observe(_qmp):
                if checkpoint.call_count == 0:
                    return before
                if mode.endswith('missing_stats'):
                    raise disconnected
                return after

            def write_json(path, obj):
                if summary_failure and path.name == 'summary.json':
                    raise OSError('summary failed')
                path.write_text(json.dumps(obj))

            expected = (disconnected if mode == 'success_missing_stats' else later_failure
                        if mode == 'success' else failure)
            with patch.multiple(pci, native_lease=lambda *_: nullcontext(),
                                idle_native_host=lambda: None, create_disk=create_seed,
                                guest=guest, stats=Mock(side_effect=observe),
                                snapshot=Mock(side_effect=later_failure)), \
                    patch.object(pci.os_smoke, 'storage_checkpoint', checkpoint), \
                    patch.object(pci.os_x86, 'validate_build', return_value=dict(
                        features=['graphics'], source_sha256='fixture', control_plane='off')), \
                    patch.object(pci.os_x86, 'producer_sources', return_value={}), \
                    patch.multiple(pci.pc, require=require, executable=lambda path: path,
                                   qemu_identity=lambda path: dict(version='QEMU emulator version 10.2.2'),
                                   fresh_output=lambda path: path,
                                   write_json=write_json,
                                   sha=lambda path: hashlib.sha256(path.read_bytes()).hexdigest()):
                with self.assertRaises(type(expected)) as observed:
                    pci.run(build, output, 'fixture-qemu')
                self.assertIs(observed.exception, expected)
                checkpoint.assert_called_once_with(console)
                if summary_failure:
                    self.assertTrue(any('summary failed' in note for note in observed.exception.__notes__))
                    return
                summary = json.loads((output / 'summary.json').read_text())
                self.assertEqual(summary['status'], 'FAIL')
                self.assertFalse(summary['formal_verdict'])
                self.assertEqual(summary['seed_blockstats']['before_checkpoint'],
                                 dict(status='OBSERVED', counters=before))
                stage = 'after_success' if successful_receipt else 'after_failure'
                if mode.endswith('missing_stats'):
                    self.assertEqual(summary['seed_blockstats'][stage],
                                     dict(status='UNKNOWN', error='OSError: QMP disconnected'))
                else:
                    self.assertEqual(summary['seed_blockstats'][stage],
                                     dict(status='OBSERVED', counters=after))
                if exit_unknown:
                    self.assertEqual(summary['seed_image_observed']['status'], 'UNKNOWN')
                    self.assertNotIn('sha256', summary['seed_image_observed'])
                else:
                    self.assertEqual(summary['seed_image_observed'], dict(
                        status='OBSERVED', bytes=len(seed_bytes),
                        sha256=hashlib.sha256(seed_bytes).hexdigest()))
                self.assertEqual(pci.stats.call_count, 2)
                self.assertEqual((output / 'committed.raw').read_bytes(), seed_bytes)

    def test_seed_failure_retains_observation(self):
        self.exercise('failure')

    def test_qmp_failure_does_not_mask_guest_failure(self):
        self.exercise('failure_missing_stats')

    def test_successful_seed_keeps_later_failure(self):
        self.exercise('success')

    def test_successful_receipt_requires_backend_statistics(self):
        self.exercise('success_missing_stats')

    def test_seed_wait_unknown_does_not_publish_disk_hash(self):
        self.exercise('failure', exit_unknown=True)

    def test_summary_write_failure_preserves_original_checkpoint_error(self):
        self.exercise('failure', summary_failure=True)


class GuestExitCustodyTests(unittest.TestCase):
    def exercise(self, *, primary=False, quit_failure=False, wait_failure=False,
                 close_failure=False, forced=False, cleanup_write_failure=False):
        import hashlib
        import json
        from pathlib import Path
        import subprocess
        import tempfile
        from unittest.mock import Mock, patch
        import verify_cdcf_pci_recovery as pci

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory, disk = root / 'seed', root / 'committed.raw'
            disk.write_bytes(b'fixture')
            process, console, qmp = Mock(), Mock(), Mock()
            process.poll.return_value = None
            process.wait.return_value = 0
            console.commands = [{'command': 'storage checkpoint'}]
            qmp.receive.return_value = {'QMP': {}}
            qmp.transcript = [{'direction': 'receive', 'message': {'QMP': {}}}]
            original = ValueError('checkpoint failed')
            quit_error = OSError('quit disconnected')
            wait_error = OSError('wait failed')
            close_error = OSError('console close failed')
            write_error = OSError('cleanup write failed')
            if quit_failure:
                def execute(command):
                    if command == 'quit':
                        raise quit_error
                qmp.execute.side_effect = execute
            if wait_failure:
                process.wait.side_effect = wait_error
            if forced:
                process.wait.side_effect = [subprocess.TimeoutExpired('qemu', 3), -9]
            if close_failure:
                console.sock.close.side_effect = close_error
            def write_json(path, value):
                if cleanup_write_failure and path.name == 'cleanup.json':
                    raise write_error
                path.write_text(json.dumps(value))
            receipt = {}
            with patch.multiple(pci.os_smoke, Console=lambda *a: console,
                                connect=lambda *a: None, PROMPT=b'>'), \
                    patch.object(pci.os_x86, 'launch_argv', return_value=['qemu', '-serial', 'stdio']), \
                    patch.multiple(pci.pc, write_json=write_json, env=lambda: {},
                                   sha=lambda p: hashlib.sha256(p.read_bytes()).hexdigest()), \
                    patch.object(pci.subprocess, 'Popen', return_value=process), \
                    patch.object(pci, 'Qmp', return_value=qmp):
                expected = (original if primary else quit_error if quit_failure else
                            wait_error if wait_failure else close_error if close_failure else
                            write_error if cleanup_write_failure else None)
                def run_guest():
                    with pci.guest(directory, root, disk, 'qemu', exit_observation=receipt):
                        if primary:
                            raise original
                if expected is None:
                    run_guest()
                else:
                    with self.assertRaises(type(expected)) as observed:
                        run_guest()
                    self.assertIs(observed.exception, expected)
                self.assertTrue((directory / 'commands.json').is_file())
                self.assertTrue((directory / 'qmp.json').is_file())
                expected_receipt = (dict(status='UNKNOWN', returncode=None) if wait_failure else
                                    dict(status='OBSERVED', returncode=-9 if forced else 0))
                self.assertEqual(receipt, expected_receipt)
                if not cleanup_write_failure:
                    cleanup = json.loads((directory / 'cleanup.json').read_text())
                    self.assertEqual(cleanup['process_exit'], expected_receipt)
                    self.assertEqual(cleanup['process_stopped'], not wait_failure)
                    self.assertEqual(cleanup['status'], 'FAIL' if any((quit_failure, wait_failure, close_failure)) else 'PASS')
                else:
                    self.assertTrue(any('cleanup write failed' in note for note in expected.__notes__))
                if forced:
                    process.kill.assert_called_once()

    def test_normal_exit_receipt(self):
        self.exercise()

    def test_primary_and_quit_failure(self):
        self.exercise(primary=True, quit_failure=True)

    def test_cleanup_only_failure(self):
        self.exercise(quit_failure=True)

    def test_wait_failure_keeps_transcripts_and_unknown_exit(self):
        self.exercise(primary=True, quit_failure=True, wait_failure=True)

    def test_close_failure_keeps_qmp(self):
        self.exercise(primary=True, close_failure=True)

    def test_forced_exit_records_nonzero_code(self):
        self.exercise(forced=True)

    def test_cleanup_write_failure_preserves_primary(self):
        self.exercise(primary=True, cleanup_write_failure=True)

    def test_temporary_resource_cleanup_preserves_body_failure(self):
        from contextlib import contextmanager
        import verify_cdcf_pci_recovery as pci
        original = ValueError('body failed')
        cleanup = OSError('temporary cleanup failed')
        @contextmanager
        def resource():
            try:
                yield None
            finally:
                raise cleanup
        with self.assertRaises(ValueError) as observed:
            with pci.preserve_primary_cleanup(resource(), 'temporary directory'):
                raise original
        self.assertIs(observed.exception, original)
        self.assertIn('temporary cleanup failed', pci.diagnostic_error(original))
        with self.assertRaises(OSError) as observed:
            with pci.preserve_primary_cleanup(resource(), 'temporary directory'):
                pass
        self.assertIs(observed.exception, cleanup)


class FinalSeedIdentityTests(unittest.TestCase):
    def exercise(self, mode):
        import hashlib
        import json
        from pathlib import Path
        import tempfile
        from unittest.mock import patch
        import verify_cdcf_pci_recovery as pci

        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            seed = output / 'committed.raw'
            seed.write_bytes(b'seed')
            expected = hashlib.sha256(b'seed').hexdigest()
            result = dict(status='PASS', seed_disk_sha256=expected,
                          seed_process_exit=dict(status='OBSERVED', returncode=0))
            if mode == 'changed':
                seed.write_bytes(b'changed')
            if mode == 'unknown_exit':
                result['seed_process_exit'] = dict(status='UNKNOWN', returncode=None)
            primary = ValueError('original failure') if mode == 'primary' else None
            if primary is not None:
                result['status'] = 'FAIL'

            def sha(path):
                if mode in ('hash_failure', 'primary'):
                    raise OSError('seed hash failed')
                return hashlib.sha256(path.read_bytes()).hexdigest()

            with patch.multiple(pci.pc, sha=sha,
                                write_json=lambda path, value: path.write_text(json.dumps(value))):
                if mode in ('hash_failure', 'changed', 'unknown_exit'):
                    with self.assertRaises(RuntimeError):
                        pci.finalize_evidence(output, result, (), None)
                else:
                    pci.finalize_evidence(output, result, (), primary)
            saved = json.loads((output / 'summary.json').read_text())
            self.assertEqual(saved['status'], 'PASS' if mode == 'normal' else 'FAIL')
            self.assertEqual(saved['seed_disk_sha256'], expected)
            if mode in ('hash_failure', 'changed', 'unknown_exit'):
                self.assertEqual(saved['evidence_errors'][0]['path'], 'committed.raw')
            if mode == 'primary':
                self.assertEqual(saved['seed_image_observed']['status'], 'UNKNOWN')
                self.assertEqual(str(primary), 'original failure')

    def test_final_seed_identity_matches(self):
        self.exercise('normal')

    def test_final_seed_hash_failure_cannot_pass(self):
        self.exercise('hash_failure')

    def test_final_seed_changed_cannot_pass(self):
        self.exercise('changed')

    def test_final_seed_unknown_exit_cannot_pass(self):
        self.exercise('unknown_exit')

    def test_final_seed_failure_preserves_primary(self):
        self.exercise('primary')
