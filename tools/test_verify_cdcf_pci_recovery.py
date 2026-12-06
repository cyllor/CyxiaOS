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
    def exercise(self, mode):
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
                yield console, qmp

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
                                   write_json=lambda path, obj: path.write_text(json.dumps(obj)),
                                   sha=lambda path: hashlib.sha256(path.read_bytes()).hexdigest()):
                with self.assertRaises(type(expected)) as observed:
                    pci.run(build, output, 'fixture-qemu')
                self.assertIs(observed.exception, expected)
                checkpoint.assert_called_once_with(console)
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
