import hashlib
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

import verify_cdcf_pci_recovery as pci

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


class EarlyUartEvidenceTests(unittest.TestCase):
    def test_timeout_observation_retains_exact_serial_and_unknown_queries(self):
        console = Mock()
        console.raw = bytearray(b'early boot bytes')
        qmp = Mock()
        qmp.deadline = None
        qmp.sock.gettimeout.return_value = 0.75
        deadlines = []

        def response(command):
            deadlines.append(qmp.deadline)
            if command == 'query-cpus-fast':
                raise TimeoutError('no response')
            return {'command': command}

        qmp.execute.side_effect = response
        original = TimeoutError('guest output: prompt')
        with patch.object(pci.pc, 'write_json') as write, \
                patch.object(pci.pc, 'sha_bytes', side_effect=lambda raw: hashlib.sha256(raw).hexdigest()):
            pci.observe_early_uart_failure(Path('fixture'), console, qmp, original)
        path, result = write.call_args.args
        self.assertEqual(path, Path('fixture/early-uart-failure.json'))
        self.assertEqual(result['status'], 'DIAGNOSTIC_ONLY')
        self.assertEqual(result['prompt_timeout'], str(original))
        self.assertEqual(result['serial_bytes_at_timeout'], len(console.raw))
        self.assertEqual(result['serial_sha256_at_timeout'], hashlib.sha256(console.raw).hexdigest())
        self.assertEqual([call.args[0] for call in qmp.execute.call_args_list],
                         ['query-status', 'query-cpus-fast', 'query-blockstats'])
        self.assertEqual(result['queries']['query-cpus-fast']['status'], 'UNKNOWN')
        self.assertEqual(result['queries']['query-blockstats']['status'], 'OBSERVED')
        self.assertEqual(len(set(deadlines)), 1)
        self.assertIsNone(qmp.deadline)
        qmp.sock.settimeout.assert_called_once_with(0.75)
        console.pump.assert_not_called()
        console.until.assert_not_called()
        self.assertEqual(console.raw, b'early boot bytes')
