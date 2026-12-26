from contextlib import contextmanager, nullcontext, redirect_stderr
import hashlib
import json
from io import StringIO
import socket
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import verify_cdcf_media_cut as media

from verify_cdcf_media_cut import check_schedule, torn_sector


class MediaCutTests(unittest.TestCase):
    def test_tear_requires_both_old_and_new_bytes_in_same_sector(self):
        old, new = bytes(512), bytes([1]) * 512
        self.assertEqual(torn_sector(old, new), new[:256] + old[256:])
        for first, second in [(old, old), (old, new[:256] + old[256:]),
                              (old, old[:256] + new[256:]), (old[:-1], new)]:
            with self.subTest(), self.assertRaises(ValueError):
                torn_sector(first, second)

    def test_check_both_barriers_and_original_write_sectors(self):
        right = [(1, 393728, 512), (1, 394240, 512), (3, 0, 0),
                 (1, 393216, 512), (3, 0, 0)]
        self.assertEqual(check_schedule(right, 650), [3, 5])
        for sequence in [right[1:], right[:-1], right[:2] + right[3:],
                         [right[1], right[0], *right[2:]], right[:4] + [right[3], right[4]]]:
            with self.subTest(sequence=sequence), self.assertRaises(ValueError):
                check_schedule(sequence, 650)


class CutWaitEvidence(unittest.TestCase):
    def exercise(self, *, selected=False, payload=b'STORAGE_REBIND mode=read-only\n', late=False):
        with tempfile.TemporaryDirectory() as tmp:
            left, right = socket.socketpair()
            with left, right:
                path = Path(tmp) / 'serial.raw'
                console = media.os_smoke.Console(left, Mock(), path)
                backend = Mock()
                backend.cut_event.wait.return_value = selected
                backend.cut_event.is_set.return_value = late
                right.sendall(payload)
                log = StringIO()
                with redirect_stderr(log):
                    if selected:
                        media.wait_for_cut(console, backend)
                    else:
                        with self.assertRaisesRegex(ValueError, 'selected NBD mutation never reached'):
                            media.wait_for_cut(console, backend)
                backend.cut_event.wait.assert_called_once_with(10)
                backend.cut_event.is_set.assert_not_called()
                if selected:
                    self.assertEqual(path.read_bytes(), b'')
                    self.assertEqual(log.getvalue(), '')
                else:
                    self.assertEqual(path.read_bytes(), payload)
                    self.assertEqual(console.raw, payload)
                    self.assertIn('host_monotonic_ns=', log.getvalue())
                    self.assertIn(f'serial_bytes=0..{len(payload)}', log.getvalue())
                    if b'STORAGE_ERROR' in payload:
                        self.assertIn('UNKNOWN: ValueError: guest failure', log.getvalue())
                    else:
                        self.assertIn('observation=OBSERVED', log.getvalue())

    def test_success_preserves_capture_path(self):
        self.exercise(selected=True)

    def test_failed_wait_captures_pending_serial(self):
        self.exercise()

    def test_failed_wait_preserves_guest_error_and_original_failure(self):
        self.exercise(payload=b'STORAGE_ERROR\n')

    def test_late_cut_does_not_become_success(self):
        self.exercise(late=True)


class FailedSeedEvidence(unittest.TestCase):
    def exercise(self, *, stats_unavailable=False, committed=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build, output = root / 'build', root / 'evidence'
            build.mkdir()
            output.mkdir()
            for filename in ('build-manifest.json', 'kernel.elf'):
                (build / filename).write_bytes(filename.encode())
            qmp = object()
            console = Mock()
            seed_bytes = bytes(512) + b'partial-payload'
            original_error = ValueError('guest failure')
            before = dict(flush_operations=0, failed_flush_operations=0, wr_operations=0)
            after = dict(flush_operations=0, failed_flush_operations=0, wr_operations=1)
            if committed:
                after['flush_operations'] = 2
            observations = [before, OSError('QMP disconnected') if stats_unavailable else after]

            def create_seed(path):
                path.write_bytes(seed_bytes)
                return path

            @contextmanager
            def fake_guest(*args, **kwargs):
                yield console, qmp

            def require(value, message):
                if not value:
                    raise ValueError(message)

            def write_json(path, value):
                path.write_text(json.dumps(value))

            result = Mock(side_effect=original_error) if not committed else Mock(
                return_value=dict(generation=1, flushes=2, reused=False))
            # Stop after the seed in the positive receipt case; no later
            # media-cut experiments or guest I/O are part of this fixture.
            with patch.multiple(media, native_lease=lambda *_: nullcontext(),
                                idle_native_host=lambda: None, create_disk=create_seed,
                                guest=fake_guest, snapshot=Mock(side_effect=original_error),
                                stats=Mock(side_effect=observations)), \
                    patch.object(media.os_smoke, 'storage_checkpoint', result), \
                    patch.object(media.os_x86, 'validate_build', return_value=dict(
                        features=['graphics'], source_sha256='fixture', control_plane='off')), \
                    patch.object(media.os_x86, 'producer_sources', return_value={}), \
                    patch.multiple(media.pc, require=require, executable=lambda path: path,
                                   qemu_identity=lambda path: dict(version='QEMU emulator version 10.2.2'),
                                   fresh_output=lambda path: path, write_json=write_json,
                                   sha=lambda path: hashlib.sha256(path.read_bytes()).hexdigest()):
                with self.assertRaises(ValueError) as error:
                    media.run(build, output, 'fixture-qemu')
                self.assertIs(error.exception, original_error)
                result.assert_called_once_with(console)
                summary = json.loads((output / 'summary.json').read_text())
                self.assertEqual(summary['status'], 'FAIL')
                self.assertFalse(summary['formal_verdict'])
                self.assertEqual(summary['error'], 'ValueError: guest failure')
                self.assertEqual(summary['seed_blockstats']['before_checkpoint'],
                                 dict(status='OBSERVED', counters=before))
                stage = 'after_success' if committed else 'after_failure'
                if stats_unavailable:
                    self.assertEqual(summary['seed_blockstats'][stage],
                                     dict(status='UNKNOWN', error='OSError: QMP disconnected'))
                else:
                    self.assertEqual(summary['seed_blockstats'][stage],
                                     dict(status='OBSERVED', counters=after))
                self.assertEqual(summary['seed_image_observed'], dict(
                    status='OBSERVED', bytes=len(seed_bytes),
                    sha256=hashlib.sha256(seed_bytes).hexdigest()))
                self.assertEqual(media.stats.call_count, 2)
                self.assertEqual((output / 'committed.raw').read_bytes(), seed_bytes)

    def test_failed_seed_retains_observations_and_original_failure(self):
        self.exercise()

    def test_missing_qmp_observation_remains_unknown(self):
        self.exercise(stats_unavailable=True)

    def test_seed_receipt_success_is_not_later_experiment_success(self):
        self.exercise(committed=True)


class ColdReadDiagnosticBoundary(unittest.TestCase):
    def test_early_prompt_timeout_is_not_retried_or_reclassified(self):
        original = TimeoutError('guest output: prompt')
        directory, build, disk = Path('reboot'), Path('build'), Path('disk.raw')
        with patch.object(media.pc, 'sha', return_value='fixture-before'), \
                patch.object(media, 'guest', side_effect=original) as guest:
            with self.assertRaises(TimeoutError) as failure:
                media.cold_read(build, 'qemu', directory, disk, 1)
        self.assertIs(failure.exception, original)
        guest.assert_called_once_with(directory, build, disk, 'qemu', diagnose_early_uart=True)


class TornRecoveryEvidence(unittest.TestCase):
    def test_exact_ordered_terminal_and_no_ordinary_service(self):
        terminal = b'STORAGE_RECOVERY_REQUIRED EIO normal_service=blocked diagnostic=unavailable\r\n'
        for reason in ('header_relation', 'payload_crc'):
            witness = (f'STORAGE_RECOVERY_REQUIRED reason={reason} EIO normal_service=blocked\r\n'
                       ).encode()
            valid = witness + terminal
            media.require_torn_recovery(valid, reason)
            other = 'payload_crc' if reason == 'header_relation' else 'header_relation'
            for invalid in (b'', witness, terminal, terminal + witness, witness + witness + terminal,
                            valid + terminal, valid[:-1], valid + b'cyxia:/> ',
                            valid + b'STORAGE_RECOVERED generation=1',
                            valid + b'STORAGE_EMPTY BOOTSTRAP',
                            valid.replace(reason.encode(), other.encode())):
                with self.subTest(reason=reason, invalid=invalid), self.assertRaises(ValueError):
                    media.require_torn_recovery(invalid, reason)

    def test_torn_boot_requires_read_only_unchanged_disk_and_no_commands(self):
        directory, build, disk = Path('reboot'), Path('build'), Path('disk.raw')
        console = Mock(raw=b'STORAGE_RECOVERY_REQUIRED reason=header_relation EIO normal_service=blocked\r\n'
                           b'STORAGE_RECOVERY_REQUIRED EIO normal_service=blocked diagnostic=unavailable\r\n',
                       commands=[])
        qmp = object()

        @contextmanager
        def fake_guest(*args, **kwargs):
            self.assertEqual(kwargs['startup_pattern'], media.RECOVERY_TERMINAL)
            self.assertTrue(kwargs['diagnose_early_uart'])
            yield console, qmp

        for reads, writes, after, commands, expected in (
                (2, 0, 'same', [], True),
                (1, 0, 'same', [], False),
                (2, 1, 'same', [], False),
                (2, 0, 'changed', [], False),
                (2, 0, 'same', ['unexpected'], False)):
            console.commands = commands
            with self.subTest(reads=reads, writes=writes, after=after, commands=commands), \
                    patch.object(media, 'guest', fake_guest), \
                    patch.object(media, 'stats', return_value=dict(rd_operations=reads, wr_operations=writes)), \
                    patch.object(media.pc, 'sha', side_effect=['same', after]):
                if expected:
                    result = media.cold_recovery_required(build, 'qemu', directory, disk, 'header_relation', 2)
                    self.assertEqual(result['state'], 'RECOVERY_REQUIRED')
                else:
                    with self.assertRaises(ValueError):
                        media.cold_recovery_required(build, 'qemu', directory, disk, 'header_relation', 2)
