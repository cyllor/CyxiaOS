from contextlib import contextmanager, nullcontext
import hashlib
import json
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


class FailedSeedEvidence(unittest.TestCase):
    def exercise(self, *, stats_unavailable=False, committed=False, exit_unknown=False, summary_failure=False):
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
                try:
                    yield console, qmp
                finally:
                    if 'exit_observation' in kwargs and not exit_unknown:
                        kwargs['exit_observation'].update(status='OBSERVED', returncode=0)

            def require(value, message):
                if not value:
                    raise ValueError(message)

            def write_json(path, value):
                if summary_failure and path.name == 'summary.json':
                    raise OSError('summary failed')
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
                if summary_failure:
                    self.assertTrue(any('summary failed' in note for note in error.exception.__notes__))
                    return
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
                if exit_unknown:
                    self.assertEqual(summary['seed_image_observed']['status'], 'UNKNOWN')
                    self.assertNotIn('sha256', summary['seed_image_observed'])
                else:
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

    def test_seed_wait_unknown_does_not_publish_disk_hash(self):
        self.exercise(exit_unknown=True)

    def test_summary_write_failure_preserves_original_checkpoint_error(self):
        self.exercise(summary_failure=True)
