import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import fusion_browser_regression as suite


class FusionBrowserTests(unittest.TestCase):
    def test_plan_is_complete_and_never_presumes_a_pass(self):
        rows = list(suite.cases())
        self.assertEqual(len(rows), 30)
        self.assertEqual({r['case'] for r in rows},
                         {f'{group}{i:02}' for group in 'DRS' for i in range(1, 11)})
        self.assertTrue(all(r['action'] and r['check'] and r['status'] == 'NOT_RUN' for r in rows))
        self.assertEqual({r['case'] for r in rows if r['visual_rounds']}, set(suite.ROUNDS))

    def test_reject_non_test_vm_before_input(self):
        with patch('subprocess.check_output') as process:
            with self.assertRaises(ValueError):
                suite.validate(Path(__file__))
            process.assert_not_called()

    def test_bmp_layout_and_missing_content(self):
        with self.assertRaises(ValueError):
            suite.frame(b'BM')
        for height in (768, -768):
            bmp = bytearray(54 + 768 * 1024 * 3)
            bmp[:2] = b'BM'
            struct.pack_into('<I', bmp, 10, 54)
            struct.pack_into('<iiHHI', bmp, 18, 1024, height, 1, 24, 0)
            row = 51 if height < 0 else 716
            at = 54 + 3 * (row * 1024 + 880)
            bmp[at:at + 3] = bytes([255, 227, 211])
            self.assertEqual(suite.frame(bmp), ('max', 0))
            def mark(x):
                at = 54 + 3 * ((466 if height > 0 else 301) * 1024 + x)
                bmp[at:at + 3 * 80] = bytes([0, 0, 230]) * 80
            mark(640)
            self.assertEqual(suite.frame(bmp), ('max', 0))
            mark(280)
            self.assertGreater(suite.frame(bmp)[1], 15)
            with self.assertRaises(ValueError):
                suite.frame(bmp[:-1])

    def test_stops_at_first_failed_cycle_and_preserves_failure(self):
        with tempfile.TemporaryDirectory() as out:
            probe = suite.Probe('test', Path(out), 'R01')
            with patch.object(probe, 'cycle', side_effect=TimeoutError('lost window')) as cycle, \
                    patch.object(probe, 'shot') as shot, patch.object(probe, 'key'):
                self.assertEqual(probe.run(30), 1)
                cycle.assert_called_once()
                self.assertEqual([c.args[0] for c in shot.call_args_list], ['failure', 'f8'])
                self.assertIn('CHECK_FAILED', (Path(out) / 'events.jsonl').read_text())
