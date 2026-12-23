import unittest
from tools import ci_native_observations as obs


class NativeObservations(unittest.TestCase):
    def test_cpu0_and_migration(self):
        rows = obs.realtime('RT_ANCHOR a=0 b=42 c=10\nRT_RELEASE a=0 b=2000000042 c=3800000042\n'
                            'V020_SIGNED_RESIDENT_OVERRUN a=0 b=3579121 c=3486033\n')
        self.assertEqual(rows['first_release_delta_ns'], 2_000_000_000)
        self.assertEqual(rows['overruns'][0]['excess_ns'], 93088)

    def test_only_post_stop_progress_counts(self):
        rows = obs.realtime('V020_SIGNED_BUSINESS_PROGRESS a=1 b=0 c=1\nRT_STOP a=2 b=7 c=26649648\n'
                            'V020_SIGNED_BUSINESS_PROGRESS a=1694 b=25 c=32139\n'
                            'V020_SIGNED_BUSINESS_PROGRESS a=1694 b=25 c=40421\n')
        self.assertEqual(rows['post_stop']['unchanged'], ['a'])
        self.assertEqual(rows['post_stop']['samples'], 2)
        self.assertNotIn('post_stop', obs.realtime('RT_STOP a=2 b=7 c=3\n'))

    def test_loss_is_a_watermark_not_a_sum(self):
        row = obs.realtime('RT_TRACE_LOST a=2 b=20 c=0\nRT_TRACE_LOST a=2 b=358 c=0\n')
        self.assertEqual(row['rt_loss_watermark'], 358)
        self.assertFalse(row['anchor_seen'])

    def test_diagnostic_cannot_pass_a_standard_run(self):
        row = obs.detail({'status': 'FAIL', 'diagnostic_only': True,
                          'diagnostic': {'actual_ns': 2121056, 'reserved_ns': 2000000, 'vm_result': 94},
                          'terminal_observations': {'cpu_2': {'reason': 0x5344089d}}})
        self.assertEqual(row['status'], 'FAIL')
        self.assertTrue(row['diagnostic_only'])
        self.assertEqual(row['unfinished_exit_cpus'], ['cpu_2'])
        self.assertEqual(row['excess_ns'], 121056)

    def test_dedicated_runner_requires_headroom(self):
        self.assertTrue(obs.capacity(6, 'max 100000'))
        self.assertFalse(obs.capacity(6, '400000 100000'))
        self.assertFalse(obs.capacity(4, 'max 100000'))
        self.assertFalse(obs.capacity(8, ''))
