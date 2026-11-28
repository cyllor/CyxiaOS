import unittest

from verify_v020_signed_echo_load import FLOW, PEER, SIGNER_DEADLINE_NS, retired_flow


class RetiredFlowTests(unittest.TestCase):
    def setUp(self):
        self.row = [1, 4, 2, 4, int(PEER), 100, 120, 170, 190, 180, 200, 132, 17, 1]

    def verify(self):
        return retired_flow(FLOW.pack(*self.row), 1, 4, 2, 4, PEER)

    def test_reports_independent_pending_queue_wall_and_cpu_intervals(self):
        sample = self.verify()
        self.assertEqual(sample["pending_ns"], 80)
        self.assertEqual(sample["signer_queue_ns"], 12)
        self.assertEqual(sample["signer_wall_ns"], 50)
        self.assertEqual(sample["signer_cpu_ns"], 17)

    def test_requires_exact_connection_key_and_syn_opening(self):
        for column, different in ((0, 2), (1, 3), (2, 3), (3, 3), (4, 0), (13, 2)):
            with self.subTest(column=column):
                original = self.row[column]
                self.row[column] = different
                with self.assertRaises(ValueError):
                    self.verify()
                self.row[column] = original

    def test_preserves_deadline_and_cpu_bounds(self):
        for column, different in ((8, 170), (8, 121 + SIGNER_DEADLINE_NS), (10, 179), (12, 39)):
            with self.subTest(column=column, different=different):
                original = self.row[column]
                self.row[column] = different
                with self.assertRaises(ValueError):
                    self.verify()
                self.row[column] = original


if __name__ == "__main__":
    unittest.main()
