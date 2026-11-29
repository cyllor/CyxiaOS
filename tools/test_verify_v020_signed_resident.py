"""Verify continuous CPU0 counter conservation across resident samples."""
import unittest

from verify_v020_signed_resident import verify_resident_budget


def samples(*rows):
    lines = [f"V020_SIGNED_RESIDENT_CPU a={observed} b={ledger} c={idle}"
             for observed, ledger, idle in rows]
    return verify_resident_budget(lines, [None] * len(rows))


class ResidentBudgetTests(unittest.TestCase):
    def test_valid_partial_and_fully_idle_intervals(self):
        for idle in (150, 200):
            with self.subTest(idle=idle):
                rows = [(1000, 1000, 100), (1100, 1100, idle)]
                self.assertEqual(samples(*rows), rows)

    def test_reject_idle_delta_exceeding_observed_delta(self):
        for rows in (
            ((1000, 1000, 100), (1100, 1100, 900)),
            ((1000, 1000, 100), (1100, 1100, 201)),
            ((1000, 1000, 100), (1100, 1100, 150), (1200, 1200, 251)),
            ((2**64 - 100, 2**64 - 100, 100), (2**64 - 1, 2**64 - 1, 200)),
        ):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                samples(*rows)

    def test_existing_bad_sample_checks_are_retained(self):
        for rows in (
            ((1000, 1000, 100), (1100, 1099, 150)),
            ((1000, 1000, 100), (1000, 1000, 150)),
            ((1000, 1000, 100), (1100, 1100, 99)),
            ((1000, 1000, 100), (1100, 1100, 1100)),
            ((1000, 1000, 100), (2**64, 2**64, 150)),
        ):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                samples(*rows)
