"""Deterministic replay of the RT rt-default periodic-on media-top-up overrun.

The fixture is the decoded ``V020_SIGNED_CPU_BUDGET_TRACE`` of CI artifact
17286323556 (run 50432094200, job 155609308779 ``rt-default``; source tree
36a978be == fcbf724f tree).  It stores every Recovery grant of the failed
periodic-on capture as the trace's own fields plus the actual CPU debit
``tick - previous_row.tick`` that ``Budget::settle`` compares against the
grant reservation.

The test does not run the kernel.  It pins the arithmetic of the observed
overrun and the threshold rule that let one checkpoint skip past the partial
media top-up reservation (``signed_resident.rs`` ``next_operation`` /
``try_reserve_media_recovery``).  No product source is edited.
"""
import json
from pathlib import Path
import statistics
import unittest


FIXTURE = Path(__file__).with_name("f02_rt_default_media_topup_20261219.json")
RECOVERY_NS = 8_000_000
MEDIA_OPERATION_MARGIN_NS = 3_500_000
MAX_WALL_NS = 50_000_000
MIN_MEDIA_TOPUP_NS = 2_000_000


def current_margin(quota):
    """signed_resident.rs next_operation: min(3.5ms, reserved/2) for a top-up."""
    return min(MEDIA_OPERATION_MARGIN_NS, quota // 2)


def current_threshold(quota):
    """Last elapsed value at which the loop continues instead of settling."""
    return quota - current_margin(quota)


def guarded_threshold(quota):
    """Candidate guard: only continue when >= 2ms stays reserved for the next
    checkpoint.  Never negative; a non-positive threshold means settle now."""
    return min(1_000_000, quota - 2_000_000)


class RtDefaultMediaTopupReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(FIXTURE.read_text())
        cls.partial = cls.data["partial_topups"]
        cls.full = cls.data["full_grants"]

    def test_trace_shape_matches_the_artifact_decode(self):
        self.assertEqual(self.data["artifact_id"], 17286323556)
        self.assertEqual(self.data["run"], 50432094200)
        self.assertEqual(self.data["job"], 155609308779)
        self.assertEqual(self.full, 216)
        self.assertEqual(len(self.partial), 211)
        rows = [row["row"] for row in self.partial]
        self.assertEqual(rows, sorted(rows))
        self.assertEqual(self.partial[-1]["row"], 2137)

    def test_exactly_one_partial_topup_overshoots_and_it_is_the_serial_overrun(self):
        overshoots = [row for row in self.partial if row["actual"] > row["quota"]]
        self.assertEqual(len(overshoots), 1)
        bad = overshoots[0]
        self.assertEqual(bad["row"], 2137)
        self.assertEqual((bad["quota"], bad["actual"]), (3_495_664, 3_544_361))
        self.assertEqual(bad["actual"] - bad["quota"], 48_697)
        # The serial's V020_SIGNED_RESIDENT_OVERRUN a=0 b=used c=prepaid.
        self.assertEqual(self.data["serial"], {
            "overrun_used": 3_544_361, "overrun_prepaid": 3_495_664})
        for row in self.partial[:-1]:
            self.assertLessEqual(row["actual"], row["quota"])

    def test_failing_grant_is_the_same_window_remainder_of_the_full_grant(self):
        bad = self.partial[-1]
        # Actual of the immediately preceding full Recovery grant, recovered
        # from the trace (its start is the prior sample row, 21,500,229,312).
        full_actual = 4_504_336
        self.assertEqual(bad["quota"], RECOVERY_NS - full_actual)
        # deadline == start wall (previous sample's end wall) + MAX_WALL_NS
        self.assertEqual(bad["deadline"], bad["prev_end_wall"] + MAX_WALL_NS)
        self.assertEqual(bad["deadline"], 21_559_678_576)
        self.assertEqual(bad["prev_end_wall"], 21_509_678_576)
        self.assertEqual(bad["prev_tick"], 1_351_315_008)
        self.assertEqual(bad["actual"], bad["tick"] - bad["prev_tick"])

    def test_current_threshold_can_skip_one_checkpoint_then_overshoot(self):
        bad = self.partial[-1]
        threshold = current_threshold(bad["quota"])
        self.assertEqual(threshold, 1_747_832)
        # A checkpoint just below the threshold continues; the next one lands
        # this much later.  The trace only retains settlements, so this is the
        # smallest possible gap consistent with actual=3,544,361.
        gap = bad["actual"] - threshold
        self.assertEqual(gap, 1_796_529)
        self.assertGreater(threshold + gap, bad["quota"])
        # Under the current rule a checkpoint at threshold-1 continues and the
        # following settle is already past the reservation.
        self.assertLess(threshold - 1, threshold)
        self.assertGreater(bad["actual"], bad["quota"])

    def test_normal_partials_settle_just_after_crossing_the_threshold(self):
        ok = self.partial[:-1]
        self.assertEqual(len(ok), 210)
        deltas = [row["actual"] - current_threshold(row["quota"]) for row in ok]
        self.assertGreater(min(deltas), 0)
        self.assertLess(max(deltas), 34_000)
        self.assertLess(statistics.median(deltas), 10_000)
        actuals = [row["actual"] for row in ok]
        self.assertGreater(min(actuals), 1_500_000)
        self.assertLess(max(actuals), 1_800_000)

    def test_flat_one_ms_threshold_covers_the_observed_gap_for_every_partial(self):
        bad = self.partial[-1]
        threshold = 1_000_000
        gap = bad["actual"] - current_threshold(bad["quota"])
        for row in self.partial:
            margin = row["quota"] - threshold
            self.assertGreater(margin, gap,
                               "flat 1ms threshold leaves less than the observed gap")

    def test_guarded_threshold_keeps_at_least_two_ms_of_runway(self):
        bad = self.partial[-1]
        gap = bad["actual"] - current_threshold(bad["quota"])
        for row in self.partial:
            threshold = guarded_threshold(row["quota"])
            self.assertGreaterEqual(row["quota"] - threshold, 2_000_000)
            self.assertGreater(row["quota"] - threshold, gap)
            self.assertLessEqual(threshold, 1_000_000)
        self.assertEqual(guarded_threshold(bad["quota"]), 1_000_000)
        # A remainder that cannot leave 2ms after a 1ms threshold forfeits
        # the top-up instead of risking the skip.
        self.assertLessEqual(guarded_threshold(MIN_MEDIA_TOPUP_NS), 0)



if __name__ == "__main__":
    unittest.main()
