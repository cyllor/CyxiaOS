"""Independent checker regressions for measured diagnostic CPU0 evidence."""

import struct
import unittest

from v0199_budget_trace import (
    DECISION_DOMAIN_QUOTA, HEADER, MAGIC, NATIVE_DECISION_TURN, ROLE_GRANTS, ROW,
    SEC_S_ROLE_TURNS, STARTUP_DECISION_DOMAIN_QUOTA, TRACE_BYTES, WINDOW, _replay_intervals,
    verify_sustained, verify_trace,
)
from verify_v020_g1_joint_budget import shared_load_overlap
from verify_v020_sec_s import loaded_role_windows, saturated_windows


class BudgetTraceTests(unittest.TestCase):
    def setUp(self):
        self.start = WINDOW - 400_000
        controller = 3 | (3 << 8) | (1 << 16) | (1 << 32)
        self.rows = [
            (WINDOW - 300_000, 1_100, 0, 0, 0, WINDOW - 300_016),
            (WINDOW - 1, 1_600, 250_000, WINDOW, controller, WINDOW - 16),
            (2 * WINDOW + 20, 2_100, 0, 0, 0, 2 * WINDOW + 4),
            (2 * WINDOW + 400, 2_200, 2_000_000, 2 * WINDOW + 50_000_020, 5, 2 * WINDOW + 384),
        ]
        self.summary = [1_200, 1_200, 1_100, 1, self.start, self.rows[-1][0], 0, 0, 500, 600, 100, 0]

    def evidence(self, version=3):
        raw = bytearray(TRACE_BYTES)
        HEADER.pack_into(raw, 0, MAGIC, version, len(self.rows), self.start, 1_000, self.start - 16)
        for index, row in enumerate(self.rows):
            ROW.pack_into(raw, HEADER.size + index * ROW.size, *row)
        return raw

    def test_boundary_stop_and_gap_crossing_debit_once(self):
        result = verify_trace(self.evidence(), self.summary, recovery_slices=(1, 100))
        self.assertEqual(result["budget_intervals_replayed"], 4)
        self.assertEqual(result["budget_grants_replayed"], 2)
        self.assertEqual(result["budget_max_window_upper_ns"], 1_100)

    def test_boot_coordination_matches_the_sealed_trace_prefix(self):
        boundary = (1, self.rows[0][0], 100)
        result = verify_trace(self.evidence(version=4), self.summary, boot_accounting=boundary)
        self.assertEqual(result["early_boot_coordination_intervals"], 1)
        self.assertEqual(result["early_boot_coordination_cpu_ns"], 100)
        with self.assertRaisesRegex(ValueError, "early boot accounting"):
            verify_trace(self.evidence(version=4), self.summary)
        with self.assertRaisesRegex(ValueError, "early boot accounting"):
            verify_trace(self.evidence(), self.summary, boot_accounting=boundary)
        with self.assertRaisesRegex(ValueError, "early boot debit differs"):
            verify_trace(self.evidence(version=4), self.summary,
                         boot_accounting=(1, self.rows[0][0], 99))
        with self.assertRaisesRegex(ValueError, "role grant during early boot"):
            verify_trace(self.evidence(version=4), self.summary,
                         boot_accounting=(2, self.rows[1][0], 600))

    def test_grant_must_precede_deadline_and_have_enough_credit(self):
        end, counter, _, deadline, scope, lower = self.rows[1]
        self.rows[1] = end, counter, 310_000, deadline, scope, lower
        with self.assertRaisesRegex(ValueError, "grant expiry, window, or measured quota"):
            verify_trace(self.evidence(), self.summary)

    def test_credit_of_both_gap_endpoint_windows_is_checked(self):
        self.start = WINDOW - 50_000_000
        self.rows = [(WINDOW - 600_010, 1_601_000, 0, 0, 0, WINDOW - 600_026),
                     (WINDOW + 20, 2_101_000, 0, 0, 0, WINDOW + 4)]
        with self.assertRaisesRegex(ValueError, "EL1 coordination sublimit"):
            verify_trace(self.evidence(), self.summary)

    def test_balanced_but_forged_summary_cannot_reclassify_cpu_time(self):
        self.summary[-2] -= 50
        self.summary[-3] += 50
        with self.assertRaisesRegex(ValueError, "does not conserve"):
            verify_trace(self.evidence(), self.summary)

    def test_balanced_trace_cannot_charge_more_cpu_than_wall_brackets_allow(self):
        end, _, quota, deadline, scope, lower = self.rows[-1]
        self.rows[-1] = end, 2_600, quota, deadline, scope, lower
        self.summary[0:2] = [1_600, 1_600]
        self.summary[-2] = 500
        with self.assertRaisesRegex(ValueError, "CPU0 execution exceeds wall-clock bounds"):
            verify_trace(self.evidence(), self.summary, recovery_slices=(1, 500))

    def test_counter_rollback_and_wrong_role_class_are_rejected(self):
        end, counter, quota, deadline, scope, lower = self.rows[1]
        self.rows[1] = end, counter, quota, deadline, scope ^ (2 << 8), lower
        with self.assertRaisesRegex(ValueError, "incorrect role grant class"):
            verify_trace(self.evidence(), self.summary)
        self.rows[1] = end, 999, quota, deadline, scope, lower
        with self.assertRaisesRegex(ValueError, "regressed CPU0"):
            verify_trace(self.evidence(), self.summary)

    def test_boundary_ambiguous_sample_and_wrong_recovery_grant_are_rejected(self):
        crossing = self.rows[2]
        self.rows[2] = (*crossing[:5], 2 * WINDOW - 1)
        with self.assertRaisesRegex(ValueError, "sample straddles a window"):
            verify_trace(self.evidence(), self.summary)
        self.rows[2] = crossing
        with self.assertRaisesRegex(ValueError, "recovery slices differ"):
            verify_trace(self.evidence(), self.summary, recovery_slices=(1, 99))
        end, tick, _, deadline, scope, lower = self.rows[-1]
        self.rows[-1] = (end, tick, 8_000_000, deadline, scope, lower)
        with self.assertRaisesRegex(ValueError, "incorrect EL1 prepayment"):
            verify_trace(self.evidence(), self.summary)

    def test_sustained_window_claim_requires_all_native_role_admissions(self):
        raw = bytearray(TRACE_BYTES)
        trace = []
        windows = []
        tick = 10_000
        for window in range(2, 10):
            start = window * WINDOW + 32
            trace.append((start, tick, 0, 0, 0, start - 16))
            begin = len(trace)
            for actor in (1, 2, 2, 2, 2, 3, 4, 5, 6, 7, 8):
                start += 1_000
                tick += 100
                trace.append((start, tick, 0, 0, (2 << 32) | (actor << 8) | 4, start - 16))
            serviced = 255 ^ (1 << (2 + window % 2))
            windows.append((window, begin, len(trace), serviced, 3, 4))
        trace.append((10 * WINDOW + 32, tick, 0, 0, 0, 10 * WINDOW + 16))
        HEADER.pack_into(raw, 0, MAGIC, 4, len(trace), WINDOW + 32, 10_000, WINDOW + 16)
        for index, row in enumerate(trace):
            ROW.pack_into(raw, HEADER.size + index * ROW.size, *row)
        result = verify_sustained(raw, windows)
        self.assertEqual(result["sustained_windows"], 8)
        self.assertEqual(result["sustained_slot_refusals"], 16)
        self.assertEqual(result["sustained_role_grants"], [8, 32, 8, 8, 8, 8, 8, 8])
        self.assertEqual(result["sustained_role_calls_mask_by_window"], [251, 247] * 4)
        missing_publisher = [(window, begin, end, mask & ~(1 << 3), refused, reads)
                             for window, begin, end, mask, refused, reads in windows]
        with self.assertRaisesRegex(ValueError, "missing sustained decision or publisher syscall"):
            verify_sustained(raw, missing_publisher)
        last = windows[0][2] - 1
        struct.pack_into("<Q", raw, HEADER.size + last * ROW.size + 32, (2 << 32) | (7 << 8) | 4)
        with self.assertRaisesRegex(ValueError, "missing sustained role grant"):
            verify_sustained(raw, windows)

    def test_joint_load_requires_same_window_evidence_and_replays_recovery_gap(self):
        complete = [window for window in range(10, 29) if window != 18]
        replay = {"budget_complete_eight_role_windows": complete,
                  "budget_window_replay": [
                      {"window": window, "upper_ns": 40_000_000,
                       "role_cpu_ns": [23_000_000, 6_000_000], "role_returned_turns": SEC_S_ROLE_TURNS}
                      for window in complete
                  ]}
        audit = {"holds": [15, 16, 17, 18], "drains": [20, 21],
                 "first_read_ns": 15 * WINDOW, "first_ack_ns": 19 * WINDOW + 10}
        io = {"open_writes": {"windows_with_io": [16]},
              "file_fsync": {"windows_with_io": [17, 18, 19], "last_ns": 19 * WINDOW + 9},
              "audit": {"windows_with_flush": [20]}}
        d01 = {16, 17, 18, 19, 20, 21}
        loaded = list(loaded_role_windows(replay))
        overlap = shared_load_overlap(loaded, audit, io, d01)
        self.assertTrue(all(overlap.values()))
        self.assertEqual(overlap["fsync_with_full_audit_and_held_dma"], [17])
        self.assertEqual([row["window"] for row in saturated_windows(replay)], list(range(10, 18)))
        d01.remove(20)
        self.assertEqual(shared_load_overlap(loaded, audit, io, d01)["audit_drain_with_d01_and_held_dma"], [])


def signed_d01_replay(*, ordinary_start=3 * WINDOW, startup_first=None, startup_second=None,
                      startup_actual=(600_000, 200_000), steady_first=None,
                      legacy_startup=False):
    """Build a minimal valid signed D01 trace for the internal interval replay."""
    origin = (WINDOW + 32, 10_000, WINDOW + 16)
    wall, tick = origin[0], origin[1]
    rows, lifetime = [], [0] * 6

    def gap(end, actual=100):
        nonlocal wall, tick
        tick += actual
        rows.append((end, tick, 0, 0, 0, end - 16, 0, 0))
        lifetime[3] += actual
        wall = end

    identities = [(index, 100 + index, 7) for index in range(8)]
    decision_spent = {}
    for window in range(2, 10):
        gap(window * WINDOW + 32)
        decision_index = 0
        for index, (category, domain, base_quota) in enumerate(ROLE_GRANTS):
            start_wall = wall
            if category == 2:
                spent = decision_spent.get(window, 0)
                if legacy_startup and window == 2:
                    # Pre-headroom native D01 replay: 400us prepayments.
                    quota = NATIVE_DECISION_TURN
                    actual = 100_000
                elif ordinary_start is not None and not (0 < ordinary_start <= start_wall):
                    quota = STARTUP_DECISION_DOMAIN_QUOTA - spent
                    if window == 2 and decision_index == 0 and startup_first is not None:
                        quota = startup_first
                    if window == 2 and decision_index == 1 and startup_second is not None:
                        quota = startup_second
                    actual = startup_actual[decision_index] if window == 2 else 100_000
                else:
                    quota = min(NATIVE_DECISION_TURN, DECISION_DOMAIN_QUOTA - spent)
                    if window == 3 and decision_index == 0 and steady_first is not None:
                        quota = steady_first
                    actual = 100_000
                decision_index += 1
            else:
                quota, actual = base_quota, 100
            end = start_wall + actual + (16 if actual >= 1000 else 0)
            tick += actual
            scope = (category + 1) | ((index + 1) << 8) | (domain << 16) | (1 << 32)
            rows.append((end, tick, quota, min((window + 1) * WINDOW, start_wall + 50_000_000),
                         scope, end - 16, identities[index][1], identities[index][2]))
            lifetime[category] += actual
            if category == 2:
                decision_spent[window] = spent + actual
            wall = end
    gap(10 * WINDOW + 32)
    # Mirror the replay's conservative per-window upper bound for the summary.
    spending, upper = {}, {}
    previous_wall, previous_tick = origin[0], origin[1]
    for end, row_tick, *_ in rows:
        actual = row_tick - previous_tick
        start_window, end_window = previous_wall // WINDOW, max(previous_wall, end - 1) // WINDOW
        if start_window != end_window:
            upper[start_window] = max(upper.get(start_window, 0),
                                      spending.get(start_window, 0) + actual)
            spending[end_window] = spending.get(end_window, 0) + actual
            upper[end_window] = max(upper.get(end_window, 0), spending[end_window])
        else:
            spending[start_window] = spending.get(start_window, 0) + actual
            upper[start_window] = max(upper.get(start_window, 0), spending[start_window])
        previous_wall, previous_tick = end, row_tick
    summary = (sum(lifetime), sum(lifetime), max(upper.values()), 0, origin[0], wall, *lifetime)
    return rows, origin, summary, identities, ordinary_start


class SignedDecisionHeadroomTests(unittest.TestCase):
    def replay(self, replay_boundary="same", boundary=3 * WINDOW, **options):
        rows, origin, summary, roles, _ = signed_d01_replay(
            ordinary_start=boundary, **options)
        if replay_boundary == "same":
            replay_boundary = boundary
        return _replay_intervals(rows, origin, summary, signed_roles=roles, native_d01=True,
                                  ordinary_start=replay_boundary)

    def test_startup_grants_allow_600us_and_full_1500us_with_shared_credit(self):
        self.assertEqual(self.replay()["budget_grants_replayed"], 64)
        self.assertEqual(
            self.replay(startup_first=600_000, startup_actual=(300_000, 200_000))[
                "budget_grants_replayed"], 64)
        # Exact 1.5ms first grant (the default) passed; check the two-grant
        # shared credit allows 600us + 900us and still rejects 900us+1.
        self.replay(startup_second=900_000)
        with self.assertRaisesRegex(ValueError, "incorrect role grant|shared decision domain"):
            self.replay(startup_second=900_001)
        with self.assertRaisesRegex(ValueError, "incorrect role grant"):
            self.replay(startup_first=STARTUP_DECISION_DOMAIN_QUOTA + 1)

    def test_post_start_steady_quota_stays_at_500us_and_rejects_over_500us(self):
        with self.assertRaisesRegex(ValueError, "incorrect role grant"):
            self.replay(steady_first=500_001)
        with self.assertRaisesRegex(ValueError, "incorrect role grant"):
            self.replay(steady_first=400_001)

    def test_legacy_no_boundary_replay_keeps_the_old_exact_steady_formula(self):
        # Without the ordinary-start boundary the original exact 400us
        # native-D01 prepayment formula is retained (legacy default).
        self.replay(replay_boundary=None, legacy_startup=True)
        with self.assertRaisesRegex(ValueError, "incorrect role grant"):
            self.replay(replay_boundary=None)


if __name__ == "__main__":
    unittest.main()
