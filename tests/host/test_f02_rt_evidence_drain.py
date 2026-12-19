"""Replay realtime evidence-frame cadence with sparse console turns.

RT default periodic-off/budget-off runs emit RT_ADMIT/RT_LIMIT but no
RT_ANCHOR/RT_RELEASE/RT_COMPLETE/RT_STOP because the trace drain lives in the
Roles evidence arm. With the console headroom fix, console turns are sparse
(roughly one per window), so the progress/Budget/Business sequence takes more
windows than EVIDENCE_WINDOWS=4. Before this fix proof_window expired before
the Roles arm could run, and the progress arm always won. The periodic-on
serial showed progress at windows 257, 266, 274, 283, 292 (delta 8-9), which is
consistent with 2-3 windows per evidence turn.

The fix refreshes proof_window as Budget and Business frames advance, so a
full evidence cycle always reaches the Roles drain arm; progress then resumes
on the next Roles turn within the unchanged EVIDENCE_WINDOWS horizon. This is
a deterministic state-machine replay plus production-source checks, not a
native run claim.
"""
from __future__ import annotations

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]


def resident_source():
    return (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()


class RtEvidenceDrainReplay(unittest.TestCase):
    def evidence_windows(self):
        source = resident_source()
        return int(re.search(r"const EVIDENCE_WINDOWS: u64 = (\d+);", source)[1])

    def replay(self, progress_window, turn_spacing, refresh):
        """Walk one evidence cycle after a progress frame.

        Returns (drained_roles_else, next_progress_window_or_None, turns).
        Each console turn delivers at most one evidence frame, in the
        production order Roles->Budget->Business->Roles.
        """
        windows = [progress_window + k * turn_spacing for k in range(1, 12)]
        # A progress frame at progress_window set next=Budget and proof.
        next_frame = "Budget"
        proof = progress_window + self.evidence_windows()
        turns = []
        for window in windows:
            turns.append((window, next_frame))
            if next_frame == "Budget":
                if refresh:
                    proof = max(proof, window + self.evidence_windows())
                next_frame = "Business"
            elif next_frame == "Business":
                if refresh:
                    proof = max(proof, window + self.evidence_windows())
                next_frame = "Roles"
            else:  # Roles: progress arm wins when window >= proof
                if window >= proof:
                    return False, window, turns
                # Roles drain arm: queue recovery report / realtime trace.
                # next_evidence stays Roles; the next Roles turn can emit
                # progress when the refreshed horizon is reached.
                if window + turn_spacing >= proof:
                    return True, window + turn_spacing, turns
                # Multiple drain turns can run while below proof.
                continue
        return False, None, turns

    def test_sparse_cadence_starves_roles_drain_without_refresh(self):
        # Deterministic replay of the observed 2-3 window console cadence.
        # With spacing=3 the old rule jumps from 257 to 266 (delta 9), matching
        # the captured 257,266,274,283,292 progress serial.
        for spacing in (2, 3):
            drained, next_progress, _ = self.replay(257, spacing, refresh=False)
            self.assertFalse(drained,
                             f"spacing {spacing}: old proof expiry should skip Roles drain")
            self.assertIsNotNone(next_progress)
            if spacing == 3:
                self.assertEqual(next_progress - 257, 9)
            self.assertIn(next_progress - 257, (6, 9))

    def test_refresh_reaches_roles_drain_before_the_next_progress(self):
        for spacing in (2, 3):
            drained, next_progress, turns = self.replay(257, spacing, refresh=True)
            self.assertTrue(drained, f"spacing {spacing}: Roles drain must run")
            self.assertIsNotNone(next_progress)
            self.assertGreaterEqual(next_progress - 257, 8)
            self.assertLessEqual(next_progress - 257, 12)
            # A Roles drain turn is reached strictly before the next progress.
            drain_window = next(window for window, frame in turns if frame == "Roles")
            self.assertLess(drain_window, next_progress)

    def test_production_evidence_cycle_refreshes_proof_and_keeps_both_drains(self):
        source = resident_source()
        flat = re.sub(r"\s+", " ", source)
        refresh = "*proof_window = (*proof_window).max(window + EVIDENCE_WINDOWS);"
        self.assertEqual(flat.count(refresh), 2,
                         "Budget and Business must each refresh proof_window")
        # Refresh is in the Budget arm, before next=Business; and in the
        # Business arm, before next=Roles.
        budget = flat[flat.index("EvidenceFrame::Budget => {"):flat.index("EvidenceFrame::Business => {")]
        business = flat[flat.index("EvidenceFrame::Business => {"):flat.index("EvidenceFrame::Roles => {")]
        self.assertIn(refresh, budget)
        self.assertIn("*next = EvidenceFrame::Business;", budget)
        self.assertIn(refresh, business)
        self.assertIn("*next = EvidenceFrame::Roles;", business)
        # Roles still drains recovery and realtime trace on the same bounded,
        # CPU-accounted console path; no new writer or budget was added.
        roles = flat[flat.index("EvidenceFrame::Roles => {"):]
        self.assertIn("queue_recovery_report(pending)?;", roles)
        self.assertIn("signed_business::queue_realtime_trace(pending)?;", roles)
        self.assertIn("EvidenceFrame::Roles if window >= *proof_window => {", flat)
        self.assertIn("queue_progress(tasks, window, pending)?;", flat)
        # The console headroom contract that made turns sparse is unchanged.
        self.assertEqual(self.evidence_windows(), 4)


if __name__ == "__main__":
    unittest.main()
