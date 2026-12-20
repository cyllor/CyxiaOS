"""Replay realtime evidence-frame cadence with sparse console turns.

RT default periodic-off/budget-off runs emit RT_ADMIT/RT_LIMIT but no
RT_ANCHOR/RT_RELEASE/RT_COMPLETE/RT_STOP because the trace drain lives in the
Roles evidence arm. With the console headroom fix, console turns are sparse
(roughly one per window), so the progress/Budget/Business sequence takes more
windows than EVIDENCE_WINDOWS=4. The first fix refreshed proof_window as
Budget and Business frames advanced, so a full evidence cycle could still
reach the Roles drain arm at spacing 2-3.

OW05 addresses the remaining fixed point at slow cadence: when a console turn
leaps EVIDENCE_WINDOWS or more windows, the refreshed proof_window expires
before every Roles turn (progress@W, CPU@W+4, business@W+8,
Roles@W+12), so the progress arm won unconditionally and the Roles fallback
never drained recovery reports or realtime trace. `queue_activity` now carries
a bounded runtime fair-drain credit: progress, CPU and business evidence each
replenish one recovery/RT-trace drain slot (at most three pending), and due
Roles turns spend them one frame at a time before progress must run again.
A fast-cadence natural Roles drain clears the credit so its evidence schedule
is unchanged. The entire fairness state and every arm change are gated by
`#[cfg(cyxia_business_realtime)]`: non-realtime builds (`cyxia_business_package`
without realtime, e.g. runtime-parallel) compile the original due-progress,
Budget/Business refresh and recovery-only natural fallback arms unchanged.
Recovery reports keep the first drain slot (`CONTROL_FENCED` / `ROLE_STOP`
stay visible first); recovery and realtime trace alternate while both remain
pending, so neither source can hide the other. Each console turn still queues
at most one frame and no loop was added inside the already-granted turn.

The tests are deterministic state-machine/source-level replays, not a native
timing or QEMU run claim.
"""
from __future__ import annotations

from pathlib import Path
import os
import re
import subprocess
import tempfile
import unittest

from tests.host.test_signed_startup_wait import function


ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))
HARNESS = ROOT / "tests/host/f02_evidence_fairness_harness.rs.in"


def resident_source():
    return (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()


def evidence_windows():
    return int(re.search(r"const EVIDENCE_WINDOWS: u64 = (\d+);", resident_source())[1])


def harness_source():
    """Extract the production fair-drain state machine into the Rust replay."""
    source = resident_source()
    production = "\n".join((
        function(source, "struct DrainFairness {"),
        function(source, "impl DrainFairness {"),
        function(source, "fn queue_drain_frame("),
        "#[derive(Clone, Copy)]\n" + function(source, "enum EvidenceFrame {"),
        function(source, "fn queue_activity("),
        re.search(r"const EVIDENCE_WINDOWS: u64 = \d+;", source)[0],
        re.search(r"const DRAIN_CREDIT_MAX: u8 = \d+;", source)[0],
    ))
    return HARNESS.read_text().replace("// ACTUAL_PRODUCTION", production)


def strip_realtime_gated(activity):
    """Return the non-realtime compiled view of extracted queue_activity.

    Removes each item guarded by #[cfg(cyxia_business_realtime)] (parameter,
    if statement, block or statement). The consumer is only compiled without
    cyxia_business_realtime; this is a source-level cross-check next to the
    real non-realtime Rust harness compile.
    """
    lines = activity.splitlines(keepends=True)
    out = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.strip() != "#[cfg(cyxia_business_realtime)]":
            out.append(line)
            index += 1
            continue
        index += 1
        while index < len(lines) and (
            not lines[index].strip() or lines[index].lstrip().startswith("//")
        ):
            index += 1
        if index >= len(lines):
            break
        first = lines[index].strip()
        if first.endswith(","):
            # cfg-gated function parameter.
            index += 1
            continue
        if "{" in first or first.startswith("if "):
            depth = 0
            started = False
            while index < len(lines):
                body = lines[index]
                depth += body.count("{") - body.count("}")
                if "{" in body:
                    started = True
                index += 1
                if started and depth == 0:
                    break
            continue
        # Simple statement: consume through its semicolon.
        while index < len(lines):
            if ";" in lines[index]:
                index += 1
                break
            index += 1
    return "".join(out)


class RtEvidenceDrainReplay(unittest.TestCase):
    def evidence_windows(self):
        return evidence_windows()

    def replay(self, progress_window, turn_spacing, refresh):
        """Walk one evidence cycle after a progress frame.

        Returns (drained_roles_else, next_progress_window_or_None, turns).
        Each console turn delivers at most one evidence frame, in the
        production order Roles->Budget->Business->Roles. This models the
        pre-credit fast-cadence schedule (spacing 2-3), where the natural
        Roles drain slot already ran below proof_window.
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
        self.assertEqual(flat.count(refresh), 3,
                         "Budget, Business and the CPU0 GENERAL frame must each refresh proof_window")
        # Refresh is in the Budget arm, before next=Business; in the Business
        # arm, before next=Cpu0Business; and in the CPU0 GENERAL arm before
        # next=Roles.
        budget = flat[flat.index("EvidenceFrame::Budget => {"):flat.index("EvidenceFrame::Business => {")]
        business = flat[flat.index("EvidenceFrame::Business => {"):flat.index("EvidenceFrame::Cpu0Business => {")]
        cpu0 = flat[flat.index("EvidenceFrame::Cpu0Business => {"):flat.index("EvidenceFrame::Roles => {")]
        self.assertIn(refresh, budget)
        self.assertIn("*next = EvidenceFrame::Business;", budget)
        self.assertIn(refresh, business)
        self.assertIn("*next = EvidenceFrame::Cpu0Business;", business)
        self.assertIn(refresh, cpu0)
        self.assertIn("*next = EvidenceFrame::Roles;", cpu0)
        self.assertIn("signed_business::cpu0_progress()", cpu0)
        self.assertIn("V0303_CPU0_GENERAL_PROGRESS", cpu0)
        # Both drains still share the existing bounded, CPU-accounted console
        # path through one fair-drain helper; no new writer or budget.
        drain = function(source, "fn queue_drain_frame(")
        self.assertIn("queue_recovery_report(pending)?;", drain)
        self.assertIn("signed_business::queue_realtime_trace(pending)?;", drain)
        self.assertIn("EvidenceFrame::Roles if window >= *proof_window => {", flat)
        self.assertIn("queue_progress(tasks, window, pending)?;", flat)
        # The console headroom contract that made turns sparse is unchanged.
        self.assertEqual(self.evidence_windows(), 4)

    def test_production_runtime_fair_drain_credit_is_bounded_and_one_frame(self):
        source = resident_source()
        activity = function(source, "fn queue_activity(")
        drain = function(source, "fn queue_drain_frame(")
        fairness = function(source, "struct DrainFairness {")
        methods = function(source, "impl DrainFairness {")
        self.assertIn("credit: u8", fairness)
        self.assertIn("prefer_trace: bool", fairness)
        # One credit per evidence frame, bounded by DRAIN_CREDIT_MAX, and
        # consumed one per due Roles turn; natural fast-cadence drains clear it.
        self.assertEqual(
            int(re.search(r"const DRAIN_CREDIT_MAX: u8 = (\d+);", source)[1]), 3
        )
        self.assertIn("saturating_add(1).min(DRAIN_CREDIT_MAX)", methods)
        self.assertIn("saturating_sub(1)", methods)
        self.assertIn("self.credit = 0;", methods)
        self.assertIn("fn prefer_trace_next(", methods)
        self.assertIn("fn grant(&mut self)", methods)
        self.assertIn("fn consume(&mut self)", methods)
        self.assertIn("fn clear(&mut self)", methods)
        # A due Roles turn spends at most one credit on one drain frame; the
        # next due Roles turn still reaches progress.
        self.assertIn(
            "if fairness.credit != 0 && queue_drain_frame(fairness, pending)? {",
            activity,
        )
        self.assertEqual(activity.count("fairness.grant();"), 4,
                         "progress, Budget, Business and CPU0 each replenish one credit")
        natural = activity[activity.index("EvidenceFrame::Roles => {"):]
        self.assertIn("queue_drain_frame(fairness, pending)?;", natural)
        self.assertIn("fairness.clear();", natural)
        # No loop or extra per-grant work: exactly one drain source is called
        # per invocation, and queue_activity is defined once with one call site.
        for body in (activity, drain):
            code = re.sub(r"//[^\n]*", "", body)
            for loop in ("loop {", "while ", "for "):
                self.assertNotIn(loop, code)
        self.assertNotIn("console_turn", activity)
        self.assertEqual(source.count("queue_activity("), 3,
                         "one definition plus the cfg-split RT/non-RT call site")

    def test_fairness_is_gated_to_realtime_and_non_realtime_arms_are_original(self):
        source = resident_source()
        activity = function(source, "fn queue_activity(")
        flat = re.sub(r"\s+", " ", source)
        flat_activity = re.sub(r"\s+", " ", activity)
        for item in (
            "#[cfg(cyxia_business_realtime)] const DRAIN_CREDIT_MAX: u8 = 3;",
            "#[cfg(cyxia_business_realtime)] struct DrainFairness {",
            "#[cfg(cyxia_business_realtime)] impl DrainFairness {",
            "#[cfg(cyxia_business_realtime)] fn queue_drain_frame(",
            "#[cfg(cyxia_business_realtime)] let mut drain_fairness = DrainFairness::new();",
        ):
            self.assertIn(item, flat)
        self.assertIn(
            "#[cfg(cyxia_business_realtime)] fairness: &mut DrainFairness,",
            flat_activity,
        )
        self.assertIn(
            "#[cfg(cyxia_business_realtime)] let result = queue_activity(",
            flat,
        )
        self.assertIn(
            "#[cfg(not(cyxia_business_realtime))] let result = queue_activity(",
            flat,
        )
        # The non-realtime compiled view has no fairness state or drain helper:
        # due Roles still runs progress, Budget/Business still refresh proof,
        # and the natural Roles fallback is the original recovery-only call.
        stripped = strip_realtime_gated(activity)
        self.assertNotIn("fairness", stripped)
        self.assertNotIn("queue_drain_frame", stripped)
        self.assertNotIn("prefer_trace", stripped)
        self.assertNotIn("DRAIN_CREDIT_MAX", stripped)
        self.assertIn("queue_progress(tasks, window, pending)?;", stripped)
        self.assertIn("*proof_window = window + EVIDENCE_WINDOWS;", stripped)
        self.assertIn("*next = EvidenceFrame::Budget;", stripped)
        self.assertIn("budget.queue_evidence(pending)?;", stripped)
        self.assertIn("signed_business::progress()", stripped)
        self.assertIn("signed_business::cpu0_progress()", stripped)
        self.assertIn("queue_recovery_report(pending)?;", stripped)
        self.assertIn(
            "#[cfg(all(not(cyxia_business_realtime), cyxia_startup_catalog))]",
            stripped,
        )
        self.assertNotIn("pending.pending() == 0", stripped)


class EvidenceFairnessHarness(unittest.TestCase):
    """Compile and run the extracted production queue_activity state machine."""

    def run_harness(self, realtime):
        with tempfile.TemporaryDirectory(prefix="cyx-evidence-fairness-") as temporary:
            directory = Path(temporary)
            source, binary = directory / "evidence_fairness.rs", directory / "evidence_fairness"
            source.write_text(harness_source())
            command = [
                os.environ.get("RUSTC", "rustc"), "--edition=2024", "-O", "--test",
                "--cfg", "cyxia_business_package",
                "--cfg", "cyxia_startup_catalog",
            ]
            if realtime:
                command.append("--cfg")
                command.append("cyxia_business_realtime")
            command.extend([str(source), "-o", str(binary)])
            built = subprocess.run(command, text=True, capture_output=True, timeout=120)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(binary), "--nocapture", "--test-threads=1"],
                                 text=True, capture_output=True, timeout=30)
            print(ran.stdout + ran.stderr, flush=True)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            return ran.stdout

    def test_slow_and_fast_cadence_fairness_realtime(self):
        output = self.run_harness(realtime=True)
        self.assertIn("5 passed; 0 failed", output)

    def test_non_realtime_cfg_keeps_original_schedule(self):
        output = self.run_harness(realtime=False)
        self.assertIn("2 passed; 0 failed", output)


if __name__ == "__main__":
    unittest.main()
