"""Replay captured post-console Coordination bursts against the pacing policy.

PR387 head 141aa336 still failed after the console headroom fix.  The captured
CPU0 windows show the remaining path: after the first Supervisor/console turn,
GENERAL workers publish many short settlement records; every publication or
2ms retry costs a continuous EL1 coordination gap, and one 100ms window reaches
or exceeds the unchanged 2ms KERNEL_COORDINATION_LIMIT_NS.

The fixture keeps the captured window events verbatim:
- runtime-fork window 256 (run 50431434629): 22 settlement turns, 1.703ms
  gaps plus a 312us console turn -> overrun reported as a=68170
  b=25682331584 c=0.
- linux-process window 207 (PR387 head2, run 50432094166): 17 settlement
  turns, 1.681ms gaps plus a 323us console turn -> overrun reported as
  a=5517 b=20784661616 c=0.
- runtime-fork-vm window 417 (run 50431434629): retained prefix only (4096-row
  ring saturated at 41.740907712s); its reported overrun is a=113543 at
  b=41775863888, so the prefix is already 1.237ms before the remaining gap.

This is an arithmetic replay of captured events, not a native timing claim.
The production branch is also exercised by tests/host/test_signed_scheduler_settlement.py.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]


def production_constant(path: str, name: str) -> int:
    source = (ROOT / path).read_text()
    match = re.search(r"const " + name + r":\s*u64\s*=\s*([0-9_]+);", source)
    if match is None:
        raise AssertionError("missing production constant " + name)
    return int(match.group(1).replace("_", ""))


class CoordinationPacingReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads(
            (ROOT / "tests/host/f02_coordination_pacing_windows.json").read_text())
        cls.limit = production_constant(
            "crates/kernel-core/src/control_plane/role_budget_v0199.rs",
            "KERNEL_COORDINATION_LIMIT_NS")
        cls.settlement_wall = production_constant(
            "kernel/src/arch/aarch64/production/signed_resident.rs", "SETTLEMENT_WALL_NS")
        cls.window_ns = production_constant(
            "crates/contracts/src/resource.rs", "CPU_ACCOUNTING_WINDOW_NS")
        cls.pace_threshold = cls.limit * 2 // 3
        cls.fixed_console_headroom = cls.limit * 3 // 4
        cls.min_console_turn = 1_000_000 // 8  # CONSOLE_TURN_NS / 8
        cls.max_outstanding_settlements = 4  # one per CPUS settlement mailbox
        cls.post_stop_allowance = 64_000

    def cases(self):
        return {case["name"]: case for case in self.fixture["cases"]}

    @staticmethod
    def split_cycles(events):
        """Return per-grant cumulative kernel coordination and trailing gap."""
        cumulative, spent = [], 0
        for kind, delta in events:
            if kind == "r":
                cumulative.append(spent)
            else:
                assert kind in ("g", "c")
                spent += delta
        return cumulative, spent - cumulative[-1]

    def test_captured_evidence_reproduces_both_post_console_overruns(self):
        cases = self.cases()
        expected = {
            "runtime-fork-256": (68170, 25682331584),
            "linux-process-207": (5517, 20784661616),
            "runtime-fork-vm-417": (113543, 41775863888),
        }
        for name, (a, b) in expected.items():
            overrun = cases[name]["reported_overrun"]
            self.assertEqual((overrun["a"], overrun["b"], overrun["c"]), (a, b, 0), name)
        for name in ("runtime-fork-256", "linux-process-207"):
            case = cases[name]
            total = case["retained_kernel_coordination"]
            self.assertEqual(total, sum(delta for kind, delta in case["events"]
                                        if kind in ("g", "c")), name)
            self.assertGreater(total, self.limit, name)
            # The reported a is the final captured gap that crossed the limit.
            self.assertEqual(case["events"][-1][0], "g", name)
            self.assertEqual(case["events"][-1][1], case["reported_overrun"]["a"], name)
        # The vm trace saturated its ring at the retained prefix; the reported
        # overrun is later, so only the prefix can be replayed exactly.
        vm = cases["runtime-fork-vm-417"]
        self.assertTrue(vm["trace_saturated"])
        self.assertEqual(vm["retained_kernel_coordination"], 1_236_965)
        self.assertLess(vm["retained_kernel_coordination"], self.limit)
        self.assertEqual(vm["events"][-1][0], "r")  # ring ended right after a turn

    def replay_pacing(self, case):
        """Stop new GENERAL settlements once the non-dynamic gate closes.

        The gate is set by run_tasks() at KERNEL_COORDINATION_LIMIT_NS * 2/3
        for non-dynamic profiles; the worker checks it before every new
        dispatch. At most one settlement per CPUS=4 mailbox can already be
        outstanding, and no new dispatch starts after the gate.
        """
        events, _ = self.admitted_events(case)
        cumulative, trailing_gap = self.split_cycles(events)
        crossed = next((index for index, spent in enumerate(cumulative)
                        if spent >= self.pace_threshold), None)
        self.assertIsNotNone(crossed, case["name"] + ": pacing threshold not reached")
        last = min(crossed + self.max_outstanding_settlements - 1, len(cumulative) - 1)
        stopped_spent = cumulative[last] + min(trailing_gap, self.post_stop_allowance)
        return crossed, last, stopped_spent

    def console_quota(self, pre_spent, high_water):
        """Production console_turn_quota formula with fixed + adaptive headroom."""
        headroom = max(self.fixed_console_headroom, high_water)
        return min(1_000_000, max(0, self.limit - pre_spent - headroom))

    def admitted_events(self, case):
        """Apply adaptive console admission before pacing replay.

        The fixed 3/4 reserve covers a first burst; a captured completed-window
        gap high-water larger than that reserve replaces it. A quota below
        125us is deferred (no console event). Otherwise the full captured
        actual is used only when it fits the new quota; otherwise the quota is
        the worst-case console debit (never the optimistic quota-3/4 bound).
        """
        events = case["events"]
        high_water = case["prior_gap_high_water"]
        pre_spent = 0
        for kind, delta in events:
            if kind == "c":
                quota = self.console_quota(pre_spent, high_water)
                if quota < self.min_console_turn:
                    return [item for item in events if item[0] != "c"], 0
                used = min(delta, quota)
                return [(k, used if k == "c" else d) for k, d in events], used
            pre_spent += delta
        return events, None

    def test_two_thirds_gate_keeps_captured_windows_under_the_unchanged_limit(self):
        # The non-dynamic gate keeps one third of the unchanged 2ms envelope
        # for settlement/publication gaps. The dynamic runtime keeps its
        # original last-quarter gate in production; this replay is the
        # non-dynamic startup-catalog path used by the failing native jobs.
        self.assertEqual(self.pace_threshold, 1_333_333)
        for name in ("runtime-fork-256", "linux-process-207"):
            case = self.cases()[name]
            crossed, last, stopped = self.replay_pacing(case)
            self.assertLess(crossed, len(case["events"]))
            self.assertLess(stopped, self.limit, f"{name}: {stopped}")
            self.assertLessEqual(stopped + 32_000, self.limit,
                                 f"{name}: insufficient pacing margin")
            print(name, "crossed_at_grant", crossed, "settled_before_stop", last,
                  "captured_spent", case["retained_kernel_coordination"],
                  "paced_spent", stopped)

        # The vm prefix has not reached the gate at its ring cutoff. Bound
        # the worst continuation with the largest measured per-cycle gap
        # (132_323ns in that prefix) plus four possible outstanding mailbox
        # settlements and the bounded post-stop allowance.
        vm = self.cases()["runtime-fork-vm-417"]
        cumulative, _ = self.split_cycles(vm["events"])
        max_cycle_gap = max(b - a for a, b in zip(cumulative, cumulative[1:]))
        self.assertEqual(max_cycle_gap, 132_323)
        worst = (self.pace_threshold
                 + self.max_outstanding_settlements * max_cycle_gap
                 + self.post_stop_allowance + 32_000)
        self.assertLess(worst, self.limit, "vm worst continuation still crosses 2ms")
        print("runtime-fork-vm-417 prefix", vm["retained_kernel_coordination"],
              "max_cycle_gap", max_cycle_gap, "worst_after_gate", worst)

    def test_adaptive_high_water_defers_linux_process_window_207_console(self):
        case = self.cases()["linux-process-207"]
        events = case["events"]
        pre = 0
        console = None
        for kind, delta in events:
            if kind == "c":
                console = delta
                break
            pre += delta
        self.assertEqual(pre, 108_629)
        self.assertEqual(console, 323_151)
        quota = self.console_quota(pre, case["prior_gap_high_water"])
        self.assertEqual(case["prior_gap_high_water"], 1_847_991)
        self.assertEqual(quota, 43_380)
        self.assertLess(quota, self.min_console_turn)
        admitted, used = self.admitted_events(case)
        self.assertEqual(used, 0)
        self.assertNotIn("c", [kind for kind, _ in admitted])
        gap_only = sum(delta for kind, delta in events if kind == "g")
        self.assertEqual(gap_only, 1_680_970)
        self.assertLess(gap_only, self.limit)

    def test_adaptive_high_water_keeps_runtime_fork_256_console_within_quota(self):
        case = self.cases()["runtime-fork-256"]
        self.assertEqual(case["prior_gap_high_water"], 1_041_100)
        # Completed-window high-water 1_041_100 is below the fixed 3/4
        # reserve, so the fixed 1_500_000 reserve remains the headroom:
        # 2_000_000 - 104_773 - 1_500_000 = 395_227.
        quota = self.console_quota(104_773, case["prior_gap_high_water"])
        self.assertEqual(quota, 395_227)
        admitted, used = self.admitted_events(case)
        self.assertEqual(used, 311_823, "captured console debit fits and is replayed in full")
        self.assertEqual(sum(delta for kind, delta in admitted if kind == "c"), 311_823)

    def test_production_gate_and_pending_backoff_are_wired_outside_dynamic_trial(self):
        resident = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
        business = (ROOT / "kernel/src/arch/aarch64/production/signed_business.rs").read_text()
        flat = re.sub(r"\s+", " ", resident)
        business_flat = re.sub(r"\s+", " ", business)

        # Pacing gate: non-dynamic profiles use two thirds; the dynamic trial
        # keeps its original three-quarter threshold.
        self.assertIn("let threshold = if cfg!(feature = \"v0303-dynamic-runtime-trial\")", flat)
        self.assertIn("KERNEL_COORDINATION_LIMIT_NS * 3 / 4", flat)
        self.assertIn("KERNEL_COORDINATION_LIMIT_NS * 2 / 3", flat)
        self.assertIn("CONSOLE_GAP_HEADROOM_NS.max(gap_high_water_ns)", flat)
        self.assertIn("let headroom = CONSOLE_GAP_HEADROOM_NS.max(gap_high_water_ns);", flat)
        self.assertIn("fn console_turn_quota( ledger: &Cpu0BudgetLedger, now: u64, gap_high_water_ns: u64, ) -> Option<u64>", flat)
        self.assertIn("let gap_high_water = budget.gap_high_water_ns;", flat)
        self.assertIn("self.note_gap(receipt.actual_ns, end.wall);", flat)
        self.assertIn("self.gap_high_water_ns = self.gap_high_water_ns.max(self.gap_window_ns);", flat)
        # CPU0 publishes the same gate for both kinds of catalog. A mixed
        # RT image must classify the root before withholding any work.
        self.assertRegex(flat, r"#\[cfg\(all\(cyxia_business_package, cyxia_startup_catalog\)\)\]\s*pace_dynamic_dispatch\(&budget\.ledger, now\)\?;")
        self.assertRegex(
            business_flat[business_flat.index("pub(crate) fn worker("):],
            r"#\[cfg\(all\(\s*cyxia_business_package, cyxia_startup_catalog, "
            r"not\(cyxia_business_realtime\)\s*\)\)\]\s*"
            r"if super::signed_resident::dynamic_dispatch_deferred\(now_ns\(\)\) "
            r"\{ drop\(permit\); poll_later\(\); continue; \}",
        )
        self.assertRegex(flat, r"#\[cfg\(all\(cyxia_business_package, cyxia_startup_catalog\)\)\] static DYNAMIC_DISPATCH_RESUME_NS")
        self.assertIn("native_turn::defer_general(", business_flat)
        self.assertLess(business_flat.index("native_turn::defer_general("),
                        business_flat.index("scheduler.dispatch_with_window_headroom(",
                                            business_flat.index("pub(crate) fn worker(")))
        # Every business catalog pays for the resume word.
        self.assertIn("cyxia_business_package, cyxia_startup_catalog))] let bytes = bytes + core::mem::size_of::<AtomicU64>()", flat)

        # Pending retries no longer bypass the measured coordination backoff.
        self.assertNotIn("else if signed_business::settlement_pending()", resident)
        delay = flat[flat.index("let delay = if unfunded"):]
        for tier in ("remaining > KERNEL_COORDINATION_LIMIT_NS / 2",
                     "remaining > KERNEL_COORDINATION_LIMIT_NS / 4",
                     "remaining > KERNEL_COORDINATION_LIMIT_NS / 8"):
            self.assertIn(tier, delay[:1200])
        # The limits and fault path are unchanged.
        self.assertIn("const KERNEL_COORDINATION_LIMIT_NS: u64 = 2_000_000;",
                      (ROOT / "crates/kernel-core/src/control_plane/role_budget_v0199.rs").read_text())
        self.assertIn("V020_SIGNED_RESIDENT_COORD_OVERRUN", resident)
        self.assertIn("Some(FENCED)", resident)


if __name__ == "__main__":
    unittest.main()
