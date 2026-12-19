"""Deterministic replay and source pins for the RT trace drain fairness fix.

The DF04 diagnosis found two interacting causes for `RT_TRACE_LOST`:

* `queue_activity` only tried `queue_realtime_trace` in the Roles drain arm
  when the output queue happened to be empty, and `queue_trace` admitted at
  most one fixed record per call. A 70-90 byte wire frame takes roughly two
  64-byte console turns under the captured slow cadences, so the 128-record
  ring could fill while periodic evidence owned every eligible turn.
* `queue_trace` refused to add anything while a prior frame's suffix was still
  pending, so an already-granted console turn returned to the resident loop
  with quota unspent once a short frame drained.

The production fix:
1. lets trace use every eligible console turn, including turns between the
   periodic progress / CPU / business frames, with a bounded fairness credit
   (`TRACE_DRAIN_BURST`) so evidence cannot be starved;
2. packs several complete trace frames into the unchanged 128-byte
   `OutputQueue` when they fit, without touching a record that does not fit;
3. keeps draining an admitted suffix / refills trace from the remainder of
   the same already-granted console turn until its existing checkpoints stop.

The replay below is a CPU0 turn-by-turn state machine calibrated to the
captured artefacts: per-window console grants (class Coordination slot 0,
window = end_wall // 100ms) come from `V020_SIGNED_CPU_BUDGET_TRACE.bin`, and
one calibrated byte cost converts the granted CPU time into transmitted wire
bytes (console turns only, not the direct startup reports). It is a model, not
a native timing claim; the captured facts it starts from are recorded in
`f02_rt_trace_drain_windows.json` together with their SHA-256 digests.
"""
from __future__ import annotations

from collections import deque
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests/host/f02_rt_trace_drain_windows.json"

# Captured 24-byte transport header + payload + CRC lengths for the trace
# labels (values are fixed by the signed workload: slot/a <= 3, budget <= 30ms,
# release/complete nanoseconds <= 11 digits). `RT_TRACE_LOST` is the longest
# saturated loss report. They only feed the replay arithmetic.
EVENT_BYTES = {
    "release": 71,
    "settle": 63,
    "complete": 72,
    "admit": 59,
    "limit": 64,
    "anchor": 61,
    "tail": 61,
    "stop": 55,
    "lost": 55,
}
# Captured evidence frame lengths (28-byte header included).
EVIDENCE_BYTES = {"progress": 80, "cpu": 90, "business": 74}
# Nine boot/role roster frames sent through queue_ready before queue_activity.
ROSTER_BYTES = (66,) * 7 + (67,) * 2
QUEUE_BYTES = 128
HEADER_PLUS_CRC = 28
TX_BYTES_PER_TURN = 64
PERIOD_WINDOWS = 5  # 500 ms signed RT period in 100 ms accounting windows


def source_text(relative):
    return (ROOT / relative).read_text()


def production_constant(path, name):
    source = source_text(path)
    match = re.search(r"const\s+" + re.escape(name) + r"\s*:\s*u64\s*=\s*([0-9_]+)\s*;", source)
    if match is None:
        raise AssertionError("missing production constant " + name + " in " + path)
    return int(match.group(1).replace("_", ""))


def production_events(scenario):
    """Ordered (kind, production_window) trace events for one replay."""
    anchor = scenario["anchor_window"]
    if scenario["case"] == "periodic":
        events = [("admit", anchor), ("limit", anchor), ("anchor", anchor)]
        for job in range(scenario["jobs"]):
            window = anchor + PERIOD_WINDOWS * job
            events.append(("release", window))
            events.extend([("settle", window)] * scenario["settles_per_job"])
            events.append(("complete", window))
        return sorted(events, key=lambda item: item[1])
    # budget case: the 30 ms job budget is consumed by repeated dispatches,
    # then the native tail and stop reserve are reported.
    events = [("admit", anchor), ("limit", anchor), ("anchor", anchor), ("release", anchor)]
    events += [("settle", window) for window in scenario["budget_settle_windows"]]
    events += [("tail", scenario["budget_tail_window"]),
               ("stop", scenario["budget_stop_window"])]
    return sorted(events, key=lambda item: item[1])


class Replay:
    """Turn-by-turn CPU0 trace/evidence drain state machine.

    `fair=False` reproduces the pre-fix policy (trace only in the Roles-else
    arm, one record per empty-queue admission, no in-turn refill).
    `fair=True` mirrors the production fix: every eligible turn may admit
    trace, bounded by the fairness credit, `queue_trace` packs frames that fit
    the fixed queue, and a granted turn keeps draining/refilling trace until
    the console checkpoints or the queue stop it.
    """

    def __init__(self, scenario, *, fair, burst=1):
        self.scenario = scenario
        self.fair = fair
        self.burst = burst
        self.anchor = scenario["anchor_window"]
        self.cost = scenario["byte_cost_ns"]
        self.grants = {int(w): list(quotas) for w, quotas in scenario["grants"].items()}
        self.windows = sorted(self.grants)
        self.production = production_events(scenario)
        self.production_index = 0
        self.backlog = []
        self.lost = 0
        self.max_backlog = 0
        self.loss_first_window = None
        self.queue = deque()
        self.pending = 0
        self.next_evidence = "Roles"
        self.proof_window = self.windows[0] + 4
        self.started = False
        self.credit = 0
        self.roster = list(ROSTER_BYTES)
        self.delivered = []
        self.progress_windows = []
        self.business = 0
        self.completed = 0
        self.releases = 0
        self.ready_window = None
        self.ready_at_boundary = None
        self.evidence = {"progress": 0, "cpu": 0, "business": 0}

    # -- helpers ---------------------------------------------------------
    def evidence_due(self, window):
        return self.next_evidence != "Roles" or window >= self.proof_window

    def trace_allowed(self, window):
        return (not self.evidence_due(window)) or self.credit < self.burst

    def _push_backlog(self, kind, window):
        if len(self.backlog) >= 128:
            self.lost += 1
            if self.loss_first_window is None:
                self.loss_first_window = window
            return
        self.backlog.append(kind)
        self.max_backlog = max(self.max_backlog, len(self.backlog))

    def _admit_one_trace(self):
        if not self.backlog:
            return False
        kind = self.backlog.pop(0)
        size = EVENT_BYTES[kind]
        self.queue.append([kind, size])
        self.pending += size
        return True

    def _admit_trace_batch(self):
        """Mirror queue_trace: pack complete frames while they fit 128 bytes."""
        admitted = False
        while self.backlog:
            kind = self.backlog[0]
            size = EVENT_BYTES[kind]
            if self.pending + size > QUEUE_BYTES:
                break
            self.backlog.pop(0)
            self.queue.append([kind, size])
            self.pending += size
            admitted = True
        return admitted

    def _finish(self, kind, window):
        self.delivered.append((kind, window))
        if kind in self.evidence:
            self.evidence[kind] += 1
        if kind == "progress":
            self.progress_windows.append(window)
        if kind == "business":
            self.business += 1
        if kind == "complete":
            self.completed += 1
        if kind == "release":
            self.releases += 1
        if self.scenario["case"] == "periodic" and self.ready_window is None:
            if self.completed >= 3 and self.business >= 3 and self.completed == self.releases:
                self.ready_window = window
        if self.scenario["case"] == "budget" and self.ready_window is None:
            if kind == "stop":
                self.ready_window = window

    def _drain(self, budget, window):
        sent = 0
        while budget > 0 and self.queue:
            frame = self.queue[0]
            take = min(budget, frame[1])
            frame[1] -= take
            self.pending -= take
            budget -= take
            sent += take
            if frame[1] == 0:
                self.queue.popleft()
                self._finish(frame[0], window)
            else:
                break
        return sent

    def _admit_at_turn_start(self, window):
        """Queue activity for one empty pending queue; mirrors queue_activity."""
        if self.fair and self.backlog and self.trace_allowed(window):
            self._admit_trace_batch()
            if self.evidence_due(window):
                self.credit += 1
            return
        if self.next_evidence == "Roles" and window >= self.proof_window:
            self.queue.append(["progress", EVIDENCE_BYTES["progress"]])
            self.pending += EVIDENCE_BYTES["progress"]
            self.next_evidence = "Budget"
            self.proof_window = window + 4
            self.credit = 0
        elif self.next_evidence == "Budget":
            self.queue.append(["cpu", EVIDENCE_BYTES["cpu"]])
            self.pending += EVIDENCE_BYTES["cpu"]
            self.proof_window = max(self.proof_window, window + 4)
            self.next_evidence = "Business"
            self.credit = 0
        elif self.next_evidence == "Business":
            self.queue.append(["business", EVIDENCE_BYTES["business"]])
            self.pending += EVIDENCE_BYTES["business"]
            self.proof_window = max(self.proof_window, window + 4)
            self.next_evidence = "Roles"
            self.credit = 0
        else:
            self._admit_one_trace()

    # -- replay ----------------------------------------------------------
    def run(self):
        for window in self.windows:
            while (self.production_index < len(self.production)
                   and self.production[self.production_index][1] <= window):
                kind = self.production[self.production_index][0]
                self._push_backlog(kind, window)
                self.production_index += 1
            before_window_loss = self.lost
            for quota in self.grants[window]:
                cap = int(quota * 0.78 / self.cost)
                if cap <= 0:
                    continue
                # Boot roster: ready_record path, one frame per empty queue.
                if self.roster:
                    while cap > 0 and self.roster:
                        if not self.queue:
                            size = self.roster[0]
                            self.queue.append(["roster", size])
                            self.pending += size
                        take = min(cap, self.queue[0][1])
                        self.queue[0][1] -= take
                        self.pending -= take
                        cap -= take
                        if self.queue[0][1] == 0:
                            self.queue.popleft()
                            self.roster.pop(0)
                        if cap <= 0:
                            break
                    if self.roster:
                        continue
                    self.started = True
                    self.proof_window = window + 4
                    if cap <= 0:
                        continue
                if self.pending == 0:
                    self._admit_at_turn_start(window)
                remaining = cap
                if not self.fair:
                    self._drain(min(remaining, TX_BYTES_PER_TURN), window)
                else:
                    while remaining > 0:
                        sent = self._drain(min(remaining, TX_BYTES_PER_TURN), window)
                        remaining -= sent
                        if remaining <= 0:
                            break
                        if self.pending == 0:
                            if (not self.backlog or not self.trace_allowed(window)):
                                break
                            if not self._admit_trace_batch():
                                break
                            if self.evidence_due(window):
                                self.credit += 1
                        elif sent == 0:
                            break
            if self.lost > before_window_loss and self.loss_first_window is None:
                self.loss_first_window = window
        if self.scenario["case"] == "budget":
            self.ready_window = next(
                (w for kind, w in self.delivered if kind == "stop"), None)
        return self


def load_scenarios():
    data = json.loads(FIXTURE.read_text())
    return {scenario["name"]: scenario for scenario in data["scenarios"]}


class TraceDrainFairnessReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios = load_scenarios()
        cls.evidence_windows = production_constant(
            "kernel/src/arch/aarch64/production/signed_resident.rs", "EVIDENCE_WINDOWS")
        cls.burst = int(re.search(
            r"const TRACE_DRAIN_BURST: u8 = (\d+);",
            source_text("kernel/src/arch/aarch64/production/signed_resident.rs"))[1])

    def replay(self, name, fair):
        return Replay(self.scenarios[name], fair=fair, burst=self.burst).run()

    # ---- captured facts -------------------------------------------------
    def test_fixture_pins_the_captured_d3_d4_and_case_facts(self):
        d3 = self.scenarios["d3-periodic-off-slow"]["expected_capture"]
        d4 = self.scenarios["d4-periodic-off-stop-cont"]["expected_capture"]
        d2 = self.scenarios["d2-periodic-on"]["expected_capture"]
        budget = self.scenarios["d4-budget-off"]["expected_capture"]
        # a4 attempt3 periodic-off: slow cadence, 42 reported losses, 1 stop.
        self.assertEqual(d3["progress_windows"], [372, 386, 397, 412, 426, 438, 450])
        self.assertEqual(d3["rt_lost_reported"], 42)
        self.assertEqual(d3["rt_delivered_non_loss"], 4)
        self.assertEqual((d3["stops"], d3["conts"]), (1, 0))
        # a4 attempt4 periodic-off: 20 stop / 18 cont waiting for a complete
        # frame, 3 reported losses, 4 releases vs 3 completes delivered.
        self.assertEqual((d4["stops"], d4["conts"]), (20, 18))
        self.assertEqual(d4["rt_lost_reported"], 3)
        self.assertEqual(d4["rt_delivered_non_loss"], 23)
        self.assertEqual(d4["probe_completed"], 25)
        self.assertEqual(len(d4["progress_windows"]), 12)
        # a4 attempt2 periodic-on: 75 stop / 73 cont, 2 losses, 32 jobs.
        self.assertEqual((d2["stops"], d2["conts"]), (75, 73))
        self.assertEqual(d2["rt_lost_reported"], 2)
        self.assertEqual(d2["probe_completed"], 32)
        # a4 attempt4 budget-off: 32 records delivered, no loss, RT_STOP at end.
        self.assertEqual(budget["rt_lost_reported"], 0)
        self.assertEqual(budget["rt_delivered_non_loss"], 32)
        self.assertEqual(budget["probe_completed"], 0)
        # Fixture digests identify the captured raw inputs.
        for fact in (d3, d4, d2, budget):
            self.assertEqual(len(fact["serial_bin_sha256"]), 64)
            self.assertEqual(len(fact["budget_trace_sha256"]), 64)

    # ---- D3 slow cadence ------------------------------------------------
    def test_d3_slow_cadence_replay_improves_but_documents_residual(self):
        scenario = self.scenarios["d3-periodic-off-slow"]
        old = self.replay("d3-periodic-off-slow", fair=False)
        new = self.replay("d3-periodic-off-slow", fair=True)
        captured = scenario["expected_capture"]
        # Old policy reproduces the captured slow proof cadence and overflow.
        self.assertEqual(len(old.progress_windows), 7)
        for expected, actual in zip(captured["progress_windows"], old.progress_windows):
            self.assertLessEqual(abs(expected - actual), 10,
                                 f"old D3 progress cadence drifted: {old.progress_windows}")
        old_rt = sum(1 for k, _ in old.delivered if k in EVENT_BYTES)
        self.assertEqual(old_rt, captured["rt_delivered_non_loss"])
        self.assertGreater(old.lost, 0)
        self.assertEqual(len(old.backlog), 128, "old policy fills the fixed ring")
        # New policy drains trace from more turns and takes the full granted
        # turn, but the D3 service capacity is still below the 13 events/s
        # production rate. This is the owner-decision residual, not a pass.
        new_rt = sum(1 for k, _ in new.delivered if k in EVENT_BYTES)
        self.assertGreater(new_rt, old_rt * 2)
        self.assertLess(new.lost, old.lost)
        self.assertGreater(new.lost, 0,
                           "D3 residual: fairness alone cannot bound the slowest cadence")
        self.assertEqual(len(new.backlog), 128)
        # Evidence is not starved: all three periodic evidence classes still run.
        self.assertGreaterEqual(new.evidence["progress"], 3)
        self.assertGreaterEqual(new.evidence["business"], 3)
        self.assertGreaterEqual(new.evidence["cpu"], 3)

    # ---- D4 20 stop/cont waiting for a complete frame -------------------
    def test_d4_stop_cont_replay_reaches_ready_before_loss(self):
        scenario = self.scenarios["d4-periodic-off-stop-cont"]
        old = self.replay("d4-periodic-off-stop-cont", fair=False)
        new = self.replay("d4-periodic-off-stop-cont", fair=True)
        captured = scenario["expected_capture"]
        # Old policy reproduces the captured cadence, the 3 completes vs 4
        # releases race and the three reported losses.
        self.assertIn(len(old.progress_windows), (len(captured["progress_windows"]),
                                                  len(captured["progress_windows"]) + 1))
        for expected, actual in zip(captured["progress_windows"], old.progress_windows):
            self.assertLessEqual(abs(expected - actual), 8,
                                 f"old D4 progress cadence drifted: {old.progress_windows}")
        self.assertEqual(old.lost, captured["rt_lost_reported"])
        self.assertEqual(old.completed, 3)
        self.assertEqual(old.releases, 4)
        self.assertIsNotNone(old.ready_window)
        # The ready prefix appeared at 3 completes but the 4th release
        # invalidated it before the freeze loop could stop (20 stop/18 cont);
        # overflow was observed after that invalidation, as in the capture.
        self.assertLess(old.ready_window, old.loss_first_window)
        # New policy keeps something in reserve: no overflow, more complete
        # frames and an earlier ready-complete boundary before the old loss.
        new_rt = sum(1 for k, _ in new.delivered if k in EVENT_BYTES)
        old_rt = sum(1 for k, _ in old.delivered if k in EVENT_BYTES)
        self.assertGreater(new_rt, old_rt * 2)
        self.assertEqual(new.lost, 0)
        self.assertLess(new.max_backlog, 128)
        self.assertIsNotNone(new.ready_window)
        self.assertLess(new.ready_window, old.ready_window)
        self.assertLess(new.ready_window, captured["progress_windows"][-1])
        self.assertGreaterEqual(new.evidence["progress"], 3)
        self.assertGreaterEqual(new.evidence["business"], 3)
        self.assertGreaterEqual(new.evidence["cpu"], 3)
        # The D4 capture needed 20 stop/18 cont rounds while waiting for a
        # complete frame; the fix reaches a ready boundary in fewer than 20
        # 500 ms job rounds, without ever entering the overflow branch.
        self.assertEqual((captured["stops"], captured["conts"]), (20, 18))
        ready_round = (new.ready_window - scenario["anchor_window"]) // PERIOD_WINDOWS + 1
        self.assertLess(ready_round, captured["stops"])

    # ---- the three registered RUN_CASES ---------------------------------
    def test_three_run_cases_keep_evidence_and_avoid_new_loss(self):
        cases = {
            "periodic-on": "d2-periodic-on",
            "periodic-off": "d4-periodic-off-stop-cont",
            "budget-off": "d4-budget-off",
        }
        for case, name in cases.items():
            with self.subTest(case=case):
                scenario = self.scenarios[name]
                old = self.replay(name, fair=False)
                new = self.replay(name, fair=True)
                self.assertEqual(new.lost, 0, f"{case}: new policy must not lose trace")
                if case == "budget-off":
                    self.assertEqual(old.lost, 0, "budget control had no captured loss")
                if scenario["case"] == "periodic":
                    # The ready-complete boundary and all three evidence
                    # classes are reached before the replay ends.
                    self.assertIsNotNone(new.ready_window)
                    self.assertGreaterEqual(new.evidence["progress"], 3)
                    self.assertGreaterEqual(new.evidence["business"], 3)
                    self.assertGreaterEqual(new.evidence["cpu"], 3)
                    self.assertLess(new.max_backlog, 128)
                else:
                    # Budget case: the RT_STOP record is delivered and two
                    # post-stop ordinary progress samples follow it.
                    stops = [w for kind, w in new.delivered if kind == "stop"]
                    self.assertEqual(len(stops), 1)
                    after = [w for w in new.progress_windows if w > stops[0]]
                    self.assertGreaterEqual(len(after), 2,
                                            f"budget: post-stop progress samples {after}")
                    self.assertGreaterEqual(new.evidence["business"], 2)
                # periodic-on replay is calibrated against captured facts; its
                # old policy sits near the ring limit while new policy clears.
                if case == "periodic-on":
                    self.assertGreaterEqual(old.max_backlog, 118)
                    self.assertGreater(new.evidence["progress"], 0)

    # ---- source pins ----------------------------------------------------
    def test_fixed_capacity_and_budget_constants_are_unchanged(self):
        resident = source_text("kernel/src/arch/aarch64/production/signed_resident.rs")
        realtime = source_text("kernel/src/arch/aarch64/production/signed_business/realtime.rs")
        observation = source_text("kernel/src/arch/aarch64/production/signed_business/realtime/observation.rs")
        console = source_text("kernel/src/arch/aarch64/production/resident.rs")
        budget = source_text("crates/kernel-core/src/control_plane/role_budget_v0199.rs")
        flat_resident = re.sub(r"\s+", " ", resident)

        # Fixed trace capacity and loss ledger stay exactly as designed.
        self.assertIn("const RECORDS: usize = 128;", realtime)
        self.assertIn("static TRACES: [Trace<RECORDS>; CPUS]", realtime)
        self.assertIn("const TX_BYTES_PER_TURN: usize = 64;", console)
        self.assertIn("const KERNEL_COORDINATION_LIMIT_NS: u64 = 2_000_000;", budget)
        self.assertEqual(self.evidence_windows, 4)
        self.assertEqual(self.burst, 1)
        # Console quota, its 3/4 gap headroom and the MIN floor are unchanged.
        self.assertIn("const CONSOLE_TURN_NS: u64 = 1_000_000;", resident)
        self.assertIn("const CONSOLE_GAP_HEADROOM_NS: u64 = KERNEL_COORDINATION_LIMIT_NS * 3 / 4;", resident)
        self.assertIn("const MIN_CONSOLE_TURN_NS: u64 = CONSOLE_TURN_NS / 8;", resident)
        self.assertIn(
            "let headroom = CONSOLE_GAP_HEADROOM_NS.max(gap_high_water_ns);", flat_resident)
        self.assertIn("let quota = CONSOLE_TURN_NS.min(available.saturating_sub(headroom));",
                      flat_resident)
        self.assertIn("(quota >= MIN_CONSOLE_TURN_NS).then_some(quota)", flat_resident)
        # Loss observation semantics: a failed sink never retires the record;
        # loss is reported before retained records and only after admission.
        self.assertIn("let report_loss =", observation)
        self.assertIn("loss_pending && (read == written || !self.last_was_loss.load(Ordering::Relaxed));",
                      re.sub(r"\s+", " ", observation))
        self.assertIn("sink(event)?;", observation)
        self.assertIn("self.reported_loss.store(lost, Ordering::Relaxed);", observation)
        self.assertIn('8 => "RT_TRACE_LOST",', realtime)
        self.assertIn("self.read.store(read + 1, Ordering::Release);", observation)

    def test_trace_is_eligible_on_every_turn_with_bounded_evidence_fairness(self):
        resident = source_text("kernel/src/arch/aarch64/production/signed_resident.rs")
        realtime = source_text("kernel/src/arch/aarch64/production/signed_business/realtime.rs")
        flat_resident = re.sub(r"\s+", " ", resident)
        flat_realtime = re.sub(r"\s+", " ", realtime)

        # queue_activity checks realtime trace before the evidence match, with
        # the bounded credit helper; progress is still never deferred.
        activity = flat_resident[flat_resident.index("fn queue_activity("):
                                 flat_resident.index("fn queue_progress(")]
        self.assertIn("fn trace_evidence_due(", flat_resident)
        self.assertIn("fn trace_drain_allowed(", flat_resident)
        self.assertIn("!trace_evidence_due(next, window, proof_window) || credit < TRACE_DRAIN_BURST",
                      flat_resident)
        trace_at = activity.index("if signed_business::realtime_trace_pending()")
        match_at = activity.index("match *next {")
        self.assertLess(trace_at, match_at,
                        "trace must be eligible before the periodic evidence match")
        self.assertIn("trace_drain_allowed(next, window, *proof_window, *trace_credit)", activity)
        self.assertIn("signed_business::queue_realtime_trace(pending)?;", activity)
        # Recovery reports keep their reserved Roles-drain slot.
        recovery_at = activity.index("if queue_recovery_report(pending)?")
        self.assertLess(recovery_at, trace_at)
        self.assertIn("EvidenceFrame::Roles if window >= *proof_window => {", activity)
        self.assertIn("queue_progress(tasks, window, pending)?;", activity)
        self.assertIn("*proof_window = (*proof_window).max(window + EVIDENCE_WINDOWS);", activity)
        # The burst credit resets whenever progress/CPU/business emits, so the
        # evidence sequence cannot be starved.
        self.assertGreaterEqual(activity.count("*trace_credit = 0;"), 3)

        # The granted-turn refill loop follows the existing poll/drain path and
        # stops on the same console_turn checkpoints and fairness predicate.
        self.assertIn("resident::poll_console_before(", flat_resident)
        self.assertIn("if !signed_business::realtime_trace_pending() "
                      "|| !trace_drain_allowed( &next_evidence, window, proof_window, trace_credit, ) "
                      "|| !console_turn.permitted(resident::ConsoleStep::Encode)", flat_resident)
        self.assertIn("signed_business::queue_realtime_trace(pending)", flat_resident)
        self.assertIn("resident::drain_console_before( &mut uart, pending, &mut |step| "
                      "console_turn.permitted(step), );", flat_resident)
        self.assertIn("console_turn.encoded(pending.pending());", flat_resident)
        # trace_credit is a per-resident-loop local; there is no new global
        # ledger, queue or writer.
        self.assertIn("let mut trace_credit: u8 = 0;", flat_resident)
        self.assertIn("&mut trace_credit,", flat_resident)

        # queue_trace packs complete frames while the fixed 128-byte queue has
        # room and leaves a non-fitting record in its ring (no false loss).
        self.assertIn("if pending.pending() + 28 + payload.len() > 128 {", flat_realtime)
        self.assertIn("return Err(Admission::Full);", flat_realtime)
        self.assertIn("enum Admission {", flat_realtime)
        self.assertIn("loop { let first = NEXT_QUEUE.load(Ordering::Relaxed) % CPUS;", flat_realtime)
        self.assertIn("NEXT_QUEUE.store((slot + 1) % CPUS, Ordering::Relaxed);", flat_realtime)
        self.assertIn("TRACES[slot].try_deliver(slot, |event| {", flat_realtime)
        self.assertNotIn("pending.pending() != 0 {\n        return Ok(());", realtime)


if __name__ == "__main__":
    unittest.main()
