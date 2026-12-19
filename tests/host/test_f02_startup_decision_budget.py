"""Replay the a4 rt-default cold-start 500us Decision overruns and the a4
attempt-2 startup baseline that completed.

The fixture holds decoded ``V020_SIGNED_CPU_BUDGET_TRACE`` rows and the parsed
``V020_SIGNED_TURN_PHASE_NS`` / ``V020_SIGNED_SLOWEST_SVC_NS`` /
``V0301_SIGNED_SERVICE_PHASE`` / ``V020_SIGNED_RESIDENT_OVERRUN`` serial
reports for run 50442654053 attempts 1-4 (periodic-on).  Each failing capture
keeps the last row of the preceding window plus every row of the failing
window, so ``actual = cpu_tick - previous cpu_tick`` and the failing turn is
the only Decision charge in its window.

The tests pin the observed arithmetic, the startup Decision pricing in the
current sources, and the real ``Cpu0BudgetLedger`` reserve/settle boundary.
They do not run the kernel or claim a host timing oracle, they do not edit
product source, and they do not turn the observed overrun into a pass: the
serial verdict and the ledger ``overrun`` flag both stay FAIL/true.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_signed_recovery_admission import ledger_source


FIXTURE = Path(__file__).with_name("f02_startup_decision_budget_20261219.json")
ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))
RESIDENT = ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs"
CONTROL = ROOT / "kernel/src/arch/aarch64/production/signed_control.rs"
BUDGET = ROOT / "crates/kernel-core/src/control_plane/role_budget_v0199.rs"

DECISION_LIMIT_NS = 500_000
MAX_WALL_NS = 50_000_000
WINDOW_NS = 100_000_000
CONTROL_DECISION_TURN_NS = 400_000

# Trace scope low byte is class+1 (Decision=3); bits 8..15 are the manifest
# slot index+1; the actor id is the role id (Controller 2, Publisher 8).
EXPECTED = {
    "att1": dict(
        row=2361, actor=2, slot=3, phase=2, used=685_344, syscall=650_778,
        other=34_566, overshoot=185_344, gaps=181_624, error="guest reported failure",
    ),
    "att3": dict(
        row=2415, actor=8, slot=4, phase=1, used=510_963, syscall=470_634,
        other=40_329, overshoot=10_963, gaps=192_434, error="guest reported failure",
    ),
    "att4": dict(
        row=1968, actor=2, slot=3, phase=2, used=546_721, syscall=532_669,
        other=14_052, overshoot=46_721, gaps=91_387, error="guest reported failure",
    ),
}


class StartupDecisionBudget(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(FIXTURE.read_text())
        cls.captures = cls.data["captures"]

    def test_fixture_provenance_and_identity(self):
        self.assertEqual(self.data["run"], 50442654053)
        self.assertEqual(
            self.data["candidate_head"],
            "a4f7d2b33e00ac3e6e343edfcd0f656639f75eaa",
        )
        self.assertEqual(self.data["decision_domain_limit_ns"], DECISION_LIMIT_NS)
        self.assertEqual(self.data["max_wall_ns"], MAX_WALL_NS)
        attempts = {name: cap["attempt"] for name, cap in self.captures.items()}
        self.assertEqual(attempts, {"att1": 1, "att2": 2, "att3": 3, "att4": 4})
        kernels = {cap["kernel_sha256"] for cap in self.captures.values()}
        self.assertEqual(kernels, {self.data["kernel_sha256"]})
        # a4 attempt 2 completed startup and later failed only in the bounded
        # RT trace ring; attempts 1/3/4 fenced during startup.
        self.assertEqual(self.captures["att2"]["error"], "bounded real-time trace overflow")
        for name, expect in EXPECTED.items():
            self.assertEqual(self.captures[name]["error"], expect["error"])
            self.assertTrue(self.captures[name]["serial"]["degraded"])

    def test_overrun_turn_is_a_fresh_window_full_credit_decision_continuation(self):
        for name, expect in EXPECTED.items():
            cap = self.captures[name]
            rows = cap["rows"]
            fail = rows[-1]
            previous = rows[-2]
            scope = fail[5]
            self.assertEqual(fail[0], expect["row"], name)
            self.assertEqual(scope & 0xFF, 3, f"{name}: class+1 must be Decision")
            self.assertEqual((scope >> 8) & 0xFF, expect["slot"], name)
            self.assertEqual((scope >> 16) & 0xFFFF, 1, f"{name}: domain 1")
            self.assertEqual(scope >> 32, 0, f"{name}: continuation turn has no EL0 return")
            self.assertEqual(fail[6], expect["actor"], name)
            self.assertEqual(fail[7], 1, name)
            self.assertEqual(fail[3], DECISION_LIMIT_NS, f"{name}: prepaid the full domain limit")
            actual = fail[2] - previous[2]
            self.assertEqual(actual, expect["used"], name)
            self.assertGreater(actual, fail[3], name)
            self.assertEqual(actual - fail[3], expect["overshoot"], name)
            # deadline = start wall + 50ms, so the fault is a CPU overrun and
            # not a wall-deadline or window-crossing fault.
            self.assertEqual(fail[4], previous[1] + MAX_WALL_NS, name)
            self.assertLess(fail[1], fail[4], name)
            self.assertEqual(fail[1] // WINDOW_NS, previous[1] // WINDOW_NS, name)
            # The slice is the last row of the prior window plus the complete
            # failing window; only the final row is a Decision charge.
            window = fail[1] // WINDOW_NS
            self.assertEqual(rows[0][1] // WINDOW_NS, window - 1, name)
            self.assertTrue(all(row[1] // WINDOW_NS == window for row in rows[1:]), name)
            self.assertEqual(
                [row[0] for row in rows[1:]],
                list(range(rows[0][0] + 1, fail[0] + 1)),
                name,
            )
            decision_rows = [row for row in rows if (row[5] & 0xFF) == 3]
            self.assertEqual(decision_rows, [fail], name)
            for row in rows[1:-1]:
                self.assertEqual((row[3], row[5]), (0, 0), f"{name}: gap row")
            gaps = sum(
                rows[i][2] - rows[i - 1][2]
                for i in range(1, len(rows))
                if (rows[i][5] & 0xFF) == 0
            )
            self.assertEqual(gaps, expect["gaps"], name)
            self.assertLess(gaps, 2_000_000, f"{name}: Coordination stayed under its own cap")

    def test_serial_and_trace_attribute_the_same_0x50_service_phase(self):
        for name, expect in EXPECTED.items():
            cap = self.captures[name]
            rows = cap["rows"]
            actual = rows[-1][2] - rows[-2][2]
            serial = cap["serial"]
            self.assertEqual(
                serial["overrun"],
                {"actor": expect["actor"], "used_ns": actual, "prepaid_ns": DECISION_LIMIT_NS},
                name,
            )
            self.assertEqual(serial["service_phase"]["actor"], expect["actor"], name)
            self.assertEqual(serial["service_phase"]["phase"], expect["phase"], name)
            self.assertEqual(serial["service_phase"]["ns"], expect["syscall"], name)
            self.assertEqual(
                serial["slowest_svc"],
                {"actor": expect["actor"], "number": 0x50, "ns": expect["syscall"]},
                name,
            )
            # V020_SIGNED_TURN_PHASE_NS a=actor b=enter_and_return c=syscalls;
            # b==0 means no lower-EL entry was charged in this continuation.
            self.assertEqual(
                serial["turn_phase"],
                {"actor": expect["actor"], "enter_and_return_ns": 0, "syscall_ns": expect["syscall"]},
                name,
            )
            # The single 0x50 service call is the dominant part of the turn.
            self.assertEqual(actual - serial["slowest_svc"]["ns"], expect["other"], name)
            self.assertTrue(serial["degraded"], name)
            self.assertFalse(serial["deadline_fault"], name)
            self.assertFalse(serial["coord_overrun"], name)
            # The overrun is in startup, before any RT admission.
            self.assertFalse(serial["rt_admit"], name)
            self.assertFalse(serial["rt_limit"], name)
            self.assertFalse(serial["rt_complete"], name)

    def test_attempt2_startup_baseline_shows_only_thin_headroom(self):
        cap = self.captures["att2"]
        turns = cap["startup_decision_turns"]
        serial = cap["serial"]
        self.assertTrue(serial["rt_admit"])
        self.assertTrue(serial["rt_trace_lost"])
        self.assertFalse(serial["degraded"])
        self.assertNotIn("overrun", serial)
        self.assertEqual(cap["runtime_start_row"], 1059)
        self.assertEqual(len(turns), 20)
        self.assertTrue(all(turn[2] <= turn[3] for turn in turns))
        max_used = max(turn[2] for turn in turns)
        self.assertEqual(max_used, 352_256)

        last = turns[-1]
        self.assertEqual(last, [1028, 14_404_575_728, 352_256, 500_000, 0, 3, 2])
        controller_continuations = [
            turn[2] for turn in turns if turn[5] == 3 and turn[4] == 0
        ]
        publisher_continuations = [
            turn[2] for turn in turns if turn[5] == 4 and turn[4] == 0
        ]
        # Phase order for a captured 0x50 is Ingress -> Resolve (-> Copyout):
        # the final Controller continuation is the Resolve step that failed in
        # att1/att4; the preceding one is the Ingress step.  The three
        # Publisher continuations are its Ingress, Resolve and Copyout turns.
        self.assertEqual(controller_continuations[-2:], [54_189, 352_256])
        self.assertEqual(publisher_continuations, [222_282, 156_579, 131_783])
        ingress_baseline = publisher_continuations[0]

        # The normal worst startup turn already spends 70.4% of the whole
        # Decision window and leaves only 1.42x headroom.  The slow-host
        # runs observed on the same kernel/source inflate that turn 1.55x-1.95x
        # and the Publisher Ingress 2.30x, so a fast run is not evidence of
        # headroom.
        self.assertEqual(DECISION_LIMIT_NS * 1000 // max_used, 1419)
        self.assertEqual(DECISION_LIMIT_NS * 1000 // ingress_baseline, 2249)
        self.assertEqual(max_used * 1000 // DECISION_LIMIT_NS, 704)
        self.assertEqual(ingress_baseline * 1000 // DECISION_LIMIT_NS, 444)
        self.assertEqual(EXPECTED["att1"]["used"] * 1000 // max_used, 1945)
        self.assertEqual(EXPECTED["att4"]["used"] * 1000 // max_used, 1552)
        self.assertEqual(EXPECTED["att3"]["used"] * 1000 // ingress_baseline, 2298)
        # The runtime Decision cap (400us) is a different, smaller grant.
        self.assertEqual(CONTROL_DECISION_TURN_NS, 400_000)

    def test_real_decision_ledger_replays_captured_overruns_and_boundary(self):
        program = harness_source(self.data)
        with tempfile.TemporaryDirectory(prefix="cyx-startup-decision-") as directory:
            source = Path(directory) / "decision.rs"
            binary = source.with_suffix("")
            source.write_text(program)
            built = subprocess.run(
                [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                 str(source), "-o", str(binary)],
                text=True, capture_output=True, timeout=120,
            )
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run(
                [str(binary), "--nocapture"], text=True, capture_output=True, timeout=30,
            )
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("8 passed", ran.stdout)
            self.assertIn(
                "startup_headroom_allows_600us_and_1500us_then_restores_500us ... ok",
                ran.stdout,
            )

    def test_source_pins_keep_the_500us_startup_decision_contract(self):
        resident = RESIDENT.read_text()
        control = CONTROL.read_text()
        budget = BUDGET.read_text()
        for text, needle in (
            (budget, "pub const DECISION_DOMAIN_LIMIT_NS: u64 = 500_000;"),
            (budget, "pub const STARTUP_DECISION_DOMAIN_LIMIT_NS: u64 = 1_500_000;"),
            (budget, "pub const KERNEL_COORDINATION_LIMIT_NS: u64 = 2_000_000;"),
            (resident, "const MAX_WALL_NS: u64 = 50_000_000;"),
            (resident, "const CONTROL_STARTUP_EXIT_NS: u64 = 200_000;"),
            (resident, "const CONTROL_STARTUP_REGISTER_INGRESS_NS: u64 = 200_000;"),
            (resident, "const CONTROL_STARTUP_NS: u64 = 2_000_000_000;"),
            (resident, "const CONTROL_DECISION_TURN_NS: u64 = 400_000;"),
        ):
            self.assertIn(needle, text)
        # Staged startup prepays the whole remaining Decision-domain credit to
        # one authorizer; runtime keeps the 400us cap.
        self.assertIn(
            "let turn_limit = if signed_business::is_staged_epoch(policy.boot_epoch()) {\n"
            "            // Startup schedules just one authorizer in each window. The\n"
            "            // existing domain/role/CPU ledger remains the upper bound.\n"
            "            credit\n"
            "        } else {\n"
            "            CONTROL_DECISION_TURN_NS.min(credit)\n"
            "        };",
            resident,
        )
        # Startup headroom is a scoped ledger state: only the staged cold-start
        # await enables it, and the Drop guard restores the prior limit on
        # every return path. `minimum_decision_grant` and `turn` consume the
        # currently effective limit instead of a hard-coded 500us constant.
        self.assertIn(
            "        Some(_) if staged && role == Role::Publisher => decision_limit_ns,",
            resident,
        )
        self.assertIn(
            "        Some(svc)\n"
            "            if staged && svc.startup_register && svc.phase == DecisionServicePhase::Ingress =>\n"
            "        {\n"
            "            CONTROL_STARTUP_REGISTER_INGRESS_NS\n"
            "        }\n"
            "        Some(svc)\n"
            "            if staged && svc.startup_register && svc.phase == DecisionServicePhase::Resolve =>\n"
            "        {\n"
            "            decision_limit_ns\n"
            "        }",
            resident,
        )
        self.assertIn(
            "    let mut budget = StartupDecisionHeadroom::enter(\n"
            "        budget,\n"
            "        signed_business::is_staged_epoch(policy.boot_epoch()),\n"
            "    );",
            resident,
        )
        self.assertIn(
            "        self.budget\n"
            "            .ledger\n"
            "            .set_startup_decision_headroom(self.previous);",
            resident,
        )
        self.assertIn(
            "        let decision_limit_ns = budget.ledger.decision_limit_ns();\n"
            "        let credit = budget.ledger.decision_credit(domain, start.wall)?;",
            resident,
        )
        self.assertIn("        (turn_limit, credit == decision_limit_ns)", resident)
        self.assertIn(
            "                    &tasks[index],\n"
            "                    budget.ledger.decision_limit_ns(),\n"
            "                )",
            resident,
        )
        # The only budget conversion is actual > reserved -> Fault::Budget;
        # the overrun is not clamped, relaxed, or retried.
        self.assertIn(
            "        if receipt.actual_ns > grant.reserved_ns() {\n"
            "            return Err(Fault::Budget {\n"
            "                actor: actor(),\n"
            "                used: receipt.actual_ns,\n"
            "                prepaid: grant.reserved_ns(),\n"
            "            });\n"
            "        }",
            resident,
        )
        self.assertIn(
            '        } => ("V020_SIGNED_RESIDENT_OVERRUN", [actor, used, prepaid]),',
            resident,
        )
        # Phase values read by V0301_SIGNED_SERVICE_PHASE.
        self.assertIn(
            "pub(super) enum DecisionServicePhase {\n"
            "    Ingress = 1,\n"
            "    Resolve = 2,\n"
            "    Copyout = 3,\n"
            "}",
            control,
        )
        self.assertIn(
            "                copy_service_input(caller, call.args[1], &mut input.wire[..len])?;",
            control,
        )
        self.assertIn(
            "                dispatch_copied_service(caller, capabilities, call.args, &input.wire[..len], cap)?;",
            control,
        )


def harness_source(data):
    """Real Cpu0BudgetLedger source plus captured rows and boundary cases."""
    blocks = []
    for name in ("att1", "att3", "att4"):
        rows = data["captures"][name]["rows"]
        body = ",\n".join(
            "            [" + ", ".join(str(value) for value in row) + "]"
            for row in rows
        )
        blocks.append("    // " + name + "\n    &[\n" + body + "\n    ]")
    return ledger_source() + CASES.replace("// CAPTURED_ROWS", ",\n".join(blocks))


CASES = r'''
const CAPTURED_DECISION_ROWS: &[&[[u64; 8]]] = &[
// CAPTURED_ROWS
];

#[test]
fn captured_startup_decision_overruns_close_the_real_ledger() {
    for (case_index, rows) in CAPTURED_DECISION_ROWS.iter().enumerate() {
        let first = rows[0];
        let mut ledger = Cpu0BudgetLedger::new();
        ledger.start_continuous(0, first[1], || Ok(())).unwrap();
        let mut previous_wall = first[1];
        let mut previous_cpu = first[2];
        let mut gaps: u64 = 0;
        let mut decision: Option<u64> = None;
        for row in &rows[1..] {
            let used = row[2].checked_sub(previous_cpu).unwrap();
            assert!(row[1] > previous_wall);
            let scope = row[5];
            match scope & 0xff {
                0 => {
                    assert_eq!((row[3], row[4], scope, row[6]), (0, 0, 0, 0));
                    let receipt = ledger
                        .account_coordination_gap(0, previous_wall, row[1], used)
                        .unwrap();
                    assert!(!receipt.overrun, "case {case_index}: gap is not a fault");
                    assert_eq!(receipt.actual_ns, used);
                    gaps += used;
                }
                3 => {
                    assert_eq!(scope >> 32, 0, "case {case_index}: continuation turn");
                    assert_eq!((scope >> 16) & 0xffff, 1, "case {case_index}: domain 1");
                    assert_eq!(row[3], DECISION_DOMAIN_LIMIT_NS);
                    assert_eq!(row[4], previous_wall + MAX_WALL_NS);
                    assert_eq!(
                        ledger.decision_credit(1, previous_wall).unwrap(),
                        DECISION_DOMAIN_LIMIT_NS,
                        "case {case_index}: failing turn is charged the whole fresh window"
                    );
                    let grant = ledger
                        .reserve(
                            None,
                            None,
                            Class::Decision,
                            1,
                            DECISION_DOMAIN_LIMIT_NS,
                            MAX_WALL_NS,
                            previous_wall,
                            false,
                        )
                        .unwrap();
                    assert_eq!(grant.reserved_ns(), DECISION_DOMAIN_LIMIT_NS);
                    let receipt = ledger.settle(0, grant, used, row[1]).unwrap();
                    assert!(
                        receipt.overrun,
                        "case {case_index}: captured actual must remain an overrun"
                    );
                    assert!(!receipt.crossed_window, "case {case_index}: same window");
                    assert_eq!(receipt.actual_ns, used);
                    assert_eq!(ledger.spent(Class::Decision), used);
                    assert_eq!(ledger.lifetime_spent(Class::Decision), used);
                    assert_eq!(ledger.decision_credit(1, row[1]).unwrap(), 0);
                    assert!(ledger.ordinary_closed());
                    assert_eq!(
                        ledger.reserve(
                            None, None, Class::Decision, 1, 1, MAX_WALL_NS, row[1], false),
                        Err(Error::Denied)
                    );
                    decision = Some(used);
                }
                other => panic!("case {case_index}: unexpected class+1 {other}"),
            }
            previous_wall = row[1];
            previous_cpu = row[2];
        }
        assert_eq!(decision, Some(rows[rows.len() - 1][2] - rows[rows.len() - 2][2]));
        assert_eq!(ledger.spent(Class::Coordination), gaps);
        assert_eq!(ledger.lifetime_spent(Class::Coordination), gaps);
        assert!(ledger.ordinary_closed());
    }
}

#[test]
fn exact_decision_limit_is_not_an_overrun_and_leaves_no_credit() {
    let start = WINDOW_NS;
    let mut ledger = Cpu0BudgetLedger::new();
    ledger.start_continuous(0, start, || Ok(())).unwrap();
    let grant = ledger
        .reserve(None, None, Class::Decision, 1, DECISION_DOMAIN_LIMIT_NS,
                 MAX_WALL_NS, start, false)
        .unwrap();
    let receipt = ledger
        .settle(0, grant, DECISION_DOMAIN_LIMIT_NS, start + 1_000_000)
        .unwrap();
    assert!(!receipt.overrun);
    assert!(!receipt.crossed_window);
    assert!(!ledger.ordinary_closed());
    assert_eq!(ledger.spent(Class::Decision), DECISION_DOMAIN_LIMIT_NS);
    assert_eq!(ledger.decision_credit(1, start + 1_000_000).unwrap(), 0);
    // Advance the continuous cursor exactly as the next sample_gap would.
    let next = start + 2_000_000;
    ledger.account_coordination_gap(0, start + 1_000_000, next, 0).unwrap();
    assert_eq!(
        ledger.reserve(
            None, None, Class::Decision, 1, 1, MAX_WALL_NS, next, false
        ),
        Err(Error::Exhausted)
    );
    assert!(!ledger.ordinary_closed());
}

#[test]
fn one_nanosecond_past_the_decision_limit_is_an_overrun() {
    let start = WINDOW_NS;
    let mut ledger = Cpu0BudgetLedger::new();
    ledger.start_continuous(0, start, || Ok(())).unwrap();
    let grant = ledger
        .reserve(None, None, Class::Decision, 1, DECISION_DOMAIN_LIMIT_NS,
                 MAX_WALL_NS, start, false)
        .unwrap();
    let receipt = ledger
        .settle(0, grant, DECISION_DOMAIN_LIMIT_NS + 1, start + 1_000_000)
        .unwrap();
    assert!(receipt.overrun);
    assert!(ledger.ordinary_closed());
    assert_eq!(ledger.lifetime_spent(Class::Decision), DECISION_DOMAIN_LIMIT_NS + 1);
    let next = start + 2_000_000;
    ledger.account_coordination_gap(0, start + 1_000_000, next, 0).unwrap();
    assert_eq!(
        ledger.reserve(
            None, None, Class::Decision, 1, 1, MAX_WALL_NS, next, false
        ),
        Err(Error::Denied)
    );
}

#[test]
fn runtime_400us_turn_keeps_the_remaining_decision_credit() {
    let start = WINDOW_NS;
    let mut ledger = Cpu0BudgetLedger::new();
    ledger.start_continuous(0, start, || Ok(())).unwrap();
    let grant = ledger
        .reserve(None, None, Class::Decision, 1, 400_000, MAX_WALL_NS, start, false)
        .unwrap();
    let receipt = ledger.settle(0, grant, 400_000, start + 1_000_000).unwrap();
    assert!(!receipt.overrun);
    assert!(!ledger.ordinary_closed());
    assert_eq!(ledger.decision_credit(1, start + 1_000_000).unwrap(), 100_000);
}

#[test]
fn steady_decision_limit_still_refuses_above_500us() {
    let start = WINDOW_NS;
    let mut ledger = Cpu0BudgetLedger::new();
    ledger.start_continuous(0, start, || Ok(())).unwrap();
    assert!(!ledger.startup_decision_headroom());
    assert_eq!(ledger.decision_limit_ns(), DECISION_DOMAIN_LIMIT_NS);
    assert_eq!(ledger.decision_credit(1, start), Ok(DECISION_DOMAIN_LIMIT_NS));
    assert_eq!(
        ledger.reserve(
            None,
            None,
            Class::Decision,
            1,
            DECISION_DOMAIN_LIMIT_NS + 1,
            MAX_WALL_NS,
            start,
            false,
        ),
        Err(Error::Exhausted)
    );
    let grant = ledger
        .reserve(
            None,
            None,
            Class::Decision,
            1,
            DECISION_DOMAIN_LIMIT_NS,
            MAX_WALL_NS,
            start,
            false,
        )
        .unwrap();
    assert_eq!(grant.reserved_ns(), DECISION_DOMAIN_LIMIT_NS);
    let receipt = ledger
        .settle(0, grant, DECISION_DOMAIN_LIMIT_NS, start + 1_000_000)
        .unwrap();
    assert!(!receipt.overrun && !receipt.crossed_window);
    assert_eq!(ledger.decision_credit(1, start + 1_000_000), Ok(0));
}

#[test]
fn startup_headroom_allows_600us_and_1500us_then_restores_500us() {
    let start = WINDOW_NS;
    let mut ledger = Cpu0BudgetLedger::new();
    ledger.start_continuous(0, start, || Ok(())).unwrap();
    ledger.set_startup_decision_headroom(true);
    assert!(ledger.startup_decision_headroom());
    assert_eq!(ledger.decision_limit_ns(), STARTUP_DECISION_DOMAIN_LIMIT_NS);
    assert_eq!(
        ledger.decision_credit(1, start),
        Ok(STARTUP_DECISION_DOMAIN_LIMIT_NS)
    );
    assert_eq!(
        ledger.reserve(
            None,
            None,
            Class::Decision,
            1,
            STARTUP_DECISION_DOMAIN_LIMIT_NS + 1,
            MAX_WALL_NS,
            start,
            false,
        ),
        Err(Error::Exhausted)
    );
    let grant = ledger
        .reserve(
            None,
            None,
            Class::Decision,
            1,
            600_000,
            1_000_000,
            start,
            false,
        )
        .unwrap();
    let receipt = ledger.settle(0, grant, 600_000, start + 600_000).unwrap();
    assert!(!receipt.overrun && !receipt.crossed_window && !ledger.ordinary_closed());
    assert_eq!(ledger.decision_credit(1, start + 600_000), Ok(900_000));
    let remaining = STARTUP_DECISION_DOMAIN_LIMIT_NS - 600_000;
    let grant = ledger
        .reserve(
            None,
            None,
            Class::Decision,
            1,
            remaining,
            remaining,
            start + 600_000,
            false,
        )
        .unwrap();
    let receipt = ledger
        .settle(0, grant, remaining, start + STARTUP_DECISION_DOMAIN_LIMIT_NS)
        .unwrap();
    assert!(!receipt.overrun && !receipt.crossed_window && !ledger.ordinary_closed());
    assert_eq!(
        ledger.spent(Class::Decision),
        STARTUP_DECISION_DOMAIN_LIMIT_NS
    );
    ledger.set_startup_decision_headroom(false);
    assert!(!ledger.startup_decision_headroom());
    assert_eq!(ledger.decision_limit_ns(), DECISION_DOMAIN_LIMIT_NS);
    ledger
        .account_coordination_gap(0, start + STARTUP_DECISION_DOMAIN_LIMIT_NS, 2 * WINDOW_NS, 0)
        .unwrap();
    assert_eq!(
        ledger.decision_credit(1, 2 * WINDOW_NS),
        Ok(DECISION_DOMAIN_LIMIT_NS)
    );
    assert_eq!(
        ledger.reserve(
            None,
            None,
            Class::Decision,
            1,
            DECISION_DOMAIN_LIMIT_NS + 1,
            MAX_WALL_NS,
            2 * WINDOW_NS,
            false,
        ),
        Err(Error::Exhausted)
    );
    let grant = ledger
        .reserve(
            None,
            None,
            Class::Decision,
            1,
            DECISION_DOMAIN_LIMIT_NS,
            MAX_WALL_NS,
            2 * WINDOW_NS,
            false,
        )
        .unwrap();
    let receipt = ledger
        .settle(0, grant, DECISION_DOMAIN_LIMIT_NS, 2 * WINDOW_NS + 500_000)
        .unwrap();
    assert!(!receipt.overrun && !receipt.crossed_window);
}

#[test]
fn exiting_startup_headroom_in_the_same_window_restores_500us_credit() {
    let start = WINDOW_NS;
    let mut ledger = Cpu0BudgetLedger::new();
    ledger.start_continuous(0, start, || Ok(())).unwrap();
    ledger.set_startup_decision_headroom(true);
    let grant = ledger
        .reserve(
            None,
            None,
            Class::Decision,
            1,
            300_000,
            1_000_000,
            start,
            false,
        )
        .unwrap();
    assert!(!ledger.settle(0, grant, 300_000, start + 300_000).unwrap().overrun);
    assert_eq!(ledger.decision_credit(1, start + 300_000), Ok(1_200_000));
    ledger.set_startup_decision_headroom(false);
    assert_eq!(ledger.decision_limit_ns(), DECISION_DOMAIN_LIMIT_NS);
    assert_eq!(ledger.decision_credit(1, start + 300_000), Ok(200_000));
    assert_eq!(
        ledger.reserve(
            None,
            None,
            Class::Decision,
            1,
            200_001,
            MAX_WALL_NS,
            start + 300_000,
            false,
        ),
        Err(Error::Exhausted)
    );
    let grant = ledger
        .reserve(
            None,
            None,
            Class::Decision,
            1,
            200_000,
            MAX_WALL_NS,
            start + 300_000,
            false,
        )
        .unwrap();
    let receipt = ledger
        .settle(0, grant, 200_000, start + 500_000)
        .unwrap();
    assert!(!receipt.overrun && !receipt.crossed_window && !ledger.ordinary_closed());
    assert_eq!(ledger.decision_credit(1, start + 500_000), Ok(0));
}

#[test]
fn startup_settlement_uses_active_limit_and_captured_failures_stay_overruns() {
    for used in [685_344, 510_963, 546_721] {
        let start = WINDOW_NS;
        let mut ledger = Cpu0BudgetLedger::new();
        ledger.start_continuous(0, start, || Ok(())).unwrap();
        let grant = ledger
            .reserve(
                None,
                None,
                Class::Decision,
                1,
                DECISION_DOMAIN_LIMIT_NS,
                MAX_WALL_NS,
                start,
                false,
            )
            .unwrap();
        let receipt = ledger.settle(0, grant, used, start + used).unwrap();
        assert!(receipt.overrun, "captured {used}ns failure must remain an overrun");
        assert!(!receipt.crossed_window);
        assert_eq!(ledger.spent(Class::Decision), used);
        assert!(ledger.ordinary_closed());
    }
    let start = WINDOW_NS;
    let mut ledger = Cpu0BudgetLedger::new();
    ledger.start_continuous(0, start, || Ok(())).unwrap();
    ledger.set_startup_decision_headroom(true);
    let grant = ledger
        .reserve(
            None,
            None,
            Class::Decision,
            1,
            STARTUP_DECISION_DOMAIN_LIMIT_NS,
            MAX_WALL_NS,
            start,
            false,
        )
        .unwrap();
    let receipt = ledger.settle(0, grant, 685_344, start + 685_344).unwrap();
    assert!(!receipt.overrun && !receipt.crossed_window && !ledger.ordinary_closed());
    let remaining = STARTUP_DECISION_DOMAIN_LIMIT_NS - 685_344;
    assert_eq!(ledger.decision_credit(1, start + 685_344), Ok(remaining));
    let grant = ledger
        .reserve(
            None,
            None,
            Class::Decision,
            1,
            remaining,
            remaining,
            start + 685_344,
            false,
        )
        .unwrap();
    let receipt = ledger
        .settle(0, grant, remaining, start + STARTUP_DECISION_DOMAIN_LIMIT_NS)
        .unwrap();
    assert!(!receipt.overrun && !receipt.crossed_window && !ledger.ordinary_closed());
    assert_eq!(
        ledger.spent(Class::Decision),
        STARTUP_DECISION_DOMAIN_LIMIT_NS
    );

    let mut ledger = Cpu0BudgetLedger::new();
    ledger.start_continuous(0, start, || Ok(())).unwrap();
    ledger.set_startup_decision_headroom(true);
    assert_eq!(
        ledger.reserve(
            None,
            None,
            Class::Decision,
            1,
            STARTUP_DECISION_DOMAIN_LIMIT_NS + 1,
            MAX_WALL_NS,
            start,
            false,
        ),
        Err(Error::Exhausted)
    );
    let grant = ledger
        .reserve(
            None,
            None,
            Class::Decision,
            1,
            STARTUP_DECISION_DOMAIN_LIMIT_NS,
            STARTUP_DECISION_DOMAIN_LIMIT_NS,
            start,
            false,
        )
        .unwrap();
    let receipt = ledger
        .settle(
            0,
            grant,
            STARTUP_DECISION_DOMAIN_LIMIT_NS + 1,
            start + STARTUP_DECISION_DOMAIN_LIMIT_NS + 1,
        )
        .unwrap();
    assert!(receipt.overrun);
    assert_eq!(
        ledger.spent(Class::Decision),
        STARTUP_DECISION_DOMAIN_LIMIT_NS + 1
    );
    assert!(ledger.ordinary_closed());
}
'''


if __name__ == "__main__":
    unittest.main()
