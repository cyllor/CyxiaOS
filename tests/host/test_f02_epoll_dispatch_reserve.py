"""Deterministic host regression for the task-service first-stop reserve.

Captured evidence (all before this fix; ``reserved_ns`` = 2,000,000):

* ``runtime-epoll``, run 50432094071 (artifact 17287176193), ``ipc_first_stop``
  window 419 / CPU2 / actor 258: actual ``2,123,172`` (over 123,172),
  deadline 41,981,756,232, finished 41,996,259,936.
* ``runtime-parallel``, CI on head 937a0cb8, non-IPC parallel settlement
  diagnostic: CPU2 thread 258 sequence 279 window 175 actual ``2,605,167``
  (over 605,167); CPU3 actor 288 child actual ``2,008,116`` (over 8,116).
* ``dynamic-epoll`` (feature ``v0303-dynamic-channel-trial``), CI on head
  937a0cb8, worker observation origin=settlement_failed raw_error=Budget
  sequence 63787 CPU2 thread 258: actual ``2,074,499`` (over 74,499).

The first page-fault / forced-stop turn performs its EL1 stop fence, leaf
installation and exit bookkeeping inside the same dispatch as the faulting
EL0. The fix grants an explicit bounded stop reserve
(``TASK_SERVICE_STOP_RESERVE_NS = 750,000``) above the unchanged
``MAX_SLICE_NS`` only to the group-parallel trials
(``v0303-group-parallel-trial``, which also covers the arena/fork-vm/epoll
builds) and the dynamic-channel runtime (``v0303-dynamic-channel-trial``,
dynamic-epoll), excluding a signed RT catalog and resident-net. The
dynamic-runtime-only cases (dynamic-sdk, dynamic-thread) are deliberately
excluded: head b555cae9 showed their long FILE work regressed with the wider
task-service gate (dynamic-sdk 107.9s PASS -> 119.9s timeout, extended run
152.0s vs 108s). The wall deadline still uses the original
``MAX_SLICE_NS - TASK_SERVICE_EXIT_MARGIN_NS`` basis. The Scheduler's
``actual_ns > reserved_ns`` check is untouched; the real ``Scheduler``
source is compiled and every captured actual is replayed against both the
old and the new reservation.

These are deterministic host seams (synthetic clocks), not a native QEMU
result and not a claim that the captured turns bound every future
fault/stop turn.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_chromium_native_vm import ROOT  # noqa: E402
from test_native_arena_recovery import scheduler_source  # noqa: E402


BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
SCHEDULER = ROOT / "crates/prototype/src/domains/tasks/scheduler.rs"

# Captured ipc_first_stop (run 50432094071, artifact 17287176193), ns.
CAPTURED = {
    "reserved_ns": 2_000_000,
    "actual_ns": 2_123_172,
    "started_ns": 41_980_254_624,
    "deadline_ns": 41_981_756_232,
    "finished_ns": 41_996_259_936,
}

# Captured task-service dispatch actuals, all against reserved_ns = 2,000,000:
# (case, actual_ns, excess over 2 ms, expected spare under the 2.75 ms cap).
CAPTURED_ACTUALS = (
    ("runtime-epoll/cpu2/actor258", 2_123_172, 123_172, 626_828),
    ("runtime-parallel/cpu2/thread258", 2_605_167, 605_167, 144_833),
    ("runtime-parallel/cpu3/actor288-child", 2_008_116, 8_116, 741_884),
    ("dynamic-epoll/cpu2/thread258", 2_074_499, 74_499, 675_501),
)


def u64_constant(source: str, name: str) -> int:
    match = re.search(r"const " + re.escape(name) + r":\s*u64\s*=\s*([0-9_]+);", source)
    if match is None:
        raise AssertionError("missing production constant " + name)
    return int(match.group(1).replace("_", ""))


# --- A tiny cfg evaluator: read the real attribute text instead of restating it.
CFG_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|[A-Za-z_][A-Za-z0-9_]*|[(),=]')


def last_cfg_expression(source: str, index: int) -> str:
    prefix = source[:index]
    start = prefix.rfind("#[cfg(")
    if start < 0:
        raise AssertionError("no #[cfg(...)] before offset %d" % index)
    i = start + len("#[cfg(")
    depth = 1
    while depth:
        if source[i] == "(":
            depth += 1
        elif source[i] == ")":
            depth -= 1
        i += 1
    return source[start + len("#[cfg("):i - 1]


def eval_cfg(expression: str, flags: set[str]) -> bool:
    tokens = CFG_TOKEN.findall(expression)
    pos = [0]

    def take() -> str:
        token = tokens[pos[0]]
        pos[0] += 1
        return token

    def value() -> bool:
        token = take()
        if token in ("all", "any", "not"):
            if take() != "(":
                raise AssertionError("cfg: expected '(' after " + token)
            values = []
            if tokens[pos[0]] != ")":
                values.append(value())
                while tokens[pos[0]] == ",":
                    take()
                    values.append(value())
            if take() != ")":
                raise AssertionError("cfg: missing ')'")
            if token == "all":
                return all(values)
            if token == "any":
                return any(values)
            if len(values) != 1:
                raise AssertionError("cfg: not() needs one operand")
            return not values[0]
        if token == "feature":
            if take() != "=":
                raise AssertionError("cfg: expected '=' after feature")
            quoted = take()
            if not (quoted.startswith('"') and quoted.endswith('"')):
                raise AssertionError("cfg: expected string feature name")
            return ("feature:" + quoted[1:-1]) in flags
        if token in ("true", "false"):
            return token == "true"
        return token in flags

    result = value()
    if pos[0] != len(tokens):
        raise AssertionError("cfg: trailing tokens " + repr(tokens[pos[0]:]))
    return result


def kernel_feature_closure(roots, features):
    seen, stack = set(), list(roots)
    while stack:
        name = stack.pop()
        if name in seen or name not in features:
            continue
        seen.add(name)
        for entry in features[name]:
            if entry in features:
                stack.append(entry)
    return seen


HARNESS = r'''
use domains::{Error, ObjectKey};
use domains::tasks::{CpuLayout, RunState, Scheduler, ThreadSpec};

fn layout() -> CpuLayout {
    CpuLayout { business_mask: 0b1110, healthy_mask: 0b1110, generation: 7 }
}
fn key(id: u64) -> ObjectKey { ObjectKey { id, generation: 7 } }

fn fresh() -> Scheduler {
    let mut s = Scheduler::new();
    let group = key(0x2000);
    s.register_group(group).unwrap();
    s.admit(
        ThreadSpec {
            key: key(258),
            group,
            cpu: 2,
            allowed_mask: 1 << 2,
            minimum_ns: 0,
            budget_ns: 20_000_000,
        },
        layout(),
        1,
    ).unwrap();
    s
}

#[test]
fn observed_two_ms_turn_still_faults_with_budget() {
    let mut s = fresh();
    let d = s.dispatch_with_window_headroom(2, layout(), 41_980_254_624, 2_000_000, 5_000_000)
        .unwrap().unwrap();
    assert_eq!(d.reserved_ns, 2_000_000);
    assert_eq!(d.window, 419);
    assert_eq!(d.stop_at_ns, 42_000_000_000);
    assert_eq!(
        s.settle_dispatch(d, 2_123_172, RunState::Runnable, 41_996_259_936, true),
        Err(Error::Budget)
    );
    let stats = s.stats();
    assert_eq!(stats.overruns, 1);
    assert_ne!(stats.quarantine_mask & (1 << 2), 0);
    assert_eq!(s.cpu_spent_ns(2), Ok(2_123_172));
}

#[test]
fn stop_reserve_covers_the_same_observed_turn() {
    let mut s = fresh();
    let d = s.dispatch_with_window_headroom(2, layout(), 41_980_254_624, 2_750_000, 5_000_000)
        .unwrap().unwrap();
    assert_eq!(d.reserved_ns, 2_750_000);
    assert_eq!(d.window, 419);
    assert_eq!(d.stop_at_ns, 42_000_000_000);
    assert_eq!(
        s.settle_dispatch(d, 2_123_172, RunState::Runnable, 41_996_259_936, true),
        Ok(())
    );
    let stats = s.stats();
    assert_eq!(stats.overruns, 0);
    assert_eq!(stats.quarantine_mask, 0);
    assert_eq!(s.cpu_spent_ns(2), Ok(2_123_172));
}

#[test]
fn unchanged_boundary_is_exact_at_reserved() {
    let mut ok = fresh();
    let d = ok.dispatch_with_window_headroom(2, layout(), 41_980_254_624, 2_750_000, 5_000_000)
        .unwrap().unwrap();
    assert_eq!(ok.settle_dispatch(d, 2_750_000, RunState::Runnable, 41_996_259_936, true), Ok(()));

    let mut bad = fresh();
    let d = bad.dispatch_with_window_headroom(2, layout(), 41_980_254_624, 2_750_000, 5_000_000)
        .unwrap().unwrap();
    assert_eq!(
        bad.settle_dispatch(d, 2_750_001, RunState::Runnable, 41_996_259_936, true),
        Err(Error::Budget)
    );
    assert_eq!(bad.stats().overruns, 1);
}
'''


class TaskServiceDispatchReserveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.business = BUSINESS.read_text()
        cls.flat = re.sub(r"\s+", " ", cls.business)
        cls.max_slice = u64_constant(cls.business, "MAX_SLICE_NS")
        cls.margin = u64_constant(cls.business, "TASK_SERVICE_EXIT_MARGIN_NS")
        cls.reserve = u64_constant(cls.business, "TASK_SERVICE_STOP_RESERVE_NS")
        cls.scheduler = SCHEDULER.read_text()
        cls.features = tomllib.loads((ROOT / "kernel/Cargo.toml").read_text())["features"]
        cls.declared_default = kernel_feature_closure(["default"], cls.features)

    # --- Captured arithmetic -------------------------------------------------
    def test_captured_epoll_turn_replays_the_old_two_ms_budget_fault(self):
        reserved = CAPTURED["reserved_ns"]
        actual = CAPTURED["actual_ns"]
        self.assertEqual(reserved, 2_000_000)
        self.assertEqual(actual, 2_123_172)
        self.assertEqual(actual - reserved, 123_172)
        self.assertGreater(actual, reserved)
        self.assertEqual(self.max_slice, 2_000_000)
        self.assertEqual(self.margin, 500_000)
        # The old rule's wall deadline basis: MAX_SLICE_NS - margin.
        deadline_basis = CAPTURED["deadline_ns"] - CAPTURED["started_ns"]
        self.assertEqual(deadline_basis, 1_501_608)
        self.assertEqual(deadline_basis - (self.max_slice - self.margin), 1_608)
        # The observed overrun is exactly the gap above the unchanged exit
        # margin when the turn's deadline basis is applied.
        self.assertEqual(actual - (self.max_slice - self.margin), 623_172)
        self.assertEqual((self.max_slice - self.margin) + self.margin, reserved)

    def test_stop_reserve_covers_all_captured_turns_without_moving_el0_deadline(self):
        self.assertEqual(self.reserve, 750_000)
        reserved = self.max_slice + self.reserve
        self.assertEqual(reserved, 2_750_000)
        for name, actual, excess, spare in CAPTURED_ACTUALS:
            with self.subTest(case=name):
                self.assertEqual(actual - CAPTURED["reserved_ns"], excess)
                self.assertEqual(reserved - actual, spare)
                self.assertLessEqual(actual, reserved)
                self.assertGreater(spare, 0)
                self.assertLessEqual(excess, self.reserve)
        # runtime-parallel's captured turn is the tightest: 2,605,167 fits
        # under 2.75 ms with 144,833 ns spare; 2,074,499 and 2,008,116 fit.
        self.assertEqual(reserved - 2_605_167, 144_833)
        self.assertEqual(reserved - 2_074_499, 675_501)
        self.assertEqual(reserved - 2_008_116, 741_884)
        # The EL0 envelope stays at the old MAX_SLICE_NS - margin basis; the
        # extra reserve is never part of the timed slice.
        el0_basis = min(reserved, self.max_slice)
        self.assertEqual(el0_basis, self.max_slice)
        self.assertEqual(el0_basis - self.margin, self.max_slice - self.margin)
        # A residual grant (less than MAX_SLICE_NS) is still capped by its
        # actual reservation, never extended by the old envelope.
        self.assertEqual(min(1_900_000, self.max_slice), 1_900_000)

    # --- Source/config shape -------------------------------------------------
    def test_production_source_grants_reserve_to_group_parallel_or_dynamic_channel(self):
        flat = self.flat
        token = "let maximum_ns = maximum_ns + TASK_SERVICE_STOP_RESERVE_NS;"
        self.assertEqual(flat.count(token), 1)
        before = flat[: flat.index(token)]
        cfg = before[before.rfind("#[cfg("):]
        # Narrow feature union, not an arena-only gate and not every
        # task-service build: group-parallel (runtime-parallel,
        # runtime-fork-vm) and dynamic-channel (dynamic-epoll) only. The
        # dynamic-runtime-only FILE cases must not match.
        self.assertIn('feature = "v0303-group-parallel-trial"', cfg)
        self.assertIn('feature = "v0303-dynamic-channel-trial"', cfg)
        self.assertNotIn('feature = "v0303-dynamic-runtime-trial"', cfg)
        self.assertNotIn("group-arena", cfg)
        self.assertNotIn("cyxia_business_task_services", cfg)
        # A signed RT catalog (cyxia_business_realtime) and resident-net
        # (network worker resize keys on reserved == MAX_SLICE_NS) keep the
        # original reservation. The default `v0303-realtime` feature alone
        # must not trigger the exclusion.
        self.assertIn("not(cyxia_business_realtime)", cfg)
        self.assertIn("not(cyxia_resident_net)", cfg)
        # Both original grant bases remain: DISPATCH_NS under the default
        # realtime feature (2 ms for task services) and MAX_SLICE_NS without.
        self.assertEqual(flat.count("let maximum_ns = native_turn::DISPATCH_NS;"), 1)
        self.assertEqual(flat.count("let maximum_ns = MAX_SLICE_NS;"), 1)
        # The parallel, ordinary task-service and CPU0 GENERAL deadline paths
        # all use the capped EL0 basis, so the extra reserve never extends the
        # slice.
        self.assertEqual(flat.count("task_service_el0_basis(dispatch.reserved_ns)"), 3)
        self.assertIn("if reserved_ns < MAX_SLICE_NS { reserved_ns } else { MAX_SLICE_NS }", flat)
        # The fix must not be a timeout/assertion change.
        self.assertIn("const MAX_SLICE_NS: u64 = 2_000_000;", self.business)
        self.assertIn("const TASK_SERVICE_EXIT_MARGIN_NS: u64 = 500_000;", self.business)

    def test_real_cfg_attribute_selects_group_parallel_and_dynamic_channel(self):
        # Read the actual cfg attributes from the production source.
        const_at = self.business.index("const TASK_SERVICE_STOP_RESERVE_NS")
        positive_helper = self.business.index("const fn task_service_el0_basis")
        fallback_helper = self.business.index("const fn task_service_el0_basis", positive_helper + 1)
        shadow_at = self.business.index(
            "let maximum_ns = maximum_ns + TASK_SERVICE_STOP_RESERVE_NS;")
        expressions = {
            "const": last_cfg_expression(self.business, const_at),
            "helper": last_cfg_expression(self.business, positive_helper),
            "fallback": last_cfg_expression(self.business, fallback_helper),
            "dispatch": last_cfg_expression(self.business, shadow_at),
        }
        for name, expression in expressions.items():
            self.assertNotIn("group-arena", expression, name)

        # Feature closures of the CI workload features (kernel/Cargo.toml),
        # with whether the reserve gate must match each workload.
        cases = {
            "runtime-epoll": ("v0303-native-ipc-trial", True),
            "runtime-arena": ("v0303-group-arena-trial", True),
            "runtime-parallel": ("v0303-group-parallel-trial", True),
            "runtime-fork-vm": ("v0303-native-fork-vm-trial", True),
            "dynamic-epoll": ("v0303-dynamic-channel-trial", True),
            "dynamic-sdk": ("v0303-dynamic-runtime-trial", False),
            "dynamic-thread": ("v0303-dynamic-thread-trial", False),
            "browser-image": ("v0303-browser-image-trial", False),
            "native-owner": ("v0303-native-owner-trial", False),
        }
        closures = {}
        for name, (feature, _expected) in cases.items():
            self.assertIn(feature, self.features)
            closures[name] = (
                self.declared_default | kernel_feature_closure([feature], self.features))
        # The default feature v0303-realtime is on for all of these builds
        # (only the signed RT catalog sets cyxia_business_realtime).
        for name, closure in closures.items():
            self.assertIn("v0303-realtime", closure, name)
        # runtime-parallel and dynamic-epoll are real non-arena gates.
        self.assertNotIn("v0303-group-arena-trial", closures["runtime-parallel"])
        self.assertNotIn("v0303-group-arena-trial", closures["dynamic-epoll"])
        self.assertNotIn("v0303-group-parallel-trial", closures["dynamic-epoll"])
        self.assertIn("v0303-dynamic-runtime-trial", closures["dynamic-epoll"])
        self.assertIn("v0303-group-parallel-trial", closures["runtime-fork-vm"])
        # group-arena implies group-parallel, so arena/epoll keep the reserve.
        self.assertIn("v0303-group-parallel-trial", closures["runtime-epoll"])
        self.assertIn("v0303-group-parallel-trial", closures["runtime-arena"])
        # dynamic-runtime-only / native-owner workloads match neither arm.
        for name in ("dynamic-sdk", "dynamic-thread", "browser-image", "native-owner"):
            self.assertNotIn("v0303-group-parallel-trial", closures[name], name)
            self.assertNotIn("v0303-dynamic-channel-trial", closures[name], name)

        def flags(closure, **extra):
            return {("feature:" + feature) for feature in closure} | {
                "cyxia_business_task_services"} | {
                key for key, value in extra.items() if value}

        positive = {label: expression for label, expression in expressions.items()
                    if label != "fallback"}
        fallback = expressions["fallback"]

        def check(flags_for_case, expected):
            for label, expression in positive.items():
                self.assertEqual(eval_cfg(expression, flags_for_case), expected, label)
            # The fallback helper is the exact complement: it returns the
            # original reservation (= raises no extra headroom) iff the
            # positive reserve gate is false.
            self.assertEqual(eval_cfg(fallback, flags_for_case), not expected)

        for name, (_feature, expected) in cases.items():
            with self.subTest(case=name):
                check(flags(closures[name]), expected)
        # Signed RT catalog keeps the original reservation for every matching case.
        for name, (_feature, expected) in cases.items():
            if expected:
                with self.subTest(case=name, rt_catalog=True):
                    check(flags(closures[name], cyxia_business_realtime=True), False)
        # Resident-net keeps the original reservation too.
        check(flags(closures["runtime-parallel"], cyxia_resident_net=True), False)
        # Without the group-parallel / dynamic-channel feature union: no reserve.
        check({"feature:v0303-dynamic-runtime-trial", "feature:v0303-realtime"}, False)

    def test_scheduler_budget_check_is_not_relaxed(self):
        flat = re.sub(r"\s+", " ", self.scheduler)
        self.assertIn("let overrun = actual_ns > d.reserved_ns;", flat)
        # The boundary faults at reserved+1 in the compiled harness, and the
        # production overrun branch still returns the original Error::Budget.
        self.assertIn("self.stats.overruns = self.stats.overruns.saturating_add(1);", flat)
        self.assertIn("return Err(Error::Budget);", flat)

    def test_real_scheduler_replays_old_fault_and_new_reserve(self):
        source = scheduler_source() + HARNESS
        with tempfile.TemporaryDirectory(prefix="cyx-task-service-dispatch-reserve-") as folder:
            path, binary = Path(folder) / "reserve.rs", Path(folder) / "reserve"
            path.write_text(source)
            built = subprocess.run(
                [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(path),
                 "-o", str(binary)],
                text=True, capture_output=True, timeout=90,
            )
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run(
                [str(binary), "--test-threads=1", "--nocapture"],
                text=True, capture_output=True, timeout=60,
            )
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("test result: ok.", ran.stdout)
            self.assertIn("0 failed", ran.stdout)
            for case in (
                "observed_two_ms_turn_still_faults_with_budget",
                "stop_reserve_covers_the_same_observed_turn",
                "unchanged_boundary_is_exact_at_reserved",
            ):
                self.assertIn(case + " ... ok", ran.stdout)
            print(ran.stdout, flush=True)


if __name__ == "__main__":
    unittest.main()
