"""Boundary tripwire for the A09-08 wake-route candidate (A09-07 S2d).

Static source check only. It asserts that:

* the default-off ``unified-cpu-pool`` feature guards the pure candidate
  module and no production file references it;
* the four physical records use explicit WAKE_TARGETS, SGI 12 goes to
  remote workers only and SGI 11 still notifies the settlement consumer;
* SGI 13/14 (VM stop/TLB) and SGI 15 (terminal stop) are still fixed.

It does not run the candidate, change any mask/assertion or claim a G1
result. If the legacy route is intentionally replaced by unified routing,
update this tripwire in the same reviewed batch together with the G1-IF-01
evidence and the S2b/S2c/S2f work.

Run inside the MacData worktree:
    git cyx-run python3 -B -m unittest tests.host.test_a09_impl_08_wake_route -v
"""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "crates/kernel-core"
BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
SETTLEMENT = (
    ROOT / "kernel/src/arch/aarch64/production/signed_business/settlement.rs"
)
TLB = (
    ROOT
    / "kernel/src/arch/aarch64/production/signed_business/task_services/tlb_requests.rs"
)
STOP = (
    ROOT
    / "kernel/src/arch/aarch64/production/signed_business/task_services/stop_requests.rs"
)
PANIC = ROOT / "kernel/src/arch/aarch64/panic_stop.rs"
SMP = ROOT / "kernel/src/arch/aarch64/smp.rs"
MODULE = CORE / "src/security/unified_cpu_wake_route.rs"
MOD_RS = CORE / "src/security/mod.rs"
RUST_TEST = CORE / "tests/v0303_unified_cpu_wake_route.rs"


def block(source, signature):
    start = source.index(signature)
    body = source.index("{", start)
    depth, end = 1, body + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


class A0908WakeRouteBoundary(unittest.TestCase):
    def read(self, path):
        return path.read_text(encoding="utf-8")

    def test_feature_is_default_off_and_module_is_gated(self):
        core = self.read(CORE / "Cargo.toml")
        default_line = next(
            line for line in core.splitlines() if line.startswith("default = ")
        )
        self.assertEqual(default_line, 'default = ["v0303-realtime", "v0303-linux-process-trial"]')
        self.assertIn('unified-cpu-pool = ["v0303-realtime"]', core)
        kernel = self.read(ROOT / "kernel/Cargo.toml")
        self.assertIn(
            'default = ["v0199-local-native", "v020-production", "v0303-realtime", "v0303-linux-process-trial", "v040-ipc-wait-bridge-trial", "v040-cap-validate-native-gate-trial", "v040-role-handoff"]',
            kernel,
        )
        self.assertIn(
            '#[cfg(feature = "unified-cpu-pool")]\npub mod unified_cpu_wake_route;',
            self.read(MOD_RS),
        )
        self.assertIn(
            '#![cfg(feature = "unified-cpu-pool")]', self.read(RUST_TEST).splitlines()[0]
        )

    def test_candidate_references_stay_behind_the_default_off_feature(self):
        # W08 added the route adapter and one feature-gated production seam.
        # These are the only source files that may name the candidate module.
        hits = []
        for base in (ROOT / "kernel/src", CORE / "src"):
            for path in base.rglob("*.rs"):
                if "unified_cpu_wake_route" in self.read(path):
                    hits.append(path.relative_to(ROOT).as_posix())
        self.assertEqual(
            hits,
            [
                "kernel/src/arch/aarch64/production/signed_business/"
                "wake_route_candidate.rs",
                "crates/kernel-core/src/security/unified_cpu_wake_route_adapter.rs",
                "crates/kernel-core/src/security/mod.rs",
            ],
            msg="only the W08 adapter and its feature-gated seam may reference it",
        )
        # Every production reference is compiled only with the non-default
        # feature; the default build never includes the adapter or seam.
        self.assertIn(
            '#[cfg(feature = "unified-cpu-pool")]\n'
            'pub mod unified_cpu_wake_route_adapter;',
            self.read(MOD_RS),
        )
        self.assertIn(
            '#[cfg(feature = "unified-cpu-pool")]\n'
            '#[path = "signed_business/wake_route_candidate.rs"]\n'
            'mod wake_route_candidate;',
            self.read(BUSINESS),
        )
        notify = block(self.read(BUSINESS), "fn notify_settlement() {")
        self.assertIn(
            '    #[cfg(feature = "unified-cpu-pool")]\n'
            '    let candidate = wake_route_candidate::settlement_wake_decision();',
            notify,
        )
        self.assertIn(
            '    #[cfg(feature = "unified-cpu-pool")]\n'
            '    let target = wake_route_candidate::resolve_settlement_wake_target(candidate, target);',
            notify,
        )
        self.assertIn(
            '    #[cfg(feature = "unified-cpu-pool")]\n'
            '    let Some(target) = target else { return };',
            notify,
        )
        # A present-but-refused candidate must return before the sequence bump
        # and SGIR, not fall through to the legacy target.
        self.assertLess(
            notify.index("let Some(target) = target else { return };"),
            notify.index("SETTLEMENT_NOTIFY_SEQ"),
        )

    def test_legacy_wake_constants_and_slot_registration_are_unchanged(self):
        business = self.read(BUSINESS)
        self.assertIn(
            "pub(in super::super) const REALTIME_WAKE_IRQ: u32 = 12;", business
        )
        self.assertIn(
            "pub(in super::super) const SETTLEMENT_WAKE_IRQ: u32 = 11;", business
        )
        self.assertIn(
            "static WAKE_TARGETS: cyxia_driver_gicv2::CpuTargets = "
            "cyxia_driver_gicv2::CpuTargets::new();",
            business,
        )
        register = block(
            business, "pub(in super::super) fn register_realtime_wake("
        )
        self.assertIn(
            "if unified_slots::record_of(slot).is_none() || cpu::registered_slot() != Some(slot) {",
            register,
        )
        self.assertIn(
            "if slot == 0 {\n        gic.enable(SETTLEMENT_WAKE_IRQ)\n"
            "            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));\n    } else {",
            register,
        )
        self.assertIn(
            "#[cfg(cyxia_business_realtime)]\n        gic.enable(REALTIME_WAKE_IRQ)\n"
            "            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));",
            register,
        )
        self.assertIn(
            "WAKE_TARGETS\n        .register(slot, target)\n"
            "        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));",
            register,
        )

    def test_realtime_routes_check_all_four_seals_and_only_wake_remote_workers(self):
        business = self.read(BUSINESS)
        routes = block(business, "fn realtime_routes()")
        self.assertIn(
            "fn realtime_routes() -> Result<[u8; BUSINESS_RECORDS], Error> {", routes
        )
        self.assertIn(
            "if cpu::exception_admission_closed() || WAKE_TARGETS.target(0).is_none() {",
            routes,
        )
        self.assertIn("routes.iter_mut().zip(unified_slots::RECORD_SLOTS)", routes)
        self.assertIn("*target = WAKE_TARGETS.target(slot).ok_or(Error::NotReady)?;", routes)
        adapter = self.read(BUSINESS.with_suffix("") / "realtime.rs")
        activation = block(adapter, "pub(super) fn activate(")
        self.assertRegex(activation, r"if slot != 0\s*\{\s*wake \|= target;\s*\}")
        self.assertEqual(activation.count("wake |="), 1)
        self.assertIn("pub(super) const BUSINESS_CORES: usize = unified_slots::REMOTE_COUNT;", business)

    def test_wake_validation_keeps_legacy_cpu0_consumer_and_worker_sender(self):
        business = self.read(BUSINESS)
        realtime = block(business, "pub(in super::super) fn valid_realtime_wake(")
        self.assertIn("unified_slots::remote(slot)", realtime)
        self.assertIn(
            "WAKE_TARGETS.target(0) == Some(1u8 << ((token >> 10) & 7))",
            realtime,
        )
        settlement = block(
            business, "pub(in super::super) fn valid_settlement_wake("
        )
        self.assertIn("slot == 0 && on_signed_cpu(0)", settlement)
        self.assertIn(
            "unified_slots::remote(worker) && WAKE_TARGETS.target(worker) == Some(source)",
            settlement,
        )
        notify = block(business, "fn notify_settlement() {")
        self.assertIn(
            "let target = WAKE_TARGETS\n"
            "        .target(0)\n"
            "        .unwrap_or_else(|| fatal(BUSINESS_FAULT));",
            notify,
        )
        self.assertIn(".send_sgi(SETTLEMENT_WAKE_IRQ as u8, target)", notify)
        self.assertIn("notify_settlement();", self.read(SETTLEMENT))

    def test_sgi_13_14_15_and_registration_call_sites_are_unchanged(self):
        self.assertIn("pub(in super::super) const IRQ: u32 = 13;", self.read(STOP))
        self.assertIn("pub(in super::super) const IRQ: u32 = 14;", self.read(TLB))
        self.assertIn("const STOP_SGI: u8 = 15;", self.read(PANIC))
        smp = self.read(SMP)
        self.assertIn(
            "production::signed_business::register_realtime_wake(gic(), 0);", smp
        )
        self.assertIn(
            "production::signed_business::register_realtime_wake(gic(), slot);", smp
        )
        numbers = {
            int(re.search(r"REALTIME_WAKE_IRQ: u32 = (\d+);", self.read(BUSINESS)).group(1)),
            int(re.search(r"SETTLEMENT_WAKE_IRQ: u32 = (\d+);", self.read(BUSINESS)).group(1)),
            int(re.search(r"IRQ: u32 = (\d+);", self.read(STOP)).group(1)),
            int(re.search(r"IRQ: u32 = (\d+);", self.read(TLB)).group(1)),
            int(re.search(r"const STOP_SGI: u8 = (\d+);", self.read(PANIC)).group(1)),
        }
        self.assertEqual(numbers, {11, 12, 13, 14, 15})

    def test_candidate_module_is_a_pure_hint_only_route_model(self):
        module = self.read(MODULE)
        self.assertIn("#![forbid(unsafe_code)]", module)
        for forbidden in ("CpuTargets", "send_sgi", "Atomic", "unsafe {"):
            self.assertNotIn(forbidden, module)
        functions = set(
            re.findall(r"pub(?:\([^)]*\))? (?:const )?fn (\w+)", module)
        )
        self.assertEqual(
            functions,
            {
                "new",
                "plan",
                "kind",
                "target_mask",
                "recipient_count",
                "recipient",
                "recipients",
                "includes",
            },
            msg="unexpected candidate API; no grant/budget/proof helper is allowed",
        )
        for name in functions:
            for forbidden in ("grant", "budget", "dispatch", "proof", "complete"):
                self.assertNotIn(forbidden, name)
        self.assertIn("A wake is only a hint.", module)
        self.assertIn("fails the whole route", module)


if __name__ == "__main__":
    unittest.main()
