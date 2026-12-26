"""Static checks for the W08 default-off wake-route adapter and seam.

The route adapter and the `signed_business` settlement seam are compiled only
with the non-default `unified-cpu-pool` feature. This test checks their
boundaries without running native code or changing any default route. It is
not a G1, QEMU or acceptance result.

Run in the MacData worktree:
    git cyx-run python3 -B -m unittest \
        tests.host.test_a09_r2_w08_wake_route_wiring -v
"""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "crates/kernel-core"
BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
CANDIDATE = BUSINESS.with_suffix("") / "wake_route_candidate.rs"
ADAPTER = CORE / "src/security/unified_cpu_wake_route_adapter.rs"
UNIFIED_CPU = CORE / "src/security/unified_cpu.rs"
ADAPTER_TEST = CORE / "tests/v0303_unified_cpu_wake_route_adapter.rs"
MOD_RS = CORE / "src/security/mod.rs"


def block(source, signature):
    start = source.index(signature)
    body = source.index("{", start)
    depth, end = 1, body + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


class A09R2W08WakeRouteWiring(unittest.TestCase):
    def read(self, path):
        return path.read_text(encoding="utf-8")

    def test_feature_stays_default_off_in_both_crates(self):
        core = self.read(CORE / "Cargo.toml")
        kernel = self.read(ROOT / "kernel/Cargo.toml")
        self.assertEqual(
            next(line for line in core.splitlines() if line.startswith("default = ")),
            'default = ["v0303-realtime", "v0303-linux-process-trial"]',
        )
        self.assertEqual(
            next(line for line in kernel.splitlines() if line.startswith("default = ")),
            'default = ["v0199-local-native", "v020-production", "v0303-realtime", "v0303-linux-process-trial", "v040-ipc-wait-bridge-trial", "v040-cap-validate-native-gate-trial", "v040-role-handoff"]',
        )
        self.assertIn('unified-cpu-pool = ["v0303-realtime"]', core)
        self.assertIn(
            'unified-cpu-pool = ["cyxia-kernel-core/unified-cpu-pool"]', kernel
        )
        self.assertNotIn("unified-cpu-pool", next(
            line for line in kernel.splitlines() if line.startswith("default = ")
        ))

    def test_adapter_is_pure_and_uses_only_model_minted_eligibility(self):
        adapter = self.read(ADAPTER)
        self.assertIn("#![forbid(unsafe_code)]", adapter)
        code = "\n".join(
            line for line in adapter.splitlines()
            if not line.lstrip().startswith("//")
        )
        for forbidden in ("send_sgi", "CpuTargets", "Atomic", "SGIR", "CpuLayout"):
            self.assertNotIn(forbidden, code)
        for required in (
            "pub fn plan_from_observation(",
            "pub fn plan_from_eligible(",
            "pub fn wake_cpu_from_eligible(",
            "u16::try_from(raw)",
            "LocatorOutOfRange(raw)",
            "ObservationDenial::Stale(field)",
            "WakeRouteAdapterError::StaleObservation",
            "WakeRouteAdapterError::MixedProfileGeneration",
            "WakeRouteAdapterError::MixedObservationIdentity",
            "WakeRouteAdapterError::UnboundObservationIdentity",
            "WakeRouteAdapterError::TooManyRequests",
            "WakeRouteAdapterError::TooManyEligible",
        ):
            self.assertIn(required, adapter)
        # EligibleCpu has private fields and no public constructor: only the
        # A09-02 model's authorize() can mint one, which is what makes it the
        # protected input seam. The adapter must not add another constructor.
        unified = self.read(UNIFIED_CPU)
        literals = (
            unified.count("EligibleCpu {")
            - unified.count("pub struct EligibleCpu {")
            - unified.count("impl EligibleCpu {")
        )
        self.assertEqual(literals, 1)
        self.assertEqual(unified.count("Ok(EligibleCpu {"), 1)
        self.assertIn("pub struct EligibleCpu {\n    version: u16,", unified)
        self.assertNotIn("pub fn new", block(unified, "impl EligibleCpu {"))
        self.assertNotIn("pub fn from", block(unified, "impl EligibleCpu {"))
        # The stale view is refused before any per-CPU authorization result
        # is used, and no decision is cached.
        check = block(adapter, "fn check_observation_epochs(")
        for field in ("topology_epoch", "config_epoch", "snapshot_seq"):
            self.assertIn(field, check)

    def test_candidate_seam_is_unpopulated_and_never_infers_eligibility(self):
        candidate = self.read(CANDIDATE)
        seam = block(candidate, "fn protected_settlement_input")
        self.assertIn("None", seam)
        self.assertNotIn("Some(", seam)
        # No mask, slot table or hint may be turned into a record/registration.
        for forbidden in (
            "CpuLayout",
            "BUSINESS_MASK",
            "on_signed_cpu",
            "WAKE_TARGETS.target",
        ):
            self.assertNotIn(forbidden, seam)
        # The seam is the only feature-visible entry; it does not send or
        # allocate an interrupt, and the module does not touch any SGI copy.
        for forbidden in ("send_sgi", "SETTLEMENT_WAKE_IRQ", "REALTIME_WAKE_IRQ"):
            self.assertNotIn(forbidden, candidate)

    def test_candidate_route_keeps_fixed_sgi_enable_and_receiver_constraints(self):
        candidate = self.read(CANDIDATE)
        route = block(candidate, "pub(super) fn settlement_wake_decision(")
        self.assertIn("let input = protected_settlement_input();", route)
        self.assertIn(
            "let sender = cpu::registered_slot().filter(|slot| "
            "unified_slots::remote(*slot));",
            route,
        )
        self.assertIn(
            "classify_settlement_wake(input, sender, WAKE_TARGETS.target(0))",
            route,
        )
        self.assertNotIn("fn settlement_wake_target", candidate)
        self.assertNotIn("Option<u8>", route)
        # The model classification lives in the pure adapter; its negative
        # cases are covered by the kernel-core host tests.
        adapter = self.read(ADAPTER)
        classify = block(adapter, "pub fn settlement_wake_decision(")
        self.assertIn("WakeNoticeKind::SettlementHint", classify)
        self.assertIn("WakeAudience::AllEligible", classify)
        self.assertIn("plan_from_observation(", classify)
        self.assertIn("if plan.recipient_count() != 1", classify)
        self.assertIn("if target != slot0_target", classify)
        self.assertIn(
            "SettlementWakeDecision::Suppress(SettlementWakeSuppression::TargetNotSlot0(target))",
            classify,
        )
        # The legacy route is kept verbatim and only shadowed by the
        # feature-gated candidate value; its inputs and SGIR are unchanged.
        notify = block(self.read(BUSINESS), "fn notify_settlement() {")
        self.assertIn(
            "let target = WAKE_TARGETS\n"
            "        .target(0)\n"
            "        .unwrap_or_else(|| fatal(BUSINESS_FAULT));",
            notify,
        )
        self.assertIn(".send_sgi(SETTLEMENT_WAKE_IRQ as u8, target)", notify)
        self.assertIn(
            '#[cfg(feature = "unified-cpu-pool")]\n'
            '    let candidate = wake_route_candidate::settlement_wake_decision();',
            notify,
        )
        self.assertIn(
            '#[cfg(feature = "unified-cpu-pool")]\n'
            '    let target = wake_route_candidate::resolve_settlement_wake_target(candidate, target);',
            notify,
        )
        self.assertIn(
            '#[cfg(feature = "unified-cpu-pool")]\n'
            '    let Some(target) = target else { return };',
            notify,
        )
        self.assertLess(
            notify.index("let Some(target) = target else { return };"),
            notify.index("SETTLEMENT_NOTIFY_SEQ"),
        )
        self.assertNotIn("candidate_target.unwrap_or(target)", notify)
        numbers = {
            "sgi11": int(re.search(
                r"SETTLEMENT_WAKE_IRQ: u32 = (\d+);",
                self.read(BUSINESS),
            ).group(1)),
            "sgi12": int(re.search(
                r"REALTIME_WAKE_IRQ: u32 = (\d+);",
                self.read(BUSINESS),
            ).group(1)),
            "sgi15": int(re.search(
                r"const STOP_SGI: u8 = (\d+);",
                self.read(ROOT / "kernel/src/arch/aarch64/panic_stop.rs"),
            ).group(1)),
        }
        self.assertEqual(numbers, {"sgi11": 11, "sgi12": 12, "sgi15": 15})

    def test_adapter_test_is_feature_gated_and_covers_required_edges(self):
        source = self.read(ADAPTER_TEST)
        self.assertEqual(source.splitlines()[0], '#![cfg(feature = "unified-cpu-pool")]')
        self.assertEqual(source.count("#[test]"), 12)
        for name in (
            "observation_admits_only_eligible_records_and_routes_them",
            "stale_observation_epochs_refuse_the_whole_route",
            "wrong_generation_and_unknown_requests_never_become_eligible",
            "registration_generation_must_match_the_model_verdict",
            "eligibility_locator_wider_than_the_route_locator_is_rejected_not_truncated",
            "model_minted_verdicts_from_one_profile_only",
            "request_and_verdict_bounds_fail_closed",
            "same_profile_generation_with_different_observation_epochs_is_refused",
            "profile_only_verdict_is_not_bound_to_an_observation_identity",
            "settlement_wake_decision_no_input_is_the_only_legacy_fallback",
            "settlement_wake_decision_suppresses_empty_stale_and_denied_cpu0",
            "settlement_wake_decision_suppresses_non_slot0_and_multi_recipient",
        ):
            self.assertIn(name, source)
        self.assertIn(
            '#[cfg(feature = "unified-cpu-pool")]\npub mod '
            'unified_cpu_wake_route_adapter;',
            self.read(MOD_RS),
        )


if __name__ == "__main__":
    unittest.main()
