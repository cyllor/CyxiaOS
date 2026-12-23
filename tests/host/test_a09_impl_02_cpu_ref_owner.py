"""Static host guard for the default-off A09/WP-04 CPU/owner identity candidate.

Reads source only; it neither builds nor runs kernel code. The behavioral
host tests live in crates/kernel-core/tests/unified_cpu_pool.rs and run only
with the explicit `unified-cpu-pool` feature.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "crates/kernel-core/src/unified_cpu_pool.rs"
TESTS = ROOT / "crates/kernel-core/tests/unified_cpu_pool.rs"
LIB = ROOT / "crates/kernel-core/src/lib.rs"
CARGO = ROOT / "crates/kernel-core/Cargo.toml"
# W02 (round 2) wires the pure types into the default-off scheduler boundary.
# These are the only additional candidate surfaces; the default scheduler
# implementation and its budget arithmetic are untouched.
WIRING = ROOT / "crates/prototype/src/domains/tasks/scheduler/owner_stop.rs"
WIRING_TESTS = ROOT / "crates/prototype/tests/unified_cpu_owner_scheduler.rs"


def brace_block(text, start):
    index = text.index(start)
    depth = 0
    opened = False
    for pos in range(index, len(text)):
        if text[pos] == "{":
            depth += 1
            opened = True
        elif text[pos] == "}":
            depth -= 1
            if opened and depth == 0:
                return text[index:pos + 1]
    raise AssertionError(f"unbalanced block starting at {start!r}")


def without_line_comments(text):
    return "\n".join(line.split("//", 1)[0] for line in text.splitlines())


class CandidateSurface(unittest.TestCase):
    def setUp(self):
        self.source = MODULE.read_text()
        self.code = without_line_comments(self.source)

    def test_feature_is_default_off_and_module_is_cfg_gated(self):
        cargo = CARGO.read_text()
        self.assertIn('default = ["v0303-realtime", "v0303-linux-process-trial"]', cargo)
        self.assertRegex(cargo, r'(?m)^unified-cpu-pool = \[".*"\]$')
        default_line = next(
            line for line in cargo.splitlines() if line.startswith("default =")
        )
        self.assertNotIn("unified-cpu-pool", default_line)
        self.assertIn(
            '#[cfg(feature = "unified-cpu-pool")]\npub mod unified_cpu_pool;',
            LIB.read_text(),
        )

    def test_candidate_references_are_confined_to_declared_candidate_surfaces(self):
        allowed = {
            MODULE.resolve(),
            LIB.resolve(),
            TESTS.resolve(),
            WIRING.resolve(),
            WIRING_TESTS.resolve(),
        }
        for path in list((ROOT / "crates").rglob("*.rs")) + list((ROOT / "kernel").rglob("*.rs")):
            if path.resolve() in allowed:
                continue
            self.assertNotIn(
                "unified_cpu_pool",
                path.read_text(errors="ignore"),
                f"unexpected candidate reference in {path.relative_to(ROOT)}",
            )

    def test_w02_owner_scheduler_wiring_is_feature_gated_and_optional(self):
        cargo = (ROOT / "crates/prototype/Cargo.toml").read_text()
        self.assertIn(
            'cyxia-kernel-core = { path = "../kernel-core", default-features = false, optional = true }',
            cargo,
        )
        self.assertRegex(
            cargo,
            r'(?m)^unified-cpu-pool = \["dep:cyxia-kernel-core", "cyxia-kernel-core/unified-cpu-pool"\]$',
        )
        default_lines = [
            line for line in cargo.splitlines() if line.startswith("default =")
        ]
        self.assertTrue(all("unified-cpu-pool" not in line for line in default_lines))
        scheduler = (
            ROOT / "crates/prototype/src/domains/tasks/scheduler.rs"
        ).read_text()
        self.assertIn(
            '#[cfg(feature = "unified-cpu-pool")]\nmod owner_stop;', scheduler
        )
        self.assertIn(
            '#[cfg(feature = "unified-cpu-pool")]\npub use owner_stop::', scheduler
        )

    def test_stop_outcome_is_only_returned_or_not_entered(self):
        body = brace_block(self.code, "pub enum StopOutcome")
        inside = body[body.index("{") + 1 : body.rindex("}")]
        variants = re.findall(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*,", inside)
        self.assertEqual(variants, ["Returned", "NotEntered"])

    def test_stop_proof_is_private_non_clone_and_has_no_constructor(self):
        struct_at = self.code.index("pub struct StopProof")
        preceding = self.code[:struct_at].rsplit("\n\n", 1)[-1]
        self.assertNotIn("Clone", preceding)
        self.assertNotIn("Copy", preceding)

        body = brace_block(self.code, "pub struct StopProof")
        fields = body[body.index("{") + 1 : body.rindex("}")]
        self.assertNotRegex(fields, r"(?m)^\s*pub\s+[A-Za-z_][A-Za-z0-9_]*\s*:")

        impl_body = brace_block(self.code, "impl StopProof")
        self.assertNotRegex(impl_body, r"\bpub\s+(?:const\s+)?fn\s+new\b")
        self.assertNotRegex(impl_body, r"\bpub\s+(?:const\s+)?fn\s+from\b")
        self.assertIn("pub const fn dispatch(&self)", impl_body)
        self.assertIn("pub const fn outcome(&self)", impl_body)
        self.assertNotIn("impl From<", self.code)
        self.assertNotIn("impl TryFrom<", self.code)

    def test_cpu_ref_fields_are_opaque_and_generation_is_nonzero(self):
        body = brace_block(self.code, "pub struct CpuRef")
        fields = body[body.index("{") + 1 : body.rindex("}")]
        self.assertNotRegex(fields, r"(?m)^\s*pub\s+[A-Za-z_][A-Za-z0-9_]*\s*:")
        self.assertIn("cpu_id: u64", fields)
        self.assertIn("cpu_generation: NonZeroU64", fields)

    def test_behavioral_tests_cover_required_edges(self):
        tests = TESTS.read_text()
        for name in (
            "cpu0_and_sparse_ids_are_opaque_and_zero_generation_is_rejected",
            "dispatch_pins_exact_identity_and_rejects_busy_and_stale_generation",
            "proof_binds_exact_thread_owner_epoch_sequence_and_cpu_generation",
            "migration_requires_a_matching_proof_and_advances_owner_epoch_once",
            "counters_never_wrap",
        ):
            self.assertIn(f"fn {name}()", tests)


if __name__ == "__main__":
    unittest.main()
