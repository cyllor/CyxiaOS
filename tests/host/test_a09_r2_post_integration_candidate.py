"""A09 round-2 post-integration candidate self-check (read-only host test).

This is a fast structural/digest check around the integrated default-off
``unified-cpu-pool`` candidate.  It does not compile Rust, run QEMU, change a
production path, edit a design document or promote any formal gate.  It
answers three questions:

* do the frozen design files still match their hash manifest and still say
  G1 is NOT_READY / all eight G1-IF-01 gaps are OPEN?
* are the integrated candidate tests present and only reachable with the
  explicit feature, while the default build stays feature-off?
* do the Chromium source digests rebound during integration still match the
  bytes in this worktree (report the exact path if one drifted)?

The default and feature Rust commands are recorded separately in
``tools/a09_r2_post_integration_selfcheck.py`` and checked here.  A green
run of this file or of the feature command is NOT an acceptance PASS;
QEMU/device acceptance is UNKNOWN and has not been run.

Run from the worktree root through the repository wrapper:

    git cyx-run python3 -B -m unittest \
        tests.host.test_a09_r2_post_integration_candidate -v
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
DESIGN = ROOT / "docs/design/v0.30.3"
SHA256SUMS = DESIGN / "SHA256SUMS.txt"
SANDBOX_PROFILES = ROOT / "ports/chromium/sandbox_profiles.json"
UPSTREAM_LOCK = ROOT / "ports/chromium/upstream.lock.json"
SELF_CHECK_SCRIPT = ROOT / "tools/a09_r2_post_integration_selfcheck.py"
ROUND2_DOC = (
    ROOT / "docs/implementation/a09-r2-w10-acceptance-harness-20261219.md"
)

EXPECTED_GATES = {
    "G0": "REVIEW_PENDING",
    "G1": "NOT_READY",
    "G2": "NOT_RUN",
    "G3": "NOT_RUN",
    "G4-QEMU": "NOT_RUN",
    "G5-ARCH": "NOT_RUN",
}
GAP_KINDS = (
    "semantic_fields",
    "authority",
    "lifecycle_and_linearization",
    "encoding_and_compatibility",
    "finite_capacity",
    "positive_negative_vectors",
    "independent_oracle",
    "migration_and_retirement",
)
CANDIDATE_TEST_FEATURE_LINE = '#![cfg(feature = "unified-cpu-pool")]'


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class A09R2PostIntegrationCandidate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(
            (DESIGN / "manifest.json").read_text(encoding="utf-8")
        )
        cls.freeze = json.loads(
            (
                DESIGN / "contracts/g1/freeze_register.json"
            ).read_text(encoding="utf-8")
        )
        cls.profile_candidate = json.loads(
            (
                DESIGN / "contracts/g1/profile_candidate.json"
            ).read_text(encoding="utf-8")
        )
        cls.if01 = next(
            family
            for family in cls.freeze["families"]
            if family["id"] == "G1-IF-01"
        )

    def test_frozen_design_files_match_their_sha256_manifest(self):
        mismatches = []
        checked = 0
        for line in SHA256SUMS.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            expected, relative = line.split(None, 1)
            relative = relative.strip().lstrip("*")
            path = DESIGN / relative
            checked += 1
            if not path.is_file():
                mismatches.append(f"{relative}: MISSING")
                continue
            actual = sha256_file(path)
            if actual != expected:
                mismatches.append(
                    f"{relative}: expected {expected}, observed {actual}"
                )
        self.assertGreaterEqual(checked, 40)
        self.assertFalse(
            mismatches,
            msg=(
                "frozen design digest mismatch; do not silently edit design "
                "or formal gates:\n" + "\n".join(mismatches)
            ),
        )

    def test_formal_gates_and_g1_if01_stay_not_ready(self):
        self.assertEqual(self.manifest["version"], "V0.30.3")
        self.assertEqual(self.manifest["revision"], "consolidated-r1")
        self.assertEqual(self.manifest["status"], "Proposed")
        self.assertEqual(self.manifest["formal_gates"], EXPECTED_GATES)
        self.assertEqual(self.manifest["formal_MODEL_CHECK"], "NOT_RUN")
        self.assertFalse(self.manifest["runtime_tests_executed"])

        self.assertEqual(self.freeze["design_status"], "Proposed")
        self.assertEqual(self.freeze["formal_gates"], EXPECTED_GATES)
        self.assertEqual(self.if01["owners"], ["F01", "F02"])
        self.assertEqual(self.if01["g1_status"], "NOT_READY")
        self.assertEqual(self.if01["deployment_values_status"], "UNFROZEN")
        self.assertIsNone(self.if01["deployment_values"])
        self.assertEqual(
            [gap["kind"] for gap in self.if01["gaps"]], list(GAP_KINDS)
        )
        for gap in self.if01["gaps"]:
            with self.subTest(gap=gap["kind"]):
                self.assertEqual(gap["status"], "OPEN")
                self.assertIsNone(gap["evidence"])

        self.assertEqual(self.profile_candidate["status"], "Proposed")
        self.assertEqual(self.profile_candidate["G1"], "NOT_READY")
        self.assertIsNone(self.profile_candidate["deployment_profile_id"])
        self.assertIsNone(self.profile_candidate["deployment_profile_sha256"])
        parameters = self.profile_candidate["parameters"]
        self.assertEqual(len(parameters), 14)
        for name, parameter in parameters.items():
            with self.subTest(parameter=name):
                self.assertIsNone(parameter["value"])
                self.assertEqual(parameter["status"], "UNBOUND")

    def test_feature_tests_compile_away_without_the_explicit_feature(self):
        def discovered(crate):
            found = set()
            for path in sorted((ROOT / crate / "tests").glob("*.rs")):
                first = path.read_text(encoding="utf-8").splitlines()[0].strip()
                if first == CANDIDATE_TEST_FEATURE_LINE:
                    found.add(path.stem)
            return found

        kernel = discovered("crates/kernel-core")
        prototype = discovered("crates/prototype")
        self.assertTrue(kernel)
        self.assertTrue(prototype)

        spec = importlib.util.spec_from_file_location(
            "a09_r2_post_integration_selfcheck", SELF_CHECK_SCRIPT
        )
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        self.assertEqual(set(module.CANDIDATE_TEST_TARGETS), kernel)
        self.assertEqual(set(module.PROTOTYPE_CANDIDATE_TEST_TARGETS), prototype)

        # The default command group must not enable the candidate feature;
        # every feature command must do so explicitly and list its targets.
        self.assertTrue(module.DEFAULT_COMMANDS)
        self.assertGreaterEqual(len(module.FEATURE_COMMANDS), 2)
        for command in module.DEFAULT_COMMANDS:
            with self.subTest(default_command=command[:6]):
                self.assertNotIn("--features", command)
                self.assertNotIn("unified-cpu-pool", command)
        for command in module.FEATURE_COMMANDS:
            with self.subTest(feature_command=command[:6]):
                self.assertIn("--features", command)
                position = command.index("--features")
                self.assertEqual(
                    command[position + 1 : position + 2],
                    ("unified-cpu-pool",),
                )

        def command_for(package):
            matches = [
                command
                for command in module.FEATURE_COMMANDS
                if package in command
            ]
            self.assertEqual(len(matches), 1, matches)
            return matches[0]

        for targets, package in (
            (kernel, "cyxia-kernel-core"),
            (prototype, "cyxia-prototype"),
        ):
            command = command_for(package)
            for target in targets:
                with self.subTest(package=package, target=target):
                    self.assertIn("--test", command)
                    self.assertIn(target, command)

        # REVIEW blocker negative gates are listed separately (post-fix);
        # they remain RED until F01 merges and are not part of these groups.
        self.assertTrue(module.POST_FIX_COMMANDS)
        post_fix = " ".join(" ".join(c) for c in module.POST_FIX_COMMANDS)
        self.assertIn("a09_post_fix_blocker_selfcheck.py", post_fix)

        # The feature has a non-default, opt-in manifest entry in both crates.
        for relative, expected in (
            ("kernel/Cargo.toml", 'unified-cpu-pool = ["cyxia-kernel-core/unified-cpu-pool"]'),
            (
                "crates/kernel-core/Cargo.toml",
                'unified-cpu-pool = ["v0303-realtime"]',
            ),
            (
                "crates/prototype/Cargo.toml",
                'unified-cpu-pool = ["dep:cyxia-kernel-core", "cyxia-kernel-core/unified-cpu-pool"]',
            ),
        ):
            lines = (ROOT / relative).read_text(encoding="utf-8").splitlines()
            self.assertIn(expected, [line.strip() for line in lines])
            defaults = [
                line for line in lines if line.strip().startswith("default = [")
            ]
            if relative == "crates/prototype/Cargo.toml":
                self.assertLessEqual(len(defaults), 1)
            else:
                self.assertEqual(len(defaults), 1)
            for line in defaults:
                self.assertNotIn("unified-cpu-pool", line)

    def test_integrated_source_digests_still_match(self):
        profiles = json.loads(SANDBOX_PROFILES.read_text(encoding="utf-8"))
        entries = profiles["reference_backend"]["source_evidence"]
        self.assertGreater(len(entries), 100)
        mismatches = []
        for entry in entries:
            relative = entry["path"]
            path = ROOT / relative
            if not path.is_file():
                mismatches.append(f"{relative}: MISSING")
                continue
            actual = sha256_file(path)
            if actual != entry["sha256"]:
                mismatches.append(
                    f"{relative}: expected {entry['sha256']}, observed {actual}"
                )
        self.assertFalse(
            mismatches,
            msg=(
                "integrated Chromium sandbox source digest drift; report the "
                "exact path and rebind only in its owner lane:\n"
                + "\n".join(mismatches)
            ),
        )

        lock = json.loads(UPSTREAM_LOCK.read_text(encoding="utf-8"))
        self.assertEqual(
            lock["sandbox_profiles"]["sha256"],
            sha256_file(SANDBOX_PROFILES),
            msg="ports/chromium/upstream.lock.json sandbox_profiles.sha256 is stale",
        )

    def test_round2_document_records_the_split_commands_and_not_run_limits(self):
        document = ROUND2_DOC.read_text(encoding="utf-8")
        for facet in (
            "PREPARATION_ONLY",
            "unified-cpu-pool",
            "--features unified-cpu-pool",
            "测试命令",
            "NOT_READY",
            "QEMU",
            "NOT_RUN",
            "tools/a09_r2_post_integration_selfcheck.py",
            "tests.host.test_a09_impl_10_unified_acceptance_harness",
        ):
            with self.subTest(facet=facet):
                self.assertIn(facet, document)


if __name__ == "__main__":
    unittest.main()
