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
* do the implementation docs still state the actual Cargo feature values, and
  does the design-internal ``evidence_refs`` digest checker report stale
  references (tested with synthetic negative and positive references here;
  the live design check is ``test_a09_r2_design_evidence_refs``)?

The default, feature and evidence commands are recorded separately in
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
import tempfile
import unittest

from tools import design_archive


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


def design_evidence_ref_mismatches(design_dir: Path, root: Path):
    """Return every design ``evidence_refs`` path/sha256 mismatch.

    The check walks the frozen design JSON recursively rather than trusting
    ``SHA256SUMS.txt`` alone: the manifest proves the design file bytes have
    not changed, while ``evidence_refs`` claim what worktree source bytes the
    design was derived from.  References are relative to the worktree root.
    """
    mismatches = []
    for document_path in sorted(design_dir.rglob("*.json")):
        document = json.loads(document_path.read_text(encoding="utf-8"))

        def walk(node, pointer):
            if isinstance(node, dict):
                refs = node.get("evidence_refs")
                if isinstance(refs, list):
                    for index, ref in enumerate(refs):
                        if not (
                            isinstance(ref, dict)
                            and isinstance(ref.get("path"), str)
                            and isinstance(ref.get("sha256"), str)
                        ):
                            continue
                        relative = ref["path"]
                        target = root / relative
                        where = (
                            f"{document_path.relative_to(design_dir)}:"
                            f"{pointer}/evidence_refs[{index}]"
                        )
                        if not target.is_file():
                            mismatches.append(f"{where}: {relative}: MISSING")
                            continue
                        if relative == design_archive.ARCHIVE.as_posix():
                            member = ref.get("archive_member")
                            if not isinstance(member, str) or not member:
                                mismatches.append(
                                    f"{where}: {relative}: missing archive_member"
                                )
                                continue
                            try:
                                actual = hashlib.sha256(
                                    design_archive.read_member(
                                        target.read_bytes(), member
                                    )
                                ).hexdigest()
                            except (ValueError, OSError) as error:
                                mismatches.append(f"{where}: {relative}: {error}")
                                continue
                        else:
                            actual = sha256_file(target)
                        if actual != ref["sha256"]:
                            mismatches.append(
                                f"{where}: {relative}: expected "
                                f"{ref['sha256']}, observed {actual}"
                            )
                for key, value in node.items():
                    walk(value, pointer + "/" + str(key))
            elif isinstance(node, list):
                for index, value in enumerate(node):
                    walk(value, pointer + f"[{index}]")

        walk(document, "")
    return mismatches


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
        spec = importlib.util.spec_from_file_location(
            "a09_r2_post_integration_selfcheck", SELF_CHECK_SCRIPT
        )
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        discovered = {}
        for relative, _declared in module.FEATURE_TEST_GROUPS:
            found = set()
            for path in sorted((ROOT / relative).glob("*.rs")):
                first = path.read_text(encoding="utf-8").splitlines()[0].strip()
                if first == CANDIDATE_TEST_FEATURE_LINE:
                    found.add(path.stem)
            discovered[relative] = found
        self.assertEqual(
            set(module.CANDIDATE_TEST_TARGETS),
            discovered["crates/kernel-core/tests"],
        )
        self.assertEqual(
            set(module.PROTOTYPE_CANDIDATE_TEST_TARGETS),
            discovered["crates/prototype/tests"],
        )
        self.assertEqual(module._feature_target_errors(), [])

        # The default command group must not enable the candidate feature;
        # only the explicit feature commands may do so, for both crates.
        self.assertTrue(module.DEFAULT_COMMANDS)
        for command in module.DEFAULT_COMMANDS:
            with self.subTest(default_command=command[:6]):
                self.assertNotIn("--features", command)
                self.assertNotIn("unified-cpu-pool", command)
        feature_commands = {}
        for command in module.FEATURE_COMMANDS:
            with self.subTest(feature_command=command[:8]):
                self.assertIn("--features", command)
                position = command.index("--features")
                self.assertEqual(
                    command[position + 1 : position + 2],
                    ("unified-cpu-pool",),
                )
                self.assertIn("-p", command)
                package = command[command.index("-p") + 1]
                self.assertNotIn(package, feature_commands)
                feature_commands[package] = command
        self.assertEqual(
            set(feature_commands), {"cyxia-kernel-core", "cyxia-prototype"}
        )
        for package, targets in (
            ("cyxia-kernel-core", module.CANDIDATE_TEST_TARGETS),
            ("cyxia-prototype", module.PROTOTYPE_CANDIDATE_TEST_TARGETS),
        ):
            feature_command = feature_commands[package]
            self.assertIn("--test", feature_command)
            for target in targets:
                self.assertIn(target, feature_command)

        # REVIEW blocker negative gates are listed separately (post-fix);
        # they remain RED until F01 merges and are not part of these groups.
        self.assertTrue(module.POST_FIX_COMMANDS)
        post_fix = " ".join(" ".join(c) for c in module.POST_FIX_COMMANDS)
        self.assertIn("a09_post_fix_blocker_selfcheck.py", post_fix)

        # The feature has a non-default, opt-in manifest entry in all three
        # crates; the prototype dependency is optional and transitively turns
        # on kernel-core's candidate feature.
        for relative, expected, has_default_line in (
            (
                "kernel/Cargo.toml",
                'unified-cpu-pool = ["cyxia-kernel-core/unified-cpu-pool"]',
                True,
            ),
            (
                "crates/kernel-core/Cargo.toml",
                'unified-cpu-pool = ["v0303-realtime"]',
                True,
            ),
            (
                "crates/prototype/Cargo.toml",
                'unified-cpu-pool = ["dep:cyxia-kernel-core", '
                '"cyxia-kernel-core/unified-cpu-pool"]',
                False,
            ),
        ):
            lines = (ROOT / relative).read_text(encoding="utf-8").splitlines()
            self.assertIn(expected, [line.strip() for line in lines])
            defaults = [
                line for line in lines if line.strip().startswith("default = [")
            ]
            if has_default_line:
                self.assertEqual(len(defaults), 1)
                self.assertNotIn("unified-cpu-pool", defaults[0])
            else:
                self.assertEqual(defaults, [])

    def test_implementation_docs_record_the_actual_candidate_feature(self):
        docs = {
            "docs/implementation/a09-impl-03-role-authority-candidate-20261219.md": (
                'unified-cpu-pool = ["v0303-realtime"]',
            ),
            "docs/implementation/a09-impl-04-capability-publish-20261219.md": (
                'unified-cpu-pool = ["v0303-realtime"]',
            ),
            "docs/implementation/a09-impl-06-settlement-generalize-20261219.md": (
                'unified-cpu-pool = ["cyxia-kernel-core/unified-cpu-pool"]',
            ),
            "docs/implementation/a09-impl-08-wake-route-candidate-20261219.md": (
                'unified-cpu-pool = ["v0303-realtime"]',
            ),
        }
        for relative, expected_fragments in docs.items():
            document = (ROOT / relative).read_text(encoding="utf-8")
            with self.subTest(document=relative):
                self.assertNotIn("unified-cpu-pool = []", document)
                for fragment in expected_fragments:
                    self.assertIn(fragment, document)

        role_authority = (
            ROOT
            / "docs/implementation/a09-impl-03-role-authority-candidate-20261219.md"
        ).read_text(encoding="utf-8")
        self.assertNotIn("不依赖默认 `v0303-realtime`", role_authority)
        self.assertIn(
            "unified-cpu-pool = [\"v0303-realtime\"]",
            (ROOT / "crates/kernel-core/Cargo.toml").read_text(encoding="utf-8"),
        )
        self.assertIn(
            "unified-cpu-pool = [\"cyxia-kernel-core/unified-cpu-pool\"]",
            (ROOT / "kernel/Cargo.toml").read_text(encoding="utf-8"),
        )

    def test_design_evidence_ref_digest_check_detects_stale_and_accepts_fresh_refs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "ports/example.json"
            source.parent.mkdir(parents=True)
            source.write_bytes(b'{"example": true}\n')
            fresh_sha = sha256_file(source)
            fresh_dir = root / "fresh-design"
            fresh_dir.mkdir()
            (fresh_dir / "verification.json").write_text(
                json.dumps(
                    {
                        "bindings": {
                            "example": {
                                "evidence_refs": [
                                    {
                                        "path": "ports/example.json",
                                        "sha256": fresh_sha,
                                    }
                                ]
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                design_evidence_ref_mismatches(fresh_dir, root),
                [],
            )

            stale_dir = root / "stale-design"
            stale_dir.mkdir()
            (stale_dir / "verification.json").write_text(
                json.dumps(
                    {
                        "bindings": {
                            "example": {
                                "evidence_refs": [
                                    {
                                        "path": "ports/example.json",
                                        "sha256": "0" * 64,
                                    },
                                    {
                                        "path": "ports/missing.json",
                                        "sha256": fresh_sha,
                                    },
                                ]
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            mismatches = design_evidence_ref_mismatches(stale_dir, root)
            self.assertEqual(len(mismatches), 2)
            self.assertTrue(any("expected " + ("0" * 64) in item for item in mismatches))
            self.assertTrue(any("MISSING" in item for item in mismatches))

    def test_design_evidence_ref_digest_check_uses_archive_member_digest(self):
        from tools.chromium_profile_bindings import PLAN_MD

        archive = ROOT / design_archive.ARCHIVE
        member_digest = hashlib.sha256(
            design_archive.read_member(archive.read_bytes(), PLAN_MD)
        ).hexdigest()
        archive_digest = sha256_file(archive)
        self.assertNotEqual(member_digest, archive_digest)

        with tempfile.TemporaryDirectory() as directory:
            design = Path(directory)
            definition = {
                "bindings": {
                    "example": {
                        "evidence_refs": [
                            {
                                "path": design_archive.ARCHIVE.as_posix(),
                                "sha256": member_digest,
                                "archive_member": PLAN_MD,
                            }
                        ]
                    }
                }
            }
            (design / "verification.json").write_text(
                json.dumps(definition), encoding="utf-8"
            )
            self.assertEqual(design_evidence_ref_mismatches(design, ROOT), [])

            definition["bindings"]["example"]["evidence_refs"][0][
                "sha256"
            ] = archive_digest
            (design / "verification.json").write_text(
                json.dumps(definition), encoding="utf-8"
            )
            mismatches = design_evidence_ref_mismatches(design, ROOT)
            self.assertEqual(len(mismatches), 1)
            self.assertIn("expected " + archive_digest, mismatches[0])

    def test_feature_target_preflight_accepts_complete_set_and_fails_on_missing_target(self):
        spec = importlib.util.spec_from_file_location(
            "a09_r2_post_integration_selfcheck", SELF_CHECK_SCRIPT
        )
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative, targets in module.FEATURE_TEST_GROUPS:
                test_dir = root / relative
                test_dir.mkdir(parents=True)
                for target in targets:
                    (test_dir / f"{target}.rs").write_text(
                        CANDIDATE_TEST_FEATURE_LINE + "\n",
                        encoding="utf-8",
                    )
            self.assertEqual(module._feature_target_errors(root), [])

            (root / "crates/prototype/tests/unified_completion_supply.rs").unlink()
            errors = module._feature_target_errors(root)
            self.assertTrue(
                any(
                    "crates/prototype/tests/unified_completion_supply.rs" in error
                    and "missing" in error
                    for error in errors
                ),
                errors,
            )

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
