"""Host test for the f02-g1-if01-v1 candidate vectors/oracle.

This test only reads checked-in files and runs the independent Python oracle.
It never builds or runs the kernel, QEMU, Chromium or a device.  Passing it
proves only that the candidate material is internally consistent; G1 stays
NOT_READY and all eight G1-IF-01 gaps stay OPEN.
"""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "verify_f02_g1_if01_vectors.py"
VECTORS = ROOT / "docs" / "implementation" / "f02-g1-if01-v1" / "vectors.json"
SPEC = ROOT / "docs" / "implementation" / "f02-g1-if01-v1" / "spec.md"
FREEZE = ROOT / "docs" / "design" / "v0.30.3" / "contracts" / "g1" / "freeze_register.json"

EXPECTED_GAPS = (
    "semantic_fields",
    "authority",
    "lifecycle_and_linearization",
    "encoding_and_compatibility",
    "finite_capacity",
    "positive_negative_vectors",
    "independent_oracle",
    "migration_and_retirement",
)


def load_oracle():
    spec = importlib.util.spec_from_file_location("verify_f02_g1_if01_vectors", TOOL)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class F02G1If01VectorsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.oracle = load_oracle()
        cls.vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
        cls.spec = SPEC.read_text(encoding="utf-8")
        cls.by_id = {case["id"]: case for case in cls.vectors["cases"]}

    # -- helper -------------------------------------------------------------
    def run_tool(self, vectors_path=None):
        args = [sys.executable, "-B", str(TOOL)]
        if vectors_path is not None:
            args += ["--vectors", str(vectors_path)]
        return subprocess.run(
            args,
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def temp_vector_file(self, data):
        tmp = tempfile.TemporaryDirectory(prefix="f02-g1-if01-")
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "vectors.json"
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        return path

    # -- spec and formal state ---------------------------------------------
    def test_spec_is_labelled_candidate_and_covers_every_gap(self):
        self.assertGreater(len(self.spec), 5000)
        for token in (
            "CANDIDATE_IMPLEMENTATION_SPEC",
            "INDEPENDENT_REVIEW = NOT_RUN",
            "FORMAL_FREEZE = NOT_RUN",
            "非独立复核",
            "非正式冻结",
            "gate_effect = none",
            "G1 `NOT_READY`",
        ):
            self.assertIn(token, self.spec)
        for gap in EXPECTED_GAPS:
            self.assertIn(gap, self.spec)
        for keyword in (
            "cpu_generation",
            "topology_epoch",
            "config_epoch",
            "snapshot_seq",
            "Online",
            "Offline",
            "Draining",
            "Suspect",
            "Admitted",
            "AffinityDenied",
            "IsaIncompatible",
            "PartitionDenied",
            "唯一受保护 authority",
            "SHA-256",
            "41088",
            "1024",
            "effective",
            "desired",
            "reliable_stop",
            "OLD_OBLIGATIONS_REMAIN",
            "TARGET_NOT_ELIGIBLE",
            "迁移中途失败",
        ):
            self.assertIn(keyword, self.spec, keyword)
        # The spec's count summary must match the checked-in vectors.
        self.assertIn(str(len(self.vectors["cases"])), self.spec)
        self.assertIn("111", self.spec)
        self.assertIn("22 positive", self.spec)
        self.assertIn("89 negative", self.spec)

    def test_freeze_register_keeps_all_eight_gaps_open_and_g1_not_ready(self):
        register = json.loads(FREEZE.read_text(encoding="utf-8"))
        family = next(f for f in register["families"] if f["id"] == "G1-IF-01")
        self.assertEqual(family["g1_status"], "NOT_READY")
        kinds = [gap["kind"] for gap in family["gaps"]]
        self.assertEqual(tuple(kinds), EXPECTED_GAPS)
        self.assertEqual(len(kinds), 8)
        for gap in family["gaps"]:
            self.assertEqual(gap["status"], "OPEN", gap["kind"])
            self.assertIsNone(gap["evidence"], gap["kind"])
        self.assertEqual(register["formal_gates"]["G0"], "REVIEW_PENDING")
        self.assertEqual(register["formal_gates"]["G1"], "NOT_READY")
        for gate in ("G2", "G3", "G4-QEMU", "G5-ARCH"):
            self.assertEqual(register["formal_gates"][gate], "NOT_RUN")

    # -- vector file structure ---------------------------------------------
    def test_vectors_schema_counts_coverage_and_boundaries(self):
        data = self.vectors
        self.assertEqual(data["artifact_status"], "CANDIDATE_IMPLEMENTATION_SPEC")
        self.assertEqual(data["independent_review"], "NOT_RUN")
        self.assertEqual(data["formal_freeze"], "NOT_RUN")
        self.assertEqual(data["formal_gate_effect"], "none")
        self.assertEqual(data["spec_version"], "f02-g1-if01-v1")
        self.assertEqual(data["vectors_version"], 1)
        self.assertEqual(data["oracle"]["version"], "1")
        # The oracle's own schema validator must accept the checked-in file.
        self.oracle.validate_vectors(data)

        cases = data["cases"]
        self.assertGreaterEqual(len(cases), 20)
        self.assertEqual(len(cases), 111)
        ids = [case["id"] for case in cases]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(sum(c["kind"] == "positive" for c in cases), 8)
        self.assertGreaterEqual(sum(c["kind"] == "negative" for c in cases), 8)

        gaps = {case["gap"] for case in cases}
        self.assertEqual(gaps, set(EXPECTED_GAPS))
        coverage = {tag for case in cases for tag in case["covers"]}
        self.assertEqual(coverage, set(self.oracle.REQUIRED_COVERAGE))
        modes = {case["mode"] for case in cases}
        self.assertEqual(
            modes,
            {
                "model",
                "observation",
                "generation",
                "lifecycle",
                "migration",
                "retirement",
                "billing",
                "encoding",
            },
        )
        reasons = {
            case["expected"]["reason"]
            for case in cases
            if case["expected"]["outcome"] == "REJECT"
        }
        self.assertGreaterEqual(len(reasons), 36)
        for token in (
            "Offline",
            "OnlineUnknown",
            "Unhealthy",
            "Draining",
            "Suspect",
            "HealthUnknown",
            "NotAdmitted",
            "AdmissionUnknown",
            "CapabilityUnknown",
            "CapabilityUnclassified",
            "UnknownIsaRequirement",
            "IsaIncompatible",
            "AffinityDenied",
            "PartitionDenied",
            "DuplicateCpu",
            "ZeroProfileGeneration",
            "ZeroCpuGeneration",
            "UnsupportedVersion",
            "StaleProfileGeneration",
            "StaleCpuGeneration",
            "StaleTopologyEpoch",
            "StaleConfigEpoch",
            "StaleSnapshotSeq",
            "NoCandidate",
            "NotDeclared",
            "GENERATION_EXHAUSTED",
            "NO_RELIABLE_STOP_PROOF",
            "TARGET_NOT_ELIGIBLE:Draining",
            "OWNER_EPOCH_NOT_MONOTONIC",
            "OLD_OBLIGATIONS_REMAIN",
            "BILLING_OVER_GRANT",
            "BadDigest",
            "TooManyRecords",
        ):
            self.assertIn(token, reasons)

        # Required boundary scenarios are present as named cases.
        for cid in (
            "allow_cpu0_business",
            "allow_two_cpu_sparse_nonzero",
            "allow_four_cpu_partitioned_pool",
            "allow_max_u32_sparse_cpu_id",
            "reject_observation_empty_snapshot_no_candidate",
            "reject_duplicate_cpu",
            "reject_zero_cpu_generation_record",
            "reject_stale_cpu_generation",
            "reject_observation_stale_config_epoch",
            "reject_isa_incompatible",
            "reject_affinity_denied",
            "reject_partition_denied",
            "reject_generation_exhausted_at_u64_max",
            "reject_migration_mid_failure_target_draining",
            "reject_migration_mid_failure_no_reliable_stop_proof",
            "reject_encoding_too_many_records",
            "allow_billing_conservation_exact_bound",
            "allow_lifecycle_planned_drain",
        ):
            self.assertIn(cid, self.by_id)

        constants = data["constants"]
        self.assertEqual(constants["max_cpu_id"], (1 << 32) - 1)
        self.assertEqual(constants["max_generation"], (1 << 64) - 1)
        self.assertEqual(constants["max_snapshot_records"], 1024)
        self.assertEqual(constants["snapshot_header_bytes"], 128)
        self.assertEqual(constants["snapshot_record_bytes"], 40)
        self.assertEqual(
            constants["snapshot_max_bytes"], 128 + 40 * 1024
        )
        self.assertEqual(constants["known_isa_mask"], 31)

        # The four named candidate boundaries must appear as vector cases.
        self.assertEqual(
            self.by_id["reject_generation_exhausted_at_u64_max"]["expected"]["reason"],
            "GENERATION_EXHAUSTED",
        )
        self.assertEqual(
            self.by_id["reject_encoding_too_many_records"]["expected"]["reason"],
            "TooManyRecords",
        )
        self.assertEqual(
            self.by_id["reject_encoding_length_mismatch"]["expected"]["reason"],
            "BadLength",
        )

    # -- CLI accept/reject behaviour ---------------------------------------
    def test_cli_checked_in_vectors_exit_zero_without_any_gate_claim(self):
        proc = self.run_tool()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(result["ok"])
        self.assertEqual(result["artifact_status"], "CANDIDATE_IMPLEMENTATION_SPEC")
        self.assertEqual(result["formal_verdict"], "NOT_RUN")
        self.assertEqual(result["independent_review"], "NOT_RUN")
        self.assertEqual(result["formal_freeze"], "NOT_RUN")
        self.assertEqual(result["gate_effect"], "none")
        self.assertEqual(result["g1_gate"], "NOT_READY")
        self.assertEqual(result["case_count"], len(self.vectors["cases"]))
        self.assertEqual(result["allow_count"], 22)
        self.assertEqual(result["reject_count"], 89)
        self.assertEqual(result["mismatches"], [])
        for key in (
            "spec_sha256",
            "vectors_sha256",
            "oracle_sha256",
            "freeze_register_sha256",
            "profile_candidate_sha256",
            "unified_cpu_rs_sha256",
            "unified_cpu_observation_rs_sha256",
        ):
            self.assertRegex(result["digests"][key], r"^[0-9a-f]{64}$")

    def test_cli_tampered_expectation_exits_three_with_mismatch(self):
        data = copy.deepcopy(self.vectors)
        target = next(c for c in data["cases"] if c["id"] == "allow_cpu0_business")
        target["kind"] = "negative"
        target["expected"] = {"outcome": "REJECT", "reason": "Offline"}
        path = self.temp_vector_file(data)
        proc = self.run_tool(path)
        self.assertEqual(proc.returncode, 3, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertFalse(result["ok"])
        self.assertEqual(result["mismatches"][0]["id"], "allow_cpu0_business")
        self.assertEqual(result["mismatches"][0]["actual"]["outcome"], "ALLOW")

    def test_cli_invalid_vector_files_exit_two(self):
        # Fewer than 20 cases.
        data = copy.deepcopy(self.vectors)
        data["cases"] = data["cases"][:19]
        proc = self.run_tool(self.temp_vector_file(data))
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["error"], "invalid_vectors")

        # Duplicate case id.
        data = copy.deepcopy(self.vectors)
        data["cases"][1]["id"] = data["cases"][0]["id"]
        proc = self.run_tool(self.temp_vector_file(data))
        self.assertEqual(proc.returncode, 2, proc.stderr)

        # Required coverage tag missing from all cases.
        data = copy.deepcopy(self.vectors)
        for case in data["cases"]:
            case["covers"] = [tag for tag in case["covers"] if tag != "cpu0"]
        proc = self.run_tool(self.temp_vector_file(data))
        self.assertEqual(proc.returncode, 2, proc.stderr)

        # A missing path is invalid input, not exit 0/3.
        proc = self.run_tool(ROOT / "does-not-exist-f02-g1-if01-vectors.json")
        self.assertEqual(proc.returncode, 2, proc.stderr)

    # -- oracle behaviour on mutated values ---------------------------------
    def test_oracle_recomputes_accept_and_specific_rejections(self):
        oracle = self.oracle
        base = self.by_id["allow_cpu0_business"]
        self.assertEqual(oracle.evaluate_case(base)[:2], ("ALLOW", None))

        def verdict(mutator, expected_outcome, expected_reason):
            case = copy.deepcopy(base)
            mutator(case)
            outcome, reason, _ = oracle.evaluate_case(case)
            self.assertEqual(outcome, expected_outcome)
            if expected_outcome == "REJECT":
                self.assertEqual(reason, expected_reason)

        verdict(
            lambda c: c["profile"]["records"][0].update({"health": "Draining"}),
            "REJECT",
            "Draining",
        )
        verdict(
            lambda c: c["profile"]["records"][0].update({"online": "Unknown"}),
            "REJECT",
            "OnlineUnknown",
        )
        verdict(
            lambda c: c["profile"]["records"][0].update({"health": "Suspect"}),
            "REJECT",
            "Suspect",
        )
        verdict(
            lambda c: c["profile"]["records"][0].update({"admission": "Unknown"}),
            "REJECT",
            "AdmissionUnknown",
        )
        verdict(
            lambda c: c["request"].update({"cpu_generation": 0}),
            "REJECT",
            "ZeroCpuGeneration",
        )
        verdict(
            lambda c: c["request"].update({"cpu_generation": 1}),
            "REJECT",
            "StaleCpuGeneration",
        )
        verdict(
            lambda c: c["request"].update({"affinity": {"kind": "Only", "cpus": []}}),
            "REJECT",
            "AffinityDenied",
        )
        verdict(
            lambda c: c["request"].update(
                {"partitions": {"kind": "Only", "partitions": []}}
            ),
            "REJECT",
            "PartitionDenied",
        )
        verdict(
            lambda c: c["request"].update({"required_features": 32}),
            "REJECT",
            "UnknownIsaRequirement",
        )
        # isa subset failure needs a requirement outside the 3 low bits.
        case = copy.deepcopy(base)
        case["profile"]["records"][0]["isa"] = {"known": True, "bits": 3}
        case["request"]["required_features"] = 4
        self.assertEqual(oracle.evaluate_case(case)[:2], ("REJECT", "IsaIncompatible"))

        verdict(
            lambda c: c["profile"]["records"].append(copy.deepcopy(c["profile"]["records"][0])),
            "REJECT",
            "DuplicateCpu",
        )
        verdict(
            lambda c: c["profile"]["records"][0].update({"generation": 0}),
            "REJECT",
            "ZeroCpuGeneration",
        )
        case = copy.deepcopy(self.by_id["allow_observation_coherent_epochs"])
        case["current_epochs"]["topology_epoch"] += 1
        self.assertEqual(oracle.evaluate_case(case)[:2], ("REJECT", "StaleTopologyEpoch"))
        case = copy.deepcopy(self.by_id["allow_observation_coherent_epochs"])
        case["profile"]["records"] = []
        case["request"]["cpu"] = 0
        self.assertEqual(oracle.evaluate_case(case)[:2], ("REJECT", "NoCandidate"))

    def test_oracle_source_is_standard_library_only_and_has_no_rust_call(self):
        source = TOOL.read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertTrue(
            imported <= {"__future__", "argparse", "hashlib", "json", "struct", "sys", "pathlib"},
            imported,
        )
        self.assertNotIn("subprocess", source)
        self.assertNotIn("cargo", source.lower())
        self.assertIn("def evaluate_case", source)
        self.assertIn("def encode_snapshot_v1", source)
        self.assertIn("def decode_snapshot_v1", source)

    # -- explicit boundary behaviour ----------------------------------------
    def test_encoding_roundtrip_and_1024_record_boundary(self):
        oracle = self.oracle
        profile = copy.deepcopy(self.by_id["allow_encoding_roundtrip_four_cpu_snapshot"]["profile"])
        raw = oracle.encode_snapshot_v1(profile)
        self.assertEqual(raw[:8], b"CXG1IF01")
        self.assertEqual(len(raw), 128 + 40 * 4)
        self.assertEqual(oracle.decode_snapshot_v1(raw), (profile, None))

        def make_records(count):
            return [
                {
                    "cpu": index,
                    "generation": index + 1,
                    "online": "Online",
                    "health": "Healthy",
                    "admission": "Admitted",
                    "isa": {"known": True, "bits": 31},
                    "partition": 0,
                }
                for index in range(count)
            ]

        digest = profile["config_digest"]
        at_max = oracle._profile(make_records(1024), config_digest=digest)
        raw_max = oracle.encode_snapshot_v1(at_max)
        self.assertEqual(len(raw_max), oracle.SNAPSHOT_MAX_BYTES)
        self.assertEqual(len(raw_max), 41088)
        decoded, reason = oracle.decode_snapshot_v1(raw_max)
        self.assertIsNone(reason)
        self.assertEqual(len(decoded["records"]), 1024)
        self.assertEqual(decoded["records"][-1]["cpu"], 1023)

        too_many = oracle._profile(make_records(1025), config_digest=digest)
        with self.assertRaises(oracle.EncodingError) as caught:
            oracle.encode_snapshot_v1(too_many)
        self.assertEqual(caught.exception.reason, "TooManyRecords")

        self.assertEqual(oracle.decode_snapshot_v1(b"")[1], "TruncatedHeader")
        self.assertEqual(oracle.decode_snapshot_v1(raw[:127])[1], "TruncatedHeader")
        self.assertEqual(oracle.decode_snapshot_v1(raw[:-1])[1], "BadLength")
        digest_flipped = bytearray(raw)
        digest_flipped[127] ^= 0x01
        self.assertEqual(oracle.decode_snapshot_v1(bytes(digest_flipped))[1], "BadDigest")

    def test_migration_mid_failure_retains_old_owner_then_can_retry(self):
        oracle = self.oracle
        case = self.by_id["reject_migration_mid_failure_target_draining"]
        outcome, reason, post = oracle.evaluate_case(case)
        self.assertEqual((outcome, reason), ("REJECT", "TARGET_NOT_ELIGIBLE:Draining"))
        self.assertEqual(post, case["expected"]["post"])
        self.assertEqual(post["owner_cpu"], 1)
        self.assertEqual(post["owner_epoch"], 5)
        self.assertEqual(post["outstanding_obligations"], 3)
        self.assertEqual(post["service_generation"], 9)
        self.assertEqual(post["authority_generation"], 4)

        repaired = copy.deepcopy(case)
        for record in repaired["migration"]["target"]["profile"]["records"]:
            if record["cpu"] == 4:
                record["health"] = "Healthy"
        outcome, reason, post = oracle.evaluate_case(repaired)
        self.assertEqual((outcome, reason), ("ALLOW", None))
        self.assertEqual(post["owner_cpu"], 4)
        self.assertEqual(post["owner_cpu_generation"], 1)
        self.assertEqual(post["owner_epoch"], 6)
        self.assertEqual(post["outstanding_obligations"], 3)
        self.assertEqual(post["service_generation"], 9)
        self.assertEqual(post["authority_generation"], 4)

        no_proof = self.by_id["reject_migration_mid_failure_no_reliable_stop_proof"]
        self.assertEqual(
            oracle.evaluate_case(no_proof)[:2],
            ("REJECT", "NO_RELIABLE_STOP_PROOF"),
        )
        proof_fixed = copy.deepcopy(no_proof)
        proof_fixed["migration"]["stop_proof"]["kind"] = "reliable_stop"
        self.assertEqual(oracle.evaluate_case(proof_fixed)[:2], ("ALLOW", None))

    def test_billing_and_retirement_boundaries(self):
        oracle = self.oracle
        self.assertEqual(
            oracle.evaluate_case(self.by_id["allow_billing_conservation_exact_bound"])[:2],
            ("ALLOW", None),
        )
        self.assertEqual(
            oracle.evaluate_case(self.by_id["reject_billing_over_grant"])[:2],
            ("REJECT", "BILLING_OVER_GRANT"),
        )
        self.assertEqual(
            oracle.evaluate_case(self.by_id["reject_retirement_old_obligations_remain"])[:2],
            ("REJECT", "OLD_OBLIGATIONS_REMAIN"),
        )
        self.assertEqual(
            oracle.evaluate_case(
                self.by_id["allow_retirement_after_obligations_cleared_with_stop_proof"]
            )[:2],
            ("ALLOW", None),
        )

    def test_no_generated_bytecode_or_temp_artifacts_inside_worktree(self):
        # Only the implementation proposal and its inputs belong here.
        # Superseded owner decisions cannot grant approval on the current L1.
        self.assertEqual(sorted(p.name for p in SPEC.parent.iterdir()), ["spec.md", "vectors.json"])


if __name__ == "__main__":
    unittest.main()
