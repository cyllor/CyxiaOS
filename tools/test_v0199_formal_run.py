"""Regressions for immutable Verdict v4 pre-run inputs."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

if __package__:
    from . import v0199_formal_run as run
    from .verify_v0199_verdicts import digest
    from .verify_v020_g0_freeze import verify_topology_and_abi
else:
    import v0199_formal_run as run
    from verify_v0199_verdicts import digest
    from verify_v020_g0_freeze import verify_topology_and_abi


SECURITY_LIMITS = bytes.fromhex(
    "0f00000000000000100840400001400008208000002000001010402000080010"
    "20100001082008080801081004042008e8033c00dc05f605004000400808101e"
    "00c800b80b05b80be80305412c01e803e80320101000041e0503180108001800"
    "1004080420001000000100580220100001e803036400e803e803030808102004"
    "0105f401e803fa006400640005003200041e0008114020101008040502780000"
    "10000000000004000000012d0000000000000000000000000000000000000000"
    "00000000000000000000000000000000"
)
D08 = 5 << 16 | 8
P10 = 1 << 16 | 10


def encode(obj):
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def topology_mutations(topology):
    if b"pub use super::role_manifest_v0199::" in topology:
        return (
            ("role_manifest_v0199.rs", b"CONTROL_CPU: usize = 0;", b"CONTROL_CPU: usize = 1;"),
            ("role_manifest_v0199.rs", b"BUSINESS_MASK: u64 = 0b1110;", b"BUSINESS_MASK: u64 = 0b1111;"),
            ("cpu0_v0199.rs", b"REQUIRED_ONLINE_MASK as ONLINE", b"BUSINESS_MASK as ONLINE"),
        )
    return (("cpu0_v0199.rs", b"CONTROL_CPU: usize = 0;", b"CONTROL_CPU: usize = 1;"),)


class TopologyProjection(unittest.TestCase):
    def test_current_manifest_binding_and_abi(self):
        # Exercise the current worktree separately from committed-source replay.
        def read(path):
            return run.design_archive.legacy_file(run.ROOT, path).read_bytes()

        baseline = read(run.G1_BASELINE)
        self.assertEqual(len(verify_topology_and_abi(read, baseline)), 19)
        topology = read("crates/kernel-core/src/control_plane/cpu0_v0199.rs")
        for name, before, changed in topology_mutations(topology):
            def mutated(path):
                data = read(path)
                if path.endswith("/" + name):
                    self.assertIn(before, data)
                    return data.replace(before, changed, 1)
                return data

            with self.subTest(source=name, pattern=before), self.assertRaisesRegex(ValueError, "topology changed"):
                verify_topology_and_abi(mutated, baseline)


class FormalRun(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        rule = struct.pack("<IHHQHHHHII", 1, 1, 1, 0, 0, 1, 2, 0, 64, 0)
        predicate = struct.pack("<HB5sQ", 1, 2, bytes(5), 55)
        values = struct.pack("<HHIHHI", 33, 1, 0, 36, 0, 0)
        self.rules = struct.pack("<IHHQIIQ", 0x43595255, 2, 32, 1, 1, 96, 0) + rule + predicate + values
        self.profile = struct.pack("<IHHQ", 0x43595350, 3, 256, 2) + bytes.fromhex(digest(self.rules)) + SECURITY_LIMITS
        for path, raw in {
            "rules.bin": self.rules, "security.bin": self.profile, "platform.json": b"pinned platform\n",
            "reopen.elf": b"reopen ELF fixture", "input.json": b"planned input\n",
            "checker.py": b"checker code fixture", "config.json": b"pinned checker config\n",
            "qemu": b"QEMU binary fixture", "fresh.elf": b"fresh ELF fixture", "offline.bin": b"offline catalog fixture",
        }.items():
            (self.root / path).write_bytes(raw)
        commit, tree = subprocess.check_output(
            ["git", "-C", str(run.ROOT), "rev-parse", "HEAD", "HEAD^{tree}"], text=True, timeout=10,
        ).splitlines()
        self.proof = {
            "test_id": D08, "proof_class": "RUNTIME_QEMU", "checker_id": (5 << 16) | 1, "checker_version": 1,
            "boot_epoch": 2, "controller_epoch": 0, "security_epoch": 0, "object_or_stream_generation": 0,
            "seed": 3, "fault_point_id": 1, "binary": "reopen.elf", "input": "input.json",
            "checker": "checker.py", "checker_config": "config.json",
            "artifacts": {"qemu": "qemu", "fresh_elf": "fresh.elf", "offline_config": "offline.bin"},
        }
        self.plan = {"schema": run.PLAN_SCHEMA, "run_id": 19, "scope": "g4", "source_commit": commit,
                     "source_tree": tree, "security_profile": "security.bin", "rule_profile": "rules.bin",
                     "platform": "platform.json", "proofs": [self.proof]}

    def load(self, raw):
        return run.load_frozen_run(raw, digest(raw), self.root)

    def test_exact_hashes_and_checker_inputs(self):
        raw = run.freeze_run(self.plan, self.root)
        self.assertEqual(run.freeze_run(self.plan, self.root), raw)
        manifest = self.load(raw)
        self.assertEqual(manifest["inventory_sha256"], run.inventory()[3])
        proof, = manifest["proofs"]
        self.assertEqual(proof["binary_hash"], proof["binary"]["sha256"])
        self.assertEqual(proof["input_hash"], proof["input"]["sha256"])
        self.assertEqual(proof["design_hash"], manifest["design_hash"])
        self.assertEqual(proof["security_profile_hash"], digest(self.profile))
        self.assertEqual(proof["rule_hash"], digest(self.rules))
        self.assertIsNone(run.verify_artifact(self.root, proof["checker"]))
        self.assertEqual(run.verify_artifact(self.root, proof["checker"], read_limit=256), b"checker code fixture")
        self.assertEqual(set(proof["artifacts"]), {"qemu", "fresh_elf", "offline_config"})

    def test_external_pin_rejects_changed_manifest(self):
        raw = run.freeze_run(self.plan, self.root)
        with self.assertRaisesRegex(ValueError, "not the locked input"):
            run.load_frozen_run(raw + b" ", digest(raw), self.root)

    def test_committed_normative_files_must_match_the_g0_lock(self):
        raw = run.freeze_run(self.plan, self.root)
        read_blob = run.frozen_source_blob

        def committed_blob(root, revision, path):
            data = read_blob(root, revision, path)
            return data + b"\n" if path == "tools/qemu/README.md" else data

        with patch.object(run, "frozen_source_blob", side_effect=committed_blob):
            with self.assertRaisesRegex(ValueError, "normative source digest mismatch"):
                self.load(raw)

    def test_frozen_abi_and_topology_are_checked_in_the_committed_source(self):
        raw = run.freeze_run(self.plan, self.root)
        read_blob = run.frozen_source_blob
        topology = read_blob(run.ROOT, self.plan["source_commit"],
                             "crates/kernel-core/src/control_plane/cpu0_v0199.rs")
        mutations = [
            ("syscall_v3.rs", b"ABI_VERSION: u16 = 3;", b"ABI_VERSION: u16 = 4;", "wrong native syscall ABI"),
            *((name, before, changed, "topology changed") for name, before, changed in topology_mutations(topology)),
        ]
        for name, before, changed, error in mutations:
            def committed_blob(root, revision, path):
                data = read_blob(root, revision, path)
                if path.endswith("/" + name):
                    self.assertIn(before, data)
                    return data.replace(before, changed, 1)
                return data

            with self.subTest(source=name), patch.object(run, "frozen_source_blob", side_effect=committed_blob):
                with self.assertRaisesRegex(ValueError, error):
                    self.load(raw)

    def test_g1_prerequisite_binds_frozen_source_and_strict_parameter_report(self):
        def artifact(path, raw):
            (self.root / path).write_bytes(raw)
            return {"path": path, "bytes": len(raw), "sha256": digest(raw)}

        g0 = run.verify_g0()
        count = g0["registered_parameters"]
        baseline = run.design_archive.legacy_file(run.ROOT, run.G1_BASELINE).read_bytes()
        owners = run.registry_owners(baseline)
        completed_registry = encode({"bindings": {key: {} for key in owners}, "gaps": {}})
        parameters = {"status": "PASS", "baseline_sha256": digest(baseline),
                      "bindings_sha256": digest(completed_registry), "closure_blockers": {},
                      "unmapped_baseline_keys": [], "registered_baseline_keys": count,
                      "verified_registered_bindings": count, "source_commit": self.plan["source_commit"],
                      "source_tree": self.plan["source_tree"]}
        g1 = {"schema": run.G1_PREREQUISITE, "source_commit": self.plan["source_commit"],
              "source_tree": self.plan["source_tree"], "design_hash": g0["baseline_sha256"], "proofs": {}}
        plan = dict(self.plan, g1_prerequisite="g1.json")
        for key in run.G1_EVIDENCE - {"parameter_use"}:
            g1["proofs"][key] = {"status": "PASS", "artifact": artifact(key, key.encode())}

        def write_g1():
            g1["proofs"]["parameter_use"] = {"status": "PASS", "artifact": artifact("params.json", encode(parameters))}
            return artifact("g1.json", encode(g1))["sha256"]

        read_blob = run.frozen_source_blob

        def committed_blob(root, revision, path):
            if path == run.G1_BINDINGS:
                return completed_registry
            return read_blob(root, revision, path)

        pin = write_g1()
        with patch.object(run, "frozen_source_blob", side_effect=committed_blob):
            raw = run.freeze_run(plan, self.root)
            self.assertEqual(run.verify_g1_prerequisite(self.load(raw), self.root),
                             {"status": "PASS", "evidence_sha256": pin})
        with self.assertRaisesRegex(ValueError, "does not bind the frozen registry"):
            self.load(raw)

        with patch.object(run, "frozen_source_blob", side_effect=committed_blob):
            for field in ("source_commit", "source_tree"):
                original = parameters.pop(field)
                with self.subTest(source=field, provenance="absent"):
                    write_g1()
                    with self.assertRaisesRegex(ValueError, "G1 parameter report belongs to a different source"):
                        run.freeze_run(plan, self.root)
                with self.subTest(source=field, provenance="mismatched"):
                    parameters[field] = "f" * 40
                    write_g1()
                    with self.assertRaisesRegex(ValueError, "G1 parameter report belongs to a different source"):
                        run.freeze_run(plan, self.root)
                parameters[field] = original

        parameters["closure_blockers"] = {"unmapped_baseline_keys": 1}
        write_g1()
        with self.assertRaisesRegex(ValueError, "G1 parameter use is open"):
            run.freeze_run(plan, self.root)
        with self.assertRaisesRegex(ValueError, "artifact digest or identity mismatch"):
            self.load(raw)

        parameters["closure_blockers"] = {}
        parameters["baseline_sha256"] = g0["baseline_sha256"]
        write_g1()
        with self.assertRaisesRegex(ValueError, "different baseline"):
            run.freeze_run(plan, self.root)
        parameters["baseline_sha256"] = digest(baseline)
        g1["source_tree"] = "f" * 40
        write_g1()
        with self.assertRaisesRegex(ValueError, "G1 prerequisite belongs to a different source"):
            run.freeze_run(plan, self.root)

    def test_changed_pinned_artifact_fails_validation(self):
        raw = run.freeze_run(self.plan, self.root)
        for artifact in ("reopen.elf", "input.json", "checker.py", "config.json", "qemu", "platform.json"):
            with self.subTest(artifact=artifact):
                path = self.root / artifact
                saved = path.read_bytes()
                mutated = bytes((saved[0] ^ 1,)) + saved[1:]
                path.write_bytes(mutated)
                try:
                    with self.assertRaisesRegex(ValueError, "artifact digest or identity mismatch"):
                        self.load(raw)
                finally:
                    path.write_bytes(saved)

    def test_profile_rule_binding_and_fixed_limits(self):
        for offset, message in ((16, "SecurityProfile rule hash"), (84, "fixed fields"), (255, "fixed fields")):
            with self.subTest(offset=offset):
                changed = bytearray(self.profile)
                changed[offset] ^= 1
                (self.root / "security.bin").write_bytes(changed)
                with self.assertRaisesRegex(ValueError, message):
                    run.freeze_run(self.plan, self.root)

    def test_matching_rule_hash_does_not_accept_noncanonical_rules(self):
        changed = bytearray(self.rules)
        # Duplicate a ranking while retaining the ordinals and exact length.
        struct.pack_into("<H", changed, 90, 1)
        (self.root / "rules.bin").write_bytes(changed)
        profile = bytearray(self.profile)
        profile[16:48] = bytes.fromhex(digest(changed))
        (self.root / "security.bin").write_bytes(profile)
        with self.assertRaisesRegex(ValueError, "invalid RuleProfile v2 value"):
            run.freeze_run(self.plan, self.root)

    def test_wrong_source_tree_and_different_frozen_design(self):
        with self.assertRaisesRegex(ValueError, "source commit/tree mismatch"):
            run.freeze_run(dict(self.plan, source_tree="1" * 40), self.root)
        raw = run.freeze_run(self.plan, self.root)
        manifest = json.loads(raw)
        manifest["design_hash"] = "a" * 64
        with self.assertRaisesRegex(ValueError, "wrong frozen G0 design hash"):
            self.load(encode(manifest))

    def test_inventory_scope_duplicate_and_missing_proofs(self):
        raw = run.freeze_run(dict(self.plan, proofs=[]), self.root)
        self.assertEqual(self.load(raw)["proofs"], [])
        arch = dict(self.proof, test_id=P10, proof_class="ARCH_A53", checker_id=(1 << 16) | 1)
        for invalid in ([arch], [self.proof, self.proof], [dict(self.proof, proof_class="MODEL_CHECK")]):
            with self.subTest(proofs=invalid):
                with self.assertRaisesRegex(ValueError, "duplicate or unknown formal proof"):
                    run.freeze_run(dict(self.plan, proofs=invalid), self.root)
        raw = run.freeze_run(dict(self.plan, scope="g5", proofs=[self.proof, arch]), self.root)
        self.assertEqual([p["test_id"] for p in self.load(raw)["proofs"]], [P10, D08])

    def test_no_future_evidence_or_loose_json_types(self):
        raw = run.freeze_run(self.plan, self.root)
        for field, value in (("seed", True), ("checker_version", True), ("evidence_count", 4),
                             ("evidence_digest", "e" * 64)):
            with self.subTest(field=field):
                manifest = json.loads(raw)
                manifest["proofs"][0][field] = value
                with self.assertRaises(ValueError):
                    self.load(encode(manifest))
        self.assertRaisesRegex(ValueError, "duplicate JSON key", self.load, b'{"scope":"g4","scope":"g5"}')

    def test_paths_must_be_canonical_and_without_symlinks(self):
        raw = run.freeze_run(self.plan, self.root)
        for name in ("../checker.py", "./checker.py", "elsewhere\\checker.py"):
            with self.subTest(path=name):
                proof = dict(self.proof, checker=name)
                with self.assertRaisesRegex(ValueError, "evidence path|escapes root"):
                    run.freeze_run(dict(self.plan, proofs=[proof]), self.root)
        path = self.root / "checker.py"
        actual = self.root / "actual.py"
        path.rename(actual)
        path.symlink_to(actual.name)
        with self.assertRaisesRegex(ValueError, "symlink or nonregular"):
            self.load(raw)

    def test_cli_publishes_only_new_candidate_and_needs_external_digest(self):
        plan = self.root / "plan.json"
        path = self.root / "manifest.json"
        plan.write_bytes(encode(self.plan))
        freeze = ["freeze", "--plan", str(plan), "--output", str(path), "--input-root", str(self.root)]
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(run.main(freeze), 0)
            self.assertEqual(run.main(freeze), 1)
        notice = json.loads(stdout.getvalue())
        self.assertEqual(notice["candidate_sha256"], digest(path.read_bytes()))
        validate = ["validate", "--manifest", str(path), "--input-root", str(self.root), "--manifest-sha256"]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(run.main(validate + [notice["candidate_sha256"]]), 0)
            self.assertEqual(run.main(validate + ["f" * 64]), 1)


if __name__ == "__main__":
    unittest.main()
