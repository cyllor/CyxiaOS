"""Regression fixtures for formal archive custody and record publication."""

from __future__ import annotations

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import issue_v0199_verdict as issuer
from test_v0199_verdict_vectors import reference_record
import verify_v0199_verdicts as codec


class VerdictPublicationTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        test_id, proof_class = issuer.D08
        self.identity = {"test_id": test_id, "proof_class": codec.NAMES[proof_class]}
        self.proof = {**self.identity, "checker_id": test_id, "checker_version": 1,
                      **{key: 0 for key in codec.EPOCH_FIELDS},
                      **{key: "10" * 32 for key in codec.HASH_FIELDS[:-1]}}
        self.manifest = {"run_id": 15, "inventory_sha256": codec.inventory()[3], "scope": "g4",
                         "source_commit": "a" * 40, "source_tree": "b" * 40, "proofs": [self.proof]}
        self.pre_run_pin = codec.digest(issuer.json_bytes(self.manifest))
        (self.root / "probe.log").write_text("diagnostic fixture\n", encoding="utf-8")
        self.selection = {"schema": issuer.CAPTURE_PLAN, "run_id": self.manifest["run_id"],
                          "proofs": [{**self.identity, "files": ["probe.log"]}]}

    def capture(self):
        raw = issuer.seal_captures(self.manifest, self.pre_run_pin, self.selection, self.root)
        pin = codec.digest(raw)
        return issuer.load_capture_lock(raw, pin, self.manifest, self.pre_run_pin), pin

    def verify(self, captures, capture_pin):
        return issuer.verify_archive(self.manifest, self.pre_run_pin, captures, capture_pin, self.root,
                                     self.root)["G4_QEMU"]

    def issue(self, captures):
        return issuer.issue_verdict(self.manifest, self.pre_run_pin, captures, issuer.D08, self.root, self.root)

    def test_encoder_matches_independent_golden_bytes(self):
        for key in sorted(codec.inventory()[0]):
            raw = reference_record(*key, 0, 2, 0)
            self.assertEqual(codec.encode(codec.parse(raw)), raw)
        decoded = codec.parse(raw)
        for field, value in (("run_id", True), ("status", "UNKNOWN")):
            with self.assertRaises(ValueError):
                codec.encode({**decoded, field: value})

    def test_wrong_pins_and_rehashed_cross_run_captures_are_rejected(self):
        raw = issuer.seal_captures(self.manifest, self.pre_run_pin, self.selection, self.root)
        with self.assertRaisesRegex(ValueError, "external pin"):
            issuer.load_capture_lock(raw, "ff" * 32, self.manifest, self.pre_run_pin)
        lock = codec.strict_json(raw)
        bad_locks = ({**lock, "run_id": 16}, {**lock, "manifest_sha256": "ff" * 32},
                     {**lock, "proofs": lock["proofs"] * 2})
        for bad in bad_locks:
            malformed = issuer.json_bytes(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                issuer.load_capture_lock(malformed, codec.digest(malformed), self.manifest, self.pre_run_pin)

    def test_capture_aliases_and_changes_cannot_generate_a_record(self):
        os.link(self.root / "probe.log", self.root / "alias.log")
        self.selection["proofs"][0]["files"].append("alias.log")
        with self.assertRaisesRegex(ValueError, "aliased"):
            self.capture()
        self.selection["proofs"][0]["files"].pop()
        captures, _ = self.capture()
        (self.root / "probe.log").write_text("changed bytes\n", encoding="utf-8")
        with patch.object(issuer, "decide") as decide, self.assertRaisesRegex(ValueError, "object mismatch"):
            self.issue(captures)
        decide.assert_not_called()
        self.assertFalse((self.root / "verdicts").exists())

    def test_checker_snapshot_retains_the_verified_bytes(self):
        source = self.root / "sparse.img"
        with source.open("wb") as stream:
            stream.write(b"header")
            stream.truncate(3 * 1024 * 1024)
        pin = {"path": source.name, "bytes": source.stat().st_size, "sha256": codec.sha_path(source)}
        copy = self.root / "checker-snapshot.img"
        issuer.verify_artifact(self.root, pin, copy_to=copy)
        source.write_bytes(b"replacement")
        self.assertEqual(copy.stat().st_size, pin["bytes"])
        self.assertEqual(codec.sha_path(copy), pin["sha256"])

    def test_verification_replays_semantics_and_publication_is_immutable(self):
        captures, capture_pin = self.capture()
        with patch.object(issuer, "decide", return_value=("PASS", 0)) as decide:
            path = self.issue(captures)
            self.assertEqual(self.issue(captures), path)
            self.assertEqual(self.verify(captures, capture_pin)["counts"],
                             {"PASS": 1, "FAIL": 0, "NOT_RUN": 261, "INVALID_EVIDENCE": 0})
        self.assertEqual(decide.call_count, 3)
        original = path.read_bytes()
        with patch.object(issuer, "decide", return_value=("FAIL", 4)):
            with self.assertRaisesRegex(ValueError, "immutable publication"):
                self.issue(captures)
            self.assertEqual(self.verify(captures, capture_pin)["status"], "BLOCKED_INVALID_EVIDENCE")
        self.assertEqual(path.read_bytes(), original)

    def test_semantic_failure_dominates_missing_proofs(self):
        captures, capture_pin = self.capture()
        with patch.object(issuer, "decide", return_value=("FAIL", 4)):
            path = self.issue(captures)
            verdict = codec.parse(path.read_bytes())
            self.assertEqual((verdict["status"], verdict["reason"]), ("FAIL", 4))
            self.assertEqual(self.verify(captures, capture_pin)["status"], "FAIL")

    def test_frozen_archive_with_no_capture_has_no_pass(self):
        self.selection["proofs"] = []
        captures, capture_pin = self.capture()
        self.assertEqual(captures, {})
        self.assertEqual(self.verify(captures, capture_pin)["counts"],
                         {"PASS": 0, "FAIL": 0, "NOT_RUN": 262, "INVALID_EVIDENCE": 0})

    def test_complete_g4_proofs_do_not_close_release_without_g1(self):
        captures, capture_pin = self.capture()
        aggregate = {"G4_QEMU": {"status": "PASS"}, "G5_ARCH": {"status": "NOT_RUN"}}
        with patch.object(issuer, "aggregate", return_value=aggregate):
            report = issuer.verify_archive(self.manifest, self.pre_run_pin, captures, capture_pin,
                                           self.root, self.root)
        self.assertEqual(report["G4_QEMU"]["status"], "PASS")
        self.assertEqual(report["release"]["status"], "NOT_READY")
        self.assertEqual(report["release"]["G1"]["status"], "NOT_RUN")


if __name__ == "__main__":
    unittest.main()
