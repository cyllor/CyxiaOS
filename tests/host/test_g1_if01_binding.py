"""Preparation inputs must track the reviewed design without granting eligibility."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
CANDIDATE = ROOT / "docs/implementation/g1-if-01-semantic-encoding-candidate-20261219.json"


class QualificationBinding(unittest.TestCase):
    def test_current_sources_and_limits(self):
        candidate = json.loads(CANDIDATE.read_bytes())
        self.assertEqual(candidate["status"], "PROPOSED_NOT_FROZEN")
        self.assertIs(candidate["preparation_only"], True)
        self.assertIs(candidate["not_an_approval"], True)
        binding = candidate["design_binding"]
        self.assertEqual(binding["formal_gates"]["G1"], "NOT_READY")
        hashes = binding["source_sha256"]
        root = ROOT / "docs/design/v0.30.3"
        sources = [root / name for name in ("manifest.json", "contracts/g1/freeze_register.json")]
        sources += [next(root.glob(f"{i:02}_*.md")) for i in range(1, 5)]
        sources += [next((root / "分册").glob(f"F{i:02}_*.md")) for i in (1, 2, 12, 15)]
        self.assertEqual(set(hashes), {str(p.relative_to(ROOT)) for p in sources})
        for name, digest in hashes.items():
            with self.subTest(source=name):
                self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(binding["storage_slots"], 8)
        self.assertIsNone(binding["deployment_cpu_count"])
