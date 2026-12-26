"""Original R7.12 evidence identity checks; never native runtime qualification."""
import json
from pathlib import Path
import tempfile
import unittest

from tools import verify_r712_implementation_binding as bridge

ROOT = Path(__file__).resolve().parents[2]


class Bridge(unittest.TestCase):
    def inputs(self):
        design = ROOT / bridge.DESIGN
        if not design.is_dir():
            self.skipTest("reviewed R7.12 source absent in this checkout")
        self.assertTrue(all((design / p).is_file() for p in bridge.PINS))
        return {p: (design / p).read_bytes() for p in bridge.PINS}

    def mutate(self, fn):
        files = self.inputs()
        obj = json.loads(files["r712_schema.json"])
        fn(obj)
        files["r712_schema.json"] = json.dumps(obj).encode()
        with self.assertRaises(bridge.Invalid):
            bridge.validate(files)

    def test_source_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = bridge.check(tmp)
            self.assertEqual(result["static_bridge_status"], "SOURCE_NOT_PRESENT")
            self.assertFalse(result["formal_verdict"])
            self.assertEqual(result["current_bindings"], [])

    def test_partial_source_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / bridge.DESIGN).mkdir(parents=True)
            result = bridge.check(root)
            self.assertEqual(result["static_bridge_status"], "INVALID_SOURCE_OR_BRIDGE")
            self.assertEqual(result["current_bindings"], [])

    def test_exact_design(self):
        self.inputs()
        result = bridge.check(ROOT)
        self.assertEqual(result["static_bridge_status"], "STATIC_BRIDGE_OK", result)
        self.assertEqual(len(result["current_bindings"]), 89)
        self.assertTrue(all(row["status"] == "UNBOUND" and row["runtime"] == "NOT_RUN"
                            for row in result["current_bindings"]))
        self.assertEqual(result["runtime"], "NOT_RUN")
        self.assertFalse(result["formal_verdict"])
        self.assertEqual(result["counts"]["RT_obligations"], 278)
        self.assertTrue(all(x["status"] == "HISTORICAL_NARROW"
                            for x in result["historical_narrow_refs"]))
        self.assertIsNone(result["actual_registry"])
        self.assertIsNone(result["actual_judge"])

    def test_missing_id(self):
        self.mutate(lambda x: x["obligation_bridges"].pop())

    def test_duplicate_id(self):
        self.mutate(lambda x: x["obligation_bridges"].append(x["obligation_bridges"][0]))

    def test_wrong_gate(self):
        self.mutate(lambda x: x["obligation_bridges"][0]["consumer_gates"][0].update(gate="FAKE"))

    def test_wrong_scope(self):
        self.mutate(lambda x: x["obligation_bridges"][0].update(scope_profile_id="FAKE"))

    def test_fabricated_input(self):
        self.mutate(lambda x: x["profile_pointer_bridges"][0].update(source_value=0))

    def test_promoted_result(self):
        self.mutate(lambda x: x["obligation_bridges"][0]["exit"].update(actual_result="PASS"))

    def test_future_result_used_as_entry(self):
        self.mutate(lambda x: x["obligation_bridges"][0]["entry"].update(not_future_result=False))

    def test_byte_pin(self):
        files = self.inputs()
        for changed in ("r712_schema.json", "verification_matrix.csv"):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                design = root / bridge.DESIGN
                for p, raw in files.items():
                    target = design / p
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(raw + b" " if p == changed else raw)
                result = bridge.check(root)
                self.assertEqual(result["static_bridge_status"], "INVALID_SOURCE_OR_BRIDGE")
                self.assertEqual(result["current_bindings"], [])


if __name__ == "__main__":
    unittest.main()
