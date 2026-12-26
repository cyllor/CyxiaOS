"""G06 evidence joins must leave unobserved paths open."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from tools import r712_evidence as evidence


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = evidence.registry([])

    def test_complete_denominators_and_unmapped_ordinary_slice(self):
        data = self.registry
        self.assertEqual(len(data["interfaces"]), 89)
        self.assertEqual(sum(len(x["criteria"]) for x in data["interfaces"].values()), 267)
        self.assertEqual(len(data["slices"]), 115)
        self.assertEqual(len(data["priority"]["selected"]), 41)
        task = data["slices"]["F02-D1.1"]
        self.assertEqual(task["if_selected"], {})
        self.assertEqual(task["actual_binding"], "UNBOUND")
        self.assertTrue(data["packages"][task["wp"]]["source_sha256"])
        for key, item in data["slices"].items():
            self.assertEqual(item["exit_status"], "NOT_RUN")
            for edge in item["contracts"]:
                target = data["slices"][edge["slice"]]
                self.assertEqual(edge["actual_owner"], target["owner"], key)
                self.assertEqual(edge["binding"], "UNBOUND")
                self.assertTrue(edge["required_semantics"])
                self.assertEqual(edge["source_wp"], target["wp"])
        self.assertEqual(data["interfaces"]["R2-ICD-001"]["scope"], "PARTIAL_SITE")
        self.assertIn("R2-ICD-001", task_refs(data, "F01-D1.1"))
        for item in data["interfaces"].values():
            self.assertTrue(item["call_lines"])
            self.assertEqual(item["formal_binding"], "UNBOUND")

    def test_priority_is_cpu_reference_with_unresolved_edges(self):
        data = self.registry
        priority = data["priority"]
        self.assertEqual(priority["facts"], {"CPU": True})
        self.assertEqual(len(priority["unresolved_dependencies"]), 4)
        self.assertEqual(len(priority["dependencies"]), 242)
        for key, item in data["slices"].items():
            if key in priority["selected"]:
                self.assertTrue(item["site"]["limitation"])
                self.assertTrue(item["site"]["call_lines"])
            else:
                self.assertIsNone(item["site"])
        task = data["slices"]["F02-D1.1"]
        self.assertEqual(task["site"]["symbol"], "spawn")
        self.assertNotEqual(task["site"]["symbol"], data["packages"][task["wp"]]["entry"])
        raw = evidence.PRIORITY.read_bytes().replace(b"register_execution_cpu", b"bring_up_production", 1)
        with self.assertRaisesRegex(ValueError, "missing call"):
            evidence.priority_sites(raw, priority["selected"])

    def test_reject_wrong_owner_scope_duplicate_and_traversal(self):
        text = evidence.MAP.read_text()
        for bad in (text.replace(",F01,", ",F02,", 1),
                    text.replace("PARTIAL_SITE", "KERNEL_SITE", 1),
                    text.replace("R2-ICD-002", "R2-ICD-001", 1),
                    text.replace("crates/", "crates/../crates/", 1)):
            with self.subTest(sample=bad[:180]), self.assertRaises(ValueError):
                evidence.interfaces(bad, evidence.rc.load_design(evidence.DESIGN))

    def test_qualified_symbol_and_caller_scope(self):
        src = 'impl A { fn query() {} } impl B { fn query() {} }'
        with self.assertRaises(ValueError):
            evidence.function(src, "query")
        evidence.function(src, "B::query")
        for key in ("R2-ICD-027", "R2-ICD-049"):
            row = self.registry["interfaces"][key]
            self.assertEqual(len(row["call_lines"]), 1)
            self.assertIn("::", row["call_expression"])
        raw = 'fn submit() { /* query() */ let s = "query()"; } fn unrelated() { x.query() }'
        with self.assertRaises(ValueError):
            evidence.calls(evidence.mask_rust(raw)[1], "submit", "query")

    def test_unselected_imported_and_failed_logs_cannot_promote(self):
        data = self.registry
        self.assertEqual(evidence.observed(data, {}), {})
        for status, origin in (("LOG_MATCHED", "EXTERNAL_LOG_UNBOUND"), ("REJECTED", "LOCAL_HOST")):
            with self.assertRaises(ValueError):
                evidence.observed(data, {"R6-F01-D1": dict(status=status, origin=origin)})

    def test_caller_match_requires_test_file_and_exact_name(self):
        key = "R6-F05-D1"
        result = {key: dict(status="HOST_TESTS_OBSERVED", origin="LOCAL_HOST",
                            profile="default", log_sha256="fixture")}
        self.assertEqual(set(evidence.observed(self.registry, result)), {"R2-ICD-019", "R2-ICD-022"})
        data = copy.deepcopy(self.registry)
        data["interfaces"]["R2-ICD-019"]["caller_source"] = "other.rs"
        data["interfaces"]["R2-ICD-022"]["caller"] += "_other"
        self.assertFalse(evidence.observed(data, result))

    def test_real_python_run_replay_drift_and_modified_raw(self):
        (evidence.ROOT / "artifacts").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=evidence.ROOT / "artifacts") as tmp:
            directory = Path(tmp) / "capture"
            wp = ["R6-F15-D1"]
            record = evidence.capture(directory, wp)
            self.assertEqual(record, evidence.replay(directory, []))
            self.assertEqual(record["formal_exit"], "NOT_RUN")
            self.assertEqual(record["observed_callers"], {})
            with self.assertRaises(ValueError):
                evidence.replay(directory, ["R6-F15-D2"])
            changed = copy.deepcopy(record)
            changed["formal_exit"] = "PASS"
            receipt = directory / "observation.json"
            receipt.write_text(json.dumps(changed))
            with self.assertRaises(ValueError):
                evidence.replay(directory, [])
            receipt.write_text(json.dumps(record))
            with (directory / "wp/python.log").open("ab") as stream:
                stream.write(b"changed")
            with self.assertRaises(ValueError):
                evidence.replay(directory, [])


def task_refs(data, key):
    return {ref for ids in data["slices"][key]["if_selected"].values() for ref in ids}
