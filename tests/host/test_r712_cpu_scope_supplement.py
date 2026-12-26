"""Offline CPU selection supplement regressions; no runtime or formal claim."""
import ast
import copy
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from tools import verify_r712_cpu_scope_supplement as scope


class R712CPUScopeSupplement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = scope.load_exact()

    def test_exact_existing_and_explicit_no_io_profiles(self):
        report = scope.verify()
        self.assertEqual(report["status"], "PASS_OFFLINE_CPU_SCOPE_SUPPLEMENT")
        self.assertEqual(report["runtime"], "NOT_RUN")
        self.assertIs(report["formal_verdict"], False)
        self.assertEqual(report["new_formal_ids"], 0)
        for field in ("actual_profile", "actual_registry", "actual_judge"):
            self.assertIsNone(report[field])
        self.assertEqual(report["source_sha256"], self.inputs["source_sha256"])
        existing = report["profiles"]["CPU_EXISTING_PLATFORM_IO"]
        absent = report["profiles"]["CPU_EXPLICIT_NO_PLATFORM_IO"]
        self.assertIs(existing["facts"]["PLATFORM_IO"], True)
        self.assertIs(absent["facts"]["PLATFORM_IO"], False)
        self.assertEqual((len(existing["selected_slices"]), existing["required_edge_count"]), (44, 266))
        self.assertEqual((len(absent["selected_slices"]), absent["required_edge_count"]), (41, 242))
        self.assertEqual(set(existing["selected_slices"]) - set(absent["selected_slices"]),
                         {"F08-D1.1", "F08-D2.1", "F08-D3.1"})
        self.assertEqual(existing["unbound_conditional_edges"], absent["unbound_conditional_edges"])
        self.assertEqual(set(map(tuple, absent["unbound_conditional_edges"])), scope.UNBOUND_EDGES)
        for profile in (existing, absent):
            diagnostics = profile["case_diagnostics"]
            self.assertEqual([(x["case"], x["device_fact"], x["role"]) for x in diagnostics], [
                (scope.DEVICE_MISSING, False, "NEGATIVE_CONTRACT_ANCHOR"),
                (scope.DEVICE_MISSING, None, "NEGATIVE_CONTRACT_ANCHOR"),
                (scope.QUEUE_RESERVE, False, "ATOMIC_SELECTED_ONLY"),
            ])
            self.assertTrue(all(x["selection"] == "SELECTED_UNBOUND" and x["readiness"] == "UNBOUND"
                                and x["actual_judge"] is None and x["runtime"] == "NOT_RUN"
                                for x in diagnostics))

    def test_matches_frozen_design_predicate_evaluation(self):
        # load_exact authenticated this original file before extracting only
        # its pure evaluator; no top-level package execution or writes.
        source = scope.DESIGN / "verify_r712.py"
        raw = source.read_bytes()
        self.assertEqual(scope.digest(raw), self.inputs["source_sha256"]["verify_r712.py"])
        fn, = [node for node in ast.parse(raw).body
               if isinstance(node, ast.FunctionDef) and node.name == "eval3"]
        namespace = {}
        exec(compile(ast.Module(body=[fn], type_ignores=[]), str(source), "exec"), namespace)
        original = namespace["eval3"]
        for io_selected in (False, True):
            facts = scope.profile_facts(self.inputs["r710"], io_selected)
            predicates = [s["selection"] for s in self.inputs["slices"].values()]
            predicates += [edge[key] for s in self.inputs["slices"].values()
                           for edge in s["contracts"] for key in ("when", "target_selection")]
            for predicate in predicates:
                self.assertIs(scope.eval3(predicate, facts), original(predicate, facts))
        self.assertIsNone(scope.eval3({"fact": "not_supplied"}, {}))
        self.assertIs(scope.eval3({"all": [{"fact": "a"}, {"fact": "b"}]}, {"a": False}), False)

    def test_swapped_or_implicit_profile_facts_rejected(self):
        profiles = {name: scope.profile_facts(self.inputs["r710"], config[0])
                    for name, config in scope.EXPECTED.items()}
        for mutate in (
            lambda p: p["CPU_EXPLICIT_NO_PLATFORM_IO"].update(PLATFORM_IO=True),
            lambda p: p["CPU_EXISTING_PLATFORM_IO"].update(PLATFORM_IO=False),
            lambda p: p["CPU_EXPLICIT_NO_PLATFORM_IO"].pop("PLATFORM_IO"),
        ):
            fixture = copy.deepcopy(profiles)
            mutate(fixture)
            with self.assertRaisesRegex(ValueError, "profile facts"):
                scope.analyze(self.inputs, fixture)

    def test_missing_conditional_edge_is_not_waived_by_absent_target(self):
        fixture = copy.deepcopy(self.inputs)
        edges = fixture["slices"]["F05-D1.1"]["contracts"]
        index, = [i for i, edge in enumerate(edges)
                  if edge["slice"] == "F08-D1.1"]
        edges.pop(index)
        with self.assertRaisesRegex(ValueError, "unresolved conditionals"):
            scope.analyze(fixture)

    def test_missing_original_case_is_rejected(self):
        for case_id in (scope.DEVICE_MISSING, scope.QUEUE_RESERVE):
            fixture = copy.deepcopy(self.inputs)
            fixture["cases"]["unrelated-fixture"] = fixture["cases"].pop(case_id)
            with self.assertRaisesRegex(ValueError, "missing original case"):
                scope.analyze(fixture)

    def test_mutated_readiness_result_or_capability_anchor_rejected(self):
        for case_id, field, value in (
            (scope.DEVICE_MISSING, "readiness", "BOUND"),
            (scope.QUEUE_RESERVE, "runtime", "PASS"),
            (scope.QUEUE_RESERVE, "actual_judge", "fictional"),
            (scope.DEVICE_MISSING, "anchor_does_not_enable_feature", False),
        ):
            fixture = copy.deepcopy(self.inputs)
            case = fixture["cases"][case_id]
            selection = json.loads(case["r710_selection"])
            selection[field] = value
            case["r710_selection"] = json.dumps(selection)
            with self.assertRaises(ValueError):
                scope.analyze(fixture)
        fixture = copy.deepcopy(self.inputs)
        fixture["r712"]["formal_verdict"] = True
        with self.assertRaisesRegex(ValueError, "readiness or result"):
            scope.analyze(fixture)

    def test_wrong_manifest_or_input_digest_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            for name in ("manifest.json", *scope.INPUTS):
                shutil.copyfile(scope.DESIGN / name, target / name)
            manifest = target / "manifest.json"
            original = manifest.read_bytes()
            manifest.write_bytes(original + b"\n")
            with self.assertRaisesRegex(ValueError, "manifest digest mismatch"):
                scope.load_exact(target)
            manifest.write_bytes(original)
            path = target / "r710_schema.json"
            path.write_bytes(path.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "input digest mismatch: r710_schema.json"):
                scope.load_exact(target)


if __name__ == "__main__":
    unittest.main()
