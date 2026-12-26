"""F15 consumer tests. Fixtures and historical traces never certify a release."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools import verify_r712_consumer as f15
from tools.r712_catalog import check_variant
from tools import verify_v0303_realtime_default as rt
from tools import linux_process_native_ci as production
from tests.host.test_v0303_realtime_default import reference_qmp, rows, uart


class DesignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = f15.load_design(f15.DESIGN)

    def test_exact_split_and_independent_denominators(self):
        c = self.catalog
        self.assertEqual(Counter(v["field"] for v in c["verification"].values()),
                         {"r710_proof_graph": 461, "r711_proof_graph": 66})
        self.assertEqual(Counter(v["role"] for v in c["cases"].values()),
                         {"NON_RT_INHERITED": 498, "MIXED_DESIGN_CANDIDATE": 4})
        self.assertEqual(Counter(x["evidence_kind"] for x in c["obligations"].values()),
                         {"ANALYTIC_BOUND": 66, "STATIC_MODEL_HOST": 75,
                          "HARDWARE_TIMING": 43, "QEMU_NATIVE": 94})
        self.assertEqual(Counter(x["model"] for x in c["pointers"].values()),
                         {"SERIAL_V1": 77, "PARALLEL_DAG_V1": 118})
        self.assertEqual(Counter(x["phase"] for x in c["pointers"].values()),
                         {"DIRECT_INPUT_IF_CONSUMED": 173, "RESULT_OR_PRIOR_INPUT_BY_ORIGINAL_GATE": 22})
        self.assertEqual([len(c[k]) for k in ("slices", "interfaces", "fields", "metrics")],
                         [115, 89, 262, 110])
        self.assertTrue(all(x["status"] == "NOT_RUN" for x in c["verification"].values()))
        self.assertEqual([len(c[k]) for k in ("work_packages", "benchmarks", "parameter_groups", "audit")],
                         [60, 17, 60, 117])
        self.assertEqual(len(c["case_bridges"]), 66)
        self.assertEqual(len(c["semantic_interfaces"]), 13)
        for name, relation in c["semantic_interfaces"].items():
            self.assertEqual(relation["status"], "UNBOUND")
            self.assertIsNone(relation["actual_operations"])
            self.assertEqual(set(relation["candidate_interface_ids"]),
                             {k for k, i in c["interfaces"].items() if name in i["rt_semantic_refs"]})

    def test_ordinary_selection_retains_unresolved_inputs_without_implicit_device(self):
        c = self.catalog
        facts = {key: key == "CPU" for key in c["features"]}
        result = f15.select_slices(c, "M1", facts)
        self.assertTrue(result["selected"])
        self.assertFalse(any(key.startswith("F08-") for key in result["selected"]))
        self.assertIn("F15-D2.1", result["selected"])
        self.assertIn("F08-D1.1", f15.select_slices(c, "M1", dict(facts, PLATFORM_IO=True))["selected"])
        self.assertIn("F08-D1.1", f15.select_slices(c, "M1", {"CPU": True})["unresolved"])
        with self.assertRaises(ValueError):
            f15.select_slices(c, "M5", dict(facts, NETWORK_STREAM=True))
        with self.assertRaises(ValueError):
            f15.select_slices(c, "M1", {"CPU": 1})

    def test_all_direct_consumption_edges_check_target_and_source_independently(self):
        c = self.catalog
        stages = Counter()
        for key, item in c["slices"].items():
            stage = item["stage"]
            for edge in item["contracts"]:
                if edge["necessity"] != "CONDITIONAL_DIRECT_CONSUMPTION":
                    continue
                stages[stage] += 1
                target = edge["slice"]
                flag = f"actual_consumes:{key}:{target}"
                base = {"CPU": True, item["selection"]["fact"]: True}
                target_feature = edge["target_selection"]["fact"]
                both = {**base, target_feature: True}
                with self.subTest(conditional=flag):
                    for value in (None, False):
                        report = f15.select_slices(c, stage, {**both, flag: value})
                        self.assertIn([key, target], report["unresolved_dependencies"])
                        self.assertFalse(report["excluded_dependencies"])
                    pending = f15.select_slices(c, stage, {**base, flag: True})
                    self.assertIn([key, target], pending["unresolved_dependencies"])
                    live = f15.select_slices(c, stage, {**both, flag: True})
                    self.assertIn([key, target, edge["role"]], live["dependencies"])
                    self.assertNotIn([key, target], live["unresolved_dependencies"])
                    self.assertEqual(live["exit"], "NOT_RUN")
                    with self.assertRaisesRegex(ValueError, f"missing required slice: {key} -> {target}"):
                        f15.select_slices(c, stage, {**base, target_feature: False, flag: True})
                    source = dict(owner=item["owner"], reason="local backend", scope=stage,
                                  source_identity="fixture-plan")
                    excluded = f15.select_slices(c, stage, {**both, flag: False},
                                                 exclusion_sources={flag: source})
                    self.assertEqual(excluded["excluded_dependencies"], {flag: source})
                    self.assertNotIn([key, target], excluded["unresolved_dependencies"])
                    self.assertNotIn([key, target, edge["role"]], excluded["dependencies"])
        self.assertEqual(stages, {"M1": 4, "M4": 4})

    def test_consumption_declarations_cannot_mask_other_dependencies(self):
        c = self.catalog
        facts = dict(CPU=True, PLATFORM_IO=True)
        flag = "actual_consumes:F05-D1.1:F08-D1.1"
        source = dict(owner="F05", reason="RAM file", scope="read", source_identity="fixture-plan")
        for invalid in ("actual_consumes:F03-D4.2:F05-D4.2",  # mandatory cold backing
                        "actual_consumes:F05-D4.2:F08-D2.1",  # scope-based dependency
                        "actual_consumes:F05-D1.1:typo", "unknown"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                f15.select_slices(c, "M1", {**facts, invalid: False})
        for invalid in (1, 0, "false", {}):
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                f15.select_slices(c, "M1", {**facts, flag: invalid})
        for invalid in (dict(source, owner="F08"), dict(source, reason=" "),
                        dict(source, scope=None), dict(source, source_identity=1)):
            report = f15.select_slices(c, "M1", {**facts, flag: False}, exclusion_sources={flag: invalid})
            self.assertIn(["F05-D1.1", "F08-D1.1"], report["unresolved_dependencies"])
            self.assertFalse(report["excluded_dependencies"])
        for invalid in ({flag: source}, {"unrecognized": source}, []):
            with self.assertRaises(ValueError):
                f15.select_slices(c, "M1", {**facts, flag: True}, exclusion_sources=invalid)

    def test_cli_records_only_direct_consumption_exclusions_with_provenance(self):
        consumed = "actual_consumes:F05-D1.1:F08-D1.1"
        skipped = "actual_consumes:F05-D4.1:F08-D2.1"
        source = dict(owner="F05", reason="RAM file", scope="read", source_identity="fixture-plan")
        profile = dict(stage="M1", facts={"CPU": True, "PLATFORM_IO": True, consumed: True, skipped: False},
                       exclusion_sources={skipped: source})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "profile.json")
            path.write_text(json.dumps(profile))
            proc = subprocess.run([sys.executable, "-OB", f15.__file__, "--profile", str(path)],
                                  text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, proc.stdout)
            result = json.loads(proc.stdout)
            self.assertFalse(result["formal_verdict"])
            self.assertEqual(result["ordinary"]["excluded_dependencies"], {skipped: source})
            self.assertEqual(result["ordinary"]["unresolved_dependencies"],
                             [["F05-D1.1", "F08-D2.1"], ["F05-D4.1", "F08-D1.1"]])

    def test_cli_blocks_missing_or_modified_original_even_with_optimized_python(self):
        with tempfile.TemporaryDirectory() as tmp:
            for state in ("missing", "mismatch"):
                if state == "mismatch":
                    Path(tmp, "manifest.json").write_text('{"files": []}')
                proc = subprocess.run([sys.executable, "-OB", f15.__file__, "--design-dir", tmp],
                                      text=True, capture_output=True)
                self.assertNotEqual(proc.returncode, 0)
                self.assertFalse(json.loads(proc.stdout)["formal_verdict"])
                self.assertIn("manifest.json", proc.stdout)

    def test_every_probe_is_required_in_its_own_variant(self):
        variants = self.catalog["variants"]
        self.assertEqual(len(variants), 8)
        count = 0
        for key, variant in variants.items():
            for i in range(len(variant["probe_contracts"])):
                damaged = deepcopy(variant)
                damaged["probe_contracts"].pop(i)
                with self.subTest(variant=key, omitted=i), self.assertRaises(ValueError):
                    check_variant(key, damaged)
                count += 1
            for invalid in ("rt.outcome", "rt.surrogate"):
                damaged = deepcopy(variant)
                damaged["probe_contracts"][-1]["probe_id"] = invalid
                with self.assertRaises(ValueError):
                    check_variant(key, damaged)
            damaged = deepcopy(variant)
            damaged["case_id"] = "R711-RT-MIX-99"
            with self.assertRaises(ValueError):
                check_variant(key, damaged)
        self.assertEqual(count, 48)

    def test_selection_preserves_all_original_gate_roles_and_negative_subjects(self):
        seen = Counter()
        for item in self.catalog["obligations"].values():
            model = "SERIAL_V1" if item["configuration_result_scope"] == "SERIAL_V1" else "PARALLEL_DAG_V1"
            for gate in item["consumer_gates"]:
                intent = dict(consumer_gate=gate["gate"], case_id=item["case_id"],
                              scope_profile_id=item["scope_profile_id"], model=model,
                              case_intent=True, consumes_scope=True)
                for observation in ({}, {"authorized": False, "activated": False},
                                    {"subject_mode": "GENERAL", "width": 2},
                                    {"subject_model": "SERIAL_V1", "width": 2},
                                    {"missing_config": True, "M": None, "stale_generation": True}):
                    result = f15.select(self.catalog, dict(intent, observations=observation))
                    self.assertEqual(result["status"], "SELECTED_UNBOUND_NOT_RUN")
                    self.assertEqual(result["obligation_id"], item["obligation_id"])
                    self.assertEqual(result["role"], gate["role"])
                seen[gate["role"]] += 1
        self.assertEqual(sum(seen.values()), 500)
        self.assertEqual(set(seen), {"SAME_STAGE_EXIT", "MATCHED_PRIOR_EVIDENCE_AT_CONSUMER"})

    def test_only_named_exclusions_and_compositions_are_resolved(self):
        intent = dict(consumer_gate="RT-PAR1_NATIVE_SEMANTICS", case_id="RT-T51",
                      scope_profile_id="PAR_MODEL_SEMANTICS", model="PARALLEL_DAG_V1",
                      case_intent=True, consumes_scope=True)
        for field in intent:
            with self.subTest(field=field):
                self.assertEqual(f15.select(self.catalog, dict(intent, **{field: None}))["status"],
                                 "UNBOUND_NOT_RUN")
        for change in ({"case_intent": False}, {"model": "NAMED_COMPOSITION"},
                       {"consumes_scope": False}, {"model": "SERIAL_V1"}):
            self.assertEqual(f15.select(self.catalog, {**intent, **change})["status"], "UNBOUND_NOT_RUN")
        exclusion = dict(owner="F02", reason="separate target", scope="CPU", source_identity="plan-v2")
        excluded = f15.select(self.catalog, dict(intent, case_intent=False, exclusion_source=exclusion))
        self.assertEqual(excluded["status"], "EXCLUDED_WITH_SOURCE")
        self.assertEqual(excluded["exclusion_source"], exclusion)
        named = dict(intent, model="NAMED_COMPOSITION", composition_identity="serial-and-par")
        self.assertEqual(f15.select(self.catalog, named)["role"], "MATCHED_PRIOR_EVIDENCE_AT_CONSUMER")
        current = dict(intent, scope_profile_id="PAR_QEMU_NATIVE_EXPERIMENT")
        plan = f15.resolve_plan(self.catalog, [intent, current])
        self.assertEqual(plan["prior"], ["RT-T51-SMH-PAR0-PAR_MODEL_SEMANTICS"])
        self.assertEqual(plan["exit"], ["RT-T51-QEMU-PAR1-PAR_QEMU_NATIVE_EXPERIMENT"])
        self.assertEqual(plan["status"], "NOT_RUN")
        with self.assertRaises(ValueError):
            f15.resolve_plan(self.catalog, [intent, intent])
        with self.assertRaises(ValueError):
            f15.select(self.catalog, dict(intent, status="PASS"))


class ReplayTests(unittest.TestCase):
    def test_previous_interleaved_loss_is_not_complete_evidence(self):
        serial = f15.ROOT / "tests/fixtures/f02-rt-default-ow8-interleaved-loss/serial.bin"
        verdict = rt.check(rt.decode(serial.read_bytes()), "periodic", "on")
        self.assertEqual(verdict["status"], "PASS")
        result = f15.default_measurements(verdict)
        self.assertEqual(result["completed_jobs"], 7)
        self.assertEqual(result["lost"], 540)
        self.assertEqual(result["trace_status"], "INCOMPLETE")
        self.assertEqual(result["soft_percentiles"], "UNBOUND")
        self.assertEqual(result["mixed_benchmark"], "NOT_MEASURABLE")

    def test_actual_verifier_replays_raw_and_checks_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            label = "periodic-off"
            work = root / label
            capture = work / "capture"
            capture.mkdir(parents=True)
            events = rows()
            serial, qmp = capture / "serial.bin", capture / "qmp.jsonl"
            serial.write_bytes(uart(events))
            trace = reference_qmp()
            qmp.write_text("".join(json.dumps(row) + "\n" for row in trace))
            for slot in range(1, 4):
                (capture / f"probe-{slot}.bin").write_bytes(struct.pack(
                    "<8Q", rt.PROBE_MAGIC, 3, 500000500000, 1, 1000000, 1000000, 0, 0))
            image = work / "kernel.elf"
            package = work / "fixture" / "catalog"
            package.mkdir(parents=True)
            for name in ("business-package.elf", "business-package.sig",
                         "business-realtime.bin", "business-realtime.sig"):
                (package / name).write_bytes(name.encode())
            image.write_bytes(b"fixture-only" + b"".join(p.read_bytes() for p in package.iterdir()))
            build = dict(kernel_sha256=rt.digest(image), signed=dict(elf_sha256=rt.digest(image)),
                         control_plane_environment="off")
            prepared = dict(case="periodic", control_plane="off",
                            catalog_sha256={p.name: rt.digest(p) for p in package.iterdir()})
            original = rt.replay(capture, "periodic")
            run = dict(status="PASS", guest_execution=True, formal_verdict=False, qemu_sha256="b" * 64,
                       qemu_exit=0, transport=dict(lost=0, corrupt=0, pending_bytes=0),
                       hardware_qualification=False, case="periodic", control_plane_contract="off",
                       kernel_sha256=rt.digest(image), qmp_sha256=rt.digest(qmp),
                       serial_sha256=rt.digest(serial), topology=rt.reference_topology(trace, events),
                       verdict=original["verdict"], probes=original["probes"],
                       probe_sha256={str(i): rt.digest(capture / f"probe-{i}.bin") for i in range(1, 4)})
            source = dict(head=f15.checkout()["commit"], source_sha256={"test": "fixture"})
            qemu = dict(upstream=production.QEMU_COMMIT, patches=production.QEMU_PATCHES,
                        binary_sha256="b" * 64, tool_profile="PRODUCTION_PMU_CNTPCT",
                        qemu_pmu_patch_attested=True, qemu_cntpct_patch_attested=True)
            report = dict(source=source, plan=rt.execution_plan([label]), status="PASS", qemu=qemu,
                          judge_sha256=rt.digest(Path(rt.__file__)),
                          cases={label: dict(build=build, run=run, prepared=prepared)})

            def save():
                for path, data in [(root / "result.json", report), (root / "source.json", source),
                                   (root / "plan.json", report["plan"]), (work / "build.json", build),
                                   (work / "fixture" / "prepare.json", prepared),
                                   (capture / "run.json", run)]:
                    path.write_text(json.dumps(data))

            save()
            with patch.object(rt, "source_inputs", return_value=source["source_sha256"]):
                result = f15.replay_default(root)
                self.assertEqual(result["cases"][label]["completed_jobs"], 3)
                self.assertEqual(set(result["cases"][label]["ordinary_slot_readback"]), {"1", "3"})
                self.assertFalse(result["formal_verdict"])
                self.assertEqual(result["runtime"], "NOT_RUN")
                with self.assertRaises(ValueError):
                    f15.replay_default(root, require_full=True)
                qemu["binary_sha256"] = "a" * 64
                save()
                with self.assertRaises(ValueError):
                    f15.replay_default(root)
                qemu["binary_sha256"] = run["qemu_sha256"]
                source["head"] = "0" * 40
                save()
                with self.assertRaises(ValueError):
                    f15.replay_default(root)
                source["head"] = f15.checkout()["commit"]
                run["status"] = report["status"] = "FAIL"
                run.update(error="fixture failure", failure_class=rt.GUEST_CONTRACT)
                report["failure_class"] = rt.GUEST_CONTRACT
                save()
                failure = f15.replay_default(root)
                self.assertEqual(failure["producer_status"], "FAIL")
                self.assertEqual(failure["cases"][label]["failure_class"], rt.GUEST_CONTRACT)
                self.assertEqual(failure["cases"][label]["original_error"], "fixture failure")
                run["status"] = report["status"] = "PASS"
                run.pop("error")
                run.pop("failure_class")
                report.pop("failure_class")
                run["qemu_exit"] = 1
                save()
                with self.assertRaises(ValueError):
                    f15.replay_default(root)
                run["qemu_exit"] = 0
                save()
                policy = package / "business-realtime.bin"
                policy.write_bytes(b"other scope")
                with self.assertRaises(ValueError):
                    f15.replay_default(root)
                policy.write_bytes(policy.name.encode())
                serial.write_bytes(b"")
                with self.assertRaises(ValueError):
                    f15.replay_default(root)


if __name__ == "__main__":
    unittest.main()
