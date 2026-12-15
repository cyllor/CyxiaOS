"""WP-10 B1 independent judge skeletons, binding candidates and negative controls.

Candidate-only governance: the frozen verification plan stays read-only and
NOT_RUN at group level; these tests prove the judges fail closed, never the
existence of a group PASS. No browser, QEMU guest or target run happens here.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import verify_chromium_b1_cases as b1


def design_dir(root=ROOT):
    return Path(root) / b1.DESIGN


def frozen_raw(root=ROOT):
    return (design_dir(root) / b1.PLAN_NAME).read_bytes()


def bindings_document():
    return json.loads((ROOT / b1.BINDINGS_REL).read_text())


def temp_root(tmp):
    """Minimal checkout copy for perturbation tests (never touches the repo)."""
    root = Path(tmp) / "root"
    for name in (b1.PLAN_NAME, "SHA256SUMS.txt", b1.PROFILE_NAME):
        target = design_dir(root) / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(design_dir() / name, target)
    (root / "ports/chromium").mkdir(parents=True)
    shutil.copyfile(ROOT / b1.BINDINGS_REL, root / b1.BINDINGS_REL)
    shutil.copyfile(ROOT / b1.WP03_INVENTORY_REL, root / b1.WP03_INVENTORY_REL)
    return root


class FrozenPlanGovernance(unittest.TestCase):
    def test_frozen_plan_digest_matches_sha256sums_and_governance_holds(self):
        plan = b1.load_frozen_plan()
        sums = (design_dir() / "SHA256SUMS.txt").read_text()
        expected = next(line.split()[0] for line in sums.splitlines()
                        if line.split()[-1] == b1.PLAN_NAME)
        self.assertEqual(hashlib.sha256(frozen_raw()).hexdigest(), expected)
        self.assertEqual(plan["status"], "Proposed")
        self.assertEqual(plan["runtime_validation"], "NOT_RUN")
        self.assertEqual(len(plan["test_groups"]), 28)
        for group in plan["test_groups"]:
            self.assertEqual(group["execution_status"], "NOT_RUN")
            self.assertEqual(group["command_status"], "NOT_IMPLEMENTED")
            self.assertIsNone(group["judge"]["implementation"])
        cases = [case for group in plan["test_groups"] for case in group["cases"]]
        self.assertEqual(len(cases), 124)
        self.assertTrue(all(case["execution_status"] == "NOT_RUN" and case["result"] is None
                            and case["evidence_refs"] == [] for case in cases))

    def test_b1_producer_denominator_is_exactly_the_registered_21(self):
        found = b1.b1_producer_cases(b1.load_frozen_plan())
        self.assertEqual(set(found), b1.B1_CASE_IDS)
        self.assertEqual(len(found), 21)
        self.assertEqual(b1.JUDGE_CASE_IDS | b1.BLOCKED_CASE_IDS, b1.B1_CASE_IDS)
        self.assertFalse(b1.JUDGE_CASE_IDS & b1.BLOCKED_CASE_IDS)

    def test_plan_drift_and_promotion_are_refused(self):
        raw = frozen_raw()
        with self.assertRaisesRegex(b1.JudgeError, "drifted"):
            b1.load_frozen_plan(raw=raw + b"\n")
        def resigned(document):
            payload = json.dumps(document).encode()
            digest = hashlib.sha256(payload).hexdigest()
            return payload, f"{digest}  {b1.PLAN_NAME}"

        plan = json.loads(raw)
        plan["test_groups"][0]["execution_status"] = "IMPLEMENTED_CANDIDATE"
        payload, sums = resigned(plan)
        with self.assertRaisesRegex(b1.JudgeError, "promotion"):
            b1.load_frozen_plan(raw=payload, sums=sums)
        plan = json.loads(raw)
        plan["test_groups"][0]["cases"][0]["result"] = "PASS"
        payload, sums = resigned(plan)
        with self.assertRaisesRegex(b1.JudgeError, "promotion"):
            b1.load_frozen_plan(raw=payload, sums=sums)


class BindingCandidates(unittest.TestCase):
    def test_classification_covers_21_cases_with_12_judges_and_9_blocked(self):
        report = b1.classify()
        self.assertEqual(report["kind"], "B1_CASE_CLASSIFICATION_CANDIDATE_NOT_GROUP_VERDICT")
        self.assertEqual(report["formal_status"], "NOT_RUN")
        self.assertEqual(report["counts"], {"total": 21, "judge_candidate": 12, "blocked": 9})
        self.assertEqual(set(report["group_execution_status"].values()), {"NOT_RUN"})
        self.assertEqual(len(report["group_execution_status"]), 28)
        for case in report["cases"]:
            self.assertEqual(case["execution_status"], "NOT_RUN")
            if case["classification"] == "JUDGE_CANDIDATE":
                self.assertIn(case["case_id"], b1.JUDGE_CASE_IDS)
                self.assertIsNotNone(case["judge_id"])
                self.assertTrue(case["mechanism_refs"])
                self.assertIsNone(case["blocked_reason"])
            else:
                self.assertIn(case["case_id"], b1.BLOCKED_CASE_IDS)
                self.assertIsNone(case["judge_id"])
                self.assertTrue(case["blocked_reason"])

    def test_every_judge_candidate_carries_command_input_budget_stop_and_refs(self):
        document = b1.load_bindings()
        for entry in document["cases"]:
            if entry["classification"] != "JUDGE_CANDIDATE":
                continue
            self.assertEqual(entry["command_candidate"]["command_status"], "CANDIDATE_NOT_REGISTERED")
            self.assertIs(entry["command_candidate"]["runs_in_this_lane"], False)
            self.assertTrue(entry["input_candidate"])
            self.assertTrue(entry["stop_conditions"])
            self.assertTrue(entry["residual_obligations"])
            for ref in entry["mechanism_refs"]:
                self.assertTrue((ROOT / ref).is_file(), ref)
            for value in entry["budget_candidate"].values():
                self.assertIs(type(value), int)
                self.assertGreater(value, 0)

    def test_blocked_cases_carry_reasons_and_no_run_configuration(self):
        document = b1.load_bindings()
        blocked = [entry for entry in document["cases"] if entry["classification"] == "BLOCKED"]
        self.assertEqual(len(blocked), 9)
        for entry in blocked:
            self.assertTrue(entry["blocked_reason"])
            self.assertTrue(entry["unblock_preconditions"])
            for key in ("judge", "command_candidate", "input_candidate",
                        "budget_candidate", "stop_conditions"):
                self.assertIsNone(entry[key])

    def test_required_profile_bindings_match_the_frozen_groups_exactly(self):
        plan = b1.load_frozen_plan()
        groups = {group["id"]: group for group in plan["test_groups"]}
        for entry in b1.load_bindings()["cases"]:
            self.assertEqual(entry["required_profile_bindings"],
                             groups[entry["group_id"]]["required_profile_bindings"])
            self.assertEqual(set(entry["profile_binding_state"]),
                             set(entry["required_profile_bindings"]))

    def test_governance_and_budget_negatives_fail_closed(self):
        plan = b1.load_frozen_plan()
        base = bindings_document()

        def mutated(change):
            document = deepcopy(base)
            change(document)
            return document

        def entry_of(document, case_id):
            return next(item for item in document["cases"] if item["case_id"] == case_id)

        cases = [
            ("group promotion", lambda d: d["governance"].update(group_execution_status="IMPLEMENTED_CANDIDATE")),
            ("judge promotion allowed", lambda d: d["governance"].update(judge_promotion="ALLOWED")),
            ("status PASS", lambda d: d.update(status="PASS")),
            ("stale plan digest", lambda d: d["governance"].update(verification_plan_sha256="0" * 64)),
            ("null budget", lambda d: entry_of(d, "BP-T18-01")["budget_candidate"].update(timeout_seconds=None)),
            ("zero budget", lambda d: entry_of(d, "BP-T18-01")["budget_candidate"].update(timeout_seconds=0)),
            ("unbounded string budget", lambda d: entry_of(d, "BP-T18-01")["budget_candidate"].update(timeout_seconds="unbounded")),
            ("bool budget", lambda d: entry_of(d, "BP-T18-01")["budget_candidate"].update(max_records=True)),
            ("oversized budget", lambda d: entry_of(d, "BP-T25-05")["budget_candidate"].update(timeout_seconds=3600)),
            ("missing stop conditions", lambda d: entry_of(d, "BP-T22-01").update(stop_conditions=[])),
            ("unknown case id", lambda d: entry_of(d, "BP-T18-01").update(case_id="BP-T99-01")),
            ("missing case", lambda d: d["cases"].pop()),
            ("blocked case with run config", lambda d: entry_of(d, "BP-T17-01").update(
                budget_candidate={"max_evidence_bytes": 1024})),
            ("judge candidate without judge", lambda d: entry_of(d, "BP-T18-01").update(judge=None)),
            ("mechanism-less case promoted to judge", lambda d: entry_of(d, "BP-T17-01").update(
                classification="JUDGE_CANDIDATE")),
            ("dangling mechanism ref", lambda d: entry_of(d, "BP-T18-01").update(
                mechanism_refs=["crates/does_not_exist.rs"])),
            ("unknown negative control", lambda d: entry_of(d, "BP-T18-01").update(
                negative_controls=["NC-UNKNOWN"])),
        ]
        for name, change in cases:
            with self.subTest(name=name), self.assertRaises(b1.JudgeError):
                b1.load_bindings(plan=plan, document=mutated(change))
        duplicate = deepcopy(base)
        duplicate["cases"].append(deepcopy(duplicate["cases"][0]))
        with self.assertRaises(b1.JudgeError):
            b1.load_bindings(plan=plan, document=duplicate)

    def test_wp02_interface_delivered_validated_and_negatives_fail_closed(self):
        plan = b1.load_frozen_plan()
        # WP-02 has merged: the real document validates against its authoritative
        # schema (classification + binding_status pairing + candidate_value).
        state = b1.consume_wp02(ROOT, plan)
        self.assertEqual(state["state"], "PRESENT_VALIDATED")
        self.assertEqual(state["keys"], 38)
        self.assertEqual(state["candidate"] + state["still_unbound"], 38)
        self.assertGreater(state["candidate"], 0)
        with tempfile.TemporaryDirectory(prefix="cyx-b1-wp02-") as tmp:
            root = temp_root(tmp)
            # Absent lane artifact stays pending, never fabricated.
            pending = b1.consume_wp02(root, plan)
            self.assertEqual(pending["state"], "PENDING_PARALLEL_LANE")
            self.assertEqual(pending["expected_keys"], 38)
            frozen = json.loads((design_dir() / b1.PROFILE_NAME).read_text())
            ref = {"path": "ports/chromium/upstream.lock.json",
                   "sha256": hashlib.sha256(b"fixture").hexdigest()}
            document = {"schema_version": 1, "bindings": {
                key: {"classification": "STILL_UNBOUND", "binding_status": "UNBOUND",
                      "candidate_value": None, "owner": "WP-02", "required_before": "B0",
                      "evidence_refs": [dict(ref)]}
                for key in frozen["bindings"]}}
            path = root / b1.WP02_REL
            path.write_text(json.dumps(document))
            self.assertEqual(b1.consume_wp02(root, plan)["state"], "PRESENT_VALIDATED")
            key = next(iter(document["bindings"]))

            def mutated(change):
                payload = deepcopy(document)
                change(payload["bindings"][key])
                path.write_text(json.dumps(payload))

            # CANDIDATE classification without a candidate_value fails closed.
            mutated(lambda e: e.update(classification="CANDIDATE",
                                       binding_status="CANDIDATE_PENDING_G1"))
            with self.assertRaises(b1.JudgeError):
                b1.consume_wp02(root, plan)
            # classification/binding_status pairing must agree.
            mutated(lambda e: e.update(classification="CANDIDATE",
                                       binding_status="UNBOUND",
                                       candidate_value="candidate-value"))
            with self.assertRaises(b1.JudgeError):
                b1.consume_wp02(root, plan)
            # STILL_UNBOUND must keep candidate_value null (null≠value).
            mutated(lambda e: e.update(candidate_value="candidate-value"))
            with self.assertRaises(b1.JudgeError):
                b1.consume_wp02(root, plan)
            # Empty or malformed evidence refs fail closed.
            mutated(lambda e: e.update(evidence_refs=[]))
            with self.assertRaises(b1.JudgeError):
                b1.consume_wp02(root, plan)
            mutated(lambda e: e.update(evidence_refs=[{"path": "x", "sha256": "zz"}]))
            with self.assertRaises(b1.JudgeError):
                b1.consume_wp02(root, plan)
            # The 38-key coverage is exact.
            document["bindings"].pop(key)
            path.write_text(json.dumps(document))
            with self.assertRaises(b1.JudgeError):
                b1.consume_wp02(root, plan)

    def test_wp03_source_and_jit_inventories_delivered(self):
        state = b1.consume_wp03(ROOT)
        self.assertEqual(state["source_inventory"], "PRESENT")
        self.assertTrue(state["jit_integration_state"].startswith("CANDIDATE_INVENTORY_COMPLETE"))
        self.assertGreater(state["entries"], 0)
        self.assertEqual(state["jit_write_inventory"], "PRESENT")


class JudgeSkeletons(unittest.TestCase):
    def judge(self, case_id, evidence):
        return b1.judge_case(case_id, evidence)

    def test_sample_evidence_reaches_the_expected_candidate_verdicts(self):
        for case_id in sorted(b1.JUDGE_CASE_IDS):
            with self.subTest(case_id=case_id):
                result = self.judge(case_id, b1.sample_evidence(case_id))
                expected = "BLOCKED" if case_id == "BP-T22-02" else "CANDIDATE_CONSISTENT"
                self.assertEqual(result["verdict"], expected)
                self.assertEqual(result["formal_status"], "NOT_RUN")
                self.assertEqual(result["group_verdict"], "NOT_RUN")
                self.assertNotIn("PASS", json.dumps(result))

    def test_abi_oracle_variants(self):
        # Native personality: 0x50 with denied authority refuses with E_AUTH.
        evidence = b1.sample_evidence("BP-T18-02")
        evidence.update(personality="native_v3", number=0x50, observed="RETURN",
                        errno=b1.E_AUTH, authority_called=True)
        self.assertEqual(self.judge("BP-T18-02", evidence)["verdict"], "CANDIDATE_CONSISTENT")
        evidence.update(permits_native=True, observed="NATIVE", errno=None)
        self.assertEqual(self.judge("BP-T18-02", evidence)["verdict"], "CANDIDATE_CONSISTENT")
        # Invalid registration never creates a binding.
        evidence = b1.sample_evidence("BP-T18-04")
        evidence.update(scenario="invalid_registration", number=None, errno=None,
                        registration={"holder_id": 6, "holder_generation": 19,
                                      "root_asid": (0xA0 << 48) | 0x100000, "package_abi": 0},
                        observed="REFUSED_INVALID")
        self.assertEqual(self.judge("BP-T18-04", evidence)["verdict"], "CANDIDATE_CONSISTENT")
        # Refused release without proof is the correct fail-closed outcome.
        evidence = b1.sample_evidence("BP-T22-05")
        evidence["proof"]["references_zero"] = False
        evidence.update(observed="REFUSED", rereservation=None)
        self.assertEqual(self.judge("BP-T22-05", evidence)["verdict"], "CANDIDATE_CONSISTENT")

    def test_vm_oracle_identity_and_construction_refusals(self):
        for change, decision in (({"id": 8}, "UNAUTHORIZED"), ({"generation": 10}, "STALE")):
            evidence = b1.sample_evidence("BP-T22-03")
            evidence["owner"].update(change)
            evidence["observed"] = {"decision": decision, "next": None}
            with self.subTest(decision=decision):
                self.assertEqual(self.judge("BP-T22-03", evidence)["verdict"], "CANDIDATE_CONSISTENT")
        evidence = b1.sample_evidence("BP-T22-03")
        evidence["limits"]["metadata_bytes"] = 0
        evidence["observed"] = {"decision": "INVALID", "next": None}
        self.assertEqual(self.judge("BP-T22-03", evidence)["verdict"], "CANDIDATE_CONSISTENT")
        evidence = b1.sample_evidence("BP-T22-03")
        evidence["limits"]["metadata_bytes"] = 0  # oracle says INVALID, producer claims ADMITTED
        self.assertEqual(self.judge("BP-T22-03", evidence)["verdict"], "REJECTED")

    def test_collision_placement_oracle(self):
        evidence = b1.sample_evidence("BP-T22-04")
        evidence.update(scenario="collision",
                        added={"virtual_pages": 0, "committed_pages": 0,
                               "page_table_pages": 0, "metadata_bytes": 0},
                        observed={"decision": "ADMITTED",
                                  "next": dict(evidence["current"])},
                        placement={"window_pages": 4096, "needed_pages": 64,
                                   "regions": [{"start_page": 0, "page_count": 128,
                                                "runs": [[0, 64]]}],
                                   "observed": {"decision": "PLACED", "base": 64}})
        self.assertEqual(self.judge("BP-T22-04", evidence)["verdict"], "CANDIDATE_CONSISTENT")
        evidence["placement"]["needed_pages"] = 8192  # exceeds the window
        evidence["placement"]["observed"] = {"decision": "EXHAUSTED", "base": None}
        self.assertEqual(self.judge("BP-T22-04", evidence)["verdict"], "CANDIDATE_CONSISTENT")
        evidence["placement"]["observed"] = {"decision": "PLACED", "base": 0}
        self.assertEqual(self.judge("BP-T22-04", evidence)["verdict"], "REJECTED")

    def test_guard_aslr_stays_blocked_without_mechanism_or_threshold(self):
        result = self.judge("BP-T22-02", b1.sample_evidence("BP-T22-02"))
        self.assertEqual(result["verdict"], "BLOCKED")
        self.assertIn("ASLR", result["blocked_reason"])
        evidence = b1.sample_evidence("BP-T22-02")
        evidence["aslr_candidate"] = {"entropy_bits": 12, "fail_closed_on_low_entropy": True,
                                      "threshold_ref": "B0-UNBOUND"}
        result = self.judge("BP-T22-02", evidence)
        self.assertEqual(result["verdict"], "BLOCKED")  # no frozen threshold may be invented
        evidence["aslr_candidate"]["fail_closed_on_low_entropy"] = False
        with self.assertRaises(b1.JudgeError):
            self.judge("BP-T22-02", evidence)

    def test_blocked_cases_fail_closed_without_a_judge(self):
        for case_id in sorted(b1.BLOCKED_CASE_IDS):
            with self.subTest(case_id=case_id):
                result = self.judge(case_id, {"anything": True})
                self.assertEqual(result["verdict"], "BLOCKED")
                self.assertIsNone(result["judge_id"])
                self.assertTrue(result["blocked_reason"])
                self.assertEqual(result["formal_status"], "NOT_RUN")

    def test_producer_verdict_injection_and_oversized_evidence_are_refused(self):
        evidence = b1.sample_evidence("BP-T18-01")
        evidence["verdict"] = "PASS"
        with self.assertRaises(b1.JudgeError):
            self.judge("BP-T18-01", evidence)
        with self.assertRaises(b1.JudgeError):
            self.judge("BP-T99-01", {})
        oversized = b1.sample_evidence("BP-T25-05")
        oversized["serial_lines"] = ["V020_SIGNED_RESIDENT_BUSINESS a=1 b=2 c=3"] * 5000
        with self.assertRaises(b1.JudgeError):
            self.judge("BP-T25-05", oversized)

    def test_full_negative_control_matrix_fails_closed(self):
        results = b1.run_negative_controls()
        self.assertEqual(len(results), len(b1.NEGATIVE_CONTROLS))
        self.assertGreaterEqual(len(results), 24)
        for row in results:
            with self.subTest(control=row["id"]):
                self.assertTrue(row["ok"], row)
                self.assertIn(row["actual"], ("REJECTED", "BLOCKED"))


class CommandLine(unittest.TestCase):
    def run_tool(self, *args):
        return subprocess.run([sys.executable, "-B", str(ROOT / "tools/verify_chromium_b1_cases.py"),
                               *args], capture_output=True, text=True, cwd=ROOT, timeout=120)

    def test_classify_selftest_and_judge_exit_codes_and_frozen_plan_untouched(self):
        before = hashlib.sha256(frozen_raw()).hexdigest()
        classified = self.run_tool("classify")
        self.assertEqual(classified.returncode, 0, classified.stderr)
        report = json.loads(classified.stdout)
        self.assertEqual(report["counts"]["total"], 21)
        self.assertEqual(report["formal_status"], "NOT_RUN")
        selftest = self.run_tool("selftest")
        self.assertEqual(selftest.returncode, 0, selftest.stderr)
        self.assertTrue(json.loads(selftest.stdout)["all_ok"])
        with tempfile.TemporaryDirectory(prefix="cyx-b1-cli-") as tmp:
            evidence_path = Path(tmp) / "evidence.json"
            evidence_path.write_text(json.dumps(b1.sample_evidence("BP-T18-01")))
            positive = self.run_tool("judge", "--case", "BP-T18-01", "--evidence", str(evidence_path))
            self.assertEqual(positive.returncode, 0, positive.stderr)
            self.assertEqual(json.loads(positive.stdout)["verdict"], "CANDIDATE_CONSISTENT")
            negative = b1.sample_evidence("BP-T18-01")
            negative["package_abi"] = 4
            evidence_path.write_text(json.dumps(negative))
            refused = self.run_tool("judge", "--case", "BP-T18-01", "--evidence", str(evidence_path))
            self.assertEqual(refused.returncode, 1)
            self.assertEqual(json.loads(refused.stdout)["verdict"], "REJECTED")
            blocked = self.run_tool("judge", "--case", "BP-T17-01", "--evidence", str(evidence_path))
            self.assertEqual(blocked.returncode, 1)
            self.assertEqual(json.loads(blocked.stdout)["verdict"], "BLOCKED")
        self.assertEqual(hashlib.sha256(frozen_raw()).hexdigest(), before)


if __name__ == "__main__":
    unittest.main()
