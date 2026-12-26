"""R7.10 implementation-binding guard tests (offline, static only).

These tests cover ``tools/verify_r710_implementation_binding.py`` and the
machine-readable ledger ``docs/implementation/r710_implementation_binding.csv``.
They assert the one-way guard "UNBOUND <=> no implemented/PASS claim" and the
evidence rules that a later BOUND row must satisfy, including the BOUND
dependency manifest and evidence-path existence checks.  They do not build or
run CyxiaOS and do not promote any design/runtime gate.

Run from the worktree root:
    python3 -B -m unittest tests.host.test_r710_implementation_binding -v
"""

from __future__ import annotations

import contextlib
import csv
import hashlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/verify_r710_implementation_binding.py"
DESIGN = ROOT / "docs/design/v0.4/r7.10"
LEDGER = ROOT / "docs/implementation/r710_implementation_binding.csv"
DEPENDENCIES = ROOT / "docs/implementation/r710_binding_dependencies.json"

# The three narrow BOUND rows. F04.WaitEnroll and F04.ResultAck share the same
# real signed dispatch symbol; F13.CapabilityValidate binds the native per-view
# snapshot gate. Narrow scope is carried by ledger evidence/notes and the
# implementation notes, not by the BOUND enum.
BOUND_ROWS = {
    "R2-ICD-015": (
        "Objects::receive",
        "kernel/src/arch/aarch64/production/signed_syscalls.rs",
    ),
    "R2-ICD-018": (
        "Objects::receive",
        "kernel/src/arch/aarch64/production/signed_syscalls.rs",
    ),
    "R2-ICD-053": (
        "NativeViewCandidateGate",
        "crates/kernel-core/src/security/cap_validate_bridge_v040.rs",
    ),
}

# Both paths depend on the signed roster and the resident's lifecycle owner.
SIGNED_OWNER_PATHS = frozenset({
    "kernel/src/arch/aarch64/production/signed_resident.rs",
    "kernel/src/arch/aarch64/production/role_loader.rs",
})

# R3 dependency closure for the two F04 narrow BOUND rows: the ledger source
# plus the bridge, wait model, receive queue, module wiring and feature manifest.
F04_BOUND_DEPENDENCY_PATHS = frozenset(
    {
        *SIGNED_OWNER_PATHS,
        "kernel/src/arch/aarch64/production/signed_syscalls.rs",
        "crates/kernel-core/src/security/ipc_wait_bridge_v040.rs",
        "crates/kernel-core/src/security/ipc_wait_v040.rs",
        "crates/kernel-core/src/security/ipc_receive_v3.rs",
        "crates/kernel-core/src/security/mod.rs",
        "kernel/Cargo.toml",
    }
)

# R3 dependency closure for the F13 narrow BOUND row: the gate implementation
# plus the family, record/store types, module wiring, native call site and
# dispatcher, and both feature manifests.
F13_BOUND_DEPENDENCY_PATHS = frozenset(
    {
        *SIGNED_OWNER_PATHS,
        "crates/kernel-core/src/security/cap_validate_bridge_v040.rs",
        "crates/kernel-core/src/security/cap_family_v1.rs",
        "crates/kernel-core/src/security/cap_record_v3.rs",
        "crates/kernel-core/src/security/mod.rs",
        "kernel/src/arch/aarch64/production/signed_control/native.rs",
        "kernel/src/arch/aarch64/production/signed_control.rs",
        "crates/kernel-core/src/control_plane/snapshot_store_v3.rs",
        "kernel/Cargo.toml",
        "crates/kernel-core/Cargo.toml",
    }
)

BOUND_DEPENDENCY_PATHS = {
    "R2-ICD-015": F04_BOUND_DEPENDENCY_PATHS,
    "R2-ICD-018": F04_BOUND_DEPENDENCY_PATHS,
    "R2-ICD-053": F13_BOUND_DEPENDENCY_PATHS,
}


def _load_tool():
    spec = importlib.util.spec_from_file_location(
        "verify_r710_implementation_binding", TOOL
    )
    if spec is None or spec.loader is None:
        raise AssertionError("cannot load %s" % TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOOL_MODULE = _load_tool()

CATALOG_FIELDS = (
    "interface_id",
    "owner",
    "candidate_interface",
    "implementation_symbol",
    "status",
    "r6_work_packages",
)
MAP_FIELDS = ("work_package", "interfaces", "design_status", "runtime")
MATRIX_FIELDS = (
    "candidate_test_id",
    "execution_status",
    "r78_verification_status",
    "r77_original_status",
    "r75_interface_refs",
    "r76_interface_refs",
    "r77_interface_refs",
)
CASES_FIELDS = ("case_id", "r710_selection")

CATALOG_ROWS = [
    {
        "interface_id": "R2-ICD-001",
        "owner": "F01",
        "candidate_interface": "HAL.CapabilityQuery",
        "implementation_symbol": "UNBOUND",
        "status": "Proposed / UNBOUND",
        "r6_work_packages": "R6-F01-D1",
    },
    {
        "interface_id": "R2-ICD-062",
        "owner": "F15",
        "candidate_interface": "F15.CandidateRegister",
        "implementation_symbol": "UNBOUND",
        "status": "Proposed / UNBOUND",
        "r6_work_packages": "R6-F15-D1",
    },
    {
        "interface_id": "R2-ICD-064",
        "owner": "F15",
        "candidate_interface": "F15.EvidenceEvaluate",
        "implementation_symbol": "UNBOUND",
        "status": "Proposed / UNBOUND",
        "r6_work_packages": "R6-F15-D2",
    },
]
MAP_ROWS = [
    {
        "work_package": "R6-F01-D1",
        "interfaces": "HAL.CapabilityQuery",
        "design_status": "Proposed / UNBOUND",
        "runtime": "NOT_RUN",
    },
    {
        "work_package": "R6-F15-D1",
        "interfaces": "F15.CandidateRegister",
        "design_status": "Proposed / UNBOUND",
        "runtime": "NOT_RUN",
    },
    {
        "work_package": "R6-F15-D2",
        "interfaces": "F15.EvidenceEvaluate",
        "design_status": "Proposed / UNBOUND",
        "runtime": "NOT_RUN",
    },
]
MATRIX_ROWS = [
    {
        "candidate_test_id": "T01",
        "execution_status": "NOT_RUN",
        "r78_verification_status": "NOT_RUN",
        "r77_original_status": "",
        "r75_interface_refs": "",
        "r76_interface_refs": "",
        "r77_interface_refs": "F15.EvidenceEvaluate",
    },
    {
        "candidate_test_id": "T02",
        "execution_status": "NOT_RUN",
        "r78_verification_status": "NOT_RUN",
        "r77_original_status": "",
        "r75_interface_refs": "",
        "r76_interface_refs": "",
        "r77_interface_refs": "",
    },
]


def _write_csv(path, fields, rows):
    with Path(path).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fields), lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


class R710ImplementationBindingGuard(unittest.TestCase):
    # ---- real repository ---------------------------------------------------
    def test_current_repository_ledger_is_complete_with_three_narrow_bound_rows(self):
        report = TOOL_MODULE.check(ROOT)
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["status"], "STATIC_BINDING_GUARD_PASS")
        self.assertEqual(report["runtime"], "NOT_RUN")
        self.assertIs(report["formal_verdict"], False)
        self.assertEqual(
            report["counts"],
            {
                "interface_catalog": 89,
                "implementation_map": 60,
                "verification_matrix": 527,
                "ledger": 89,
                "bound": 3,
                "unbound": 86,
                "dependency_entries": 27,
            },
        )
        self.assertEqual(
            report["positive_design_claims"],
            {
                "catalog_implementation_symbol": 3,
                "catalog_status": 0,
                "implementation_map_design_status": 0,
                "implementation_map_runtime": 0,
                "verification_matrix_status": 0,
            },
        )

        header, ledger_rows = TOOL_MODULE.read_table(LEDGER)
        self.assertEqual(tuple(header), TOOL_MODULE.LEDGER_COLUMNS)
        self.assertEqual(len(ledger_rows), 89)
        ids = [row["interface_id"] for row in ledger_rows]
        self.assertEqual(len(set(ids)), 89)

        _, catalog_rows = TOOL_MODULE.read_table(DESIGN / "interface_catalog.csv")
        catalog = {row["interface_id"]: row for row in catalog_rows}
        self.assertEqual(set(ids), set(catalog))
        for row in ledger_rows:
            expected = BOUND_ROWS.get(row["interface_id"])
            if expected is not None:
                expected_symbol, expected_source = expected
                self.assertEqual(row["binding_status"], "BOUND")
                self.assertEqual(row["implementation_symbol"], expected_symbol)
                self.assertEqual(row["source_path"], expected_source)
                self.assertEqual(len(row["source_sha256"]), 64)
                self.assertEqual(
                    row["source_sha256"],
                    hashlib.sha256(
                        (ROOT / row["source_path"]).read_bytes()
                    ).hexdigest(),
                )
                self.assertTrue(row["evidence"])
                self.assertIn("docs/implementation/", row["evidence"])
                self.assertIn("narrow-scope", row["notes"])
                self.assertIn("NOT formal pass", row["notes"])
            else:
                self.assertEqual(row["binding_status"], "UNBOUND")
                self.assertEqual(row["implementation_symbol"], "UNBOUND")
                self.assertEqual(row["source_path"], "")
                self.assertEqual(row["source_sha256"], "")
                self.assertEqual(row["evidence"], "")
            self.assertEqual(row["verification_status"], "NOT_RUN")
            self.assertEqual(row["owner"], catalog[row["interface_id"]]["owner"])
            self.assertEqual(
                row["candidate_interface"],
                catalog[row["interface_id"]]["candidate_interface"],
            )
            expected_symbol = (
                BOUND_ROWS[row["interface_id"]][0]
                if row["interface_id"] in BOUND_ROWS
                else "UNBOUND"
            )
            self.assertEqual(
                catalog[row["interface_id"]]["implementation_symbol"],
                expected_symbol,
            )

        # The F14/F15 gap named in the task is still UNBOUND in the ledger.
        f14_f15 = {
            "R2-ICD-058",
            "R2-ICD-059",
            "R2-ICD-060",
            "R2-ICD-061",
            "R2-ICD-062",
            "R2-ICD-063",
            "R2-ICD-064",
            "R3-ICD-014",
        }
        self.assertTrue(f14_f15 <= set(ids))
        for iid in f14_f15:
            self.assertEqual(catalog[iid]["implementation_symbol"], "UNBOUND")
            self.assertEqual(catalog[iid]["status"], "Proposed / UNBOUND")

    def test_dependency_manifest_pins_bound_rows_and_evidence_paths_exist(self):
        data = TOOL_MODULE.read_dependencies(DEPENDENCIES)
        self.assertEqual(data["schema"], TOOL_MODULE.DEPENDENCIES_SCHEMA)
        self.assertEqual(set(data["interfaces"]), set(BOUND_ROWS))

        _, ledger_rows = TOOL_MODULE.read_table(LEDGER)
        ledger = {row["interface_id"]: row for row in ledger_rows}
        for iid in BOUND_ROWS:
            entry = data["interfaces"][iid]
            dependencies = entry["dependencies"]
            paths = [dep["path"] for dep in dependencies]
            self.assertEqual(len(paths), len(set(paths)))
            self.assertEqual(set(paths), set(BOUND_DEPENDENCY_PATHS[iid]))
            self.assertIn(ledger[iid]["source_path"], paths)
            for dep in dependencies:
                self.assertEqual(
                    dep["sha256"],
                    hashlib.sha256((ROOT / dep["path"]).read_bytes()).hexdigest(),
                )

            tokens = TOOL_MODULE.evidence_path_tokens(ledger[iid]["evidence"])
            self.assertTrue(tokens)
            for token in tokens:
                self.assertTrue((ROOT / token).is_file(), token)

    def test_waitenroll_binding_is_narrow_feature_gated_and_not_a_runtime_claim(self):
        _, catalog_rows = TOOL_MODULE.read_table(DESIGN / "interface_catalog.csv")
        catalog = {row["interface_id"]: row for row in catalog_rows}
        row = catalog["R2-ICD-015"]
        contract = json.loads(row["r710_selection_contract"])
        self.assertEqual(contract["actual_symbol"], "Objects::receive")
        self.assertEqual(contract["binding"], "BOUND")
        self.assertEqual(row["status"], "Proposed / BOUND")
        # The binding names one symbol; the contract is not frozen and no case passed.
        self.assertEqual(row["freeze_status"], "UNBOUND")
        self.assertEqual(len(contract["mandatory_on_selected_case_semantics"]), 19)
        historical = json.loads(row["r79_selection_contract"])
        self.assertIsNone(historical["actual_symbol"])
        self.assertEqual(historical["binding"], "UNBOUND")

        _, ledger_rows = TOOL_MODULE.read_table(LEDGER)
        ledger = {r["interface_id"]: r for r in ledger_rows}["R2-ICD-015"]
        self.assertEqual(ledger["verification_status"], "NOT_RUN")
        self.assertIn("v040-ipc-wait-bridge-trial", ledger["evidence"])
        self.assertIn("narrow-scope", ledger["notes"])
        self.assertIn("NOT formal pass", ledger["notes"])

        source = (ROOT / ledger["source_path"]).read_text(encoding="utf-8")
        self.assertIn("fn receive(", source)
        self.assertIn(".enroll_blocking_recv(", source)

        # The only bound code path is in the default kernel feature set, but it
        # is still compiled only by the catalog signed build (not by every
        # default-feature build).
        cargo = (ROOT / "kernel/Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("v040-ipc-wait-bridge-trial = []", cargo)
        defaults = next(line for line in cargo.splitlines() if line.startswith("default = ["))
        self.assertIn("v040-ipc-wait-bridge-trial", defaults)

    def test_resultack_binding_is_narrow_nonstream_recv_ack_and_not_a_runtime_claim(self):
        _, catalog_rows = TOOL_MODULE.read_table(DESIGN / "interface_catalog.csv")
        catalog = {row["interface_id"]: row for row in catalog_rows}
        row = catalog["R2-ICD-018"]
        contract = json.loads(row["r710_selection_contract"])
        self.assertEqual(contract["actual_symbol"], "Objects::receive")
        self.assertEqual(contract["binding"], "BOUND")
        self.assertEqual(row["status"], "Proposed / BOUND")
        # Only the binding fields changed. The logical contract, including the
        # stream inputs and the retained_refs output, is still the original.
        self.assertEqual(
            row["logical_input"],
            "delivery:Ref;stream_binding:Optional<Ref>;"
            "stream_generation:Optional<Gen>;acked_seq:Optional<Count>",
        )
        self.assertEqual(
            row["logical_output"], "state:Enum;retained_refs:BoundedList<Ref>"
        )
        self.assertEqual(row["freeze_status"], "UNBOUND")
        self.assertEqual(len(contract["mandatory_on_selected_case_semantics"]), 21)
        historical = json.loads(row["r79_selection_contract"])
        self.assertIsNone(historical["actual_symbol"])
        self.assertEqual(historical["binding"], "UNBOUND")

        _, ledger_rows = TOOL_MODULE.read_table(LEDGER)
        ledger = {r["interface_id"]: r for r in ledger_rows}["R2-ICD-018"]
        self.assertEqual(ledger["source_path"], BOUND_ROWS["R2-ICD-018"][1])
        self.assertEqual(ledger["verification_status"], "NOT_RUN")
        for token in (
            "0x31 flags=2",
            "non-stream",
            "single-slot",
            "stream_binding",
            "stream_generation",
            "acked_seq",
            "retained_refs",
            "ACK-OLD",
        ):
            self.assertIn(token, ledger["evidence"])
        self.assertIn("narrow-scope", ledger["notes"])
        self.assertIn("NOT formal pass", ledger["notes"])

        source = (ROOT / ledger["source_path"]).read_text(encoding="utf-8")
        self.assertIn("fn receive(", source)
        self.assertIn(".acknowledge_and_retire(generation, args[5])", source)

    def test_f13_binding_is_narrow_native_snapshot_view_gate_and_not_a_runtime_claim(self):
        _, catalog_rows = TOOL_MODULE.read_table(DESIGN / "interface_catalog.csv")
        catalog = {row["interface_id"]: row for row in catalog_rows}
        row = catalog["R2-ICD-053"]
        contract = json.loads(row["r710_selection_contract"])
        self.assertEqual(contract["actual_symbol"], "NativeViewCandidateGate")
        self.assertEqual(contract["binding"], "BOUND")
        self.assertEqual(row["status"], "Proposed / BOUND")
        self.assertEqual(row["freeze_status"], "UNBOUND")
        self.assertEqual(len(contract["mandatory_on_selected_case_semantics"]), 79)
        historical = json.loads(row["r79_selection_contract"])
        self.assertIsNone(historical["actual_symbol"])
        self.assertEqual(historical["binding"], "UNBOUND")

        _, ledger_rows = TOOL_MODULE.read_table(LEDGER)
        ledger = {r["interface_id"]: r for r in ledger_rows}["R2-ICD-053"]
        self.assertEqual(ledger["source_path"], BOUND_ROWS["R2-ICD-053"][1])
        self.assertEqual(ledger["implementation_symbol"], "NativeViewCandidateGate")
        self.assertEqual(ledger["verification_status"], "NOT_RUN")
        for token in (
            "snapshot",
            "v040-cap-validate-native-gate-trial",
            "retire_role",
            "generic object caps",
            "durable watermark",
            "cross-CPU linearization",
            "reissue",
            "audit",
        ):
            self.assertIn(token, ledger["evidence"])
        self.assertIn("narrow-scope", ledger["notes"])
        self.assertIn("NOT formal pass", ledger["notes"])
        self.assertIn("interface-level consistency only", ledger["notes"])

        source = (ROOT / ledger["source_path"]).read_text(encoding="utf-8")
        for token in (
            "pub struct NativeViewCandidateGate",
            "pub fn validate(",
            "pub fn admit(",
            "pub fn revoke(",
        ):
            self.assertIn(token, source)

        native = (
            ROOT / "kernel/src/arch/aarch64/production/signed_control/native.rs"
        ).read_text(encoding="utf-8")
        for token in (
            "NativeViewCandidateGate::new",
            "gate.rebind(&cap, label)",
            "view_gates",
            ".validate(",
            ".admit(",
            "gate.revoke()",
            "read_protected_into",
        ):
            self.assertIn(token, native)

        family = (
            ROOT / "crates/kernel-core/src/security/cap_family_v1.rs"
        ).read_text(encoding="utf-8")
        self.assertIn("pub fn validate_use(", family)
        self.assertIn("pub fn admit_use(", family)

        cargo = (ROOT / "kernel/Cargo.toml").read_text(encoding="utf-8")
        self.assertIn(
            'v040-cap-validate-native-gate-trial = '
            '["cyxia-kernel-core/v040-cap-validate-bridge-trial"]',
            cargo,
        )
        defaults = next(line for line in cargo.splitlines() if line.startswith("default = ["))
        self.assertIn("v040-cap-validate-native-gate-trial", defaults)
        core_cargo = (ROOT / "crates/kernel-core/Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("v040-cap-validate-bridge-trial = []", core_cargo)

    def test_current_repository_case_selection_mirrors_interface_binding(self):
        _, catalog_rows = TOOL_MODULE.read_table(DESIGN / "interface_catalog.csv")
        _, case_rows = TOOL_MODULE.read_table(DESIGN / "cross_module_cases.csv")
        contracts = {
            row["candidate_interface"]: json.loads(row["r710_selection_contract"])
            for row in catalog_rows
        }
        mandatory = {
            name: set(contract["mandatory_on_selected_case_semantics"])
            for name, contract in contracts.items()
        }
        seen = set()
        bound_entries = {
            "F04.WaitEnroll": 0,
            "F04.ResultAck": 0,
            "F13.CapabilityValidate": 0,
        }
        for row in case_rows:
            selection = json.loads(row["r710_selection"])
            for entry in selection.get("selected_required_semantics", []):
                name = entry["logical_interface_ref"]
                seen.add((row["case_id"], name))
                contract = contracts[name]
                self.assertEqual(entry["actual_owner"], contract["owner"])
                self.assertTrue(entry["required_when_case_selected"])
                if contract["binding"] == "BOUND":
                    self.assertEqual(entry["actual_symbol"], contract["actual_symbol"])
                    self.assertEqual(entry["binding"], contract["binding"])
                    if name in bound_entries:
                        bound_entries[name] += 1
                else:
                    self.assertIsNone(entry["actual_symbol"])
                    self.assertTrue(entry["binding"].startswith("UNBOUND"))
            if row["r79_selection"].strip():
                historical = json.loads(row["r79_selection"])
                for entry in historical.get("selected_required_semantics", []):
                    self.assertIsNone(entry["actual_symbol"])
                    self.assertTrue(entry["binding"].startswith("UNBOUND"))
        self.assertEqual(
            bound_entries,
            {"F04.WaitEnroll": 19, "F04.ResultAck": 21, "F13.CapabilityValidate": 79},
        )
        expected = {
            (case_id, name)
            for name, case_ids in mandatory.items()
            for case_id in case_ids
        }
        self.assertEqual(seen, expected)
        self.assertEqual(len(seen), 1475)

    # ---- synthetic fixture -------------------------------------------------
    def _fixture(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        design = root / "design"
        design.mkdir(parents=True)
        fixture = {
            "root": root,
            "design": design,
            "catalog": [dict(row) for row in CATALOG_ROWS],
            "map": [dict(row) for row in MAP_ROWS],
            "matrix": [dict(row) for row in MATRIX_ROWS],
            "cases": [],
            "ledger": [
                {
                    "interface_id": row["interface_id"],
                    "owner": row["owner"],
                    "candidate_interface": row["candidate_interface"],
                    "binding_status": "UNBOUND",
                    "implementation_symbol": "UNBOUND",
                    "source_path": "",
                    "source_sha256": "",
                    "evidence": "",
                    "verification_status": "NOT_RUN",
                    "notes": "test fixture",
                }
                for row in CATALOG_ROWS
            ],
        }
        fixture["ledger_path"] = root / "ledger.csv"
        self._write(fixture)
        return fixture

    def _write(self, fixture):
        _write_csv(fixture["design"] / "interface_catalog.csv", CATALOG_FIELDS, fixture["catalog"])
        _write_csv(fixture["design"] / "implementation_map.csv", MAP_FIELDS, fixture["map"])
        _write_csv(fixture["design"] / "verification_matrix.csv", MATRIX_FIELDS, fixture["matrix"])
        _write_csv(
            fixture["design"] / "cross_module_cases.csv",
            CASES_FIELDS,
            fixture.get("cases", []),
        )
        _write_csv(fixture["ledger_path"], TOOL_MODULE.LEDGER_COLUMNS, fixture["ledger"])

    def _write_dependencies(self, fixture, interfaces):
        path = fixture["root"] / TOOL_MODULE.DEPENDENCIES_REL
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "schema": TOOL_MODULE.DEPENDENCIES_SCHEMA,
                    "interfaces": interfaces,
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    def _report(self, fixture):
        return TOOL_MODULE.check(
            fixture["root"], fixture["design"], fixture["ledger_path"]
        )

    def _errors(self, fixture):
        report = self._report(fixture)
        self.assertFalse(report["ok"], report)
        return "\n".join(report["errors"])

    def _bind(self, fixture, index=2, symbol="EvidenceEvaluate", source="src/f15.rs"):
        """Bind ledger row ``index`` with a real source file and matching sha."""
        source_path = fixture["root"] / source
        source_path.parent.mkdir(parents=True, exist_ok=True)
        source_path.write_text(
            "pub fn evidence_evaluate() {}\npub struct %s;\n" % symbol,
            encoding="utf-8",
        )
        digest = hashlib.sha256(source_path.read_bytes()).hexdigest()
        row = fixture["ledger"][index]
        row.update(
            binding_status="BOUND",
            implementation_symbol=symbol,
            source_path=source,
            source_sha256=digest,
            evidence="%s; scope: synthetic binding fixture; verification NOT_RUN" % source,
        )
        fixture["catalog"][index]["implementation_symbol"] = symbol
        self._write_dependencies(
            fixture,
            {
                row["interface_id"]: {
                    "dependencies": [{"path": source, "sha256": digest}],
                }
            },
        )
        self._write(fixture)
        return digest

    def _add_dependency(self, fixture, interface_id, rel):
        path = fixture["root"] / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("// fixture dependency\n", encoding="utf-8")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        dep_path = fixture["root"] / TOOL_MODULE.DEPENDENCIES_REL
        data = json.loads(dep_path.read_text(encoding="utf-8"))
        data["interfaces"][interface_id]["dependencies"].append(
            {"path": rel, "sha256": digest}
        )
        self._write_dependencies(fixture, data["interfaces"])
        return digest

    # ---- guard: UNBOUND rows cannot claim anything ------------------------
    def test_unbound_ledger_cannot_carry_symbol_source_or_evidence(self):
        for field, value in (
            ("implementation_symbol", "HAL::CapabilityQuery"),
            ("source_path", "src/x.rs"),
            ("source_sha256", "0" * 64),
            ("evidence", "claimed without a binding"),
        ):
            with self.subTest(field=field):
                fixture = self._fixture()
                fixture["ledger"][0][field] = value
                self._write(fixture)
                self.assertIn(field, self._errors(fixture))

    def test_unbound_ledger_cannot_claim_verification(self):
        fixture = self._fixture()
        fixture["ledger"][0]["verification_status"] = "PASS"
        self._write(fixture)
        self.assertIn("verification_status must be NOT_RUN", self._errors(fixture))

    def test_unknown_binding_status_is_rejected(self):
        fixture = self._fixture()
        fixture["ledger"][0]["binding_status"] = "CANDIDATE"
        self._write(fixture)
        self.assertIn("binding_status must be UNBOUND or BOUND", self._errors(fixture))

    # ---- guard: catalog / map / matrix claims need a bound ledger ---------
    def test_catalog_claim_with_unbound_ledger_is_rejected(self):
        fixture = self._fixture()
        fixture["catalog"][0]["implementation_symbol"] = "HAL::CapabilityQuery"
        self._write(fixture)
        self.assertIn("implementation_symbol", self._errors(fixture))

        fixture = self._fixture()
        fixture["catalog"][0]["status"] = "Implemented / PASS"
        self._write(fixture)
        self.assertIn("claims implemented/PASS", self._errors(fixture))

    def test_map_claim_with_unbound_interface_is_rejected(self):
        fixture = self._fixture()
        fixture["map"][0]["runtime"] = "PASS"
        self._write(fixture)
        self.assertIn("R2-ICD-001", self._errors(fixture))

        fixture = self._fixture()
        fixture["map"][0]["design_status"] = "Implemented"
        self._write(fixture)
        self.assertIn("R2-ICD-001", self._errors(fixture))

        fixture = self._fixture()
        fixture["map"][0]["runtime"] = "PASS"
        fixture["map"][0]["interfaces"] = ""
        self._write(fixture)
        self.assertIn("lists no interface", self._errors(fixture))

    def test_matrix_claim_with_unbound_interface_is_rejected(self):
        fixture = self._fixture()
        fixture["matrix"][0]["execution_status"] = "PASS"
        self._write(fixture)
        self.assertIn("R2-ICD-064", self._errors(fixture))

    def test_matrix_claim_without_interface_refs_is_rejected(self):
        fixture = self._fixture()
        fixture["matrix"][1]["r78_verification_status"] = "PASS"
        self._write(fixture)
        self.assertIn("references no interface", self._errors(fixture))

    # ---- bound rows need real, re-checkable evidence ----------------------
    def test_bound_row_requires_symbol_source_sha_and_evidence(self):
        fixture = self._fixture()
        row = fixture["ledger"][2]
        row["binding_status"] = "BOUND"
        row["implementation_symbol"] = "EvidenceEvaluate"
        fixture["catalog"][2]["implementation_symbol"] = "EvidenceEvaluate"
        self._write(fixture)
        errors = self._errors(fixture)
        self.assertIn("needs source_path", errors)
        self.assertIn("needs source_sha256", errors)
        self.assertIn("needs evidence", errors)

    def test_bound_row_with_matching_source_is_accepted(self):
        fixture = self._fixture()
        self._bind(fixture)
        report = self._report(fixture)
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["counts"]["bound"], 1)
        self.assertEqual(report["counts"]["unbound"], 2)
        self.assertEqual(report["counts"]["dependency_entries"], 1)

    def test_bound_row_with_wrong_sha_is_rejected(self):
        fixture = self._fixture()
        self._bind(fixture)
        fixture["ledger"][2]["source_sha256"] = "0" * 64
        self._write(fixture)
        self.assertIn("does not match", self._errors(fixture))

    def test_bound_row_with_missing_symbol_is_rejected(self):
        fixture = self._fixture()
        self._bind(fixture)
        fixture["ledger"][2]["implementation_symbol"] = "NotInSource"
        fixture["catalog"][2]["implementation_symbol"] = "NotInSource"
        self._write(fixture)
        self.assertIn("not found in", self._errors(fixture))

    def test_bound_row_with_missing_source_is_rejected(self):
        fixture = self._fixture()
        self._bind(fixture)
        fixture["ledger"][2]["source_path"] = "src/does-not-exist.rs"
        self._write(fixture)
        self.assertIn("does not exist", self._errors(fixture))

    def test_bound_row_requires_catalog_symbol_to_match(self):
        fixture = self._fixture()
        self._bind(fixture)
        fixture["catalog"][2]["implementation_symbol"] = "UNBOUND"
        self._write(fixture)
        self.assertIn("still UNBOUND", self._errors(fixture))

    def test_bound_interface_may_then_claim_pass(self):
        fixture = self._fixture()
        self._bind(fixture)
        fixture["matrix"][0]["execution_status"] = "PASS"
        fixture["map"][2]["runtime"] = "PASS"
        fixture["catalog"][2]["status"] = "Implemented / PASS"
        self._write(fixture)
        report = self._report(fixture)
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["positive_design_claims"]["verification_matrix_status"], 1)

    def test_case_selection_semantics_must_mirror_bound_interface(self):
        fixture = self._fixture()
        self._bind(fixture)
        selection = {
            "selected_required_semantics": [
                {
                    "logical_interface_ref": "F15.EvidenceEvaluate",
                    "required_when_case_selected": True,
                    "actual_owner": "F15",
                    "actual_symbol": None,
                    "binding": "UNBOUND; existing equivalent operation acceptable "
                    "only with original assertion coverage",
                }
            ]
        }
        fixture["cases"] = [
            {"case_id": "CASE-001", "r710_selection": json.dumps(selection)}
        ]
        self._write(fixture)
        errors = self._errors(fixture)
        self.assertIn(
            "selected_required_semantics F15.EvidenceEvaluate actual_symbol",
            errors,
        )
        self.assertIn("does not mirror the BOUND interface", errors)

        selection["selected_required_semantics"][0]["actual_symbol"] = "EvidenceEvaluate"
        selection["selected_required_semantics"][0]["binding"] = "BOUND"
        fixture["cases"][0]["r710_selection"] = json.dumps(selection)
        self._write(fixture)
        report = self._report(fixture)
        self.assertTrue(report["ok"], report["errors"])

        selection["selected_required_semantics"][0]["binding"] = "UNBOUND"
        fixture["cases"][0]["r710_selection"] = json.dumps(selection)
        self._write(fixture)
        self.assertIn(
            "does not mirror the BOUND interface", self._errors(fixture)
        )

    # ---- BOUND rows need a pinned dependency manifest ---------------------
    def test_bound_row_without_dependency_manifest_is_rejected(self):
        fixture = self._fixture()
        self._bind(fixture)
        (fixture["root"] / TOOL_MODULE.DEPENDENCIES_REL).unlink()
        self.assertIn("dependency manifest is missing", self._errors(fixture))

        fixture = self._fixture()
        self._bind(fixture)
        self._write_dependencies(fixture, {})
        self.assertIn("has no dependency list", self._errors(fixture))

    def test_dependency_hash_mismatch_is_rejected(self):
        fixture = self._fixture()
        self._bind(fixture)
        path = fixture["root"] / TOOL_MODULE.DEPENDENCIES_REL
        data = json.loads(path.read_text(encoding="utf-8"))
        data["interfaces"]["R2-ICD-064"]["dependencies"][0]["sha256"] = "0" * 64
        path.write_text(json.dumps(data), encoding="utf-8")
        self.assertIn(
            "dependency manifest R2-ICD-064: sha256 does not match src/f15.rs",
            self._errors(fixture),
        )

    def test_dependency_file_must_exist(self):
        fixture = self._fixture()
        self._bind(fixture)
        self._add_dependency(fixture, "R2-ICD-064", "src/helper.rs")
        self.assertTrue(self._report(fixture)["ok"])
        (fixture["root"] / "src/helper.rs").unlink()
        self.assertIn(
            "dependency manifest R2-ICD-064: dependency file does not exist: src/helper.rs",
            self._errors(fixture),
        )

    def test_dependency_list_must_include_source_path(self):
        fixture = self._fixture()
        self._bind(fixture)
        digest = self._add_dependency(fixture, "R2-ICD-064", "src/helper.rs")
        self._write_dependencies(
            fixture,
            {
                "R2-ICD-064": {
                    "dependencies": [{"path": "src/helper.rs", "sha256": digest}]
                }
            },
        )
        self.assertIn(
            "does not include source_path src/f15.rs", self._errors(fixture)
        )

    def test_dependency_manifest_must_list_only_bound_interfaces(self):
        fixture = self._fixture()
        self._bind(fixture)
        data = json.loads(
            (fixture["root"] / TOOL_MODULE.DEPENDENCIES_REL).read_text(encoding="utf-8")
        )
        data["interfaces"]["R2-ICD-001"] = {
            "dependencies": [{"path": "src/f15.rs", "sha256": "0" * 64}]
        }
        (fixture["root"] / TOOL_MODULE.DEPENDENCIES_REL).write_text(
            json.dumps(data), encoding="utf-8"
        )
        self.assertIn("is not BOUND in the ledger", self._errors(fixture))

    # ---- BOUND evidence path tokens must exist ----------------------------
    def test_evidence_path_must_exist(self):
        fixture = self._fixture()
        self._bind(fixture)
        evidence_file = fixture["root"] / "docs/evidence/round13-evidence.md"
        evidence_file.parent.mkdir(parents=True, exist_ok=True)
        evidence_file.write_text("fixture evidence\n", encoding="utf-8")
        fixture["ledger"][2]["evidence"] = (
            "src/f15.rs; docs/evidence/round13-evidence.md; scope: synthetic test"
        )
        self._write(fixture)
        self.assertTrue(self._report(fixture)["ok"])
        evidence_file.unlink()
        self.assertIn(
            "evidence path does not exist: docs/evidence/round13-evidence.md",
            self._errors(fixture),
        )

    def test_bound_evidence_requires_a_repo_relative_path_token(self):
        fixture = self._fixture()
        self._bind(fixture)
        fixture["ledger"][2]["evidence"] = "scope: host test only"
        self._write(fixture)
        self.assertIn(
            "BOUND evidence names no repo-relative file path token",
            self._errors(fixture),
        )

    def test_evidence_path_must_not_escape_repo_root(self):
        fixture = self._fixture()
        self._bind(fixture)
        fixture["ledger"][2]["evidence"] = "src/f15.rs; ../outside.md"
        self._write(fixture)
        self.assertIn("evidence path escapes the repo root", self._errors(fixture))

    def test_evidence_scope_prose_and_external_paths_are_not_parsed(self):
        fixture = self._fixture()
        self._bind(fixture)
        fixture["ledger"][2]["evidence"] = (
            "src/f15.rs; scope: https://example.invalid/x.md and /etc/passwd; "
            "external C:\\tmp\\x.md"
        )
        self._write(fixture)
        report = self._report(fixture)
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(
            TOOL_MODULE.evidence_path_tokens(fixture["ledger"][2]["evidence"]),
            ["src/f15.rs"],
        )

    # ---- coverage / identity ---------------------------------------------
    def test_ledger_coverage_must_match_catalog(self):
        fixture = self._fixture()
        fixture["ledger"].pop()
        self._write(fixture)
        self.assertIn("missing interface_id R2-ICD-064", self._errors(fixture))

        fixture = self._fixture()
        fixture["ledger"].append(dict(fixture["ledger"][0], interface_id="R2-ICD-999"))
        self._write(fixture)
        self.assertIn("not in interface_catalog", self._errors(fixture))

        fixture = self._fixture()
        fixture["ledger"].append(dict(fixture["ledger"][0]))
        self._write(fixture)
        self.assertIn("duplicate interface_id", self._errors(fixture))

    def test_ledger_owner_and_candidate_must_match_catalog(self):
        fixture = self._fixture()
        fixture["ledger"][0]["owner"] = "F99"
        self._write(fixture)
        self.assertIn("owner", self._errors(fixture))

        fixture = self._fixture()
        fixture["ledger"][0]["candidate_interface"] = "F99.WrongName"
        self._write(fixture)
        self.assertIn("candidate_interface", self._errors(fixture))

    # ---- CLI ---------------------------------------------------------------
    def test_cli_exit_codes_and_json(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = TOOL_MODULE.main(["--repo-root", str(ROOT), "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out.getvalue())
        self.assertEqual(report["status"], "STATIC_BINDING_GUARD_PASS")
        self.assertEqual(report["runtime"], "NOT_RUN")
        self.assertIs(report["formal_verdict"], False)

        fixture = self._fixture()
        fixture["ledger"][0]["implementation_symbol"] = "HAL::CapabilityQuery"
        self._write(fixture)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = TOOL_MODULE.main(
                [
                    "--repo-root",
                    str(fixture["root"]),
                    "--design-dir",
                    str(fixture["design"]),
                    "--ledger",
                    str(fixture["ledger_path"]),
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("STATIC_BINDING_GUARD_FAIL", out.getvalue())
        self.assertIn("ERROR:", out.getvalue())


if __name__ == "__main__":
    unittest.main()
