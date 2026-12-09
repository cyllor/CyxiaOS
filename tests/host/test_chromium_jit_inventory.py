"""BA-02 candidate checks: v8.jit_write_inventory structure, bindings and anchors.

The real-artifact tests read ports/chromium/*.json directly (not load_contract)
because the upstream.lock.json source_inventory digest is rebound by WP-01 at
integration time; the inventory contract itself is validated here in full.
Byte-level checks against the real pinned sources run via the explicit
fetch-slice + jit-inventory commands (network), not in this offline suite.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import unittest

from tools import chromium_port as port

PORT = Path(port.__file__).resolve().parents[1] / "ports/chromium"


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


class RealJitInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = read_json(PORT / "source_inventory.json")
        cls.jit_raw = (PORT / "jit_write_inventory.json").read_bytes()
        cls.jit = json.loads(cls.jit_raw)
        cls.lock = read_json(PORT / "upstream.lock.json")
        cls.entries = {port.entry_key(e): e for e in cls.inventory["entries"]}

    def validate(self, jit):
        return port.validate_jit_inventory(
            jit, self.entries, v8_commit=self.lock["v8"]["commit"],
            chromium_commit=self.lock["chromium"]["commit"])

    def test_structure_and_commit_bindings(self):
        self.validate(self.jit)
        self.assertEqual(self.jit["status"], "CANDIDATE_NOT_FROZEN")
        self.assertEqual(self.jit["v8_commit"], self.lock["v8"]["commit"])
        self.assertEqual(self.jit["chromium_commit"], self.lock["chromium"]["commit"])
        binding = self.inventory["jit_write_inventory"]
        self.assertEqual(binding["path"], "jit_write_inventory.json")
        self.assertEqual(binding["sha256"], sha(self.jit_raw))

    def test_all_six_lifecycle_rows_covered_by_enabled_junctions(self):
        enabled = [j for j in self.jit["junctions"] if j["enabled_on_target"]]
        rows = {j["lifecycle_row"] for j in enabled}
        self.assertEqual(rows, set(port.JIT_LIFECYCLE_ROWS))
        self.assertGreaterEqual(len(enabled), 100)
        for junction in enabled:
            self.assertTrue(junction["native_obligation"])
            self.assertTrue(junction["behavior"])
            self.assertIn(junction["protocol_phase"], port.JIT_PROTOCOL_PHASES)

    def test_wasm_scope_decision_record_is_candidate_enabled(self):
        wasm = self.jit["features"]["wasm_scope"]
        self.assertEqual(wasm["decision"], "ENABLED")
        self.assertEqual(wasm["status"], "CANDIDATE_UNBOUND")
        self.assertTrue(wasm["rationale"])
        self.assertTrue(wasm["evidence"])
        self.assertTrue(wasm["consequences"])
        self.assertIn("if_disabled_later", wasm)

    def test_every_anchor_file_is_in_the_source_slice(self):
        items = (self.jit["junctions"] + self.jit["disabled_platform_branches"]
                 + self.jit["configuration_evidence"])
        for item in items:
            key = item["repository"] + "/" + item["path"]
            self.assertIn(key, self.entries, key)
            self.assertEqual(self.entries[key]["commit"], self.lock[item["repository"]]["commit"])
        self.assertLessEqual(len(self.entries), 256)
        self.assertLessEqual(sum(e["bytes"] for e in self.entries.values()), port.MAX_SLICE_BYTES)

    def test_legacy_jit_files_retained_and_state_upgraded(self):
        for path in ("src/common/code-memory-access-inl.h", "src/common/code-memory-access.h",
                     "src/wasm/wasm-code-manager.cc"):
            self.assertIn("v8/" + path, self.entries)
        self.assertTrue(self.inventory["jit_integration_state"].startswith("CANDIDATE_INVENTORY_COMPLETE"))
        self.assertIn("UNBOUND", self.inventory["jit_integration_state"])

    def test_disabled_write_protect_backends_are_recorded(self):
        disabled = self.jit["disabled_platform_branches"]
        self.assertGreaterEqual(len(disabled), 15)
        text = json.dumps(disabled)
        for token in ("V8_HAS_PKU_JIT_WRITE_PROTECT", "V8_HAS_PTHREAD_JIT_WRITE_PROTECT",
                      "V8_HAS_BECORE_JIT_WRITE_PROTECT", "USE_SIMULATOR"):
            self.assertIn(token, text)
        reasons = " ".join(d["disabled_reason"] for d in disabled)
        self.assertIn("arm64", reasons)

    def test_noop_write_scope_branch_is_the_effective_target_branch(self):
        by_id = {j["id"]: j for j in self.jit["junctions"]}
        for jid in ("JIT-W04", "JIT-W05", "JIT-W06"):
            junction = by_id[jid]
            self.assertTrue(junction["enabled_on_target"])
            self.assertFalse(junction["protection_effective"])
            self.assertEqual(junction["path"], "src/common/code-memory-access-inl.h")
            self.assertIsNotNone(junction["platform_branch"])
        self.assertEqual(by_id["JIT-W05"]["line"], 391)
        self.assertEqual(by_id["JIT-W06"]["line"], 394)

    def test_ids_are_unique_and_stable_for_wp08(self):
        ids = [j["id"] for j in self.jit["junctions"]]
        self.assertEqual(len(ids), len(set(ids)))
        interface = self.jit["wp08_interface"]
        self.assertEqual(interface["protocol_phase_enum"], list(port.JIT_PROTOCOL_PHASES))
        for field in interface["stable_fields"]:
            for junction in self.jit["junctions"]:
                self.assertIn(field, junction)

    def test_tampered_structures_are_rejected(self):
        def bad(mutate):
            jit = copy.deepcopy(self.jit)
            mutate(jit)
            with self.assertRaises(port.PortError):
                self.validate(jit)

        bad(lambda j: j["junctions"][0].update(lifecycle_row="unknown_row"))
        bad(lambda j: j["junctions"][0].update(protocol_phase="unknown_phase"))
        bad(lambda j: j["junctions"][1].update(id=j["junctions"][0]["id"]))
        bad(lambda j: j.update(v8_commit="d" * 40))
        bad(lambda j: j.update(status="FROZEN"))
        bad(lambda j: j["junctions"][0].update(path="src/not-inventoried.cc"))
        bad(lambda j: j["junctions"][0].update(line_sha256="xyz"))
        bad(lambda j: j["junctions"][0].update(enabled_on_target="yes"))
        bad(lambda j: j["features"]["wasm_scope"].update(decision="DISABLED", status="BOUND"))
        bad(lambda j: j["features"]["wasm_scope"].update(evidence=[]))
        bad(lambda j: j.update(junctions=[x for x in j["junctions"]
                                          if x["lifecycle_row"] != "cache_page_table_sync"]))

    def test_real_anchors_match_fetched_bytes_when_available(self):
        # Offline suite: only runs when a prepared/fetched slice is supplied via
        # CYXIA_JIT_SOURCE_ROOT (CI/recorded evidence step); otherwise skipped.
        root = os.environ.get("CYXIA_JIT_SOURCE_ROOT")
        if not root:
            self.skipTest("set CYXIA_JIT_SOURCE_ROOT to a fetched slice for byte-level checks")
        files = {}
        for item in (self.jit["junctions"] + self.jit["disabled_platform_branches"]
                     + self.jit["configuration_evidence"]):
            key = item["repository"] + "/" + item["path"]
            files[key] = (Path(root) / key).read_bytes()
        port.verify_jit_bytes(self.jit, files)


class SyntheticJitBytesTests(unittest.TestCase):
    def setUp(self):
        self.raw = b"// header\nvoid WriteCode() {}\n#if BACKEND_A\nvoid SetWritable() {}\n#else\nvoid SetWritable() {}\n#endif\n"
        self.files = {"v8/src/fake.cc": self.raw}
        self.lines = self.raw.split(b"\n")

    def anchor(self, line, symbol, branch=None):
        return {"repository": "v8", "path": "src/fake.cc", "symbol": symbol,
                "line": line, "line_sha256": sha(self.lines[line - 1]),
                "platform_branch": branch}

    def branch(self, line, condition):
        return {"condition": condition, "line": line,
                "line_sha256": sha(self.lines[line - 1])}

    def jit(self, junctions, disabled=(), evidence=()):
        return {"junctions": list(junctions),
                "disabled_platform_branches": list(disabled),
                "configuration_evidence": list(evidence)}

    def test_positive_anchors_and_branch(self):
        junction = self.anchor(2, "WriteCode")
        disabled = self.anchor(4, "SetWritable", self.branch(3, "#if BACKEND_A"))
        effective = self.anchor(6, "SetWritable", self.branch(5, "#else"))
        port.verify_jit_bytes(self.jit([junction], [disabled], [effective]), self.files)

    def test_line_content_drift_rejected(self):
        junction = self.anchor(2, "WriteCode")
        junction["line_sha256"] = "0" * 64
        with self.assertRaises(port.PortError):
            port.verify_jit_bytes(self.jit([junction]), self.files)

    def test_symbol_not_on_line_rejected(self):
        with self.assertRaises(port.PortError):
            port.verify_jit_bytes(self.jit([self.anchor(2, "Absent")]), self.files)

    def test_line_beyond_eof_rejected(self):
        junction = self.anchor(2, "WriteCode")
        junction["line"] = 9999
        with self.assertRaises(port.PortError):
            port.verify_jit_bytes(self.jit([junction]), self.files)

    def test_branch_text_mismatch_rejected(self):
        junction = self.anchor(6, "SetWritable", self.branch(5, "#else"))
        junction["platform_branch"]["condition"] = "#elif OTHER"
        with self.assertRaises(port.PortError):
            port.verify_jit_bytes(self.jit([junction]), self.files)

    def test_branch_line_drift_rejected(self):
        junction = self.anchor(6, "SetWritable", self.branch(5, "#else"))
        junction["platform_branch"]["line_sha256"] = "0" * 64
        with self.assertRaises(port.PortError):
            port.verify_jit_bytes(self.jit([junction]), self.files)

    def test_missing_file_rejected(self):
        with self.assertRaises(port.PortError):
            port.verify_jit_bytes(self.jit([self.anchor(2, "WriteCode")]), {})


if __name__ == "__main__":
    unittest.main()
