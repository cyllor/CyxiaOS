"""Behavior checks for the bounded Chromium/V8 source preparation producer."""
from __future__ import annotations

import hashlib
import base64
import io
import json
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from tools import chromium_port as port


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class ChromiumPortTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        # Resolve the real path: on macOS the system temp dir lives under the
        # symlinked /var, and the producer rightly refuses symlinked ancestors.
        self.root = Path(self.temporary.name).resolve()
        self.config = self.root / "ports"
        self.config.mkdir()
        self.sources = self.root / "inputs"
        self.sources.mkdir()
        self.chromium_commit = "a" * 40
        self.v8_commit = "b" * 40
        self.original = {
            "chromium/DEPS": b"vars = {'v8_revision': '" + self.v8_commit.encode() + b"'}\n",
            "v8/src/sandbox/sandbox.cc": b"bool RequireFull() { return false; }\n",
        }
        self.patched = b"bool RequireFull() { return true; }\n"
        entries = []
        for name, raw in self.original.items():
            repository, path = name.split("/", 1)
            target = self.sources / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            commit = self.chromium_commit if repository == "chromium" else self.v8_commit
            origin = "chromium/src" if repository == "chromium" else "v8/v8"
            entries.append({
                "repository": repository, "commit": commit, "path": path,
                "source_url": f"https://chromium.googlesource.com/{origin}/+/{commit}/{path}?format=TEXT",
                "mirror_url": f"https://github.com/{'chromium/chromium' if repository == 'chromium' else 'v8/v8'}/blob/{commit}/{path}",
                "git_blob_sha": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                "sha256": sha(raw), "bytes": len(raw),
            })
        self.inventory = {
            "schema_version": 1, "entries": entries,
            "postimages": [{"repository": "v8", "path": "src/sandbox/sandbox.cc",
                             "sha256": sha(self.patched), "bytes": len(self.patched)}],
        }
        patch = (b"diff --git a/src/sandbox/sandbox.cc b/src/sandbox/sandbox.cc\n"
                 b"--- a/src/sandbox/sandbox.cc\n+++ b/src/sandbox/sandbox.cc\n"
                 b"@@ -1 +1 @@\n-bool RequireFull() { return false; }\n"
                 b"+bool RequireFull() { return true; }\n")
        patch_path = self.config / "patches/v8/secure.patch"
        patch_path.parent.mkdir(parents=True)
        patch_path.write_bytes(patch)
        self.lock = {
            "schema_version": 1, "port_kind": "SOURCE_PORT", "status": "PROPOSED",
            "target": {"os": "linux", "cpu": "arm64", "native_runtime_state": "UNBOUND"},
            "chromium": {"version": "158.0.8127.107", "commit": self.chromium_commit,
                         "tree": "c" * 40, "deps_sha256": sha(self.original["chromium/DEPS"])},
            "v8": {"commit": self.v8_commit, "patches": [
                {"path": "patches/v8/secure.patch", "sha256": sha(patch), "strip": 1}]},
            "tools": {},
            "source_inventory": {"path": "source_inventory.json", "sha256": ""},
        }
        self.lock_path = self.config / "upstream.lock.json"
        self.write_contract()

    def write_contract(self):
        raw = (json.dumps(self.inventory, sort_keys=True) + "\n").encode()
        (self.config / "source_inventory.json").write_bytes(raw)
        self.lock["source_inventory"]["sha256"] = sha(raw)
        self.lock_path.write_text(json.dumps(self.lock))

    def contract(self):
        return port.load_contract(self.lock_path)

    def test_verifies_actual_source_bytes_without_build_claim(self):
        report = port.verify_slice(self.contract(), self.sources)
        self.assertEqual(report["status"], "SOURCE_SLICE_VERIFIED_NOT_BUILT")
        self.assertFalse(report["target_built"])
        self.assertFalse(report["guest_execution"])

    def test_canonical_gitiles_urls_are_supported(self):
        for entry in self.inventory["entries"]:
            entry["source_url"] = entry["source_url"].split("?", 1)[0]
        self.write_contract()
        self.assertEqual(port.verify_slice(self.contract(), self.sources)["file_count"], 2)

    def test_fetch_uses_fixed_gitiles_text_and_validates_bytes(self):
        original = self.original

        class Opener:
            def open(self, request, timeout):
                url = request.full_url
                self_test.assertTrue(url.endswith("?format=TEXT"))
                key = "chromium/DEPS" if "/chromium/src/" in url else "v8/src/sandbox/sandbox.cc"
                return io.BytesIO(base64.b64encode(original[key]))

        self_test = self
        output = self.root / "fetched"
        report = port.fetch_slice(self.contract(), output, opener=Opener())
        self.assertEqual(report["status"], "SOURCE_SLICE_FETCHED_NOT_BUILT")
        self.assertFalse(report["source_code_executed"])
        self.assertEqual(port.verify_slice(self.contract(), output / "source")["file_count"], 2)

    def test_throttled_gitiles_request_retries_only_the_pending_file(self):
        raw = [io.BytesIO(base64.b64encode(data)) for data in self.original.values()]
        client = Mock()
        client.open.side_effect = [raw[0], HTTPError('url', 429, 'busy', {'Retry-After': '20'}, None), raw[1]]
        output = self.root / 'throttled'
        with patch('time.sleep') as wait:
            report = port.fetch_slice(self.contract(), output, opener=client)
        wait.assert_called_once_with(20)
        urls = [entry.args[0].full_url for entry in client.open.call_args_list]
        self.assertEqual(urls, [*report['download_urls'], report['download_urls'][-1]])
        self.assertEqual(port.verify_slice(self.contract(), output / 'source')['file_count'], 2)

    def test_fetch_hash_failure_does_not_publish(self):
        class Opener:
            def open(self, request, timeout):
                return io.BytesIO(base64.b64encode(b"wrong bytes"))

        output = self.root / "bad-fetch"
        with self.assertRaises(port.PortError):
            port.fetch_slice(self.contract(), output, opener=Opener())
        self.assertFalse(output.exists())

    def test_explicit_github_mirror_is_bound_and_records_its_origin(self):
        original, seen = self.original, []

        class Opener:
            def open(self, request, timeout):
                seen.append(request.full_url)
                key = "chromium/DEPS" if "/chromium/chromium/" in request.full_url else "v8/src/sandbox/sandbox.cc"
                return io.BytesIO(original[key])

        output = self.root / "mirror-fetch"
        report = port.fetch_slice(self.contract(), output, opener=Opener(), source="github-mirror")
        self.assertEqual(report["source_origin"], "github-mirror")
        self.assertTrue(all(url.startswith("https://raw.githubusercontent.com/") for url in seen))
        self.assertEqual(port.verify_slice(self.contract(), output / "source")["file_count"], 2)

    def test_patch_cannot_address_undeclared_files(self):
        patch_path = self.config / "patches/v8/secure.patch"
        raw = patch_path.read_bytes().replace(b"src/sandbox/sandbox.cc", b"../escape")
        patch_path.write_bytes(raw)
        self.lock["v8"]["patches"][0]["sha256"] = sha(raw)
        self.write_contract()
        with self.assertRaises(port.PortError):
            self.contract()

    def test_wrong_commit_is_rejected(self):
        self.inventory["entries"][0]["commit"] = "d" * 40
        self.write_contract()
        with self.assertRaises(port.PortError):
            self.contract()

    def test_malformed_profile_reference_rejected_before_default_selection(self):
        for bad in (None, [], "profiles.json", {"path": "profiles.json", "sha256": "0" * 64,
                                             "default_build_plan_profile": 128}):
            with self.subTest(reference=bad):
                self.lock["sandbox_profiles"] = bad
                self.write_contract()
                with self.assertRaises(port.PortError):
                    self.contract()

    def test_inventory_digest_is_rechecked(self):
        (self.config / "source_inventory.json").write_text("{}")
        with self.assertRaises(port.PortError):
            self.contract()

    def test_changed_source_is_rejected(self):
        (self.sources / "v8/src/sandbox/sandbox.cc").write_bytes(b"modified\n")
        with self.assertRaises(port.PortError):
            port.verify_slice(self.contract(), self.sources)

    def test_git_blob_identity_is_checked(self):
        self.inventory["entries"][0]["git_blob_sha"] = "e" * 40
        self.write_contract()
        with self.assertRaises(port.PortError):
            port.verify_slice(self.contract(), self.sources)

    def test_path_traversal_is_rejected(self):
        self.inventory["entries"][0]["path"] = "../escape"
        self.write_contract()
        with self.assertRaises(port.PortError):
            self.contract()

    def test_symlink_source_is_rejected(self):
        source = self.sources / "v8/src/sandbox/sandbox.cc"
        external = self.root / "external.cc"
        source.replace(external)
        source.symlink_to(external)
        with self.assertRaises(port.PortError):
            port.verify_slice(self.contract(), self.sources)

    def test_extra_dirty_file_is_rejected(self):
        (self.sources / "unexpected.cc").write_text("extra")
        with self.assertRaises(port.PortError):
            port.verify_slice(self.contract(), self.sources)

    def test_deps_must_select_the_locked_v8_commit(self):
        raw = self.original["chromium/DEPS"].replace(self.v8_commit.encode(), b"d" * 40)
        (self.sources / "chromium/DEPS").write_bytes(raw)
        entry = next(x for x in self.inventory["entries"] if x["repository"] == "chromium")
        entry.update(sha256=sha(raw), bytes=len(raw),
                     git_blob_sha=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())
        self.lock["chromium"]["deps_sha256"] = sha(raw)
        self.write_contract()
        with self.assertRaises(port.PortError):
            port.verify_slice(self.contract(), self.sources)

    def test_duplicate_v8_revision_in_deps_is_rejected(self):
        raw = self.original["chromium/DEPS"] + b"other = {'v8_revision': '" + self.v8_commit.encode() + b"'}\n"
        (self.sources / "chromium/DEPS").write_bytes(raw)
        entry = next(x for x in self.inventory["entries"] if x["repository"] == "chromium")
        entry.update(sha256=sha(raw), bytes=len(raw),
                     git_blob_sha=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())
        self.lock["chromium"]["deps_sha256"] = sha(raw)
        self.write_contract()
        with self.assertRaises(port.PortError):
            port.verify_slice(self.contract(), self.sources)

    def test_output_ancestor_alias_cannot_mutate_input_closure(self):
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        before = sorted(path.relative_to(self.sources).as_posix() for path in self.sources.rglob("*"))
        with self.assertRaises(port.PortError):
            port.prepare_slice(self.contract(), self.sources, alias / "inputs/prepared")
        after = sorted(path.relative_to(self.sources).as_posix() for path in self.sources.rglob("*"))
        self.assertEqual(before, after)

    def test_prepare_applies_real_patch_and_publishes_correct_receipt(self):
        output = self.root / "prepared"
        report = port.prepare_slice(self.contract(), self.sources, output)
        self.assertEqual((output / "source/v8/src/sandbox/sandbox.cc").read_bytes(), self.patched)
        self.assertEqual((self.sources / "v8/src/sandbox/sandbox.cc").read_bytes(), self.original["v8/src/sandbox/sandbox.cc"])
        self.assertEqual(json.loads((output / "receipt.json").read_text()), report)
        self.assertEqual(report["status"], "SOURCE_SLICE_PREPARED_NOT_BUILT")
        self.assertFalse(report["full_chromium_checkout"])
        self.assertFalse(report["target_built"])
        self.assertFalse(report["guest_execution"])

    def test_prepare_inside_parent_git_worktree_still_applies_patch(self):
        subprocess.run(["git", "init", str(self.root)], check=True, capture_output=True)
        output = self.root / "artifacts/prepared"
        port.prepare_slice(self.contract(), self.sources, output)
        self.assertEqual((output / "source/v8/src/sandbox/sandbox.cc").read_bytes(), self.patched)

    def test_bad_postimage_never_publishes_success(self):
        self.inventory["postimages"][0]["sha256"] = "0" * 64
        self.write_contract()
        output = self.root / "failed"
        with self.assertRaises(port.PortError):
            port.prepare_slice(self.contract(), self.sources, output)
        self.assertFalse(output.exists())

    def test_patch_digest_is_rechecked(self):
        (self.config / "patches/v8/secure.patch").write_text("bad patch")
        with self.assertRaises(port.PortError):
            self.contract()

    def test_existing_output_is_preserved(self):
        output = self.root / "prepared"
        output.mkdir()
        (output / "marker").write_text("keep")
        with self.assertRaises(port.PortError):
            port.prepare_slice(self.contract(), self.sources, output)
        self.assertEqual((output / "marker").read_text(), "keep")

    def test_build_plan_retains_sandbox_and_reports_missing_runtime(self):
        plan = port.build_plan(self.contract(), chromium_src=self.root / "absent-src",
                               sysroot=self.root / "absent-sdk")
        self.assertFalse(plan["commands_executed"])
        self.assertFalse(plan["ready_to_build"])
        self.assertTrue(plan["missing_prerequisites"])
        self.assertIn("v8_enable_sandbox = true", plan["gn_args"])
        self.assertIn("v8_cyxiaos_require_secure_sandbox = true", plan["gn_args"])
        self.assertIn("target_cpu = \"arm64\"", plan["gn_args"])
        self.assertNotIn("--no-sandbox", str(plan["commands"]))
        self.assertEqual(plan["commands"][-1][-1], "content_shell")

    # ---- BA-02 candidate: JIT junction inventory integration ----

    ROWS = (
        ("JIT-A01", "allocation_and_codegen", "allocate"),
        ("JIT-W01", "code_write_scope", "write"),
        ("JIT-M01", "optimization_recompile_relocation_deopt", "modify"),
        ("JIT-S01", "wasm_enabled_paths", "patch"),
        ("JIT-C01", "cache_page_table_sync", "sync"),
        ("JIT-R01", "gc_and_code_retirement", "retire"),
    )

    def junction(self, jid, row, phase, *, repository="chromium", path="DEPS",
                 symbol="vars", line=1, raw=None, branch=None):
        if raw is None:
            raw = self.original[repository + "/" + path]
        return {
            "id": jid, "lifecycle_row": row, "protocol_phase": phase,
            "repository": repository, "path": path, "symbol": symbol, "line": line,
            "line_sha256": sha(raw.split(b"\n")[line - 1]),
            "enabled_on_target": True, "behavior": "test behavior",
            "native_obligation": "test obligation", "callers": [],
            "thread_context": "main thread", "permission_effect": "none",
            "cache_operation": "none", "retirement_responsibility": "none",
            "platform_branch": branch,
        }

    def default_junctions(self):
        return [self.junction(jid, row, phase) for jid, row, phase in self.ROWS]

    def make_jit(self, junctions):
        return {
            "schema_version": 1, "kind": "v8.jit_write_inventory",
            "status": "CANDIDATE_NOT_FROZEN",
            "v8_commit": self.v8_commit, "chromium_commit": self.chromium_commit,
            "junctions": junctions,
            "disabled_platform_branches": [], "configuration_evidence": [],
            "features": {"wasm_scope": {"decision": "ENABLED", "status": "CANDIDATE_UNBOUND",
                                          "rationale": "test rationale", "evidence": ["test evidence"]}},
        }

    def write_jit(self, jit):
        raw = (json.dumps(jit, sort_keys=True) + "\n").encode()
        (self.config / "jit_write_inventory.json").write_bytes(raw)
        self.inventory["jit_write_inventory"] = {"path": "jit_write_inventory.json", "sha256": sha(raw)}
        self.write_contract()

    def attach_jit(self, junctions=None):
        self.write_jit(self.make_jit(junctions if junctions is not None else self.default_junctions()))

    def test_jit_inventory_extends_verify_report(self):
        self.attach_jit()
        report = port.verify_slice(self.contract(), self.sources)
        self.assertEqual(report["status"], "SOURCE_SLICE_VERIFIED_NOT_BUILT")
        self.assertEqual(report["jit_junction_count"], 6)
        self.assertIn("jit_write_inventory_sha256", report)
        self.assertFalse(report["target_built"])

    def test_without_jit_inventory_reports_omit_jit_fields(self):
        report = port.verify_slice(self.contract(), self.sources)
        self.assertNotIn("jit_junction_count", report)
        self.assertNotIn("jit_write_inventory_sha256", report)

    def test_jit_line_drift_is_rejected(self):
        self.attach_jit()
        jit = self.make_jit(self.default_junctions())
        jit["junctions"][0]["line_sha256"] = "0" * 64
        self.write_jit(jit)
        with self.assertRaises(port.PortError):
            port.verify_slice(self.contract(), self.sources)

    def test_jit_line_out_of_range_is_rejected(self):
        junctions = self.default_junctions()
        junctions[0]["line"] = 999
        self.attach_jit(junctions)
        with self.assertRaises(port.PortError):
            port.verify_slice(self.contract(), self.sources)

    def test_jit_symbol_mismatch_is_rejected(self):
        junctions = self.default_junctions()
        junctions[0]["symbol"] = "NoSuchSymbol"
        self.attach_jit(junctions)
        with self.assertRaises(port.PortError):
            port.verify_slice(self.contract(), self.sources)

    def test_jit_branch_text_mismatch_is_rejected(self):
        junctions = self.default_junctions()
        line = self.original["chromium/DEPS"].split(b"\n")[0]
        junctions[0]["platform_branch"] = {"condition": "#if SOMETHING_ELSE", "line": 1,
                                           "line_sha256": sha(line)}
        self.attach_jit(junctions)
        with self.assertRaises(port.PortError):
            port.verify_slice(self.contract(), self.sources)

    def test_jit_branch_anchor_is_verified(self):
        junctions = self.default_junctions()
        line = self.original["chromium/DEPS"].split(b"\n")[0]
        junctions[0]["platform_branch"] = {"condition": line.decode(), "line": 1,
                                           "line_sha256": sha(line)}
        self.attach_jit(junctions)
        self.assertEqual(port.verify_slice(self.contract(), self.sources)["jit_junction_count"], 6)

    def test_jit_unknown_file_is_rejected_at_load(self):
        junctions = self.default_junctions()
        junctions[0].update(repository="v8", path="src/absent.cc", symbol="x",
                            line_sha256="0" * 64)
        self.attach_jit(junctions)
        with self.assertRaises(port.PortError):
            self.contract()

    def test_jit_missing_lifecycle_row_is_rejected(self):
        self.attach_jit(self.default_junctions()[:5])
        with self.assertRaises(port.PortError):
            self.contract()

    def test_jit_wrong_commit_is_rejected(self):
        jit = self.make_jit(self.default_junctions())
        jit["v8_commit"] = "d" * 40
        self.write_jit(jit)
        with self.assertRaises(port.PortError):
            self.contract()

    def test_jit_duplicate_id_is_rejected(self):
        junctions = self.default_junctions()
        junctions[1]["id"] = junctions[0]["id"]
        self.attach_jit(junctions)
        with self.assertRaises(port.PortError):
            self.contract()

    def test_jit_bad_wasm_scope_decision_is_rejected(self):
        jit = self.make_jit(self.default_junctions())
        jit["features"]["wasm_scope"]["decision"] = "MAYBE"
        self.write_jit(jit)
        with self.assertRaises(port.PortError):
            self.contract()

    def test_jit_missing_wasm_scope_is_rejected(self):
        jit = self.make_jit(self.default_junctions())
        del jit["features"]
        self.write_jit(jit)
        with self.assertRaises(port.PortError):
            self.contract()

    def test_jit_frozen_status_is_rejected(self):
        jit = self.make_jit(self.default_junctions())
        jit["status"] = "FROZEN"
        self.write_jit(jit)
        with self.assertRaises(port.PortError):
            self.contract()

    def test_jit_unbound_file_is_rejected(self):
        raw = (json.dumps(self.make_jit(self.default_junctions()), sort_keys=True) + "\n").encode()
        (self.config / "jit_write_inventory.json").write_bytes(raw)
        self.write_contract()
        with self.assertRaises(port.PortError):
            self.contract()

    def test_jit_digest_is_rechecked(self):
        self.attach_jit()
        self.inventory["jit_write_inventory"]["sha256"] = "0" * 64
        self.write_contract()
        with self.assertRaises(port.PortError):
            self.contract()

    def test_prepare_rejects_patch_that_rewrites_a_junction_line(self):
        junctions = self.default_junctions()
        junctions[0] = self.junction("JIT-A01", "allocation_and_codegen", "allocate",
                                     repository="v8", path="src/sandbox/sandbox.cc",
                                     symbol="RequireFull")
        self.attach_jit(junctions)
        output = self.root / "prepared-drift"
        with self.assertRaises(port.PortError):
            port.prepare_slice(self.contract(), self.sources, output)
        self.assertFalse(output.exists())

    def test_prepare_keeps_jit_on_unpatched_files(self):
        self.attach_jit()
        output = self.root / "prepared-jit"
        report = port.prepare_slice(self.contract(), self.sources, output)
        self.assertEqual(report["status"], "SOURCE_SLICE_PREPARED_NOT_BUILT")
        self.assertEqual(report["jit_junction_count"], 6)
        self.assertEqual(json.loads((output / "receipt.json").read_text()), report)

    def test_prepare_keeps_upstream_config_evidence_on_patched_files(self):
        jit = self.make_jit(self.default_junctions())
        line = self.original["v8/src/sandbox/sandbox.cc"].split(b"\n")[0]
        jit["configuration_evidence"] = [
            {"repository": "v8", "path": "src/sandbox/sandbox.cc", "symbol": "RequireFull",
             "line": 1, "line_sha256": sha(line), "configuration_note": "upstream default"}]
        self.write_jit(jit)
        output = self.root / "prepared-evidence"
        report = port.prepare_slice(self.contract(), self.sources, output)
        self.assertEqual(report["status"], "SOURCE_SLICE_PREPARED_NOT_BUILT")

    def test_fetch_validates_jit_anchors(self):
        self.attach_jit()
        original = self.original

        class Opener:
            def open(self, request, timeout):
                key = "chromium/DEPS" if "/chromium/src/" in request.full_url else "v8/src/sandbox/sandbox.cc"
                return io.BytesIO(base64.b64encode(original[key]))

        report = port.fetch_slice(self.contract(), self.root / "fetched-jit", opener=Opener())
        self.assertEqual(report["status"], "SOURCE_SLICE_FETCHED_NOT_BUILT")
        self.assertEqual(report["jit_junction_count"], 6)

    def test_jit_inventory_report_structure_and_source_modes(self):
        self.attach_jit()
        contract = self.contract()
        report = port.jit_inventory_report(contract)
        self.assertEqual(report["status"], "JIT_INVENTORY_STRUCTURE_VERIFIED")
        self.assertEqual(report["wasm_scope"], "ENABLED")
        self.assertEqual(report["wasm_scope_status"], "CANDIDATE_UNBOUND")
        self.assertEqual(len(report["lifecycle_rows_covered"]), 6)
        self.assertFalse(report["target_v8_built"])
        self.assertFalse(report["jit_runtime_execution"])
        self.assertFalse(report["physical_cache_evidence"])
        sourced = port.jit_inventory_report(contract, self.sources)
        self.assertEqual(sourced["status"], "JIT_INVENTORY_SOURCE_VERIFIED_NOT_BUILT")
        self.assertEqual(sourced["source_file_count"], 2)

    def test_jit_inventory_report_requires_bound_inventory(self):
        with self.assertRaises(port.PortError):
            port.jit_inventory_report(self.contract())


if __name__ == "__main__":
    unittest.main()
