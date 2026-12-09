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

from tools import chromium_port as port


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class ChromiumPortTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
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


if __name__ == "__main__":
    unittest.main()
