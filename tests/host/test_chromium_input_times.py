"""Exact-source input times across cold runners; fixtures never authorize execution."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import chromium_content_shell_ci as ci


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class InputTimes(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.source = {"commit": "a" * 40}
        self.epoch = 1_700_000_000
        self.stamp = self.epoch * 1_000_000_000
        self.owner = "cyxia/owner.cc"
        self.before, self.after = b"initial\n", b"native\n"
        self.change = (b"diff --git a/cyxia/owner.cc b/cyxia/owner.cc\n"
                       b"--- a/cyxia/owner.cc\n+++ b/cyxia/owner.cc\n"
                       b"@@ -1 +1 @@\n-initial\n+native\n")
        self.pins = {"pre": {self.owner: identity(self.before)},
                     "post": {self.owner: identity(self.after)}, "patch": identity(self.change)}
        self.sdk_receipts = {}

    def prepared(self, name, fresh_ns):
        work = self.root / name
        files = {"sdk/clang/bin/clang": b"compiler fixture\n",
                 "sdk/sysroot/usr/include/stdio.h": b"header fixture\n",
                 "build/src/cyxia/overlay.h": b"overlay fixture\n",
                 "build/src/" + self.owner: self.before,
                 "build/src/" + ci.build.WAYLAND_OUT + "/object.o": b"object fixture\n",
                 "build/src/" + ci.build.WAYLAND_OUT + "/.ninja_deps": b"deps fixture\n"}
        for name, raw in files.items():
            path = work / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            os.utime(path, ns=(fresh_ns, fresh_ns))
        (work / "sdk/clang/bin/cc").symlink_to("clang")
        self.sdk_receipts[work / "sdk"] = {
            "trees": {name: ci.sdk.tree_identity(work / "sdk" / name) for name in ("clang", "sysroot")}}
        ci.write_json(work / "build/source-receipt.json", {
            "port": {"overlays": [
                {"path": "cyxia/overlay.h", "sha256": identity(files["build/src/cyxia/overlay.h"])["sha256"]},
                {"path": self.owner, "sha256": identity(self.before)["sha256"]}]}})
        return work, files

    def test_two_cold_preparations_preserve_verified_bytes_and_identical_input_times(self):
        snapshots = []
        with patch.object(ci.build, "git", return_value=str(self.epoch)), \
             patch.object(ci.sdk, "verify_sdk", side_effect=lambda root: self.sdk_receipts[root]), \
             patch.object(ci.build.policy, "load_policy", return_value=(self.pins, self.change)):
            for index in range(2):
                fresh_ns = self.stamp + 10_000_000_000 + index * 1_000_000_000 + 123
                work, files = self.prepared("runner-" + str(index), fresh_ns)
                report = ci.stabilize_input_times(work, self.source, wayland=True)
                cache = work / "build/wayland/native-policy"
                self.assertEqual((cache / self.owner).read_bytes(), self.after)
                self.assertEqual((cache / self.owner).stat().st_mtime_ns, self.stamp)
                # Exercise the real policy installation path: cached time must
                # reach the actual compiler input, then restore the base source.
                with ci.build.policy.installed(work / "build/src", cache):
                    self.assertEqual((work / "build/src" / self.owner).read_bytes(), self.after)
                    self.assertEqual((work / "build/src" / self.owner).stat().st_mtime_ns, self.stamp)
                self.assertEqual(ci.stabilize_input_times(work, self.source, wayland=True), report)
                snapshot = {}
                for name, raw in files.items():
                    path = work / name
                    self.assertEqual(path.read_bytes(), raw)
                    if "/out/" in name:
                        self.assertEqual(path.stat().st_mtime_ns, fresh_ns)
                    else:
                        self.assertEqual(path.stat().st_mtime_ns, self.stamp)
                        snapshot[name] = (raw, path.stat().st_mtime_ns)
                self.assertEqual(report["source_commit"], self.source["commit"])
                self.assertEqual(report["sdk_files"], 2)
                self.assertEqual(report["port_overlays"], 2)
                self.assertEqual(report["wayland_policy_files"], 1)
                snapshots.append(snapshot)
        self.assertEqual(snapshots[0], snapshots[1])

    def test_changed_overlay_or_policy_cache_is_rejected_without_retiming_changed_bytes(self):
        with patch.object(ci.build, "git", return_value=str(self.epoch)), \
             patch.object(ci.sdk, "verify_sdk", side_effect=lambda root: self.sdk_receipts[root]), \
             patch.object(ci.build.policy, "load_policy", return_value=(self.pins, self.change)):
            for changed in ("build/src/cyxia/overlay.h", "build/wayland/native-policy/" + self.owner):
                with self.subTest(changed=changed):
                    work, _ = self.prepared("changed-" + str(len(self.sdk_receipts)), self.stamp + 123)
                    ci.stabilize_input_times(work, self.source, wayland=True)
                    path = work / changed
                    path.write_bytes(b"modified fixture\n")
                    changed_ns = self.stamp + 5_000_000_321
                    os.utime(path, ns=(changed_ns, changed_ns))
                    with self.assertRaisesRegex(ValueError, "Input bytes changed"):
                        ci.stabilize_input_times(work, self.source, wayland=True)
                    self.assertEqual(path.read_bytes(), b"modified fixture\n")
                    self.assertEqual(path.stat().st_mtime_ns, changed_ns)
