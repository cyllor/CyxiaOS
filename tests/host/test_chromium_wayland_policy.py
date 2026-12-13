"""The opt-in native IPC overlay must not change reusable X11 sources."""
import hashlib
import os
import shutil
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import chromium_wayland_policy as policy


def identity(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


class Policy(unittest.TestCase):
    def test_pinned_delta_uses_registered_roles_and_child_cache_reset(self):
        pins, raw = policy.load_policy()
        self.assertEqual(pins["post"], policy.receipt()["inputs"])
        self.assertEqual(len(pins["pre"]), 8)
        self.assertIn("mojo/public/cpp/bindings/direct_receiver.cc", pins["post"])
        self.assertIn(b"bool IsDirectReceiverSupported()", raw)
        self.assertIn(b"cyxia::EntryKind::kResourcePolicy", raw)
        self.assertIn(b"base::internal::InvalidateTidCache()", raw)
        self.assertIn(b"NamespaceSandbox::RefreshGlibcTidAfterNativeFork()", raw)

    def test_submission_order_survives_a_preempted_gc_worker(self):
        root = Path(__file__).resolve().parents[2]
        pins, raw = policy.load_policy()
        name = "cyxia/native_owner.cc"
        marker = f"diff --git a/{name} b/{name}\n".encode()
        delta = marker + raw.split(marker, 1)[1].split(b"diff --git ", 1)[0]
        local = {key: {name: pins[key][name]} for key in ("pre", "post")}
        with tempfile.TemporaryDirectory(prefix="cyx-owner-order-") as tmp:
            base = Path(tmp)
            shutil.copytree(root / "ports/chromium/native", base / "cyxia")
            binary = base / "order"
            patched = base / "patched"
            policy.stage(base, patched, local, delta)
            compiler = os.environ.get("CXX", "c++")
            subprocess.run([compiler, "-std=c++20", "-pthread", "-Wall", "-Wextra", "-Werror",
                            "-DCYXIAOS_OWNER_TEST_TRANSPORT=1", "-I", str(patched), "-I", str(base),
                            str(root / "tests/host/chromium_wayland_owner_order.cc"),
                            str(root / "ports/chromium/native/runtime_bridge.cc"), "-o", str(binary)],
                           check=True, timeout=90)
            subprocess.run([str(binary)], check=True, timeout=30)

    def test_failed_link_restores_inode_and_untouched_tar_hardlink(self):
        before, after = b"initial\n", b"native\n"
        change = (b"diff --git a/owner.cc b/owner.cc\n--- a/owner.cc\n+++ b/owner.cc\n"
                  b"@@ -1 +1 @@\n-initial\n+native\n")
        pins = {"pre": {"owner.cc": identity(before)}, "post": {"owner.cc": identity(after)},
                "patch": identity(change)}
        with tempfile.TemporaryDirectory() as tmp, patch.object(policy, "load_policy", return_value=(pins, change)):
            root = Path(tmp) / "src"
            root.mkdir()
            owner = root / "owner.cc"
            owner.write_bytes(before)
            alias = root / "alias.cc"
            alias.hardlink_to(owner)
            with self.assertRaisesRegex(ValueError, "failed link"):
                with policy.installed(root):
                    self.assertEqual(owner.read_bytes(), after)
                    self.assertEqual(alias.read_bytes(), before)
                    raise ValueError("failed link")
            self.assertTrue(owner.samefile(alias))
            self.assertEqual(owner.read_bytes(), before)
            self.assertEqual(list(root.parent.iterdir()), [root])
            owner.write_bytes(b"wrong\n")
            with self.assertRaisesRegex(policy.port.PortError, "byte mismatch"):
                with policy.installed(root):
                    self.fail("accepted an unpinned preimage")

    def test_resume_reuses_verified_bytes_but_evicts_previous_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, cache = Path(tmp) / "src", Path(tmp) / "cache"
            root.mkdir()
            f = root / "input.h"
            def remember(data):
                f.write_bytes(data)
                pins = {"post": {"input.h": identity(data)}}
                policy.cache_inputs(root, cache, pins)
                self.assertEqual((cache / "input.h").read_bytes(), data)
                self.assertEqual(f.stat().st_mtime_ns, (cache / "input.h").stat().st_mtime_ns)
            remember(b"A")
            first = f.stat().st_mtime_ns
            remember(b"A")
            self.assertEqual(f.stat().st_mtime_ns, first)
            remember(b"B")
            remember(b"A")
            (cache / "input.h").write_bytes(b"stale")
            remember(b"A")

    def test_new_user_edits_survive_a_concurrent_change(self):
        before, after = b"initial\n", b"native\n"
        change = (b"diff --git a/owner.cc b/owner.cc\n--- a/owner.cc\n+++ b/owner.cc\n"
                  b"@@ -1 +1 @@\n-initial\n+native\n")
        pins = {"pre": {"owner.cc": identity(before)}, "post": {"owner.cc": identity(after)},
                "patch": identity(change)}
        with tempfile.TemporaryDirectory() as tmp, patch.object(policy, "load_policy", return_value=(pins, change)):
            root = Path(tmp) / "src"
            root.mkdir()
            owner = root / "owner.cc"
            owner.write_bytes(before)
            with self.assertRaisesRegex(policy.port.PortError, "Concurrent edits"):
                with policy.installed(root):
                    owner.write_bytes(b"local work\n")
            self.assertEqual(owner.read_bytes(), b"local work\n")
            original, = root.parent.glob("policy-originals-*/owner.cc")
            self.assertEqual(original.read_bytes(), before)
