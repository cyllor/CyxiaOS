"""Build orchestration boundaries; no fixture is browser execution evidence."""
import argparse
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from tools import chromium_content_shell_ci as ci
from tools import chromium_debian_runtime as runtime


class ChromiumWorkflowTests(unittest.TestCase):
    def workflow(self, filename):
        path = ci.ROOT / ".github/workflows" / filename
        try:
            import yaml
        except ImportError:
            if not shutil.which("ruby"):
                self.skipTest("workflow parsing requires PyYAML or Ruby")
            return json.loads(subprocess.check_output([
                "ruby", "-ryaml", "-rjson", "-e", "puts YAML.load_file(ARGV[0]).to_json", str(path)
            ]))
        return yaml.safe_load(path.read_text())

    def test_full_build_requires_manual_request_and_owner_review(self):
        workflow = self.workflow("chromium-content-shell.yml")
        # YAML 1.1 parsers can decode 'on' as a boolean.
        events = workflow.get("on", workflow.get(True, workflow.get("true")))
        self.assertEqual(set(events), {"workflow_dispatch"})
        job = workflow["jobs"]["content-shell"]
        self.assertEqual(job["environment"], "chromium-full-build")
        self.assertEqual(job["if"], "github.ref == 'refs/heads/ci/resume-content-shell-3d694279-j10'")


class CompleteBuildTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.work = self.root / "work"
        self.output = self.root / "artifacts"
        self.build_output = self.work / "build/src" / ci.OUT
        self.build_output.mkdir(parents=True)
        self.binding = {"source": {"commit": "a" * 40}, "source_lock_sha256": "b" * 64}

    def checkpoint(self):
        target = self.build_output / "generated-tool"
        target.write_bytes(b"incremental fixture\n")
        target.chmod(0o755)
        os.utime(target, (1_600_000_000, 1_600_000_000))
        os.link(target, self.build_output / "hardlink")
        (self.build_output / "alias").symlink_to("generated-tool")
        (self.build_output / ".ninja_log").write_text("# ninja log v5\n")
        report = ci.save_checkpoint(self.work, self.output, self.binding)
        shutil.rmtree(self.build_output)
        return report

    def test_checkpoint_round_trip_preserves_incremental_files_times_and_aliases(self):
        report = self.checkpoint()
        ci.restore_checkpoint(self.output, self.work, self.binding)
        target = self.build_output / "generated-tool"
        self.assertEqual(target.read_bytes(), b"incremental fixture\n")
        self.assertTrue(target.stat().st_mode & 0o111)
        self.assertEqual(target.stat().st_mtime, 1_600_000_000)
        self.assertEqual(target.stat().st_ino, (self.build_output / "hardlink").stat().st_ino)
        self.assertEqual((self.build_output / "alias").readlink(), Path("generated-tool"))
        self.assertTrue((self.build_output / ".ninja_log").is_file())
        self.assertFalse(report["guest_execution"])
        self.assertFalse(report["runtime_authorized"])

    def test_changed_checkpoint_bytes_are_rejected_before_any_output_is_published(self):
        self.checkpoint()
        archive = self.output / "incremental.tar.gz"
        archive.write_bytes(archive.read_bytes() + b"changed")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            ci.restore_checkpoint(self.output, self.work, self.binding)
        self.assertFalse(self.build_output.exists())

    def test_receipt_covers_closed_gzip_without_reopening_the_archive(self):
        original_open = Path.open

        def no_readback(path, mode="r", *args, **kwargs):
            if path.parent == self.output and path.name.startswith("incremental.tar.gz"):
                self.assertNotIn("r", mode, "saving must not reread the compressed archive")
            return original_open(path, mode, *args, **kwargs)

        with patch.object(Path, "open", no_readback):
            receipt = self.checkpoint()
        raw = (self.output / "incremental.tar.gz").read_bytes()
        self.assertEqual(receipt["archive"], {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})

    def test_checkpoint_cannot_cross_source_or_port_identity(self):
        self.checkpoint()
        with self.assertRaisesRegex(ValueError, "different inputs"):
            ci.restore_checkpoint(self.output, self.work, {**self.binding, "source_lock_sha256": "c" * 64})
        self.assertFalse(self.build_output.exists())

    def test_wayland_checkpoint_binds_backend_and_policy_and_rejects_x11(self):
        prepared = {"source_lock_sha256": "b" * 64, "source": {"kind": "fixture"}, "port": {}}
        (self.work / "build/source-receipt.json").write_text(json.dumps(prepared))
        native = ci.checkpoint_binding(self.work, self.binding["source"], wayland=True)
        legacy = ci.checkpoint_binding(self.work, self.binding["source"])
        self.assertEqual(native["output_directory"], ci.build.WAYLAND_OUT)
        self.assertEqual(native["backend"], "wayland")
        self.assertEqual(native["resource_policy"], ci.build.policy.receipt())
        self.assertEqual(legacy["output_directory"], ci.OUT)
        self.assertNotIn("resource_policy", legacy)
        self.binding = native
        self.build_output = self.work / "build/src" / ci.build.WAYLAND_OUT
        self.build_output.mkdir(parents=True)
        self.checkpoint()
        for incompatible in (legacy, {**native, "resource_policy": {}}):
            with self.subTest(binding=incompatible), self.assertRaisesRegex(ValueError, "different inputs"):
                ci.restore_checkpoint(self.output, self.work, incompatible)
        self.assertFalse(self.build_output.exists())
        ci.restore_checkpoint(self.output, self.work, native)
        self.assertEqual((self.build_output / "generated-tool").read_bytes(), b"incremental fixture\n")

    def test_wayland_evidence_and_binary_never_fall_back_to_x11_output(self):
        records = self.work / "build/wayland"
        records.mkdir()
        (records / "build-receipt.json").write_text('{"backend":"wayland"}')
        (records / "ninja.log").write_text("Wayland build output\n")
        (self.work / "build/gn-sysroots.log").write_text("Verified target sysroots\n")
        (self.work / "build/build-receipt.json").write_text('{"backend":"x11"}')
        native_out = self.work / "build/src" / ci.build.WAYLAND_OUT
        native_out.mkdir(parents=True)
        for name in ("content_shell", "content_shell.runtime_deps", "args.gn"):
            (native_out / name).write_bytes(("Wayland " + name).encode())
            (self.build_output / name).write_bytes(("X11 " + name).encode())
        report = {"backend": "wayland", "target_built": True,
                  "binary": ci.identity(native_out / "content_shell"),
                  "runtime_deps": ci.identity(native_out / "content_shell.runtime_deps")}
        ci.collect(self.work, self.output, report)
        self.assertEqual((self.output / "target/content_shell").read_bytes(), b"Wayland content_shell")
        self.assertEqual((self.output / "evidence/build/wayland/ninja.log").read_text(), "Wayland build output\n")
        self.assertEqual((self.output / "evidence/build/gn-sysroots.log").read_text(), "Verified target sysroots\n")
        self.assertFalse((self.output / "evidence/build/build-receipt.json").exists())
        (native_out / "content_shell").unlink()
        with self.assertRaisesRegex(ValueError, "Missing recorded target output"):
            ci.collect(self.work, self.root / "missing", report)

    def wayland_run_fixture(self, receipt_changes=None):
        prepared = {"source_lock_sha256": "b" * 64, "source": {"kind": "fixture"}, "port": {}}
        (self.work / "build/source-receipt.json").write_text(json.dumps(prepared))
        (self.work / "sdk").mkdir()
        (self.work / "runtime/rootfs").mkdir(parents=True)
        (self.work / "package").mkdir()
        native_out = self.work / "build/src" / ci.build.WAYLAND_OUT
        records = self.work / "build/wayland"
        args = argparse.Namespace(work=self.work, output=self.output, expected_commit="a" * 40,
                                  checkpoint=None, jobs=10, build_seconds=30, wayland=True)
        usage = shutil.disk_usage(self.root)._replace(free=ci.MIN_FREE_BYTES)

        def compiled(argv, log, limit):
            self.assertIn("--wayland", argv)
            self.assertEqual(argv[argv.index("--out-dir") + 1], ci.build.WAYLAND_OUT)
            native_out.mkdir(parents=True)
            records.mkdir()
            for name in ("content_shell", "content_shell.runtime_deps", "args.gn"):
                (native_out / name).write_bytes(("fixture " + name).encode())
            built = {"status": "CONTENT_SHELL_BUILT", "target_built": True,
                     "runtime_authorized": False, "guest_execution": False,
                     "binary": ci.identity(native_out / "content_shell"),
                     "runtime_deps": ci.identity(native_out / "content_shell.runtime_deps"),
                     "gn_args": {"ozone_platform": "wayland", "ozone_platform_headless": False},
                     "ozone_wayland": {"target": "//ui/ozone/platform/wayland:wayland"},
                     "resource_policy": ci.build.policy.receipt()}
            built.update(receipt_changes or {})
            ci.write_json(records / "build-receipt.json", built)
            return {"argv": argv, "returncode": 0, "timed_out": False, "process_group_stopped": True}

        with patch.object(ci, "source_identity", return_value=self.binding["source"]), \
             patch.object(ci.shutil, "disk_usage", return_value=usage), \
             patch.object(ci.port, "load_contract", return_value=argparse.Namespace(lock_sha256="b" * 64)), \
             patch.object(ci.sdk, "verify_sdk"), patch.object(ci.build, "build") as prepare, \
             patch.object(ci, "stabilize_input_times", return_value={"source_commit": "a" * 40}) as stabilize, \
             patch.object(ci, "ninja_tool", return_value=Path(sys.executable)), \
             patch.object(ci.host, "fetch"), patch.object(ci, "invoke_build", side_effect=compiled), \
             patch.object(ci.runtime, "verify_runtime"), \
             patch.object(ci.package, "package", return_value={"closure_sha256": "c" * 64}) as package, \
             patch.object(ci.package, "verify_package", return_value={"verified": True}):
            report = ci.run(args)
        stabilize.assert_called_once_with(self.work, self.binding["source"], wayland=True)
        return report, prepare, package

    def test_wayland_run_uses_selected_target_receipt_and_runtime_entry(self):
        report, prepare, package = self.wayland_run_fixture()
        self.assertEqual(report["status"], "CONTENT_SHELL_PACKAGED_NOT_RUN", report.get("error"))
        self.assertEqual(report["backend"], "wayland")
        self.assertEqual(report["target"], "content_shell")
        self.assertEqual(report["source_classification"], "SOURCE_PORT")
        self.assertFalse(report["guest_execution"] or report["runtime_authorized"] or report["production_acceptance"])
        self.assertEqual(prepare.call_args.kwargs["out_dir"], ci.build.WAYLAND_OUT)
        self.assertEqual(package.call_args.args[3], "/app/" + ci.build.WAYLAND_OUT + "/content_shell")
        self.assertEqual(package.call_args.kwargs["runtime_deps"],
                         self.work / "build/src" / ci.build.WAYLAND_OUT / "content_shell.runtime_deps")

    def test_wayland_run_rejects_unbound_policy_before_package(self):
        report, _, package = self.wayland_run_fixture({"resource_policy": {}})
        self.assertEqual(report["status"], "FAIL")
        self.assertIn("bound native Wayland target", report["error"])
        self.assertFalse(report["target_built"] or report["guest_execution"] or report["runtime_authorized"])
        package.assert_not_called()

    def test_checkpoint_does_not_replace_an_existing_build_output(self):
        self.checkpoint()
        self.build_output.mkdir()
        marker = self.build_output / "keep"
        marker.write_text("owned input")
        with self.assertRaisesRegex(ValueError, "already exists"):
            ci.restore_checkpoint(self.output, self.work, self.binding)
        self.assertEqual(marker.read_text(), "owned input")

    def test_archive_inventory_mismatch_is_rejected_before_publication(self):
        self.checkpoint()
        receipt = self.output / "checkpoint.json"
        record = json.loads(receipt.read_text())
        record["file_count"] += 1
        receipt.write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, "inventory differs"):
            ci.restore_checkpoint(self.output, self.work, self.binding)
        self.assertFalse(self.build_output.exists())

    def test_checkpoint_rejects_an_unregistered_top_level_directory(self):
        self.checkpoint()
        archive = self.output / "incremental.tar.gz"
        with tarfile.open(archive, "w:gz") as stream:
            item = tarfile.TarInfo("other-build-directory")
            item.type = tarfile.DIRTYPE
            stream.addfile(item)
        receipt = self.output / "checkpoint.json"
        record = json.loads(receipt.read_text())
        record.update(archive=ci.identity(archive), expanded_bytes=0, file_count=1)
        receipt.write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, "Unexpected incremental archive path"):
            ci.restore_checkpoint(self.output, self.work, self.binding)
        self.assertFalse(self.build_output.exists())

    def test_low_disk_fails_before_network_or_target_build_and_retains_summary(self):
        args = argparse.Namespace(work=self.work, output=self.output, expected_commit="a" * 40,
                                  checkpoint=None, jobs=2, build_seconds=30)
        usage = shutil.disk_usage(self.root)._replace(free=ci.MIN_FREE_BYTES - 1)
        with patch.object(ci, "source_identity", return_value=self.binding["source"]), \
             patch.object(ci.shutil, "disk_usage", return_value=usage), \
             patch.object(ci.sdk, "fetch") as fetch, patch.object(ci, "invoke_build") as invoke:
            report = ci.run(args)
        fetch.assert_not_called()
        invoke.assert_not_called()
        self.assertEqual(report["stage"], "capacity")
        self.assertEqual(report["status"], "FAIL")
        self.assertFalse(report["target_built"])
        self.assertFalse(report["guest_execution"])
        self.assertFalse(report["runtime_authorized"])
        self.assertEqual(json.loads((self.output / "summary.json").read_text()), report)

    def test_real_host_command_exit_and_time_budget_remain_separate_from_target_claims(self):
        log = self.root / "command.log"
        passed = ci.invoke_build([sys.executable, "-c", "print('host fixture only')"], log, 10)
        self.assertEqual(passed["returncode"], 0)
        self.assertFalse(passed["timed_out"])
        self.assertTrue(passed["process_group_stopped"])
        stopped = ci.invoke_build([sys.executable, "-c", "import time; time.sleep(60)"], log, 0.1)
        self.assertTrue(stopped["timed_out"])
        self.assertNotEqual(stopped["returncode"], 0)

    def test_cached_tool_with_changed_bytes_is_rejected_without_downloading(self):
        tools = self.root / "tools"
        tools.mkdir()
        (tools / "ninja").write_bytes(b"changed tool")
        with patch.object(ci, "build_opener") as download:
            with self.assertRaisesRegex(ValueError, "differs from the pinned binary"):
                ci.ninja_tool(tools)
        download.assert_not_called()

    def test_darwin_denied_group_probe_does_not_authorize_a_checkpoint(self):
        # A dying orphan can briefly cause EPERM between SIGKILL and ESRCH.
        with patch.object(ci.sys, "platform", "darwin"), \
             patch.object(ci.os, "killpg", side_effect=[PermissionError(), ProcessLookupError()]):
            self.assertTrue(ci.live_process_group(123))
            self.assertFalse(ci.live_process_group(123))

    def test_timeout_stops_a_descendant_that_outlives_its_leader(self):
        marker = self.root / "descendant-pid"
        child = ("import os,signal,time; from pathlib import Path; "
                 "signal.signal(signal.SIGINT, signal.SIG_IGN); "
                 "Path(" + repr(str(marker)) + ").write_text(str(os.getpid())); time.sleep(60)")
        leader = ("import signal,subprocess,sys,time; "
                  "signal.signal(signal.SIGINT, lambda *_: sys.exit(0)); "
                  "subprocess.Popen([sys.executable, '-c', " + repr(child) + "]); time.sleep(60)")
        try:
            result = ci.invoke_build([sys.executable, "-c", leader], self.root / "leader.log", 2)
            self.assertTrue(result["timed_out"])
            self.assertTrue(marker.is_file(), "descendant fixture did not reach its ready point")
            child_pid = int(marker.read_text())
            if sys.platform == "darwin":
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)
            else:
                stat_path = Path("/proc") / str(child_pid) / "stat"
                state = stat_path.read_text().rsplit(")", 1)[1].split()[0] if stat_path.exists() else "X"
                self.assertIn(state, ("Z", "X", "x"), "live descendant remains after the build returned")
        finally:
            if marker.is_file():
                try:
                    os.kill(int(marker.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_compressed_limit_failure_removes_partial_output(self):
        (self.build_output / "incompressible").write_bytes(
            b"".join(hashlib.sha256(str(i).encode()).digest() for i in range(128)))
        with patch.object(ci, "MAX_CHECKPOINT_ARCHIVE_BYTES", 64):
            with self.assertRaisesRegex(ValueError, "byte bound|compressed checkpoint"):
                ci.save_checkpoint(self.work, self.output, self.binding)
        self.assertFalse((self.output / "incremental.tar.gz.part").exists())
        self.assertFalse((self.output / "incremental.tar.gz").exists())
        self.assertFalse((self.output / "checkpoint.json").exists())

    def test_bounded_writer_does_not_write_a_chunk_past_its_limit(self):
        output = io.BytesIO()
        writer = ci.BoundedWriter(output, 3)
        self.assertEqual(writer.write(b"abc"), 3)
        with self.assertRaisesRegex(ValueError, "byte bound"):
            writer.write(b"d")
        self.assertEqual(output.getvalue(), b"abc")
        self.assertEqual(writer.tell(), 3)
        self.assertEqual(writer.identity(), {"bytes": 3, "sha256": hashlib.sha256(b"abc").hexdigest()})

    def test_compressed_short_write_rejects_the_archive(self):
        class ShortWriter(io.BytesIO):
            def write(self, data):
                return super().write(data[:-1])

        writer = ci.BoundedWriter(ShortWriter(), 10)
        with self.assertRaisesRegex(ValueError, "Short write"):
            writer.write(b"abc")

    def test_unconfirmed_process_cleanup_blocks_checkpoint_and_keeps_failure(self):
        prepared = {"source_lock_sha256": "b" * 64, "source": {"kind": "fixture"}, "port": {}}
        (self.work / "build/source-receipt.json").write_text(json.dumps(prepared))
        (self.work / "sdk").mkdir()
        args = argparse.Namespace(work=self.work, output=self.output, expected_commit="a" * 40,
                                  checkpoint=None, jobs=2, build_seconds=30)
        usage = shutil.disk_usage(self.root)._replace(free=ci.MIN_FREE_BYTES)
        with patch.object(ci, "source_identity", return_value=self.binding["source"]), \
             patch.object(ci.shutil, "disk_usage", return_value=usage), \
             patch.object(ci.port, "load_contract", return_value=argparse.Namespace(lock_sha256="b" * 64)), \
             patch.object(ci.sdk, "verify_sdk"), patch.object(ci.build, "build"), \
             patch.object(ci, "stabilize_input_times", return_value={"source_commit": "a" * 40}), \
             patch.object(ci, "ninja_tool", return_value=Path(sys.executable)), \
             patch.object(ci.host, "fetch"), \
             patch.object(ci, "invoke_build", side_effect=ValueError("Build process group did not stop")), \
             patch.object(ci, "save_checkpoint") as checkpoint:
            report = ci.run(args)
        checkpoint.assert_not_called()
        self.assertEqual(report["error"], "Build process group did not stop")
        self.assertEqual(report["checkpoint_blocked"], "Build process group quiescence was not established")
        self.assertEqual(report["status"], "FAIL")
        self.assertFalse(report["target_built"])

    def test_checkpoint_requires_matching_server_run_source_and_workflow(self):
        record = {"id": 123, "head_sha": "a" * 40, "path": ".github/workflows/chromium-content-shell.yml"}
        ci.require_checkpoint_run(record, "123", "a" * 40)
        for field, changed in (("id", 124), ("head_sha", "b" * 40),
                               ("path", ".github/workflows/another-build.yml")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "run provenance differs"):
                ci.require_checkpoint_run({**record, field: changed}, "123", "a" * 40)


class DesktopRuntimeBoundsTests(unittest.TestCase):
    def test_base_package_limit_is_unchanged_and_desktop_limit_is_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            index = Path(tmp).resolve() / "Packages.xz"
            rows = [{"Package": "fixture-" + str(i)} for i in range(65)]
            index.write_bytes(lzma.compress("\n\n".join("Package: " + row["Package"] for row in rows).encode()))
            lock = {"packages": rows, "package_index": {
                "bytes": index.stat().st_size, "sha256": hashlib.sha256(index.read_bytes()).hexdigest()}}
            with self.assertRaisesRegex(ValueError, "Invalid package set"):
                runtime.validate_index(index, lock)
            self.assertEqual(len(runtime.validate_index(index, lock, max_packages=256)), 65)
            with self.assertRaisesRegex(ValueError, "Invalid package set"):
                runtime.validate_index(index, lock, max_packages=257)

    def test_desktop_lock_reuses_the_frozen_base_signature_and_index(self):
        base = json.loads(runtime.DEFAULT_LOCK.read_text())
        desktop = json.loads(ci.RUNTIME_LOCK.read_text())
        for name in ("inrelease", "keyrings", "package_index", "architecture", "origin"):
            self.assertEqual(base[name], desktop[name])
        by_name = {row["Package"]: row for row in desktop["packages"]}
        self.assertLessEqual(len(by_name), 256)
        for row in base["packages"]:
            self.assertEqual(by_name[row["Package"]], row)
        self.assertNotIn("chromium", by_name)
        self.assertNotIn("chromium-shell", by_name)
        self.assertEqual(desktop["runtime_approval"], "UNBOUND")
        self.assertEqual(desktop["native_execution"], "NOT_RUN")


if __name__ == "__main__":
    unittest.main()
