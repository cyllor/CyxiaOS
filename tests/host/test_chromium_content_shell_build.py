"""Full-source builder orchestration. Fixtures never execute a guest binary."""

import contextlib
import io
import json
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from tests.host.test_chromium_runtime_package import with_rpath
from tests.host.test_chromium_sdk import image
from tools import chromium_content_shell_build as build
from tools import chromium_port as port


class ContentShellBuildTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.contract = port.load_contract()
        self.output = self.root / "work"
        self.archive = self.root / "source.tar.xz"
        self.deps = b"source-archive-fixture\n"
        version = b"MAJOR=158\nMINOR=0\nBUILD=8127\nPATCH=107\n"
        with tarfile.open(self.archive, "w:xz") as package:
            for name, raw in (("DEPS", self.deps), ("chrome/VERSION", version)):
                info = tarfile.TarInfo("chromium-158.0.8127.107/" + name)
                info.size = len(raw)
                package.addfile(info, io.BytesIO(raw))
        self.pin = {**build.SOURCE_RELEASE, "bytes": self.archive.stat().st_size,
                    "sha256": port.sha256(self.archive.read_bytes())}
        self.contract.lock["chromium"]["deps_sha256"] = port.sha256(self.deps)
        self.args = dict(source=None, archive=self.archive, target_sdk=self.root, output=self.output,
                         gn="gn", ninja="ninja", out_dir="out/CyxiaOSArm64",
                         sandbox_profile="cyxiaos-arm64-small-va")
        self.patches = contextlib.ExitStack()
        self.addCleanup(self.patches.close)
        self.patches.enter_context(patch.object(build, "SOURCE_RELEASE", self.pin))

    def test_release_hash_is_required_before_extraction(self):
        self.archive.write_bytes(b"x" + self.archive.read_bytes()[1:])
        with self.assertRaisesRegex(port.PortError, "SHA-256"):
            build.extract_release(self.contract, self.archive, self.output)
        self.assertFalse(self.output.exists())

    def test_source_release_preparation_needs_no_git_or_compiler(self):
        with patch.object(build, "apply_port", return_value={"fixture": True}), patch.object(build, "checked_git") as git:
            report = build.build(self.contract, **self.args, prepare_only=True)
        git.assert_not_called()
        self.assertEqual(report["status"], "FULL_SOURCE_PREPARED")
        self.assertTrue(report["full_source_materialized"])
        self.assertFalse(report["full_chromium_checkout"])
        self.assertFalse(report["target_built"])
        self.assertFalse((self.output / "src/.git").exists())

    def test_exact_deps_is_checked_after_authenticated_extraction(self):
        self.contract.lock["chromium"]["deps_sha256"] = "0" * 64
        with self.assertRaisesRegex(port.PortError, "DEPS differs"):
            build.build(self.contract, **self.args, prepare_only=True)
        report = json.loads((self.output / "build-receipt.json").read_text())
        self.assertFalse(report["target_built"])
        self.assertEqual(report["stage"], "sources")

    def test_tool_with_matching_name_and_different_bytes_is_rejected(self):
        tool = self.root / "ninja"
        tool.write_text("#!/bin/sh\nexit 0\n")
        tool.chmod(0o755)
        with self.assertRaisesRegex(port.PortError, "SHA-256 mismatch"):
            build.build_tool("ninja", "ninja", tool, build.NINJA_PIN[2])

    def simulate_build_tools(self, binary, fail=False, target="content_shell"):
        gn = Path(sys.executable).resolve()
        if not shutil.which("ninja"):
            self.skipTest("Ninja is needed for the miniature build graph")
        ninja = Path(shutil.which("ninja")).resolve()
        self.args.update(gn=str(gn), ninja=str(ninja))
        spec = build.target_spec(target)
        name, label = spec["binary"], spec["gn_label"]
        deps = spec["runtime_deps"]
        pins = self.contract.lock["tools"]
        pins["gn"]["binary_sha256"] = port.sha256(gn.read_bytes())
        self.patches.enter_context(patch.object(build, "NINJA_PIN", (*build.NINJA_PIN[:2], port.sha256(ninja.read_bytes()))))
        self.patches.enter_context(patch.object(build.platform, "system", return_value="Linux"))
        self.patches.enter_context(patch.object(build.platform, "machine", return_value="x86_64"))
        self.patches.enter_context(patch.object(build.sdk, "verify_sdk", return_value={"inputs_sha256": "test"}))

        def overlay(_contract, tree, _scratch, target="content_shell"):
            chosen = build.target_spec(target)
            self.assertEqual(chosen, spec)
            (tree / "fixture.elf").write_bytes(binary)
            linux = tree / "build/linux"
            (linux / "sysroot_scripts").mkdir(parents=True)
            (linux / "test-amd64/usr/include").mkdir(parents=True)
            (self.root / "sysroot/usr/include").mkdir(parents=True, exist_ok=True)
            (linux / "sysroot_scripts/sysroots.json").write_text(
                json.dumps({"bullseye_amd64": {"SysrootDir": "test-amd64"}}))
            command = "cp ../../fixture.elf " + name + (" && false" if fail else "")
            graph = "rule fixture\n  command = " + command + "\nbuild " + name + ": fixture ../../fixture.elf\n"
            (tree / "gen").write_text("from pathlib import Path\nimport sys\n"
                                      "out = Path(sys.argv[1])\nassert (out / 'args.gn').is_file()\n"
                                      "assert Path(sys.argv[3].split('=', 1)[1]).read_text().strip() "
                                      "== " + repr(label) + "\n"
                                      "(out / " + repr(deps) + ").write_text(" + repr(name + "\n") + ")\n"
                                      "(out / 'build.ninja').write_text(" + repr(graph) + ")\n")
            (tree / "desc").write_text("import json, sys\nfrom pathlib import Path\n"
                                       "label = sys.argv[2]\n"
                                       "rest = sys.argv[3:]\n"
                                       "root = Path(" + repr(str(self.root / "sysroot")) + ")\n"
                                       "if rest[:1] == ['deps']:\n"
                                       "    print('//ui/ozone/platform/wayland:wayland')\n"
                                       "else:\n"
                                       "    if 'mksnapshot' in label:\n"
                                       "        root = Path.cwd() / 'build/linux/test-amd64'\n"
                                       "    else:\n"
                                       "        assert label == " + repr(spec["sysroot_label"]) + ", label\n"
                                       "    print(json.dumps({label: {'cflags_cc': ['--sysroot=' + str(root)]}}))\n")
            return {"fixture": True}

        self.patches.enter_context(patch.object(build, "apply_port", side_effect=overlay))

    def test_two_executed_commands_and_matching_elf_record_build_only(self):
        binary = with_rpath("$ORIGIN", interp="/lib/ld-linux-aarch64.so.1")
        self.simulate_build_tools(binary)
        with patch("tools.chromium_content_shell_host.install", return_value={"amd64": "fixture"}) as install:
            report = build.build(self.contract, **self.args, jobs=2, host_inputs=self.root, shell_inputs=self.root)
        self.assertEqual([call.args for call in install.call_args_list],
                         [(self.output / "src", self.root, "host"), (self.output / "src", self.root, "shell")])
        self.assertEqual(report["host_inputs"], {"amd64": "fixture"})
        self.assertIn("shell_inputs", report)
        self.assertEqual(report["binary"]["sha256"], port.sha256(binary))
        self.assertEqual(report["runtime_deps"]["sha256"], port.sha256(b"content_shell\n"))
        self.assertTrue(report["target_built"])
        self.assertFalse(report["guest_execution"])
        self.assertFalse(report["runtime_authorized"])
        self.assertTrue(report["gn_args"]["cyxia_native_owner_trial"])
        self.assertTrue(report["gn_args"]["v8_enable_sandbox"])
        self.assertTrue(report["gn_args"]["v8_cyxiaos_small_va_sandbox"])
        self.assertEqual(report["commands"][1][-3:], ["-j", "2", "content_shell"])
        self.assertEqual([c["sysroot"] for c in report["gn_compiler_sysroots"]],
                         [str(self.root / "sysroot"), str(self.output / "src/build/linux/test-amd64")])
        self.assertTrue((self.output / "gn.log").exists())
        self.assertTrue((self.output / "ninja.log").exists())

    def test_wrong_architecture_is_rejected_even_if_ninja_succeeds(self):
        self.simulate_build_tools(image(machine=62, interp="/lib/ld-linux-aarch64.so.1"))
        with self.assertRaisesRegex(port.PortError, "machine mismatch"):
            build.build(self.contract, **self.args)
        self.assertFalse(json.loads((self.output / "build-receipt.json").read_text())["target_built"])

    def test_chrome_target_builds_product_label_status_and_runtime_deps(self):
        binary = with_rpath("$ORIGIN", interp="/lib/ld-linux-aarch64.so.1")
        self.simulate_build_tools(binary, target="chrome")
        report = build.build(self.contract, **{**self.args, "target": "chrome"}, jobs=2)
        self.assertEqual(report["target"], "chrome")
        self.assertEqual(report["status"], "CHROME_BUILT")
        self.assertTrue(report["target_built"])
        self.assertFalse(report["runtime_authorized"])
        self.assertEqual(report["commands"][0][0], str(Path(sys.executable).resolve()))
        self.assertEqual(report["commands"][1][-3:], ["-j", "2", "chrome"])
        self.assertEqual(report["gn_compiler_sysroots"][0]["label"], "//chrome:chrome_initial")
        self.assertEqual(report["binary"]["path"], str(self.output / "src/out/CyxiaOSArm64/chrome"))
        self.assertEqual(report["runtime_deps"]["sha256"], port.sha256(b"chrome\n"))
        self.assertTrue((self.output / "gn.log").exists())
        self.assertTrue((self.output / "ninja.log").exists())
        self.assertIn("//chrome:chrome_initial", (self.output / "runtime-deps-targets.txt").read_text())

    def test_chrome_wayland_target_checks_product_group_deps(self):
        binary = with_rpath("$ORIGIN", interp="/lib/ld-linux-aarch64.so.1")
        self.simulate_build_tools(binary, target="chrome")
        with patch.object(build.policy, "installed", return_value=contextlib.nullcontext()):
            report = build.build(self.contract, **{**self.args, "target": "chrome", "wayland": True,
                                                   "out_dir": build.WAYLAND_OUT})
        self.assertEqual(report["status"], "CHROME_BUILT")
        self.assertEqual(report["target"], "chrome")
        self.assertEqual(report["ozone_wayland"]["target"], "//ui/ozone/platform/wayland:wayland")
        self.assertTrue((self.output / "src" / build.WAYLAND_OUT / "chrome").is_file())

    def test_unknown_target_is_rejected_before_preparation(self):
        with self.assertRaisesRegex(port.PortError, "Unknown Chromium build target"):
            build.build(self.contract, **self.args, target="chrome_renderer", prepare_only=True)
        self.assertFalse(self.output.exists())

    def test_failed_ninja_cannot_publish_an_elf(self):
        self.simulate_build_tools(image(interp="/lib/ld-linux-aarch64.so.1"), fail=True)
        with self.assertRaisesRegex(port.PortError, "exited 1"):
            build.build(self.contract, **self.args)
        report = json.loads((self.output / "build-receipt.json").read_text())
        self.assertEqual(report["stage"], "ninja")
        self.assertNotIn("binary", report)

    def test_nonpositive_job_count_is_rejected_before_preparation(self):
        with self.assertRaisesRegex(port.PortError, "positive integer"):
            build.build(self.contract, **self.args, jobs=0, prepare_only=True)
        self.assertFalse(self.output.exists())

    def test_resume_checks_prepared_bytes_without_unpacking_again(self):
        self.simulate_build_tools(image(interp="/lib/ld-linux-aarch64.so.1"))
        build.build(self.contract, **self.args, prepare_only=True)
        empty = {"adapter": "fixture", "_sha256": "0" * 64, "patch": {}, "_postimages": {}, "_overlays": []}
        row = {"repository": "chromium", "path": "DEPS", "bytes": len(self.deps), "sha256": port.sha256(self.deps)}
        args = {**self.args, "archive": None, "resume": True}
        with patch.object(build, "extract_release") as extract, \
             patch.object(build.runtime, "load_adapter", return_value=empty), \
             patch.object(build.runtime, "source_rows", return_value={"chromium/DEPS": row}):
            report = build.build(self.contract, **args)
            self.assertTrue(report["target_built"])
            self.assertTrue(report["reused_prepared_source"])
            self.assertNotIn("-j", report["commands"][1])
            extract.assert_not_called()
            (self.output / "src/DEPS").write_bytes(b"changed")
            with self.assertRaisesRegex(port.PortError, "DEPS differs"):
                build.build(self.contract, **args)

    def test_resume_refreshes_stale_receipts_only_after_validating_the_current_overlay(self):
        self.simulate_build_tools(image(interp="/lib/ld-linux-aarch64.so.1"))
        build.build(self.contract, **self.args, prepare_only=True)
        receipt = self.output / "source-receipt.json"
        old = json.loads(receipt.read_text())
        name = "cyxia/native_owner.cc"
        owner = self.output / "src" / name
        owner.parent.mkdir()
        owner.write_bytes(b"old owner")
        old["port"] = {"runtime_adapters": [{"manifest_sha256": "1" * 64}],
                       "overlays": [{"path": name, "sha256": port.sha256(owner.read_bytes())},
                                    {"path": "cyxia/obsolete.cc", "sha256": "2" * 64}]}
        receipt.write_text(json.dumps(old))
        before = receipt.read_bytes()
        current = b"verified owner"
        overlay = {"destination": name, "bytes": len(current), "sha256": port.sha256(current)}
        adapter = {"adapter": "shell", "_sha256": "3" * 64, "patch": {}, "_postimages": {},
                   "_overlays": [overlay]}
        deps = {"repository": "chromium", "path": "DEPS", "bytes": len(self.deps), "sha256": port.sha256(self.deps)}
        args = {**self.args, "archive": None, "resume": True, "prepare_only": True}
        with patch.object(build.runtime, "adapters_for", return_value=["shell.json"]), \
             patch.object(build.runtime, "load_adapter", return_value=adapter), \
             patch.object(build.runtime, "source_rows", return_value={"chromium/DEPS": deps}):
            with self.assertRaisesRegex(port.PortError, "Prepared port input changed"):
                build.build(self.contract, **args)
            self.assertEqual(owner.read_bytes(), b"old owner")
            self.assertEqual(receipt.read_bytes(), before)
            owner.write_bytes(current)
            obsolete = owner.with_name("obsolete.cc")
            obsolete.write_bytes(b"local changes")
            with self.assertRaisesRegex(port.PortError, "outside the current manifest"):
                build.build(self.contract, **args)
            self.assertEqual(obsolete.read_bytes(), b"local changes")
            self.assertEqual(receipt.read_bytes(), before)
            obsolete.unlink()
            report = build.build(self.contract, **args)
        expected = {"v8_patches": [{"path": p["path"], "sha256": p["sha256"]} for p in self.contract.patches],
                    "runtime_adapters": [{"adapter": "shell", "manifest_sha256": "3" * 64, "patch": {}}],
                    "upstream_inputs": 1, "overlays": [{"path": name, "sha256": overlay["sha256"]}]}
        self.assertEqual(owner.read_bytes(), current)
        self.assertEqual(report["port"], expected)
        self.assertEqual(json.loads(receipt.read_text()), {**old, "port": expected})
        self.assertEqual(json.loads((self.output / "build-receipt.json").read_text())["port"], expected)
