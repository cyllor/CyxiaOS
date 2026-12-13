"""Cross-host tests run on both Darwin and the Linux CI host."""
import contextlib
import io
import json
import shutil
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from tools import chromium_content_shell_build as build
from tools import chromium_macos_host as mac
from tools import chromium_port as port
from tools import chromium_sdk as sdk


class MacHostTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.contract = port.load_contract()

    def test_host_choice_is_explicit_and_never_reuses_linux_tools(self):
        self.assertEqual(build.select_host("Linux", "x86_64", None), "linux-x64")
        self.assertEqual(build.select_host("Darwin", "arm64", self.root), "mac-arm64")
        for os_name, cpu, tools in (("Darwin", "arm64", None), ("Linux", "arm64", self.root),
                                    ("Linux", "x86_64", self.root), ("Darwin", "x86_64", self.root)):
            with self.subTest(os_name=os_name, cpu=cpu), self.assertRaises(port.PortError):
                build.select_host(os_name, cpu, tools)

    def test_linux_output_not_accepted_as_mac_build(self):
        with patch.object(build.platform, "system", return_value="Darwin"), \
             patch.object(build.platform, "machine", return_value="arm64"), \
             self.assertRaisesRegex(port.PortError, "out/CyxiaOSMacArm64"):
            build.build(self.contract, source=None, archive=None, target_sdk=self.root,
                        output=self.root, gn="gn", ninja="ninja", out_dir="out/CyxiaOSArm64",
                        sandbox_profile="cyxiaos-arm64-small-va", resume=True, mac_host=self.root)

    def test_mac_cli_uses_apple_snapshot_and_only_generates_the_graph(self):
        tree = self.root / "src"
        tree.mkdir()
        host = self.root / "host"
        host.mkdir()
        for sdk_dir in ("sysroot", "apple"):
            (self.root / sdk_dir / "usr/include").mkdir(parents=True)
        (tree / "gen").write_text(
            "import os, sys, pathlib\n"
            "assert os.environ['PYTHONDONTWRITEBYTECODE'] == '1'\n"
            "assert sys.argv[1] == 'out/CyxiaOSMacArm64'\n"
            "assert pathlib.Path(os.environ.get('GOCACHE', '')).parent == pathlib.Path.cwd().parent\n"
            "assert pathlib.Path(os.environ.get('GOMODCACHE', '')).is_relative_to(pathlib.Path.cwd().parent)\n"
            "assert os.environ.get('GOTOOLCHAIN') == 'local' and os.environ.get('GOPROXY') == 'off'\n"
            "(pathlib.Path(sys.argv[1]) / 'content_shell.runtime_deps').write_text('content_shell')\n")
        (tree / "desc").write_text(
            "import json, sys\n"
            "label = sys.argv[2]\n"
            "if 'mksnapshot' in label:\n"
            "    assert label == '//v8:mksnapshot(//build/toolchain/mac:clang_arm64)'\n"
            "    flags = {'cflags': ['--target=arm64-apple-macos', '-isysroot', '../../../apple']}\n"
            "else:\n"
            "    flags = {'cflags': ['--target=aarch64-linux-gnu'], 'cflags_cc': ['--sysroot=../../../sysroot'],\n"
            "             'defines': ['USE_OZONE=1']}\n"
            "print(json.dumps({label: flags}))\n")
        executable = str(Path(sys.executable).resolve())
        fixture = {"sha256": sdk.digest(Path(executable))["sha256"]}
        tools = {"target_sdk_inputs_sha256": "sdk", "gn": fixture, "ninja": fixture}
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(build.platform, "system", return_value="Darwin"))
            stack.enter_context(patch.object(build.platform, "machine", return_value="arm64"))
            stack.enter_context(patch.object(build, "resume_source", return_value={"reused_prepared_source": True}))
            stack.enter_context(patch.object(sdk, "verify_sdk", return_value={"inputs_sha256": "sdk"}))
            stack.enter_context(patch.object(mac, "verify", return_value=tools))
            stack.enter_context(patch.object(mac, "configure", return_value={"sdk": str(self.root / "apple")}))
            stdout = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            status = port.main(["build-content-shell", "--resume", "--output", str(self.root),
                                "--target-sdk", str(self.root), "--mac-host", str(host), "--generate-only",
                                "--gn", executable, "--ninja", executable, "--sandbox-profile", "cyxiaos-arm64-small-va"])
        self.assertEqual(status, 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["status"], "GN_GRAPH_VERIFIED_NOT_BUILT")
        self.assertEqual(report["build_host"], "mac-arm64")
        self.assertEqual(report["gn_args"]["clang_base_path"], str(host / "clang"))
        self.assertEqual(report["gn_args"]["target_os"], "linux")
        self.assertEqual(report["gn_args"]["target_cpu"], "arm64")
        self.assertTrue(report["gn_args"]["v8_enable_sandbox"])
        for key in ("use_ozone", "ozone_auto_platforms", "ozone_platform", "ozone_platform_x11"):
            self.assertNotIn(key, report["gn_args"])
        self.assertFalse(report["gn_args"]["ozone_platform_headless"])
        self.assertFalse(report["gn_args"]["ozone_platform_wayland"])
        self.assertEqual([row["use_ozone"] for row in report["gn_compiler_sysroots"]], [True, False])
        self.assertEqual(len(report["commands"]), 1)
        self.assertFalse(report["target_built"])
        self.assertFalse((self.root / "ninja.log").exists())

    def test_mac_lock_is_bound_to_the_chromium_release(self):
        pins = mac.lock(self.contract.lock)
        self.assertEqual(pins["chromium_commit"], self.contract.lock["chromium"]["commit"])
        self.assertNotEqual(pins["gn"]["sha256"], self.contract.lock["tools"]["gn"]["binary_sha256"])
        self.assertNotEqual(pins["ninja"]["sha256"], build.NINJA_PIN[2])
        self.contract.lock["chromium"]["commit"] = "0" * 40
        with self.assertRaises(ValueError):
            mac.lock(self.contract.lock)

    def test_mac_host_tree_cannot_self_certify_modified_tools(self):
        host = self.root / "host"
        host.mkdir()
        (host / "gn").write_bytes(b"not gn")
        (host / "receipt.json").write_text(json.dumps(sdk.tree_identity(host)))
        with self.assertRaisesRegex(ValueError, "macOS host"):
            mac.verify(host, self.contract.lock)

    def test_wrong_sysroots_triples_or_ozone_selection_rejected(self):
        for directory in ("sysroot", "Mac.sdk"):
            (self.root / directory / "usr/include").mkdir(parents=True)
        target = self.root / "sysroot"
        apple = self.root / "Mac.sdk"
        flags = [["--sysroot=" + str(target)], ["-isysroot", str(apple)]]

        def check(first, second, host_target="arm64-apple-macos", target_ozone=True, host_ozone=False):
            def fake(cmd, **kwargs):
                from subprocess import CompletedProcess
                self.assertNotIn("cflags_cc", cmd)
                if "mksnapshot" in cmd[3]:
                    enabled = host_ozone
                    row = {"cflags": ["--target=" + host_target, *second]}
                else:
                    enabled = target_ozone
                    row = {"cflags": ["--target=aarch64-linux-gnu"], "cflags_cc": first}
                row["defines"] = ["USE_OZONE=1"] if enabled else []
                return CompletedProcess(cmd, 0, json.dumps({cmd[3]: row}), "")
            with patch.object(build.subprocess, "run", side_effect=fake):
                (self.root / "src").mkdir(exist_ok=True)
                return build.check_gn_sysroots("gn", self.root / "src", Path("out/Test"),
                                               self.root, mac.SNAPSHOT, apple)
        self.assertEqual([r["sysroot"] for r in check(*flags)], [str(target), str(apple)])
        with self.assertRaisesRegex(port.PortError, "compiler target"):
            check(*flags, host_target="aarch64-linux-gnu")
        for target_enabled, host_enabled in ((True, True), (False, False), (False, True)):
            with self.subTest(target=target_enabled, host=host_enabled), self.assertRaisesRegex(port.PortError, "Ozone"):
                check(*flags, target_ozone=target_enabled, host_ozone=host_enabled)
        for pair in ((flags[1], flags[0]), (flags[0], flags[0]), (flags[0] + flags[1], flags[1])):
            with self.assertRaises(port.PortError):
                check(*pair)

    def prepare_mac_tree(self):
        apple = self.root / "SDK"
        apple.mkdir()
        config = self.root / "src/build/config/mac/mac_sdk.gni"
        config.parent.mkdir(parents=True)
        config.write_text('script_name = "//build/config/apple/sdk_info.py"\n_sdk_root = mac_sdk_path\n')
        host = self.root / "host"
        for relative in ("rust/lib", "node", "cpython3", "typescript/lib", "esbuild", "go/bin"):
            (host / relative).mkdir(parents=True)
        (host / "rust/lib/libclang.dylib").write_bytes(b"Mac")
        (host / "go/bin/go").write_bytes(b"Apple Silicon Go")
        (host / "gn").write_bytes(b"Apple Silicon GN")
        (host / "gn").chmod(0o755)
        (host / "typescript/lib/lib.es5.d.ts").write_bytes(b"declarations")
        (host / "typescript/lib/tsc").write_bytes(b"tsc")
        (host / "typescript/lib/tsc").chmod(0o755)
        third = self.root / "src/third_party"
        for relative in ("node", "llvm-libclang/lib", "typescript/mac-arm64", "cpython3/host"):
            (third / relative).mkdir(parents=True)
        (third / "devtools-frontend/src/third_party/esbuild").mkdir(parents=True)
        (third / "dawn/tools/golang/linux-amd64/bin").mkdir(parents=True)
        (third / "dawn/tools/golang/linux-amd64/bin/go").write_bytes(b"Linux Go")
        (third / "cpython3/host/python").write_bytes(b"Linux")
        (third / "rust-toolchain").mkdir()
        (third / "rust-toolchain/test").write_text("Linux")
        info = {"sdk": str(apple), "sdk_version": "26.2", "sdk_build": "25C56",
                "clt_version": "26.2.0.0"}
        self.enterContext(patch.object(mac, "apple_settings", side_effect=lambda: dict(info)))
        self.enterContext(patch.object(mac, "MAC_SDK_GNI", sdk.digest(config)["sha256"]))
        return self.root / "src", host, info

    def test_v8_can_find_the_verified_gn_without_a_system_installation(self):
        root, host, _ = self.prepare_mac_tree()
        mac.configure(root, host)
        tool = root / "buildtools/mac/gn"
        self.assertTrue(tool.is_file())
        self.assertEqual(tool.resolve(), host / "gn")
        self.assertTrue(tool.stat().st_mode & 0o111)

    def test_v8_temporary_gn_query_inherits_the_same_clt_sdk(self):
        root, host, info = self.prepare_mac_tree()
        mac.configure(root, host)
        out = root / mac.OUT
        # V8 copies only xcode_links when querying flags in a temporary out dir.
        query = root / "out/query"
        self.assertTrue((out / "xcode_links").is_dir())
        shutil.copytree(out / "xcode_links", query / "xcode_links", symlinks=True)
        self.assertEqual((query / "xcode_links/MacOSX.sdk").resolve(strict=True), Path(info["sdk"]))
        self.assertEqual((out / "sdk/MacOSX.sdk").resolve(strict=True), Path(info["sdk"]))

    def test_dawn_finds_native_go_alongside_the_release_toolchain(self):
        root, host, _ = self.prepare_mac_tree()
        mac.configure(root, host)
        tools = root / "third_party/dawn/tools/golang"
        self.assertTrue((tools / "mac-arm64/bin/go").is_file())
        self.assertEqual((tools / "mac-arm64/bin/go").read_bytes(), b"Apple Silicon Go")
        self.assertEqual((tools / "linux-amd64/bin/go").read_bytes(), b"Linux Go")

    def test_typescript_declarations_stay_in_source_and_survive_resume(self):
        root, host, _ = self.prepare_mac_tree()
        mac.configure(root, host)
        lib = root / "third_party/typescript/mac-arm64/src/lib"
        declaration = lib / "lib.es5.d.ts"
        self.assertEqual(declaration.resolve(strict=True), declaration)
        self.assertEqual(declaration.read_bytes(), b"declarations")
        self.assertTrue((lib / "tsc").stat().st_mode & 0o111)
        before = declaration.stat()
        mac.configure(root, host)
        self.assertEqual(declaration.stat().st_ino, before.st_ino)
        self.assertEqual(declaration.stat().st_mtime_ns, before.st_mtime_ns)

    def test_upgrades_old_typescript_link_and_rejects_changed_copy(self):
        root, host, _ = self.prepare_mac_tree()
        package = root / "third_party/typescript/mac-arm64/src"
        package.symlink_to(host / "typescript", target_is_directory=True)
        mac.configure(root, host)
        self.assertFalse(package.is_symlink())
        (package / "lib/lib.es5.d.ts").write_bytes(b"unexpected")
        with self.assertRaises(ValueError):
            mac.configure(root, host)
        self.assertEqual((host / "typescript/lib/lib.es5.d.ts").read_bytes(), b"declarations")

    def test_leaves_unrelated_typescript_link_untouched(self):
        root, host, _ = self.prepare_mac_tree()
        package = root / "third_party/typescript/mac-arm64/src"
        package.symlink_to(host / "node", target_is_directory=True)
        with self.assertRaises(ValueError):
            mac.configure(root, host)
        self.assertEqual(package.readlink(), host / "node")

    def test_private_tree_is_repeatable_and_preserves_linux_toolchain(self):
        root, host, info = self.prepare_mac_tree()
        config = root / "build/config/mac/mac_sdk.gni"
        third = root / "third_party"
        mac.configure(root, host)
        before = config.stat().st_mtime_ns
        mac.configure(root, host)
        self.assertEqual(config.stat().st_mtime_ns, before)
        self.assertEqual((third / "rust-toolchain").resolve(), host / "rust")
        self.assertEqual((third / "node/mac_arm64").resolve(), host / "node")
        self.assertEqual((self.root / "release-rust-toolchain/test").read_text(), "Linux")
        self.assertEqual((third / "cpython3/host").resolve(), host / "cpython3")
        self.assertEqual((third / "llvm-libclang/lib/libclang.dylib").read_bytes(), b"Mac")
        self.assertEqual((self.root / "release-cpython3/python").read_bytes(), b"Linux")
        self.assertEqual((third / "devtools-frontend/src/third_party/esbuild").resolve(), host / "esbuild")
        config.write_text("unexpected")
        marker = self.root / mac.MARKER
        previous = sdk.document(marker)
        previous["mac_sdk_gni"] = sdk.digest(config)["sha256"]
        marker.write_text(json.dumps(previous))
        with self.assertRaisesRegex(ValueError, "Mac SDK configuration changed"):
            mac.configure(root, host)
        info["sdk_build"] = "changed"
        with self.assertRaisesRegex(ValueError, "host or SDK changed"):
            mac.configure(root, host)

    def test_cipd_extraction_rejects_paths_and_links_outside_host(self):
        for i, name in enumerate(("../escaped", "/absolute", "symlink")):
            with self.subTest(name=name):
                archive = self.root / "fixture.zip"
                with zipfile.ZipFile(archive, "w") as z:
                    entry = zipfile.ZipInfo(name)
                    if name == "symlink":
                        entry.external_attr = 0o120777 << 16
                    z.writestr(entry, "../escaped")
                with self.assertRaises(ValueError):
                    mac.unpack_cipd(archive, self.root / str(i))
                self.assertFalse((self.root / "escaped").exists())

    def test_does_not_claim_an_existing_linux_tree(self):
        old = self.root / "src/out/CyxiaOSArm64"
        old.mkdir(parents=True)
        with patch.object(mac, "apple_settings", return_value={}), \
             self.assertRaisesRegex(ValueError, "fresh Chromium tree"):
            mac.configure(self.root / "src", self.root)
        self.assertFalse((self.root / mac.MARKER).exists())
