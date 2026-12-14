"""Keep the target Ozone backend independent from the Darwin snapshot tool."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import chromium_content_shell_build as build
from tools import chromium_port as port


class WaylandBuild(unittest.TestCase):
    def test_linux_and_darwin_choose_a_native_window(self):
        for apple in (True, False):
            with self.subTest(apple=apple):
                args = port.target_gn_args("/sdk", {"v8_cyxiaos_small_va_sandbox": True})
                args.update(use_qt5=True, use_qt6=True)
                build.configure_ozone(args, apple=apple, wayland=True)
                self.assertEqual(args["ozone_platform"], "wayland")
                self.assertFalse(args["ozone_platform_headless"])
                self.assertIs(args["use_qt5"], False)
                self.assertIs(args["use_qt6"], False)
                self.assertTrue(args["v8_enable_sandbox"] and args["v8_cyxiaos_require_secure_sandbox"])
                if apple:
                    for key in ("use_ozone", "ozone_auto_platforms", "ozone_platform_wayland", "ozone_platform_x11"):
                        self.assertNotIn(key, args)
                else:
                    self.assertTrue(args["ozone_platform_wayland"])

    def test_x11_keeps_its_existing_qt_configuration(self):
        for apple in (True, False):
            for qt_args in ({}, {"use_qt5": True, "use_qt6": False}):
                with self.subTest(apple=apple, qt_args=qt_args):
                    args = port.target_gn_args("/sdk", {"v8_cyxiaos_small_va_sandbox": True})
                    args.update(qt_args)
                    build.configure_ozone(args, apple=apple, wayland=False)
                    self.assertEqual({key: args[key] for key in ("use_qt5", "use_qt6") if key in args},
                                     qt_args)

    def test_only_target_dependency_counts(self):
        def check(text):
            with patch.object(build.subprocess, "check_output", return_value=text):
                return build.check_wayland("gn", Path("."), build.WAYLAND_OUT, {})
        native = "//ui/ozone/platform/wayland:wayland"
        receipt = check(native)
        self.assertEqual(receipt["target"], native)
        self.assertIs(receipt.get("qt_ui_disabled"), True)
        for graph in ("//ui/ozone/platform/x11:x11", native + "_proxy",
                      native + "\n//ui/ozone/platform/headless:headless"):
            with self.assertRaises(port.PortError):
                check(graph)

    def test_qt_ui_cannot_enter_wayland_runtime_dependencies(self):
        native = "//ui/ozone/platform/wayland:wayland"
        for qt in ("//ui/qt", "//ui/qt:qt", "//ui/qt:qt5_shim",
                   "//ui/qt:qt6_shim(//build/toolchain/linux:clang_arm64)",
                   "//ui/qt/helpers:runtime"):
            with self.subTest(qt=qt):
                with patch.object(build.subprocess, "check_output", return_value=native + "\n" + qt):
                    with self.assertRaisesRegex(port.PortError, "Qt"):
                        build.check_wayland("gn", Path("."), build.WAYLAND_OUT, {})

    def test_migration_checks_old_bytes_and_rejects_toolchain_drift(self):
        contract = port.load_contract()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prior = root / "prior.json"
            receipt = root / "receipt.json"
            changed = dict(contract.lock, tools={})
            prior.write_text(json.dumps(changed))
            receipt.write_text(json.dumps(dict(source_lock_sha256=port.sha256(prior.read_bytes()),
                                               full_source_materialized=True)))
            with self.assertRaisesRegex(port.PortError, "changed more"):
                build.resume_source(contract, root, receipt, prepared_lock=prior)
            prior.write_bytes(contract.path.read_bytes())
            with self.assertRaisesRegex(port.PortError, "different lock"):
                build.resume_source(contract, root, receipt, prepared_lock=prior)

    def test_x11_output_cannot_be_replaced(self):
        with self.assertRaisesRegex(port.PortError, "dedicated"):
            build.build(port.load_contract(), source=None, archive=None, target_sdk="sdk", output="out",
                        gn="gn", ninja="ninja", out_dir="out/CyxiaOSMacArm64", sandbox_profile=None,
                        resume=True, wayland=True)
