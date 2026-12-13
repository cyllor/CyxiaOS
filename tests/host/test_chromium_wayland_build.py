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
                build.configure_ozone(args, apple=apple, wayland=True)
                self.assertEqual(args["ozone_platform"], "wayland")
                self.assertFalse(args["ozone_platform_headless"])
                self.assertTrue(args["v8_enable_sandbox"] and args["v8_cyxiaos_require_secure_sandbox"])
                if apple:
                    for key in ("use_ozone", "ozone_auto_platforms", "ozone_platform_wayland", "ozone_platform_x11"):
                        self.assertNotIn(key, args)
                else:
                    self.assertTrue(args["ozone_platform_wayland"])

    def test_only_target_dependency_counts(self):
        def check(text):
            with patch.object(build.subprocess, "check_output", return_value=text):
                return build.check_wayland("gn", Path("."), build.WAYLAND_OUT, {})
        native = "//ui/ozone/platform/wayland:wayland"
        self.assertEqual(check(native)["target"], native)
        for graph in ("//ui/ozone/platform/x11:x11", native + "_proxy",
                      native + "\n//ui/ozone/platform/headless:headless"):
            with self.assertRaises(port.PortError):
                check(graph)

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
