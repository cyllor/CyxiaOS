"""Negative golden vectors for single-node Cargo closure check."""
import unittest
from tools.verify_v0199_local_link_graph import inspect_tree, inspect_workspace

BASE = """cyxia-kernel v0.1.0 (/workspace/kernel) []
cyxia-kernel-core v0.1.0 (/workspace/crates/kernel-core) []
cyxia-prototype v0.1.0 (/workspace/crates/prototype) []
cyxia-driver-virtio v0.1.0 (/workspace/crates/driver-virtio) []
"""
ECHO = """cyxia-local-echo v0.1.0 (/workspace/user/local-echo) [guest]
cyxia-net-transport v0.1.0 (/workspace/crates/net-transport) [smoltcp,tls]
cyxia-contracts v0.1.0 (/workspace/crates/contracts) []
"""


class NativeLocalClosureTests(unittest.TestCase):
    def test_only_native_core_and_independent_network_pass(self):
        report = inspect_tree(BASE + "cyxia-net-transport v0.1.0 (/workspace/crates/net-transport) [tls]\n")
        self.assertEqual(report["status"], "PASS")
        self.assertTrue(report["native_network_independent"])

    def test_cross_node_transport_and_peer_accounting_fail(self):
        for item in ("cyxia-cluster-transport", "cyxia-peer-billing", "cyxia-prototype-cluster"):
            with self.subTest(name=item):
                report = inspect_tree(BASE + f"{item} v0.1.0 (/workspace/crates/{item}) []\n")
                self.assertEqual(report["status"], "FAIL")
                self.assertIn(item, report["prohibited_active"])

    def test_legacy_tls_cannot_enter_through_local_transport_features(self):
        report = inspect_tree(
            BASE + "cyxia-net-transport v0.1.0 (/workspace/crates/net-transport) [tls,legacy-cluster-tls]\n"
        )
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["prohibited_features"], ["cyxia-net-transport/legacy-cluster-tls"])

    def test_missing_kernel_or_prototype_not_interpreted_as_success(self):
        report = inspect_tree("cyxia-prototype v0.1.0 (/workspace/crates/prototype)\n")
        self.assertEqual(report["status"], "FAIL")
        self.assertIn("cyxia-kernel", report["required_missing"])
        self.assertIn("cyxia-kernel-core", report["required_missing"])

    def test_legacy_features_on_otherwise_allowed_packages_fail(self):
        for package, feature in (
            ("cyxia-prototype", "cluster-engine"),
            ("cyxia-prototype", "legacy-cluster"),
            ("cyxia-prototype", "legacy-d16-decode"),
            ("cyxia-kernel", "unified-runtime"),
            ("cyxia-kernel", "tcp-v13-selftest"),
            ("cyxia-kernel-core", "legacy-cluster"),
        ):
            with self.subTest(package=package, feature=feature):
                text = "\n".join(
                    row.replace("[]", f"[{feature}]") if row.startswith(package + " ") else row
                    for row in BASE.splitlines()
                )
                result = inspect_tree(text)
                self.assertEqual(result["status"], "FAIL")
                self.assertIn(f"{package}/{feature}", result["prohibited_features"])

    def test_local_diagnostic_profile_is_independent_of_retired_runtime(self):
        result = inspect_tree(BASE.replace("kernel) []", "kernel) [prototype-runtime]"))
        self.assertEqual(result["status"], "PASS")

    def test_missing_or_malformed_features_are_not_a_closure_proof(self):
        for value in ("", "[legacy-cluster,]", "[legacy-cluster] garbage"):
            with self.subTest(value=value):
                text = BASE.replace("(/workspace/crates/prototype) []", "(/workspace/crates/prototype) " + value)
                result = inspect_tree(text)
                self.assertEqual(result["status"], "FAIL")
                self.assertIn("cyxia-prototype", result["missing_feature_evidence"])

    def test_deduplication_marker_and_allowed_features(self):
        text = BASE + "cyxia-prototype v0.1.0 (/workspace/crates/prototype) [hardware-sha256] (*)\n"
        self.assertEqual(inspect_tree(text)["status"], "PASS")
        self.assertEqual(inspect_tree(text.replace("hardware-sha256", "cluster-engine"))["status"], "FAIL")

    def test_unparsed_nonempty_rows_are_not_closure_evidence(self):
        # A cargo tree transcript contains package rows, not comments, indented
        # trees, warning text or paths. Do not silently discard malformed rows.
        for row in (
            " cyxia-cluster-transport v0.1.0 []",
            "cyxia-peer-billing v0.1 []",
            "cyxia-prototype-cluster v0.1.0 invalid []",
            "# historical cyxia-cluster-transport v0.1.0",
            "/src/cyxia-peer-billing v0.1.0",
            "cyxia-prototype-cluster v0.1.0 [] garbage",
            "cyxia-prototype v0.1.0 unexpected [hardware-sha256]",
            "cyxia-prototype v0.1.0 (/workspace) [legacy-cluster] (extra) []",
            "garbage",
        ):
            with self.subTest(row=row):
                report = inspect_tree(BASE + row + "\n")
                self.assertEqual(report["status"], "FAIL")
                self.assertFalse(report["native_network_independent"])

    def test_blank_lines_and_supported_package_sources(self):
        text = BASE + "\nserde v1.2.3-alpha.1+build []\n"
        text += "local v0.1.0 (/workspace/dir with spaces) [] (*)\n"
        self.assertEqual(inspect_tree(text)["status"], "PASS")

    def test_local_echo_requires_its_own_guest_root_and_tls(self):
        clean = inspect_tree(ECHO, profile="local-echo")
        self.assertEqual(clean["status"], "PASS")
        self.assertEqual(clean["root_package"], "cyxia-local-echo")
        wrong_root = inspect_tree(BASE + ECHO, profile="local-echo")
        self.assertEqual(wrong_root["status"], "FAIL")
        missing_features = inspect_tree(
            ECHO.replace("[guest]", "[]").replace("smoltcp,tls", "smoltcp"),
            profile="local-echo",
        )
        self.assertEqual(missing_features["status"], "FAIL")
        self.assertEqual(missing_features["required_features_missing"], [
            "cyxia-local-echo/guest", "cyxia-net-transport/tls",
        ])

    def test_local_echo_rejects_a_transitive_cluster_feature(self):
        report = inspect_tree(
            ECHO.replace("[smoltcp,tls]", "[legacy-cluster-tls,smoltcp,tls]"),
            profile="local-echo",
        )
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["prohibited_features"], ["cyxia-net-transport/legacy-cluster-tls"])


class WorkspaceClosureTests(unittest.TestCase):
    def metadata(self):
        names = [
            "cyxia-kernel", "cyxia-kernel-core", "cyxia-prototype",
            "cyxia-net-transport", "cyxia-local-echo", "cyxia-contracts",
        ]
        return {
            "version": 1,
            "packages": [
                {"id": name, "name": name, "features": {}, "dependencies": []}
                for name in names
            ],
            "workspace_members": names,
            "resolve": {"nodes": [{"id": name} for name in names]},
        }

    def test_full_workspace_has_no_retired_activation_path(self):
        report = inspect_workspace(self.metadata())
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["required_missing"], [])

    def test_available_feature_and_renamed_optional_dependency_fail(self):
        metadata = self.metadata()
        kernel = metadata["packages"][0]
        kernel["features"]["unified-runtime"] = []
        kernel["dependencies"].append({
            "name": "cyxia-cluster-transport", "rename": "backhaul", "optional": True,
        })
        report = inspect_workspace(metadata)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["prohibited_features"], ["cyxia-kernel/unified-runtime"])
        self.assertEqual(report["prohibited_dependencies"],
                         ["cyxia-kernel/cyxia-cluster-transport"])

    def test_no_deps_metadata_cannot_attest_workspace(self):
        metadata = self.metadata()
        metadata["resolve"] = None
        with self.assertRaisesRegex(ValueError, "resolved Cargo workspace"):
            inspect_workspace(metadata)


if __name__ == "__main__":
    unittest.main()
