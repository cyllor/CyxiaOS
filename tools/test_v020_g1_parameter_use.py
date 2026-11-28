"""Regression cases for G1 parameter evidence and source inventory closure."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from . import verify_v020_g1_parameter_use as audit
from .verify_v020_g1_parameter_use import DECLARATION, NUMBER, RUST_TEST, definition_span, locations, mask_rust


class RustSourceInventoryTests(unittest.TestCase):
    def test_comment_and_literal_text_cannot_satisfy_an_anchor(self):
        source = '''
/* ignored fake parameter and use
    /* nested comment */
    const BAD: u32 = 55;
    permit(BAD);
*/
let captured = r##"
    const ALSO_BAD: u32 = 99;
    permit(BAD); "# // literal text
    #[test]
    fn fake_test() {}
"##;
const GOOD: u32 = 16;
permit(GOOD);
unpermit(GOOD);
audit.update(b"CYX/RECOVERY/v2");
#[test]
fn real_test() {}
'''
        uncommented, code = mask_rust(source)
        self.assertEqual([match[1] for match in DECLARATION.finditer(code)], ["GOOD"])
        self.assertEqual([match[0] for match in NUMBER.finditer(code)], ["16"])
        self.assertEqual([match[1] for match in RUST_TEST.finditer(code)], ["real_test"])
        self.assertEqual(locations(code, uncommented, "permit(BAD)"), [])
        self.assertEqual(len(locations(code, uncommented, "permit(GOOD)")), 1)
        self.assertEqual(len(locations(code, uncommented, 'audit.update(b"CYX/RECOVERY/v2")')), 1)

    def test_const_initializer_skips_array_types_strings_and_nested_semicolons(self):
        source = '''
pub const LIMITS: [usize; 3] = [
    1, { let n = "a;b".len(); n + 1 }, 3,
];
pub const MARKER: u8 = b';';
'''
        uncommented, code = mask_rust(source)
        expressions = [uncommented[slice(*definition_span(code, decl))].strip()
                       for decl in DECLARATION.finditer(code)]
        self.assertEqual(expressions, ['[\n    1, { let n = "a;b".len(); n + 1 }, 3,\n]', "b';'"])


class ClosureTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.write(audit.BASELINE, "baseline")
        self.source = "const MAX: usize = 16;\nfn limit() -> usize { MAX }\n#[test]\nfn test_limit() { assert_eq!(limit(), MAX); }\n"
        self.registry = {"schema": "cyxia-v020-g1-parameter-bindings/v1", "bindings": {
            "test.limit": {"owner": "Test.v1", "unit": "items", "derivation": "Fixed test limit",
                           "definitions": [["lib.rs", "MAX", "16"]],
                           "uses": [["lib.rs", "{ MAX }"], ["lib.rs", "limit(), MAX"]],
                           "tests": [["lib.rs", "test_limit"]]},
        }}

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def report(self, *, tool_sources=(), **kwargs):
        self.write("lib.rs", self.source)
        self.write(audit.REGISTRY, json.dumps(self.registry))
        scope = {"rust_outside_workspace_files": [], "non_rust_inventory": {
            "assembly_or_linker_files": [], "tool_sources": tool_sources,
        }}
        with patch.object(audit, "registry_owners", return_value={"test.limit": "Test.v1"}), \
                patch.object(audit, "workspace_sources", return_value=({"lib.rs": self.source}, scope, {})):
            return audit.verify(self.root, include_candidates=True, **kwargs)

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root).decode().strip()

    def test_frozen_report_binds_the_clean_checked_source_commit_and_tree(self):
        self.report()
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "parameter source")
        report = self.report(frozen_source=True)
        self.assertEqual(report["source_commit"], self.git("rev-parse", "HEAD"))
        self.assertEqual(report["source_tree"], self.git("rev-parse", "HEAD^{tree}"))
        self.assertNotIn("source_tree", self.report())

        self.source += "\n"
        with self.assertRaisesRegex(ValueError, "clean source checkout"):
            self.report(frozen_source=True)
        self.git("update-index", "--assume-unchanged", "lib.rs")
        with self.assertRaisesRegex(ValueError, "every tracked source"):
            self.report(frozen_source=True)

    def test_source_change_during_frozen_audit_invalidates_the_report(self):
        self.report()
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "parameter source")
        original = audit.classify_candidates

        def change_source(*args):
            self.write("extra.rs", "const NEW: usize = 7;\n")
            return original(*args)

        with patch.object(audit, "classify_candidates", side_effect=change_source):
            with self.assertRaisesRegex(ValueError, "clean source checkout"):
                self.report(frozen_source=True)

    def test_python_checker_anchors_require_live_tokens_outside_comments_and_strings(self):
        path = "tools/oracle.py"
        binding = self.registry["bindings"]["test.limit"]
        binding["definition_anchors"] = [[path, "FROZEN_LIMIT = 16"]]
        use = [path, "validate_count(observed, FROZEN_LIMIT)"]
        binding["uses"].append(use)
        self.write(path, f'FROZEN_LIMIT = 16\n# {use[1]}\nlabel = "核验"\n{use[1]}\n')
        report = self.report(tool_sources=[path])
        anchors = [entry for entry in report["verified_uses"] if entry["file"] == path]
        self.assertEqual([entry["lines"] for entry in anchors], [[4]])
        self.assertEqual(report["closure_blockers"], {"source_file_candidates": 1})

        self.write(path, f'FROZEN_LIMIT = 16\n# {use[1]}\nnote = """\n{use[1]}\n"""\n')
        with self.assertRaisesRegex(ValueError, "missing use of test.limit"):
            self.report(tool_sources=[path])

    def review(self, kind, site, reason, **resolution):
        self.registry["source_reviews"] = {"lib.rs": {"sha256": sha256(self.source.encode()).hexdigest(),
            "sites": [{"kind": kind, "line": site["line"], "column": site["column"],
                       "reason": reason, **resolution}],
        }}

    def test_complete_registry_can_pass_and_a_new_occurrence_reopens_it(self):
        self.assertEqual(self.report()["status"], "PASS")
        self.source += "fn index() -> usize { 0 }\n"
        report = self.report()
        self.assertEqual(report["status"], "OPEN")
        self.assertEqual(report["closure_blockers"], {"numeric_candidates": 1})
        number, = report["numeric_candidates"]
        self.review("numeric_candidates", number, "Zero-based array index", nonparameter=True)
        self.assertEqual(self.report()["status"], "PASS")
        self.source += "\n"
        with self.assertRaisesRegex(ValueError, "changed reviewed source or input"):
            self.report()

    def test_literal_include_requires_the_actual_locked_input(self):
        self.source += 'fn input() -> &\'static [u8] { include_bytes!("config.bin") }\n'
        self.write("config.bin", "payload")
        included, = self.report()["include_locations"]
        self.assertEqual(included["input"], "config.bin")
        self.assertTrue(included["present"])
        self.review("include_locations", included, "Table belongs to the registered test limit", key="test.limit")
        with self.assertRaisesRegex(ValueError, "include needs at least one locked input"):
            self.report()
        review = self.registry["source_reviews"]["lib.rs"]["sites"][0]
        review["inputs"] = {"config.bin": sha256(b"payload").hexdigest()}
        self.assertEqual(self.report()["status"], "PASS")
        self.write("config.bin", "changed")
        with self.assertRaisesRegex(ValueError, "changed reviewed source or input"):
            self.report()

    def test_generated_include_is_reported_as_configured(self):
        self.source += 'fn input() -> &\'static [u8] { include_bytes!(concat!(env!("OUT_DIR"), "/config.bin")) }\n'
        included, = self.report()["include_locations"]
        self.assertTrue(included["generated_or_configured"])
        self.assertNotIn("input", included)
        self.assertEqual(included["base_env"], "OUT_DIR")
        self.write("build/config.bin", "payload")
        inputs = {"build/config.bin": sha256(b"payload").hexdigest()}
        self.review("include_locations", included, "Built parameter table", key="test.limit", inputs=inputs)
        with self.assertRaisesRegex(ValueError, "include needs a locked generated output"):
            self.report()
        self.registry["source_reviews"]["lib.rs"]["sites"][0]["generated_output"] = "build/config.bin"
        self.assertEqual(self.report()["status"], "PASS")

    def test_configured_include_keeps_the_supplier_variable(self):
        self.source += 'fn input() -> &\'static [u8] { include_bytes!(env!("PACKAGE_PATH")) }\n'
        included, = self.report()["include_locations"]
        self.assertTrue(included["generated_or_configured"])
        self.assertEqual(included["base_env"], "PACKAGE_PATH")
        self.assertEqual(self.report()["environment_locations"], [])

    def test_direct_build_rust_is_scanned_beyond_cargo_members(self):
        outside = "user/signed_supply.rs"
        self.write("crates/owner/src/lib.rs", self.source)
        self.write(outside, 'option_env!("PACKAGE_PATH");\n')
        self.write("vendor/dependency/lib.rs", "const EXTERNAL: usize = 17;\n")
        self.git("init", "-q")
        metadata = {"workspace_members": ["owner"], "packages": [{
            "id": "owner", "manifest_path": str(self.root / "crates/owner/Cargo.toml"),
            "features": {}, "targets": [{"kind": ["lib"], "src_path": str(self.root / "crates/owner/src/lib.rs")}],
        }]}
        original = subprocess.check_output

        def metadata_or_git(argv, **kwargs):
            if argv[0] == "cargo":
                return json.dumps(metadata).encode()
            return original(argv, **kwargs)

        with patch.object(audit.subprocess, "check_output", side_effect=metadata_or_git):
            sources, inventory, _ = audit.workspace_sources(self.root)
        self.assertIn(outside, sources)
        self.assertEqual(inventory["rust_outside_workspace_files"], [outside])
        self.assertNotIn("vendor/dependency/lib.rs", sources)

    def test_both_condition_attribute_and_macro_are_reported(self):
        self.source += '#[cfg(any(target_arch = "aarch64", test))]\nfn enabled() { cfg!(feature = "signed"); }\n'
        self.assertEqual([site["condition"] for site in self.report()["cfg_locations"]],
                         ['any(target_arch = "aarch64", test)', 'feature = "signed"'])

    def test_compile_time_environment_requires_a_locked_supplier(self):
        self.source += ('fn target() -> Option<&\'static str> { option_env!("RUNTIME_PROFILE") }\n'
                        '// env!("IGNORED")\n'
                        'fn quoted() -> &\'static str { r#"env!("ALSO_IGNORED")"# }\n')
        site, = self.report()["environment_locations"]
        self.assertEqual((site["macro"], site["variable"]), ("option_env", "RUNTIME_PROFILE"))
        self.review("environment_locations", site, "Profile supplied by the exact build recipe", nonparameter=True)
        with self.assertRaisesRegex(ValueError, "needs a locked build input"):
            self.report()
        self.write("build.rs", "// fixture supplier")
        review = self.registry["source_reviews"]["lib.rs"]["sites"][0]
        review["inputs"] = {"build.rs": sha256(b"// fixture supplier").hexdigest()}
        self.assertEqual(self.report()["status"], "PASS")
        self.write("build.rs", "// changed supplier")
        with self.assertRaisesRegex(ValueError, "changed reviewed source or input"):
            self.report()


if __name__ == "__main__":
    unittest.main()
