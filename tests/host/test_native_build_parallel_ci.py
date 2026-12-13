"""Offline native-shard provenance, failed-only reruns and real shell routing."""

import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tools import v0303_native_artifacts as evidence


ROOT = Path(__file__).resolve().parents[2]
SOURCE = "a" * 40
TREE = "b" * 40


class NativeShardEvidence(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="native-build-evidence-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.inputs = self.root / "inputs"
        self.inputs.mkdir()
        self.output = self.root / "combined"
        self.current = evidence.context(SOURCE, TREE, "1234", 3)
        self.needs = {}
        for index, shard in enumerate(evidence.SHARDS):
            # Successful earlier attempts remain usable when only a failed job reruns.
            self.make_shard(shard, evidence.context(SOURCE, TREE, "1234", 1 + index % 2))

    def make_shard(self, shard, identity):
        path = self.inputs / shard
        if path.exists():
            shutil.rmtree(path)
        record = evidence.begin(path, shard, identity)
        for name in evidence.required_files(shard):
            target = path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((shard + ":" + name).encode())
        (path / "producer.log").write_text("commands and diagnostics\n")
        for case in evidence.CASES[shard]:
            evidence.complete_case(path, case)
        manifest = evidence.seal(path, identity, "success")
        self.assertEqual(manifest["status"], "PASS")
        self.needs[evidence.JOBS[shard]] = dict(result="success", outputs={"artifact-name": record["artifact_name"]})
        return path

    def aggregate(self):
        evidence.aggregate(self.inputs, self.output, self.needs, self.current)

    def assert_rejected(self):
        with self.assertRaises(evidence.EvidenceError):
            self.aggregate()
        self.assertFalse(self.output.exists(), "failed verification must not publish an aggregate")

    def test_mixed_successful_attempts_keep_all_original_cases_and_provenance(self):
        self.aggregate()
        result = evidence.read_json(self.output / "v0302-native/build-shards.json")
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["aggregation"]["producer_attempt"], 3)
        self.assertEqual({m["producer_attempt"] for m in result["producers"].values()}, {1, 2})
        profiles = {p.name for p in (self.output / "v0302-native/cdcf").iterdir()}
        self.assertEqual(profiles, {"native-off", "native-on", "linux-off", "linux-on", "port-off",
                                    "port-on", "irq-off", "irq-storm-off"})
        self.assertEqual((self.output / "v0302-native/source.txt").read_text(), SOURCE + "\n" + TREE + "\n")
        self.assertEqual((self.output / "v0302-native/run.txt").read_text(), "1234\n3\n")
        for path, digest in result["files"].items():
            self.assertEqual(evidence.fingerprint(self.output / path), digest)
        self.assertTrue((self.output / "v0302-native/register-build/registers.elf").is_file())
        self.assertTrue((self.output / "v0302-x86/build-manifest.json").is_file())

    def test_artifact_names_distinguish_shards_sources_runs_and_attempts(self):
        base = evidence.context(SOURCE, TREE, "1234", 1)
        names = {evidence.artifact_name("arm", base), evidence.artifact_name("x86", base),
                 evidence.artifact_name("arm", evidence.context("c" * 40, TREE, "1234", 1)),
                 evidence.artifact_name("arm", evidence.context(SOURCE, TREE, "1235", 1)),
                 evidence.artifact_name("arm", evidence.context(SOURCE, TREE, "1234", 2))}
        self.assertEqual(len(names), 5)

    def test_failed_skipped_cancelled_and_missing_producer_never_pass(self):
        original = copy.deepcopy(self.needs)
        for outcome in ("failure", "skipped", "cancelled", ""):
            with self.subTest(outcome=outcome):
                self.needs["native-x86"]["result"] = outcome
                self.assert_rejected()
        self.needs = original
        del self.needs["native-x86"]
        self.assert_rejected()

    def test_missing_artifact_output_does_not_fall_back_to_all_artifacts(self):
        self.needs["native-arm"]["outputs"] = {}
        self.assert_rejected()

    def test_source_tree_and_run_mismatch_are_rejected_even_with_valid_hashes(self):
        for key, value in (("source_sha", "c" * 40), ("source_tree", "d" * 40), ("run_id", "1235")):
            with self.subTest(key=key):
                identity = evidence.context(SOURCE, TREE, "1234", 1)
                identity[key] = value
                self.make_shard("arm", identity)
                self.assert_rejected()

    def test_producer_attempt_must_match_its_named_output_and_not_be_in_future(self):
        self.needs["native-arm"]["outputs"]["artifact-name"] = evidence.artifact_name("arm", self.current)
        self.assert_rejected()
        self.make_shard("arm", evidence.context(SOURCE, TREE, "1234", 4))
        self.assert_rejected()

    def test_mutated_missing_and_extra_files_are_rejected(self):
        path = self.inputs / "arm" / "payload/v0302-native/aarch64-build.log"
        original = path.read_bytes()
        path.write_bytes(b"changed bytes")
        self.assert_rejected()
        path.unlink()
        self.assert_rejected()
        path.write_bytes(original)
        (path.parent / "undeclared.log").write_text("unregistered evidence")
        self.assert_rejected()

    def test_missing_failed_and_duplicate_case_records_are_rejected(self):
        packet = self.inputs / "cdcf-native"
        results = evidence.read_json(packet / "case-results.json")
        identity = evidence.context(SOURCE, TREE, "1234", 1)
        for changed in ({k: v for k, v in results.items() if k != "native-on"},
                        dict(results, **{"native-on": "SKIP"}), dict(results, **{"native-on": "FAIL"})):
            evidence.write_json(packet / "case-results.json", changed)
            self.assertEqual(evidence.seal(packet, identity, "success")["status"], "FAIL")
            self.assert_rejected()
        evidence.write_json(packet / "case-results.json", results)
        with self.assertRaises(evidence.EvidenceError):
            evidence.complete_case(packet, "native-on")

    def test_failure_verdict_is_retained_despite_complete_files(self):
        packet = self.inputs / "arm"
        manifest = evidence.seal(packet, evidence.context(SOURCE, TREE, "1234", 1), "failure")
        self.assertEqual(manifest["status"], "FAIL")
        self.assert_rejected()

    def test_path_traversal_and_duplicate_json_keys_are_rejected(self):
        packet = self.inputs / "arm"
        manifest = evidence.read_json(packet / "manifest.json")
        manifest["files"]["payload/../../outside"] = dict(bytes=1, sha256="0" * 64)
        evidence.write_json(packet / "manifest.json", manifest)
        self.assert_rejected()
        (packet / "manifest.json").write_text('{"status":"PASS","status":"FAIL"}')
        self.assert_rejected()

    def test_symlinks_and_directory_in_place_of_required_file_are_rejected(self):
        path = self.inputs / "arm" / "payload/v0302-native/aarch64-build.log"
        path.unlink()
        path.symlink_to(self.inputs / "x86/payload/v0302-x86/build.log")
        self.assert_rejected()
        path.unlink()
        path.mkdir()
        self.assert_rejected()

    def test_shard_ownership_prevents_colliding_payloads(self):
        packet = self.inputs / "arm"
        foreign = packet / "payload/v0302-x86/build.log"
        foreign.parent.mkdir(parents=True)
        foreign.write_text("would clobber another producer")
        manifest = evidence.seal(packet, evidence.context(SOURCE, TREE, "1234", 1), "success")
        self.assertEqual(manifest["status"], "FAIL")
        # A claimed PASS cannot override file ownership or case completeness.
        manifest.update(status="PASS", errors=[])
        evidence.write_json(packet / "manifest.json", manifest)
        self.assert_rejected()

    def test_extra_or_missing_shard_directories_are_rejected(self):
        (self.inputs / "surprise").mkdir()
        self.assert_rejected()
        (self.inputs / "surprise").rmdir()
        shutil.rmtree(self.inputs / "support")
        self.assert_rejected()

    def test_unregistered_empty_directory_is_not_silently_ignored(self):
        (self.inputs / "arm/payload/unregistered").mkdir()
        self.assert_rejected()

    def test_existing_aggregate_is_never_overwritten(self):
        self.output.mkdir()
        marker = self.output / "prior"
        marker.write_text("keep prior evidence")
        with self.assertRaises(evidence.EvidenceError):
            self.aggregate()
        self.assertEqual(marker.read_text(), "keep prior evidence")


class NativeShellRouting(unittest.TestCase):
    """Run the actual shard script with offline compiler/verifier endpoints."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="native-build-shell-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "bin").mkdir()
        (self.root / "tools").mkdir()
        shutil.copyfile(ROOT / "tools/v0303_native_artifacts.py", self.root / "tools/v0303_native_artifacts.py")
        self.calls = self.root / "calls.jsonl"
        programs = {
            "git": f"import sys\nprint({SOURCE!r})\n",
            "cargo": '''import json, os, pathlib, sys
args = sys.argv[1:]
feature = args[args.index('--features') + 1]
plane = os.environ['CYXIA_CONTROL_PLANE']
with open(os.environ['NATIVE_TEST_CALLS'], 'a') as out:
    out.write(json.dumps(dict(argv=args, plane=plane)) + '\\n')
if plane == os.environ.get('NATIVE_TEST_FAIL_PLANE'):
    print('simulated compiler failure', file=sys.stderr)
    sys.exit(23)
target = pathlib.Path('target/aarch64-unknown-none-softfloat/release/cyxia-kernel')
target.parent.mkdir(parents=True, exist_ok=True)
target.write_text(feature + ':' + plane)
pathlib.Path('last-plane').write_text(plane)
print(json.dumps(dict(reason='compiler-artifact')))
''',
        }
        for name, program in programs.items():
            path = self.root / "bin" / name
            path.write_text("#!" + sys.executable + "\n" + program)
            path.chmod(0o755)
        (self.root / "tools/cdcf_dpt.py").write_text('''import json, pathlib, sys
args = sys.argv[1:]
if args[0] == 'artifact':
    pathlib.Path(args[args.index('--output')+1]).write_text(json.dumps(
        dict(configuration=dict(control_plane=pathlib.Path('last-plane').read_text()))))
else:
    assert pathlib.Path(args[args.index('--elf')+1]).is_file()
    json.loads(pathlib.Path(args[args.index('--receipt')+1]).read_text())
''')

    def run_shard(self, shard, fail_plane=""):
        packet = self.root / "artifacts" / ("native-shard-" + shard)
        identity = evidence.context(SOURCE, TREE, "1234", 1)
        evidence.begin(packet, shard, identity)
        result = subprocess.run(["bash", str(ROOT / "tools/v0303_native_build_shard.sh"), shard],
                                cwd=self.root, text=True, capture_output=True, timeout=30,
                                env={**os.environ, "PATH": str(self.root / "bin") + os.pathsep + os.environ["PATH"],
                                     "GITHUB_SHA": SOURCE, "NATIVE_TEST_CALLS": str(self.calls),
                                     "NATIVE_TEST_FAIL_PLANE": fail_plane})
        (packet / "producer.log").write_text(result.stdout + result.stderr)
        manifest = evidence.seal(packet, identity, "success" if result.returncode == 0 else "failure")
        return result, manifest, packet

    def test_all_eight_cdcf_configurations_keep_their_original_compiler_flags(self):
        for shard in ("cdcf-native", "cdcf-compat"):
            result, manifest, _ = self.run_shard(shard)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(manifest["status"], "PASS")
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        observed = [(row["argv"][row["argv"].index("--features") + 1], row["plane"]) for row in calls]
        self.assertCountEqual(observed, [
            ("v0302-cdcf-bench-selftest", "off"), ("v0302-cdcf-bench-selftest", "on"),
            ("v0302-cdcf-irq-selftest", "off"), ("v0302-cdcf-irq-storm-selftest", "off"),
            ("v0302-cdcf-ring-selftest,v0302-cdcf-bench-selftest", "off"),
            ("v0302-cdcf-ring-selftest,v0302-cdcf-bench-selftest", "on"),
            ("v0302-cdcf-port-rng-selftest,v0302-cdcf-bench-selftest", "off"),
            ("v0302-cdcf-port-rng-selftest,v0302-cdcf-bench-selftest", "on"),
        ])
        for row in calls:
            argv = row["argv"]
            for flag in ("--locked", "--offline", "--release", "--no-default-features", "--message-format=json-render-diagnostics"):
                self.assertIn(flag, argv)
            self.assertEqual(argv[argv.index("--target") + 1], "aarch64-unknown-none-softfloat")
            self.assertEqual(argv[argv.index("-p") + 1], "cyxia-kernel")

    def test_compiler_failure_retains_diagnostics_and_prevents_case_pass(self):
        result, manifest, packet = self.run_shard("cdcf-native", fail_plane="on")
        self.assertEqual(result.returncode, 23)
        self.assertEqual(manifest["status"], "FAIL")
        self.assertEqual(manifest["case_results"], {"native-off": "PASS"})
        self.assertIn("simulated compiler failure", (packet / "payload/v0302-native/cdcf/native-on/build.log").read_text())

    def test_x86_shell_route_seals_only_its_assigned_payload(self):
        (self.root / "tools/os_x86.py").write_text('''import json, os, pathlib, sys
args = sys.argv[1:]
with open(os.environ['NATIVE_TEST_CALLS'], 'a') as log:
    log.write(json.dumps(dict(argv=args)) + '\\n')
output = pathlib.Path(args[args.index('--output') + 1])
output.mkdir(parents=True)
features = ['os-runtime', args[args.index('--feature') + 1]]
manifest = dict(target='x86_64-unknown-none', features=features, build_argv=[
    'cargo', 'build', '--locked', '--offline', '-p', 'cyxia-kernel',
    '--target', 'x86_64-unknown-none', '--no-default-features',
    '--features', ','.join(features)])
(output / 'build-manifest.json').write_text(json.dumps(manifest))
for name in ('build.log', 'kernel.elf', 'boot.bin'):
    (output / name).write_text('offline x86 fixture: ' + name)
''')
        result, manifest, packet = self.run_shard("x86")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(manifest["status"], "PASS", manifest["errors"])
        self.assertEqual(manifest["case_results"], {"x86-candidate": "PASS", "x86-build-profile": "PASS"})
        self.assertFalse((packet / "payload/v0302-native").exists())
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertEqual(calls, [dict(argv=["build", "--feature", "v0302-candidate", "--output",
                                          "artifacts/native-shard-x86/payload/v0302-x86"])])
        verified = evidence.validate_shard(packet, "x86", manifest["artifact_name"],
                                           evidence.context(SOURCE, TREE, "1234", 1))
        self.assertEqual(verified["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
