"""CI routing and cache contracts. No runner or network is required."""

from pathlib import Path
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

from tools import v0303_ci_scope as scope

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"


def job_bodies(text):
    """Read top-level job blocks without depending on a runner YAML package."""
    jobs = text.split("\njobs:\n", 1)[1]
    matches = list(re.finditer(r"(?m)^  ([A-Za-z][A-Za-z0-9_-]*):[ \t]*$", jobs))
    return {match[1]: jobs[match.end():matches[i + 1].start() if i + 1 < len(matches) else len(jobs)]
            for i, match in enumerate(matches)}


def expanded_job(body):
    """Include local composite steps when checking dependency-cache coverage."""
    for name in re.findall(r"uses:[ \t]+(\./\.github/actions/[A-Za-z0-9_-]+)[ \t]*$", body, re.M):
        if name != "./.github/actions/cargo-cache":
            body += "\n" + (ROOT / name / "action.yml").read_text()
    return body


class AppNetSelection(unittest.TestCase):
    def test_only_known_unrelated_inputs_are_skipped(self):
        for path in ("README.md", "docs/implementation/change.md",
                     "tests/host/test_chromium_sdk.py", "tools/chromium_sdk.py",
                     ".github/workflows/chromium-runtime-sdk.yml"):
            with self.subTest(path=path):
                self.assertFalse(scope.needs_app_net([path]))
        for path in ("kernel/src/main.rs", "Cargo.lock", "crates/net/new.rs", "user/net/a.rs",
                     "tools/net_profile.py", "tools/verify_app_net.py", "tools/v0303_ci_scope.py",
                     "tools/test_v0303_ci_efficiency.py", ".github/workflows/v0302-development.yml",
                     ".github/actions/cargo-cache/action.yml", "unknown/input", "docs/design/input.json"):
            with self.subTest(path=path):
                self.assertTrue(scope.needs_app_net(["README.md", path]))
        self.assertTrue(scope.needs_app_net([]))

    def test_diff_keeps_deleted_inputs_and_handles_unusual_filenames(self):
        with tempfile.TemporaryDirectory() as path:
            repo = Path(path)

            def git(*args):
                return subprocess.check_output(
                    ["git", "-C", path, "-c", "user.name=Test", "-c", "user.email=test@example.org",
                     "-c", "commit.gpgSign=false", *args], text=True).strip()

            def commit():
                git("add", "-A")
                git("commit", "-q", "-m", "test")
                return git("rev-parse", "HEAD")

            git("init", "-q")
            (repo / "old.rs").write_text("a")
            base = commit()
            (repo / "docs").mkdir()
            (repo / "docs/a\nb.md").write_text("doc")
            tip = commit()
            self.assertFalse(scope.run_app_net(repo, base, tip))
            (repo / "old.rs").rename(repo / "docs/new.md")
            changed = commit()
            self.assertTrue(scope.run_app_net(repo, tip, changed))
            for bad in (None, "", "0" * 40, "f" * 40, "--help", changed):
                self.assertTrue(scope.run_app_net(repo, bad, tip))
            self.assertTrue(scope.run_app_net(repo, base, changed))  # missing first-parent match


class Workflows(unittest.TestCase):
    def test_development_packages_use_only_the_signed_ubuntu_helper(self):
        text = (WORKFLOWS / "v0302-development.yml").read_text()
        action = ROOT / ".github/actions/native-build-shard/action.yml"
        script = ROOT / "tools/v0303_native_build_shard.sh"
        text += "\n" + action.read_text() + "\n" + script.read_text()
        self.assertFalse("apt-get" in text, "development must not read runner-global apt sources")
        self.assertIn("bash tools/native_owner_qemu_deps.sh compiler", text)
        self.assertEqual(text.count("bash tools/native_owner_qemu_deps.sh build-network"), 2)

    def test_required_jobs_run_without_path_or_job_filters(self):
        text = (WORKFLOWS / "v0302-development.yml").read_text()
        self.assertNotIn("paths", text.partition("permissions:")[0])
        jobs = job_bodies(text)
        for job in ("host", "reference-registers", "native-arm", "native-x86",
                    "native-cdcf-native", "native-cdcf-compat", "native-support"):
            body = jobs[job].split("    steps:", 1)[0]
            self.assertNotIn("if:", body, job)
        gate = jobs["native-builds"].split("    steps:", 1)[0]
        self.assertRegex(gate, r"(?m)^    if: (?:always\(\)|\$\{\{\s*always\(\)\s*\}\})$")
        self.assertIn("tools/v0303_ci_scope.py", text.split("\n  app-net-optin:\n", 1)[1])

    def test_pr_concurrency_and_registry_cache(self):
        for name in ("v0302-development", "v0303-realtime-trial", "v0303-lac-security-host",
                     "chromium-port-foundation", "native-dynamic-sdk", "linux-process-native"):
            with self.subTest(name=name):
                text = (WORKFLOWS / (name + ".yml")).read_text()
                if name == "linux-process-native":
                    self.assertIn("cancel-in-progress: ${{ github.event_name != 'workflow_dispatch' }}", text)
                    self.assertIn("github.run_id || github.ref", text)
                else:
                    self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", text)
                    self.assertIn("github.event.pull_request.number || github.run_id", text)
                for job_id, body in job_bodies(text).items():
                    body = expanded_job(body)
                    self.assertEqual(body.count("uses: ./.github/actions/cargo-cache"),
                                     int("cargo fetch --locked" in body), (name, job_id))
                if "    paths:" in text:
                    self.assertEqual(text.count("    paths:"), text.count(".github/actions/cargo-cache/action.yml"))
        action = (ROOT / ".github/actions/cargo-cache/action.yml").read_text()
        paths = [line.strip() for line in action.split("path: |", 1)[1].split("key:", 1)[0].splitlines()
                 if line.strip()]
        self.assertEqual(paths, ["~/.cargo/registry/index", "~/.cargo/registry/cache"])
        self.assertIn("Cargo.lock", action)
        self.assertIn("RUSTUP_TOOLCHAIN", action)

    def test_chromium_cache_does_not_skip_validation(self):
        text = (WORKFLOWS / "chromium-runtime-sdk.yml").read_text()
        self.assertLess(text.index("actions/cache/restore@"), text.index("sdk.fetch(cache)"))
        self.assertLess(text.index("runtime.assemble(cache"), text.index("actions/cache/save@"))
        self.assertIn("github.event_name == 'push' && steps.sdk-inputs.outputs.cache-hit != 'true'", text)
        self.assertEqual(text.count("path: artifacts/chromium-sdk/inputs"), 2)

    def test_v040_native_workflows_route_postmerge_push_to_current_main(self):
        main = "'work/v0.4.0-20261225'"
        historical = "'ci/resume-content-shell-3d694279-j10'"
        for name in ("native-dynamic-sdk", "native-owner-executors", "linux-process-native",
                     "chromium-port-foundation", "chromium-runtime-sdk"):
            with self.subTest(name=name):
                text = (WORKFLOWS / (name + ".yml")).read_text()
                # A comment may precede the branch line; inspect actual push
                # indentation rather than assuming the first line.
                push = re.split(r"(?m)^  [a-z_]+:", text.split("\n  push:\n", 1)[1], 1)[0]
                branch_line, = re.findall(r"(?m)^    branches: .*", push)
                self.assertIn(main, branch_line)
                self.assertNotIn(historical, branch_line)

    def test_v040_explicit_source_and_artifacts_bind_same_merge(self):
        # The historical topic PR branch may keep its own head binding.
        # For the V0.4 main, use the actual GitHub merge commit everywhere.
        source = ("(github.event_name == 'pull_request' && "
                  "github.base_ref != 'work/v0.4.0-20261225' && "
                  "github.event.pull_request.head.sha) || github.sha")
        hosted_source = ("(github.event_name == 'pull_request' && "
                         "(github.base_ref != 'work/v0.4.0-20261225' || "
                         "github.event.pull_request.head.repo.full_name != github.repository) && "
                         "github.event.pull_request.head.sha) || github.sha")
        for name, expected_source, count in (("native-dynamic-sdk", source, 12),
                                              ("native-owner-executors", hosted_source, 8),
                                              ("chromium-runtime-sdk", hosted_source, 3)):
            with self.subTest(name=name):
                text = (WORKFLOWS / (name + ".yml")).read_text()
                self.assertEqual(text.count(expected_source), count)
                self.assertEqual(text.count("github.event.pull_request.head.sha"), count)
                self.assertNotIn("ref: ${{ github.event.pull_request.head.sha || github.sha }}", text)
        for name in ("linux-process-native", "chromium-port-foundation"):
            text = (WORKFLOWS / (name + ".yml")).read_text()
            self.assertNotIn("github.event.pull_request.head.sha", text)
            self.assertIn("git rev-parse HEAD HEAD^{tree}", text)

    def test_v040_dynamic_gate_admits_same_repo_pr_and_keeps_runner_isolated(self):
        text = (WORKFLOWS / "native-dynamic-sdk.yml").read_text()
        jobs = job_bodies(text)
        same_repo_main = ("github.base_ref == 'work/v0.4.0-20261225' && "
                          "github.event.pull_request.head.repo.full_name == github.repository")
        legacy_exclusion = ("github.base_ref != 'work/v0.4.0-20261225' && "
                            "github.base_ref != 'ci/resume-content-shell-3d694279-j10' && "
                            "(github.head_ref")
        main_push = ("github.event_name == 'push' && "
                     "github.ref == 'refs/heads/work/v0.4.0-20261225'")
        for name in ("host-contracts", "runtime-inputs", "qemu-inputs", "native-cases", "dynamic-sdk"):
            with self.subTest(name=name):
                gate, = re.findall(r"(?m)^    if: .*", jobs[name])
                self.assertIn(main_push, gate)
                self.assertIn(same_repo_main, gate)
                self.assertIn(legacy_exclusion, gate)
        self.assertIn("always() &&", jobs["dynamic-sdk"])
        self.assertIn("needs: [host-contracts, runtime-inputs, qemu-inputs, native-cases]", jobs["dynamic-sdk"])
        runner, = re.findall(r"(?m)^    runs-on: .*cyxia-timing-ubuntu24.*", text)
        # A V0.4 push does not inherit authorization for the historical host.
        self.assertIn("github.event_name == 'push'", runner)
        self.assertIn("github.ref == 'refs/heads/ci/resume-content-shell-3d694279-j10'", runner)
        self.assertIn("vars.CYXIA_TIMING_READY == 'true'", runner)
        self.assertTrue(runner.endswith("|| 'ubuntu-24.04' }}"))

    def test_v040_owner_cache_save_remains_trusted_push_only(self):
        text = (WORKFLOWS / "native-owner-executors.yml").read_text()
        guards = re.findall(r"(?m)^        if: .*cache-hit != 'true'.*", text)
        branch_guards = [guard for guard in guards if "github.ref ==" in guard]
        self.assertEqual(len(branch_guards), 3)
        for guard in branch_guards:
            self.assertIn("github.event_name == 'push' && github.ref == 'refs/heads/work/v0.4.0-20261225'", guard)

    def test_v040_specialized_workflows_keep_current_main_and_path_scope(self):
        main = "'work/v0.4.0-20261225'"
        expected_jobs = {
            "v0303-futex-candidate": {"futex-candidate"},
            "v0303-lac-security-host": {"lac-security-host"},
            "v0303-realtime-trial": {
                "rt-inputs", "rt-soft", "rt-strict", "rt-default", "rt-soft-reference"},
        }
        for name, expected in expected_jobs.items():
            with self.subTest(name=name):
                text = (WORKFLOWS / (name + ".yml")).read_text()
                header = text.partition("permissions:")[0]
                self.assertEqual(re.findall(r"(?m)^    branches: .*", header),
                                 [f"    branches: [{main}]"] * 2)
                path_blocks = re.findall(
                    r"(?m)^    paths:.*(?:\n      - .*)*", header)
                self.assertEqual(len(path_blocks), 2)
                self.assertEqual(path_blocks[0], path_blocks[1])
                self.assertIn(f".github/workflows/{name}.yml", path_blocks[0])
                self.assertIn("permissions:\n  contents: read", text)
                self.assertEqual(set(job_bodies(text)), expected)
                self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", text)
                self.assertNotIn("github.event.pull_request.head.sha", text)
                self.assertIn('test "$(git rev-parse HEAD)" = "$GITHUB_SHA"', text)
                self.assertIn("git rev-parse HEAD HEAD^{tree}", text)
                if name != "v0303-realtime-trial":
                    self.assertIn("if: github.event_name == 'push' || "
                                  "github.event.pull_request.head.repo.full_name == github.repository",
                                  text)

    def test_v040_futex_green_does_not_relabel_historical_red(self):
        text = (WORKFLOWS / "v0303-futex-candidate.yml").read_text()
        body = job_bodies(text)["futex-candidate"]
        self.assertIn("runs-on: ubuntu-24.04", body)
        self.assertIn("len(expected) >= 37 and len(actual) == len(expected)", body)
        self.assertIn("if status == 'ok'} == expected", body)
        historical = ("if: github.event_name == 'pull_request' && "
                      "github.base_ref == 'ci/resume-content-shell-3d694279-j10' && "
                      "(github.event.pull_request.number == 308 || "
                      "github.head_ref == 'work/v0303-unified-prs-20261214')")
        self.assertIn(historical, body.split(
            "Reproduce pre-fix behavior with identical inline test module (R301 only)", 1)[1])
        self.assertIn("37cb403aef003ee9f2ef2cf49c9b60478efd0dda", body)
        f12 = (WORKFLOWS / "v0303-f12-root-headroom.yml").read_text()
        self.assertIn("branches: ['ci/resume-content-shell-3d694279-j10']", f12)
        self.assertNotIn("work/v0.4.0-20261225", f12)
        self.assertIn("github.event.pull_request.number == 313", f12)
        self.assertIn("e8e0b37b857409d3db89e4a6b68288ba8c105c8d", f12)
        self.assertIn("9411b25788f766d84949885fe49dde862b2cbac1", f12)

    def test_v040_realtime_gate_and_dedicated_runner_remain_separate(self):
        text = (WORKFLOWS / "v0303-realtime-trial.yml").read_text()
        jobs = job_bodies(text)
        same_repo = ("github.event_name == 'pull_request' && "
                     "github.event.pull_request.head.repo.full_name == github.repository")
        main = ("github.event_name != 'pull_request' && "
                "github.ref == 'refs/heads/work/v0.4.0-20261225'")
        for name in ("rt-inputs", "rt-soft-reference"):
            with self.subTest(name=name):
                gate, = re.findall(r"(?m)^    if: .*", jobs[name])
                self.assertIn(same_repo, gate)
                self.assertIn(main, gate)
        self.assertIn("workflow_dispatch:", text.partition("permissions:")[0])
        summary = jobs["rt-soft-reference"]
        self.assertIn("always() &&", summary)
        self.assertIn("needs:\n      - rt-inputs\n      - rt-soft\n      - rt-strict\n      - rt-default",
                      summary)
        self.assertIn("row['result'] != 'success'", summary)
        runner, = re.findall(r"(?m)^    runs-on: .*", jobs["rt-default"])
        self.assertEqual(runner,
                         "    runs-on: ${{ github.event_name == 'push' && "
                         "github.ref == 'refs/heads/ci/resume-content-shell-3d694279-j10' && "
                         "vars.CYXIA_TIMING_READY == 'true' && "
                         "'cyxia-timing-ubuntu24' || 'ubuntu-24.04' }}")
        for name in ("rt-inputs", "rt-soft", "rt-strict", "rt-soft-reference"):
            self.assertIn("runs-on: ubuntu-24.04", jobs[name])
        self.assertIn("formal_verdict=false", jobs["rt-inputs"])
        self.assertIn("python3 -B tools/verify_r712_consumer.py --require-full-default", jobs["rt-default"])
        header = text.partition("permissions:")[0]
        for path in ("tools/qemu_darwin_threads.py", "tools/r712_catalog.py",
                     "tools/verify_r712_consumer.py", "docs/design/v0.4/r7.12/**",
                     "docs/implementation/r710_implementation_binding.csv"):
            with self.subTest(path=path):
                self.assertEqual(header.count(f"      - '{path}'"), 2)


class UbuntuDependencyInputs(unittest.TestCase):
    """Execute the real shell helper with offline package-manager endpoints."""

    PROFILES = {
        "build": "make ninja-build pkg-config libglib2.0-dev libpixman-1-dev libfdt-dev python3-venv openssl".split(),
        "runtime": "libglib2.0-0t64 libpixman-1-0 libfdt1 openssl".split(),
        "compiler": ["clang"],
        "build-network": "clang make ninja-build pkg-config libglib2.0-dev libpixman-1-dev libfdt-dev libslirp-dev python3-venv".split(),
    }

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.calls = self.root / "calls.jsonl"
        programs = {
            "dpkg-query": """import os, sys
if sys.argv[-1] in os.environ.get('APT_TEST_INSTALLED', '').split():
    print('installed', end='')
else:
    sys.exit(1)
""",
            "sudo": """import json, os, sys
with open(os.environ['APT_TEST_CALLS'], 'a') as output:
    output.write(json.dumps(sys.argv[1:]) + '\\n')
sys.exit(int(os.environ['APT_TEST_UPDATE_EXIT']) if 'update' in sys.argv else 0)
""",
        }
        for name, program in programs.items():
            path = self.bin / name
            path.write_text(f"#!{sys.executable}\n" + program)
            path.chmod(0o755)

    def invoke(self, profile, installed=(), update_exit=0, keyring=True):
        self.calls.write_text("")
        # The CI keyring is a host input, not a repository-owned file. Model
        # its presence without installing Ubuntu keys on the test host.
        command = """test() {
  if [[ "$#" == 2 && "$1" == -s && "$2" == /usr/share/keyrings/ubuntu-archive-keyring.gpg ]]; then
    [[ "$APT_TEST_KEYRING" == present ]]; return
  fi
  builtin test "$@"
}
source "$1" "$2"
"""
        result = subprocess.run([
            "bash", "-c", command, "dependency-test",
            str(ROOT / "tools/native_owner_qemu_deps.sh"), profile,
        ], text=True, capture_output=True, env={
            **os.environ, "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
            "RUNNER_TEMP": str(self.root), "APT_TEST_CALLS": str(self.calls),
            "APT_TEST_INSTALLED": " ".join(installed),
            "APT_TEST_UPDATE_EXIT": str(update_exit),
            "APT_TEST_KEYRING": "present" if keyring else "missing",
        }, timeout=10)
        return result, [json.loads(line) for line in self.calls.read_text().splitlines()]

    def test_profiles_preserve_packages_and_isolate_both_apt_operations(self):
        for profile, packages in self.PROFILES.items():
            with self.subTest(profile=profile):
                result, calls = self.invoke(profile)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(len(calls), 2)
                for call in calls:
                    self.assertEqual(call[0], "apt-get")
                    self.assertIn("Dir::Etc::sourceparts=-", call)
                    self.assertIn("Acquire::AllowInsecureRepositories=false", call)
                    source_option, = [arg for arg in call if arg.startswith("Dir::Etc::sourcelist=")]
                    source = Path(source_option.split("=", 1)[1])
                    self.assertEqual(source.parent, self.root)
                    text = source.read_text()
                    self.assertIn("URIs: https://archive.ubuntu.com/ubuntu", text)
                    self.assertIn("URIs: https://security.ubuntu.com/ubuntu", text)
                    self.assertEqual(text.count("Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg"), 2)
                    self.assertNotIn("microsoft", text)
                    self.assertNotIn("--allow-unauthenticated", call)
                    self.assertNotIn("trusted=yes", text)
                self.assertIn("update", calls[0])
                self.assertEqual(calls[1][calls[1].index("--no-install-recommends") + 1:], packages)

    def test_existing_packages_are_not_reinstalled_and_complete_hosts_skip_apt(self):
        packages = self.PROFILES["build-network"]
        result, calls = self.invoke("build-network", installed=packages[:-1])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[-1][calls[-1].index("--no-install-recommends") + 1:], packages[-1:])
        result, calls = self.invoke("build-network", installed=packages, keyring=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [])

    def test_failed_update_never_proceeds_to_install_or_alternate_sources(self):
        result, calls = self.invoke("build", update_exit=100)
        self.assertEqual(result.returncode, 100)
        self.assertEqual(len(calls), 1)
        self.assertIn("update", calls[0])

    def test_missing_keyring_or_unknown_profile_cannot_call_apt(self):
        for profile, keyring in (("build", False), ("unknown", True), ("", True)):
            with self.subTest(profile=profile, keyring=keyring):
                result, calls = self.invoke(profile, keyring=keyring)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
