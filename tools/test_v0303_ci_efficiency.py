"""CI routing and cache contracts. No runner or network is required."""

from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest

from tools import v0303_ci_scope as scope

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"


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
        self.assertFalse("apt-get" in text, "development must not read runner-global apt sources")
        self.assertEqual(text.count("bash tools/native_owner_qemu_deps.sh compiler"), 2)
        self.assertEqual(text.count("bash tools/native_owner_qemu_deps.sh build-network"), 2)

    def test_required_jobs_run_without_path_or_job_filters(self):
        text = (WORKFLOWS / "v0302-development.yml").read_text()
        self.assertNotIn("paths", text.partition("permissions:")[0])
        for job in ("host", "native-builds", "reference-registers"):
            body = text.split("\n  " + job + ":\n", 1)[1].split("    steps:", 1)[0]
            self.assertNotIn("if:", body)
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
                self.assertEqual(text.count("uses: ./.github/actions/cargo-cache"), sum(
                    "cargo fetch --locked" in job for job in text.split("\n    steps:\n")))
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
