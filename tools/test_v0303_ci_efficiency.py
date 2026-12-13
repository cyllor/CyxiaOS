"""CI routing and cache contracts. No runner or network is required."""

from pathlib import Path
import subprocess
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

    def test_sync_push_is_not_a_second_validation_run(self):
        prep = (WORKFLOWS / "v0303-preparation.yml").read_text()
        self.assertIn("branches-ignore: ['validation/v0303-pr']", prep.partition("  pull_request:")[0])
        for name in ("v0302-development", "v0303-realtime-trial", "v0303-lac-security-host",
                     "chromium-runtime-sdk", "linux-process-native", "chromium-port-foundation"):
            text = (WORKFLOWS / (name + ".yml")).read_text()
            pushes = text.split("\n  push:\n", 1)[1].split("branches:", 1)[1].splitlines()[0]
            self.assertNotIn("validation/", pushes)

    def test_chromium_cache_does_not_skip_validation(self):
        text = (WORKFLOWS / "chromium-runtime-sdk.yml").read_text()
        self.assertLess(text.index("actions/cache/restore@"), text.index("sdk.fetch(cache)"))
        self.assertLess(text.index("runtime.assemble(cache"), text.index("actions/cache/save@"))
        self.assertIn("github.event_name == 'push' && steps.sdk-inputs.outputs.cache-hit != 'true'", text)
        self.assertEqual(text.count("path: artifacts/chromium-sdk/inputs"), 2)


if __name__ == "__main__":
    unittest.main()
