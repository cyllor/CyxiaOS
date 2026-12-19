"""Exercise RT QEMU handoff and the actual aggregate gate without a runner."""
import contextlib
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/v0303-realtime-trial.yml"


class RealtimeParallelWorkflowTests(unittest.TestCase):
    def setUp(self):
        body = WORKFLOW.read_text().split("\njobs:\n", 1)[1]
        boundaries = list(re.finditer(r"(?m)^  ([a-z0-9-]+):\n", body))
        self.jobs = {match.group(1): body[match.end():boundaries[index + 1].start()
                     if index + 1 < len(boundaries) else len(body)]
                     for index, match in enumerate(boundaries)}

    @staticmethod
    def scripts(job):
        # Extract literal shell blocks only. Full YAML syntax is checked by
        # actionlint; the regression itself needs no runner-specific packages.
        lines = job.splitlines()
        scripts = []
        for index, line in enumerate(lines):
            match = re.fullmatch(r"( +)run: \|[-+]?", line)
            if not match:
                continue
            indent = len(match.group(1)) + 2
            block = []
            for following in lines[index + 1:]:
                if following and not following.startswith(" " * indent):
                    break
                block.append(following)
            scripts.append(textwrap.dedent("\n".join(block)) + "\n")
        return scripts

    def test_independent_lanes_consume_the_correct_producer_variant(self):
        variants = {"rt-soft": "pmu", "rt-strict": "pmu", "rt-default": "production"}
        for lane, variant in variants.items():
            with self.subTest(lane=lane):
                job = self.jobs[lane]
                self.assertRegex(job, r"(?m)^    needs: rt-inputs$")
                self.assertIn("!cancelled()", job)
                self.assertNotIn("    strategy:", job)
                self.assertEqual(job.count("uses: actions/download-artifact@"), 1)
                self.assertIn("name: ${{ needs.rt-inputs.outputs." + variant + "_artifact }}", job)
                self.assertNotIn("run-id:", job)
                self.assertNotIn("github-token:", job)
                self.assertIn("RT_INPUTS_ATTEMPT: ${{ needs.rt-inputs.outputs.attempt }}", job)
                script = "\n".join(self.scripts(job))
                self.assertIn("realtime_ci_inputs.py restore --variant " + variant, script)
                self.assertNotIn("ninja -C", script)
                self.assertNotIn("git clone", script)

    def test_cold_start_counts_and_default_scenarios_survive_the_split(self):
        for lane, verifier in (("rt-soft", "verify_v0303_realtime.py"),
                               ("rt-strict", "verify_v0303_realtime_strict.py")):
            script = "\n".join(self.scripts(self.jobs[lane]))
            self.assertIn("for i in 1 2 3 4 5; do", script)
            self.assertIn(verifier + " --elf", script)
            self.assertIn('test "$failed" = 0', script)
            self.assertIn('>> "$out/exit-status.txt"', script)
        default = "\n".join(self.scripts(self.jobs["rt-default"]))
        self.assertIn("tools/verify_v0303_realtime_default.py run", default)
        self.assertIn("tests.host.test_v0303_realtime_default", default)
        self.assertNotIn("--case", default, "The default verifier must retain every ON/OFF/stop case")
        for lane in ("rt-soft", "rt-strict", "rt-default"):
            job = self.jobs[lane]
            self.assertEqual(job.count("uses: actions/upload-artifact@"), 1)
            self.assertRegex(job, r"uses: actions/upload-artifact@[^\n]+\n\s+if: always\(\)")

    def test_original_gate_fails_for_missing_skipped_failed_or_cancelled_jobs(self):
        gate = self.jobs["rt-soft-reference"]
        required = {"rt-inputs", "rt-soft", "rt-strict", "rt-default"}
        needs = gate.split("    needs:\n", 1)[1].split("    if:", 1)[0]
        self.assertEqual(set(re.findall(r"(?m)^\s+- ([a-z0-9-]+)$", needs)), required)
        self.assertIn("always()", gate)
        script, = self.scripts(gate)

        def execute(results):
            return subprocess.run(["bash", "-e", "-c", script], capture_output=True,
                                  env={**os.environ, "RT_JOB_RESULTS": json.dumps(results)})

        success = {name: {"result": "success"} for name in required}
        self.assertEqual(execute(success).returncode, 0)
        for name in required:
            for state in ("failure", "cancelled", "skipped"):
                with self.subTest(job=name, state=state):
                    results = {**success, name: {"result": state}}
                    self.assertNotEqual(execute(results).returncode, 0)
        self.assertNotEqual(execute({name: row for name, row in success.items()
                                     if name != "rt-strict"}).returncode, 0)

    def test_rt_inputs_fetch_is_bounded_audited_and_keeps_the_pinned_commit(self):
        job = self.jobs["rt-inputs"]
        self.assertIn("    timeout-minutes: 45\n", job)
        script = "\n".join(self.scripts(job))
        self.assertIn('python3 -B tools/realtime_ci_inputs.py fetch --source "$q" '
                      '--evidence artifacts/realtime-inputs/tools', script)
        self.assertNotIn("git clone", script)
        self.assertIn('test "$(git -C "$q" rev-parse HEAD)" = '
                      'f8ed81651e61d9c2166df6121ce2af0f44f06b3e', script)
        self.assertLess(script.index("realtime_ci_inputs.py fetch"),
                        script.index('git -C "$q" apply --check'))
        self.assertNotIn("continue-on-error", job)
        self.assertIn("            artifacts/realtime-inputs/\n", job)


class FetchClock:
    """Deterministic wall clock, monotonic clock and sleep hook for fetch()."""

    def __init__(self):
        self.value = 0.0
        self.sleeps = []

    def wall(self):
        return 1_700_000_000.0 + self.value

    def monotonic(self):
        return self.value

    def sleep(self, delay):
        self.sleeps.append(delay)
        self.value += delay


class RealtimeQemuFetchTests(unittest.TestCase):
    """Exercise bounded clone retries without any network dependency."""

    def setUp(self):
        from tools import realtime_ci_inputs as inputs
        self.inputs = inputs
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.upstream = self.root / "qemu"
        self.upstream.mkdir()
        self.git(self.upstream, "init", "-q")
        (self.upstream / "README").write_text("pinned upstream\n")
        self.git(self.upstream, "add", ".")
        self.commit(self.upstream, "upstream v10.2.2")
        self.pinned = self.git(self.upstream, "rev-parse", "HEAD")
        self.git(self.upstream, "tag", inputs.QEMU_TAG)
        self.enterContext(patch.multiple(inputs.build_ci, QEMU_COMMIT=self.pinned))
        self.target = self.root / "checkout"
        self.evidence = self.root / "evidence"
        self.clock = FetchClock()

    @staticmethod
    def git(directory, *args):
        return subprocess.check_output(["git", "-C", str(directory), *args], text=True).strip()

    def commit(self, directory, message):
        self.git(directory, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgSign=false", "commit", "-q", "--allow-empty", "-m", message)

    def fake_clone(self, outcomes):
        calls = []
        queue = list(outcomes)

        def run(command, timeout):
            calls.append({"command": list(command), "timeout": timeout,
                          "target_absent": not self.target.exists()})
            outcome = queue.pop(0)
            if outcome == "success":
                subprocess.run(["git", "clone", "-q", str(self.upstream), str(self.target)],
                               check=True)
                return 0, "Cloning into 'checkout'...\n", False
            if outcome == "timeout":
                self.target.mkdir(parents=True, exist_ok=True)
                return -9, "Cloning into 'checkout'...\n", True
            self.target.mkdir(parents=True, exist_ok=True)
            (self.target / "partial").write_text("partial checkout")
            return 128, outcome + "\n", False

        return run, calls

    def fetch(self, run, **options):
        output = io.StringIO()
        try:
            with contextlib.redirect_stdout(output):
                return self.inputs.fetch(self.target, self.evidence, run=run,
                                         sleep=self.clock.sleep, wall_clock=self.clock.wall,
                                         monotonic=self.clock.monotonic, **options)
        finally:
            self.console = output.getvalue()

    def test_transient_ssl_timeouts_retry_then_succeed_with_audit_log(self):
        self.assertEqual(self.inputs.QEMU_URL, "https://github.com/qemu/qemu.git")
        self.assertEqual(self.inputs.QEMU_TAG, "v10.2.2")
        failure = "fatal: unable to access 'https://github.com/qemu/qemu.git/': SSL connection timeout"
        run, calls = self.fake_clone([failure, failure, "success"])
        self.assertEqual(self.fetch(run), self.pinned)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(call["target_absent"] for call in calls),
                        "a partial checkout survived into the next attempt")
        self.assertEqual([call["timeout"] for call in calls], [self.inputs.FETCH_TIMEOUT] * 3)
        self.assertEqual(calls[0]["command"][:5], [
            "git", "-c", "http.lowSpeedLimit=1000", "-c", "http.lowSpeedTime=60"])
        self.assertEqual(calls[0]["command"][5:], [
            "clone", "--depth=1", "--single-branch", "--branch", self.inputs.QEMU_TAG,
            self.inputs.QEMU_URL, str(self.target)])
        self.assertEqual(self.clock.sleeps, [15.0, 45.0])
        self.assertEqual(self.git(self.target, "rev-parse", "HEAD"), self.pinned)
        log = (self.evidence / self.inputs.FETCH_LOG).read_text()
        self.assertEqual(log.count("SSL connection timeout"), 2)
        self.assertIn("attempt 1/3 result: outcome=failed exit_code=128", log)
        self.assertIn("attempt 3/3 result: outcome=succeeded exit_code=0", log)
        self.assertIn("retry: sleeping 15.0s before attempt 2/3", log)
        self.assertIn("retry: sleeping 45.0s before attempt 3/3", log)
        self.assertIn("RT QEMU fetch result: outcome=success commit=" + self.pinned, log)
        self.assertIn("SSL connection timeout", self.console)

    def test_exhausted_retries_fail_and_preserve_every_attempt(self):
        failure = "fatal: unable to access 'https://github.com/qemu/qemu.git/': SSL connection timeout"
        run, calls = self.fake_clone([failure, failure, failure])
        with self.assertRaisesRegex(ValueError, "exhausted 3 attempts"):
            self.fetch(run)
        self.assertEqual(len(calls), 3)
        self.assertEqual(self.clock.sleeps, [15.0, 45.0])
        self.assertFalse(self.target.exists())
        log = (self.evidence / self.inputs.FETCH_LOG).read_text()
        self.assertEqual(log.count("SSL connection timeout"), 3)
        self.assertIn("attempt 3/3 result: outcome=failed exit_code=128", log)
        self.assertIn("RT QEMU fetch result: outcome=exhausted; FAIL", log)
        self.assertNotIn("outcome=succeeded", log)
        self.assertIn("RT QEMU fetch result: outcome=exhausted; FAIL", self.console)

    def test_timed_out_attempt_is_recorded_then_retried(self):
        run, calls = self.fake_clone(["timeout", "success"])
        self.assertEqual(self.fetch(run), self.pinned)
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.clock.sleeps, [15.0])
        log = (self.evidence / self.inputs.FETCH_LOG).read_text()
        self.assertIn("attempt 1/3 result: outcome=timeout exit_code=-9 timed_out=true", log)
        self.assertIn("Cloning into 'checkout'...", log)
        self.assertIn("RT QEMU fetch result: outcome=success commit=" + self.pinned, log)

    def test_wrong_resolved_commit_is_fatal_without_retry(self):
        self.commit(self.upstream, "moved v10.2.2")
        moved = self.git(self.upstream, "rev-parse", "HEAD")
        run, calls = self.fake_clone(["success"])
        with self.assertRaisesRegex(ValueError, "pinned QEMU commit"):
            self.fetch(run)
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.clock.sleeps, [])
        log = (self.evidence / self.inputs.FETCH_LOG).read_text()
        self.assertIn("outcome=identity_mismatch resolved=" + moved + " expected=" + self.pinned, log)

    def test_attempt_and_budget_bounds_are_enforced_before_any_clone(self):
        run, calls = self.fake_clone([])
        invalid = (
            {"attempts": 0}, {"attempts": 6},
            {"attempts": 2, "delays": (15.0, 45.0)},
            {"attempts": 2, "delays": (-1.0,)},
            {"attempts": 2, "delays": (121.0,)},
            {"attempts": 2, "attempt_timeout": 0},
            {"attempts": 3, "attempt_timeout": 500.0},
        )
        for options in invalid:
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.fetch(run, **options)
        self.assertEqual(calls, [])
        self.target.mkdir()
        with self.assertRaisesRegex(ValueError, "must not already exist"):
            self.fetch(run)
        self.assertEqual(calls, [])

    def test_real_attempt_runner_captures_output_and_kills_on_timeout(self):
        code, output, timed_out = self.inputs._run_attempt(
            [sys.executable, "-c", "print('clone output', flush=True)"], 10)
        self.assertEqual((code, timed_out), (0, False))
        self.assertIn("clone output", output)
        started = time.monotonic()
        code, output, timed_out = self.inputs._run_attempt(
            [sys.executable, "-c", "import time; time.sleep(10)"], 0.5)
        self.assertTrue(timed_out)
        self.assertNotEqual(code, 0)
        self.assertLess(time.monotonic() - started, 5.0)

    def test_real_runner_fetches_the_pinned_tag_from_a_local_remote(self):
        with patch.object(self.inputs, "QEMU_URL", self.upstream.as_uri()):
            started = time.monotonic()
            with contextlib.redirect_stdout(io.StringIO()):
                commit = self.inputs.fetch(self.target, self.evidence)
        self.assertEqual(commit, self.pinned)
        self.assertEqual(self.git(self.target, "rev-parse", "HEAD"), self.pinned)
        self.assertIn("RT QEMU fetch result: outcome=success commit=" + self.pinned,
                      (self.evidence / self.inputs.FETCH_LOG).read_text())
        self.assertLess(time.monotonic() - started, 30.0)

    def test_fetch_cli_entry_accepts_only_source_and_evidence(self):
        argv = ["realtime_ci_inputs.py", "fetch", "--source", str(self.target),
                "--evidence", str(self.evidence)]
        with patch.object(sys, "argv", argv), patch.object(self.inputs, "fetch") as called:
            self.inputs.main()
        called.assert_called_once_with(self.target, self.evidence)
        with patch.object(sys, "argv", argv + ["--variant", "pmu"]), \
                patch.object(self.inputs, "fetch") as rejected, \
                self.assertRaisesRegex(ValueError, "fetch accepts"):
            self.inputs.main()
        rejected.assert_not_called()


class RealtimeQemuInputTests(unittest.TestCase):
    def setUp(self):
        from tools import realtime_ci_inputs as inputs
        self.inputs = inputs
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.project = self.root / "project"
        self.upstream = self.root / "upstream"
        self.metadata = self.root / "metadata"
        for directory in (self.project, self.upstream, self.metadata):
            directory.mkdir()
        self.git(self.upstream, "init", "-q")
        (self.upstream / "pc-bios").mkdir()
        (self.upstream / "pc-bios/firmware").write_bytes(b"firmware")
        for name in ("pmu.c", "cntpct.c"):
            (self.upstream / name).write_text("before\n")
        self.git(self.upstream, "add", ".")
        self.commit(self.upstream, "upstream")
        self.commit(self.upstream, "shallow tip")
        commit = self.git(self.upstream, "rev-parse", "HEAD")
        patch_dir = self.project / "tools/qemu"
        patch_dir.mkdir(parents=True)
        patches = {}
        for source_name, patch_name in (("pmu.c", "cyxia-per-vcpu-pmu.patch"),
                                        ("cntpct.c", "cyxia-mttcg-cntpct.patch")):
            (self.upstream / source_name).write_text("after\n")
            content = self.git(self.upstream, "diff", "--binary") + "\n"
            (patch_dir / patch_name).write_text(content)
            patches[patch_name] = sha256(content.encode()).hexdigest()
            self.git(self.upstream, "checkout", "--", source_name)
        self.git(self.project, "init", "-q")
        self.git(self.project, "add", ".")
        self.commit(self.project, "project inputs")
        source = self.git(self.project, "rev-parse", "HEAD")
        tree = self.git(self.project, "rev-parse", "HEAD^{tree}")
        for name in inputs.METADATA:
            (self.metadata / name).write_text("metadata\n")
        (self.metadata / "source.txt").write_text(source + "\n" + tree + "\n")
        self.enterContext(patch.multiple(inputs.build_ci, ROOT=self.project,
                                        QEMU_COMMIT=commit, QEMU_PATCHES=patches))
        self.enterContext(patch.dict(os.environ, GITHUB_SHA=source,
                                     GITHUB_RUN_ID="100", GITHUB_RUN_ATTEMPT="1"))

    @staticmethod
    def git(directory, *args):
        return subprocess.check_output(["git", "-C", str(directory), *args], text=True).strip()

    def commit(self, directory, message):
        self.git(directory, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgSign=false", "commit", "-q", "--allow-empty", "-m", message)

    def bundle(self, variant):
        source, dist = self.root / ("producer-" + variant), self.root / ("dist-" + variant)
        self.git(self.root, "clone", "-q", "--depth=1", self.upstream.as_uri(), str(source))
        for name in self.inputs.VARIANTS[variant]:
            self.git(source, "apply", str(self.project / "tools/qemu" / name))
        (source / "build").mkdir()
        (source / "build/qemu-system-aarch64").write_bytes(("binary-" + variant).encode())
        (source / "build/private").write_bytes(b"do not distribute")
        dist.mkdir()
        for name in self.inputs.LOGS:
            (dist / name).write_text("fixture\n")
        self.inputs.package(source, dist, self.metadata, variant)
        return source, dist, self.inputs.verify(dist, variant, "1")

    def restore(self, dist, variant, expected, attempt="1"):
        target = self.root / ("consumer-" + variant)
        self.inputs.restore(dist, target, self.root / ("evidence-" + variant),
                            variant, expected, attempt)
        return target

    def test_both_offline_variants_keep_distinct_patches_firmware_and_binary(self):
        for variant in self.inputs.VARIANTS:
            with self.subTest(variant=variant):
                source, dist, digest = self.bundle(variant)
                shutil.rmtree(source)
                for path in dist.iterdir():
                    path.chmod(0o644)
                target = self.restore(dist, variant, digest)
                self.assertEqual((target / "pmu.c").read_text(), "after\n")
                self.assertEqual((target / "cntpct.c").read_text(),
                                 "after\n" if variant == "production" else "before\n")
                self.assertEqual((target / "pc-bios/firmware").read_bytes(), b"firmware")
                binary = target / "build/qemu-system-aarch64"
                self.assertEqual(binary.read_bytes(), ("binary-" + variant).encode())
                self.assertTrue(binary.stat().st_mode & 0o111)
                self.assertFalse((target / "build/private").exists())
                self.assertNotIn("remote", (target / ".git/config").read_text())

    def test_tampered_bytes_and_metadata_are_rejected_before_checkout(self):
        _, dist, digest = self.bundle("pmu")
        for name in (self.inputs.BINARY, self.inputs.PACK, *self.inputs.LOGS, *self.inputs.METADATA):
            with self.subTest(file=name):
                path = dist / name
                before = path.read_bytes()
                path.write_bytes(before + b"changed")
                with self.assertRaises(ValueError):
                    self.restore(dist, "pmu", digest)
                self.assertFalse((self.root / "consumer-pmu").exists())
                path.write_bytes(before)

    def test_wrong_variant_source_run_attempt_and_manifest_are_rejected(self):
        _, dist, digest = self.bundle("pmu")
        with self.assertRaises(ValueError):
            self.restore(dist, "production", digest)
        for expected in (None, "", "0" * 64):
            with self.subTest(manifest=expected), self.assertRaises(ValueError):
                self.restore(dist, "pmu", expected)
        with self.assertRaises(ValueError):
            self.restore(dist, "pmu", digest, attempt="2")
        for key, value in (("GITHUB_RUN_ID", "200"), ("GITHUB_SHA", "0" * 40)):
            with self.subTest(binding=key), patch.dict(os.environ, {key: value}), self.assertRaises(ValueError):
                self.restore(dist, "pmu", digest)
        self.assertFalse((self.root / "consumer-pmu").exists())
        self.assertFalse((self.root / "consumer-production").exists())

    def test_failed_job_rerun_uses_the_actual_producer_attempt(self):
        _, dist, digest = self.bundle("pmu")
        with patch.dict(os.environ, GITHUB_RUN_ATTEMPT="2"):
            target = self.restore(dist, "pmu", digest, attempt="1")
        self.assertTrue((target / "build/qemu-system-aarch64").is_file())

    def test_changed_current_patch_and_symlink_distribution_are_rejected(self):
        _, dist, digest = self.bundle("pmu")
        binary = dist / self.inputs.BINARY
        binary.unlink()
        binary.symlink_to(self.metadata / "source.txt")
        with self.assertRaises(ValueError):
            self.restore(dist, "pmu", digest)
        self.assertFalse((self.root / "consumer-pmu").exists())
        binary.unlink()
        binary.write_bytes(b"binary-pmu")
        (self.project / "tools/qemu/cyxia-per-vcpu-pmu.patch").write_text("changed\n")
        with self.assertRaises(ValueError):
            self.restore(dist, "pmu", digest)
        self.assertFalse((self.root / "consumer-pmu/build/qemu-system-aarch64").exists())


if __name__ == "__main__":
    unittest.main()
