"""Exercise the native owner CI handoff offline, using a tiny shallow Git checkout."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/native-owner-executors.yml"


class NativeOwnerWorkflowTests(unittest.TestCase):
    def setUp(self):
        try:
            import yaml
        except ImportError:
            if not shutil.which("ruby"):
                self.skipTest("workflow parsing requires PyYAML or Ruby")
            self.jobs = json.loads(subprocess.check_output([
                "ruby", "-rjson", "-ryaml", "-e",
                'puts JSON.generate(YAML.load_file(ARGV[0])["jobs"])', str(WORKFLOW)]))
        else:
            self.jobs = yaml.safe_load(WORKFLOW.read_text())["jobs"]

    def test_only_integration_pushes_publish_verified_input_caches(self):
        expected = {"native-owner-inputs/qemu", "native-owner-inputs/clang.tar.xz", "native-owner-provider/inputs"}
        writes = set()
        for job in self.jobs.values():
            for step in job.get("steps", []):
                action = step.get("uses", "").partition("@")[0]
                self.assertNotEqual(action, "actions/cache", "automatic writes include PR jobs")
                if action == "actions/cache/restore":
                    self.assertNotIn("github.event_name", step["with"]["key"])
                if action == "actions/cache/save":
                    self.assertIn("github.event_name == 'push'", step["if"])
                    self.assertIn("github.ref == 'refs/heads/ci/resume-content-shell-3d694279-j10'", step["if"])
                    writes.add(step["with"]["path"].split("/", 1)[1])
        self.assertEqual(writes, expected)

    def test_single_build_supplies_every_case_including_failed_job_reruns(self):
        from tools import native_owner_native_ci as native_ci

        jobs = self.jobs
        matrix = jobs["native-executors"]
        # Check exact membership so new cases cannot replace earlier coverage.
        expected = {
            "jit": ("v0303-native-owner-trial", "v0303-native-jit.S"),
            "jit-tombstone": ("v0303-jit-tombstone-trial", "v0303-native-jit-tombstone.S"),
            "runtime-fork": ("v0303-native-owner-trial", "v0303-native-runtime-fork.S"),
            "runtime-fork-vm": ("v0303-native-fork-vm-trial", "v0303-native-runtime-fork-vm.S"),
            "runtime-linux-fork": ("v0303-native-owner-trial", "v0303-native-runtime-linux-derivation.S"),
            "runtime-vfork": ("v0303-native-owner-trial", "v0303-native-runtime-linux-derivation.S"),
            "runtime-vfork-exec": ("v0303-native-owner-trial", "v0303-native-runtime-linux-derivation.S"),
            "runtime-arena": ("v0303-group-arena-trial", "v0303-native-arena.S"),
            "runtime-epoll": ("v0303-native-ipc-trial", "v0303-native-epoll.S"),
            "runtime-thread": ("v0303-native-owner-trial", "v0303-native-runtime-thread.S"),
            "runtime-continuation": ("v0303-native-owner-trial", "v0303-native-runtime-continuation.S"),
            "runtime-parallel": ("v0303-group-parallel-trial", "v0303-native-runtime-parallel.S"),
            "provider": ("v0303-native-owner-trial", "v0303-native-provider.cc"),
            "provider-dynamic": ("v0303-native-owner-trial", "v0303-native-provider.cc"),
        }
        self.assertCountEqual(matrix["strategy"]["matrix"]["case"], expected)
        self.assertCountEqual(native_ci.CASES, expected)
        for case, (feature, source) in expected.items():
            with self.subTest(case=case):
                work = native_ci.workload_for(case)
                self.assertEqual(work.case, case)
                self.assertEqual(work.feature, feature)
                self.assertEqual(work.source, ROOT / "tools/fixtures" / source)
                self.assertEqual(work.judge_file, native_ci.DRIVER)
                self.assertIn(native_ci.DRIVER, work.extra_sources)
                self.assertTrue(work.source.is_file())
        runner, = [step for step in matrix["steps"]
                   if "tools/native_owner_native_ci.py run" in step.get("run", "")]
        self.assertIn('--case "${{ matrix.case }}"', runner["run"])
        builders = [name for name, job in jobs.items()
                    if any("ninja -C build qemu-system-aarch64" in step.get("run", "")
                           for step in job.get("steps", []))]
        self.assertEqual(len(builders), 1)
        producer = builders[0]
        self.assertNotIn("strategy", jobs[producer], "A matrix would repeat the QEMU build")
        self.assertIn(producer, matrix["needs"])
        download, = [s for s in matrix["steps"] if s.get("uses", "").startswith("actions/download-artifact@")]
        # A failed-job-only rerun has a different run_attempt from the producer.
        self.assertEqual(download["with"]["name"], "${{ needs." + producer + ".outputs.artifact }}")
        self.assertNotIn("run-id", download["with"])
        self.assertNotIn("github-token", download["with"])


class QemuHandoffTests(unittest.TestCase):
    def setUp(self):
        from tools import native_owner_ci_inputs as inputs
        self.inputs = inputs
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.source = root / "build-source"
        self.dist = root / "dist"
        self.target = root / "consumer"
        self.evidence = root / "evidence"
        upstream = root / "upstream"
        upstream.mkdir()
        self.dist.mkdir()
        self.evidence.mkdir()
        (root / "tools/qemu").mkdir(parents=True)

        def git(directory, *args):
            return subprocess.check_output(["git", "-C", directory, *args], text=True).strip()

        git(upstream, "init", "-q")
        (upstream / "pc-bios").mkdir()
        (upstream / "pc-bios/firmware").write_bytes(b"firmware")
        (upstream / "pmu.c").write_text("before\n")
        git(upstream, "add", ".")
        for index in range(2):
            git(upstream, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgSign=false",
                "commit", "-q", "--allow-empty", "-m", str(index))
        git(root, "clone", "-q", "--depth=1", upstream.as_uri(), str(self.source))
        commit = git(self.source, "rev-parse", "HEAD")
        (self.source / "pmu.c").write_text("after\n")
        data = git(self.source, "diff", "--binary") + "\n"
        (root / "tools/qemu/test.patch").write_text(data)
        patches = {"test.patch": sha256(data.encode()).hexdigest()}
        self.enterContext(patch.multiple(inputs.build_ci, ROOT=root, QEMU_COMMIT=commit, QEMU_PATCHES=patches))
        (self.source / "build").mkdir()
        (self.source / "build/qemu-system-aarch64").write_bytes(b"binary")
        (self.source / "build/private").write_bytes(b"never distribute")
        for name in ("qemu-configure.log", "qemu-build.log"):
            (self.dist / name).write_text("fixture\n")
        self.inputs.package(self.source, self.dist)
        self.digest = self.inputs.verify(self.dist)

    def restore(self):
        self.inputs.restore(self.dist, self.target, self.evidence, self.digest)

    def test_offline_round_trip_restores_firmware_and_real_patch_checks(self):
        shutil.rmtree(self.source)
        for entry in self.dist.iterdir():
            entry.chmod(0o644)  # GitHub artifact downloads lose executable mode.
        self.restore()
        binary = self.target / "build/qemu-system-aarch64"
        self.assertEqual(binary.read_bytes(), b"binary")
        self.assertTrue(binary.stat().st_mode & 0o111)
        self.assertEqual((self.target / "pc-bios/firmware").read_bytes(), b"firmware")
        self.assertEqual((self.target / "pmu.c").read_text(), "after\n")
        self.assertFalse((self.target / "build/private").exists())
        self.assertNotIn("remote", (self.target / ".git/config").read_text())
        identity = self.inputs.build_ci.qemu_identity(self.target, binary)
        self.assertEqual(identity["binary_sha256"], sha256(b"binary").hexdigest())
        self.assertEqual((self.evidence / binary.name).read_bytes(), binary.read_bytes())
        self.assertTrue((self.evidence / "qemu-applied.patch").read_bytes())
        self.assertFalse((self.evidence / "qemu-source.pack").exists())

    def test_tampered_binary_pack_or_log_never_reaches_checkout(self):
        for name in ("qemu-system-aarch64", "qemu-source.pack", "qemu-configure.log"):
            with self.subTest(name=name):
                path = self.dist / name
                original = path.read_bytes()
                path.write_bytes(original + b"changed")
                with self.assertRaises(ValueError):
                    self.restore()
                self.assertFalse(self.target.exists())
                path.write_bytes(original)

    def test_unbound_or_replaced_manifest_rejected_before_checkout(self):
        for digest in (None, "", "0" * 64):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                self.inputs.restore(self.dist, self.target, self.evidence, digest)
        self.assertFalse(self.target.exists())

    def test_consumer_rejects_changed_patch_even_with_valid_package(self):
        (self.inputs.build_ci.ROOT / "tools/qemu/test.patch").write_text("bad patch\n")
        with self.assertRaises(ValueError):
            self.restore()
        self.assertFalse((self.target / "build/qemu-system-aarch64").exists())


class ClangHandoffTests(unittest.TestCase):
    def test_consumers_reverify_download_before_installing(self):
        import io
        import tarfile
        from tools import native_owner_ci_inputs as inputs

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            archive = root / "clang.tar.xz"
            with tarfile.open(archive, "w:xz") as tar:
                member = tarfile.TarInfo("bin/clang")
                member.size, member.mode = 4, 0o755
                tar.addfile(member, io.BytesIO(b"tool"))
            lock = root / "upstream.lock.json"
            spec = json.loads((ROOT / "ports/chromium/upstream.lock.json").read_text())
            spec["tools"]["clang"].update(archive_bytes=archive.stat().st_size,
                                           archive_sha256=sha256(archive.read_bytes()).hexdigest())
            lock.write_text(json.dumps(spec))
            inputs.install_clang(archive, root / "clang", root, lock)
            receipt = json.loads((root / "clang.json").read_text())
            self.assertEqual(receipt["actual_archive_sha256"], sha256(archive.read_bytes()).hexdigest())
            self.assertEqual(receipt["clang_sha256"], sha256(b"tool").hexdigest())
            self.assertEqual((root / "clang/bin/clang").read_bytes(), b"tool")
            archive.write_bytes(b"!" + archive.read_bytes()[1:])
            with self.assertRaisesRegex(ValueError, "SHA256"):
                inputs.install_clang(archive, root / "bad", root, lock)
            self.assertFalse((root / "bad").exists())
