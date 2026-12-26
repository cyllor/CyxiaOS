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
                    self.assertIn("github.ref == 'refs/heads/work/v0.4.0-20261225'", step["if"])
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
        (self.source / "build/build.ninja").write_bytes(b"fixed build recipe\n")
        (self.source / "build/meson-info").mkdir()
        (self.source / "build/meson-info/intro-compilers.json").write_bytes(b"compiler identity")
        (self.source / "build/compile_commands.json").symlink_to(root / "tools/qemu/test.patch")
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

    def test_post_build_observation_is_bound_optional_and_does_not_distribute_files(self):
        manifest = self.dist / self.inputs.MANIFEST
        receipt = json.loads(manifest.read_text())
        observation = receipt["build_observation"]
        self.assertFalse(observation["authoritative"])
        self.assertEqual(observation["interpretation"],
                         "POST_BUILD_DIGESTS_NOT_INVOCATION_OR_REPRODUCIBILITY_PROOF")
        files = observation["generated_files"]
        self.assertEqual(files["build.ninja"], {
            "status": "OBSERVED", "bytes": len(b"fixed build recipe\n"),
            "sha256": sha256(b"fixed build recipe\n").hexdigest()})
        self.assertEqual(files["meson-info/intro-compilers.json"]["sha256"],
                         sha256(b"compiler identity").hexdigest())
        self.assertEqual(files["compile_commands.json"], {"status": "UNAVAILABLE"})
        self.assertEqual(files["meson-info/intro-buildoptions.json"], {"status": "UNAVAILABLE"})
        self.assertEqual(set(observation["path_tools"]), set(self.inputs.PATH_TOOLS))
        self.assertNotIn(str(self.source), json.dumps(observation))
        # Optional fields neither expand the distribution nor grant authority.
        self.assertEqual(set(p.name for p in self.dist.iterdir()),
                         {self.inputs.BINARY, self.inputs.PACK, *self.inputs.LOGS, self.inputs.MANIFEST})
        receipt["build_observation"]["generated_files"]["build.ninja"]["sha256"] = "0" * 64
        self.inputs.build_ci.write_json(manifest, receipt)
        self.assertNotEqual(self.inputs.verify(self.dist), self.digest)
        with self.assertRaises(ValueError):
            self.restore()
        self.assertFalse(self.target.exists())
        # Legacy exact producer receipts remain compatible.
        del receipt["build_observation"]
        self.inputs.build_ci.write_json(manifest, receipt)
        self.digest = self.inputs.verify(self.dist)
        self.restore()
        self.assertFalse((self.target / "build/build.ninja").exists())
        self.assertNotIn("build_observation", json.loads((self.evidence / self.inputs.MANIFEST).read_text()))

    def test_observed_tool_missing_or_oversize_remains_non_gating(self):
        build = self.source / "build"
        tool = build / "fake-cc"
        tool.write_bytes(b"test executable")
        with patch.object(self.inputs.shutil, "which", side_effect=lambda name: str(tool) if name == "cc" else None):
            observation = self.inputs.build_observation(self.source)
        self.assertEqual(observation["path_tools"]["cc"], {
            "status": "OBSERVED", "bytes": 15, "sha256": sha256(b"test executable").hexdigest()})
        self.assertEqual(observation["path_tools"]["ld"], {"status": "UNAVAILABLE"})
        with patch.object(self.inputs, "MAX_OBSERVED_BYTES", 4):
            self.assertEqual(self.inputs.observed_digest(tool), {"status": "UNAVAILABLE"})

    def test_relocated_build_directory_never_exports_generated_hashes(self):
        build = self.source / "build"
        relocated = self.source.parent / "relocated-build"
        build.rename(relocated)
        build.symlink_to(relocated, target_is_directory=True)
        fake_tool = self.source.parent / "fake-tool"
        fake_tool.write_bytes(b"tool")
        with patch.object(self.inputs.shutil, "which", side_effect=lambda name: str(fake_tool) if name == "cc" else None):
            observation = self.inputs.build_observation(self.source)
        self.assertEqual(observation["generated_files"],
                         {name: {"status": "UNAVAILABLE"} for name in self.inputs.BUILD_FILES})
        self.assertEqual(observation["path_tools"]["cc"]["sha256"], sha256(b"tool").hexdigest())
        self.assertNotIn(str(relocated), json.dumps(observation))

    def test_meson_projection_is_allowlisted_and_bound_to_raw_digest(self):
        build = self.source / "build"
        path = build / self.inputs.MESON_OPTIONS_FILE
        def row(name, value, section="core", kind="combo", machine="any"):
            return {"name": name, "value": value, "section": section, "type": kind,
                    "machine": machine, "description": "/sensitive/private", "choices": ["/private/path"]}
        rows = [
            row("buildtype", "release"), row("optimization", "3"),
            row("debug", False, kind="boolean"), row("b_lto", True, "base", "boolean"),
            row("b_lto_threads", 0, "base", "integer"), row("b_ndebug", "if-release", "base"),
            row("b_pie", True, "base", "boolean"), row("default_library", "static"),
            row("foreign-option", "/private/sensitive"), row("c_args", ["-Dsecret=private"], "compiler", "array"),
            row("subproject:buildtype", "debug"), row(":buildtype", "debug"),
            row("strip", "true", kind="boolean"), row("unity_size", True, kind="integer"),
            row("unity", "/malicious/path"), row("b_pch", True, "base", "boolean", "host"),
        ]
        path.write_text(json.dumps(rows))
        full = self.inputs.build_observation(self.source)
        projection = full["meson_unqualified_options"]
        self.assertEqual(projection["status"], "OBSERVED")
        options = projection["options"]
        self.assertEqual(set(options), set(self.inputs.MESON_OPTIONS))
        for name, value in (("buildtype", "release"), ("optimization", "3"), ("debug", False),
                            ("b_lto", True), ("b_lto_threads", 0), ("b_ndebug", "if-release"),
                            ("b_pie", True), ("default_library", "static")):
            self.assertEqual(options[name], {"status": "OBSERVED", "value": value})
        for name in ("strip", "unity_size", "unity", "b_pch", "b_lto_mode"):
            self.assertEqual(options[name], {"status": "UNAVAILABLE"})
        for secret in ("private", "foreign-option", "c_args", "subproject:buildtype", "/malicious"):
            self.assertNotIn(secret, json.dumps(projection))
        identity = full["generated_files"][self.inputs.MESON_OPTIONS_FILE]
        self.assertEqual(identity["sha256"], sha256(path.read_bytes()).hexdigest())
        path.write_text(json.dumps(list(reversed(rows))))
        self.assertEqual(self.inputs.build_observation(self.source)["meson_unqualified_options"], projection)
        self.assertEqual(self.inputs.meson_option_projection(build, identity), {"status": "UNAVAILABLE"})

    def test_meson_projection_rejects_malformed_duplicate_unsafe_and_large(self):
        build = self.source / "build"
        path = build / self.inputs.MESON_OPTIONS_FILE
        good = {"name": "debug", "value": True, "section": "core", "machine": "any",
                "type": "boolean", "description": "debug"}
        for raw in (b"not json", b"{}", b"[1]", b'[{"name": "x", "name": "debug"}]',
                    json.dumps([good, good]).encode()):
            with self.subTest(raw=raw):
                path.write_bytes(raw)
                result = self.inputs.build_observation(self.source)
                self.assertEqual(result["meson_unqualified_options"], {"status": "UNAVAILABLE"})
                self.assertEqual(result["generated_files"][self.inputs.MESON_OPTIONS_FILE]["sha256"],
                                 sha256(raw).hexdigest())
        path.write_bytes(json.dumps([good]).encode())
        with patch.object(self.inputs, "MAX_MESON_OPTIONS_BYTES", 4):
            self.assertEqual(self.inputs.build_observation(self.source)["meson_unqualified_options"],
                             {"status": "UNAVAILABLE"})
        moved = self.source.parent / "outside-options.json"
        path.rename(moved)
        path.symlink_to(moved)
        result = self.inputs.build_observation(self.source)
        self.assertEqual(result["meson_unqualified_options"], {"status": "UNAVAILABLE"})
        self.assertEqual(result["generated_files"][self.inputs.MESON_OPTIONS_FILE], {"status": "UNAVAILABLE"})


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
