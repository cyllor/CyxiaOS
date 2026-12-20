"""Independent checks for the signed ET_EXEC input and its report-only verifier."""

from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import v0303_linux_process_fixture as process
from v0303_linux_exec_fixture import ExecWorkload
from v0303_linux_thread_fixture import ThreadWorkload


class LinuxExecFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trial = ExecWorkload()
        clang = shutil.which(os.environ.get("CYXIA_CC", "clang"))
        rustc = shutil.which(os.environ.get("RUSTC", "rustc"))
        if not clang or not rustc or not shutil.which("openssl"):
            raise unittest.SkipTest("the signed fixture requires clang, rustc and OpenSSL")
        temporary = tempfile.TemporaryDirectory(prefix="cyx-elf-exec-")
        cls.addClassCleanup(temporary.cleanup)
        cls.work = Path(temporary.name)
        cls.prepared = process.prepare(cls.work / "input", Path(clang), Path(rustc),
                                       workload=cls.trial)
        cls.catalog = cls.work / "input/catalog"
        cls.raw = (cls.catalog / "linux-process.elf").read_bytes()
        cls.parsed = process.decode(cls.raw)
        _, _, cls.thread = ThreadWorkload().compile(
            Path(clang), process.native_fixture.toolchain_bin() / "rust-lld", cls.work / "thread.elf")

    def test_real_elf_contains_the_unchanged_thread_body_and_new_stack_contract(self):
        self.assertEqual(self.parsed["kind"], 2)
        self.assertEqual(self.parsed["entry"], 0x01001000)
        self.assertEqual(self.parsed["machine"], 183)
        self.assertLessEqual(len(self.raw), 65536)
        load, = self.parsed["segments"]
        self.assertEqual((load["flags"], load["va"], load["offset"]), (5, 0x01000000, 0))
        body = process.symbol(self.raw, "linux_thread_body", [load])
        offset = body["va"] - load["va"]
        code = self.raw[offset:offset + body["size"]]
        self.assertEqual(sha256(code).hexdigest(), self.thread["compiled_success_sha256"])
        contract = self.trial.contract(self.raw, self.parsed)
        self.assertEqual(contract, self.prepared["workload_contract"])
        self.assertEqual(contract["initial_stack_words"],
                         [0, 0, 0, 3, 0x01000040, 4, 56, 5, 1, 6, 4096, 9, 0x01001000, 0, 0])
        self.assertEqual(contract["compiled_success_svc_numbers"],
                         [172, 178, 220, 221, 260, 222, 96, 96, 96, 94])
        with self.assertRaises(ValueError):
            ThreadWorkload().contract(self.raw, self.parsed)
        pie = (self.work / "thread.elf").read_bytes()
        with self.assertRaises(ValueError):
            self.trial.contract(pie, process.decode(pie))

    def test_changed_headers_checks_table_or_calls_are_rejected(self):
        def reject(raw):
            with self.assertRaises(ValueError):
                self.trial.contract(raw, process.decode(raw))

        segment, = self.parsed["segments"]
        table = process.symbol(self.raw, "expected_stack", [segment])["va"] - segment["va"]
        first_svc = self.raw.index(struct.pack("<I", 0xd4000001), 4096)
        changes = [(16, 3), (18, 62), (24, 4), (32, 72), (64, 2), (64, 3),
                   (68, 7), (72, 1), (80, 4), (112, 8),
                   (self.parsed["section_offset"] + 64 + 4, 4),
                   (first_svc - 4, 0), (first_svc, 0)]
        for offset, byte in changes:
            with self.subTest(offset=offset, byte=byte):
                raw = bytearray(self.raw)
                raw[offset] = byte
                reject(raw)
        for offset in (*range(4096, 4096 + 52, 4), *range(table, table + 120, 8)):
            with self.subTest(offset=offset):
                raw = bytearray(self.raw)
                raw[offset] ^= 1
                reject(raw)
        reject(self.raw + bytes(65536))

    def test_production_stage_with_verified_input_and_default_posix(self):
        catalog = self.catalog
        message = catalog / "linux-process-to-sign.bin"
        expected = (process.LINUX_LABEL + sha256((catalog / "offline-config.bin").read_bytes()).digest()
                    + sha256(self.raw).digest())
        self.assertEqual(message.read_bytes(), expected)
        process.verify_signature(process.PUBLIC_KEY, expected, (catalog / "linux-process.sig").read_bytes())
        binary = self.work / "stage-test"
        command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                   ROOT / "tests/host/linux_static_stage.rs", "-o", binary]
        for package in ("cyxia-posix", "sha2"):
            build = [os.environ.get("CARGO", "cargo"), "build", "--locked", "--offline",
                     "--lib", "-p", package, "--config", 'profile.dev.panic="unwind"',
                     "--message-format=json"]
            built = subprocess.run(build, cwd=ROOT, capture_output=True, text=True, timeout=240)
            self.assertEqual(built.returncode, 0, built.stderr + built.stdout[-3000:])
            name = package.replace("-", "_")
            artifact, = (row for row in map(json.loads, built.stdout.splitlines())
                         if row.get("reason") == "compiler-artifact" and row["target"]["name"] == name)
            if package == "cyxia-posix":
                self.assertIn("linux-static", artifact["features"])
                self.assertIn("linux-elf", artifact["features"])
            library, = (Path(path) for path in artifact["filenames"] if path.endswith(".rlib"))
            deps = library.parent if library.parent.name == "deps" else library.parent / "deps"
            command.extend(["--extern", f"{name}={library}", "-L", f"dependency={deps}"])
        env = dict(os.environ, CYX_TEST_EXEC=str(catalog / "linux-process.elf"),
                   CYX_TEST_PIE=str(self.work / "thread.elf"), CYX_TEST_SIGNED_MESSAGE=str(message))
        built = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(built.returncode, 0, built.stderr)
        ran = subprocess.run([binary, "--test-threads=1"], capture_output=True, text=True, timeout=30)
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertIn("4 passed", ran.stdout)
        print(ran.stdout)

    def test_task_grant_and_source_binding(self):
        self.assertIs(self.prepared["production_authority"], False)
        self.assertIs(self.prepared["guest_execution"], False)
        self.assertEqual(self.prepared["task_service_supply"]["case"], "linux-exec")
        self.assertEqual(self.trial.task_grant(), ThreadWorkload().task_grant())
        config = (self.catalog / "offline-config.bin").read_bytes()
        signature = (self.catalog / "linux-process.sig").read_bytes()
        signed = process.LINUX_LABEL + sha256(config).digest() + sha256(self.raw).digest()
        process.verify_signature(process.PUBLIC_KEY, signed, signature)
        with self.assertRaises(ValueError):
            process.verify_signature(process.PUBLIC_KEY, signed[:-1] + bytes([signed[-1] ^ 1]), signature)
        # Unit-test just the catalog embedding checks. No kernel or VM is claimed.
        task = b"".join((self.catalog / name).read_bytes() for name in
                        ("business-task-services.bin", "business-task-services.sig"))
        self.trial.validate_inputs(self.catalog, self.prepared, task + signature)
        with self.assertRaisesRegex(ValueError, "signature"):
            self.trial.validate_inputs(self.catalog, self.prepared, task)
        for path in (ThreadWorkload.source, ThreadWorkload.judge_file, self.trial.source):
            hashes = dict(self.prepared["source_sha256"])
            hashes[str(path.relative_to(ROOT))] = "00" * 32
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "source changed"):
                self.trial.validate_inputs(self.catalog, {**self.prepared, "source_sha256": hashes},
                                           task + signature)


class LinuxExecReportTests(unittest.TestCase):
    @staticmethod
    def report(exit_code=0):
        return struct.pack("<12Q", process.REPORT_MAGIC, 1, 4, 100, 9, 10, 1, 2, exit_code, 0, 0, 1)

    def test_alignment_and_each_stack_failure_cannot_retire_as_success(self):
        trial = ExecWorkload()
        for code in range(12, 28):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, "exit"):
                trial.verify_report(self.report(exit_code=code))

    def test_report_cli_requires_exact_clear_tid_and_cannot_attest_guest_execution(self):
        with tempfile.TemporaryDirectory(prefix="cyx-exec-report-") as directory:
            report = Path(directory) / "report.bin"
            cleared = Path(directory) / "native-cleared-tid.bin"
            report.write_bytes(self.report())
            command = [sys.executable, "-B", ExecWorkload.judge_file, "verify-report", "--report", report]
            for raw in (bytes(24), struct.pack("<3Q", 100, 8, 4), struct.pack("<3Q", 100, 9, 4)):
                cleared.write_bytes(raw)
                result = subprocess.run(command, capture_output=True, text=True, timeout=30)
                if raw == struct.pack("<3Q", 100, 9, 4):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout)["proof_class"], "REPORT_ONLY")
                else:
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("clear_tid", result.stderr)


if __name__ == "__main__":
    unittest.main()
