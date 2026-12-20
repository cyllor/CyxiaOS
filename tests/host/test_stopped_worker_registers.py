"""Stopped CPU register sampling is optional evidence, never a guest oracle.

The runner cases execute the production run/stop path with synthetic QMP,
ELF layout, signatures and UART; they do not execute QEMU or a guest.
"""

import base64
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import v0303_linux_process_fixture as fixture
import file_worker_observation
import native_owner_native_ci
from tests.host import test_linux_process_fixture as baseline


REGISTERS = ("\r\n PC=ffffffc040123456 X00=0000000000000000\r\n"
             " SP=ffffffc040800000\r\nPSTATE=00000000000003c5 ---- EL1h\r\n")


class StoppedWorkerRegisterTests(unittest.TestCase):
    def capture(self, *, cpus=(3,), status=None, response=REGISTERS,
                fail_query=None, fail_register=None, expired=False):
        now, calls = [5.0 if expired else 1.0], []

        class Qmp:
            deadline = 5.0

            def execute(self, command, arguments=None):
                calls.append((command, arguments, self.deadline))
                if command == "query-status":
                    if fail_query is not None:
                        raise fail_query
                    return {"running": False, "status": "paused"} if status is None else status
                self_test.assertEqual(command, "human-monitor-command")
                if fail_register is not None:
                    raise fail_register
                return response

        self_test = self
        qmp = Qmp()
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(fixture.time, "monotonic", side_effect=lambda: now[0]):
            output = Path(directory)
            observed, errors = fixture.capture_stopped_worker_registers(qmp, output, cpus)
            files = {path.name: path.read_bytes() for path in output.iterdir()}
        self.assertEqual(qmp.deadline, 5.0)
        return observed, errors, files, calls

    def test_exact_cpu_and_original_crlf_bytes_are_retained(self):
        observed, errors, files, calls = self.capture()
        self.assertEqual(errors, {})
        self.assertEqual(calls, [("query-status", None, 5.0),
            ("human-monitor-command", {"command-line": "info registers", "cpu-index": 3}, 5.0)])
        evidence = observed["cpu_3"]
        self.assertIs(evidence["authoritative"], False)
        self.assertEqual(evidence["cpu_index"], 3)
        raw = REGISTERS.encode("utf-8")
        self.assertEqual(files[evidence["file"]], raw)
        self.assertEqual(evidence["bytes"], len(raw))
        self.assertEqual(evidence["sha256"], sha256(raw).hexdigest())

    def test_empty_registration_emits_no_qmp_command(self):
        self.assertEqual(self.capture(cpus=()), ({}, {}, {}, []))

    def test_registration_requires_exact_bounded_unique_cpu_integers(self):
        for cpus in ([3], None, "3", (True,), (3.0,), (-1,), (4,), (3, 3), tuple(range(5))):
            with self.subTest(cpus=cpus):
                observed, errors, files, calls = self.capture(cpus=cpus)
                self.assertEqual((observed, files, calls), ({}, {}, []))
                self.assertTrue(errors)

    def test_only_explicit_false_running_allows_register_command(self):
        for status in ({}, {"running": True}, {"running": 0}, {"running": "false"}, [], False):
            with self.subTest(status=status):
                observed, errors, files, calls = self.capture(status=status)
                self.assertEqual((observed, files), ({}, {}))
                self.assertTrue(errors)
                self.assertEqual([call[0] for call in calls], ["query-status"])

    def test_query_error_never_falls_back_to_registers(self):
        for error in (RuntimeError("unsupported query-status"), TimeoutError("shared deadline")):
            with self.subTest(error=str(error)):
                observed, errors, files, calls = self.capture(fail_query=error)
                self.assertEqual((observed, files), ({}, {}))
                self.assertTrue(errors)
                self.assertEqual(len(calls), 1)

    def test_expired_allowance_cannot_send_any_optional_command(self):
        observed, errors, files, calls = self.capture(expired=True)
        self.assertEqual((observed, files, calls), ({}, {}, []))
        self.assertTrue(errors)

    def test_register_error_is_single_attempt_and_not_retried(self):
        for error in (RuntimeError("unsupported CPU index"), TimeoutError("shared deadline")):
            with self.subTest(error=str(error)):
                observed, errors, files, calls = self.capture(fail_register=error)
                self.assertEqual((observed, files), ({}, {}))
                self.assertTrue(errors)
                self.assertEqual(len(calls), 2)

    def test_register_output_requires_exact_string_and_bounded_utf8_bytes(self):
        class StringSubclass(str):
            pass
        for response in (None, {}, b"PC=0", StringSubclass(REGISTERS),
                         "x" * (64 * 1024 + 1), "\u00e9" * (32 * 1024 + 1), "\ud800"):
            with self.subTest(type=type(response).__name__, length=len(response) if response is not None else None):
                observed, errors, files, calls = self.capture(response=response)
                self.assertEqual((observed, files), ({}, {}))
                self.assertTrue(errors)
                self.assertEqual(len(calls), 2)

    def test_bounded_unrecognized_output_is_retained_with_capture_error(self):
        observed, errors, files, _ = self.capture(response="unknown command: info registers\r\n")
        self.assertTrue(errors)
        evidence = observed["cpu_3"]
        self.assertIs(evidence["authoritative"], False)
        self.assertEqual(files[evidence["file"]], b"unknown command: info registers\r\n")


class StoppedWorkerRegisterRunTests(unittest.TestCase):
    def run_fixture(self, *, passed=False, fail_stop=False, status=None,
                    response=REGISTERS, register_error=None, raw_delay=0.0,
                    query_delay=0.0, register_delay=0.0,
                    include_failure_only=False, fail_optional=None,
                    malformed_optional=None, fail_mandatory=False,
                    failure_register_cpus=(3,), timeout=1):
        parsed, symbols = baseline.TerminalDiagnosticTests.layout()
        base = parsed["segments"][0]
        for name, offset, size in ((fixture.REPORT_SYMBOL, 0x100, 96),
                ("V0303_LINUX_PROCESS_DIAGNOSTIC", 0x200, 72),
                (fixture.UNMAP_DIAGNOSTIC_SYMBOL, 0x300, 320)):
            symbols[name] = {"va": base["va"] + offset, "pa": base["pa"] + offset, "size": size}
        extra_reports = {}
        if include_failure_only:
            extra_reports = {"original-mandatory": ("TEST_ORIGINAL_MANDATORY", 8),
                             **file_worker_observation.REPORTS}
            for index, (name, size) in enumerate(extra_reports.values()):
                offset = 0x10000 + index * 0x4000
                symbols[name] = {"va": base["va"] + offset, "pa": base["pa"] + offset, "size": size}
                base["mem"] = max(base["mem"], offset + size)
        report = baseline.LinuxProcessEvidenceTests().wire(state=4 if passed else 3)
        control = baseline.LinuxProcessCaptureTests.frame(b"CYXIA_CONTROL_PLANE a=0 b=0 c=1\n")
        now, calls, sent_control = [0.0], [], [False]
        process = SimpleNamespace(returncode=None, poll=lambda: None)

        class Qmp:
            deadline = None
            transcript = []
            running = True

            def receive(self, deadline):
                return {"QMP": {}}

            def execute(self, command, arguments=None):
                calls.append((command, arguments, self.deadline, now[0], self.running))
                if self.deadline is not None and now[0] >= self.deadline:
                    raise TimeoutError("QMP capture deadline")
                if command == "stop":
                    if fail_stop:
                        raise OSError("synthetic stop failure")
                    self.running = False
                elif command == "cont":
                    self.running = True
                elif command == "query-status":
                    self_test.assertFalse(self.running)
                    delay(query_delay)
                    return {"running": False} if status is None else status
                elif command == "human-monitor-command":
                    if arguments["command-line"] == "info registers":
                        self_test.assertFalse(self.running)
                        self_test.assertIn(arguments["cpu-index"], failure_register_cpus)
                        delay(register_delay)
                        if register_error is not None:
                            raise register_error
                        return response
                    self_test.assertTrue(self.running)
                    return baseline.LinuxProcessTerminalRunTests.inline_dump(report, symbols[fixture.REPORT_SYMBOL]["pa"])
                elif command == "ringbuf-read":
                    chunk = b"" if sent_control[0] else control
                    sent_control[0] = True
                    return base64.b64encode(chunk).decode("ascii")
                elif command == "pmemsave":
                    self_test.assertFalse(self.running)
                    delay(raw_delay)
                    filename = Path(arguments["filename"]).name
                    if filename == "native-original-mandatory.bin" and fail_mandatory:
                        raise OSError("synthetic mandatory read failure")
                    if filename == "native-" + str(fail_optional) + ".bin":
                        raise OSError("synthetic optional read failure")
                    raw = report if arguments["val"] == symbols[fixture.REPORT_SYMBOL]["pa"] else bytes(arguments["size"])
                    if filename == "native-" + str(malformed_optional) + ".bin":
                        raw = b"\xff" * arguments["size"]
                    Path(arguments["filename"]).write_bytes(raw)
                return {}

        def delay(amount):
            now[0] += amount if qmp.deadline is None else min(amount, max(0.0, qmp.deadline - now[0]))
            if qmp.deadline is not None and now[0] >= qmp.deadline:
                raise TimeoutError("QMP response timeout")

        def lookup(raw, name, loads):
            if name not in symbols:
                raise ValueError("missing symbol " + name)
            return symbols[name]

        def shutdown(proc, connection):
            calls.append(("shutdown", None, qmp.deadline, now[0], qmp.running))
            proc.returncode = 0

        def verify_extra(captures, report):
            if include_failure_only:
                self.assertEqual(captures["original-mandatory"], bytes(8))
                self.assertFalse(set(captures) & set(file_worker_observation.REPORTS))
            return {}

        self_test, qmp = self, Qmp()
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            input_dir, output = root / "fixture", root / "capture"
            catalog = input_dir / "catalog"
            catalog.mkdir(parents=True)
            for name, raw in (("linux-process.elf", b"synthetic-linux"),
                              ("linux-process.sig", b"synthetic-signature"),
                              ("offline-config.bin", b"synthetic-config")):
                (catalog / name).write_bytes(raw)
            kernel, binary = root / "kernel", root / "qemu"
            kernel.write_bytes(b"synthetic-linux synthetic-config")
            binary.write_bytes(b"not an executable guest")
            source = ROOT / "tools/fixtures/v0303-linux-process.S"
            workload = SimpleNamespace(input_kind="ISOLATED_NATIVE_LINUX_PROCESS_TEST_INPUT",
                run_kind="NATIVE_QEMU_PROTECTED_LINUX_PROCESS", feature=fixture.FEATURE,
                source=source, judge_file=Path(fixture.__file__), extra_reports=extra_reports,
                optional_observation_reports=frozenset(file_worker_observation.REPORTS) if include_failure_only else frozenset(),
                failure_only_observation_reports=frozenset(file_worker_observation.REPORTS) if include_failure_only else frozenset(),
                failure_register_cpus=failure_register_cpus,
                contract=lambda raw, parsed: {"synthetic": True}, validate_inputs=lambda *a: None,
                observations=file_worker_observation.observations if include_failure_only else lambda raw: {},
                verify_extra=verify_extra, verify_report=fixture.verify_report)
            prepared = {"kind": workload.input_kind,
                "source_sha256": {str(source.relative_to(ROOT)): fixture.identity(source)["sha256"]},
                "workload_contract": {"synthetic": True}, "native_inputs": {}, "task_service_supply": {},
                "outputs": {"catalog/" + name: fixture.identity(catalog / name)
                            for name in ("linux-process.elf", "linux-process.sig", "offline-config.bin")}}
            (input_dir / "prepare.json").write_text(json.dumps(prepared))
            for target, replacement in (("decode", lambda raw: parsed), ("symbol", lookup),
                    ("verify_signature", lambda *a: None)):
                stack.enter_context(patch.object(fixture, target, side_effect=replacement))
            stack.enter_context(patch.object(fixture.genesis, "verify_image", return_value={}))
            stack.enter_context(patch.object(fixture.subprocess, "run", return_value=SimpleNamespace(returncode=0)))
            stack.enter_context(patch.object(fixture.subprocess, "check_output", return_value="synthetic QEMU"))
            stack.enter_context(patch.object(fixture.subprocess, "Popen", return_value=process))
            stack.enter_context(patch("qmp_stdio.PipeTransport", return_value=SimpleNamespace(close=lambda: None)))
            stack.enter_context(patch("run_qemu.Qmp", return_value=qmp))
            stack.enter_context(patch("v020_production_qemu.qemu_args", return_value=["synthetic-qemu"]))
            stack.enter_context(patch("v020_production_qemu.shutdown", side_effect=shutdown))
            stack.enter_context(patch.object(fixture.time, "monotonic", side_effect=lambda: now[0]))
            stack.enter_context(patch.object(fixture.time, "sleep", side_effect=lambda d: now.__setitem__(0, now[0] + d)))
            result = fixture.run(binary, kernel, input_dir, output, timeout=timeout, workload=workload)
            files = {p.name: p.read_bytes() for p in output.glob("failure-cpu-*-registers.txt")}
            self.last_snapshot_files = {p.name: p.read_bytes() for p in output.glob("native-*.bin")}
        self.assertIsNone(qmp.deadline)
        return result, files, calls, now[0]

    def test_fork_vm_registers_only_sample_failure_with_original_deadline(self):
        workload = native_owner_native_ci.NativeWorkload("runtime-fork-vm")
        self.assertEqual(getattr(workload, "failure_register_cpus", ()), (1, 2, 3))
        self.assertEqual(len(native_owner_native_ci.CASES), 14)
        for case in (*native_owner_native_ci.LEGACY_CASES, *native_owner_native_ci.DERIVATION_CASES):
            if case != "runtime-fork-vm":
                self.assertEqual(getattr(native_owner_native_ci.NativeWorkload(case),
                                         "failure_register_cpus", ()), ())
        cpus = workload.failure_register_cpus
        result, files, calls, _ = self.run_fixture(failure_register_cpus=cpus, timeout=60)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error"], "protected Linux process did not retire before the capture deadline")
        self.assertEqual(result["timeout_seconds"], 60)
        self.assertEqual(result["failure_worker_register_capture_errors"], {})
        register_calls = [call for call in calls if call[0] == "human-monitor-command"
                          and call[1]["command-line"] == "info registers"]
        self.assertEqual([call[1]["cpu-index"] for call in register_calls], list(cpus))
        self.assertEqual(set(files), {f"failure-cpu-{cpu}-registers.txt" for cpu in cpus})
        self.assertTrue(all(not call[4] for call in register_calls))
        names = [call[0] for call in calls]
        self.assertEqual(names.count("stop"), 1)
        self.assertNotIn("cont", names)
        self.assertGreater(names.index("query-status"),
                           max(i for i, name in enumerate(names) if name == "pmemsave"))
        stop_time = next(call[3] for call in calls if call[0] == "stop")
        self.assertLess(stop_time, 60.051)
        deadlines = {call[2] for call in calls if call[0] in ("pmemsave", "query-status")
                     or call in register_calls}
        self.assertEqual(deadlines, {stop_time + 5.0})

    def test_fork_vm_diagnostic_failures_never_change_original_verdict(self):
        cpus = native_owner_native_ci.NativeWorkload("runtime-fork-vm").failure_register_cpus
        for options in ({"passed": True}, {"fail_stop": True}, {"status": {"running": True}},
                        {"response": "unrecognized register format"},
                        {"raw_delay": 1.0}, {"register_delay": 2.0}):
            with self.subTest(options=options):
                result, files, calls, elapsed = self.run_fixture(
                    failure_register_cpus=cpus, timeout=60, **options)
                self.assertEqual(result["timeout_seconds"], 60)
                self.assertEqual(result["status"], "PASS" if options.get("passed") else "FAIL")
                self.assertNotIn("cont", [call[0] for call in calls])
                if options.get("passed") or options.get("fail_stop"):
                    self.assertEqual(files, {})
                    self.assertNotIn("query-status", [call[0] for call in calls])
                if not options.get("passed"):
                    self.assertEqual(result["error"], "protected Linux process did not retire before the capture deadline")
                    stop_time = next(call[3] for call in calls if call[0] == "stop")
                    self.assertLessEqual(elapsed, stop_time + 5.0)
                if "register_delay" in options:
                    self.assertEqual(set(files), {"failure-cpu-1-registers.txt", "failure-cpu-2-registers.txt"})
                    self.assertTrue(result["failure_worker_register_capture_errors"])

    def test_failed_runner_samples_cpu3_after_existing_raw_capture(self):
        result, files, calls, _ = self.run_fixture()
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error"], "protected Linux process did not retire before the capture deadline")
        self.assertEqual(result["failure_worker_register_capture_errors"], {})
        self.assertEqual(len(files), 1)
        names = [call[0] for call in calls]
        self.assertEqual(names.count("stop"), 1)
        self.assertNotIn("cont", names)
        self.assertEqual(names.count("query-status"), 1)
        query = names.index("query-status")
        self.assertLess(max(i for i, name in enumerate(names) if name == "pmemsave"), query)
        self.assertEqual(calls[query + 1][1], {"command-line": "info registers", "cpu-index": 3})
        self.assertFalse(any(call[4] for call in calls[query:query + 2]))
        deadlines = {call[2] for call in calls if call[0] == "pmemsave" or call[0] == "query-status"
                     or call[1] == {"command-line": "info registers", "cpu-index": 3}}
        self.assertEqual(len(deadlines), 1)
        self.assertAlmostEqual(deadlines.pop(), 6.0)

    def test_pass_does_not_add_status_or_register_sampling(self):
        result, files, calls, _ = self.run_fixture(passed=True)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(files, {})
        self.assertNotIn("failure_worker_registers", result)
        self.assertFalse(any(command == "query-status" or args == {"command-line": "info registers", "cpu-index": 3}
                             for command, args, *_ in calls))

    def test_stop_failure_never_queries_or_reads_registers(self):
        result, files, calls, _ = self.run_fixture(fail_stop=True)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("capture deadline", result["error"])
        self.assertEqual(files, {})
        self.assertNotIn("query-status", [call[0] for call in calls])

    def test_register_errors_and_oversize_do_not_replace_timeout_verdict(self):
        for options in ({"register_error": RuntimeError("unsupported")},
                        {"response": "x" * (64 * 1024 + 1)}, {"status": {"running": True}}):
            with self.subTest(options=list(options)):
                result, files, calls, _ = self.run_fixture(**options)
                self.assertEqual(result["status"], "FAIL")
                self.assertEqual(result["error"], "protected Linux process did not retire before the capture deadline")
                self.assertTrue(result["failure_worker_register_capture_errors"])
                self.assertEqual(files, {})
                self.assertNotIn("cont", [call[0] for call in calls])

    def test_existing_raw_exhaustion_skips_new_qmp_commands(self):
        result, files, calls, elapsed = self.run_fixture(raw_delay=1.0)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(result["failure_worker_register_capture_errors"])
        self.assertEqual(files, {})
        self.assertNotIn("query-status", [call[0] for call in calls])
        self.assertAlmostEqual(elapsed, 6.0)

    def test_query_and_register_timeouts_cannot_renew_five_second_allowance(self):
        for options in ({"query_delay": 5.0}, {"query_delay": 1.0, "register_delay": 5.0}):
            with self.subTest(options=options):
                result, files, calls, elapsed = self.run_fixture(**options)
                self.assertEqual(result["status"], "FAIL")
                self.assertIn("capture deadline", result["error"])
                self.assertTrue(result["failure_worker_register_capture_errors"])
                self.assertEqual(files, {})
                self.assertAlmostEqual(elapsed, 6.0)
                self.assertNotIn("cont", [call[0] for call in calls])

    def test_success_skips_all_seven_failure_only_reads_and_labels_them_unrequested(self):
        result, _, calls, _ = self.run_fixture(passed=True, include_failure_only=True)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(len(file_worker_observation.REPORTS), 7)
        filenames = [Path(args["filename"]).name for command, args, *_ in calls if command == "pmemsave"]
        for name in file_worker_observation.REPORTS:
            self.assertNotIn("native-" + name + ".bin", filenames)
            self.assertNotIn("native-" + name + ".bin", self.last_snapshot_files)
            self.assertEqual(result["native_observations"][name], {
                "authoritative": False, "capture_status": "NOT_REQUESTED_ON_SUCCESS_PATH"})
            self.assertNotIn(name, result["native_observation_capture_errors"])
        for name in ("report.bin", "diagnostic.bin", "unmap-diagnostic.bin", "native-original-mandatory.bin"):
            self.assertIn(name, filenames)

    def test_failed_snapshot_captures_seven_optional_and_original_mandatory_reads(self):
        result, _, calls, _ = self.run_fixture(include_failure_only=True)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error"], "protected Linux process did not retire before the capture deadline")
        reads = [(Path(args["filename"]).name, deadline, running)
                 for command, args, deadline, _, running in calls if command == "pmemsave"]
        filenames = [name for name, *_ in reads]
        for name, (_, size) in file_worker_observation.REPORTS.items():
            filename = "native-" + name + ".bin"
            self.assertEqual(filenames.count(filename), 1)
            self.assertEqual(len(self.last_snapshot_files[filename]), size)
            self.assertIs(result["native_observations"][name]["authoritative"], False)
            self.assertNotIn(name, result["native_observation_capture_errors"])
        for name in ("report.bin", "diagnostic.bin", "unmap-diagnostic.bin", "native-original-mandatory.bin"):
            self.assertEqual(filenames.count(name), 1)
        self.assertFalse(any(running for _, _, running in reads))
        self.assertEqual(len({deadline for _, deadline, _ in reads}), 1)

    def test_optional_read_and_format_errors_preserve_original_failed_verdict(self):
        for options in ({"fail_optional": "file-read-custody"},
                        {"malformed_optional": "file-worker-observation"},
                        {"malformed_optional": "cpu1-worker-observation"}):
            name = next(iter(options.values()))
            with self.subTest(options=options):
                result, _, calls, _ = self.run_fixture(include_failure_only=True, **options)
                self.assertEqual(result["status"], "FAIL")
                self.assertEqual(result["error"], "protected Linux process did not retire before the capture deadline")
                self.assertIn(name, result["native_observation_capture_errors"])
                filenames = [Path(args["filename"]).name for command, args, *_ in calls if command == "pmemsave"]
                for expected in file_worker_observation.REPORTS:
                    self.assertEqual(filenames.count("native-" + expected + ".bin"), 1)
                self.assertIn("native-original-mandatory.bin", self.last_snapshot_files)
                self.assertIn("unmap-diagnostic.bin", filenames)
                self.assertNotIn("cont", [call[0] for call in calls])

    def test_original_mandatory_read_failure_still_blocks_pass(self):
        result, _, calls, _ = self.run_fixture(passed=True, include_failure_only=True, fail_mandatory=True)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error"], "synthetic mandatory read failure")
        self.assertNotIn("native-original-mandatory.bin", self.last_snapshot_files)
        self.assertNotIn("cont", [call[0] for call in calls])


if __name__ == "__main__":
    unittest.main()
