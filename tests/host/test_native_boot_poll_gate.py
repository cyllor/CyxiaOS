"""Keep active report polling outside the signed startup phase.

The real runner is exercised through its existing bounded UART/QMP seam.
These tests establish command order and verdict preservation, not QEMU timing.
"""
import unittest

from tests.host import test_linux_process_fixture as existing


class NativeBootPollGateTests(unittest.TestCase):
    def setUp(self):
        self.runner = existing.LinuxProcessTerminalRunTests()

    @staticmethod
    def control(*, generation=1, seq=1):
        return existing.LinuxProcessCaptureTests.frame(
            f"CYXIA_CONTROL_PLANE a=0 b=0 c={generation}\n".encode(), seq=seq)

    def test_active_reads_start_only_after_complete_boot_frame(self):
        control = self.control()
        result, commands, elapsed = self.runner.run_fixture(
            [b"", b"", control[:-2], control[-2:]], host_qmp_timing=True)
        self.assertEqual(result["status"], "PASS")
        names = [name for name, _ in commands]
        first = names.index("human-monitor-command")
        self.assertEqual(names[:first].count("ringbuf-read"), 4)
        self.assertEqual(names.count("human-monitor-command"), 1)
        self.assertAlmostEqual(elapsed, 0.15)
        self.assertEqual(self.runner.last_report_files["report-latest.bin"],
                         self.runner.last_report_files["report.bin"])
        self.assertFalse(any(name == "pmemsave" and running
                             for name, _, _, _, running in self.runner.last_qmp_attempts))

    def test_boot_gate_uses_original_total_deadline_then_stopped_capture(self):
        result, commands, elapsed = self.runner.run_fixture([])
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error"],
                         "protected Linux process did not retire before the capture deadline")
        self.assertAlmostEqual(elapsed, 1.0)
        names = [name for name, _ in commands]
        self.assertNotIn("human-monitor-command", names)
        self.assertNotIn("report-latest.bin", self.runner.last_report_files)
        self.assertIn("report.bin", self.runner.last_report_files)
        self.assertEqual(names.count("stop"), 1)
        self.assertNotIn("cont", names)
        stopped = [row for row in self.runner.last_qmp_attempts
                   if row[0] == "pmemsave" and not row[4]]
        self.assertEqual(len(stopped), 8)
        self.assertEqual({row[2] for row in stopped}, {elapsed + 5.0})
        self.assertEqual(set(result["terminal_observations"]),
                         {"cpu_0", "cpu_1", "cpu_2", "cpu_3", "stop"})

    def test_delayed_gate_does_not_restart_deadline_or_change_poll_period(self):
        result, commands, elapsed = self.runner.run_fixture(
            [b""] * 4 + [self.control()],
            live_report=existing.LinuxProcessEvidenceTests().wire(state=3))
        self.assertEqual(result["status"], "FAIL")
        self.assertAlmostEqual(elapsed, 1.0)
        polls = [row[3] for row in self.runner.last_qmp_attempts
                 if row[0] == "human-monitor-command"]
        self.assertEqual(len(polls), 16)
        self.assertAlmostEqual(polls[0], 0.2)
        for prior, current in zip(polls, polls[1:]):
            self.assertAlmostEqual(current - prior, 0.05)
        self.assertEqual([name for name, _ in commands].count("stop"), 1)

    def test_early_terminal_marker_preempts_polling_and_retains_evidence(self):
        for marker in (b"PANIC_STOP\n", b"V020_STARTUP state=SECURE_DEGRADED\n"):
            with self.subTest(marker=marker):
                raw = existing.LinuxProcessCaptureTests.frame(marker)
                result, commands, elapsed = self.runner.run_fixture([b"", raw])
                self.assertEqual(result["status"], "FAIL")
                self.assertTrue(result["terminal_failure"]["validated_uart_frame"])
                self.assertEqual(result["terminal_failure"]["phase"], "before_linux_retirement")
                self.assertAlmostEqual(elapsed, 0.05)
                names = [name for name, _ in commands]
                self.assertNotIn("human-monitor-command", names)
                self.assertEqual(names.count("stop"), 1)
                self.assertNotIn("cont", names)
                self.assertIn("report.bin", self.runner.last_report_files)
                self.assertEqual(set(result["terminal_observations"]),
                                 {"cpu_0", "cpu_1", "cpu_2", "cpu_3", "stop"})

    def test_observation_gate_does_not_replace_original_epoch_or_retirement_oracles(self):
        for control, report, message in (
            (self.control(generation=2), None, "control-plane OFF at this boot epoch"),
            (self.control(), existing.LinuxProcessEvidenceTests().wire(exit_code=125),
             "kernel conservatively closed"),
            (self.control(), existing.LinuxProcessEvidenceTests().wire(vm_live_pages=1),
             "retains VM obligations"),
        ):
            with self.subTest(message=message):
                result, commands, _ = self.runner.run_fixture(
                    [b"", control], stopped_report=report)
                self.assertEqual(result["status"], "FAIL")
                self.assertIn(message, result["error"])
                # The original complete-frame snapshot stops once; a failed
                # stopped oracle then takes its separate terminal snapshot.
                self.assertEqual([name for name, _ in commands].count("stop"), 2)


if __name__ == "__main__":
    unittest.main()
