"""Control plane mode receipts must be complete, exact and unique."""
import signal
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import verify_v0302_x86 as v

from verify_v0302_x86 import cpu_receipts, verify_control_state


ON = b"CYXIA_CONTROL_PLANE enabled=true attachment=absent"
OFF = b"CYXIA_CONTROL_PLANE enabled=false attachment=absent"


class ControlState(unittest.TestCase):
    def test_boot_and_diagnostic_line_endings(self):
        verify_control_state(b"boot\n" + ON + b"\nprompt", "on")
        verify_control_state(b"status\r\n" + OFF + b"\r\nend", "off")

    def test_old_missing_duplicate_wrong_mode_and_wrong_attachment_fail(self):
        for serial in (b"AI_SYSTEM_END\n", ON, OFF + b"\n" + OFF,
                       OFF + b"\nCYXIA_CONTROL_PLANE", OFF.replace(b" enabled", b"\tenabled"),
                       OFF + b" synthetic=true", OFF.replace(b"absent", b"active")):
            with self.subTest(serial=serial), self.assertRaises(ValueError):
                verify_control_state(serial, "off")


def execution(label, cpu, calls):
    return (
        f"USER_{label} cpu={cpu} enters={calls} cancelled=0 preemptions=0 syscalls={calls} "
        "faults=0 last_pid=1 last_tid=1 entered_ns=1 returned_ns=2 local_syscalls=0 "
        "source=HPET_WALL cpu_billing=false\r\n"
    ).encode()


class CpuReceiptTests(unittest.TestCase):
    def setUp(self):
        self.boot = b"USER_CPU_READY slot=0 apic_id=1 generation=1\r\n"
        self.peer = b"USER_CPU_READY slot=1 apic_id=4 generation=2\r\n"
        self.calls = execution("BSP", 0, 2) + execution("AP", 1, 3)

    def test_binds_sparse_apic_ids_to_their_execution_slots(self):
        result = cpu_receipts(self.boot + self.peer + self.calls, 2)
        self.assertEqual(result["user_syscalls"], {0: 2, 1: 3})
        self.assertEqual(result["qualified_cpus"][1], {"slot": 1, "apic_id": 4, "generation": 2})

    def test_rejects_missing_duplicate_and_malformed_qualification(self):
        for inventory in (self.boot, self.boot + self.boot,
                          self.boot + self.peer.replace(b"generation=2", b"generation=1"),
                          self.boot + self.peer + b"USER_CPU_READY bad\r\n"):
            with self.subTest(inventory=inventory), self.assertRaisesRegex(ValueError, "inventory"):
                cpu_receipts(inventory + self.calls, 2)

    def test_requires_real_calls_from_a_qualified_application_cpu(self):
        with self.assertRaisesRegex(ValueError, "application CPU"):
            cpu_receipts(self.boot + self.peer + execution("BSP", 0, 2) + execution("AP", 1, 0), 2)


    def test_rejects_malformed_extra_execution_receipts(self):
        raw = self.boot + self.peer + self.calls
        for extra in (execution("AP", 1, 3).replace(b"faults=0", b"faults=bad"),
                      b"USER_AP cpu=2 bad\r\n", b"USER_BSP bad\n"):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "malformed CPU"):
                cpu_receipts(raw + extra, 2)

    def test_rejects_reversed_execution_receipt_times(self):
        raw = self.boot + self.peer + self.calls.replace(b"entered_ns=1", b"entered_ns=3")
        with self.assertRaisesRegex(ValueError, "time order"):
            cpu_receipts(raw, 2)

    def test_allows_equal_times_and_unqualified_idle_placeholder(self):
        raw = self.boot + self.peer + self.calls.replace(b"entered_ns=1", b"entered_ns=2")
        raw += execution("AP", 2, 0).replace(b"entered_ns=1 returned_ns=2", b"entered_ns=0 returned_ns=0")
        self.assertEqual(cpu_receipts(raw, 2)["user_syscalls"], {0: 2, 1: 3, 2: 0})


class BusinessTerminal(unittest.TestCase):
    def setUp(self):
        self.raw = (b"POSIX EL0 C program: PASS\r\n"
                    b"USER pid=1 Exited code=0 free_pages=64 fault=0x0 far=0x0\r\n"
                    b"USER IPC pair server=2 client=3 memory AI_DIRECT model=8193\n"
                    b"NATIVE_IPC_CLIENT_PASS\n"
                    b"USER pid=3 Exited code=0 free_pages=56 fault=0x0 far=0x0\n"
                    b"NATIVE_IPC_SERVER_PASS\n"
                    b"USER pid=2 Exited code=0 free_pages=64 fault=0x0 far=0x0\n"
                    b"AI_SYSTEM schema=1 architecture=x86_64 cpus=2 ram_bytes=1\n"
                    + ON + b"\nUSER_CPU_READY slot=0 apic_id=1 generation=1\n"
                    b"USER_CPU_READY slot=1 apic_id=4 generation=2\n"
                    + execution("BSP", 0, 2) + execution("AP", 1, 3) + b"AI_SYSTEM_END\r\n")

    def test_complete_business_terminal_and_partial_prompt(self):
        for tail in (b"", b"cyx", b"cyxia:/> "):
            with self.subTest(tail=tail):
                self.assertEqual(v.verify_business_terminal(self.raw + tail, 2, "on")["user_syscalls"],
                                 {0: 2, 1: 3})

    def test_ipc_pair_identity_and_order(self):
        pair = b"USER IPC pair server=2 client=3 memory AI_DIRECT model=8193\n"
        without = self.raw.replace(pair, b"")
        for raw in (without, self.raw.replace(pair, pair.replace(b"server=2 client=3", b"server=3 client=2")),
                    self.raw.replace(pair, pair.replace(b"server=2", b"server=8")),
                    self.raw.replace(pair, pair + pair), self.raw.replace(pair, b"NOT " + pair),
                    without + pair):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                v.verify_business_terminal(raw, 2, "on")

    def test_rejects_negation_duplication_truncation_and_late_receipts(self):
        for raw in (self.raw.replace(b"POSIX EL0", b"NOT POSIX EL0"),
                    self.raw.replace(b"NATIVE_IPC_CLIENT_PASS", b"NOT NATIVE_IPC_CLIENT_PASS"),
                    self.raw.replace(b"USER pid=1 Exited", b"NOT USER pid=1 Exited"),
                    self.raw.replace(b"AI_SYSTEM_END", b"AI_SYSTEM_END_INVALID"),
                    self.raw[:-1], self.raw + b"AI_SYSTEM_EN",
                    self.raw + b"USER pid=1 Exited code=9 free_pages=64 fault=0x0 far=0x0\n",
                    self.raw + b"AI_SYSTEM_END\n", self.raw + execution("AP", 1, 3),
                    self.raw.replace(b"USER_CPU_READY slot=1", b"BAD USER_CPU_READY slot=1")):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                v.verify_business_terminal(raw, 2, "on")


class HostTermination(unittest.TestCase):
    def run_child(self, action, expected, late=False):
        # Real child process; fake launch argv, not a QEMU or Guest proof.
        boot = b"CYXIA_OS_BOOT architecture=x86_64 profile=os-runtime\n" + ON + b"\ncyxia:/> "
        program = "import os,sys,signal,time\n" + action + f"\nos.write(1,{boot!r})\n"
        program += "sys.exit(7)\n" if action == "#early" else "time.sleep(10)\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            disk = root / "disk"
            disk.write_bytes(b"fixture")
            def check(serial, result):
                if action == "#early":
                    serial.vm.wait(timeout=1)
            def final(raw, result):
                if b"CONTRADICT" in raw:
                    raise ValueError("late contradiction")
            with mock.patch.object(v.os_x86, "launch_argv", return_value=[sys.executable, "-u", "-c", program]):
                result = v.execute(None, None, root / "out", 1, disk, 2, check,
                                   control_plane="on", final_check=final)
            self.assertEqual(result["status"], expected)
            if expected == "PASS":
                self.assertTrue(result["host_uart_eof"])
                self.assertTrue(result["host_terminate_requested"])
                self.assertFalse(result["host_forced_kill"])
            if late:
                self.assertEqual(result.get("error"), "late contradiction")
                self.assertIn(b"CONTRADICT", (root / "out" / "uart.log").read_bytes())
            return result

    def test_requested_signal_and_unexpected_exit(self):
        self.assertEqual(self.run_child("", "PASS")["host_returncode"], -signal.SIGTERM)
        self.assertEqual(self.run_child("#early", "FAIL")["host_returncode"], 7)
        self.assertEqual(self.run_child("signal.signal(signal.SIGTERM, lambda *a: sys.exit(7))", "FAIL")["host_returncode"], 7)

    def test_zero_exit_requires_bound_diagnostic_and_checks_late_bytes(self):
        self.run_child("signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))", "FAIL")
        handler = ('def stop(*a):\n os.write(2,f"qemu: terminating on signal 15 from pid {os.getppid()} (python3)\\n".encode())\n'
                   ' os.write(1,b"CONTRADICT\\n")\n sys.exit(0)\nsignal.signal(signal.SIGTERM,stop)')
        self.run_child(handler, "FAIL", late=True)

    def test_late_control_state_cannot_pass(self):
        for late in (b"\nCYXIA_CONTROL_PLANE enabled=false attachment=absent\n",
                     b"\nCYXIA_CONTROL_PLANE enabled=true attachment=absent\n",
                     b"\nCYXIA_CONTROL_PLANE enabled=true attachment=absent"):
            handler = ('def stop(*a):\n os.write(2,f"qemu: terminating on signal 15 from pid {os.getppid()} (python3)\\n".encode())\n'
                       f' os.write(1,{late!r})\n sys.exit(0)\nsignal.signal(signal.SIGTERM,stop)')
            with self.subTest(late=late):
                result = self.run_child(handler, "FAIL")
                self.assertTrue(result["host_uart_eof"])
                self.assertIn("control state", result["error"])

    def test_forced_kill_cannot_pass(self):
        result = self.run_child("signal.signal(signal.SIGTERM,signal.SIG_IGN)", "FAIL")
        self.assertTrue(result["host_forced_kill"])
        self.assertEqual(result["host_returncode"], -signal.SIGKILL)


if __name__ == "__main__":
    unittest.main()
