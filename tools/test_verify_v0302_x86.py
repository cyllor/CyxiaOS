"""Control plane mode receipts must be complete, exact and unique."""
import unittest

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


if __name__ == "__main__":
    unittest.main()
