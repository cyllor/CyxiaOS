"""Fault evidence cannot be replaced by a guest marker or CPU stop ACK."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_chromium_window_native import native_argv, validate_native_record


HIGH = 0xFFFFFFC000000000
MAGIC = 0x43595857494E4E01


def fixture(case=0, cpus=1):
    identity = {
        "case": case, "normal": 0x40201000, "bridge": 0x40204000,
        "maintenance": 0x40205000, "leaf": 0x40203000,
        "fixture": 0x40600000, "load_pc": HIGH + 0x40310000,
        "store_pc": HIGH + 0x40311000, "root_pc": HIGH + 0x40312000,
        "empty": 0x40208000,
        "stack_base": HIGH + 0x40F00000, "stack_top": HIGH + 0x41100000,
    }
    leaf = identity["fixture"] | 0x0060000000000F03
    copy_leaf = leaf | 0x80
    words = [0] * 32
    words[:15] = [MAGIC, 1, case, 3, cpus, 0, identity["normal"],
                  identity["bridge"], identity["maintenance"], identity["leaf"],
                  identity["fixture"], 0x3F, copy_leaf, leaf, 0]
    target = {0: 0, 1: HIGH + identity["leaf"], 2: HIGH + 0x80000000,
              3: HIGH + 0x80001000, 4: HIGH + 0xC0000000,
              5: 0, 6: 0, 7: HIGH + 0x100000000}[case]
    pc = identity["store_pc"] if case == 1 else identity["load_pc"] if case in (2, 3, 4, 7) else identity["root_pc"] if case in (5, 6) else 0
    root = identity["bridge"] if case == 5 else identity["maintenance"] if case == 6 else identity["normal"]
    words[15:21] = [target, pc, root, identity["empty"], 0x3C0, 0x2B5593599]
    esr = 0xF2000733 if case in (5, 6) else 0x9600004F if case == 1 else 0x96000005 if case in (4, 7) else 0x96000007 if case in (2, 3) else 0
    if case in (1, 2, 3, 4, 7):
        words[21:27] = [1, 4, esr, target, pc, root]
    if case == 7:
        words[3], words[14] = 4, leaf
    scratch = [2, 4 if case in (5, 6) else 16, HIGH + 0x41000000,
               pc, esr, target, 0 if case in (5, 6) else 0x57330000 if case == 0 else 44]
    slots = [0, leaf if case == 7 else 0]
    return identity, words, scratch, slots


def validate(parts, cpus=1):
    identity, words, scratch, slots = parts
    return validate_native_record(
        struct.pack("<32Q", *words) + bytes(4096 - 256),
        struct.pack("<7Q", *scratch), struct.pack("<2Q", *slots), identity, cpus)


class NativeWindowEvidenceTests(unittest.TestCase):
    def test_stdio_transport_changes_only_the_owned_qmp_endpoint(self):
        common = ("/qemu", Path("/window.elf"), 256, "/private/qmp", 4)
        unix = native_argv(*common)
        stdio = native_argv(*common, qmp_stdio=True)
        index = unix.index("-qmp") + 1
        self.assertEqual(unix[index], "unix:/private/qmp,server=on,wait=off")
        self.assertEqual(stdio[index], "stdio")
        self.assertEqual(unix[:index] + unix[index + 1:], stdio[:index] + stdio[index + 1:])
        self.assertEqual(stdio[stdio.index("-serial") + 1], "chardev:cyxlog")
        self.assertEqual(stdio[stdio.index("-nic") + 1], "none")
        self.assertNotIn("-drive", stdio)
        self.assertFalse(any("unix:" in arg for arg in stdio))

    def test_success_faults_and_active_lease_have_distinct_evidence(self):
        for case in range(8):
            with self.subTest(case=case):
                result = validate(fixture(case))
                self.assertEqual(result["case"], case)
                self.assertEqual(result["window_closed"], case != 7)
                self.assertFalse(result["table_pages_reclaimed"])
                self.assertEqual(result["normal_dispatch"], case in (1, 2, 3, 4, 7))

    def test_four_cpu_inventory_does_not_expand_window_coverage(self):
        result = validate(fixture(2, 4), 4)
        self.assertEqual(result["window_cpu"], 0)
        with self.assertRaisesRegex(ValueError, "CPU topology"):
            validate(fixture(2, 4), 1)

    def test_cpu_ack_cannot_close_a_live_window_or_retire_pages(self):
        parts = fixture(7)
        parts[3][1] = 0
        with self.assertRaisesRegex(ValueError, "retained lease"):
            validate(parts)
        parts = fixture(0)
        parts[3][1] = parts[1][13]
        with self.assertRaisesRegex(ValueError, "closed slots"):
            validate(parts)

    def test_full_prelude_and_no_unauthorized_return_are_required(self):
        for word, value in [(0, 0), (1, 2), (3, 2), (11, 0x1F), (27, 1), (31, 1)]:
            with self.subTest(word=word):
                parts = fixture(1)
                parts[1][word] = value
                with self.assertRaises(ValueError):
                    validate(parts)

    def test_esr_far_elr_and_root_are_bound_to_the_expected_instruction(self):
        for case in (1, 2, 4, 5, 6, 7):
            for section, index in [(1, 15), (1, 16), (1, 17), (1, 18), (2, 3), (2, 4)]:
                with self.subTest(case=case, section=section, index=index):
                    parts = fixture(case)
                    parts[section][index] ^= 0x1000
                    with self.assertRaises(ValueError):
                        validate(parts)
        parts = fixture(1)
        parts[2][5] += 8
        parts[1][24] += 8
        with self.assertRaisesRegex(ValueError, "FAR"):
            validate(parts)

    def test_bridge_and_maintenance_must_bypass_ordinary_dispatch(self):
        for case in (5, 6):
            parts = fixture(case)
            parts[1][21] = 1
            with self.assertRaisesRegex(ValueError, "ordinary dispatch"):
                validate(parts)
            parts = fixture(case)
            parts[2][1], parts[2][6] = 16, 44
            with self.assertRaisesRegex(ValueError, "direct vector"):
                validate(parts)

    def test_truncated_extra_or_nonzero_reserved_evidence_is_rejected(self):
        parts = fixture(1)
        identity, words, scratch, slots = parts
        record = struct.pack("<32Q", *words) + bytes(4096 - 256)
        tail = struct.pack("<7Q", *scratch)
        leaves = struct.pack("<2Q", *slots)
        for changed in (record[:-1], record + b"\0", record[:-1] + b"\1"):
            with self.assertRaises(ValueError):
                validate_native_record(changed, tail, leaves, identity, 1)
        with self.assertRaises(ValueError):
            validate_native_record(record, tail[:-1], leaves, identity, 1)
        with self.assertRaises(ValueError):
            validate_native_record(record, tail, leaves + b"\0", identity, 1)

    def test_fault_record_requires_the_actual_linked_boot_stack(self):
        for stack in (0, HIGH, HIGH + 0x41000008, HIGH + 0x41200000):
            with self.subTest(stack=stack):
                parts = fixture(6)
                parts[2][2] = stack
                with self.assertRaisesRegex(ValueError, "EL1 stack"):
                    validate(parts)


if __name__ == "__main__":
    unittest.main()
