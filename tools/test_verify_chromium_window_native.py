"""Fault evidence cannot be replaced by a guest marker or CPU stop ACK."""
import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_chromium_window_native import native_argv, validate_native_record
from verify_v020_panic_stop import PAGE, RAM_BASE, READONLY_RAM_PAGE, check_empty_root, uart_timing
from chromium_window_native_ci import receipt_required_pass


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


class WindowTimingSeparationTests(unittest.TestCase):
    def test_exact_product_timeout_boundaries(self):
        for elapsed, status, severity in (
                (999, "PASS", None), (1000, "PASS", None), (1001, "FAIL", "record"),
                (1199, "FAIL", "record"), (1200, "FAIL", "general"),
                (1499, "FAIL", "general"), (1500, "FAIL", "severe")):
            with self.subTest(elapsed=elapsed):
                result = uart_timing(elapsed, 100000)
                self.assertEqual((result["status"], result["severity"]), (status, severity))
                self.assertFalse(result["blocking"])
        historical = uart_timing(9530397 - 2724669, 62500000)
        self.assertEqual(historical["severity"], "severe")
        self.assertAlmostEqual(historical["excess_percent"], 988.91648)
        for elapsed, hz in ((-1, 100000), (1, 99)):
            with self.assertRaises(ValueError):
                uart_timing(elapsed, hz)

    def test_only_completed_required_checks_can_pass_with_a_timeout(self):
        dma = {"registered_mask": 0, "confirmed_mask": 0, "unknown_mask": 0,
               "complete": True, "devices": []}
        receipt = {"status": "FAIL", "required_status": "PASS",
                   "owner_uart": {"timing": uart_timing(1500, 100000)}, "dma": dma}
        self.assertTrue(receipt_required_pass(receipt, 0))
        self.assertFalse(receipt_required_pass(receipt, 1))
        for key in ("required_status", "owner_uart", "dma"):
            incomplete = dict(receipt)
            del incomplete[key]
            self.assertFalse(receipt_required_pass(incomplete, 0))
        self.assertFalse(receipt_required_pass(dict(receipt, required_status="FAIL"), 0))
        self.assertFalse(receipt_required_pass(dict(receipt, status="PASS"), 0))
        for invalid_dma in ({}, {"registered_mask": 0}, dict(dma, complete=False),
                            dict(dma, unknown_mask=1), dict(dma, confirmed_mask=1),
                            dict(dma, registered_mask=1), dict(dma, devices=[{}]),
                            dict(dma, registered_mask=False)):
            with self.subTest(dma=invalid_dma):
                self.assertFalse(receipt_required_pass(dict(receipt, dma=invalid_dma), 0))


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


class PanRawCustodyTests(unittest.TestCase):
    def run_capture(self, directory, *, root=None, alias=None, same=False, preexisting=False, legacy=False):
        root = bytes(PAGE) if root is None else root
        empty = RAM_BASE + PAGE
        alias = struct.pack("<Q", empty | READONLY_RAM_PAGE) if alias is None else alias
        calls = []
        root_path, leaf_path = directory / "root.bin", directory / "leaf.bin"
        if same:
            root_path = leaf_path
        if preexisting:
            root_path.write_bytes(b"old evidence")

        class Qmp:
            def execute(self, command, args):
                assert command == "pmemsave"
                calls.append(args.copy())
                Path(args["filename"]).write_bytes(root if args["size"] == PAGE else alias)
                return {}

        with patch("verify_v020_panic_stop.symbol", side_effect=lambda raw, name: {
                "empty_l1": {"pa": empty}, "ram_l3": {"pa": RAM_BASE + 4 * PAGE}}[name]):
            result = check_empty_root(b"", Qmp(), leaf_path,
                                      **({} if legacy else {"root_dump": root_path}))
        return result, calls, root_path, leaf_path

    def test_distinct_raw_files_and_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, calls, root, leaf = self.run_capture(Path(tmp))
            self.assertEqual(root.read_bytes(), bytes(PAGE))
            self.assertEqual(len(leaf.read_bytes()), 8)
            self.assertNotEqual(calls[0]["filename"], calls[1]["filename"])
            for name, path in (("root", root), ("alias", leaf)):
                record = result["raw_evidence"][name]
                self.assertEqual(record["bytes"], path.stat().st_size)
                self.assertEqual(record["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())

    def test_duplicate_and_preexisting_paths_fail_closed(self):
        for mode in ("same", "preexisting"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaisesRegex(ValueError, "PAN evidence path"):
                    self.run_capture(Path(tmp), **{mode: True})
                if mode == "preexisting":
                    self.assertEqual((Path(tmp) / "root.bin").read_bytes(), b"old evidence")

    def test_invalid_root_is_retained_and_alias_not_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            with self.assertRaisesRegex(ValueError, "not empty"):
                self.run_capture(directory, root=b"\x01" + bytes(PAGE - 1))
            self.assertEqual((directory / "root.bin").read_bytes()[0], 1)
            self.assertFalse((directory / "leaf.bin").exists())

    def test_invalid_alias_does_not_destroy_root(self):
        for bad in (bytes(8), bytes(7)):
            with self.subTest(size=len(bad)), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                with self.assertRaises(ValueError):
                    self.run_capture(directory, alias=bad)
                self.assertEqual((directory / "root.bin").read_bytes(), bytes(PAGE))
                self.assertEqual((directory / "leaf.bin").read_bytes(), bad)

    def test_legacy_scratch_contract_is_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, calls, root, leaf = self.run_capture(Path(tmp), legacy=True)
            self.assertFalse(root.exists())
            self.assertEqual(len(leaf.read_bytes()), 8)
            self.assertEqual(calls[0]["filename"], calls[1]["filename"])
            self.assertNotIn("raw_evidence", result)


if __name__ == "__main__":
    unittest.main()
