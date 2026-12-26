"""Synthetic ELF and stopped-reader controls, no guest execution evidence."""
from pathlib import Path
from types import SimpleNamespace
import struct
import sys
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from scratch_first_error_observation import discover, capture_scratch_first_error


def elf(*, flags=6, extent=8, info=0x11, missing=False, duplicate=False, odd=False, alias=False,
        alias_pa=None, duplicate_load=False):
    raw = bytearray(1024)
    names = [b"_ZN12cyxia_kernel3smp11scratch_blk" + field + b"17h0123456789abcdefE.0"
             for field in (b"15LAST_ERROR_CODE", b"17LAST_ERROR_SECTOR", b"15LAST_ERROR_SITE")]
    strings = b"\0"
    offsets = []
    for name in names:
        offsets.append(len(strings))
        strings += name + b"\0"
    struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, b"\x7fELF\x02\x01\x01".ljust(16, b"\0"),
                     2, 183, 1, 0x1000, 64, 768, 0, 64, 56, 2 if alias_pa is not None or duplicate_load else 1, 64, 4, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, flags, 0, 0x1000, 0x2000, 0, 2048, 8)
    if alias_pa is not None:
        # A second, different virtual mapping overlaps the physical object
        # independently of the symbol's original virtual address.
        struct.pack_into("<IIQQQQQQ", raw, 120, 1, 6, 0, 0x4000, alias_pa, 0, 8, 8)
    elif duplicate_load:
        struct.pack_into("<IIQQQQQQ", raw, 120, 1, flags, 0, 0x1000, 0x2000, 0, 2048, 8)
    count = 2 if missing else 3
    for i in range(count):
        va = 0x1040 + (0 if alias else 8 * i) + (1 if odd else 0)
        struct.pack_into("<IBBHQQ", raw, 216 + 24 * i, offsets[i], info, 0, 1, va, extent)
    if duplicate:
        struct.pack_into("<IBBHQQ", raw, 216 + 24 * count, offsets[0], info, 0, 1, 0x1080, extent)
        count += 1
    raw[320:320 + len(strings)] = strings
    struct.pack_into("<IIQQQQIIQQ", raw, 832, 0, 8, 3, 0x1000, 0, 2048, 0, 0, 8, 0)
    struct.pack_into("<IIQQQQIIQQ", raw, 896, 0, 2, 0, 0, 192, 24 * (count + 1), 3, 1, 8, 24)
    struct.pack_into("<IIQQQQIIQQ", raw, 960, 0, 3, 0, 0, 320, len(strings), 0, 0, 1, 0)
    return bytes(raw)


class ScratchFirstErrorControls(unittest.TestCase):
    def test_discover_exact_defined_objects(self):
        self.assertEqual(set(discover(elf())), {"code", "sector", "site"})
        for kwargs in ({"flags": 4}, {"flags": 7}, {"extent": 4}, {"info": 0x12},
                       {"missing": True}, {"duplicate": True}, {"odd": True}, {"alias": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                discover(elf(**kwargs))

    def test_physical_pt_load_overlap_rejects_different_virtual_mapping(self):
        self.assertEqual(set(discover(elf(alias_pa=0x2900))), {"code", "sector", "site"})
        for alias_pa in (0x2040, 0x203c):
            with self.subTest(alias_pa=alias_pa), self.assertRaisesRegex(ValueError, "physical overlap"):
                discover(elf(alias_pa=alias_pa))
        with self.assertRaisesRegex(ValueError, "unique writable"):
            discover(elf(duplicate_load=True))

    def run_capture(self, *, values=(6, 33016, 13, 6, 33016, 13), running=False, expired=False):
        commands = []
        reads = []
        def execute(name):
            commands.append(name)
            return {"running": running}
        qmp = SimpleNamespace(deadline=time.monotonic() + (-1 if expired else 30), execute=execute)
        deadline = qmp.deadline
        def capture(filename, location):
            self.assertEqual(location["size"], 8)
            reads.append(filename)
            value = values[len(reads) - 1]
            return value if isinstance(value, bytes) else struct.pack("<Q", value)
        evidence, errors = capture_scratch_first_error(elf(), qmp, capture)
        self.assertEqual(qmp.deadline, deadline)
        self.assertFalse(evidence["authoritative"])
        return evidence, errors, commands, reads

    def test_stable_tuple_and_raw_receipts(self):
        result, errors, commands, reads = self.run_capture()
        self.assertEqual(errors, {})
        self.assertEqual(commands, ["query-status"])
        self.assertEqual(len(reads), 6)
        self.assertEqual(result["tuple"], {"code": 6, "sector": 33016, "site": 13})
        self.assertEqual(result["capture_status"], "STABLE_NON_AUTHORITATIVE_FIRST_LATCH")
        self.assertTrue(all(x["complete"] and len(x["sha256"]) == 64 for x in result["raw"].values()))

    def test_mismatch_phase_accepts_layer_and_driver_errors(self):
        # Layer mismatches are reported for read, write and flush. Only the
        # retained-read scan propagates Busy, Device or Response at phase 5.
        for code, site in ((0, 15), (0, 25), (0, 35), (5, 15), (7, 15), (8, 15)):
            with self.subTest(code=code, site=site):
                sector = 0 if site == 35 else 64
                expected = {"code": code, "sector": sector, "site": site}
                result, errors, commands, reads = self.run_capture(values=(code, sector, site) * 2)
                self.assertEqual(errors, {})
                self.assertEqual(result["capture_status"], "STABLE_NON_AUTHORITATIVE_FIRST_LATCH")
                self.assertEqual(result["tuple"], expected)
                self.assertEqual(commands, ["query-status"])
                self.assertEqual(len(reads), 6)
                self.assertTrue(all(x["complete"] for x in result["raw"].values()))
        for code, site in ((0, 13), (10, 15), (7, 16), (7, 45),
                           (1, 15), (6, 15), (9, 15), (7, 25), (5, 35), (8, 35)):
            with self.subTest(code=code, site=site):
                result, errors, _, reads = self.run_capture(values=(code, 64, site) * 2)
                self.assertEqual(errors, {})
                self.assertEqual(result["capture_status"], "UNRECOGNIZED_STABLE_TUPLE_NOT_PROOF")
                self.assertNotIn("tuple", result)
                self.assertEqual(len(reads), 6)

    def test_existing_allowance_expires_mid_read_without_continuing(self):
        commands, reads = [], []
        def execute(name):
            commands.append(name)
            return {"running": False}
        qmp = SimpleNamespace(deadline=10, execute=execute)
        def capture(filename, location):
            reads.append(filename)
            return struct.pack("<Q", 6)
        # All checks up to the first raw read succeed; its post-read check
        # reaches the original allowance. Never start another memory read.
        with patch("scratch_first_error_observation.time.monotonic", side_effect=[0, 0, 0, 10]):
            result, errors = capture_scratch_first_error(elf(), qmp, capture)
        self.assertEqual(qmp.deadline, 10)
        self.assertEqual(commands, ["query-status"])
        self.assertEqual(len(reads), 1)
        self.assertEqual(result["capture_status"], "INCOMPLETE")
        self.assertIn("1-code", errors)
        self.assertTrue(result["raw"]["1-code"]["complete"])
        self.assertNotIn("tuple", result)

    def test_no_proof_for_zero_unstable_partial_running_or_expired(self):
        for kwargs, status in (
            ({"values": (0, 0, 0, 0, 0, 0)}, "NO_NONZERO_SITE_OBSERVED_NOT_PROOF"),
            ({"values": (6, 10, 13, 6, 11, 13)}, "UNSTABLE_NOT_PROOF"),
            ({"values": (6, 10, 99, 6, 10, 99)}, "UNRECOGNIZED_STABLE_TUPLE_NOT_PROOF"),
            ({"values": (6, b"part")}, "INCOMPLETE"),
            ({"running": True}, "INCOMPLETE"),
            ({"expired": True}, "INCOMPLETE"),
        ):
            with self.subTest(kwargs=kwargs):
                result, errors, commands, reads = self.run_capture(**kwargs)
                self.assertEqual(result["capture_status"], status)
                self.assertNotIn("tuple", result)
                if status == "INCOMPLETE":
                    self.assertTrue(errors)
                if kwargs.get("running") or kwargs.get("expired"):
                    self.assertEqual(reads, [])
                if kwargs.get("expired"):
                    self.assertEqual(commands, [])
                if kwargs.get("values") == (6, b"part"):
                    self.assertFalse(result["raw"]["1-sector"]["complete"])
                    self.assertEqual(result["raw"]["1-sector"]["bytes"], 4)
