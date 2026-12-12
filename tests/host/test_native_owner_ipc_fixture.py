"""Independent negative controls for the local-stream guest judge."""
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import native_owner_ipc_fixture as ipc
from tests.host import test_native_owner_arena_fixture as arena


class IpcFixtureTests(unittest.TestCase):
    def setUp(self):
        self.work = ipc.IpcWorkload()
        self.root = self.work.verify_report(arena.protected())
        self.capture = {"arena": arena.capture(), "runtime": arena.runtime(),
                        "ipc": struct.pack(f"<{len(ipc.FIELDS)}Q", *ipc.EXPECTED)}

    def test_every_kernel_counter_required_alongside_three_retired_roots(self):
        result = self.work.verify_extra(self.capture, self.root)
        self.assertEqual(result["ipc"]["renderer_pair_denials"], 1)
        self.assertEqual(result["ipc"]["rights_consumed"], 2)
        self.assertEqual(result["ipc"]["renderer_shared_imports"], 1)
        self.assertEqual(result["ipc"]["shared_mapping_roles"], 5)
        self.assertEqual(result["ipc"]["shared_badfd_denials"], 3)
        self.assertEqual(result["ipc"]["shared_policy_denials"], 2)
        self.assertEqual(result["ipc"]["parked_poll_roles"], 1)
        self.assertEqual(result["ipc"]["expired_polls"], 1)
        for field in range(len(ipc.FIELDS)):
            data = bytearray(self.capture["ipc"])
            data[field * 8] ^= 1
            with self.subTest(field=ipc.FIELDS[field]), self.assertRaises(ValueError):
                self.work.verify_extra({**self.capture, "ipc": data}, self.root)
        for invalid in ({"ipc": b""}, {"arena": arena.capture(renderer_root=0x1000)},
                        {"runtime": arena.runtime(live_ofd_refs=1)},
                        {"runtime": arena.runtime(bytes_written=0)}):
            with self.subTest(keys=list(invalid)), self.assertRaises(ValueError):
                self.work.verify_extra({**self.capture, **invalid}, self.root)

    def test_exact_user_call_graph_and_phases_are_required(self):
        code = b"".join(struct.pack("<I", 0xD2800013 | n << 5) for n in range(1, 29))
        for nr in ipc.CALLS:
            code += struct.pack("<II", 0xD2800008 | nr << 5, 0xD4000001)
        self.assertFalse(self.work.instruction_contract(code)["normal_chromium_capacity"])
        for bad in (code[:-8], code[4:], code + b"\0", code.replace(
                struct.pack("<I", 0xD2800008 | 211 << 5), struct.pack("<I", 0xD2800008 | 64 << 5))):
            with self.assertRaises(ValueError):
                self.work.instruction_contract(bad)

    def test_diagnostic_cannot_override_a_missing_retirement_or_rights_count(self):
        row = [0] * 20
        self.assertFalse(ipc.decode_stop(bytes(160))["recorded"])
        row[:6] = [0x4359584950533031, 1, 1, 3, 288, 1]
        row[8], row[12] = 2000000, 2000001
        raw = struct.pack("<20Q", *row)
        observed = self.work.observations({"ipc-first-stop": raw})["ipc_first_stop"]
        self.assertFalse(observed["authoritative"])
        self.assertTrue(observed["over_budget"])
        for corrupt in (raw[:-1], bytes([255]) * 8 + raw[8:]):
            with self.assertRaises(ValueError):
                ipc.decode_stop(corrupt)
        for change in ({"ipc": bytes(88)}, {"runtime": arena.runtime(live_ofd_refs=1)}):
            with self.assertRaises(ValueError):
                self.work.verify_extra({**self.capture, **change, "ipc-first-stop": raw}, self.root)

    def test_legacy_arena_retains_its_own_graph_and_grant(self):
        old = ipc.ArenaWorkload()
        self.assertNotEqual(self.work.feature, old.feature)
        self.assertNotEqual(self.work.source, old.source)
        self.assertEqual(self.work.task_grant(), old.task_grant())
        self.assertNotIn("ipc", old.extra_reports)
        with self.assertRaises(ValueError):
            old.verify_extra(self.capture, self.root)


if __name__ == "__main__":
    unittest.main()
