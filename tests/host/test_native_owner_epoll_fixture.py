"""Independent rejection controls for the native epoll guest fixture.

Synthetic records only test the oracle; they are never native execution
evidence. The actual assembly must also pass its fixed instruction contract.
"""
from pathlib import Path
import json
import os
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import native_owner_native_ci as ci
import native_owner_ipc_fixture as ipc
from tests.host import test_native_owner_arena_fixture as arena
from tests.host.native_epoll_phase10 import Phase10, compile_fixture


class EpollFixtureTests(unittest.TestCase):
    def workload(self):
        return ci.workload_for("runtime-epoll")

    def test_independent_case_keeps_the_existing_grant_and_old_cases(self):
        work = self.workload()
        self.assertIn("runtime-epoll", ci.CASES)
        self.assertNotIn("runtime-epoll", ci.LEGACY_CASES)
        self.assertEqual(work.feature, "v0303-native-ipc-trial")
        self.assertEqual(work.task_grant(), ipc.ArenaWorkload().task_grant())
        self.assertEqual(ipc.IpcWorkload().case, "runtime-ipc")
        self.assertEqual(ipc.ArenaWorkload().case, "runtime-arena")
        self.assertNotEqual(work.source, ipc.IpcWorkload().source)
        self.assertIn(ROOT / "tools/native_owner_epoll_fixture.py", work.extra_sources)
        self.assertIn(ROOT / "tools/native_owner_ipc_fixture.py", work.extra_sources)

    def test_compiled_graph_cannot_drop_epoll_calls_or_assertion_phases(self):
        import native_owner_epoll_fixture as epoll
        work = self.workload()
        words = [0xD2800013 | phase << 5 for phase in range(1, work.phases + 1)]
        for nr in epoll.CALLS:
            words.extend((0xD2800008 | nr << 5, 0xD4000001))
        code = struct.pack("<" + "I" * len(words), *words)
        contract = work.instruction_contract(code)
        self.assertEqual(contract["epoll_event_bytes"], 16)
        self.assertFalse(contract["normal_chromium_capacity"])
        self.assertEqual(contract["ordinary_processes"], 3)
        self.assertEqual(contract["bounded_maxevents"], 1)
        for nr in (20, 21, 22):
            mutated = code.replace(struct.pack("<I", 0xD2800008 | nr << 5),
                                   struct.pack("<I", 0xD2800008 | 73 << 5), 1)
            with self.subTest(syscall=nr), self.assertRaises(ValueError):
                work.instruction_contract(mutated)
        for mutated in (code[4:], code[:-8], code + b"\0"):
            with self.assertRaises(ValueError):
                work.instruction_contract(mutated)
        # A legacy IPC success graph cannot stand in for this new case.
        legacy = b"".join(struct.pack("<I", 0xD2800013 | n << 5) for n in range(1, 29))
        legacy += b"".join(struct.pack("<II", 0xD2800008 | n << 5, 0xD4000001)
                           for n in ipc.CALLS)
        with self.assertRaises(ValueError):
            work.instruction_contract(legacy)

    def test_original_rights_and_physical_retirement_obligations_stay_required(self):
        work = self.workload()
        protected = work.verify_report(arena.protected())
        captures = {"arena": arena.capture(), "runtime": arena.runtime(),
                    "ipc": struct.pack(f"<{len(ipc.FIELDS)}Q", *ipc.EXPECTED)}
        result = work.verify_extra(captures, protected)
        self.assertEqual(result["runtime"]["live_ofd_refs"], 0)
        self.assertEqual(result["arena"]["retired_processes"], 3)
        for change in ({"runtime": arena.runtime(live_ofd_refs=1)},
                       {"runtime": arena.runtime(pending_waits=1)},
                       {"arena": arena.capture(retired_processes=2)},
                       {"ipc": bytes(len(ipc.FIELDS) * 8)}):
            with self.subTest(change=list(change)), self.assertRaises(ValueError):
                work.verify_extra({**captures, **change}, protected)
        for change in ({"exit_code": 5}, {"state": 3}, {"vm_live_pages": 1}):
            with self.assertRaises(ValueError):
                work.verify_report(arena.protected(**change))


class CompiledEpollMaskTests(unittest.TestCase):
    """Fixture assertions executed from real AArch64 code, not target evidence."""
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="cyx-epoll-assertions-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.directory = Path(os.environ.get("CYXIA_EPOLL_FIXTURE_EVIDENCE", cls.temporary.name))
        cls.directory.mkdir(parents=True, exist_ok=True)
        cls.workload = ci.workload_for("runtime-epoll")
        cls.raw, cls.parsed, cls.code = compile_fixture(cls.workload.source, cls.directory)

    def execute(self, fault=None):
        result = Phase10(self.code, fault).execute()
        (self.directory / ((fault or "supported-mask") + ".json")).write_text(
            json.dumps(result, indent=2) + "\n")
        return result

    def test_actual_compiled_phase_accepts_supported_mask_and_preserves_negatives(self):
        result = self.execute()
        self.assertTrue(result["reached_phase_11"], result)
        self.assertEqual(result["mask"], 0)
        self.assertEqual(result["ppoll_timespec_after"], [0] * 16)
        mask_calls = [row for row in result["calls"] if "temporary_mask" in row]
        self.assertEqual([row["temporary_mask"] for row in mask_calls], [1 << 9])
        queries = [row for row in result["calls"] if row["nr"] == 135]
        self.assertEqual(len(queries), 2)
        self.assertEqual([row["args"][2] for row in queries], [0x100100, 0x100108])
        self.assertEqual([row["mask_before"] for row in queries], [0, 0])
        self.assertEqual(self.workload.contract(self.raw, self.parsed)["assertion_phases"],
                         list(range(1, 36)))

    def test_compiled_assertions_reject_independent_mask_event_and_oneshot_faults(self):
        for fault in ("reject-valid-mask", "leak-temporary-mask", "truncate-high-data",
                      "drop-readiness-bit", "accept-bad-mask-size", "accept-zero-maxevents",
                      "consume-on-bad-output", "drop-mod-rearm", "ignore-oneshot"):
            with self.subTest(fault=fault):
                result = self.execute(fault)
                self.assertFalse(result["reached_phase_11"], result)
                self.assertEqual(result["failure_phase"], 10)

    def test_decoder_rejects_unknown_inputs_instead_of_claiming_a_fixture_result(self):
        for invalid in (b"", self.code + b"\0"):
            with self.subTest(kind="code extent"), self.assertRaisesRegex(
                    AssertionError, "invalid compiled phase code extent"):
                Phase10(invalid)
        with self.assertRaisesRegex(AssertionError, "unknown phase fault"):
            Phase10(self.code, "reject_valid_mask")
        phase = Phase10(self.code)
        malformed = bytearray(self.code)
        # The first body instruction must not be silently treated as a NOP.
        struct.pack_into("<I", malformed, (phase.begin + 1) * 4, 0xD503201F)
        with self.assertRaisesRegex(AssertionError, "unsupported phase instruction"):
            Phase10(malformed).execute()
        with self.assertRaisesRegex(AssertionError, "outside original scratch"):
            phase.access(0x100000 + 272, 1)
        # Only the original failure epilogue is a legitimate rejection target.
        phase.pc = phase.end + 1
        with self.assertRaisesRegex(AssertionError, "original .Lfailed epilogue"):
            phase.execute()


if __name__ == "__main__":
    unittest.main()
