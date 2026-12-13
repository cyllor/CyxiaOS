"""Independent rejection controls for the native epoll guest fixture.

Synthetic records only test the oracle; they are never native execution
evidence. The actual assembly must also pass its fixed instruction contract.
"""
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import native_owner_native_ci as ci
import native_owner_ipc_fixture as ipc
from tests.host import test_native_owner_arena_fixture as arena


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


if __name__ == "__main__":
    unittest.main()
