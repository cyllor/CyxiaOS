"""Independent controls for the single-context Linux thread trial verdict."""

from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import v0303_linux_process_fixture as process
from v0303_linux_thread_fixture import ThreadWorkload


class LinuxThreadFixtureTests(unittest.TestCase):
    def setUp(self):
        self.trial = ThreadWorkload()

    def wire(self, **changes):
        row = dict(magic=process.REPORT_MAGIC, version=1, state=4, task_id=0x102, generation=7,
                   syscalls=10, faults=1, pending_resumes=2, exit_code=0, vm_live_pages=0,
                   reservations=0, request_id=1)
        row.update(changes)
        return struct.pack("<12Q", *(row[name] for name in process.REPORT_FIELDS))

    def test_frozen_vm_and_thread_trials_cannot_substitute_for_each_other(self):
        with self.assertRaises(ValueError):
            process.verify_report(self.wire())
        baseline = self.wire(syscalls=27, faults=11, pending_resumes=30, request_id=20)
        self.assertEqual(process.verify_report(baseline)["status"], "PASS")
        with self.assertRaises(ValueError):
            self.trial.verify_report(baseline)

    def test_identity_progress_and_physical_retirement_are_all_required(self):
        for change in (dict(magic=0), dict(version=2), dict(state=3), dict(generation=0),
                       dict(task_id=0), dict(task_id=0x80000000), dict(exit_code=10),
                       dict(exit_code=125), dict(vm_live_pages=1), dict(reservations=1),
                       dict(syscalls=9), dict(syscalls=11), dict(request_id=0),
                       dict(request_id=2), dict(faults=0), dict(pending_resumes=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.trial.verify_report(self.wire(**change))
        with self.assertRaises(ValueError):
            self.trial.verify_report(self.wire()[:-1])
        self.assertEqual(self.trial.verify_report(self.wire(faults=3, pending_resumes=8))["status"],
                         "PASS")

    def test_exit_write_requires_exact_actor_generation_and_size(self):
        report = self.trial.verify_report(self.wire())
        exact = struct.pack("<3Q", 0x102, 7, 4)
        valid = {"cleared-tid": exact}
        self.assertEqual(self.trial.verify_extra(valid, report), {"clear_tid_bytes": 4})
        for raw in (bytes(24), exact[:-1], exact + b"0", struct.pack("<3Q", 0x102, 7, 3),
                    struct.pack("<3Q", 0x103, 7, 4), struct.pack("<3Q", 0x102, 6, 4)):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "clear_tid"):
                self.trial.verify_extra({"cleared-tid": raw}, report)
        for captures in ({}, {**valid, "other": b""}):
            with self.assertRaisesRegex(ValueError, "clear_tid"):
                self.trial.verify_extra(captures, report)

    def test_compiled_syscalls_and_phase_numbers_are_exact(self):
        calls = [172, 178, 220, 221, 260, 222, 96, 96, 96, 94]
        phases = list(range(1, 12))

        def contract(numbers, stages):
            words = [0xd2800013 | stage << 5 for stage in stages]
            for number in numbers:
                words.extend([0xd2800008 | number << 5, 0xd4000001])
            raw = struct.pack("<" + "I" * len(words), *words)
            parsed = dict(kind=3, machine=183, entry=4096, segments=[
                dict(type=1, flags=5, align=4096, mem=len(raw), va=4096, offset=0)])
            with patch.object(process, "symbol", return_value={"va": 4096, "size": len(raw)}):
                return self.trial.contract(raw, parsed)

        self.assertEqual(contract(calls, phases)["compiled_success_svc_numbers"], calls)
        for numbers, stages in ((calls[:-1], phases), (calls + [94], phases),
                                ([173] + calls[1:], phases), (calls, phases[:-1])):
            with self.assertRaises(ValueError):
                contract(numbers, stages)


if __name__ == "__main__":
    unittest.main()
