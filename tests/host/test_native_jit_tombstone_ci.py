"""Rejection controls for the opt-in page-retirement guest oracle.

Synthetic reports below validate the judge; only a separately executed signed
AArch64 fixture can supply guest evidence. No synthetic verdict qualifies V8.
"""
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import native_owner_native_ci as ci
from tests.host.test_native_owner_native_ci import report_bytes, jit_bytes


class NativeJitTombstoneOracleTests(unittest.TestCase):
    def setUp(self):
        self.workload = ci.NativeWorkload("jit-tombstone")

    def protected(self):
        return self.workload.verify_report(report_bytes(syscalls=5, request_id=4, faults=10))

    def capture(self, **changes):
        row = dict(registered=10, retire_complete=1, cache_clean_pages=11, pte_breaks=21,
                   last_completed_request=17)
        row.update(changes)
        return {"jit": jit_bytes(**row), "jit-diagnostic": bytes(72)}

    def test_whole_page_retirement_is_a_separate_opt_in_profile(self):
        self.assertEqual(self.workload.feature, "v0303-jit-tombstone-trial")
        result = self.workload.verify_extra(self.capture(), self.protected())
        self.assertEqual(result["jit"]["retire_complete"], 1)
        for changes in ({"retire_complete": 0}, {"registered": 1}, {"cache_clean_pages": 2},
                        {"pte_breaks": 4}, {"retained_retire_request": 7},
                        {"last_completed_request": 8}, {"pending_request": 7},
                        {"vm_physically_retired": 0}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.workload.verify_extra(self.capture(**changes), self.protected())
        with self.assertRaises(ValueError):
            ci.NativeWorkload("jit").verify_extra(self.capture(), self.protected())

    def test_fixed_program_covers_va_guard_and_later_executable_code(self):
        words = [0xD2800013 | phase << 5 for phase in range(1, 20)]
        for call in ci.JIT_TOMBSTONE_SVCS:
            words.extend((0xD2800008 | call << 5, 0xD4000001))
        code = struct.pack("<" + "I" * len(words), *words)
        contract = self.workload.instruction_contract(code)
        self.assertEqual(contract["generated_return_values"], [42, 7, 9])
        self.assertEqual(contract["live_code_object_retirement"], "WHOLE_PRIVATE_PAGE_VA_GUARD")
        self.assertEqual(contract["physical_release"], "WHILE_OTHER_CODE_CONTINUES")
        self.assertEqual(contract["protected_request_id"], 4)
        with self.assertRaisesRegex(ValueError, "syscall sequence"):
            self.workload.instruction_contract(code[:-8])
        with self.assertRaisesRegex(ValueError, "syscall sequence"):
            ci.NativeWorkload("jit").instruction_contract(code)


if __name__ == "__main__":
    unittest.main()
