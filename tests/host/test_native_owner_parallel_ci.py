"""Synthetic rejection tests for the independent native multicore oracle.

These records never constitute Guest execution evidence.
"""
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import native_owner_native_ci as ci


class ParallelOracleTests(unittest.TestCase):
    def setUp(self):
        self.case = ci.NativeWorkload("runtime-parallel")

    def test_failed_case_shows_partial_parallel_progress_without_granting_a_pass(self):
        # Jobs 150887220688 and 150893535848 both closed with 125, but only
        # the second observed both CPUs. Contention counts are group totals.
        for mask, peak, overlaps, waits in ((4, 1, 0, 0), (12, 2, 1, 60)):
            raw = struct.pack("<12Q", ci.PARALLEL_MAGIC, 1, mask, peak, overlaps,
                              mask, waits, 0, 0, 0, 0, 0)
            observed = self.case.observations({"parallel": raw})
            self.assertIn("parallel_progress", observed)
            progress = observed["parallel_progress"]
            self.assertFalse(progress["authoritative"])
            self.assertEqual((progress["entered_cpu_mask"], progress["overlaps"],
                              progress["metadata_contentions"]), (mask, overlaps, waits))
            self.assertNotIn("status", progress)
            if mask == 4:
                with self.assertRaises(ValueError):
                    self.case.verify_parallel(raw)
        self.assertFalse(self.case.observations({"parallel": bytes(96)})["parallel_progress"]["recorded"])
        for raw in (b"", bytes(95), bytes(97), bytes([1]) * 96):
            self.assertIn("decode_error", self.case.observations({"parallel": raw})["parallel_progress"])
            with self.assertRaises(ValueError):
                self.case.verify_parallel(raw)

    def test_observed_overlap_and_exact_execution_set_are_required(self):
        good = dict(zip(ci.PARALLEL_FIELDS,
                        (ci.PARALLEL_MAGIC, 1, 12, 2, 1, 12, 7, 0, 0, 0, 0, 0), strict=True))
        def encode(row):
            return struct.pack("<12Q", *(row[key] for key in ci.PARALLEL_FIELDS))
        self.assertEqual(self.case.verify_parallel(encode(good))["parallel"]["status"], "PASS")
        for change in ({"magic": 0}, {"version": 2}, {"entered_cpu_mask": 4},
                       {"max_contexts": 1}, {"overlaps": 0}, {"returned_cpu_mask": 4},
                       {"outstanding_after_retirement": 1}, {"reserved_0": 1}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.case.verify_parallel(encode({**good, **change}))
        with self.assertRaises(ValueError):
            self.case.verify_parallel(encode(good)[:-8])

    def test_single_cpu_jit_receipt_cannot_qualify_parallel_case(self):
        good = dict(zip(ci.JIT_FIELDS,
                        (ci.JIT_MAGIC, 1, 2, 2, 1, 0, 2, 3, 12, 12, 2, 0, 9, 0, 0, 1), strict=True))
        def encode(row):
            return struct.pack("<16Q", *(row[key] for key in ci.JIT_FIELDS))
        self.case.verify_jit(encode(good))
        for change in ({"execution_seen_mask": 4, "last_publication_ack_mask": 4},
                       {"last_publication_ack_mask": 4}, {"pending_request": 9},
                       {"vm_physically_retired": 0}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.case.verify_jit(encode({**good, **change}))

    def test_success_graph_binds_peer_execution_and_clone(self):
        words = [0xD2800013 | phase << 5 for phase in range(1, 19)]
        for nr in ci.PARALLEL_SVCS:
            words.extend((0xD2800008 | nr << 5, 0xD4000001))
        code = struct.pack("<" + "I" * len(words), *words)
        contract = self.case.instruction_contract(code)
        self.assertEqual(contract["generated_code_values_on_each_context"], [42, 7])
        self.assertEqual(contract["actual_execution_mask"], 12)
        self.assertEqual(contract["publication_ack_mask"], 12)
        self.assertEqual(self.case.feature, "v0303-group-parallel-trial")
        with self.assertRaises(ValueError):
            self.case.instruction_contract(code[:-8])


if __name__ == "__main__":
    unittest.main()
