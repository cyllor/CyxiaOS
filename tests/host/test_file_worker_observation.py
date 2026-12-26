"""Stopped CPU1/CPU3 decoding keeps incomplete/failing evidence outside the oracle."""
import struct
import unittest

from tests.host.test_native_dynamic_sdk_fixture import fixture, manifest, raw_report

observer = fixture.file_worker_observation


def worker_record(**changes):
    row = dict.fromkeys(observer.FIELDS, observer.UNOBSERVED)
    row.update(state=2, magic=observer.MAGIC, version=1, origin=5, raw_error=5, cpu=3,
               expected_epoch=1, observed_epoch=1, operation_now_ns=100_800_000,
               base_thread_id=259, base_thread_generation=1,
               dispatch_thread_id=12, dispatch_thread_generation=7, dispatch_sequence=123,
               dispatch_reserved_ns=2_000_000, actual_ns=1_000_000,
               dispatch_started_ns=99_500_000, finished_ns=100_800_000, dispatch_window=0,
               scheduler_active_mask=2, scheduler_last_now_ns=100_800_000,
               scheduler_quarantine_mask=8, scheduler_recovery_generation_floor=1,
               layout_healthy_mask=15, run_state=1, entered=1, failed=0,
               context_esr=0, context_far=0, context_pc=0x2000, base_turns=58885, reserved=0)
    row.update(changes)
    return struct.pack("<32Q", *(row[field] for field in observer.FIELDS))


def worker_record_v2(*, timing=None, **changes):
    values = list(struct.unpack("<32Q", worker_record(**changes)))
    values[2] = 2
    if timing is None:
        timing = (100_000, 300_000, 9, 1_300_000, 500_000)
    return struct.pack("<37Q", *(values + list(timing)))


def windows_record(*, sequence=2, invalid=1, closed=1, omitted=12):
    header = (sequence, 1, 7, closed, omitted, invalid, 20, 90, 123, 99_000_000,
              4, 4, 4, 3, 1, 0)
    closed_row = (0, 1, 10, 2, 8, 800_000, 10_000, 0, 0, 2_000_000,
                  2_000_000, 4_000_000, 1, 1, 1, 1, 0)
    opened = (1, 11, 123, 18, 82, 900_000, 20_000, 0, 0, 2_000_000,
              2_000_000, 4_000_000, 3, 3, 3, 2, 0)
    return struct.pack("<305Q", *(header + closed_row + (0,) * (15 * 17) + opened))


class WorkerDecodeTests(unittest.TestCase):
    def test_cpu1_and_cpu3_first_stops_are_independent_and_bound_to_their_symbols(self):
        cpu1 = "cpu1-worker-observation"
        cpu3 = "file-worker-observation"
        self.assertEqual(observer.REPORTS[cpu1], ("V0303_CPU1_WORKER_OBSERVATION", 296))
        first = worker_record_v2(magic=0x43595831574F4231, cpu=1, base_thread_id=257,
                                 dispatch_thread_id=257, dispatch_thread_generation=1,
                                 scheduler_quarantine_mask=2, actual_ns=2_000_001)
        third = worker_record_v2()
        result = observer.observations({cpu1: first, cpu3: third})
        self.assertEqual(result[cpu1]["cpu"], 1)
        self.assertEqual(result[cpu1]["dispatch_thread_id"], 257)
        self.assertEqual(result[cpu1]["scheduler_quarantine_mask"], 2)
        self.assertEqual(result[cpu1]["origin_name"], "settlement_failed")
        self.assertEqual(result[cpu1]["interpretation"], "FIRST_CPU1_WORKER_STOP_OBSERVATION_NOT_A_VERDICT")
        self.assertTrue(result[cpu1]["actual_exceeds_reserved"])
        self.assertFalse(result[cpu1]["authoritative"])
        self.assertEqual(result[cpu3], observer.decode_worker(third))
        self.assertIn("decode_error", observer.observations({cpu3: first})[cpu3])
        for malformed in (third, first[:256], bytes(256), worker_record_v2(magic=0x43595831574F4231),
                          worker_record_v2(cpu=1, base_thread_id=257),
                          worker_record_v2(magic=0x43595831574F4231, cpu=1)):
            with self.subTest(length=len(malformed)):
                result = observer.observations({cpu1: malformed, cpu3: third})
                self.assertIn("decode_error", result[cpu1])
                self.assertEqual(result[cpu3], observer.decode_worker(third))
        for raw, state in ((bytes(296), "empty"), (struct.pack("<Q", 1) + first[8:], "incomplete")):
            row = observer.observations({cpu1: raw})[cpu1]
            self.assertEqual(row["state_name"], state)
            self.assertNotIn("origin_name", row)

    def test_first_interval_past_cpu_reservation_requires_monotonic_overrun(self):
        for setup, before, actual, phase in ((201, 210, 300, "setup"),
                                             (200, 201, 300, "turn_body"),
                                             (100, 200, 201, "settlement_phase"),
                                             (100, 150, 200, None),
                                             (201, 150, 300, None),
                                             (100, 150, observer.UNOBSERVED, None)):
            with self.subTest(setup=setup, before=before, actual=actual):
                row = observer.decode_worker(worker_record_v2(
                    dispatch_reserved_ns=200, actual_ns=actual, timing=(setup, before, 9, 50, 20)))
                self.assertEqual(row["cpu_budget_crossing_phase"], phase)
        row = observer.decode_worker(worker_record(actual_ns=2_255_015))
        self.assertTrue(row["actual_exceeds_reserved"])
        self.assertIsNone(row["cpu_budget_crossing_phase"])

    def test_v2_partitions_existing_samples_without_calling_it_pure_lock_wait(self):
        row = observer.decode_worker(worker_record_v2(actual_ns=2_255_015))
        self.assertTrue(row["actual_exceeds_reserved"])
        self.assertEqual(row["cpu_phases_ns"],
                         {"setup": 100_000, "turn_body": 200_000, "settlement_phase": 1_955_015})
        self.assertEqual(sum(row["cpu_phases_ns"].values()), row["actual_ns"])
        self.assertEqual(row["turn_path_name"], "syscall")
        self.assertEqual((row["wall_budget_ns"], row["exit_margin_ns"]), (1_300_000, 500_000))
        self.assertTrue(row["timing_usable"])
        self.assertFalse(row["authoritative"])

    def test_v2_uses_actual_return_path_even_when_esr_still_encodes_svc(self):
        row = observer.decode_worker(worker_record_v2(
            context_esr=0x56000000, timing=(10_000, 100_000, 5, 1_500_000, 400_000)))
        self.assertEqual(row["turn_path_name"], "timer")
        self.assertEqual(row["context_esr"], 0x56000000)

    def test_v1_and_absent_v2_timing_do_not_invent_a_cost_breakdown(self):
        for raw, status in ((worker_record(), "NOT_RECORDED_IN_V1"),
                            (worker_record_v2(timing=(observer.UNOBSERVED,) * 5),
                             "NOT_RECORDED_FOR_THIS_STOP")):
            row = observer.decode_worker(raw)
            self.assertTrue(row["recorded"])
            self.assertFalse(row["timing_complete"])
            self.assertFalse(row["timing_usable"])
            self.assertIsNone(row["cpu_phases_ns"])
            self.assertEqual(row["timing_status"], status)

    def test_v2_partial_or_reversed_samples_preserve_stop_without_negative_durations(self):
        cases = (( (observer.UNOBSERVED, 300_000, 9, 1_300_000, 500_000),
                   "INCOMPLETE_TIMING_FIELDS"),
                 ( (400_000, 300_000, 9, 1_300_000, 500_000),
                   "NONMONOTONIC_CPU_SAMPLES"),
                 ( (100_000, 1_000_001, 9, 1_300_000, 500_000),
                   "NONMONOTONIC_CPU_SAMPLES"),
                 ( (100_000, 300_000, 99, 1_300_000, 500_000),
                   "UNKNOWN_TURN_PATH"))
        for timing, status in cases:
            with self.subTest(status=status, timing=timing):
                row = observer.decode_worker(worker_record_v2(timing=timing))
                self.assertTrue(row["recorded"])
                self.assertEqual(row["raw_error_name"], "Budget")
                self.assertFalse(row["timing_usable"])
                self.assertIsNone(row["cpu_phases_ns"])
                self.assertEqual(row["timing_status"], status)

    def test_v2_missing_total_and_version_extent_mismatch_are_not_usable_timings(self):
        row = observer.decode_worker(worker_record_v2(actual_ns=observer.UNOBSERVED))
        self.assertTrue(row["recorded"])
        self.assertEqual(row["timing_status"], "MISSING_DISPATCH_OR_TOTAL_CPU")
        self.assertIsNone(row["cpu_phases_ns"])
        raw = bytearray(worker_record_v2())
        struct.pack_into("<Q", raw, 16, 1)
        with self.assertRaises(ValueError):
            observer.decode_worker(bytes(raw))
        self.assertEqual(observer.REPORTS["file-worker-observation"][1], 296)

    def test_v2_empty_and_interrupted_payload_never_exposes_phase_interpretation(self):
        self.assertEqual(observer.decode_worker(bytes(296))["state_name"], "empty")
        partial = observer.decode_worker(struct.pack("<37Q", 1, *((observer.UNOBSERVED,) * 36)))
        self.assertEqual(partial["state_name"], "incomplete")
        self.assertNotIn("cpu_phases_ns", partial)
        self.assertNotIn("turn_path_name", partial)

    def test_failing_settlement_keeps_real_actor_and_distinct_cpu_wall_costs(self):
        row = observer.decode_worker(worker_record())
        self.assertFalse(row["authoritative"])
        self.assertTrue(row["recorded"])
        self.assertEqual((row["base_thread_id"], row["dispatch_thread_id"]), (259, 12))
        self.assertEqual(row["raw_error_name"], "Budget")
        self.assertFalse(row["actual_exceeds_reserved"])
        self.assertEqual(row["wall_elapsed_ns"], 1_300_000)
        self.assertEqual(row["scheduler_quarantine_mask"], 8)
        # Budget with CPU within its grant is not silently relabelled an overrun.
        overrun = observer.decode_worker(worker_record(actual_ns=2_000_001))
        self.assertTrue(overrun["actual_exceeds_reserved"])

    def test_format_error_zero_is_not_success_and_epoch_sentinel_is_distinct(self):
        self.assertEqual(observer.decode_worker(worker_record(raw_error=0))["raw_error_name"], "Format")
        missing = {field: observer.UNOBSERVED for field in (
            "dispatch_thread_id", "dispatch_thread_generation", "dispatch_reserved_ns", "actual_ns",
            "dispatch_started_ns", "finished_ns", "dispatch_window", "scheduler_active_mask",
            "scheduler_last_now_ns", "scheduler_quarantine_mask", "scheduler_recovery_generation_floor",
            "run_state", "entered", "failed")}
        row = observer.decode_worker(worker_record(**missing, dispatch_sequence=0, origin=2,
                                                  raw_error=observer.UNOBSERVED, observed_epoch=0))
        self.assertIsNone(row["raw_error_name"])
        self.assertFalse(row["dispatch_observed"])
        self.assertFalse(row["scheduler_fields_observed"])
        self.assertIsNone(row["actual_exceeds_reserved"])

    def test_empty_and_interrupted_publication_cannot_be_interpreted_as_stops(self):
        empty = observer.decode_worker(bytes(256))
        self.assertFalse(empty["recorded"])
        self.assertEqual(empty["state_name"], "empty")
        raw = struct.pack("<32Q", 1, *((observer.UNOBSERVED,) * 31))
        partial = observer.decode_worker(raw)
        self.assertEqual(partial["state_name"], "incomplete")
        self.assertFalse(partial["recorded"])
        self.assertNotIn("origin_name", partial)

    def test_malformed_or_wrong_identity_records_are_rejected(self):
        for changes in ({"state": 0}, {"state": 3}, {"magic": 0}, {"version": 2}, {"reserved": 1},
                        {"cpu": 2}, {"base_thread_id": 258}, {"base_thread_generation": 2},
                        {"origin": 11}, {"raw_error": 21}, {"scheduler_active_mask": 256},
                        {"entered": 2}, {"run_state": 0}, {"dispatch_sequence": 0}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                observer.decode_worker(worker_record(**changes))
        for raw in (b"", bytes(255), bytes(257), bytearray(256)):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                observer.decode_worker(raw)

    def test_clock_reversal_is_preserved_as_evidence_without_unsigned_wrap(self):
        row = observer.decode_worker(worker_record(finished_ns=99_000_000))
        self.assertEqual(row["finished_ns"], 99_000_000)
        self.assertIsNone(row["wall_elapsed_ns"])
        self.assertFalse(row["authoritative"])


class StoppedFileSnapshotTests(unittest.TestCase):
    def test_windows_keep_invalid_settlement_and_omission_counters(self):
        row = observer.decode_snapshot("file-owner-windows", windows_record())
        self.assertTrue(row["publication_complete"])
        self.assertEqual(row["header"]["invalid"], 1)
        self.assertEqual(row["header"]["omitted"], 12)
        self.assertEqual(row["header"]["last_finish_ns"], 99_000_000)
        self.assertEqual(row["open_window"]["last_dispatch_sequence"], 123)
        self.assertFalse(row["authoritative"])

    def test_odd_publication_never_decodes_partial_windows_or_certifies_prefix(self):
        raw = windows_record(sequence=3, closed=100)
        decoded = observer.decode_snapshot("file-owner-windows", raw)
        self.assertFalse(decoded["publication_complete"])
        self.assertNotIn("header", decoded)
        observed = observer.observations({"file-owner-windows": raw, "file-owner-budget": bytes(9280)})
        self.assertFalse(observed["file-owner-budget"]["publication_complete"])
        with self.assertRaises(ValueError):
            observer.decode_snapshot("file-owner-windows", windows_record(sequence=4, closed=100))

    def test_failed_budget_prefix_is_kept_and_requires_separate_sequence(self):
        raw = struct.pack("<1160Q", *( (1, 100_000_000, 90_000_000, 20_000_000, 3, 12, 1, 1000)
              + (123, 12, 7, 0, 99_500_000, 100_800_000, 2_000_000, 2_000_001, 0)
              + (0,) * (127 * 9)))
        row = observer.decode_snapshot("file-owner-budget", raw)
        self.assertEqual(row["rows"][0]["settled"], 0)
        self.assertEqual(row["rows"][0]["actual_ns"], 2_000_001)
        self.assertEqual(row["header"]["omitted"], 1000)
        self.assertIsNone(row["publication_complete"])

    def test_retirement_bits_and_missing_first_stop_records_are_independent(self):
        first, third = "cpu1-worker-observation", "file-worker-observation"
        captures = {"business-retired": struct.pack("<Q", 2), first: bytes(296),
                    third: worker_record_v2()}
        workers = observer.observations(captures)["business-retired"]["workers"]
        self.assertEqual(workers["cpu1"], {"retired_bit": True, "first_stop": "empty"})
        self.assertEqual(workers["cpu3"], {"retired_bit": False, "first_stop": "frozen"})
        partial = struct.pack("<Q", 1) + bytes(288)
        for raw, status in ((partial, "incomplete"), (b"bad", "malformed")):
            result = observer.observations({third: raw})["business-retired"]
            self.assertEqual(result["workers"]["cpu1"], {"retired_bit": None, "first_stop": "not_captured"})
            self.assertEqual(result["workers"]["cpu3"], {"retired_bit": None, "first_stop": status})
            self.assertIn("decode_error", result)
            self.assertFalse(result["authoritative"])

    def test_independent_custody_and_retirement_bits_remain_observations(self):
        custody = observer.decode_snapshot("file-read-custody", struct.pack("<4Q", 2904, 2904, 2904, 2903))
        self.assertEqual(custody["admissions"], 2904)
        self.assertFalse(custody["atomic_snapshot"])
        retired = observer.decode_snapshot("business-retired", struct.pack("<Q", 8))
        self.assertEqual(retired["retired_mask"], 8)
        self.assertFalse(retired["authoritative"])

    def test_uninitialized_windows_do_not_claim_runtime_initialization(self):
        row = observer.decode_snapshot("file-owner-windows", bytes(2440))
        self.assertTrue(row["publication_complete"])
        self.assertFalse(row["initialized"])
        self.assertFalse(row["authoritative"])


class DynamicIntegrationTests(unittest.TestCase):
    def test_exact_bounded_symbols_are_all_optional(self):
        workload = fixture.DynamicWorkload({})
        for name, location in observer.REPORTS.items():
            with self.subTest(name=name):
                self.assertEqual(workload.extra_reports[name], location)
                self.assertIn(name, workload.optional_observation_reports)
        self.assertEqual(sum(extent for _, extent in observer.REPORTS.values()), 12424)
        self.assertEqual(workload.failure_register_cpus, (3,))
        self.assertEqual(workload.failure_only_observation_reports,
                         frozenset(observer.REPORTS) | {fixture.COORDINATION_OVERRUN_NAME})
        self.assertIn(fixture.COORDINATION_OVERRUN_NAME, workload.optional_observation_reports)
        self.assertNotIn(fixture.COORDINATION_OVERRUN_NAME, workload.extra_reports)
        self.assertIn(fixture.ROOT / "tools/file_worker_observation.py", workload.extra_sources)

    def test_raw_error_names_keep_the_existing_actual_enum_binding(self):
        self.assertEqual(observer.ERRORS, fixture.WORKER_OBSERVATION_ERRORS)

    def test_absent_zero_and_malformed_diagnostics_never_change_success_authority(self):
        workload = fixture.DynamicWorkload({})
        workload.manifest = manifest()
        required = {"dynamic-sdk": raw_report()}
        protected = {"status": "PASS", "state": 4}
        baseline = workload.verify_extra(required, protected)
        for name, (_, size) in observer.REPORTS.items():
            for raw in (bytes(size), b"broken"):
                with self.subTest(name=name, size=len(raw)):
                    captures = {**required, name: raw}
                    self.assertEqual(workload.verify_extra(captures, protected), baseline)
                    self.assertFalse(workload.observations(captures)[name]["authoritative"])
                    with self.assertRaises(ValueError):
                        workload.verify_extra(captures, {"status": "PASS", "state": 3})
                    with self.assertRaises(ValueError):
                        workload.verify_extra({**captures, "dynamic-sdk": bytes(768)}, protected)
        observed = workload.observations(required)
        self.assertTrue(all("decode_error" in observed[name] for name in observer.REPORTS))


if __name__ == "__main__":
    unittest.main()
