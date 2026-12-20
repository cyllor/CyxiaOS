"""Optional first-retirement bytes cannot substitute for dynamic execution.

These tests exercise the production decoder/capture helpers with fixed raw
bytes. They do not execute a guest or infer a missing retirement cause.
"""
from pathlib import Path
import re
import struct
import tempfile
import unittest
from unittest.mock import patch

from tests.host.test_native_dynamic_sdk_fixture import fixture, manifest, raw_report


ROOT = Path(__file__).resolve().parents[2]
NAME = "dynamic-worker-observation"
UNOBSERVED = (1 << 64) - 1


def worker_report(origin=4, raw_error=None, **changes):
    words = [2, 0x435958574F425331, 1, origin, 0, 7, 7, 123_456_789,
             258, 7, 0, 4, 123_456_789, 0, 0, 15]
    if origin <= 3:
        words[4] = words[6] = UNOBSERVED
        words[11:15] = [UNOBSERVED] * 4
    if origin in (5, 6):
        words[10] = 19
    if raw_error is not None:
        words[4] = raw_error
    fields = fixture.WORKER_OBSERVATION_FIELDS
    for name, value in changes.items():
        words[fields.index(name)] = value
    return struct.pack("<16Q", *words)


def workload():
    result = fixture.DynamicWorkload({})
    result.manifest = manifest()
    return result


class DynamicWorkerObservationTests(unittest.TestCase):
    def test_zero_is_unrecorded_and_error_zero_is_format_not_success(self):
        empty = fixture.decode_worker_observation(bytes(128))
        self.assertFalse(empty["recorded"])
        self.assertFalse(empty["authoritative"])
        self.assertFalse(empty["scheduler_fields_observed"])
        self.assertEqual(empty["state_name"], "empty")
        self.assertIsNone(empty["origin_name"])
        self.assertIsNone(empty["raw_error_name"])
        self.assertNotIn("status", empty)
        row = fixture.decode_worker_observation(worker_report())
        self.assertTrue(row["recorded"])
        self.assertFalse(row["authoritative"])
        self.assertEqual(row["raw_error"], 0)
        self.assertEqual(row["raw_error_name"], "Format")
        self.assertNotIn("status", row)

    def test_all_frozen_origins_preserve_raw_identity_and_scheduler_availability(self):
        expected = {1: "after_take_epoch", 2: "loop_epoch", 3: "after_permit_epoch",
                    4: "dispatch_rejected", 5: "settlement_failed", 6: "unstarted_cancel_failed"}
        for origin, name in expected.items():
            with self.subTest(origin=origin):
                row = fixture.decode_worker_observation(worker_report(origin, None if origin <= 3 else 5))
                self.assertEqual(row["origin_name"], name)
                self.assertEqual(row["state_name"], "frozen")
                self.assertEqual(row["retiring_thread_id"], 258)
                self.assertEqual(row["retiring_thread_generation"], row["expected_epoch"])
                self.assertEqual(row["operation_now_ns"], 123_456_789)
                self.assertEqual(row["scheduler_fields_observed"], origin >= 4)
                self.assertFalse(row["authoritative"])
                if origin <= 3:
                    self.assertEqual(row["raw_error"], UNOBSERVED)
                    self.assertEqual(row["scheduler_active_mask"], UNOBSERVED)
                    self.assertEqual(row["scheduler_last_now_ns"], UNOBSERVED)
                    self.assertEqual(row["scheduler_recovery_generation_floor"], UNOBSERVED)
                    self.assertIsNone(row["raw_error_name"])
                else:
                    self.assertEqual(row["raw_error_name"], "Budget")
        # A sampled unhealthy CPU2 is evidence, not a malformed success mask.
        row = fixture.decode_worker_observation(worker_report(layout_healthy_mask=0b1011))
        self.assertEqual(row["layout_healthy_mask"], 0b1011)
        self.assertEqual(fixture.decode_worker_observation(
            worker_report(5, 9))["raw_error_name"], "Busy")
        # Preserve the actual failing operation input and scheduler values.
        # Their relationship is evidence for diagnosis, not a new verdict.
        row = fixture.decode_worker_observation(worker_report(
            raw_error=3, operation_now_ns=99, scheduler_last_now_ns=101,
            scheduler_recovery_generation_floor=8))
        self.assertEqual((row["operation_now_ns"], row["scheduler_last_now_ns"],
                          row["scheduler_recovery_generation_floor"]), (99, 101, 8))

    def test_lengths_types_partial_publication_and_invalid_headers_are_rejected(self):
        good = worker_report()
        for raw in (good[:-1], good + b"\0", b"", bytearray(good), "0" * 128, None):
            with self.subTest(raw_type=type(raw).__name__), self.assertRaises(ValueError):
                fixture.decode_worker_observation(raw)
        for name, value in (("state", 0), ("state", 1), ("state", 3),
                            ("magic", 0), ("magic", 0x435958574F425332),
                            ("version", 0), ("version", 2), ("origin", 0), ("origin", 7)):
            with self.subTest(field=name, value=value), self.assertRaises(ValueError):
                fixture.decode_worker_observation(worker_report(**{name: value}))
        partial = bytearray(128)
        struct.pack_into("<Q", partial, 8, 0x435958574F425331)
        with self.assertRaises(ValueError):
            fixture.decode_worker_observation(bytes(partial))

    def test_identity_masks_and_origin_specific_fields_are_strict(self):
        for change in ({"expected_epoch": 0}, {"expected_epoch": UNOBSERVED},
                       {"retiring_thread_id": 257}, {"retiring_thread_generation": 8},
                       {"layout_healthy_mask": 256}, {"scheduler_active_mask": 256},
                       {"scheduler_quarantine_mask": 256}, {"raw_error": 21},
                       {"raw_error": UNOBSERVED}, {"raw_error": 9},
                       {"failed_dispatch_sequence": 1}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                fixture.decode_worker_observation(worker_report(**change))
        with self.assertRaises(ValueError):
            fixture.decode_worker_observation(worker_report(5, failed_dispatch_sequence=0))
        for change in ({"failed_dispatch_sequence": 0}, {"raw_error": 9}):
            with self.subTest(cancel_change=change), self.assertRaises(ValueError):
                fixture.decode_worker_observation(worker_report(6, **change))
        for change in ({"raw_error": 0}, {"failed_dispatch_sequence": 1},
                       {"scheduler_active_mask": 0}, {"scheduler_last_now_ns": 0},
                       {"scheduler_quarantine_mask": 0}, {"scheduler_recovery_generation_floor": 0},
                       {"observed_epoch": 7}):
            with self.subTest(epoch_change=change), self.assertRaises(ValueError):
                fixture.decode_worker_observation(worker_report(2, **change))

    def test_error_names_match_the_actual_domains_error_discriminants(self):
        text = (ROOT / "crates/prototype/src/domains/types.rs").read_text()
        body = re.search(r"pub enum Error\s*\{([^}]+)\}", text, re.S)[1]
        variants = tuple(value.strip() for value in body.split(",") if value.strip())
        self.assertEqual(variants, fixture.WORKER_OBSERVATION_ERRORS)
        for code, name in enumerate(variants):
            self.assertEqual(fixture.decode_worker_observation(
                worker_report(5, code))["raw_error_name"], name)

    def test_optional_missing_or_malformed_observation_never_changes_the_oracle(self):
        trial = workload()
        protected = {"status": "PASS", "state": 4}
        required = {"dynamic-sdk": raw_report()}
        expected = trial.verify_extra(required, protected)
        self.assertIn(NAME, trial.optional_observation_reports)
        self.assertEqual(trial.extra_reports[NAME], ("V0303_DYNAMIC_WORKER_OBSERVATION", 128))
        for optional in ({}, {NAME: bytes(128)}, {NAME: worker_report()},
                         {NAME: worker_report(state=1)}, {NAME: worker_report(version=2)},
                         {NAME: b"malformed"}):
            captures = {**required, **optional}
            with self.subTest(optional=optional):
                self.assertEqual(trial.verify_extra(captures, protected), expected)
                for refused in ({"status": "FAIL", "state": 4}, {"status": "PASS", "state": 3}):
                    with self.assertRaises(ValueError):
                        trial.verify_extra(captures, refused)
                with self.assertRaises(ValueError):
                    trial.verify_extra({**captures, "dynamic-sdk": bytes(768)}, protected)
        with self.assertRaises(ValueError):
            trial.verify_extra({NAME: worker_report()}, protected)

    def test_format_errors_are_recorded_without_replacing_transport_errors(self):
        trial = workload()
        required = {"dynamic-sdk": raw_report()}
        for invalid in (b"short", worker_report(state=1), worker_report(magic=0),
                        worker_report(version=2), worker_report(origin=7)):
            captures = {**required, NAME: invalid}
            observations, errors = fixture.process_fixture.extra_capture_observations(
                trial, captures, {}, {})
            self.assertIn(NAME, errors)
            self.assertEqual(errors[NAME], observations[NAME]["decode_error"])
            self.assertFalse(observations[NAME]["authoritative"])
            self.assertNotIn("recorded", observations[NAME])
        observations, errors = fixture.process_fixture.extra_capture_observations(
            trial, required, {NAME: "export is absent"}, {})
        self.assertEqual(errors[NAME], "export is absent")
        observations, errors = fixture.process_fixture.extra_capture_observations(
            trial, required, {}, {NAME: "QMP read timeout"})
        self.assertEqual(errors[NAME], "QMP read timeout")
        for valid in (bytes(128), worker_report()):
            observations, errors = fixture.process_fixture.extra_capture_observations(
                trial, {**required, NAME: valid}, {}, {})
            self.assertNotIn(NAME, errors)
            self.assertNotIn("status", observations[NAME])

    def test_missing_symbol_and_read_failure_remain_optional_but_primary_failure_is_fatal(self):
        trial = workload()
        def symbol(_elf, export, _loads):
            if export == fixture.WORKER_OBSERVATION_SYMBOL:
                raise ValueError("new optional export absent in old kernel")
            size = 768 if export == fixture.REPORT_SYMBOL else 128
            return {"va": 4096, "pa": 4096, "size": size}
        with patch.object(fixture.process_fixture, "symbol", side_effect=symbol):
            locations, errors = fixture.process_fixture.extra_report_locations(b"elf", {"segments": []}, trial)
        self.assertEqual(set(locations), {"dynamic-sdk", "dynamic-file-custody"})
        self.assertIn(NAME, errors)
        def read(name, _location):
            if name == "native-" + NAME + ".bin":
                raise TimeoutError("optional read failed")
            return raw_report()
        captures, errors = fixture.process_fixture.capture_extra_reports(
            {"dynamic-sdk": {}, NAME: {}}, read, trial.optional_observation_reports)
        self.assertEqual(captures, {"dynamic-sdk": raw_report()})
        self.assertEqual(errors, {NAME: "optional read failed"})
        with self.assertRaises(TimeoutError):
            fixture.process_fixture.capture_extra_reports({"dynamic-sdk": {}},
                lambda *_: (_ for _ in ()).throw(TimeoutError("required read failed")),
                trial.optional_observation_reports)

    def test_readback_keeps_the_exact_optional_bytes_and_still_requires_primary(self):
        trial = workload()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "native-dynamic-sdk.bin").write_bytes(raw_report())
            self.assertEqual(trial.read_extra_captures(directory), {"dynamic-sdk": raw_report()})
            raw = worker_report(5, 5)
            (directory / ("native-" + NAME + ".bin")).write_bytes(raw)
            captures = trial.read_extra_captures(directory)
            self.assertEqual(captures[NAME], raw)
            self.assertEqual(set(captures), {"dynamic-sdk", NAME})
            (directory / "native-dynamic-sdk.bin").unlink()
            with self.assertRaises(OSError):
                trial.read_extra_captures(directory)


if __name__ == "__main__":
    unittest.main()
