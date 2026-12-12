"""Optional CPU0 containment evidence stays outside the dynamic SDK oracle."""
from pathlib import Path
import re
import struct
import tempfile
import unittest
from unittest.mock import patch

from tests.host.test_native_dynamic_sdk_fixture import fixture, manifest, raw_report


ROOT = Path(__file__).resolve().parents[2]
NAME = "resident-fence-observation"
UNOBSERVED = (1 << 64) - 1


def report(*, origin=1, kind=1, payload=(0, 0, 0, 0), **changes):
    words = [2, 0x43595852464E4331, 1, origin, kind, *payload, 123_456]
    for name, value in changes.items():
        words[fixture.RESIDENT_FENCE_FIELDS.index(name)] = value
    return struct.pack("<10Q", *words)


def workload():
    trial = fixture.DynamicWorkload({})
    trial.manifest = manifest()
    return trial


class ResidentFenceObservationTests(unittest.TestCase):
    def test_empty_and_partial_never_invent_a_published_fault(self):
        empty = fixture.decode_resident_fence_observation(bytes(80))
        self.assertEqual(empty["state_name"], "empty")
        self.assertFalse(empty["recorded"])
        self.assertFalse(empty["publication_complete"])
        self.assertFalse(empty["authoritative"])
        self.assertIsNone(empty["kind_name"])
        # An unpublished payload is raw evidence only, even when all fields
        # have reached memory or their intermediate values are not a schema.
        for words in ([1] + [0] * 9, [1] + [UNOBSERVED] * 9,
                      list(struct.unpack("<10Q", report(state=1)))):
            row = fixture.decode_resident_fence_observation(struct.pack("<10Q", *words))
            self.assertEqual(row["state_name"], "incomplete")
            self.assertEqual(row["raw_words"], words)
            self.assertFalse(row["recorded"])
            self.assertFalse(row["publication_complete"])
            self.assertFalse(row["authoritative"])
            self.assertIsNone(row["origin_name"])
            self.assertIsNone(row["kind_name"])
            self.assertNotIn("payload", row)
            self.assertNotIn("status", row)

    def test_frozen_faults_preserve_their_original_fields(self):
        cases = (
            (1, (0, 0, 0, 0), "operation", {"raw_error": 0, "error_name": "Invalid"}),
            (2, (0, 8_000_001, 8_000_000, 0), "budget",
             {"actor": 0, "used": 8_000_001, "prepaid": 8_000_000}),
            (3, (12, 101, 100, 0), "deadline", {"actor": 12, "ended": 101, "deadline": 100}),
            (4, (20, 300, 1, 0), "coordination", {"used": 20, "ended": 300, "crossed": True}),
            (5, (12, 9, (1 << 64) - 125, 0), "role_exit",
             {"actor_id": 12, "actor_generation": 9, "exit_status": -125}),
            (6, (12, 9, 0x96000044, 0x12345000), "role_fault",
             {"actor_id": 12, "actor_generation": 9, "esr": 0x96000044, "far": 0x12345000}),
        )
        for kind, values, name, expected in cases:
            with self.subTest(kind=kind):
                row = fixture.decode_resident_fence_observation(report(kind=kind, payload=values))
                self.assertTrue(row["recorded"])
                self.assertTrue(row["publication_complete"])
                self.assertFalse(row["authoritative"])
                self.assertEqual(row["origin_name"], "fence")
                self.assertEqual(row["kind_name"], name)
                self.assertEqual(row["payload"], expected)
                self.assertEqual(tuple(row[name] for name in ("a", "b", "c", "d")), values)
                self.assertEqual(row["last_accounted_wall_ns"], 123_456)
                self.assertTrue(row["accounted_wall_observed"])
                self.assertNotIn("status", row)
        row = fixture.decode_resident_fence_observation(report(last_accounted_wall_ns=UNOBSERVED))
        self.assertFalse(row["accounted_wall_observed"])
        self.assertEqual(row["last_accounted_wall_ns"], UNOBSERVED)

    def test_error_zero_is_invalid_and_enum_matches_control_plane_owner(self):
        source = (ROOT / "crates/kernel-core/src/control_plane/mod.rs").read_text()
        body = re.search(r"pub enum Error\s*\{([^}]+)\}", source, re.S)[1]
        variants = tuple(value.strip() for value in body.split(",") if value.strip())
        self.assertEqual(variants, fixture.RESIDENT_FENCE_ERRORS)
        for code, name in enumerate(variants):
            row = fixture.decode_resident_fence_observation(report(payload=(code, 0, 0, 0)))
            self.assertEqual(row["raw_error_name"], name)
            self.assertEqual(row["a"], code)
        with self.assertRaises(ValueError):
            fixture.decode_resident_fence_observation(report(payload=(len(variants), 0, 0, 0)))

    def test_degraded_reason_is_separate_from_fault_and_reserves_payload(self):
        expected = ("unspecified", "signed_media_unavailable", "signed_roles_fenced",
                    "lifecycle_packages_unqualified", "network_policy_rejected",
                    "role_services_unqualified", "snapshot_authority_unqualified",
                    "business_package_unqualified", "kaslr_unavailable", "other_static_reason")
        for kind, name in enumerate(expected):
            row = fixture.decode_resident_fence_observation(report(origin=2, kind=kind))
            self.assertEqual(row["origin_name"], "degraded")
            self.assertEqual(row["kind_name"], name)
            self.assertIsNone(row["raw_error_name"])
            self.assertEqual(row["payload"], {})
        for changed in (report(origin=2, kind=10), report(origin=2, kind=0, a=1)):
            with self.assertRaises(ValueError):
                fixture.decode_resident_fence_observation(changed)

    def test_extent_publication_header_and_kind_are_checked(self):
        good = report()
        invalid = (b"", good[:-1], good + b"\0", bytearray(good), None, "0" * 80,
                   report(state=0), report(state=3), report(magic=0), report(version=2),
                   report(origin=0), report(origin=3), report(kind=0), report(kind=7))
        for raw in invalid:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                fixture.decode_resident_fence_observation(raw)

    def test_fault_specific_reserved_words_flags_and_signed_exit_are_checked(self):
        invalid = (report(b=1), report(c=1), report(d=1),
                   report(kind=2, d=1), report(kind=3, d=1),
                   report(kind=4, c=2), report(kind=4, d=1),
                   report(kind=5, payload=(0, 1, 0, 0)),
                   report(kind=5, payload=(1, 0, 0, 0)),
                   report(kind=5, payload=(1, 1, 0, 1)),
                   report(kind=5, payload=(1, 1, 1 << 31, 0)),
                   report(kind=5, payload=(1, 1, (1 << 64) - (1 << 31) - 1, 0)),
                   report(kind=6, payload=(0, 1, 0, 0)),
                   report(kind=6, payload=(1, 0, 0, 0)))
        for raw in invalid:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                fixture.decode_resident_fence_observation(raw)
        for signed in (-(1 << 31), -1, 0, (1 << 31) - 1):
            row = fixture.decode_resident_fence_observation(
                report(kind=5, payload=(1, 1, signed % (1 << 64), 0)))
            self.assertEqual(row["payload"]["exit_status"], signed)

    def test_optional_evidence_never_changes_the_existing_pass_oracle(self):
        trial = workload()
        required = {"dynamic-sdk": raw_report()}
        protected = {"status": "PASS", "state": 4}
        expected = trial.verify_extra(required, protected)
        self.assertIn(NAME, trial.optional_observation_reports)
        self.assertEqual(trial.extra_reports[NAME], ("V0303_RESIDENT_FENCE_OBSERVATION", 80))
        for optional in ({}, {NAME: bytes(80)}, {NAME: report()}, {NAME: report(state=1)},
                         {NAME: report(version=2)}, {NAME: b"malformed"}):
            captures = {**required, **optional}
            self.assertEqual(trial.verify_extra(captures, protected), expected)
            for refused in ({"status": "FAIL", "state": 4}, {"status": "PASS", "state": 3}):
                with self.assertRaises(ValueError):
                    trial.verify_extra(captures, refused)
            with self.assertRaises(ValueError):
                trial.verify_extra({**captures, "dynamic-sdk": bytes(768)}, protected)
        with self.assertRaises(ValueError):
            trial.verify_extra({NAME: report()}, protected)

    def test_observation_errors_keep_missing_symbol_and_transport_context(self):
        trial = workload()
        required = {"dynamic-sdk": raw_report()}
        for invalid in (b"short", report(magic=0), report(origin=3), report(kind=7)):
            observations, errors = fixture.process_fixture.extra_capture_observations(
                trial, {**required, NAME: invalid}, {}, {})
            self.assertEqual(errors[NAME], observations[NAME]["decode_error"])
            self.assertFalse(observations[NAME]["authoritative"])
        for location, transport, expected in (({NAME: "old kernel has no symbol"}, {}, "old kernel has no symbol"),
                                             ({}, {NAME: "QMP read failed"}, "QMP read failed")):
            observations, errors = fixture.process_fixture.extra_capture_observations(
                trial, required, location, transport)
            self.assertEqual(errors[NAME], expected)
            self.assertFalse(observations[NAME]["authoritative"])
        for valid in (bytes(80), report(), report(state=1)):
            observations, errors = fixture.process_fixture.extra_capture_observations(
                trial, {**required, NAME: valid}, {}, {})
            self.assertNotIn(NAME, errors)
            self.assertNotIn("status", observations[NAME])

    def test_capture_optional_absence_read_failure_and_old_readback(self):
        trial = workload()
        exports = {export: size for export, size in trial.extra_reports.values()}
        def symbol(_elf, export, _loads):
            if export == fixture.RESIDENT_FENCE_SYMBOL:
                raise ValueError("old kernel has no resident observer")
            return {"va": 4096, "pa": 4096, "size": exports[export]}
        with patch.object(fixture.process_fixture, "symbol", side_effect=symbol):
            locations, errors = fixture.process_fixture.extra_report_locations(b"elf", {"segments": []}, trial)
        self.assertNotIn(NAME, locations)
        self.assertEqual(errors, {NAME: "old kernel has no resident observer"})
        def read(name, _location):
            if name == "native-" + NAME + ".bin":
                raise TimeoutError("resident capture failed")
            return raw_report()
        captures, errors = fixture.process_fixture.capture_extra_reports(
            {"dynamic-sdk": {}, NAME: {}}, read, trial.optional_observation_reports)
        self.assertEqual(captures, {"dynamic-sdk": raw_report()})
        self.assertEqual(errors, {NAME: "resident capture failed"})
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            primary = directory / "native-dynamic-sdk.bin"
            primary.write_bytes(raw_report())
            self.assertEqual(trial.read_extra_captures(directory), {"dynamic-sdk": raw_report()})
            (directory / ("native-" + NAME + ".bin")).write_bytes(report())
            self.assertEqual(trial.read_extra_captures(directory), {"dynamic-sdk": raw_report(), NAME: report()})
            primary.unlink()
            with self.assertRaises(OSError):
                trial.read_extra_captures(directory)


if __name__ == "__main__":
    unittest.main()
