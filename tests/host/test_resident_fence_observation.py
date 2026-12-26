"""Optional CPU0 containment evidence stays outside the dynamic SDK oracle."""
from pathlib import Path
from hashlib import sha256
import os
import re
import struct
import subprocess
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


class CoordinationOverrunReaderTests(unittest.TestCase):
    NAME = fixture.COORDINATION_OVERRUN_NAME
    EXTENT = fixture.COORDINATION_OVERRUN_BYTES
    END = 115_805_592_288
    ACTUAL = 1_900_285

    def words(self):
        return [2, fixture.COORDINATION_OVERRUN_MAGIC, 1, 1, self.ACTUAL, self.END,
                0, 1158, 3, 70_100_000, 8_100_000, 2_100_000,
                68_199_715, 6_199_715, 199_715, 70_000_000, 8_000_000, 2_000_000]

    def pack(self, words=None):
        return struct.pack("<18Q", *(self.words() if words is None else words))

    def parent(self, kind=4, used=None, crossed=False):
        payload = (self.ACTUAL if used is None else used, self.END, int(crossed), 0)
        return fixture.decode_resident_fence_observation(report(kind=kind, payload=payload))

    def test_complete_determinant_and_prior_after_bounds(self):
        decoder = fixture.decode_coordination_overrun_observation
        out = decoder(self.pack(), self.parent())
        self.assertTrue(out["recorded"])
        self.assertTrue(out["publication_complete"])
        self.assertTrue(out["same_fault_fields_match"])
        self.assertFalse(out["authoritative"])
        self.assertFalse(out["causal_phase_proof"])
        self.assertTrue(out["prior_valid"])
        self.assertEqual(out["accounted_window"], 1158)
        self.assertEqual(out["prior_unavailable_credit_ns"]["kernel_coordination"], 199_715)
        self.assertEqual(out["after_unavailable_credit_ns"]["kernel_coordination"], 2_100_000)
        flagged_max = self.words()
        flagged_max[9] = UNOBSERVED
        flagged_max[12] = UNOBSERVED - self.ACTUAL
        row = decoder(self.pack(flagged_max), self.parent())
        self.assertTrue(row["after_valid"])
        self.assertTrue(row["prior_valid"])
        self.assertEqual(row["after_unavailable_credit_ns"]["total"], UNOBSERVED)
        self.assertEqual(row["prior_unavailable_credit_ns"]["total"], UNOBSERVED - self.ACTUAL)
        flagged_max[6] = 1; flagged_max[8] = 1; flagged_max[12:15] = [UNOBSERVED] * 3
        row = decoder(self.pack(flagged_max), self.parent(crossed=True))
        self.assertTrue(row["after_valid"])
        self.assertFalse(row["prior_valid"])
        self.assertEqual(row["after_unavailable_credit_ns"]["total"], UNOBSERVED)
        for parent in (None, self.parent(used=1), self.parent(crossed=True),
                       fixture.decode_resident_fence_observation(report(state=1))):
            row = decoder(self.pack(), parent)
            self.assertTrue(row["recorded"])
            self.assertFalse(row["same_fault_fields_match"])
        boundary = self.words(); boundary[5] = 115_900_000_000
        self.assertTrue(decoder(self.pack(boundary), None)["prior_valid"])
        crossed = self.words(); crossed[6] = 1; crossed[8] = 1
        crossed[9:12] = [3_000_000, 2_000_000, 1_000_000]
        crossed[12:15] = [UNOBSERVED] * 3
        row = decoder(self.pack(crossed), self.parent(crossed=True))
        self.assertTrue(row["same_fault_fields_match"])
        self.assertFalse(row["prior_valid"])
        self.assertNotIn("prior_unavailable_credit_ns", row)
        unknown = self.words(); unknown[8] = 0; unknown[9] = UNOBSERVED
        unknown[12:15] = [UNOBSERVED] * 3
        row = decoder(self.pack(unknown), None)
        self.assertFalse(row["after_valid"])
        self.assertNotIn("after_unavailable_credit_ns", row)
        underflow = self.words(); underflow[8] = 1; underflow[11] = 1
        underflow[12:15] = [UNOBSERVED] * 3
        row = decoder(self.pack(underflow), None)
        self.assertTrue(row["after_valid"])
        self.assertFalse(row["prior_valid"])

    def test_raw_state_flags_and_numeric_consistency_reject(self):
        decoder = fixture.decode_coordination_overrun_observation
        self.assertFalse(decoder(bytes(self.EXTENT), None)["recorded"])
        unfinished = self.words(); unfinished[0] = 1
        row = decoder(self.pack(unfinished), None)
        self.assertEqual(row["capture_status"], "INCOMPLETE_PUBLICATION")
        self.assertEqual(row["raw_words"], unfinished)
        self.assertNotIn("actual_delta_ns", row)
        with self.assertRaises(ValueError):
            decoder(self.pack()[:-8], self.parent())
        for index, value in ((0, 0), (0, 3), (1, 0), (2, 2), (3, 4), (6, 2),
                             (6, 1), (7, 1157), (8, 2), (8, 1), (8, 0),
                             (9, 2), (10, 1), (12, 1), (15, 1), (17, 1)):
            with self.subTest(index=index, value=value), self.assertRaises(ValueError):
                bad = self.words(); bad[index] = value
                decoder(self.pack(bad), self.parent())
        impossible_unknown = self.words(); impossible_unknown[8] = 0
        impossible_unknown[12:15] = [UNOBSERVED] * 3
        with self.assertRaises(ValueError):
            decoder(self.pack(impossible_unknown), self.parent())
        inconsistent_max = self.words(); inconsistent_max[9] = UNOBSERVED
        with self.assertRaises(ValueError):
            decoder(self.pack(inconsistent_max), self.parent())
        no_excess = self.words()
        no_excess[9:12] = [3_000_000, 2_000_000, 2_000_000]
        no_excess[12:15] = [value - self.ACTUAL for value in no_excess[9:12]]
        with self.assertRaises(ValueError):
            decoder(self.pack(no_excess), self.parent())

    def bind(self, trial, *, location=None, flags=6, error=None, duplicate=False, aliases=()):
        exact = b"exact-signed-kernel"
        load = {"type": 1, "flags": flags, "va": 0x1000, "pa": 0x2000, "mem": 0x1000}
        parsed = {"segments": [load] * (2 if duplicate else 1) + list(aliases)}
        location = {"va": 0x1100, "pa": 0x2100, "size": self.EXTENT} if location is None else location
        def lookup(elf, name, loads):
            self.assertIs(elf, exact)
            self.assertEqual(name, fixture.COORDINATION_OVERRUN_SYMBOL)
            if error is not None:
                raise ValueError(error)
            return location
        with patch.object(fixture, "decode_elf", return_value=parsed), \
             patch.object(fixture.process_fixture, "symbol", side_effect=lookup):
            trial.bind_coordination_observation(exact)
        return exact

    def test_exact_symbol_and_writable_mapping_required_before_registration(self):
        trial = workload()
        self.assertNotIn(self.NAME, trial.extra_reports)
        self.assertIn(self.NAME, trial.optional_observation_reports)
        self.assertIn(self.NAME, trial.failure_only_observation_reports)
        for options in ({"flags": 4}, {"flags": 7}, {"duplicate": True},
                        {"aliases": ({"type": 1, "flags": 4, "va": 0x4000,
                                      "pa": 0x2000, "mem": 0x1000},)},
                        {"aliases": ({"type": 1, "flags": 4, "va": 0x4000,
                                      "pa": 0x2180, "mem": 0x40},)},
                        {"error": "missing symbol V040_CPU0_COORDINATION_OVERRUN"},
                        {"error": "ambiguous symbol V040_CPU0_COORDINATION_OVERRUN"},
                        {"location": {"va": 0x1101, "pa": 0x2101, "size": self.EXTENT}},
                        {"location": {"va": 0x1100, "pa": 0x2108, "size": self.EXTENT}},
                        {"location": {"va": 0x1ff0, "pa": 0x2ff0, "size": self.EXTENT}},
                        {"location": {"va": 0x1100, "pa": 0x2100, "size": self.EXTENT - 8}}):
            with self.subTest(options=options):
                self.bind(trial, **options)
                self.assertNotIn(self.NAME, trial.extra_reports)
                row = trial.coordination_observation({self.NAME:self.pack()}, self.parent())
                self.assertEqual(row["capture_status"], "UNBOUND_EXACT_ELF")
                self.assertNotIn("observation", row)
                self.assertIn("decode_error", row)
        exact = self.bind(trial)
        self.assertEqual(list(trial.extra_reports)[-1], self.NAME)
        self.assertEqual(trial.extra_reports[self.NAME], (fixture.COORDINATION_OVERRUN_SYMBOL, self.EXTENT))
        row = trial.coordination_observation({self.NAME:self.pack()}, self.parent())
        self.assertEqual(row["elf_sha256"], sha256(exact).hexdigest())
        self.assertTrue(row["complete"])
        self.assertTrue(row["observation"]["same_fault_fields_match"])
        self.bind(trial, error="new ELF missing export")
        self.assertNotIn(self.NAME, trial.extra_reports)
        self.assertIsNone(trial.coordination_location)

    def test_partial_read_hash_preserved_and_optional_never_changes_verdict(self):
        trial = workload()
        self.bind(trial)
        required = {"dynamic-sdk": raw_report()}
        protected = {"status": "PASS", "state": 4}
        expected = trial.verify_extra(required, protected)
        for raw in (self.pack(), self.pack()[:-8], bytes(self.EXTENT), b"malformed", bytes(self.EXTENT + 1)):
            self.assertEqual(trial.verify_extra({**required, self.NAME: raw}, protected), expected)
            with self.assertRaises(ValueError):
                trial.verify_extra({**required, self.NAME: raw}, {"status": "FAIL", "state": 4})
        partial = self.pack()[:-8]
        with tempfile.TemporaryDirectory() as path:
            trial.coordination_capture_directory = Path(path)
            out = Path(path) / fixture.COORDINATION_OVERRUN_FILE
            out.write_bytes(partial)
            observations, errors = fixture.process_fixture.extra_capture_observations(
                trial, {**required, "resident-fence-observation":report(kind=4,
                    payload=(self.ACTUAL, self.END, 0, 0))}, {}, {self.NAME:"partial protected report readback"})
            row = observations[self.NAME]
            self.assertEqual(row["sha256"], sha256(partial).hexdigest())
            self.assertEqual(row["bytes"], len(partial))
            self.assertFalse(row["complete"])
            self.assertNotIn("observation", row)
            self.assertEqual(errors[self.NAME], "partial protected report readback")


class CoordinationOverrunSourceTests(unittest.TestCase):
    def test_only_original_overrun_paths_publish_and_charge_supplement(self):
        resident = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
        observer = (ROOT / "kernel/src/arch/aarch64/production/signed_resident/fence_observation.rs").read_text()
        self.assertIn("static REPORT: [AtomicU64; 10]", observer)
        self.assertIn("const COORD_WORDS: usize = 18;", observer)
        self.assertIn("core::mem::size_of_val(&REPORT) + core::mem::size_of_val(&COORD_REPORT)", observer)
        reads = re.findall(r'if receipt\.overrun \{\s*#\[cfg\(feature = "v0303-dynamic-runtime-trial"\)\]\s*'
                           r'fence_observation::record_coordination_overrun\(\s*'
                           r'fence_observation::CoordinationOrigin::(\w+),\s*receipt,\s*'
                           r'(?:end|c\.cursor)\.wall,\s*&self\.ledger,\s*\);', resident)
        self.assertEqual(reads, ["SampleGap", "FinishCpu0Turn", "AccountIdle"])
        self.assertEqual(resident.count("fence_observation::record_coordination_overrun("), 3)
        body = observer.split("fn record_coordination_overrun(", 1)[1].split("/// Preserve the existing typed fault", 1)[0]
        for forbidden in ("timer::", "now_ns()", "&mut Cpu0BudgetLedger", "scheduler::"):
            self.assertNotIn(forbidden, body)
        self.assertIn("!receipt.crossed_window && after_valid", body)
        self.assertIn("ledger.ordinary_closed()", body)
        self.assertLess(body.index(".compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)"),
                        body.index("cell.store(value, Ordering::Relaxed)"))
        self.assertLess(body.index("cell.store(value, Ordering::Relaxed)"),
                        body.index("COORD_REPORT[0].store(2, Ordering::Release)"))

    def test_actual_recorder_failure_only_and_crossed_prior_unknown(self):
        observer = (ROOT / "kernel/src/arch/aarch64/production/signed_resident/fence_observation.rs").read_text()
        budget = (ROOT / "crates/kernel-core/src/control_plane/role_budget_v0199.rs").read_text()
        resource = (ROOT / "crates/contracts/src/resource.rs").read_text()
        constants = "\n".join(re.search(r"(?m)^pub const " + name + r": [^=]+ = [^;]+;", budget)[0]
                              for name in ("LIMIT_NS", "CLASS_LIMITS", "KERNEL_COORDINATION_LIMIT_NS"))
        constants += "\n" + re.search(r"(?m)^pub const CPU_ACCOUNTING_WINDOW_NS: u64 = [^;]+;", resource)[0]
        constants += "\nconst WINDOW_NS: u64 = CPU_ACCOUNTING_WINDOW_NS;"
        storage = observer[observer.index("const COORD_MAGIC:"):observer.index("pub(super) const METADATA_BYTES:")]
        recorder = observer[observer.index("#[repr(u64)]"):observer.index("/// Preserve the existing typed fault")]
        program = r"""
use std::sync::atomic::{AtomicU64, Ordering};
const UNOBSERVED: u64 = u64::MAX;
static SLOT: AtomicU64 = AtomicU64::new(0);
mod cpu {
    pub fn registered_slot() -> Option<usize> { Some(super::SLOT.load(super::Ordering::Relaxed) as usize) }
}
#[derive(Clone, Copy)]
struct Settlement { actual_ns: u64, overrun: bool, crossed_window: bool }
enum Class { Coordination = 3 }
struct Cpu0BudgetLedger {
    window: Option<u64>, total: Option<u64>, class: u64, kernel: u64, closed: bool,
}
impl Cpu0BudgetLedger {
    fn aligned_window(&self) -> Option<u64> { self.window }
    fn total_spent(&self) -> Result<u64, ()> { self.total.ok_or(()) }
    fn spent(&self, _: Class) -> u64 { self.class }
    fn kernel_coordination_spent(&self) -> u64 { self.kernel }
    fn ordinary_closed(&self) -> bool { self.closed }
}
// CONST
// ACTUAL
fn reset() {
    for cell in &COORD_REPORT { cell.store(0, Ordering::Relaxed); }
    SLOT.store(0, Ordering::Relaxed);
}
fn observed() -> [u64;18] { core::array::from_fn(|i| COORD_REPORT[i].load(Ordering::Acquire)) }
fn receipt(crossed: bool) -> Settlement {
    Settlement { actual_ns: 1_900_285, overrun: true, crossed_window: crossed }
}
fn ledger() -> Cpu0BudgetLedger {
    Cpu0BudgetLedger { window: Some(1158), total: Some(70_100_000),
        class: 8_100_000, kernel: 2_100_000, closed: true }
}
#[test]
fn same_window_accepted_receipt_latches_exact_prior_and_after() {
    reset();
    record_coordination_overrun(CoordinationOrigin::SampleGap,receipt(false),115_805_592_288,&ledger());
    let first=observed();
    assert_eq!(first,[2,COORD_MAGIC,1,1,1_900_285,115_805_592_288,0,1158,3,
        70_100_000,8_100_000,2_100_000,68_199_715,6_199_715,199_715,
        LIMIT_NS,CLASS_LIMITS[3],KERNEL_COORDINATION_LIMIT_NS]);
    record_coordination_overrun(CoordinationOrigin::FinishCpu0Turn,receipt(true),115_805_592_288,&ledger());
    assert_eq!(observed(),first);
}
#[test]
fn crossed_and_invalid_windows_never_derive_prior() {
    reset();
    record_coordination_overrun(CoordinationOrigin::AccountIdle,receipt(true),115_805_592_288,&ledger());
    let row=observed();
    assert_eq!((row[0],row[3],row[6],row[8]),(2,3,1,1));
    assert_eq!(&row[12..15],&[UNOBSERVED;3]);
    reset();
    let mut invalid=ledger();invalid.window=Some(1157);
    record_coordination_overrun(CoordinationOrigin::SampleGap,receipt(false),115_805_592_288,&invalid);
    let row=observed();
    assert_eq!(row[8],0);
    assert_eq!(&row[12..15],&[UNOBSERVED;3]);
    reset();
    record_coordination_overrun(CoordinationOrigin::SampleGap,receipt(false),115_900_000_000,&ledger());
    assert_eq!(observed()[8],3); // half-open ending boundary retains window1158
    reset();
    let mut underflow=ledger();underflow.kernel=1;
    record_coordination_overrun(CoordinationOrigin::SampleGap,receipt(false),115_805_592_288,&underflow);
    assert_eq!(observed()[8],1);
    assert_eq!(&observed()[12..15],&[UNOBSERVED;3]);
    for invalid in [
        Cpu0BudgetLedger { total:None,..ledger() },
        Cpu0BudgetLedger { class:1,..ledger() },
    ] {
        reset();
        record_coordination_overrun(CoordinationOrigin::SampleGap,receipt(false),115_805_592_288,&invalid);
        assert_eq!(observed()[8],0);
        assert_eq!(&observed()[12..15],&[UNOBSERVED;3]);
    }
}
#[test]
fn nonoverrun_open_ledger_wrong_cpu_and_partial_ones_are_never_latched() {
    reset();
    let mut not_overrun=receipt(false);not_overrun.overrun=false;
    record_coordination_overrun(CoordinationOrigin::SampleGap,not_overrun,115_805_592_288,&ledger());
    assert_eq!(observed(),[0;18]);
    let mut open=ledger();open.closed=false;
    record_coordination_overrun(CoordinationOrigin::SampleGap,receipt(false),115_805_592_288,&open);
    assert_eq!(observed(),[0;18]);
    SLOT.store(1,Ordering::Relaxed);
    record_coordination_overrun(CoordinationOrigin::SampleGap,receipt(false),115_805_592_288,&ledger());
    assert_eq!(observed(),[0;18]);
    reset();COORD_REPORT[0].store(1,Ordering::Release);
    record_coordination_overrun(CoordinationOrigin::SampleGap,receipt(false),115_805_592_288,&ledger());
    assert_eq!(observed()[0],1);
    assert!(observed()[1..].iter().all(|&x|x==0));
}
"""
        program = program.replace("// CONST", constants).replace("// ACTUAL",
                                  storage + recorder.replace("pub(super)", ""))
        with tempfile.TemporaryDirectory(prefix="coordination-overrun-") as tmp:
            source = Path(tmp) / "recorder.rs"
            binary = source.with_suffix("")
            source.write_text(program)
            subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024",
                            "--test", str(source), "-o", str(binary)], check=True, timeout=60)
            run = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                 capture_output=True, timeout=15)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("3 passed", run.stdout)


if __name__ == "__main__":
    unittest.main()
