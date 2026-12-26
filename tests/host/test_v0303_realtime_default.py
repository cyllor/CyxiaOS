"""Adversarial replay tests; synthetic records are never native evidence."""
import base64
import copy
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import time
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zlib

from tools.verify_v0303_realtime_default import (
    ANCHOR_PRIORITY, BUDGET_NS, DEADLINE_NS, EXIT_MARGIN_NS, NATIVE_TURN_NS, PERIOD_NS,
    PROBE_MAGIC, ROOT, TARGET, EVIDENCE_INCONCLUSIVE, FAILURE_CLASSES, GUEST_CONTRACT,
    HOST_OR_VERIFIER_FAILURE, HOST_TELEMETRY, MULTIPLE_NON_PASS_CAUSES, RT_LABELS, RUN_CASES,
    MINIMUM_JOBS, TIMEOUT_INCONCLUSIVE, TIMEOUT_SECONDS, TRACE_LOSS, TRACE_LOSS_BOUND,
    TREATMENT_INVALID, EvidenceFailure, GuestContractFailure, TraceLossFailure,
    TreatmentInvalidFailure, attest_production_qemu,
    capture_failure_observations, check, checked_build, classify_failure, decode,
    budget_capture_ready, execution_plan, judge_guest_contract, payload_row, periodic_capture_ready,
    periodic_job_boundary, replay, summarize_failure_classes, verify_probe,
)


def frame(sequence, payload):
    header = struct.pack("<4sBBHQQ", b"CYX1", 1, 0, len(payload), 7, sequence)
    value = header + payload
    return value + struct.pack("<I", zlib.crc32(value))


def rows(case="periodic"):
    anchor = 1_000_000_000
    result = [
        ("SMP_BOOT_OK", 4, 15, 0),
        ("CYXIA_CONTROL_PLANE", 0, 0, 13),
        ("V020_SIGNED_BUSINESS_READY", 13, 14, 0),
        ("RT_ADMIT", 2, 258, PERIOD_NS),
        ("RT_LIMIT", 2, BUDGET_NS, DEADLINE_NS),
        ("RT_ANCHOR", 2, anchor, ANCHOR_PRIORITY),
        ("V020_SIGNED_BUSINESS_PROGRESS", 1, 1, 1),
    ]
    if case == "periodic":
        for job in range(3):
            release = anchor + job * PERIOD_NS
            result += [("RT_RELEASE", 2, release, release + DEADLINE_NS),
                       ("RT_SETTLE", 2, 2_000_000, 2_000_000),
                       ("RT_SETTLE", 2, 1_000_000, 3_000_000),
                       ("RT_COMPLETE", 2, release + 4_000_000, release + PERIOD_NS)]
    else:
        result.append(("RT_RELEASE", 2, anchor, anchor + DEADLINE_NS))
        result += [("RT_SETTLE", 2, 2_000_000, i * 2_000_000) for i in range(1, 15)]
        result += [("RT_SETTLE", 2, 2_000_000 - EXIT_MARGIN_NS, BUDGET_NS - EXIT_MARGIN_NS),
                   ("RT_STOP", 2, 1, BUDGET_NS - EXIT_MARGIN_NS)]
    result += [("V020_SIGNED_BUSINESS_PROGRESS", 5, 5, 5),
               ("V020_SIGNED_BUSINESS_PROGRESS", 8, 5 if case == "budget" else 8, 8)]
    return result


def uart(events, start=1):
    return b"".join(frame(i, f"{name} a={a} b={b} c={c}\n".encode())
                    for i, (name, a, b, c) in enumerate(events, start))


def lossy(events=None, *, lost=1, position=None):
    """Insert one bounded RT_TRACE_LOST record into a periodic event list."""
    events = list(rows() if events is None else events)
    if position is None:
        position = next(index for index, row in enumerate(events)
                        if row[0] == "RT_ANCHOR") + 1
    events.insert(position, ("RT_TRACE_LOST", 2, lost, 0))
    return events


def periodic_tail(release, jobs=1):
    """Fully observed closed periodic jobs starting at ``release``."""
    events = []
    for job in range(jobs):
        start = release + job * PERIOD_NS
        events += [("RT_RELEASE", 2, start, start + DEADLINE_NS),
                   ("RT_SETTLE", 2, 2_000_000, 2_000_000),
                   ("RT_SETTLE", 2, 1_000_000, 3_000_000),
                   ("RT_COMPLETE", 2, start + 4_000_000, start + PERIOD_NS)]
    return events


def stop_periodic(*chunks, deadline=1.0, previous_deadline=None):
    """Drive stop_periodic_observation with real framing over scripted chunks.

    ``serial_read`` mirrors capture(): it appends every observed byte, decodes
    frames and rejects failure rows through payload_row.  No byte is ever
    removed from the captured stream by the harness or the verifier.
    """
    from tools.transport import FrameDecoder
    from tools.verify_v0303_realtime_default import payload_row, stop_periodic_observation
    now, commands, snapshots = [0.0], [], []
    raw, events = bytearray(), []
    decoder = FrameDecoder()
    chunks = iter(chunks)

    class Qmp:
        running = False

        def __init__(self):
            self.deadline = previous_deadline

        def execute(self, command):
            commands.append((command, self.deadline))
            self.running = command == "cont"

    qmp = Qmp()

    def serial_read():
        if qmp.running:
            raise AssertionError("UART must be drained while all CPUs are stopped")
        chunk = next(chunks, b"")
        raw.extend(chunk)
        for payload in decoder.feed(chunk):
            row = payload_row(payload)
            if row is not None:
                events.append(row)
        if decoder.loss or decoder.corrupt:
            raise ValueError("corrupt UART trace")

    def snapshot():
        if qmp.running:
            raise AssertionError("snapshot must be taken while all CPUs are stopped")
        snapshots.append(qmp.running)
        return b""

    def sleep(seconds):
        assert seconds > 0
        now[0] += seconds

    error = None
    with patch("tools.verify_v0303_realtime_default.time.monotonic", side_effect=lambda: now[0]), \
         patch("tools.verify_v0303_realtime_default.time.sleep", side_effect=sleep):
        try:
            resumes = stop_periodic_observation(qmp, serial_read, decoder, events,
                                                snapshot, deadline)
        except (ValueError, TimeoutError) as caught:
            error, resumes = caught, None
    return {"resumes": resumes, "error": error, "commands": commands, "snapshots": snapshots,
            "raw": bytes(raw), "events": events, "decoder": decoder, "qmp": qmp,
            "now": now[0]}


def reference_qmp():
    cpus = [{"cpu-index": i, "thread-id": 100 + i, "target": "aarch64",
             "qom-type": "cortex-a53-arm-cpu"} for i in range(4)]
    records = []
    for seq, (name, value) in enumerate((
            ("stop", {}), ("query-status", {"running": False, "status": "paused"}),
            ("query-cpus-fast", cpus)), 1):
        records += [{"direction": "send", "message": {"execute": name, "id": seq}},
                    {"direction": "receive", "message": {"return": value, "id": seq}}]
    return records


# D4 a4 attempt4 budget-off probe-1/2/3.bin as
# (completed, total, wake, terms, progress). Start at a4f7d2b3.
D4_BUDGET_TERMS = 1 << 32
D4_BUDGET_SUM = 9_223_372_039_002_259_456
D4_BUDGET_PROBES = {
    "1": (2, D4_BUDGET_SUM, 50_549_769_504, D4_BUDGET_TERMS, 68_891_462),
    "2": (0, 0, 0, D4_BUDGET_TERMS, 10_836_612),
    "3": (2, D4_BUDGET_SUM, 50_535_987_168, D4_BUDGET_TERMS, 74_340_505),
}


class StartupWaitDiagnostics(unittest.TestCase):
    @staticmethod
    def trace(quiescent=True):
        def sample(start, duration):
            def point(offset):
                return [start + offset * 2, start + offset, start // 500 + int(offset >= 40)]
            return [start + 60, *point(0), *point(5), *point(40), *point(42),
                    *point(duration), 0, duration,
                    *(point(30) + point(34) if quiescent else [0] * 6)]
        return [0x4359585741495431, 2, 4, 2, 1, *sample(500, 45), *sample(100, 55)]

    @staticmethod
    def decode(words):
        from tools.verify_v0303_realtime_default import decode_startup_wait
        data = struct.pack(f"<{len(words)}Q", *words)
        return decode_startup_wait(data, sha256(data).hexdigest())

    def test_v2_places_appended_phases_in_execution_order_and_preserves_both_samples(self):
        decoded = self.decode(self.trace())
        self.assertEqual((decoded["count"], decoded["maximum_ordinal"]), (2, 1))
        self.assertEqual(decoded["maximum"]["cpu_ns"], 55)
        latest = decoded["latest"]
        self.assertEqual(latest["cpu_ns"], 45)
        self.assertEqual(latest["wall_ns"], 90)
        self.assertFalse(latest["gap_fault"])
        self.assertEqual([s["cpu_ns"] for s in latest["segments"]], [5, 25, 4, 6, 2, 3])
        self.assertEqual([s["irqs"] for s in latest["segments"]], [0, 0, 0, 1, 0, 0])
        self.assertEqual(latest["segments"][1]["to"], "wfi_return")
        self.assertEqual(latest["segments"][2]["to"], "timer_deasserted")
        self.assertFalse(decoded["authoritative"])
        self.assertNotIn("status", decoded)

    def test_zero_and_nonquiescent_traces_do_not_invent_samples(self):
        empty = self.decode([0] * 53)
        self.assertEqual(empty["count"], 0)
        self.assertNotIn("latest", empty)
        words = self.trace(False)
        words[4] = 2
        words[21] = 1
        words[29:] = words[5:29]
        summary = self.decode(words)
        self.assertEqual(summary["latest"], summary["maximum"])
        self.assertTrue(summary["latest"]["gap_fault"])
        self.assertEqual([s["cpu_ns"] for s in summary["latest"]["segments"]], [5, 35, 2, 3])
        self.assertFalse(summary["latest"]["quiescent_samples"])

    def test_first_maximum_survives_equal_duration_but_cannot_overlap_the_latest(self):
        words = self.trace()
        words[18:21] = [610, 555, 2]
        words[22] = 55
        self.assertEqual(self.decode(words)["maximum_ordinal"], 1)
        words[42] = 501
        with self.assertRaises(ValueError):
            self.decode(words)

    def test_refuse_torn_malformed_and_inconsistent_samples(self):
        for index, value in ((0, 1), (1, 1), (2, 3), (2, 6), (3, 0), (4, 0), (4, 3),
                             (4, 2), (5, 500), (21, 2), (22, 46), (29+16, 2),
                             (29+17, 0), (9, 499), (10, 499), (20, 0), (23, 700)):
            with self.subTest(index=index, value=value), self.assertRaises(ValueError):
                words = self.trace()
                words[index] = value
                self.decode(words)
        words = self.trace()
        words[23:26] = [0] * 3
        with self.assertRaises(ValueError):
            self.decode(words)
        words = self.trace()
        words[18:21] = [612, 556, 1]
        words[22] = 56
        with self.assertRaises(ValueError):
            self.decode(words)
        for invalid in ([], [0] * 52, [0] * 54, self.trace()[:-1]):
            with self.assertRaises(ValueError):
                self.decode(invalid)

    def test_offline_attachment_never_changes_workload_result_or_capture_errors(self):
        from tools.verify_v0303_realtime_default import annotate_startup_wait
        name = "V020_SIGNED_STARTUP_WAIT_TRACE"
        raw = struct.pack("<53Q", *self.trace())
        meta = {"file": name + ".bin", "sha256": sha256(raw).hexdigest(),
                "bytes": len(raw), "location": {"size": len(raw)}, "complete": True}
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            for kind in ("ok", "missing", "digest", "short", "extended", "partial", "torn", "pass"):
                with self.subTest(kind=kind):
                    report = copy.deepcopy(meta)
                    observations = {"reports": {name: report}, "errors": {"other": "prior failure"},
                                    "authoritative": False}
                    run = {"status": "PASS" if kind == "pass" else "FAIL", "error": "original",
                           "failure_observations": observations}
                    file = folder / report["file"]
                    file.write_bytes(raw)
                    if kind == "missing":
                        file.unlink()
                    if kind == "digest":
                        report["sha256"] = "0" * 64
                    if kind == "short":
                        file.write_bytes(raw[:-1])
                    if kind == "extended":
                        file.write_bytes(raw + b"x")
                    if kind == "partial":
                        report["complete"] = False
                        observations["errors"][name] = "capture incomplete"
                    if kind == "torn":
                        torn = raw[:16] + struct.pack("<Q", 3) + raw[24:]
                        file.write_bytes(torn)
                        report["sha256"] = sha256(torn).hexdigest()
                    before = copy.deepcopy(run)
                    annotate_startup_wait(folder, run)
                    self.assertEqual(run["status"], before["status"])
                    self.assertEqual(run["error"], "original")
                    self.assertEqual(observations["errors"]["other"], "prior failure")
                    if kind == "ok":
                        self.assertEqual(observations["startup_wait"]["sha256"], meta["sha256"])
                        file.write_bytes(raw[:-1])
                        annotate_startup_wait(folder, run)
                        self.assertNotIn("startup_wait", observations)
                        self.assertIn(name, observations["errors"])
                    elif kind in ("partial", "pass"):
                        self.assertEqual(run, before)
                    else:
                        self.assertNotIn("startup_wait", observations)
                        self.assertIn(name, observations["errors"])


class RealtimeDefaultTests(unittest.TestCase):
    def test_missed_release_is_terminal_even_after_reported_trace_loss(self):
        missed = ('RT_MISSED', 2, 2_500_000_000, 1)
        with self.assertRaisesRegex(GuestContractFailure, 'missed RT release'):
            decode(uart([missed]))
        events = rows() + [('RT_TRACE_LOST', 2, 1, 0), missed]
        self.assertTrue(periodic_capture_ready([missed]))
        self.assertTrue(periodic_job_boundary([missed]))
        with self.assertRaisesRegex(ValueError, 'missed RT release'):
            check(events, 'periodic', 'off')

    def test_reference_topology_cross_checks_qmp_and_signed_roster(self):
        from tools.verify_v0303_realtime_default import reference_topology
        transcript = reference_qmp()
        found = reference_topology(transcript, rows())
        self.assertEqual(found["online_mask"], 15)
        self.assertEqual(found["business_mask"], 14)
        self.assertEqual(found["boot_epoch"], 13)
        self.assertEqual(found["vcpu_indices"], [0, 1, 2, 3])
        self.assertEqual(found["cpu0_business_execution"], "NOT_RUN")
        self.assertEqual(found["SEC-P06"], "NOT_RUN")
        for index, replacement in ((0, ("SMP_BOOT_OK", 4, 14, 0)),
                                   (2, ("V020_SIGNED_BUSINESS_READY", 13, 15, 0)),
                                   (2, ("V020_SIGNED_BUSINESS_READY", 12, 14, 0))):
            events = rows()
            events[index] = replacement
            with self.assertRaises(ValueError):
                reference_topology(transcript, events)

    def test_standalone_replay_binds_new_capture_and_keeps_legacy_unqualified(self):
        from tools.verify_v0303_realtime_default import digest, reference_topology, replay
        with TemporaryDirectory() as temp:
            root = Path(temp)
            serial, qmp = root / "serial.bin", root / "qmp.jsonl"
            serial.write_bytes(uart(rows()))
            terms = 1_000_000
            for slot in range(1, 4):
                (root / f"probe-{slot}.bin").write_bytes(struct.pack(
                    "<8Q", PROBE_MAGIC, 3, terms * (terms + 1) // 2, 1, terms, terms, 0, 0))
            self.assertNotIn("topology", replay(root, "periodic"))
            trace = reference_qmp()
            def store_trace():
                qmp.write_text("".join(json.dumps(row) + "\n" for row in trace))
            store_trace()
            summary = {"status": "PASS", "qmp_sha256": digest(qmp), "serial_sha256": digest(serial),
                       "probe_sha256": {str(i): digest(root / f"probe-{i}.bin") for i in range(1, 4)},
                       "topology": reference_topology(trace, rows())}
            (root / "run.json").write_text(json.dumps(summary))
            self.assertEqual(replay(root, "periodic")["topology"], summary["topology"])
            qmp.write_text(qmp.read_text() + " ")
            with self.assertRaises(ValueError):
                replay(root, "periodic")
            trace[-1]["message"]["return"][2]["cpu-index"] = 1
            store_trace()
            summary["qmp_sha256"] = digest(qmp)
            (root / "run.json").write_text(json.dumps(summary))
            with self.assertRaises(ValueError):
                replay(root, "periodic")

    def test_reference_topology_rejects_mismatched_or_ambiguous_vcpus(self):
        from tools.verify_v0303_realtime_default import reference_topology
        for key, value in (("cpu-index", 1), ("cpu-index", True), ("cpu-index", 7),
                           ("target", "x86_64"), ("qom-type", "cortex-a57-arm-cpu"),
                           ("thread-id", 101), ("thread-id", 0)):
            trace = reference_qmp()
            trace[-1]["message"]["return"][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                reference_topology(trace, rows())
        trace = reference_qmp()
        trace[-1]["message"]["return"].pop()
        with self.assertRaises(ValueError):
            reference_topology(trace, rows())

    def test_reference_topology_requires_final_stopped_query_and_exact_response(self):
        from tools.verify_v0303_realtime_default import reference_topology
        trace = reference_qmp()
        interrupted = trace[:-2] + [{"direction": "receive", "message": {"event": "RESET"}}] + trace[-2:]
        for bad in [trace[:-1], trace[2:], interrupted, trace + trace[-1:], trace + trace[-2:],
                    trace + [{"direction": "receive", "message": {"event": "RESUME"}}]]:
            with self.assertRaises(ValueError):
                reference_topology(bad, rows())
        for index, key, value in ((-1, "id", 2), (-1, "id", True), (-1, "error", {}),
                                  (-3, "return", {"running": True, "status": "running"}),
                                  (-2, "execute", "query-memory-size-summary")):
            bad = copy.deepcopy(trace)
            bad[index]["message"][key] = value
            with self.assertRaises(ValueError):
                reference_topology(bad, rows())

    def test_public_catalog_matches_the_external_d01_controller(self):
        from tools.verify_v0303_realtime_default import control_rules
        rules = control_rules()
        self.assertEqual(struct.unpack_from("<IHHQIIQ", rules),
                         (0x43595255, 2, 32, 9, 1, len(rules), 0))
        self.assertEqual(struct.unpack_from("<IHHQHHHHII", rules, 32),
                         (1, 1, 1, 0x100, 0, 0, 2, 0, 48, 0))
        ranks = {ordinal: rank for ordinal, rank, _ in struct.iter_unpack("<HHI", rules[64:])}
        # DecisionRecord v3 in sec_s_control uses mask 3 and fallback 1.
        self.assertEqual(sum(1 << n for n in ranks), 3)
        self.assertEqual(min(ranks, key=ranks.get), 1)

    def test_scratch_error_elf_layout_rejects_missing_ambiguous_or_unsafe_objects(self):
        from tools.elf64 import decode as decode_elf
        from tools.verify_v0303_realtime_default import scratch_error_location

        def fixture(fault=None):
            raw = bytearray(4096)
            va, pa = 0x40000000, 0x100000
            struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0,
                             b"\x7fELF\x02\x01\x01" + bytes(9), 2, 183, 1, va,
                             64, 256, 0, 64, 56, 1, 64, 4, 0)
            struct.pack_into("<IIQQQQQQ", raw, 64, 1, 4 if fault == "readonly" else 6,
                             0, va, pa, len(raw), 8192, 4096)
            labels = ("LAST_ERROR_CODE", "LAST_ERROR_SITE", "LAST_ERROR_SECTOR")
            strings = bytearray(b"\0")
            entries = [bytes(24)]
            for index, label in enumerate(labels):
                name = f"_ZN12cyxia_kernel3smp11scratch_blk{len(label)}{label}17h0123456789abcdefE.0"
                if fault == "missing" and index == 1:
                    name += "invalid"
                offset = len(strings)
                strings.extend(name.encode() + b"\0")
                address = va + 4096 + 8 * index
                if index == 2 and fault == "gap":
                    address += 8
                if index == 2 and fault == "unmapped":
                    address += 8192
                entries.append(struct.pack("<IBBHQQ", offset, 2 if fault == "function" and index == 1 else 1,
                                           0, 3, address, 4 if fault == "width" and index == 1 else 8))
            if fault == "duplicate":
                entries.append(entries[1])
            symtab = b"".join(entries)
            raw[512:512 + len(strings)] = strings
            raw[1024:1024 + len(symtab)] = symtab
            struct.pack_into("<IIQQQQIIQQ", raw, 320, 0, 3, 0, 0, 512, len(strings), 0, 0, 1, 0)
            struct.pack_into("<IIQQQQIIQQ", raw, 384, 0, 2, 0, 0, 1024, len(symtab), 1, 0, 8, 24)
            struct.pack_into("<IIQQQQIIQQ", raw, 448, 0, 8, 3, va + 4096, 4096, 24, 0, 0, 8, 0)
            return bytes(raw)

        raw = fixture()
        location = scratch_error_location(raw, decode_elf(raw)["segments"])
        self.assertEqual((location["pa"], location["size"]), (0x101000, 24))
        for fault in ("missing", "duplicate", "readonly", "gap", "unmapped", "width", "function"):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                raw = fixture(fault)
                scratch_error_location(raw, decode_elf(raw)["segments"])

    def test_scratch_error_capture_preserves_partial_and_never_renews_allowance(self):
        from tools.verify_v0303_realtime_default import capture_scratch_error

        class FakeQmp:
            def __init__(self, fault):
                self.fault = fault
                self.deadline = time.monotonic() + 5
                self.commands = []

            def execute(self, command, args):
                self.commands.append((command, args))
                if self.fault == "timeout":
                    raise TimeoutError("original timeout")
                Path(args["filename"]).write_bytes(bytes(7 if self.fault == "partial" else args["size"]))

        for fault in (None, "partial", "timeout", "missing", "expired", "infinite"):
            with self.subTest(fault=fault), TemporaryDirectory() as temporary:
                qmp = FakeQmp(fault)
                if fault == "expired":
                    qmp.deadline = time.monotonic() - 1
                if fault == "infinite":
                    qmp.deadline = float("inf")
                original = qmp.deadline
                result = {"authoritative": False, "reports": {}, "errors": {}}
                with patch("tools.verify_v0303_realtime_default.scratch_error_location",
                           side_effect=ValueError("missing") if fault == "missing" else None,
                           return_value={"pa": 4096, "va": 4096, "size": 24}):
                    capture_scratch_error(qmp, b"", [], Path(temporary), result)
                self.assertEqual(qmp.deadline, original)
                self.assertFalse(result["authoritative"])
                self.assertNotIn("status", result)
                self.assertEqual(len(qmp.commands), 0 if fault in ("missing", "expired", "infinite") else 1)
                if qmp.commands:
                    command, args = qmp.commands[0]
                    self.assertEqual((command, args["val"], args["size"]), ("pmemsave", 4096, 24))
                if fault is None:
                    self.assertTrue(result["reports"]["scratch-first-error"]["complete"])
                    self.assertFalse(result["reports"]["scratch-first-error"]["authoritative"])
                else:
                    self.assertIn("scratch-first-error", result["errors"])
                    if fault == "partial":
                        self.assertFalse(result["reports"]["scratch-first-error"]["complete"])

    def test_failure_observations_require_stopped_vm_and_do_not_renew_deadline(self):
        class FakeQmp:
            deadline = time.monotonic() + 5
            running = False
            reads = 0

            def execute(self, command, args=None):
                if command == "query-status":
                    return {"running": self.running}
                self.reads += 1
                Path(args["filename"]).write_bytes(bytes(args["size"]))
                return {}

        with TemporaryDirectory() as temporary:
            output = Path(temporary)
            kernel = output / "kernel.elf"
            kernel.write_bytes(b"exact-elf-input")
            qmp = FakeQmp()
            original_deadline = qmp.deadline
            with patch("tools.verify_v0303_realtime_default.decode_elf", return_value={"segments": []}), \
                 patch("tools.verify_v0303_realtime_default.symbol", return_value={"pa": 4096, "size": 64}):
                result = capture_failure_observations(qmp, kernel, output)
                self.assertEqual(qmp.deadline, original_deadline)
                self.assertEqual(qmp.reads, 2)
                self.assertFalse(result["authoritative"])
                self.assertNotIn("status", result)
                qmp.running = True
                with self.assertRaises(ValueError):
                    capture_failure_observations(qmp, kernel, output)
                self.assertEqual(qmp.reads, 2)
                qmp.running = False
                for invalid in (None, float("inf"), float("nan"), time.monotonic() - 1):
                    qmp.deadline = invalid
                    with self.subTest(deadline=invalid), self.assertRaises(ValueError):
                        capture_failure_observations(qmp, kernel, output)
                self.assertEqual(qmp.reads, 2)

    def test_failure_role_probes_are_bounded_optional_and_share_original_allowance(self):
        from verify_v020_role_recovery import PROBE_OFFSET, ROLE_BYTES, ROLES

        backing_pa = 0x50000000
        wanted = {role: backing_pa + ROLES.index(role) * ROLE_BYTES + PROBE_OFFSET
                  for role in (2, 8)}

        class FakeQmp:
            def __init__(self, fault):
                self.deadline = time.monotonic() + 5
                self.initial_deadline = self.deadline
                self.fault = fault
                self.commands = []

            def execute(self, command, args=None):
                self.commands.append((command, args))
                if command == "query-status":
                    return {"running": False}
                if args["val"] in wanted.values():
                    self.assert_role_read(args)
                    role = next(role for role, pa in wanted.items() if pa == args["val"])
                    if self.fault == "timeout" and role == 2:
                        raise TimeoutError("original diagnostic QMP timeout")
                    data = struct.pack("<8Q", 0x43595853434F4E00 | role,
                                       1, 2, 3, 4, (1 << 64) - 7, 6, 7)
                    if self.fault == "partial" and role == 2:
                        data = data[:24]
                    if self.fault == "exhausted" and role == 2:
                        self.deadline = time.monotonic() - 1
                else:
                    data = bytes(args["size"])
                Path(args["filename"]).write_bytes(data)
                return {}

            def assert_role_read(self, args):
                if args["size"] != 64:
                    raise AssertionError("must read only the existing eight-word probe prefix")

        for fault in (None, "missing", "layout", "partial", "timeout", "exhausted"):
            with self.subTest(fault=fault), TemporaryDirectory() as temporary:
                output = Path(temporary)
                kernel = output / "kernel.elf"
                kernel.write_bytes(b"synthetic-symbol-layout-seam")
                qmp = FakeQmp(fault)

                def location(raw, name, loads):
                    if name != "V020_SIGNED_ROLE_BACKING":
                        return {"pa": 4096, "size": 64}
                    if fault == "missing":
                        raise ValueError("missing symbol V020_SIGNED_ROLE_BACKING")
                    return {"pa": backing_pa, "size": len(ROLES) * ROLE_BYTES
                            + (4096 if fault == "layout" else 0)}

                with patch("tools.verify_v0303_realtime_default.decode_elf", return_value={"segments": []}), \
                     patch("tools.verify_v0303_realtime_default.symbol", side_effect=location):
                    result = capture_failure_observations(qmp, kernel, output)
                self.assertFalse(result["authoritative"])
                self.assertNotIn("status", result)
                self.assertEqual(qmp.commands[0], ("query-status", None))
                self.assertTrue(all(command == "pmemsave" for command, _ in qmp.commands[1:]))
                reads = [args for _, args in qmp.commands[1:] if args["val"] in wanted.values()]
                expected = 0 if fault in ("missing", "layout") else 1 if fault == "exhausted" else 2
                self.assertEqual(len(reads), expected)
                if fault == "exhausted":
                    self.assertLess(qmp.deadline, qmp.initial_deadline)
                    self.assertIn("V020_SIGNED_ROLE_PROBE_8", result["errors"])
                else:
                    self.assertEqual(qmp.deadline, qmp.initial_deadline)
                if fault in ("missing", "layout"):
                    self.assertIn("V020_SIGNED_ROLE_BACKING", result["errors"])
                    continue
                for role in (2, 8):
                    name = f"V020_SIGNED_ROLE_PROBE_{role}"
                    if (fault == "timeout" and role == 2) or (fault == "exhausted" and role == 8):
                        self.assertNotIn(name, result["reports"])
                        self.assertIn(name, result["errors"])
                        continue
                    report = result["reports"][name]
                    data = (output / report["file"]).read_bytes()
                    self.assertEqual(report["location"], {"pa": wanted[role], "size": 64})
                    self.assertEqual(report["sha256"], sha256(data).hexdigest())
                    self.assertFalse(report["authoritative"])
                    partial = fault == "partial" and role == 2
                    self.assertEqual(report["complete"], not partial)
                    self.assertEqual(name in result["errors"], partial)

    def test_native_emulator_uses_production_qualification_without_selftest_fallback(self):
        from tools import linux_process_native_ci as production
        source, binary = Path("/registered/source"), Path("/registered/source/build/qemu-system-aarch64")
        receipt = {"upstream": production.QEMU_COMMIT, "patches": production.QEMU_PATCHES.copy(),
                   "binary_sha256": "ab" * 32, "changed_source_sha256": {}}
        with patch.object(production, "qemu_identity", return_value=receipt) as qualify, \
             patch("tools.verify_v0303_realtime_default.subprocess.check_output",
                   return_value="QEMU emulator version 10.2.2 (v10.2.2-dirty)\n"):
            self.assertTrue(attest_production_qemu(binary, source)["qemu_cntpct_patch_attested"])
            qualify.assert_called_once_with(source, binary)
            for name in production.QEMU_PATCHES:
                bad = copy.deepcopy(receipt)
                del bad["patches"][name]
                qualify.return_value = bad
                with self.assertRaises(ValueError):
                    attest_production_qemu(binary, source)
            qualify.side_effect = ValueError("source patch mismatch")
            with self.assertRaisesRegex(ValueError, "source patch mismatch"):
                attest_production_qemu(binary, source)

    def test_exact_periodic_and_exhaustion_contracts(self):
        complete = check(rows(), "periodic")
        self.assertEqual(complete["completed_jobs"], 3)
        self.assertEqual(complete["cpu_ns"], [3_000_000] * 3)
        self.assertFalse(complete["hardware_qualification"])
        stopped = check(rows("budget"), "budget")
        self.assertEqual(stopped["stop_reason"], "Budget")
        self.assertEqual(stopped["stopped_cpu_ns"], BUDGET_NS - EXIT_MARGIN_NS)
        self.assertEqual(decode(uart(rows())), rows())

    def test_budget_capture_waits_for_both_general_counters_after_stop(self):
        good = rows("budget")
        self.assertTrue(budget_capture_ready(good))
        # A GENERAL root may be between jobs in its 500 ms Sleep.  The first
        # post-stop pair can therefore have one counter flat while the RT
        # counter is already fixed; resuming the same VM must be allowed, and
        # the readiness predicate must become true only after a later sample
        # shows both GENERAL counters growing.
        sleeping = good[:-2] + [
            ("V020_SIGNED_BUSINESS_PROGRESS", 5, 5, 5),
            ("V020_SIGNED_BUSINESS_PROGRESS", 8, 5, 5),
        ]
        self.assertFalse(budget_capture_ready(sleeping))
        resumed = sleeping + [("V020_SIGNED_BUSINESS_PROGRESS", 8, 5, 8)]
        self.assertTrue(budget_capture_ready(resumed))
        self.assertEqual(check(resumed, "budget")["status"], "PASS")
        final = good[:-2] + [
            ("V020_SIGNED_BUSINESS_PROGRESS", 5, 5, 5),
            ("V020_SIGNED_BUSINESS_PROGRESS", 8, 5, 5),
        ]
        with self.assertRaises(ValueError):
            check(final, "budget")
        # The RT counter must stay fixed after RT_STOP; a moving third field
        # cannot become readiness evidence.
        self.assertFalse(budget_capture_ready(good[:-2] + [
            ("V020_SIGNED_BUSINESS_PROGRESS", 5, 5, 5),
            ("V020_SIGNED_BUSINESS_PROGRESS", 8, 6, 8),
        ]))

    def test_reject_changed_identity_policy_clock_and_accounting(self):
        mutations = [
            (1, 1, 1), (1, 3, 0), (2, 1, 12), (2, 2, 6),
            (3, 1, 1), (3, 2, 259), (3, 3, PERIOD_NS + 1),
            (4, 2, BUDGET_NS + 1), (4, 3, DEADLINE_NS + 1),
            (5, 3, ANCHOR_PRIORITY + 1), (7, 2, 1_000_000_001),
            (7, 3, 1_400_000_001), (8, 1, 1), (8, 2, 0),
            (9, 3, 3_000_001), (10, 2, 1_400_000_001),
            (10, 2, 1_002_999_999),
            (10, 3, 1_500_000_001), (11, 2, 2_000_000_000),
        ]
        for index, field, value in mutations:
            with self.subTest(index=index, field=field):
                changed = rows()
                row = list(changed[index])
                row[field] = value
                changed[index] = tuple(row)
                with self.assertRaises(ValueError):
                    check(changed, "periodic")

    def test_order_and_transport_loss_are_fail_closed(self):
        good = rows()
        for bad in (good[1:], good + [good[3]], good[:8] + good[9:],
                    good[:10] + [good[10]] + good[10:],
                    # A bounded loss after closed jobs is tolerated by OW07;
                    # a saturated loss record is not.
                    good + [("RT_TRACE_LOST", 2, 1, 1)],
                    good + [("RT_PROFILE", 1, 2, 3)],
                    good + [("RT_RELEASE", 2, 2_500_000_000, 2_900_000_000),
                            ("RT_RELEASE", 2, 3_000_000_000, 3_400_000_000)],
                    good + [("RT_SETTLE", 2, 1_000_000, 1_000_000)],
                    good + [("RT_RELEASE", 2, 2_500_000_000, 2_900_000_000),
                            ("RT_SETTLE", 2, 1_000_000, 1_000_000),
                            ("RT_SETTLE", 2, 30_000_000, 31_000_000)]):
            with self.subTest(bad=bad[-1]):
                with self.assertRaises(ValueError):
                    check(bad, "periodic")
        raw = uart(good)
        for bad in (raw[:-1], raw + b"x", raw + frame(1, b"same"),
                    frame(2, b"SMP_BOOT_OK a=4 b=15 c=0\n"),
                    raw + frame(len(good) + 1, b"RT_SETTLE a=2 b=-1 c=1\n"),
                    raw + frame(len(good) + 1, b"PANIC_STOP\n")):
            with self.assertRaises(ValueError):
                decode(bad)

    def test_stop_reserve_needs_a_matching_cancelled_tail_and_no_overrun(self):
        trial = rows("budget")
        pos = next(i for i, row in enumerate(trial) if row[0] == "RT_STOP")
        used = BUDGET_NS - 1_000_000
        trial[pos-1:pos+1] = [("RT_SETTLE", 2, 1_000_000, used),
                             ("RT_TAIL", 2, 1_000_000, 1_100_000_000),
                             ("RT_STOP", 2, 7, used)]
        self.assertEqual(check(trial, "budget")["stop_reason"], "StopReserve")
        for tail in ([], [trial[pos]] * 2, [("RT_TAIL", 2, 999_999, 1_100_000_000)],
                     [("RT_TAIL", 2, 1_000_000, 1_500_000_000)]):
            with self.assertRaises(ValueError):
                check(trial[:pos] + tail + trial[pos+1:], "budget")
        for left in (0, 100_000, 4_000_000, 4_000_001, -1):
            debit = BUDGET_NS - left
            with self.assertRaises(ValueError):
                before = [("RT_SETTLE", 2, 1_000_000, i * 1_000_000) for i in range(1, 26)]
                check(trial[:8] + before + [("RT_SETTLE", 2, 5_000_000 - left, debit),
                      ("RT_TAIL", 2, left, 1_100_000_000),
                      ("RT_STOP", 2, 7, debit)] + trial[pos+2:], "budget")

    def test_budget_stop_cannot_be_early_wrong_reason_or_resume(self):
        for field, value in ((2, 2), (3, BUDGET_NS - EXIT_MARGIN_NS - 1),
                             (3, BUDGET_NS + 1)):
            changed = rows("budget")
            row = list(changed[-3])
            row[field] = value
            changed[-3] = tuple(row)
            with self.assertRaises(ValueError):
                check(changed, "budget")
        for extra in (("RT_SETTLE", 2, 1, BUDGET_NS - EXIT_MARGIN_NS + 1),
                      ("RT_RELEASE", 2, 1_500_000_000, 1_900_000_000)):
            with self.assertRaises(ValueError):
                check(rows("budget") + [extra], "budget")
        stopped_general = rows("budget")
        stopped_general[-1] = stopped_general[-2]
        with self.assertRaises(ValueError):
            check(stopped_general, "budget")

    def test_per_cpu_trace_interleaving_does_not_change_job_order(self):
        # Progress is published by CPU0's console path and can interleave with
        # the single per-slot RT FIFO.  RT_ANCHOR still precedes the jobs it
        # activates, so post-anchor progress evidence stays intact.
        interleaved = rows()
        first = interleaved.pop(6)
        interleaved.insert(10, first)
        interleaved.insert(5, interleaved.pop(4))
        self.assertEqual(check(interleaved, "periodic")["completed_jobs"], 3)

    def test_initial_zero_progress_is_not_execution_evidence(self):
        initial = rows()
        initial.insert(6, ("V020_SIGNED_BUSINESS_PROGRESS", 0, 0, 0))
        self.assertEqual(check(initial, "periodic")["completed_jobs"], 3)
        for index, row in enumerate(initial):
            if row[0] == "V020_SIGNED_BUSINESS_PROGRESS":
                initial[index] = (row[0], 0, row[2], row[3])
        with self.assertRaises(ValueError):
            check(initial, "periodic")

    def test_periodic_capture_spans_a_full_sleep_and_a_settled_job(self):
        from tools.verify_v0303_realtime_default import periodic_capture_ready
        complete = rows()
        # Two 400 ms observations can both fall inside one 500 ms sleep.
        two = complete[:6] + complete[7:]
        self.assertFalse(periodic_capture_ready(two))
        with self.assertRaises(ValueError):
            check(two, "periodic")
        self.assertTrue(periodic_capture_ready(complete))
        release = 1_000_000_000 + 3 * PERIOD_NS
        # Readiness is monotone, so a following release still triggers the
        # bounded stop attempt; it is not itself a passing boundary because
        # the next job is still open until RT_COMPLETE closes it.
        ready = complete + [("RT_RELEASE", 2, release, release + DEADLINE_NS)]
        self.assertTrue(periodic_capture_ready(ready))
        with self.assertRaisesRegex(ValueError, "does not end at a completed job boundary"):
            check(ready, "periodic")
        stalled = [(name, 1, b, c) if name == "V020_SIGNED_BUSINESS_PROGRESS"
                   else (name, a, b, c) for name, a, b, c in complete]
        self.assertTrue(periodic_capture_ready(stalled))
        with self.assertRaises(ValueError):
            check(stalled, "periodic")
        # Progress observed before RT_ANCHOR cannot stand in for post-anchor
        # coexistence samples.
        stale = two[:3] + [("V020_SIGNED_BUSINESS_PROGRESS", 7, 7, 7)] + two[3:]
        self.assertFalse(periodic_capture_ready(stale))
        with self.assertRaisesRegex(ValueError, "ordinary and periodic native tasks did not coexist"):
            check(stale, "periodic")

    def test_periodic_open_job_tail_is_not_a_pass(self):
        complete = rows()
        release = 1_000_000_000 + 3 * PERIOD_NS
        started = complete + [("RT_RELEASE", 2, release, release + DEADLINE_NS)]
        with self.assertRaisesRegex(ValueError, "does not end at a completed job boundary"):
            check(started, "periodic")
        # Release-only and release+settle tails are both an open in-flight job;
        # validating their records does not make the trace a complete one.
        settled = started + [("RT_SETTLE", 2, 2_000_000, 2_000_000),
                             ("RT_SETTLE", 2, 1_000_000, 3_000_000)]
        with self.assertRaisesRegex(ValueError, "does not end at a completed job boundary"):
            check(settled, "periodic")
        exact = started + [("RT_SETTLE", 2, NATIVE_TURN_NS, (index + 1) * NATIVE_TURN_NS)
                           for index in range(7)] + [
            ("RT_SETTLE", 2, BUDGET_NS - 7 * NATIVE_TURN_NS, BUDGET_NS)]
        with self.assertRaisesRegex(ValueError, "does not end at a completed job boundary"):
            check(exact, "periodic")
        # The same observed job is accepted only once RT_COMPLETE closes it.
        closed = settled + [("RT_COMPLETE", 2, release + 4_000_000, release + PERIOD_NS)]
        verdict = check(closed, "periodic")
        self.assertEqual(verdict["completed_jobs"], 4)
        self.assertEqual([job["next_release_ns"] for job in verdict["jobs"]],
                         [1_500_000_000, 2_000_000_000, release, 3_000_000_000])
        for bad in (closed + [("RT_RELEASE", 2, release + PERIOD_NS,
                               release + PERIOD_NS + DEADLINE_NS)],
                    started + [("RT_SETTLE", 2, 31_000_000, 31_000_000)],
                    started + [("RT_SETTLE", 2, 1_000_000, 1_000_000),
                               ("RT_SETTLE", 2, 30_000_000, 31_000_000)],
                    complete + [("RT_SETTLE", 2, 1_000_000, 1_000_000)],
                    complete + [("RT_STOP", 2, 1, 0)],
                    complete + [("RT_TAIL", 2, 1_000_000, 1_100_000_000)]):
            with self.subTest(bad=bad[-1]), self.assertRaises(ValueError):
                check(bad, "periodic")

    def test_stop_periodic_observation_resumes_to_a_complete_job_boundary(self):
        from tools.verify_v0303_realtime_default import periodic_job_boundary
        complete = rows()
        release = 1_000_000_000 + 3 * PERIOD_NS
        tail = [("RT_RELEASE", 2, release, release + DEADLINE_NS),
                ("RT_SETTLE", 2, 2_000_000, 2_000_000),
                ("RT_SETTLE", 2, 1_000_000, 3_000_000),
                ("RT_COMPLETE", 2, release + 4_000_000, release + PERIOD_NS)]
        self.assertTrue(periodic_job_boundary(complete))
        self.assertFalse(periodic_job_boundary(complete + tail[:1]))
        self.assertFalse(periodic_job_boundary(complete + tail[:3]))
        self.assertTrue(periodic_job_boundary(complete + tail))
        tail_uart = uart(tail, len(complete) + 1)
        cases = [(uart(complete) + tail_uart[:cut], tail_uart[cut:], uart(complete) + tail_uart)
                 for cut in (2, 17, len(tail_uart) - 2)]
        # No partial frame at all: the observed job is simply still open and
        # the stop loop must resume until its RT_COMPLETE is read.
        open_only = uart(complete) + uart(tail[:1], len(complete) + 1)
        rest = uart(tail[1:], len(complete) + 2)
        cases.append((open_only, rest, open_only + rest))
        for first, second, observed in cases:
            with self.subTest(first=len(first), second=len(second)):
                result = stop_periodic(first, second)
                self.assertIsNone(result["error"])
                self.assertEqual(result["resumes"], 1)
                self.assertEqual(result["commands"],
                                 [("stop", 1.0), ("cont", 1.0), ("stop", 1.0)])
                self.assertEqual(result["snapshots"], [False, False])
                self.assertEqual(result["raw"], observed)
                self.assertEqual(result["decoder"].frames, len(complete) + len(tail))
                self.assertEqual((result["decoder"].buffer, result["decoder"].loss,
                                  result["decoder"].corrupt), (b"", 0, 0))
                self.assertEqual(check(result["events"], "periodic")["completed_jobs"], 4)
                self.assertIsNone(result["qmp"].deadline)

    def test_stop_periodic_observation_resumes_gap_to_resync_preserving_completed(self):
        complete = rows()
        release = 1_000_000_000 + 3 * PERIOD_NS
        open_job = [("RT_RELEASE", 2, release, release + DEADLINE_NS),
                    ("RT_SETTLE", 2, 2_000_000, 2_000_000)]
        loss = ("RT_TRACE_LOST", 2, 1, 0)
        resync = release + PERIOD_NS
        first = complete + open_job
        second = [loss]
        third = periodic_tail(resync, 1)
        fourth = periodic_tail(resync + PERIOD_NS, 2)
        chunks = [uart(first), uart(second, len(first) + 1),
                  uart(third, len(first) + len(second) + 1),
                  uart(fourth, len(first) + len(second) + len(third) + 1)]
        result = stop_periodic(*chunks)
        self.assertIsNone(result["error"])
        # The loss does not reset the three completed jobs; the damaged open
        # job is abandoned and the loop resumes until the next release
        # resynchronises and closes its own job.
        self.assertEqual(result["resumes"], 2)
        self.assertEqual(result["commands"], [
            ("stop", 1.0), ("cont", 1.0), ("stop", 1.0), ("cont", 1.0),
            ("stop", 1.0)])
        verdict = check(result["events"], "periodic")
        self.assertEqual(verdict["status"], "PASS")
        self.assertEqual(verdict["completed_jobs"], 4)
        self.assertEqual([job["release"] for job in verdict["jobs"]],
                         [1_000_000_000, 1_000_000_000 + PERIOD_NS,
                          1_000_000_000 + 2 * PERIOD_NS, resync])
        self.assertEqual(verdict["trace_loss"]["last_loss_position"], len(first))
        self.assertEqual(verdict["trace_loss"]["resyncs"], [
            {"position": len(first) + 1, "release_ns": resync, "lost": 1}])
        self.assertEqual(verdict["trace_loss"]["resync_release_ns"], resync)
        self.assertEqual(verdict["trace_loss"]["tolerated"], True)

    def test_stop_periodic_observation_never_trims_partial_terminal_markers(self):
        complete = rows()
        base = uart(complete)
        markers = (
            (b"RT_STOP a=2 b=1 c=0\n", "stop without matching job debit"),
            (b"RT_TAIL a=2 b=1000000 c=1100000000\n",
             "cancelled grant does not match the unspent native job tail"),
            (b"V020_SIGNED_RESIDENT_OVERRUN a=2 b=1 c=0\n",
             "signed resident budget overrun"),
            (b"V020_SIGNED_REPORT_LOSS a=1 b=0 c=0\n", "signed deferred report loss"),
            (b"V020_STARTUP state=SECURE_DEGRADED reason=missing_startup_authority "
             b"command=status\n", "guest reported failure"),
        )
        for payload, message in markers:
            marker = frame(len(complete) + 1, payload)
            for cut in (2, 17, len(marker) - 2):
                with self.subTest(marker=payload[:30], cut=cut):
                    first = base + marker[:cut]
                    result = stop_periodic(first, marker[cut:])
                    # The partial bytes are still in the raw evidence and the
                    # resumed same-VM stop completed the frame; nothing was
                    # deleted or rewritten to turn the failure into a PASS.
                    self.assertEqual(result["raw"], base + marker)
                    self.assertEqual(result["decoder"].frames, len(complete) + 1)
                    self.assertEqual((result["decoder"].buffer, result["decoder"].loss,
                                      result["decoder"].corrupt), (b"", 0, 0))
                    self.assertEqual(result["commands"],
                                     [("stop", 1.0), ("cont", 1.0), ("stop", 1.0)])
                    if result["error"] is not None:
                        self.assertEqual(result["resumes"], None)
                        self.assertIsInstance(result["error"], ValueError)
                        self.assertRegex(str(result["error"]), message)
                    else:
                        self.assertEqual(result["resumes"], 1)
                    try:
                        events = decode(result["raw"])
                    except ValueError as error:
                        self.assertRegex(str(error), message)
                    else:
                        with self.assertRaisesRegex(ValueError, message):
                            check(events, "periodic")
        # A bounded RT_TRACE_LOST is not a terminal marker, and it no longer
        # resets the three completed jobs.  The partial bytes are still never
        # trimmed: the stop loop resumes to finish the frame and then passes
        # with the loss recorded, while a partial frame alone would still fail.
        payload = b"RT_TRACE_LOST a=2 b=1 c=0\n"
        marker = frame(len(complete) + 1, payload)
        for cut in (2, 17, len(marker) - 2):
            with self.subTest(marker="RT_TRACE_LOST", cut=cut):
                first = base + marker[:cut]
                result = stop_periodic(first, marker[cut:])
                self.assertEqual(result["raw"], base + marker)
                self.assertEqual(result["decoder"].frames, len(complete) + 1)
                self.assertEqual((result["decoder"].buffer, result["decoder"].loss,
                                  result["decoder"].corrupt), (b"", 0, 0))
                self.assertIsNone(result["error"])
                self.assertEqual(result["resumes"], 1)
                self.assertEqual(result["commands"],
                                 [("stop", 1.0), ("cont", 1.0), ("stop", 1.0)])
                events = decode(result["raw"])
                self.assertEqual(events[-1], ("RT_TRACE_LOST", 2, 1, 0))
                verdict = check(events, "periodic")
                self.assertEqual(verdict["completed_jobs"], MINIMUM_JOBS)
                self.assertEqual(verdict["trace_loss"], {
                    "observed": True, "lost": 1, "bound": TRACE_LOSS_BOUND,
                    "reports": 1, "last_loss_position": len(complete),
                    "resyncs": [], "resync_release_ns": None, "tolerated": True})

    def test_stop_periodic_observation_resumes_bounded_loss_to_post_loss_closure(self):
        complete = rows()
        loss = ("RT_TRACE_LOST", 2, 1, 0)
        release = 1_000_000_000 + 3 * PERIOD_NS
        post = periodic_tail(release, MINIMUM_JOBS)
        first = uart(complete + [loss])
        rest = uart(post, len(complete) + 2)
        split = 17  # stop resumes inside the next frame after the loss
        result = stop_periodic(first + rest[:split], rest[split:])
        self.assertIsNone(result["error"])
        self.assertEqual(result["resumes"], 1)
        self.assertEqual(result["commands"],
                         [("stop", 1.0), ("cont", 1.0), ("stop", 1.0)])
        self.assertEqual(result["raw"], first + rest)
        self.assertEqual(result["decoder"].frames,
                         len(complete) + 1 + len(post))
        self.assertEqual((result["decoder"].buffer, result["decoder"].loss,
                          result["decoder"].corrupt), (b"", 0, 0))
        verdict = check(result["events"], "periodic")
        self.assertEqual(verdict["status"], "PASS")
        # Completed jobs are preserved across the interleaved loss and the
        # intact chain continues: all six closed jobs remain valid evidence.
        self.assertEqual(verdict["completed_jobs"], 2 * MINIMUM_JOBS)
        self.assertEqual([job["release"] for job in verdict["jobs"]],
                         [1_000_000_000 + job * PERIOD_NS for job in range(6)])
        self.assertEqual(verdict["trace_loss"], {
            "observed": True, "lost": 1, "bound": TRACE_LOSS_BOUND, "reports": 1,
            "last_loss_position": len(complete),
            "resyncs": [], "resync_release_ns": None, "tolerated": True})

    def test_stop_periodic_observation_fails_closed_at_the_deadline(self):
        complete = rows()
        release = 1_000_000_000 + 3 * PERIOD_NS
        release_frame = frame(len(complete) + 1,
                              f"RT_RELEASE a=2 b={release} c={release + DEADLINE_NS}\n".encode())
        observed = uart(complete) + release_frame
        result = stop_periodic(observed, deadline=0.12, previous_deadline=2.0)
        self.assertIsInstance(result["error"], TimeoutError)
        self.assertRegex(str(result["error"]), "complete job boundary")
        self.assertIsNone(result["resumes"])
        self.assertEqual(result["raw"], observed)
        self.assertEqual(result["decoder"].buffer, b"")
        self.assertEqual(result["events"][-1][0], "RT_RELEASE")
        self.assertEqual({limit for _, limit in result["commands"]}, {0.12})
        self.assertEqual(result["qmp"].deadline, 2.0)
        self.assertEqual(result["now"], 0.12)
        # An already expired allowance never runs a command or renews itself.
        expired = stop_periodic(deadline=0.0)
        self.assertIsInstance(expired["error"], TimeoutError)
        self.assertEqual(expired["commands"], [])
        # A shorter existing QMP deadline bounds the stop loop too.
        bounded = stop_periodic(observed, deadline=1.0, previous_deadline=0.06)
        self.assertIsInstance(bounded["error"], TimeoutError)
        self.assertEqual({limit for _, limit in bounded["commands"]}, {0.06})
        self.assertEqual(bounded["qmp"].deadline, 0.06)

    def test_signed_report_loss_and_resident_failure_rows_fail_closed(self):
        complete = rows()
        failures = (
            (("V020_SIGNED_REPORT_LOSS", 1, 0, 0), "signed deferred report loss"),
            (("V020_SIGNED_RECOVERY_REPORT_LOSS", 1, 0, 0), "signed recovery report loss"),
            (("V020_SIGNED_RESIDENT_OVERRUN", 2, 1, 0), "signed resident budget overrun"),
            (("V020_SIGNED_RESIDENT_FAULT", 9, 0, 0), "signed resident fault"),
            (("V020_SIGNED_RESIDENT_DEADLINE", 2, 1, 0), "signed resident deadline overrun"),
            (("V020_SIGNED_RESIDENT_COORD_OVERRUN", 1, 2, 0),
             "signed resident coordination overrun"),
            (("V020_SIGNED_RESIDENT_ROLE_FAULT", 2, 1, 0), "signed resident role fault"),
            (("V020_SIGNED_RESIDENT_EXIT", 2, 1, 0), "signed resident exit"),
            (("SMP_ERROR", 1, 2, 3), "secondary CPU failure"),
            (("SMP_ERROR_FAR", 1, 2, 3), "secondary CPU failure"),
        )
        for row, message in failures:
            with self.subTest(row=row[0]):
                with self.assertRaisesRegex(ValueError, message):
                    check(complete + [row], "periodic")
                with self.assertRaisesRegex(ValueError, message):
                    decode(uart(complete + [row]))
        # A malformed failure row is still a required marker, not ignorable text.
        malformed = frame(len(complete) + 1, b"V020_SIGNED_REPORT_LOSS broken\n")
        with self.assertRaisesRegex(ValueError, "malformed required UART marker"):
            decode(uart(complete) + malformed)
        degraded = frame(len(complete) + 1,
                         b"V020_STARTUP state=SECURE_DEGRADED reason=roles_fenced command=status\n")
        with self.assertRaisesRegex(ValueError, "guest reported failure"):
            decode(uart(complete) + degraded)

    def test_replay_rejects_in_flight_periodic_tail(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            complete = rows()
            release = 1_000_000_000 + 3 * PERIOD_NS
            events = complete + [("RT_RELEASE", 2, release, release + DEADLINE_NS),
                                 ("RT_SETTLE", 2, 1_000_000, 1_000_000)]
            (root / "serial.bin").write_bytes(uart(events))
            terms = 1_000_000

            def probes(completed):
                for slot in range(1, 4):
                    (root / f"probe-{slot}.bin").write_bytes(struct.pack(
                        "<8Q", PROBE_MAGIC, completed, terms * (terms + 1) // 2,
                        1, terms, terms, 0, 0))

            probes(3)
            with self.assertRaisesRegex(ValueError, "does not end at a completed job boundary"):
                replay(root, "periodic")
            # Only RT_COMPLETE closes the next job; then the replay passes with
            # the real four-job count, not three.
            closed = events + [("RT_COMPLETE", 2, release + 4_000_000, release + PERIOD_NS)]
            (root / "serial.bin").write_bytes(uart(closed))
            probes(4)
            replayed = replay(root, "periodic")
            self.assertEqual(replayed["verdict"]["completed_jobs"], 4)
            # A trailing bounded loss no longer resets the completed jobs: the
            # four closed jobs stay valid evidence and the loss is recorded.
            (root / "serial.bin").write_bytes(uart(closed + [("RT_TRACE_LOST", 2, 1, 0)]))
            replayed = replay(root, "periodic")
            self.assertEqual(replayed["verdict"]["completed_jobs"], 4)
            self.assertEqual(replayed["verdict"]["trace_loss"]["lost"], 1)
            self.assertTrue(replayed["verdict"]["trace_loss"]["tolerated"])
            # A loss followed by an open in-flight job is still not a PASS.
            next_release = release + PERIOD_NS
            (root / "serial.bin").write_bytes(uart(
                closed + [("RT_TRACE_LOST", 2, 1, 0),
                          ("RT_RELEASE", 2, next_release,
                           next_release + DEADLINE_NS)]))
            with self.assertRaisesRegex(ValueError, "does not end at a completed job boundary"):
                replay(root, "periodic")

    def test_default_on_requires_real_attachment_and_a_decision(self):
        enabled = rows()
        enabled[1] = ("CYXIA_CONTROL_PLANE", 1, 1, 13)
        enabled.insert(2, ("V020_SIGNED_CONTROL_READY", 13, 1, 7))
        self.assertEqual(check(enabled, "periodic", "on")["control_plane"], "on")
        for changed in (rows(), enabled[:2] + enabled[3:],
                        enabled[:1] + [("CYXIA_CONTROL_PLANE", 1, 0, 13)] + enabled[2:]):
            with self.assertRaises(ValueError):
                check(changed, "periodic", "on")
        with self.assertRaises(ValueError):
            check(enabled, "periodic", "off")

    def test_probe_is_real_work_not_a_guest_pass_string(self):
        terms = 1_000_000
        raw = struct.pack("<8Q", PROBE_MAGIC, 3, terms * (terms + 1) // 2,
                          2_500_000_000, terms, terms, 0, 0)
        self.assertEqual(verify_probe(raw, "periodic", 3, slot="2")["completed"], 3)
        for index in (0, 2, 4, 6):
            altered = bytearray(raw)
            altered[index * 8] ^= 1
            with self.assertRaises(ValueError):
                verify_probe(altered, "periodic", 3, slot="2")
        with self.assertRaises(ValueError):
            verify_probe(raw, "budget", 0, slot="2")
        with self.assertRaises(ValueError):
            verify_probe(raw, "periodic", 4, slot="2")

    def test_probe_scope_allows_general_completion_on_budget_off(self):
        terms = D4_BUDGET_TERMS
        self.assertEqual(D4_BUDGET_SUM, terms * (terms + 1) // 2)
        raw = {slot: struct.pack("<8Q", PROBE_MAGIC, *values, 0, 0)
               for slot, values in D4_BUDGET_PROBES.items()}
        rt = verify_probe(raw["2"], "budget", 0, slot="2")
        self.assertEqual((rt["completed"], rt["sum"], rt["sleep_until_ns"], rt["last_iteration"]),
                         (0, 0, 0, 10_836_612))
        for slot in ("1", "3"):
            completed, total, wake, _, progress = D4_BUDGET_PROBES[slot]
            general = verify_probe(raw[slot], "budget", 1, slot=slot)
            self.assertEqual((general["completed"], general["sum"], general["sleep_until_ns"],
                              general["terms"], general["last_iteration"]),
                             (completed, total, wake, terms, progress))
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "serial.bin").write_bytes(uart(rows("budget")))
            for slot, value in raw.items():
                (root / f"probe-{slot}.bin").write_bytes(value)
            replayed = replay(root, "budget", "off")
            self.assertEqual(replayed["verdict"]["status"], "PASS")
            self.assertEqual([replayed["probes"][slot]["completed"] for slot in ("1", "2", "3")],
                             [2, 0, 2])
            # The GENERAL probe fix does not turn a lost RT trace into a PASS.
            (root / "serial.bin").write_bytes(uart(
                rows("budget") + [("RT_TRACE_LOST", 2, 1, 0)]))
            with self.assertRaises(ValueError):
                replay(root, "budget", "off")

    def test_probe_slot_scope_rejects_zero_and_malformed_structures(self):
        fields = ("magic", "completed", "total", "wake", "terms", "progress",
                  "reserved0", "reserved1")
        general, rt = D4_BUDGET_PROBES["1"], D4_BUDGET_PROBES["2"]

        def probe(values):
            return struct.pack("<8Q", PROBE_MAGIC, *values, 0, 0)

        def alter(values, **changes):
            words = dict(zip(fields, (PROBE_MAGIC, *values, 0, 0)))
            words.update(changes)
            return struct.pack("<8Q", *(words[field] for field in fields))

        self.assertEqual(probe(general), alter(general))
        self.assertEqual(probe(rt), alter(rt))
        self.assertEqual(verify_probe(probe(general), "budget", 1, slot="1")["completed"], 2)
        self.assertEqual(verify_probe(probe(rt), "budget", 0, slot="2")["completed"], 0)
        for bad in (b"\0" * 64, alter(general, magic=0), alter(general, magic=PROBE_MAGIC ^ 1),
                    alter(general, terms=1_000_000), alter(general, reserved0=1),
                    alter(general, reserved1=1), alter(general, progress=0),
                    alter(general, progress=1), alter(general, progress=D4_BUDGET_TERMS + 2),
                    alter(general, completed=0), alter(general, completed=0, total=0),
                    alter(general, total=0), alter(general, total=D4_BUDGET_TERMS),
                    alter(general, total=D4_BUDGET_SUM + 1), alter(general, wake=0),
                    alter(general, completed=2, wake=0)):
            with self.subTest(scope="general", bad=bad.hex()), self.assertRaises(ValueError):
                verify_probe(bad, "budget", 1, slot="1")
        for bad in (alter(rt, magic=0), alter(rt, terms=1_000_000), alter(rt, progress=0),
                    alter(rt, progress=D4_BUDGET_TERMS), alter(rt, progress=D4_BUDGET_TERMS + 2),
                    alter(rt, completed=1), alter(rt, completed=1, total=D4_BUDGET_SUM, wake=1),
                    alter(rt, total=D4_BUDGET_SUM), alter(rt, wake=1)):
            with self.subTest(scope="rt", bad=bad.hex()), self.assertRaises(ValueError):
                verify_probe(bad, "budget", 0, slot="2")
        with self.assertRaises(ValueError):
            verify_probe(probe(general), "budget", 1, slot="4")

    def test_build_profile_rejects_selftest_and_unsigned_production(self):
        with TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            executable = base / TARGET / "release/cyxia-kernel"
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"linked kernel")
            out = base / TARGET / "release/build/exact/out"
            roster = out / "startup-catalog/lifecycle-packages-to-sign.bin"
            roster.parent.mkdir(parents=True)
            roster.write_bytes(b"bound roster")
            records = [
                {"reason": "compiler-artifact", "package_id": "kernel-id",
                 "manifest_path": str(ROOT / "kernel/Cargo.toml"),
                 "target": {"name": "cyxia-kernel", "kind": ["bin"]},
                 "profile": {"test": False}, "executable": str(executable),
                 "features": ["default", "v0199-local-native", "v020-production", "v0303-realtime",
                              "legacy-desktop", "selftest", "smp-selftest", "v0303-linux-process-trial",
                              "v040-ipc-wait-bridge-trial", "v040-cap-validate-native-gate-trial", "v040-role-handoff"]},
                {"reason": "build-script-executed", "package_id": "kernel-id", "out_dir": str(out),
                 "cfgs": ["cyxia_startup_catalog", "cyxia_signed_resident", "cyxia_business_package",
                          "cyxia_business_realtime", "cyxia_control_plane_disabled",
                          "cyxia_lifecycle_package_signature"]},
                {"reason": "build-finished", "success": True},
            ]
            path = base / "cargo.jsonl"

            def write(value):
                path.write_text("".join(json.dumps(row) + "\n" for row in value))

            write(records)
            self.assertEqual(checked_build(path, base, signed=True)["executable"], str(executable))
            from tools.verify_v0303_realtime_default import DOMAIN_TRIAL, checked_catalog_build
            trial = copy.deepcopy(records)
            trial[1]["cfgs"].remove("cyxia_business_realtime")
            trial[1]["cfgs"].append("cyxia_mobile_roots")
            options = dict(signed=True, control_plane="off", realtime=False, domain_budget_trial=True)
            write(trial)
            with self.assertRaises(ValueError):
                checked_catalog_build(path, base, **options)
            trial[0]["features"].append(DOMAIN_TRIAL)
            write(trial)
            self.assertIn(DOMAIN_TRIAL, checked_catalog_build(path, base, **options)["features"])
            with self.assertRaises(ValueError):
                checked_catalog_build(path, base, signed=True, control_plane="off", realtime=False)
            trial[1]["cfgs"].append("cyxia_completion_supply")
            write(trial)
            with self.assertRaises(ValueError):
                checked_catalog_build(path, base, **options)
            for forbidden in ("v0303-realtime-selftest", "v0303-realtime-strict-selftest",
                              "v020-production-diagnostic", "v0303-linux-vm-trial"):
                changed = copy.deepcopy(records)
                changed[0]["features"].append(forbidden)
                write(changed)
                with self.assertRaises(ValueError):
                    checked_build(path, base, signed=True)
            mixed = copy.deepcopy(records)
            mixed[1]["cfgs"].append("cyxia_linux_process")
            write(mixed)
            with self.assertRaises(ValueError):
                checked_build(path, base, signed=True)
            missing = copy.deepcopy(records)
            missing[0]["features"].remove("v0303-linux-process-trial")
            write(missing)
            with self.assertRaises(ValueError):
                checked_build(path, base, signed=True)
            write(records)
            with self.assertRaises(ValueError):
                checked_build(path, base, signed=False)
            with self.assertRaises(ValueError):
                checked_build(path, base, signed=True, control_plane="on")
            enabled = copy.deepcopy(records)
            enabled[1]["cfgs"].remove("cyxia_control_plane_disabled")
            enabled[1]["cfgs"].append("cyxia_role_services")
            write(enabled)
            self.assertEqual(checked_build(path, base, signed=True, control_plane="on")["executable"],
                             str(executable))


class BoundedTraceLossTests(unittest.TestCase):
    """OW07 follow-up: interleaved loss keeps valid completed jobs and chain."""

    ANCHOR = 1_000_000_000

    def test_bounded_loss_does_not_reset_three_completed_jobs(self):
        events = lossy()
        position = events.index(("RT_TRACE_LOST", 2, 1, 0))
        verdict = check(events, "periodic")
        self.assertEqual(verdict["status"], "PASS")
        self.assertEqual(verdict["completed_jobs"], 3)
        self.assertEqual(verdict["trace_loss"], {
            "observed": True, "lost": 1, "bound": TRACE_LOSS_BOUND, "reports": 1,
            "last_loss_position": position, "resyncs": [],
            "resync_release_ns": None, "tolerated": True})
        self.assertEqual([job["release"] for job in verdict["jobs"]],
                         [self.ANCHOR, self.ANCHOR + PERIOD_NS,
                          self.ANCHOR + 2 * PERIOD_NS])
        self.assertEqual(decode(uart(events)), events)
        # A bounded loss after the three closed jobs preserves them too.
        after = rows() + [("RT_TRACE_LOST", 2, 1, 0)]
        after_verdict = check(after, "periodic")
        self.assertEqual(after_verdict["completed_jobs"], 3)
        self.assertTrue(after_verdict["trace_loss"]["tolerated"])

    def test_no_loss_verdict_keeps_old_fields_and_appends_empty_trace_loss(self):
        verdict = check(rows(), "periodic")
        self.assertEqual(verdict["trace_loss"], {
            "observed": False, "lost": 0, "bound": TRACE_LOSS_BOUND, "reports": 0,
            "last_loss_position": None, "resyncs": [], "resync_release_ns": None,
            "tolerated": False})
        self.assertEqual(set(verdict), {
            "status", "case", "mode", "control_plane", "epoch", "completed_jobs", "jobs",
            "cpu_ns", "response_ns", "anchor_ns", "stopped_cpu_ns", "stop_reason",
            "cancelled_tail_ns", "ordinary_progress", "trace_loss",
            "hardware_qualification", "formal_verdict"})
        self.assertFalse(check(rows("budget"), "budget")["trace_loss"]["observed"])

    def test_loss_bound_is_cumulative_not_ring_size_and_inclusive(self):
        self.assertEqual(TRACE_LOSS_BOUND, 4096)
        realtime = (ROOT / "kernel/src/arch/aarch64/production/signed_business/realtime.rs"
                    ).read_text(encoding="utf-8")
        self.assertIn("const RECORDS: usize = 192;", realtime)
        self.assertEqual(check(lossy(lost=TRACE_LOSS_BOUND), "periodic")["trace_loss"]["lost"],
                         TRACE_LOSS_BOUND)
        for lost in (0, TRACE_LOSS_BOUND + 1, 1 << 32):
            with self.subTest(lost=lost), self.assertRaisesRegex(
                    TraceLossFailure, "bounded real-time trace overflow") as caught:
                check(lossy(lost=lost), "periodic")
            self.assertEqual(classify_failure(caught.exception), TRACE_LOSS)
        for lost in (1, TRACE_LOSS_BOUND):
            events = lossy(lost=lost)
            events[events.index(("RT_TRACE_LOST", 2, lost, 0))] = (
                "RT_TRACE_LOST", 2, lost, 1)
            with self.subTest(saturated=lost), self.assertRaisesRegex(
                    TraceLossFailure, "bounded real-time trace overflow") as caught:
                check(events, "periodic")
            self.assertEqual(classify_failure(caught.exception), TRACE_LOSS)

    def test_loss_owner_and_nondecreasing_count_are_required(self):
        for owner in (0, 1, 3):
            events = lossy()
            events[events.index(("RT_TRACE_LOST", 2, 1, 0))] = (
                "RT_TRACE_LOST", owner, 1, 0)
            with self.subTest(owner=owner), self.assertRaisesRegex(
                    TraceLossFailure, "bounded real-time trace overflow"):
                check(events, "periodic")
        position = next(index for index, row in enumerate(rows())
                        if row[0] == "RT_ANCHOR") + 1
        events = rows()
        events.insert(position, ("RT_TRACE_LOST", 2, 5, 0))
        events.insert(position + 1, ("RT_TRACE_LOST", 2, 4, 0))
        with self.assertRaisesRegex(TraceLossFailure,
                                    "bounded real-time trace overflow"):
            check(events, "periodic")
        events = rows()
        events.insert(position, ("RT_TRACE_LOST", 2, 2, 0))
        events.insert(position + 1, ("RT_TRACE_LOST", 2, 5, 0))
        verdict = check(events, "periodic")
        self.assertEqual(verdict["completed_jobs"], 3)
        self.assertEqual(verdict["trace_loss"]["reports"], 2)
        self.assertEqual(verdict["trace_loss"]["lost"], 5)
        self.assertEqual(verdict["trace_loss"]["last_loss_position"], position + 1)
        self.assertEqual(verdict["trace_loss"]["resyncs"], [])

    def test_bounded_loss_does_not_cover_three_missing_jobs(self):
        two = rows()
        releases = [index for index, row in enumerate(two) if row[0] == "RT_RELEASE"]
        two = two[:releases[2]] + two[releases[2] + 4:]
        self.assertEqual(sum(row[0] == "RT_COMPLETE" for row in two), 2)
        with self.assertRaisesRegex(ValueError,
                                    "insufficient complete periodic jobs"):
            check(two, "periodic")
        with self.assertRaisesRegex(TraceLossFailure,
                                    "insufficient complete periodic jobs"):
            check(lossy(two, lost=3), "periodic")
        with self.assertRaisesRegex(TraceLossFailure,
                                    "insufficient complete periodic jobs"):
            check(two + [("RT_TRACE_LOST", 2, 1, 0)], "periodic")

    def test_bounded_loss_does_not_reset_an_open_chain_or_allow_stop_tail(self):
        opened = lossy()
        last_complete = max(index for index, row in enumerate(opened)
                            if row[0] == "RT_COMPLETE")
        opened = opened[:last_complete] + opened[last_complete + 1:]
        with self.assertRaisesRegex(TraceLossFailure,
                                    "does not end at a completed job boundary"):
            check(opened, "periodic")
        release = self.ANCHOR + 3 * PERIOD_NS
        with self.assertRaisesRegex(TraceLossFailure,
                                    "does not end at a completed job boundary"):
            check(lossy() + [("RT_RELEASE", 2, release, release + DEADLINE_NS)],
                  "periodic")
        loss_position = next(index for index, row in enumerate(lossy())
                             if row[0] == "RT_TRACE_LOST")
        for row, message in (
                (("RT_STOP", 2, 1, 0), "stop without matching job debit"),
                (("RT_TAIL", 2, 1_000_000, 1_100_000_000),
                 "cancelled grant does not match the unspent native job tail")):
            events = lossy()
            events.insert(loss_position + 1, row)
            with self.subTest(row=row[0]), self.assertRaisesRegex(
                    ValueError, message) as caught:
                check(events, "periodic")
            self.assertNotIsInstance(caught.exception, TraceLossFailure)
            with self.subTest(row=row[0], where="after-closed-chain"), \
                    self.assertRaisesRegex(ValueError, message):
                check(lossy() + [row], "periodic")

    def test_budget_trace_loss_fails_with_the_original_trace_loss_text(self):
        for events in (rows("budget") + [("RT_TRACE_LOST", 2, 1, 0)],
                       lossy(rows("budget"), lost=1)):
            with self.subTest(events=len(events)), self.assertRaisesRegex(
                    TraceLossFailure, "bounded real-time trace overflow") as caught:
                check(events, "budget")
            self.assertEqual(classify_failure(caught.exception), TRACE_LOSS)

    def test_loss_explained_gap_resyncs_at_next_release_preserving_completed(self):
        # Four jobs: drop the first settle of job 2 and insert a loss after
        # job 1's complete.  The open job is damaged; the walk abandons it and
        # resynchronises at job 3's release.  Jobs 1, 3 and 4 remain valid.
        events = rows() + periodic_tail(self.ANCHOR + 3 * PERIOD_NS, 1)
        settles = [index for index, row in enumerate(events) if row[0] == "RT_SETTLE"]
        del events[settles[2]]
        completes = [index for index, row in enumerate(events) if row[0] == "RT_COMPLETE"]
        events.insert(completes[0] + 1, ("RT_TRACE_LOST", 2, 1, 0))
        verdict = check(events, "periodic")
        self.assertEqual(verdict["completed_jobs"], 3)
        self.assertEqual([job["release"] for job in verdict["jobs"]],
                         [self.ANCHOR, self.ANCHOR + 2 * PERIOD_NS,
                          self.ANCHOR + 3 * PERIOD_NS])
        resync = self.ANCHOR + 2 * PERIOD_NS
        resync_position = next(index for index, row in enumerate(events)
                               if row[0] == "RT_RELEASE" and row[2] == resync)
        self.assertEqual(verdict["trace_loss"], {
            "observed": True, "lost": 1, "bound": TRACE_LOSS_BOUND, "reports": 1,
            "last_loss_position": completes[0] + 1,
            "resyncs": [{"position": resync_position, "release_ns": resync, "lost": 1}],
            "resync_release_ns": resync, "tolerated": True})
        # Without any loss the same missing settle is the original hard error.
        strict = [row for row in events if row[0] != "RT_TRACE_LOST"]
        with self.assertRaisesRegex(ValueError,
                                    "actual CPU does not reconcile with job budget"):
            check(strict, "periodic")

    def test_gap_resync_requires_a_later_scheduled_release(self):
        events = rows() + periodic_tail(self.ANCHOR + 3 * PERIOD_NS, 1)
        settles = [index for index, row in enumerate(events) if row[0] == "RT_SETTLE"]
        del events[settles[2]]
        completes = [index for index, row in enumerate(events) if row[0] == "RT_COMPLETE"]
        events.insert(completes[0] + 1, ("RT_TRACE_LOST", 2, 1, 0))
        release = next(index for index, row in enumerate(events)
                       if row[0] == "RT_RELEASE"
                       and row[2] == self.ANCHOR + 2 * PERIOD_NS)
        row = events[release]
        events[release] = ("RT_RELEASE", 2, row[2] + 1, row[3] + 1)
        with self.assertRaisesRegex(
                ValueError, "trace loss did not resynchronise at a later periodic obligation"):
            check(events, "periodic")

    def test_periodic_readiness_and_boundary_preserve_completed_across_loss(self):
        self.assertTrue(periodic_capture_ready(lossy()))
        self.assertTrue(periodic_capture_ready(rows() + [("RT_TRACE_LOST", 2, 1, 0)]))
        self.assertTrue(periodic_job_boundary(rows() + [("RT_TRACE_LOST", 2, 1, 0)]))
        two = rows()
        releases = [index for index, row in enumerate(two) if row[0] == "RT_RELEASE"]
        two = two[:releases[2]] + two[releases[2] + 4:]
        self.assertFalse(periodic_capture_ready(two))
        self.assertFalse(periodic_capture_ready(two + [("RT_TRACE_LOST", 2, 1, 0)]))
        # A bounded loss is not terminal; a trailing valid release keeps the
        # boundary open until RT_COMPLETE closes it.
        release = self.ANCHOR + 3 * PERIOD_NS
        self.assertFalse(periodic_job_boundary(
            lossy() + [("RT_RELEASE", 2, release, release + DEADLINE_NS)]))
        self.assertTrue(periodic_job_boundary(lossy() + periodic_tail(release)))
        self.assertTrue(periodic_job_boundary(lossy() + [("RT_STOP", 2, 1, 0)]))
        # After a loss-explained gap the damaged job is abandoned: the walk is
        # closed for the boundary but not ready until the next release closes
        # and the preserved jobs plus the resynchronised job reach three.
        gap = rows() + periodic_tail(self.ANCHOR + 3 * PERIOD_NS, 1)
        settles = [index for index, row in enumerate(gap) if row[0] == "RT_SETTLE"]
        del gap[settles[2]]
        completes = [index for index, row in enumerate(gap) if row[0] == "RT_COMPLETE"]
        gap.insert(completes[0] + 1, ("RT_TRACE_LOST", 2, 1, 0))
        resync_position = next(index for index, row in enumerate(gap)
                               if row[0] == "RT_RELEASE"
                               and row[2] == self.ANCHOR + 2 * PERIOD_NS)
        before_resync = gap[:resync_position]
        self.assertFalse(periodic_capture_ready(before_resync))
        self.assertTrue(periodic_job_boundary(before_resync))
        self.assertTrue(periodic_capture_ready(gap))
        self.assertTrue(periodic_job_boundary(gap))


class NonPassFailurePolicyTests(unittest.TestCase):
    """O3/O4: structured non-PASS classes without changing PASS or the plan."""

    def test_plan_still_pins_90s_and_one_run_per_case(self):
        self.assertEqual(TIMEOUT_SECONDS, 90)
        plan = execution_plan(tuple(RUN_CASES))
        self.assertEqual(plan["runs_per_case"], 1)
        self.assertEqual(plan["timeout_seconds"], 90)
        self.assertEqual(plan["cases"], list(RUN_CASES))
        self.assertEqual(plan["profiles"], {
            "periodic-on": {"workload": "periodic", "control_plane": "on"},
            "periodic-off": {"workload": "periodic", "control_plane": "off"},
            "budget-off": {"workload": "budget", "control_plane": "off"}})
        self.assertNotIn("host_telemetry", plan)
        self.assertNotIn("failure_class", plan)
        self.assertEqual(plan["trace_loss_bound"], TRACE_LOSS_BOUND)
        self.assertEqual(plan["trace_loss_bound"], 4096)

    def test_classifier_distinguishes_timeout_guest_evidence_trace_and_host(self):
        timeout = TimeoutError("fixed native run did not reach the registered outcome")
        guest = GuestContractFailure("guest reported failure")
        trace = TraceLossFailure("bounded real-time trace overflow")
        evidence = EvidenceFailure("corrupt UART trace")
        host = OSError("Popen failed")
        for error, expected in ((timeout, TIMEOUT_INCONCLUSIVE), (guest, GUEST_CONTRACT),
                                (trace, TRACE_LOSS), (evidence, EVIDENCE_INCONCLUSIVE),
                                (host, HOST_OR_VERIFIER_FAILURE)):
            with self.subTest(expected=expected):
                message = str(error)
                self.assertEqual(classify_failure(error), expected)
                self.assertIn(expected, FAILURE_CLASSES)
                self.assertEqual(str(error), message)
        # Exception compatibility: the new classes are still ValueError.
        self.assertIsInstance(trace, ValueError)
        self.assertIsInstance(guest, ValueError)
        self.assertIsInstance(evidence, ValueError)
        # A trace-loss gate error stays TRACE_LOSS even without the marker class.
        self.assertEqual(classify_failure(ValueError("bounded real-time trace overflow")), TRACE_LOSS)
        self.assertEqual(classify_failure(ValueError("unexpected raw error")), EVIDENCE_INCONCLUSIVE)
        self.assertEqual(classify_failure(ValueError("source changed"),
                                         default=HOST_OR_VERIFIER_FAILURE),
                         HOST_OR_VERIFIER_FAILURE)
        self.assertEqual(summarize_failure_classes([TIMEOUT_INCONCLUSIVE] * 3), TIMEOUT_INCONCLUSIVE)
        self.assertEqual(summarize_failure_classes([TIMEOUT_INCONCLUSIVE, TRACE_LOSS, GUEST_CONTRACT]),
                         MULTIPLE_NON_PASS_CAUSES)

    def test_treatment_invalid_is_a_distinct_non_pass_class(self):
        error = TreatmentInvalidFailure("main-only renice was not verified")
        self.assertIn(TREATMENT_INVALID, FAILURE_CLASSES)
        self.assertEqual(classify_failure(error), TREATMENT_INVALID)
        self.assertEqual(classify_failure(error, default=HOST_OR_VERIFIER_FAILURE),
                         TREATMENT_INVALID)
        self.assertEqual(summarize_failure_classes([TREATMENT_INVALID] * 3), TREATMENT_INVALID)
        self.assertEqual(summarize_failure_classes([TREATMENT_INVALID, TIMEOUT_INCONCLUSIVE]),
                         MULTIPLE_NON_PASS_CAUSES)
        self.assertIsInstance(error, ValueError)
        self.assertEqual(str(error), "main-only renice was not verified")

    def test_rt_trace_lost_stays_fail_closed_and_classified_as_trace_loss(self):
        self.assertIn("RT_TRACE_LOST", RT_LABELS)
        # Decode retains the loss record; it no longer aborts capture at read time.
        self.assertEqual(payload_row(b"RT_TRACE_LOST a=2 b=1 c=0\n"),
                         ("RT_TRACE_LOST", 2, 1, 0))
        self.assertEqual(decode(uart(rows() + [("RT_TRACE_LOST", 2, 1, 0)]))[-1],
                         ("RT_TRACE_LOST", 2, 1, 0))
        # A bounded loss after three closed jobs no longer resets them: it is
        # tolerated, recorded and still does not manufacture extra jobs.
        loss = rows() + [("RT_TRACE_LOST", 2, 1, 0)]
        verdict = check(loss, "periodic")
        self.assertEqual(verdict["completed_jobs"], 3)
        self.assertEqual(verdict["trace_loss"]["lost"], 1)
        self.assertTrue(verdict["trace_loss"]["tolerated"])
        # Out-of-bound, saturated and budget losses keep the original exact
        # trace-loss text and O3 TRACE_LOSS class.
        saturated = lossy()
        saturated[saturated.index(("RT_TRACE_LOST", 2, 1, 0))] = ("RT_TRACE_LOST", 2, 1, 1)
        for events, case in ((lossy(lost=TRACE_LOSS_BOUND + 1), "periodic"),
                             (saturated, "periodic"),
                             (rows("budget") + [("RT_TRACE_LOST", 2, 1, 0)], "budget")):
            with self.subTest(case=case), self.assertRaisesRegex(
                    TraceLossFailure, "bounded real-time trace overflow") as caught:
                check(events, case)
            self.assertEqual(classify_failure(caught.exception), TRACE_LOSS)
        # Passing verdicts never acquire a failure class.
        self.assertNotIn("failure_class", check(rows(), "periodic"))
        self.assertNotIn("failure_class", check(rows("budget"), "budget"))

    def test_contract_judge_errors_are_tagged_as_guest_contract(self):
        release = 1_000_000_000 + 3 * PERIOD_NS
        started = rows() + [("RT_RELEASE", 2, release, release + DEADLINE_NS)]
        with self.assertRaisesRegex(ValueError, "does not end at a completed job boundary") as caught:
            judge_guest_contract(check, started, "periodic")
        self.assertIsInstance(caught.exception, GuestContractFailure)
        self.assertEqual(classify_failure(caught.exception), GUEST_CONTRACT)

    def test_host_telemetry_entry_is_the_existing_runner_speed_proxy(self):
        self.assertEqual(HOST_TELEMETRY["runner_speed_proxy"],
                         "artifacts/realtime-default-host/runner-speed.json")
        self.assertEqual(HOST_TELEMETRY["producer"], "tools/realtime_ci_inputs.py host-phase")
        self.assertIn("never an RT verdict input", HOST_TELEMETRY["purpose"])
        workflow = (ROOT / ".github/workflows/v0303-realtime-trial.yml").read_text(encoding="utf-8")
        self.assertIn(HOST_TELEMETRY["runner_speed_proxy"], workflow)
        self.assertIn("realtime_ci_inputs.py host-phase", workflow)


class CaptureFailureClassificationTests(unittest.TestCase):
    """Drive capture() with scripted QMP/ringbuf failures; no QEMU is started."""

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.kernel = self.root / "kernel.elf"
        self.kernel.write_bytes(b"kernel")
        self.qemu = self.root / "qemu-system-aarch64"
        self.qemu.write_bytes(b"qemu")
        self.source = self.root / "qemu-source"
        (self.source / "pc-bios").mkdir(parents=True)
        self.fixture = self.root / "fixture"
        self.fixture.mkdir()

    def capture(self, payload=b"", *, early_exit=False, control_plane="on",
                case="periodic", pid=None, darwin_diagnostic=False):
        from tools import verify_v0303_realtime_default as verifier
        clock = [0.0]
        proc_pid = pid
        cpus = [{"cpu-index": i, "thread-id": pid if darwin_diagnostic else 100 + i, "target": "aarch64",
                 "qom-type": "cortex-a53-arm-cpu"} for i in range(4)]

        class Qmp:
            def __init__(self, transport, deadline=None):
                self.transcript = []
                self.deadline = deadline
                self.reads = 0
                self.sequence = 0

            def receive(self, deadline):
                return "QMP greeting"

            def execute(self, command, args=None):
                self.sequence += 1
                self.transcript.append({"direction": "send",
                                        "message": {"execute": command,
                                                    "id": self.sequence}})
                if command == "ringbuf-read":
                    self.reads += 1
                    value = base64.b64encode(
                        payload if self.reads == 1 else b"").decode("ascii")
                elif command == "query-status":
                    value = {"running": False, "status": "paused"}
                elif command == "query-cpus-fast":
                    value = cpus
                else:
                    value = {}
                self.transcript.append({"direction": "receive",
                                        "message": {"return": value,
                                                    "id": self.sequence}})
                return value

        class Proc:
            returncode = 0
            pid = proc_pid

            def poll(self):
                return 1 if early_exit else None

        class Transport:
            def close(self):
                pass

        def sleep(seconds):
            clock[0] += max(seconds, 1000.0)

        with patch.object(verifier, "probe_locations", return_value={}), \
                patch("v020_g1_genesis.verify_image"), \
                patch("verify_v13_storage_faults.copy_sparse"), \
                patch("v020_production_qemu.qemu_args",
                      return_value=["qemu-system-aarch64", "-m", "128M", "-accel", "tcg,thread=multi"]), \
                patch("v020_production_qemu.shutdown"), \
                patch("verify_smp.boot_ram_mib", return_value=256), \
                patch("qmp_stdio.PipeTransport", return_value=Transport()), \
                patch("run_qemu.Qmp",
                      side_effect=lambda transport, deadline=None: Qmp(transport, deadline)), \
                patch.object(verifier, "capture_failure_observations",
                             return_value={"authoritative": False, "reports": {}, "errors": {}}), \
                patch.object(verifier.subprocess, "Popen", return_value=Proc()), \
                patch("tools.verify_v0303_realtime_default.time.monotonic",
                      side_effect=lambda: clock[0]), \
                patch("tools.verify_v0303_realtime_default.time.sleep", side_effect=sleep):
            return verifier.capture(self.qemu, self.source, self.kernel, self.fixture,
                                    self.root / "capture", case, control_plane,
                                    darwin_diagnostic=darwin_diagnostic)

    def test_darwin_periodic_diagnostic_never_promotes_the_linux_trial(self):
        snapshots = [{"pid": 4242, "monotonic_ns": t,
                      "threads": [{"name": f"CPU {i}/TCG", "tid": 8000 + i, "cpu_ns": t}
                                  for i in range(4)]} for t in (100, 200)]
        with patch("qemu_darwin_threads.snapshot", side_effect=snapshots), patch("sys.platform", "darwin"):
            result = self.capture(uart(lossy(lost=2)), control_plane="off",
                                  pid=4242, darwin_diagnostic=True)
        self.assertEqual(result["status"], "OBSERVED")
        self.assertFalse(result["formal_verdict"])
        self.assertEqual(result["linux_treatment"], "NOT_RUN")
        self.assertEqual(result["topology"]["darwin_tcg_tids"], list(range(8000, 8004)))
        self.assertEqual(result["verdict"]["completed_jobs"], MINIMUM_JOBS)
        self.assertNotIn("qemu_treatment_valid", result)

    def test_periodic_diagnostic_rejects_linux_and_different_workloads(self):
        for platform, control, case in (("linux", "off", "periodic"), ("darwin", "off", "budget"),
                                        ("darwin", "on", "periodic")):
            with self.subTest(platform=platform, control=control, case=case), patch("sys.platform", platform):
                with self.assertRaisesRegex(ValueError, "Darwin diagnostic"):
                    self.capture(control_plane=control, case=case, darwin_diagnostic=True)

    def test_timeout_capture_is_fail_with_timeout_inconclusive_class(self):
        result = self.capture()
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["failure_class"], TIMEOUT_INCONCLUSIVE)
        self.assertEqual(result["error"],
                         "fixed native run did not reach the registered outcome")
        self.assertEqual(result["timeout_seconds"], 90)
        self.assertEqual(result["host_telemetry"], HOST_TELEMETRY)
        self.assertIn("failure_observations", result)
        self.assertTrue(result["guest_execution"])
        self.assertNotIn("verdict", result)
        self.assertNotIn("probes", result)

    def test_capture_enables_qemu_debug_thread_names(self):
        result = self.capture()
        command = result["command"]
        index = command.index("-name")
        self.assertEqual(command[index:index + 2], ["-name", "debug-threads=on"])

    def test_trace_loss_capture_is_fail_with_trace_loss_class(self):
        # The loss no longer aborts serial_read.  The observation reaches the
        # guest-contract judge, which rejects an out-of-bound loss as TRACE_LOSS.
        result = self.capture(uart(lossy(lost=TRACE_LOSS_BOUND + 1)),
                              control_plane="off")
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["failure_class"], TRACE_LOSS)
        self.assertEqual(result["error"], "bounded real-time trace overflow")
        self.assertEqual(result["timeout_seconds"], 90)
        self.assertEqual(result["host_telemetry"], HOST_TELEMETRY)
        self.assertIn("failure_observations", result)
        self.assertNotIn("verdict", result)

    def test_bounded_trace_loss_capture_passes_and_records_trace_loss(self):
        events = lossy(lost=2)
        result = self.capture(uart(events), control_plane="off")
        self.assertEqual(result["status"], "PASS")
        self.assertNotIn("failure_class", result)
        self.assertEqual(result["verdict"]["status"], "PASS")
        self.assertEqual(result["verdict"]["completed_jobs"], MINIMUM_JOBS)
        self.assertEqual(result["verdict"]["trace_loss"], {
            "observed": True, "lost": 2, "bound": TRACE_LOSS_BOUND, "reports": 1,
            "last_loss_position": events.index(("RT_TRACE_LOST", 2, 2, 0)),
            "resyncs": [], "resync_release_ns": None, "tolerated": True})
        self.assertEqual(result["transport"]["frames"], len(events))
        self.assertEqual(result["topology"]["online_mask"], 15)
        self.assertEqual(result["topology"]["business_mask"], 14)

    def test_interleaved_loss_artifact_capture_passes_via_scripted_qmp(self):
        raw = (ROOT / "tests/fixtures/f02-rt-default-ow8-interleaved-loss/serial.bin"
               ).read_bytes()
        result = self.capture(raw, control_plane="on")
        self.assertEqual(result["status"], "PASS")
        self.assertNotIn("failure_class", result)
        self.assertEqual(result["verdict"]["completed_jobs"], 7)
        self.assertEqual(result["verdict"]["trace_loss"]["lost"], 540)
        self.assertEqual(result["verdict"]["trace_loss"]["reports"], 30)
        self.assertEqual(result["verdict"]["trace_loss"]["resyncs"], [])
        self.assertEqual(result["verdict"]["trace_loss"]["resync_release_ns"], None)
        self.assertTrue(result["verdict"]["trace_loss"]["tolerated"])
        self.assertEqual(result["transport"]["frames"], 343)
        self.assertEqual(result["topology"]["online_mask"], 15)

    def test_budget_trace_loss_capture_fails_with_trace_loss_class(self):
        result = self.capture(uart(lossy(rows("budget"), lost=3)),
                              control_plane="off", case="budget")
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["failure_class"], TRACE_LOSS)
        self.assertEqual(result["error"], "bounded real-time trace overflow")
        self.assertEqual(result["timeout_seconds"], 90)
        self.assertNotIn("verdict", result)

    def test_guest_contract_capture_is_fail_with_guest_contract_class(self):
        result = self.capture(uart([("V020_SIGNED_RESIDENT_OVERRUN", 2, 1, 0)]))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["failure_class"], GUEST_CONTRACT)
        self.assertEqual(result["error"], "signed resident budget overrun")
        self.assertEqual(result["timeout_seconds"], 90)
        self.assertEqual(result["host_telemetry"], HOST_TELEMETRY)
        self.assertNotIn("verdict", result)

    def test_corrupt_uart_is_evidence_not_guest_contract(self):
        corrupt = bytearray(uart([("SMP_BOOT_OK", 4, 15, 0)]))
        corrupt[-1] ^= 0x01
        result = self.capture(bytes(corrupt))
        self.assertEqual((result["status"], result["failure_class"]),
                         ("FAIL", EVIDENCE_INCONCLUSIVE))
        self.assertEqual(result["error"], "corrupt UART trace")

    def test_early_qemu_exit_is_evidence_not_guest_contract(self):
        result = self.capture(early_exit=True)
        self.assertEqual((result["status"], result["failure_class"]),
                         ("FAIL", EVIDENCE_INCONCLUSIVE))
        self.assertEqual(result["error"], "QEMU exited before the registered outcome")

    def test_treatment_invalid_capture_is_fail_with_treatment_invalid_class(self):
        from tools import verify_v0303_realtime_default as verifier
        # available /proc snapshot, but the four named vCPU threads never appear:
        # the readiness poll expires and the treatment is INVALID, not an
        # efficacy/evidence failure.
        partial = {"pid": 4242, "available": True, "at_monotonic": 0.0,
                   "threads": [{"tid": 4242, "comm": "qemu-system-aar", "state": "S",
                                "priority": 120, "nice": 0, "num_threads": 5,
                                "starttime": 1}]}
        with patch.object(verifier, "thread_nice_snapshot", return_value=partial):
            result = self.capture(pid=4242)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["failure_class"], TREATMENT_INVALID)
        self.assertEqual(result["error"], "main-only renice was not verified")
        self.assertFalse(result["qemu_main_only"])
        self.assertFalse(result["qemu_treatment_valid"])
        self.assertIn("vCPU threads", result["qemu_treatment_invalid_reason"])
        self.assertIsNone(result["qemu_main_renice_rc"])
        self.assertIn("qemu_capabilities_monotonic", result)
        self.assertIn("qemu_main_renice_wait_ms", result)
        self.assertNotIn("verdict", result)
        # The vCPUs existed and the guest was running when the gate failed;
        # guest_execution no longer claims otherwise.
        self.assertTrue(result["guest_execution"])
        self.assertEqual(result["timeout_seconds"], TIMEOUT_SECONDS)


class RunFailurePolicyTests(unittest.TestCase):
    """run() keeps the frozen plan and exposes failure_class at the top level."""

    @staticmethod
    def passed(case):
        return {"status": "PASS", "guest_execution": True,
                "topology": {"profile": "REF-A53-QEMU-4", "case": case},
                "qmp_sha256": "qmp-" + case, "verdict": {"status": "PASS", "case": case},
                "probes": {"1": {"completed": 2, "last_iteration": 3}}}

    @staticmethod
    def failed(failure_class, error, timeout_seconds=90):
        return {"status": "FAIL", "guest_execution": True, "failure_class": failure_class,
                "error": error, "timeout_seconds": timeout_seconds}

    def run_with(self, captures, *, capture_error=None, attest_error=None):
        from tools import verify_v0303_realtime_default as verifier
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        output = root / "out"
        args = SimpleNamespace(output=output, qemu=root / "qemu",
                               qemu_source=root / "qemu-source", cargo=root / "cargo",
                               rustc=root / "rustc", case="all")
        results = iter(captures)
        captured = {}

        def fake_capture(qemu, source, kernel, fixture, out, case, control_plane):
            if capture_error is not None:
                raise capture_error
            value = next(results)
            captured[out.parent.name] = value
            return value

        def fake_replay(directory, case, control_plane):
            value = captured[directory.parent.name]
            return {"topology": value["topology"], "qmp_sha256": value["qmp_sha256"],
                    "verdict": value["verdict"], "probes": value["probes"]}

        def fake_attest(binary, source):
            if attest_error is not None:
                raise attest_error
            return {"qemu_pmu_patch_attested": True, "upstream": "qemu", "patches": []}

        with patch.object(verifier, "source_inputs", return_value={"tools/x": "abc"}), \
                patch.object(verifier.subprocess, "check_output",
                             side_effect=["deadbeef\n", ""]), \
                patch.object(verifier, "attest_production_qemu", side_effect=fake_attest), \
                patch.object(verifier, "prepare",
                             return_value={"catalog_sha256": {}, "control_roles": None}), \
                patch.object(verifier, "build",
                             return_value=(root / "kernel", {"executable": "x"})), \
                patch.object(verifier, "capture", side_effect=fake_capture), \
                patch.object(verifier, "replay", side_effect=fake_replay):
            result = verifier.run(args)
        return result, output

    def test_pass_path_keeps_pass_and_writes_the_frozen_plan(self):
        result, output = self.run_with([self.passed("periodic"), self.passed("periodic"),
                                        self.passed("budget")])
        plan = json.loads((output / "plan.json").read_text(encoding="utf-8"))
        self.assertEqual(plan, execution_plan(tuple(RUN_CASES)))
        self.assertEqual((plan["runs_per_case"], plan["timeout_seconds"]), (1, 90))
        self.assertEqual(result["status"], "PASS")
        self.assertNotIn("failure_class", result)
        self.assertNotIn("error", result)
        self.assertEqual(result["host_telemetry"], HOST_TELEMETRY)
        self.assertEqual([case["run"]["status"] for case in result["cases"].values()],
                         ["PASS", "PASS", "PASS"])
        self.assertNotIn("failure_class", plan)
        self.assertNotIn("host_telemetry", plan)
        self.assertEqual(json.loads((output / "result.json").read_text(encoding="utf-8")), result)

    def test_timeout_result_stays_fail_and_keeps_original_error_and_timeout(self):
        timeout = self.failed(TIMEOUT_INCONCLUSIVE,
                              "fixed native run did not reach the registered outcome")
        result, output = self.run_with([timeout, dict(timeout), dict(timeout)])
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["failure_class"], TIMEOUT_INCONCLUSIVE)
        self.assertEqual(result["error"], "a preregistered native case failed")
        self.assertEqual(result["plan"]["runs_per_case"], 1)
        self.assertEqual(result["plan"]["timeout_seconds"], TIMEOUT_SECONDS)
        self.assertEqual(result["host_telemetry"], HOST_TELEMETRY)
        for case in result["cases"].values():
            self.assertEqual(case["run"]["status"], "FAIL")
            self.assertEqual(case["run"]["failure_class"], TIMEOUT_INCONCLUSIVE)
            self.assertEqual(case["run"]["error"], timeout["error"])
            self.assertEqual(case["run"]["timeout_seconds"], 90)
        saved = json.loads((output / "result.json").read_text(encoding="utf-8"))
        self.assertEqual((saved["status"], saved["failure_class"]), ("FAIL", TIMEOUT_INCONCLUSIVE))

    def test_mixed_case_causes_keep_per_case_classes(self):
        captures = [
            self.failed(TIMEOUT_INCONCLUSIVE,
                        "fixed native run did not reach the registered outcome"),
            self.failed(TRACE_LOSS, "bounded real-time trace overflow"),
            self.failed(GUEST_CONTRACT, "signed resident budget overrun"),
        ]
        result, _ = self.run_with(captures)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["failure_class"], MULTIPLE_NON_PASS_CAUSES)
        self.assertEqual([case["run"]["failure_class"] for case in result["cases"].values()],
                         [TIMEOUT_INCONCLUSIVE, TRACE_LOSS, GUEST_CONTRACT])
        self.assertEqual(result["error"], "a preregistered native case failed")

    def test_treatment_invalid_cases_keep_treatment_invalid_at_the_top_level(self):
        captured = self.failed(TREATMENT_INVALID, "main-only renice was not verified")
        result, _ = self.run_with([dict(captured), dict(captured), dict(captured)])
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["failure_class"], TREATMENT_INVALID)
        self.assertEqual(result["error"], "a preregistered native case failed")
        self.assertEqual(result["plan"]["timeout_seconds"], TIMEOUT_SECONDS)
        self.assertEqual([case["run"]["failure_class"] for case in result["cases"].values()],
                         [TREATMENT_INVALID] * 3)

    def test_host_or_verifier_error_is_not_reported_as_guest_contract(self):
        for options, message in (
                ({"capture_error": OSError("Popen failed")}, "Popen failed"),
                ({"attest_error": ValueError("normal production QEMU source qualification differs")},
                 "normal production QEMU source qualification differs")):
            with self.subTest(message=message):
                result, output = self.run_with([], **options)
                self.assertEqual(result["status"], "FAIL")
                self.assertEqual(result["failure_class"], HOST_OR_VERIFIER_FAILURE)
                self.assertEqual(result["error"], message)
                self.assertEqual(result["cases"], {})
                self.assertEqual(result["plan"]["runs_per_case"], 1)
                self.assertTrue((output / "result.json").is_file())


class MainOnlyReniceTests(unittest.TestCase):
    """The main-only renice is gated on the four vCPU threads and checks niceness."""

    @staticmethod
    def snapshot(main_nice=0, vcpu_nices=(0, 0, 0, 0), extra=()):
        threads = [{"tid": 4242, "comm": "qemu-system-aar", "state": "S",
                    "priority": 120, "nice": main_nice, "num_threads": 5, "starttime": 1}]
        threads += [{"tid": 5000 + index, "comm": f"CPU {index}/TCG", "state": "R",
                     "priority": 120, "nice": nice, "num_threads": 5, "starttime": 2 + index}
                    for index, nice in enumerate(vcpu_nices)]
        threads += list(extra)
        return {"pid": 4242, "available": True, "at_monotonic": 0.0, "threads": threads}

    def test_vcpu_threads_match_only_the_four_named_tcgs(self):
        from tools.verify_v0303_realtime_default import vcpu_threads
        snapshot = self.snapshot(extra=[{"tid": 6000, "comm": "CPU 0/KVM"}])
        self.assertEqual([row["comm"] for row in vcpu_threads(snapshot)],
                         ["CPU 0/TCG", "CPU 1/TCG", "CPU 2/TCG", "CPU 3/TCG"])

    def test_snapshot_reads_whitelisted_scheduler_fields_only(self):
        from tools import verify_v0303_realtime_default as verifier
        stat = (b"4242 (qemu-system-aar) S 1 1 1 0 -1 4194304 100 0 0 0 1 2 3 4 "
                b"120 5 7 0 12345 0 0")

        class FakePath:
            def __init__(self, name):
                self.name = str(name)

            def read_bytes(self):
                return stat

            def read_text(self):
                return "qemu-system-aar\n"

        with patch.object(verifier.os, "listdir", return_value=["4242"]), \
                patch.object(verifier, "Path", FakePath):
            snapshot = verifier.thread_nice_snapshot(4242)
        self.assertTrue(snapshot["available"])
        self.assertEqual(snapshot["pid"], 4242)
        self.assertEqual(snapshot["threads"], [{
            "tid": 4242, "comm": "qemu-system-aar", "state": "S", "priority": 120,
            "nice": 5, "num_threads": 7, "starttime": 12345}])

    def test_wait_then_renice_only_pid_and_assert_main_minus_ten_against_zero_vcpus(self):
        from tools import verify_v0303_realtime_default as verifier
        partial = self.snapshot(vcpu_nices=(0, 0, 0))
        ready = self.snapshot()
        after = self.snapshot(main_nice=-10)
        result = {}
        clock = [0.0]

        def sleep(seconds):
            clock[0] += seconds

        with patch.object(verifier, "thread_nice_snapshot",
                          side_effect=[partial, ready, after]), \
                patch.object(verifier.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(verifier.time, "sleep", side_effect=sleep) as sleep_mock, \
                patch.object(verifier.subprocess, "run",
                             return_value=SimpleNamespace(returncode=0)) as run:
            self.assertTrue(verifier.renice_main_after_vcpu_ready(4242, result))
        sleep_mock.assert_called_once_with(0.01)
        run.assert_called_once_with(
            ["sudo", "-n", "renice", "-n", "-10", "-p", "4242"],
            stdout=verifier.subprocess.DEVNULL, stderr=verifier.subprocess.DEVNULL, timeout=5)
        self.assertEqual(result["qemu_main_renice_rc"], 0)
        self.assertTrue(result["qemu_main_only"])
        self.assertTrue(result["qemu_treatment_valid"])
        self.assertNotIn("qemu_treatment_invalid_reason", result)
        self.assertEqual(result["qemu_main_renice_wait_ms"], 10.0)
        self.assertEqual(result["qemu_renice_monotonic"], 0.01)
        self.assertIn("qemu_main_renice_command_ms", result)
        self.assertIs(result["qemu_thread_nice_before_renice"], ready)
        self.assertIs(result["qemu_thread_nice_after_renice"], after)

    def test_inherited_vcpu_nice_fails_without_running_renice(self):
        from tools import verify_v0303_realtime_default as verifier
        result = {}
        inherited = self.snapshot(vcpu_nices=(0, 0, 0, -10))
        with patch.object(verifier, "thread_nice_snapshot", return_value=inherited), \
                patch.object(verifier.subprocess, "run") as run:
            self.assertFalse(verifier.renice_main_after_vcpu_ready(4242, result))
        run.assert_not_called()
        self.assertFalse(result["qemu_main_only"])
        self.assertIsNone(result["qemu_main_renice_rc"])

    def test_partial_snapshot_poll_loops_until_one_second_cap_then_declares_invalid(self):
        from tools import verify_v0303_realtime_default as verifier
        partial = self.snapshot(vcpu_nices=(0, 0))
        for requested in (1.0, 10.0):
            with self.subTest(requested_timeout=requested):
                result = {}
                clock = [0.0]

                def sleep(seconds):
                    clock[0] += 0.25

                with patch.object(verifier, "thread_nice_snapshot", return_value=partial), \
                        patch.object(verifier.time, "monotonic", side_effect=lambda: clock[0]), \
                        patch.object(verifier.time, "sleep", side_effect=sleep) as sleep_mock, \
                        patch.object(verifier.subprocess, "run") as run:
                    self.assertFalse(verifier.renice_main_after_vcpu_ready(
                        4242, result, timeout=requested))
                self.assertEqual(sleep_mock.call_count, 4)
                sleep_mock.assert_called_with(0.01)
                run.assert_not_called()
                self.assertEqual(result["qemu_main_renice_wait_ms"], 1000.0)
                self.assertLessEqual(result["qemu_main_renice_wait_ms"], 1000.0)
                self.assertFalse(result["qemu_main_only"])
                self.assertFalse(result["qemu_treatment_valid"])
                self.assertIn("vCPU threads", result["qemu_treatment_invalid_reason"])
                self.assertIsNone(result["qemu_main_renice_rc"])

    def test_unavailable_snapshot_is_invalid_without_polling_or_renice(self):
        from tools import verify_v0303_realtime_default as verifier
        result = {}
        snapshot = {"pid": 4242, "available": False, "at_monotonic": 0.0,
                    "threads": [], "unreadable": 0}
        with patch.object(verifier, "thread_nice_snapshot", return_value=snapshot), \
                patch.object(verifier.time, "sleep") as sleep, \
                patch.object(verifier.subprocess, "run") as run:
            self.assertFalse(verifier.renice_main_after_vcpu_ready(4242, result))
        sleep.assert_not_called()
        run.assert_not_called()
        self.assertEqual(result["qemu_treatment_invalid_reason"],
                         "thread nice snapshot unavailable")
        self.assertFalse(result["qemu_treatment_valid"])
        self.assertIsNone(result["qemu_main_renice_rc"])

    def test_missing_main_or_wrong_main_nice_is_treatment_invalid_without_renice(self):
        from tools import verify_v0303_realtime_default as verifier
        missing_main = self.snapshot()
        missing_main["threads"] = [row for row in missing_main["threads"]
                                    if row["tid"] != 4242]
        for snapshot, reason in (
                (missing_main, "main thread missing from snapshot"),
                (self.snapshot(main_nice=5), "main thread nice is not 0 before renice")):
            with self.subTest(reason=reason):
                result = {}
                with patch.object(verifier, "thread_nice_snapshot", return_value=snapshot), \
                        patch.object(verifier.subprocess, "run") as run:
                    self.assertFalse(verifier.renice_main_after_vcpu_ready(4242, result))
                run.assert_not_called()
                self.assertEqual(result["qemu_treatment_invalid_reason"], reason)
                self.assertFalse(result["qemu_treatment_valid"])
                self.assertFalse(result["qemu_main_only"])

    def test_sudo_oserror_and_timeout_are_treatment_invalid(self):
        from tools import verify_v0303_realtime_default as verifier
        for error in (OSError("sudo missing"), subprocess.TimeoutExpired("sudo", 5)):
            with self.subTest(error=type(error).__name__):
                result = {}
                with patch.object(verifier, "thread_nice_snapshot",
                                  side_effect=[self.snapshot(), self.snapshot()]), \
                        patch.object(verifier.subprocess, "run", side_effect=error):
                    self.assertFalse(verifier.renice_main_after_vcpu_ready(4242, result))
                self.assertIsNone(result["qemu_main_renice_rc"])
                self.assertEqual(result["qemu_main_renice_error"], type(error).__name__)
                self.assertFalse(result["qemu_treatment_valid"])
                self.assertIn("sudo -n renice failed", result["qemu_treatment_invalid_reason"])
                self.assertIn("qemu_thread_nice_after_renice", result)

    def test_failed_readback_after_renice_is_treatment_invalid(self):
        from tools import verify_v0303_realtime_default as verifier
        after_missing = self.snapshot(main_nice=-10)
        after_missing["threads"] = [row for row in after_missing["threads"]
                                    if row["tid"] != 4242]
        for after, reason in (
                (self.snapshot(), "main thread nice after renice is 0, not -10"),
                (after_missing, "main thread missing after renice"),
                (self.snapshot(main_nice=-10, vcpu_nices=(0, 0, 0, -10)),
                 "a vCPU thread has non-zero nice after renice")):
            with self.subTest(reason=reason):
                result = {}
                with patch.object(verifier, "thread_nice_snapshot",
                                  side_effect=[self.snapshot(), after]), \
                        patch.object(verifier.subprocess, "run",
                                     return_value=SimpleNamespace(returncode=0)):
                    self.assertFalse(verifier.renice_main_after_vcpu_ready(4242, result))
                self.assertEqual(result["qemu_treatment_invalid_reason"], reason)
                self.assertEqual(result["qemu_main_renice_rc"], 0)
                self.assertFalse(result["qemu_treatment_valid"])
                self.assertFalse(result["qemu_main_only"])

    def test_truncated_stat_and_non_numeric_tid_are_skipped_not_raised(self):
        from tools import verify_v0303_realtime_default as verifier
        good = (b"5000 (CPU 0/TCG) R 1 1 1 0 -1 4194304 100 0 0 0 1 2 3 4 "
                b"120 0 5 0 12345 0 0")
        short = b"5001 (CPU 1/TCG) R 1 1 1 0 -1 4194304 100 0 0 0 1 2 3 4"
        nonnumeric = (b"5002 (CPU 2/TCG) R 1 1 1 0 -1 4194304 100 0 0 0 1 2 3 4 "
                      b"x 0 5 0 12345 0 0")

        class FakePath:
            def __init__(self, name):
                self.name = str(name)

            def read_bytes(self):
                if self.name.endswith("/5000/stat"):
                    return good
                if self.name.endswith("/5001/stat"):
                    return short
                if self.name.endswith("/5002/stat"):
                    return nonnumeric
                raise OSError(self.name)

            def read_text(self):
                return "CPU n/TCG\n"

        with patch.object(verifier.os, "listdir",
                          return_value=["5000", "5001", "not-a-tid", "5002"]), \
                patch.object(verifier, "Path", FakePath):
            snapshot = verifier.thread_nice_snapshot(4242)
        self.assertTrue(snapshot["available"])
        self.assertEqual([row["tid"] for row in snapshot["threads"]], [5000])
        self.assertEqual(snapshot["threads"][0]["nice"], 0)
        self.assertEqual(snapshot["unreadable"], 3)

    def test_nonzero_renice_rc_is_reported_as_not_main_only(self):
        from tools import verify_v0303_realtime_default as verifier
        result = {}
        with patch.object(verifier, "thread_nice_snapshot",
                          side_effect=[self.snapshot(), self.snapshot()]), \
                patch.object(verifier.subprocess, "run",
                             return_value=SimpleNamespace(returncode=1)):
            self.assertFalse(verifier.renice_main_after_vcpu_ready(4242, result))
        self.assertEqual(result["qemu_main_renice_rc"], 1)
        self.assertFalse(result["qemu_main_only"])


if __name__ == "__main__":
    unittest.main()
