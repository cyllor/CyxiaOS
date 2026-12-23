import struct
import unittest
import zlib

import verify_v0301_d01_startup
from verify_v0301_d01_startup import (DECISION_MAGIC, NATIVE_DECISION_TURN,
                                      SIGNED_EARLY_TRACE_BYTES, SIGNED_FRAME_SPAN,
                                      SIGNED_HEADER, SIGNED_ROW, STARTUP_DECISION_DOMAIN_QUOTA,
                                      WINDOW_NS, budget_prefix, decode_applied,
                                      read_decision_totals, read_verified_prefix,
                                      verify_decision_totals, verify_negative, verify_positive)


def report(plan, version):
    return struct.pack("<3Q4H4QiIQ16sH", 2, 1, plan, 0, 1, 1, 0, 256, 2, 2,
                       version, 0, 2, plan * WINDOW_NS + 1, bytes(16), 2)


class D01VerifierTests(unittest.TestCase):
    def test_final_transport_rejects_truncated_suffix_after_complete_witness(self):
        from transport import FrameDecoder

        def frame(seq, payload):
            body = struct.pack("<4sBBHQQ", b"CYX1", 1, 0, len(payload), 1, seq) + payload
            return body + struct.pack("<I", zlib.crc32(body))

        first = frame(1, b"V020_SIGNED_CONTROL_READY a=2 b=1 c=8")
        second = frame(2, b"V020_SIGNED_RESIDENT_FAULT a=1 b=2 c=3")
        for cut in range(1, len(second)):
            decoder = FrameDecoder()
            self.assertEqual(len(decoder.feed(first + second[:cut])), 1)
            self.assertEqual((decoder.loss, decoder.corrupt), (0, 0))
            result = {}
            with self.subTest(cut=cut), self.assertRaisesRegex(ValueError, "incomplete"):
                verify_v0301_d01_startup.verify_final_transport(result, decoder)
            self.assertEqual(result["transport"]["pending_bytes"], cut)
        # The same frame is valid when fully received, including across reads.
        for cut in range(len(second) + 1):
            decoder = FrameDecoder()
            decoder.feed(first + second[:cut])
            decoder.feed(second[cut:])
            result = {}
            verify_v0301_d01_startup.verify_final_transport(result, decoder)
            self.assertEqual(result["transport"]["frames"], 2)
            self.assertEqual(result["transport"]["pending_bytes"], 0)
        # A non-magic short suffix also cannot disappear from the evidence.
        for suffix in (b"x", b"xx", b"xxx"):
            decoder = FrameDecoder()
            decoder.feed(first + suffix)
            with self.assertRaises(ValueError):
                verify_v0301_d01_startup.verify_final_transport({}, decoder)

    def test_ordinary_decision_prefix_checks_shared_credit_and_scope(self):
        # Both roles draw on the same D01 window, including cold-start debit.
        def trace_for(turns):
            raw = bytearray(SIGNED_EARLY_TRACE_BYTES)
            start, tick = 1000, 50
            SIGNED_HEADER.pack_into(raw, 0, 0, 0, 0, start, tick, 900, *([0] * 14))
            at = SIGNED_HEADER.size + SIGNED_FRAME_SPAN.size
            for i, (actor, actual, grant, end, deadline, category, domain) in enumerate(turns):
                slot = verify_v0301_d01_startup.ROLES.index(actor) + 1
                scope = category | (slot << 8) | (domain << 16) | (1 << 32)
                tick += actual
                SIGNED_ROW.pack_into(raw, at + i * SIGNED_ROW.size, end, tick, grant,
                                     deadline, scope, end - 1, actor, 1)
            return raw

        first = (2, 300000, 400000, 400000, 50001000, 3, 1)
        second = (8, 200000, 200000, 700000, 50400000, 3, 1)
        lines = ["V020_SIGNED_CONTROL_READY a=2 b=1 c=8", "V020_SIGNED_BUSINESS_READY a=2 b=14 c=0",
                 "V020_SIGNED_BUSINESS_PROGRESS a=3 b=1 c=2"]
        probes = {role: [DECISION_MAGIC | role, 0, 2, 2, 4, 0, 10, 0, 9, 10] for role in (2, 8)}
        lock = {"status": "WITHIN_LOCAL_LIMITS", "admission_closed": False,
                "samples": [{"operation": "replace"}, {"operation": "copy"}]}
        control = report(9, 1) + report(10, 2)

        def accept(turns, ordinary_start=1000):
            trace = budget_prefix(trace_for(turns), {2: 1, 8: 1}, ordinary_start)
            return verify_positive(lines, probes, control, lock, trace, 2)

        self.assertEqual(len(accept([first, second])), 2)
        under = (8, 150000, 200000, 700000, 50400000, 3, 1)
        self.assertEqual(len(accept([first, under])), 2)
        cases = {
            "cumulative overrun": (8, 300000, 400000, 800000, 50400000, 3, 1),
            "overcommit only": (8, 100000, 400000, 700000, 50400000, 3, 1),
            "expired grant": (8, 200000, 200000, 700000, 699999, 3, 1),
            "wrong class": (8, 200000, 200000, 700000, 50400000, 4, 1),
            "wrong domain": (8, 200000, 200000, 700000, 50400000, 3, 2),
            "single overrun": (8, 210000, 200000, 700000, 50400000, 3, 1),
        }
        for name, invalid in cases.items():
            with self.subTest(case=name), self.assertRaises(ValueError):
                accept([first, invalid])
        # A non-Decision role must not be able to spend Decision credit.
        for debit in (1, 100000):
            with self.subTest(debit=debit), self.assertRaises(ValueError):
                accept([first, (6, debit, 200000, 700000, 50400000, 3, 1),
                        (8, 200000, 200000, 1000000, 50700000, 3, 1)])
        # Cold-start usage remains charged when ordinary work opens in the same window.
        cold = (8, 150000, 500000, 200000, 50001000, 3, 1)
        ordinary = (2, 200000, 350000, 500000, 50200000, 3, 1)
        extra = (8, 200000, 200000, 800000, 50500000, 3, 1)
        with self.assertRaises(ValueError):
            accept([cold, ordinary, extra], 200000)
        # A real window reset is not an overcommit: a gap establishes the next start.
        new_window = (8, 300000, 400000, WINDOW_NS + 500000, WINDOW_NS + 50000000, 3, 1)
        raw = trace_for([first])
        at = SIGNED_HEADER.size + SIGNED_FRAME_SPAN.size
        SIGNED_ROW.pack_into(raw, at + SIGNED_ROW.size, WINDOW_NS + 1000, 300050,
                             0, 0, 0, WINDOW_NS + 999, 0, 0)
        slot = verify_v0301_d01_startup.ROLES.index(8) + 1
        SIGNED_ROW.pack_into(raw, at + 2 * SIGNED_ROW.size, new_window[3], 600050,
                             new_window[2], new_window[4], 3 | (slot << 8) | (1 << 16) | (1 << 32),
                             new_window[3] - 1, 8, 1)
        trace = budget_prefix(raw, {2: 1, 8: 1}, 1000)
        self.assertEqual(len(verify_positive(lines, probes, control, lock, trace, 2)), 2)

    def test_startup_decision_quota_is_distinct_from_steady_and_legacy(self):
        def trace_for(entries, start=1000):
            raw = bytearray(SIGNED_EARLY_TRACE_BYTES)
            tick, wall = 50, start
            SIGNED_HEADER.pack_into(raw, 0, 0, 0, 0, start, tick, start - 100, *([0] * 14))
            at = SIGNED_HEADER.size + SIGNED_FRAME_SPAN.size
            for i, (actor, actual, grant, returns) in enumerate(entries):
                slot = verify_v0301_d01_startup.ROLES.index(actor) + 1
                scope = 3 | (slot << 8) | (1 << 16) | (returns << 32)
                tick += actual
                end = wall + actual
                SIGNED_ROW.pack_into(raw, at + i * SIGNED_ROW.size, end, tick, grant, end,
                                     scope, end - 10, actor, 1)
                wall = end
            return raw

        def violations(entries, ordinary_start=10_000_000, start=1000):
            return budget_prefix(trace_for(entries, start), {2: 1, 8: 1}, ordinary_start)[
                "decision_violations"]

        # Pre-boundary staged startup: 600us and the full 1.5ms are admitted.
        self.assertEqual(violations([(8, 300_000, 600_000, 1)]), [])
        self.assertEqual(violations([(8, 685_344, 1_500_000, 1)]), [])
        # An unopened trace (boundary symbol still zero) remains in startup.
        self.assertEqual(violations([(8, 685_344, 1_500_000, 1)], ordinary_start=0), [])
        # One nanosecond past the startup cap, or a startup overcommit of the
        # shared 1.5ms domain credit, remains a violation.
        self.assertTrue(violations([(8, 685_344, 1_500_001, 1)]))
        self.assertEqual(
            violations([(8, 600_000, 1_500_000, 1), (8, 900_000, 900_000, 1)]), [])
        self.assertTrue(
            violations([(8, 600_000, 1_500_000, 1), (8, 900_000, 900_001, 1)]))

        # Once ordinary execution has started the steady 500us shared credit
        # applies: >500us is rejected and <=400us ordinary grants still pass.
        steady = WINDOW_NS + 1000
        self.assertTrue(
            violations([(2, 300_000, 500_001, 1)], ordinary_start=steady, start=steady))
        self.assertEqual(
            violations([(2, 300_000, 400_000, 1)], ordinary_start=steady, start=steady), [])
        # Cold-start usage in the same window remains charged after the
        # ordinary-start boundary: 150us + 350us exactly fills the 500us cap.
        self.assertEqual(
            violations([(8, 150_000, 500_000, 1), (2, 350_000, 350_000, 1)],
                       ordinary_start=151_000), [])
        self.assertTrue(
            violations([(8, 150_000, 500_000, 1), (2, 350_000, 350_001, 1)],
                       ordinary_start=151_000))

        # Legacy callers without the ordinary-start boundary keep the old
        # 500us default: old 500us startup grants pass, 600us is rejected.
        def legacy(entries):
            return budget_prefix(trace_for(entries), {2: 1, 8: 1})["decision_violations"]
        self.assertEqual(legacy([(8, 300_000, 500_000, 1)]), [])
        self.assertTrue(legacy([(8, 300_000, 600_000, 1)]))

    def test_startup_publisher_phase_shares_the_1_5ms_startup_quota(self):
        def evidence(grant, actual=300_000):
            trace = bytearray(SIGNED_EARLY_TRACE_BYTES)
            start, tick = 1000, 50
            SIGNED_HEADER.pack_into(trace, 0, 0, 0, 0, start, tick, 900, *([0] * 14))
            offset = SIGNED_HEADER.size + SIGNED_FRAME_SPAN.size
            end = start + actual
            tick += actual
            SIGNED_ROW.pack_into(trace, offset, end, tick, grant, end + 100, 0x10403,
                                 end - 10, 8, 1)
            return struct.pack("<5Q", start, end, grant, actual, 1) + bytes(80), trace

        read = verify_v0301_d01_startup.read_publisher_phases
        for grant in (500_001, STARTUP_DECISION_DOMAIN_QUOTA):
            raw, trace = evidence(grant)
            self.assertEqual(read(raw, trace, 1, 10_000_000)[0]["grant_ns"], grant)
        raw, trace = evidence(STARTUP_DECISION_DOMAIN_QUOTA + 1)
        with self.assertRaisesRegex(ValueError, "exceeded its grant or deadline"):
            read(raw, trace, 1, 10_000_000)

    def test_positive_startup_rejects_contradictory_readiness_and_early_progress(self):
        ready = "V020_SIGNED_CONTROL_READY a=2 b=1 c=8"
        opened = "V020_SIGNED_BUSINESS_READY a=2 b=14 c=0"
        progress = "V020_SIGNED_BUSINESS_PROGRESS a=3 b=1 c=2"
        probes = {role: [DECISION_MAGIC | role, 0, 2, 2, 4, 0, 10, 0, 9, 10] for role in (2, 8)}
        lock = {"status": "WITHIN_LOCAL_LIMITS", "admission_closed": False,
                "samples": [{"operation": "replace"}, {"operation": "copy"}]}
        trace = {"decision_violations": [], "decision_turns": {
            role: [{"returns": 1, "actual_ns": 20, "quota_ns": 30}] for role in (2, 8)}}
        control = report(9, 1) + report(10, 2)
        self.assertEqual(len(verify_positive([ready, opened, progress], probes, control, lock, trace, 2)), 2)
        for marker in ("DEADLINE", "COORD_OVERRUN", "EXIT", "ROLE_FAULT"):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                verify_positive([ready, opened, progress, f"V020_SIGNED_RESIDENT_{marker} a=2 b=0 c=0"],
                                probes, control, lock, trace, 2)
        for lines in ([ready, opened, progress, "V020_SIGNED_CONTROL_UNREADY a=2 b=0 c=0"],
                      [progress, ready, opened], [ready, progress, opened],
                      [progress, ready, opened, progress]):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                verify_positive(lines, probes, control, lock, trace, 2)

    def test_positive_rejects_noncanonical_terminal_labels(self):
        ready = "V020_SIGNED_CONTROL_READY a=2 b=1 c=8"
        opened = "V020_SIGNED_BUSINESS_READY a=2 b=14 c=0"
        progress = "V020_SIGNED_BUSINESS_PROGRESS a=3 b=1 c=2"
        probes = {role: [DECISION_MAGIC | role, 0, 2, 2, 4, 0, 10, 0, 9, 10] for role in (2, 8)}
        lock = {"status": "WITHIN_LOCAL_LIMITS", "admission_closed": False,
                "samples": [{"operation": "replace"}, {"operation": "copy"}]}
        trace = {"decision_violations": [], "decision_turns": {
            role: [{"returns": 1, "actual_ns": 20, "quota_ns": 30}] for role in (2, 8)}}
        control = report(9, 1) + report(10, 2)
        self.assertEqual(len(verify_positive([ready, opened, progress], probes, control, lock, trace, 2)), 2)
        labels = tuple(p.split()[0] for p in verify_v0301_d01_startup.FATAL) + (
            verify_v0301_d01_startup.LOCK_CLOSED.strip(),
            verify_v0301_d01_startup.CONTROL_UNREADY,
        )
        for label in labels:
            for row in (label, label + "\ta=1 b=0 c=0", " " + label + " a=1 b=0 c=0"):
                with self.subTest(row=row), self.assertRaises(ValueError):
                    verify_positive([ready, opened, progress, row], probes, control, lock, trace, 2)
        for label in (verify_v0301_d01_startup.CONTROL_READY,
                      verify_v0301_d01_startup.BUSINESS_READY,
                      verify_v0301_d01_startup.BUSINESS):
            for row in (label, label + "\ta=1 b=0 c=0", " " + label + " a=1 b=0 c=0"):
                with self.subTest(row=row), self.assertRaises(ValueError):
                    verify_positive([ready, opened, progress, row], probes, control, lock, trace, 2)
        self.assertEqual(len(verify_positive([ready, opened, progress,
            "V020_SIGNED_RESIDENT_FAULT_DIAGNOSTIC a=1 b=0 c=0"],
            probes, control, lock, trace, 2)), 2)

    def test_startup_publisher_phases_are_distinct_prepaid_staged_settlements(self):
        trace = bytearray(SIGNED_EARLY_TRACE_BYTES)
        start, tick = 1000, 50
        SIGNED_HEADER.pack_into(trace, 0, 0, 0, 0, start, tick, 900, *([0] * 14))
        offset = SIGNED_HEADER.size + SIGNED_FRAME_SPAN.size
        phases = []
        for i, use in enumerate((110, 180, 350)):
            end, grant = start + 1000, 500000 - (tick - 50)
            phases.append(struct.pack("<5Q", start, end, grant, use, 1))
            tick += use
            SIGNED_ROW.pack_into(trace, offset + i * SIGNED_ROW.size,
                                 end, tick, grant, end + 100, 0x10403, end - 10, 8, 1)
            start = end
        read = verify_v0301_d01_startup.read_publisher_phases
        raw = b"".join(phases)
        self.assertEqual([r["ledger_row"] for r in read(raw, trace, 3, start + 1)], [0, 1, 2])
        # Ordinary execution may begin at or after the final settlement,
        # but not while a cold Publisher phase is still being charged.
        for ordinary in (3001, 3500, 3999):
            with self.subTest(ordinary=ordinary), self.assertRaisesRegex(ValueError, "settlement"):
                read(raw, trace, 3, ordinary)
        for ordinary in (4000, 4001, 4500):
            with self.subTest(ordinary=ordinary):
                self.assertEqual(len(read(raw, trace, 3, ordinary)), 3)
        self.assertEqual(read(bytes(120), trace, 3, 0), [])
        self.assertEqual(len(read(phases[0] + bytes(80), trace, 3, 0)), 1)
        for invalid in (bytes(40) + b"".join(phases[1:]), b"".join(reversed(phases)), raw[:-1],
                        raw[:40] + phases[0] + phases[2]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                read(invalid, trace, 3, 0)
        for end_of_trace, ordinary in ((2, 0), (3, 2010)):
            with self.subTest(ordinary=ordinary), self.assertRaisesRegex(ValueError, "settlement"):
                read(raw, trace, end_of_trace, ordinary)
        for field, value in ((2, STARTUP_DECISION_DOMAIN_QUOTA), (3, 3999),
                             (4, 0x10303), (4, 0x100010403)):
            changed, witness = bytearray(trace), bytearray(raw)
            struct.pack_into("<Q", changed, offset + 2 * SIGNED_ROW.size + field * 8, value)
            if field == 2:
                struct.pack_into("<Q", witness, 2 * 40 + 2 * 8, value)
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                read(witness, changed, 3, 0)

    def test_private_policy_path_readback_keeps_both_physical_intervals(self):
        raw = struct.pack("<10Q", 62_500_000, 0x3c0, 100, 110, 120, 130, 140, 140, 140, 150)
        read = verify_v0301_d01_startup.read_policy_path_init
        self.assertIsNone(read(bytes(len(raw))))
        self.assertEqual(read(raw), dict(frequency_hz=62_500_000, entry_daif=0x3c0,
                                         success_ticks=[100, 110, 120, 130], busy_ticks=[140, 140, 140, 150]))
        for offset, value in ((0, 0), (8, 1), (24, 99), (40, 141), (56, 142), (72, 139)):
            changed = bytearray(raw)
            struct.pack_into("<Q", changed, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                read(changed)
        with self.assertRaisesRegex(ValueError, "extent"):
            read(raw[:-8])

    def test_receipt_checks_frozen_identity_and_completion_time(self):
        genuine = report(9, 1)
        raw, receipt = decode_applied(b"prefix" + genuine, 2, 1, 9, 1)
        self.assertEqual(raw, genuine)
        self.assertEqual(receipt["completed_ns"], 9 * WINDOW_NS + 1)
        for offset in (0, 8, 16, 28, 32, 40, 48, 56, 64, 68, 80, 96):
            bad = bytearray(genuine)
            bad[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                decode_applied(bytes(bad), 2, 1, 9, 1)
        bad = bytearray(genuine)
        struct.pack_into("<Q", bad, 72, 9 * WINDOW_NS - 1)
        with self.assertRaisesRegex(ValueError, "predates"):
            decode_applied(bytes(bad), 2, 1, 9, 1)
        for ambiguous in (genuine[:-1], genuine * 2):
            with self.assertRaises(ValueError):
                decode_applied(ambiguous, 2, 1, 9, 1)

    def test_readback_requires_both_probes_real_receipts_and_an_open_lock(self):
        lines = ["V020_SIGNED_CONTROL_READY a=2 b=1 c=8", "V020_SIGNED_BUSINESS_READY a=2 b=14 c=0",
                 "V020_SIGNED_BUSINESS_PROGRESS a=3 b=1 c=2"]
        probes = {role: [DECISION_MAGIC | role, 0, 2, 2, 4, 0, 10, 0, 9, 10] for role in (2, 8)}
        lock = {"status": "WITHIN_LOCAL_LIMITS", "admission_closed": False,
                "samples": [{"operation": "replace"}, {"operation": "copy"}]}
        trace = {"decision_violations": [], "decision_turns": {role: [{"returns": 1, "actual_ns": 20, "quota_ns": 30}]
                                    for role in (2, 8)}}
        control = report(9, 1) + report(10, 2)
        result = verify_positive(lines, probes, control, lock, trace, 2)
        self.assertEqual([receipt[1]["plan_seq"] for receipt in result], [9, 10])
        single = {role: [DECISION_MAGIC | role, 31, 2, 0, 0, 0, 9, 0] for role in (2, 8)}
        single[8][1:5] = [63, 2, 1, 4]
        self.assertEqual(verify_positive(lines, single, control, lock, trace, 1)[0][1]["plan_seq"], 9)
        with self.assertRaisesRegex(ValueError, "ordered plan keys"):
            verify_positive(lines, single, control, lock, trace, 2)
        single[8][4] = 3
        with self.assertRaisesRegex(ValueError, "ordered plan keys"):
            verify_positive(lines, single, control, lock, trace, 1)
        with self.assertRaisesRegex(ValueError, "protected APPLIED"):
            verify_positive(lines, probes, report(9, 1), lock, trace, 2)
        with self.assertRaisesRegex(ValueError, "fenced"):
            verify_positive(lines + ["V020_SIGNED_D01_LOCK_CLOSED a=1 b=2 c=3"], probes, control, lock, trace, 2)
        with self.assertRaisesRegex(ValueError, "policy lock"):
            verify_positive(lines, probes, control, dict(lock, admission_closed=True), trace, 2)
        trace["decision_turns"][8][0]["quota_ns"] = NATIVE_DECISION_TURN + 1
        with self.assertRaisesRegex(ValueError, "over-budget ordinary Decision work"):
            verify_positive(lines, probes, control, lock, trace, 2)
        trace["decision_turns"][8][0]["quota_ns"] = 30
        probes[2][9] = 11
        with self.assertRaisesRegex(ValueError, "same ordered plan keys"):
            verify_positive(lines, probes, control, lock, trace, 2)

    def test_closed_run_retains_a_verified_terminal_even_if_later_replay_could_not_run(self):
        lines = ["V020_SIGNED_CONTROL_READY a=2 b=1 c=8", "V020_SIGNED_D01_LOCK_CLOSED a=1 b=2 c=3"]
        probes = {role: [DECISION_MAGIC | role, 3, 2, 0, 0, 0, 9, 0, 0, 0, 0, 0] for role in (2, 8)}
        probes[8][3:5] = [1, 4]
        receipts = read_verified_prefix(lines, probes, report(9, 1))
        self.assertEqual([receipt[1]["plan_seq"] for receipt in receipts], [9])
        self.assertEqual(read_verified_prefix(lines, probes, b""), [])
        probes[2][6] = 10
        self.assertEqual(read_verified_prefix(lines, probes, report(9, 1)), [])

    def test_historical_receipts_preserve_only_strictly_ordered_prefix(self):
        lines = ["V020_SIGNED_CONTROL_READY a=2 b=1 c=8"]
        def timed(plan, version, clock):
            raw = bytearray(report(plan, version))
            struct.pack_into("<Q", raw, 72, clock)
            return bytes(raw)
        t = 11 * WINDOW_NS
        for phase4 in (False, True):
            probes = {role: [DECISION_MAGIC | role, 0, 2, 2, 4, 0, 10, 0, 9,
                             0 if phase4 else 10, 0, 0] for role in (2, 8)}
            for second in (t - 1, t, t + 1):
                with self.subTest(phase4=phase4, second=second):
                    receipts = read_verified_prefix(lines, probes,
                                                    timed(9, 1, t) + timed(10, 2, second))
                    self.assertEqual([r[1]["plan_seq"] for r in receipts],
                                     [9, 10] if second > t else [9])

    def test_partial_receipt_cannot_bridge_contradictory_history(self):
        lines = ["V020_SIGNED_CONTROL_READY a=2 b=1 c=8"]

        def read(decided, published, current, control, phase=4, version=2):
            probes = {
                2: [DECISION_MAGIC | 2, 3, 2, 0, 0, 0, current, 0, *decided],
                8: [DECISION_MAGIC | 8, 3, 2, version, phase, 0, current, 0, *published],
            }
            return [r[1]["plan_seq"] for r in read_verified_prefix(lines, probes, control)]

        first = report(9, 1)
        later = report(12, 2)
        for name, a, b in (
            ("two conflicting nonzero keys", [9, 10, 0, 0], [9, 11, 0, 0]),
            ("agreed history lacks matching receipt", [9, 10, 0, 0], [9, 10, 0, 0]),
            ("historical key regresses", [9, 8, 0, 0], [9, 8, 0, 0]),
            ("publisher key contradicts latest query", [9, 0, 0, 0], [9, 11, 0, 0]),
            ("controller key contradicts latest query", [9, 10, 0, 0], [9, 0, 0, 0]),
            ("nonempty slot after missing history", [9, 0, 13, 0], [9, 0, 0, 0]),
        ):
            with self.subTest(case=name):
                self.assertEqual(read(a, b, 12, first + later), [9])
        for a, b in (([9, 12, 0, 0], [9, 0, 0, 0]),
                     ([9, 0, 0, 0], [9, 12, 0, 0]),
                     ([9, 0, 0, 0], [9, 0, 0, 0])):
            with self.subTest(decided=a, published=b):
                self.assertEqual(read(a, b, 12, first + later), [9, 12])
        self.assertEqual(read([9, 12, 0, 0], [9, 0, 0, 0], 12, first + later, phase=3), [9])
        self.assertEqual(read([9, 12, 0, 0], [9, 0, 0, 0], 12, first), [9])

    def test_cpu0_scheduler_rows_preserve_decision_totals_and_require_exact_owner(self):
        def replay(version, scope, tid, *, sealed=True, generation=2, cost=45):
            raw = bytearray(SIGNED_EARLY_TRACE_BYTES)
            magic = verify_v0301_d01_startup.SIGNED_MAGIC if sealed else 0
            SIGNED_HEADER.pack_into(raw, 0, magic, version, 3 if sealed else 0, 2000, 100,
                                    1990, 2, *([0] * 13))
            start = SIGNED_HEADER.size + SIGNED_FRAME_SPAN.size
            decision = (1 << 32) | (1 << 16) | (3 << 8) | 3
            SIGNED_ROW.pack_into(raw, start, 3000, 145, NATIVE_DECISION_TURN, 5000, decision, 2990, 2, 1)
            SIGNED_ROW.pack_into(raw, start + SIGNED_ROW.size, 4000, 190, cost, 0, scope, 3990, tid, generation)
            SIGNED_ROW.pack_into(raw, start + 2 * SIGNED_ROW.size, 5000, 205, 0, 0, 0, 4990, 0, 0)
            return budget_prefix(raw, {2: 1})

        for version, scope, tid in [(5, 0x80, 0x104), (7, 0x80, 0x101), (7, 0x81, 0x104)]:
            for sealed in (True, False):
                result = replay(version, scope, tid, sealed=sealed)
                self.assertEqual(result["complete_rows"], 3)
                self.assertEqual(result["decision_violations"], [])
                self.assertEqual(result["decision_turns"][2][0]["actual_ns"], 45)
        for args in [(3, 0x80, 0x104), (5, 0x81, 0x104), (5, 0x80, 0x101),
                     (7, 0x81, 0x103), (7, 0x80, 0x100), (7, 0x181, 0x104)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                replay(*args)
        for kwargs in [dict(cost=46), dict(cost=0), dict(generation=1)]:
            with self.assertRaises(ValueError):
                replay(7, 0x81, 0x104, **kwargs)

    def test_partial_budget_row_is_excluded_and_later_rows_cannot_be_skipped(self):
        trace = bytearray(SIGNED_EARLY_TRACE_BYTES)
        SIGNED_HEADER.pack_into(trace, 0, 0, 0, 0, 2000, 100, 1990, *([0] * 14))
        start = SIGNED_HEADER.size + SIGNED_FRAME_SPAN.size
        account = (1 << 32) | (1 << 16) | (3 << 8) | 3
        SIGNED_ROW.pack_into(trace, start, 3000, 145, NATIVE_DECISION_TURN, 5000, account, 2990, 2, 1)
        SIGNED_ROW.pack_into(trace, start + SIGNED_ROW.size, 4000, 205, 0, 0, 0, 0, 0, 0)
        prefix = budget_prefix(trace, {2: 1})
        self.assertEqual(prefix["complete_rows"], 1)
        self.assertEqual(prefix["decision_turns"][2][0]["actual_ns"], 45)
        self.assertEqual(budget_prefix(trace, {2: 1}, 2001)["decision_turns"][2], [])
        SIGNED_ROW.pack_into(trace, start + 2 * SIGNED_ROW.size, 5000, 230, 0, 0, 0, 4990, 0, 0)
        with self.assertRaisesRegex(ValueError, "hole"):
            budget_prefix(trace, {2: 1})

    def test_negative_probe_does_not_accept_a_business_publication(self):
        degraded = ["V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status",
                    "V020_RESIDENT_STATUS a=15 b=0 c=102"]
        silent = ["V020_SIGNED_CONTROL_UNREADY a=2 b=0 c=0",
                  "V020_SIGNED_RESIDENT_FAULT a=6 b=0 c=0"] + degraded
        verify_negative(silent, "silent")
        verify_negative(["V020_SIGNED_RESIDENT_FAULT a=4 b=0 c=0"] + degraded, "incomplete")
        with self.assertRaisesRegex(ValueError, "opened"):
            verify_negative(silent + ["V020_SIGNED_BUSINESS_READY a=2 b=14 c=0"], "silent")
        with self.assertRaisesRegex(ValueError, "silent-authorizer"):
            verify_negative(silent + ["V020_SIGNED_RESIDENT_OVERRUN a=2 b=600000 c=500000"], "silent")
        for index, alternative in ((2, "V020_STARTUP state=SECURE_DEGRADED reason=catalog_budget command=status"),
                                   (3, "V020_RESIDENT_STATUS a=15 b=2 c=102")):
            wrong = silent.copy()
            wrong[index] = alternative
            with self.subTest(alternative=alternative), self.assertRaisesRegex(ValueError, "degraded status"):
                verify_negative(wrong, "silent")

    def test_negative_startup_rejects_all_post_open_publications(self):
        unready = "V020_SIGNED_CONTROL_UNREADY a=2 b=0 c=0"
        fault = "V020_SIGNED_RESIDENT_FAULT a=6 b=0 c=0"
        incomplete = "V020_SIGNED_RESIDENT_FAULT a=4 b=0 c=0"
        banner = "V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status"
        status = "V020_RESIDENT_STATUS a=15 b=0 c=102"
        publications = (
            "V020_SIGNED_RESIDENT_BOOT a=2 b=8 c=0",
            "V020_SIGNED_RESIDENT_ROLE a=0 b=6 c=2",
            "V020_SIGNED_RESIDENT_PROGRESS a=1 b=255 c=255",
            "V020_SIGNED_NET_READY a=2 b=1 c=443",
        )
        for mode, base in (("silent", [unready, fault, banner, status]),
                           ("incomplete", [incomplete, banner, status])):
            verify_negative(base, mode)
            for publication in publications:
                for index in (0, len(base)):
                    with self.subTest(mode=mode, publication=publication, index=index):
                        with self.assertRaisesRegex(ValueError, "opened"):
                            verify_negative(base[:index] + [publication] + base[index:], mode)
            # A malformed record with the exact publication label is also contradictory.
            for publication in publications:
                with self.subTest(mode=mode, malformed=publication):
                    with self.assertRaises(ValueError):
                        verify_negative(base + [publication.split()[0]], mode)
            # A differently named diagnostic is not a successful-open witness.
            verify_negative(base + ["V020_SIGNED_RESIDENT_BOOT_DIAGNOSTIC a=0 b=0 c=0"], mode)

    def test_negative_startup_requires_ordered_unique_causal_witness(self):
        unready = "V020_SIGNED_CONTROL_UNREADY a=2 b=0 c=0"
        fault = "V020_SIGNED_RESIDENT_FAULT a=6 b=0 c=0"
        incomplete = "V020_SIGNED_RESIDENT_FAULT a=4 b=0 c=0"
        banner = "V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status"
        status = "V020_RESIDENT_STATUS a=15 b=0 c=102"
        silent = [unready, fault, banner, status]
        verify_negative(silent + [status], "silent")
        verify_negative([incomplete, banner, status], "incomplete")
        for name, mode, lines in (
            ("early status", "silent", [status, unready, fault, banner]),
            ("late fault", "silent", [unready, banner, fault, status]),
            ("late readiness refusal", "silent", [fault, unready, banner, status]),
            ("contradictory startup", "silent", [banner.replace("signed_roles_fenced", "catalog_budget")] + silent),
            ("duplicate startup", "silent", silent + [banner]),
            ("other terminal", "silent", ["V020_SIGNED_RESIDENT_EXIT a=6 b=1 c=0"] + silent),
            ("lock closure", "silent", ["V020_SIGNED_D01_LOCK_CLOSED a=1 b=2 c=3"] + silent),
            ("incomplete late fault", "incomplete", [banner, incomplete, status]),
            ("incomplete other terminal", "incomplete",
             ["V020_SIGNED_RESIDENT_DEADLINE a=1 b=2 c=3", incomplete, banner, status]),
        ):
            with self.subTest(case=name), self.assertRaises(ValueError):
                verify_negative(lines, mode)

    def test_lifetime_budget_binds_latest_report_and_rejects_invalid_totals(self):
        raw = struct.pack("<14Q", 12, 15, 330000, 360000, 400000, 0, 1000,
                          11, 22, 300000, 350000, 400000, 0, 1200)
        totals = read_decision_totals(raw)
        verify_decision_totals(totals, 1200)
        with self.assertRaisesRegex(ValueError, "predate"):
            verify_decision_totals(totals, 1201)
        with self.assertRaisesRegex(ValueError, "before open"):
            verify_decision_totals(totals, None)
        verify_decision_totals(read_decision_totals(bytes(112)), None)
        with self.assertRaisesRegex(ValueError, "extent"):
            read_decision_totals(raw[:-1])
        for field, value in (("actual_max_ns", 0), ("grant_at_max_ns", 1),
                             ("largest_grant_ns", 400001), ("overruns", 1), ("returns", 45)):
            modified = dict(totals)
            modified[8] = {**totals[8], field: value}
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "lifetime totals"):
                verify_decision_totals(modified, 1200)

    def test_lifetime_totals_reconcile_complete_and_partial_prefix(self):
        trace = {"decision_turns": {
            2: [dict(actual_ns=20, quota_ns=40, finished_ns=2000, returns=1),
                dict(actual_ns=30, quota_ns=60, finished_ns=4000, returns=2)],
            8: [dict(actual_ns=20, quota_ns=50, finished_ns=3000, returns=2),
                dict(actual_ns=30, quota_ns=70, finished_ns=5000, returns=1)]}}
        totals = read_decision_totals(struct.pack("<14Q", 2, 3, 30, 60, 60, 0, 4000,
                                                  2, 3, 30, 70, 70, 0, 5000))
        verify_decision_totals(totals, 5000, trace)
        def changed(**fields):
            return {**totals, 2: {**totals[2], **fields}}
        for fields in (dict(returns=4), dict(actual_max_ns=31), dict(grant_at_max_ns=40),
                       dict(largest_grant_ns=61), dict(last_finished_ns=4001),
                       dict(turns=3, returns=8, last_finished_ns=4500),
                       dict(turns=3, grant_at_max_ns=55, last_finished_ns=4500),
                       dict(turns=3, last_finished_ns=4000)):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                verify_decision_totals(changed(**fields), 5000, trace)
        # A finite prefix may have subsequent real turns, but ties do not
        # overwrite the first grant at the observed maximum.
        verify_decision_totals(changed(turns=3, returns=7, largest_grant_ns=80,
                                       last_finished_ns=6000), 5000, trace)
        verify_decision_totals(changed(turns=3, returns=3, actual_max_ns=50,
                                       grant_at_max_ns=80, largest_grant_ns=80,
                                       last_finished_ns=6000), 5000, trace)

    def test_partial_totals_cannot_invent_peak_or_precede_global_prefix(self):
        trace = {"decision_turns": {
            2: [dict(actual_ns=20, quota_ns=40, finished_ns=2000, returns=1),
                dict(actual_ns=30, quota_ns=60, finished_ns=4000, returns=2)],
            8: [dict(actual_ns=20, quota_ns=50, finished_ns=3000, returns=2),
                dict(actual_ns=30, quota_ns=70, finished_ns=5000, returns=1)]}}
        def totals(role2):
            return read_decision_totals(struct.pack("<14Q", *role2, 2, 3, 30, 70, 70, 0, 5000))
        for row in ((3, 3, 50, 80, 90, 0, 6000), (3, 3, 30, 60, 60, 0, 4500)):
            with self.subTest(row=row), self.assertRaises(ValueError):
                verify_decision_totals(totals(row), 5000, trace)
        verify_decision_totals(totals((3, 3, 50, 80, 80, 0, 6000)), 5000, trace)
        verify_decision_totals(totals((3, 3, 30, 60, 90, 0, 6000)), 5000, trace)
        with self.assertRaises(ValueError):
            verify_decision_totals(totals((3, 3, 50, 80, 80, 0, 6000)), 5000,
                                   {**trace, "prefix_finished_ns": 6500})

    def test_lifetime_budget_cannot_understate_complete_ordinary_prefix(self):
        totals = read_decision_totals(struct.pack("<14Q", 13, 15, 330000, 360000, 400000, 0, 1550,
                                                  11, 22, 300000, 400000, 400000, 0, 1600))
        trace = {"decision_turns": {
            2: [dict(actual_ns=200000, quota_ns=400000, finished_ns=i+1, returns=1) for i in range(12)],
            8: [dict(actual_ns=300000, quota_ns=400000, finished_ns=1500, returns=4)]}}
        verify_decision_totals(totals, 1200, trace)
        for role, field, value in ((2, "turns", 11), (2, "returns", 11),
                                   (8, "actual_max_ns", 299999), (8, "largest_grant_ns", 399999),
                                   (8, "last_finished_ns", 1499), (2, "last_finished_ns", 11)):
            modified = dict(totals)
            modified[role] = {**totals[role], field: value}
            with self.subTest(role=role, field=field), self.assertRaises(ValueError):
                verify_decision_totals(modified, 1200, trace)


class NegativeStartupLabelTests(unittest.TestCase):
    def test_reject_bare_or_noncanonical_failure_witnesses(self):
        banner = "V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status"
        status = "V020_RESIDENT_STATUS a=15 b=0 c=102"
        silent = ["V020_SIGNED_CONTROL_UNREADY a=2 b=0 c=0",
                  "V020_SIGNED_RESIDENT_FAULT a=6 b=0 c=0", banner, status]
        incomplete = ["V020_SIGNED_RESIDENT_FAULT a=4 b=0 c=0", banner, status]
        for mode, base in (("silent", silent), ("incomplete", incomplete)):
            verify_negative(base, mode)
            for label in ("V020_STARTUP", "V020_RESIDENT_STATUS", "V020_SIGNED_CONTROL_UNREADY",
                          "V020_SIGNED_RESIDENT_FAULT", "V020_SIGNED_RESIDENT_OVERRUN",
                          "V020_SIGNED_ROLE_ISOLATED", "V020_SIGNED_RESIDENT_DEADLINE",
                          "V020_SIGNED_RESIDENT_COORD_OVERRUN", "V020_SIGNED_RESIDENT_EXIT",
                          "V020_SIGNED_RESIDENT_ROLE_FAULT", "V020_SIGNED_RECOVERY_REPORT_LOSS",
                          "V020_SIGNED_D01_LOCK_CLOSED"):
                for invalid in (label, label + "\ta=1 b=0 c=0", " " + label + " a=1 b=0 c=0"):
                    with self.subTest(mode=mode, invalid=invalid), self.assertRaises(ValueError):
                        verify_negative(base + [invalid], mode)
            verify_negative(base + ["V020_SIGNED_RESIDENT_FAULT_DIAGNOSTIC a=1 b=0 c=0"], mode)


if __name__ == "__main__":
    unittest.main()
