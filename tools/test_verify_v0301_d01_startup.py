from hashlib import sha256
from pathlib import Path
import shutil
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import verify_v0301_d01_startup
import verify_v020_role_recovery as recovery
from package_v020_role_services import ROLES, ROSTER_LABEL
from package_v0301_group_grants import prepare as prepare_group_grants
from test_v020_signed_scratch_vector import FIXTURE, sign_scratch_fixture
from transport import FrameDecoder
from verify_v0301_d01_startup import (DECISION_MAGIC, NATIVE_DECISION_TURN,
                                      SIGNED_EARLY_TRACE_BYTES, SIGNED_FRAME_SPAN,
                                      SIGNED_HEADER, SIGNED_ROW, WINDOW_NS, budget_prefix,
                                      decode_applied, group_grant_inputs, group_startup_evidence,
                                      read_decision_totals, read_verified_prefix,
                                      verify_decision_totals, verify_negative, verify_positive)
from verify_v0301_multi_lock import (MULTI_LOCK_CLOCK, MULTI_LOCK_CLOSED, RECORDS, REFUSAL_ROW, ROW, UART_HEADER,
                                     decode_multi_lock, stopped_uart_tail, verify_stopped_readback)


class GroupGrantPackagingTests(unittest.TestCase):
    def setUp(self):
        pairs = b"".join(struct.pack("<H", role) + bytes([role]) * 32 + bytes([role + 16]) * 32
                         for role in ROLES)
        self.roster = ROSTER_LABEL + sha256(FIXTURE.read_bytes()).digest() + pairs
        self.scope = (1, 0x100, 1, 0xfee0, 1)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required for independent group signing")
    def test_group_wire_and_detached_signature_match_rust_decoder_vector(self):
        wire, message = prepare_group_grants(self.roster, [self.scope], 1, 9)
        self.assertEqual(wire.hex(), "4359584752503031010001000000000009000000000000000100010002000800"
                         "000100000000000001000000000000000100000000000000e0fe0000000000000101000000000000")
        self.assertEqual(sha256(message).hexdigest(), "9c5ef6472e138e9cd1f7cf113e1fd00b0fd4893aee722cae6fd8d1ae9b6c827c")
        with TemporaryDirectory() as directory:
            self.assertEqual(sign_scratch_fixture(Path(directory), message).hex(),
                             "937438d60a19ee9fcfde6f8975018ca61c5b06e8d2c6bc1fb45afef8f62cd642e1"
                             "47fba4b9bd984edcd0b5a34d0b772748b53dd99ac118ae50bde66f35df2f08")

    def test_canonical_sort_and_kernel_bounds(self):
        upper = (15, 0xffff_ffff_ffff_ffff, 1, 2, 15)
        wire, _ = prepare_group_grants(self.roster, [upper, self.scope], 2, 9)
        self.assertEqual(wire, prepare_group_grants(self.roster, [self.scope, upper], 2, 9)[0])
        wrong_role = bytearray(self.roster)
        wrong_role[len(ROSTER_LABEL) + 32] ^= 1
        lower = self.scope
        for roster, scopes, actions, boot in (
            (self.roster + b"\0", [lower], 1, 9), (wrong_role, [lower], 1, 9),
            (self.roster, [], 1, 9), (self.roster, [lower] * 17, 1, 9),
            (self.roster, [lower], 2, 9), (self.roster, [lower], 0, 9),
            (self.roster, [lower], 1, 0), (self.roster, [lower], 1, (1 << 64) - 1),
            (self.roster, [lower, (*lower[:2], 2, *lower[3:])], 2, 9),
            (self.roster, [(16, *lower[1:])], 1, 9), (self.roster, [(1, 0, *lower[2:])], 1, 9),
            (self.roster, [(*lower[:2], 0, *lower[3:])], 1, 9),
            (self.roster, [(*lower[:3], 0, 1)], 1, 9), (self.roster, [(*lower[:4], 16)], 1, 9),
        ):
            with self.subTest(scopes=scopes, actions=actions, boot=boot), self.assertRaises(ValueError):
                prepare_group_grants(roster, scopes, actions, boot)

    def test_observer_binds_wire_and_signature_to_elf(self):
        wire, _ = prepare_group_grants(self.roster, [self.scope], 1, 9)
        signature = bytes(range(64))
        with TemporaryDirectory() as directory:
            catalog = Path(directory)
            self.assertIsNone(group_grant_inputs(wire + signature, catalog))
            (catalog / "group-grants.bin").write_bytes(wire)
            with self.assertRaisesRegex(ValueError, "must be paired"):
                group_grant_inputs(wire, catalog)
            (catalog / "group-grants.sig").write_bytes(signature)
            self.assertEqual(group_grant_inputs(wire + signature, catalog)["group-grants.bin"],
                             sha256(wire).hexdigest())
            for image in (wire, wire + wire + signature):
                with self.subTest(size=len(image)), self.assertRaisesRegex(ValueError, "exact linked group input"):
                    group_grant_inputs(image, catalog)


class MultiLockReadbackTests(unittest.TestCase):
    def bank(self, header, rows, failure=(0,) * 8):
        return b"".join(map(lambda row: ROW.pack(*row), (header, failure, *rows))) + bytes(
            (RECORDS - len(rows)) * ROW.size)

    def test_opt_in_has_distinct_d01_and_multi_lock_latches(self):
        d01 = "_ZN12cyxia_kernel3smp10production14signed_control6native11policy_lock17ADMISSIONS_CLOSED17h1E"
        group = "_ZN12cyxia_kernel3smp10production14signed_control6native19multi_lock_interval17ADMISSIONS_CLOSED17h2E"
        sym = {"V020_SIGNED_POLICY_LOCK": {"pa": 4096, "size": 2176}, d01: {"pa": 8192, "size": 1}}
        nm = f"{group} b c000 1\n{d01} b 2000 1\n"
        with patch.object(recovery, "toolchain_bin", return_value=Path(".")), \
                patch.object(recovery.subprocess, "check_output", return_value=nm), \
                patch.object(recovery, "symbol", side_effect=lambda image, name: sym[name]), \
                patch.object(recovery, "dump", side_effect=[bytes(2176), b"\0"]) as dump:
            self.assertEqual(recovery.read_policy_lock("elf", b"", None, Path("."))["status"], "NOT_RUN")
        self.assertEqual(dump.call_args.args[2:], (8192, 1))

    def test_empty_or_already_masked_is_not_top_level_interval_evidence(self):
        empty = self.bank((0,) * 8, [])
        self.assertEqual(decode_multi_lock(empty, b"\0", [])["status"], "NOT_RUN")
        self.assertEqual(decode_multi_lock(empty, b"\1", [MULTI_LOCK_CLOCK + " a=0 b=0 c=0"])["status"],
                         "CLOCK_UNMEASURED")
        sample = (0x3c0, 1, 8, 62_500_000, 100, 150, 180, 220)
        raw = self.bank((1, 0, 1, 0, 0, 496, 1472, 1936), [sample])
        status = decode_multi_lock(raw, b"\0", [])
        self.assertEqual((status["status"], status["formal_status"], status["max_acquired_lock_count"]),
                         ("ENTERED_WITH_IRQ_MASKED", "NOT_RUN", 8))
        busy = (0x340, 0, 8, 62_500_000, 100, 100, 100, 180)
        raw = self.bank((1, 1, 0, 0, 0, 0, 1296, 1296), [busy])
        self.assertEqual(decode_multi_lock(raw, b"\0", [])["status"], "ONLY_NON_ACQUIRED_ATTEMPTS")

    def test_single_interval_includes_release_overhead_and_sticky_failure(self):
        # Pure parser vectors. Add one tick of total and two ticks of overhead
        # to acquired samples just as the native meter does.
        first = (0x340, 1, 8, 62_500_000, 100, 150, 180, 220)
        failure = (0x340, 0, 8, 62_500_000, 300, 300, 300, 613)
        header = (2, 1, 0, 0, 1, 496, 5024, 5024)
        rows = [first, failure]
        marker = MULTI_LOCK_CLOSED + " a=8 b=313 c=62500000"
        raw = self.bank(header, rows, failure)
        decoded = decode_multi_lock(raw, b"\1", [marker])
        self.assertEqual(decoded["status"], "LIMIT_EXCEEDED")
        self.assertEqual(decoded["samples"][1]["timing_ns"], (0, 5024, 5024))
        for bad, latch, markers in (
            (raw, b"\0", [marker]), (raw, b"\1", []),
            (self.bank(header, rows, first), b"\1", [marker]),
            (self.bank((3, *header[1:]), [*rows, first], failure), b"\1", [marker]),
            (raw[:-1], b"\1", [marker]),
        ):
            with self.subTest(extent=len(bad), latch=latch, markers=markers), self.assertRaises(ValueError):
                decode_multi_lock(bad, latch, markers)

    def test_acquisition_refusal_binds_to_the_same_first_failed_interval(self):
        sample = (0x340, 0, 4, 62_500_000, 1000, 1000, 1000, 4500)
        raw = self.bank((1, 1, 0, 0, 1, 0, 56016, 56016), [sample], sample)
        marker = MULTI_LOCK_CLOSED + " a=4 b=3500 c=62500000"
        refusal = (2, 1, 1500, 1000, 4500)
        measured = decode_multi_lock(raw, b"\1", [marker], REFUSAL_ROW.pack(*refusal))
        self.assertEqual(measured["first_acquisition_refusal"]["reason"], "ACQUISITION_BUDGET_EXHAUSTED")
        clock = decode_multi_lock(raw, b"\1", [marker], REFUSAL_ROW.pack(3, 1, 999, 1000, 4500))
        self.assertEqual(clock["status"], "CLOCK_UNMEASURED")
        self.assertIsNone(clock["samples"][0]["timing_ns"])
        self.assertEqual(clock["total_max_ns"], 0)
        for invalid in ((0,) * 5, (2, 0, 1500, 1000, 4500), (2, 5, 1500, 1000, 4500),
                        (2, 1, 1312, 1000, 4500), (2, 1, 1500, 1000, 4501), (9, *refusal[1:])):
            with self.subTest(refusal=invalid), self.assertRaises(ValueError):
                decode_multi_lock(raw, b"\1", [marker], REFUSAL_ROW.pack(*invalid))

    def test_recovered_intermediate_clock_excludes_only_its_interval(self):
        first = (0x340, 1, 4, 62_500_000, 100, 110, 120, 130)
        stopped = (0x340, 0, 4, 62_500_000, 1000, 1000, 1000, 1150)
        header = (2, 1, 0, 1, 0, 176, 352, 496)
        raw = self.bank(header, [first, stopped], stopped)
        marker = MULTI_LOCK_CLOSED + " a=4 b=150 c=62500000"
        refusal = REFUSAL_ROW.pack(3, 1, 999, 1000, 1150)
        result = decode_multi_lock(raw, b"\1", [marker], refusal)
        self.assertEqual(result["status"], "CLOCK_UNMEASURED")
        self.assertEqual(result["invalid_clock"], 1)
        self.assertEqual(result["samples"][0]["timing_ns"], (176, 352, 496))
        self.assertIsNone(result["samples"][1]["timing_ns"])
        self.assertEqual(result["samples"][1]["counter_ticks"], [1000, 1000, 1000, 1150])
        self.assertEqual(result["total_max_ns"], 496)
        with self.assertRaises(ValueError):
            decode_multi_lock(raw, b"\1", [marker], REFUSAL_ROW.pack(0, 0, 0, 0, 0))

    def test_legacy_unbound_clock_keeps_last_refusal_ticks_unmeasured(self):
        stopped = (0x340, 0, 4, 62_500_000, 1000, 1000, 1000, 1150)
        raw = self.bank((1, 1, 0, 0, 0, 0, 2416, 2416), [stopped])
        marker = "V0301_SIGNED_MULTI_LOCK_CLOCK a=0 b=0 c=0"
        result = decode_multi_lock(raw, b"\1", [marker])
        self.assertEqual(result["status"], "CLOCK_UNMEASURED")
        self.assertIsNone(result["samples"][0]["timing_ns"])
        self.assertEqual(result["samples"][0]["counter_ticks"], [1000, 1000, 1000, 1150])
        self.assertEqual(result["total_max_ns"], 0)

    def test_offline_replay_requires_a_stopped_readback_of_the_linked_regions(self):
        def command(index, operation, arguments=None):
            return {"direction": "send", "message": {"execute": operation, "id": index,
                                                        "arguments": arguments or {}}}

        def reply(index, value):
            return {"direction": "receive", "message": {"return": value, "id": index}}

        regions = {"multi-lock.bin": {"pa": 1000, "size": 2176},
                   "multi-lock-latch.bin": {"pa": 3200, "size": 1}}
        stopped = [command(1, "stop"), reply(1, {}), command(2, "query-status"),
                   reply(2, {"status": "paused", "running": False})]
        ordinary = [command(3, "pmemsave", {"val": 1000, "size": 2176, "filename": "/raw/multi-lock.bin"}),
                    reply(3, {})]
        latch = [command(4, "pmemsave", {"val": 3200, "size": 1, "filename": "/raw/multi-lock-latch.bin"}),
                 reply(4, {})]
        verify_stopped_readback(stopped + ordinary + latch, regions)
        for events in (stopped[2:] + ordinary + latch, stopped + [command(5, "cont")] + ordinary + latch,
                       stopped + latch, stopped + ordinary + latch[:-1]):
            with self.subTest(events=events), self.assertRaises(ValueError):
                verify_stopped_readback(events, regions)

    def test_group_stage_summary_distinguishes_startup_from_lock_and_applied(self):
        lines = ["SMP_BOOT_OK a=4 b=15 c=0", "V020_SEC_D_BOOT_RECONCILE a=1 b=1 c=0",
                 "V020_SIGNED_CONTROL_UNREADY a=2 b=0 c=0"]
        lock = decode_multi_lock(self.bank((0,) * 8, []), b"\0", [])
        status = group_startup_evidence(lines, {8: []}, {"group-grants.bin": "hash"},
                                        [{}] * 3, lock, [])
        self.assertEqual(status["formal_status"], "NOT_RUN")
        self.assertEqual(status["stages"], dict(smp="PASSED", media_reconcile="RECONCILED",
                         group_grant_inputs="EXACT_LINKED_PAIR", group_grant_authentication="NO_DIRECT_WITNESS",
                         publisher_startup="SETTLED", controller="UNREADY", business="NOT_OBSERVED",
                         retained_applied_receipt="NOT_OBSERVED", multi_lock="NOT_RUN"))
        with self.assertRaisesRegex(ValueError, "same-boot control"):
            group_startup_evidence([*lines, "V020_SIGNED_BUSINESS_READY a=2 b=14 c=0"], {8: []},
                                   None, [], lock, [])

    def test_stopped_uart_can_cut_only_the_next_frame(self):
        decoder = FrameDecoder()
        decoder.frames = decoder.last = 19
        decoder.session = 3
        prefix = UART_HEADER.pack(b"CYX1", 1, 0, 4, 3, 20) + b"mes"
        for length in range(len(prefix) + 1):
            decoder.buffer = prefix[:length]
            self.assertEqual(stopped_uart_tail(decoder), length)
        for invalid in (b"CYB", prefix[:16] + b"\x15" + prefix[17:], prefix + b"s" + bytes(4)):
            decoder.buffer = invalid
            with self.assertRaisesRegex(ValueError, "invalid partial frame"):
                stopped_uart_tail(decoder)


def report(plan, version):
    return struct.pack("<3Q4H4QiIQ16sH", 2, 1, plan, 0, 1, 1, 0, 256, 2, 2,
                       version, 0, 2, plan * WINDOW_NS + 1, bytes(16), 2)


class D01VerifierTests(unittest.TestCase):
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
        unbound = budget_prefix(trace_for([first, second]), {}, 1000)
        self.assertEqual(unbound["decision_violations"], [])
        self.assertEqual([(r["actor"], r["generation"]) for r in unbound["decision_unbound_rows"]],
                         [(2, 1), (8, 1)])
        with self.assertRaisesRegex(ValueError, "unbound"):
            verify_positive(lines, probes, control, lock, unbound, 2)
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
        self.assertEqual(read(bytes(120), trace, 3, 0), [])
        self.assertEqual(len(read(phases[0] + bytes(80), trace, 3, 0)), 1)
        for invalid in (bytes(40) + b"".join(phases[1:]), b"".join(reversed(phases)), raw[:-1],
                        raw[:40] + phases[0] + phases[2]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                read(invalid, trace, 3, 0)
        for end_of_trace, ordinary in ((2, 0), (3, 2010)):
            with self.subTest(ordinary=ordinary), self.assertRaisesRegex(ValueError, "settlement"):
                read(raw, trace, end_of_trace, ordinary)
        for field, value in ((2, 500000), (3, 3999), (4, 0x10303), (4, 0x100010403)):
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


if __name__ == "__main__":
    unittest.main()
