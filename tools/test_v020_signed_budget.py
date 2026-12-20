"""Independent replay of the signed scratch CPU0 trace."""

from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from v0199_budget_trace import (
    ROLE_GRANTS, SIGNED_EARLY_TRACE_BYTES, SIGNED_FRAME_SPAN, SIGNED_HEADER, SIGNED_MAGIC,
    SIGNED_ROW, SIGNED_TRACE_BYTES, WINDOW, verify_signed_trace,
)

from verify_v020_signed_resident import capture_role_syscall_abi


class SignedBudgetTraceTests(unittest.TestCase):
    def setUp(self):
        roles = (6, 7, 2, 8, 9, 3, 10, 11)
        self.roles = [(i, actor, (1 << 40) + i) for i, actor in enumerate(roles)]
        self.origin, initial_tick = WINDOW + 32, 10_000
        self.rows = [(self.origin + 2_000, initial_tick + 1_000, 8_000_000,
                      self.origin + 50_000_000, 5, self.origin + 1_984, 0, 0)]
        lifetime = [0, 0, 0, 0, 1_000, 0]
        tick = self.rows[-1][1]
        for window in range(2, 10):
            wall = window * WINDOW + 32
            tick += 100
            lifetime[3] += 100
            self.rows.append((wall, tick, 0, 0, 0, wall - 16, 0, 0))
            for (i, actor, generation), (category, domain, quota) in zip(self.roles, ROLE_GRANTS):
                deadline = wall + 50_000_000
                wall += 1_000
                tick += 100
                lifetime[category] += 100
                scope = (category + 1) | ((i + 1) << 8) | (domain << 16) | (1 << 32)
                self.rows.append((wall, tick, quota, deadline, scope, wall - 16, actor, generation))
        end = 10 * WINDOW + 32
        tick += 100
        lifetime[3] += 100
        self.rows.append((end, tick, 0, 0, 0, end - 16, 0, 0))
        self.header = [SIGNED_MAGIC, 1, len(self.rows), self.origin, initial_tick,
                       self.origin - 16, 2, 0, 300, end, tick, tick - initial_tick,
                       1_100, 500, *lifetime]
        self.uart = [(tick - initial_tick, tick - initial_tick, 500)]

    def evidence(self, size=SIGNED_TRACE_BYTES, frame_span=None):
        raw = bytearray(size)
        SIGNED_HEADER.pack_into(raw, 0, *self.header)
        offset = SIGNED_HEADER.size
        if frame_span is not None:
            SIGNED_FRAME_SPAN.pack_into(raw, offset, *frame_span)
            offset += SIGNED_FRAME_SPAN.size
        for index, row in enumerate(self.rows):
            SIGNED_ROW.pack_into(raw, offset + index * SIGNED_ROW.size, *row)
        return raw

    def replay(self, epoch=2):
        return verify_signed_trace(self.evidence(), epoch, self.roles, (300, 1_000), self.uart)

    def test_role_abi_readback_accepts_archived_elf_without_the_symbol(self):
        missing = ValueError("missing symbol V020_SIGNED_ROLE_SYSCALL_ABI")
        with patch("verify_v020_signed_resident.symbol", side_effect=missing):
            self.assertEqual(capture_role_syscall_abi(None, None, b""), {})
        with patch("verify_v020_signed_resident.symbol", return_value={"pa": 0x4000, "size": 14}):
            with self.assertRaisesRegex(ValueError, "invalid linked role syscall ABI table"):
                capture_role_syscall_abi(None, None, b"")

    def test_role_abi_readback_requires_the_expected_retirement(self):
        class StoppedGuest:
            def execute(self, command, args):
                if command == "pmemsave":
                    Path(args["filename"]).write_bytes(struct.pack("<8H", 0, *([3] * 7)))

        with (tempfile.TemporaryDirectory() as output,
              patch("verify_v020_signed_resident.symbol", return_value={"pa": 0x4000, "size": 16})):
            guest = StoppedGuest()
            result = capture_role_syscall_abi(guest, Path(output), b"", retired_index=0)
            self.assertEqual(result["role_syscall_abi"][6], 0)
            with self.assertRaisesRegex(ValueError, "live and retired roles"):
                capture_role_syscall_abi(guest, Path(output), b"", retired_index=1)

    def test_replays_eight_complete_windows_and_all_returned_role_turns(self):
        proof = self.replay()
        self.assertEqual(proof["budget_role_returns"], [8] * 8)
        self.assertEqual(proof["budget_complete_eight_role_windows"], list(range(2, 10)))
        self.assertEqual(proof["budget_max_window_upper_ns"], 1_100)
        self.assertEqual(proof["budget_kernel_coordination_max_upper_ns"], 200)
        self.assertEqual(proof["budget_crossing_gaps"], 9)

    def test_binds_boot_generation_and_successful_user_returns(self):
        with self.assertRaisesRegex(ValueError, "BootEpoch"):
            self.replay(epoch=1)
        original = self.rows[2]
        self.rows[2] = (*original[:-1], original[-1] & 0xffffffff)
        with self.assertRaisesRegex(ValueError, "signed role identity"):
            self.replay()
        scope = original[4] & 0xffffffff
        self.rows[2] = (*original[:4], scope, *original[5:])
        with self.assertRaisesRegex(ValueError, "eight roles"):
            self.replay()

    def test_same_window_bootstrap_debit_prevents_fresh_recovery_credit(self):
        self.header[7] = 1
        with self.assertRaisesRegex(ValueError, "class or total window limit"):
            self.replay()

    def early_boot(self, dense=False, media_debits=(300,)):
        initial_tick = self.header[4]
        prefix = []
        wall = self.origin
        tick = initial_tick
        debits = ((100, 400, 200) if dense else (100, 200)) + media_debits
        for step, used in enumerate(debits):
            if step:
                wall = (step + 1) * WINDOW + 32
                tick += 10
                prefix.append((wall, tick, 0, 0, 0, wall - 16, 0, 0))
            tick += used
            prefix.append((wall + 1_000, tick, 8_000_000, wall + 50_000_000, 5,
                           wall + 984, 0, 0))
        shift_wall = len(debits) * WINDOW
        wall = self.origin + shift_wall
        tick += 10
        prefix.append((wall, tick, 0, 0, 0, wall - 16, 0, 0))
        shift = tick - initial_tick
        self.rows = prefix + [(end + shift_wall, end_tick + shift, quota,
                               deadline + shift_wall if deadline else 0,
                               scope, lower + shift_wall, actor, generation)
                              for end, end_tick, quota, deadline, scope, lower, actor,
                              generation in self.rows]
        self.header[1:3] = (3 if dense else 2, len(self.rows))
        self.header[7:9] = (len(prefix) - 1 - 2 * len(media_debits), len(prefix) - 1)
        self.header[9] += shift_wall
        self.header[10] += shift
        self.header[11] += shift
        self.header[12] += 10
        self.header[17] += 10 * len(debits)
        self.header[18] += sum(debits)
        self.uart = [(self.header[11], self.header[11], 500)]

    def test_replays_boot_and_media_before_the_existing_role_windows(self):
        self.early_boot()
        raw = self.evidence(SIGNED_EARLY_TRACE_BYTES)
        result = verify_signed_trace(raw, 2, self.roles, (100, 200, 1_000), self.uart,
                                     media_budget=(1, 300, 8_000_000))
        self.assertEqual(result["early_boot_recovery_cpu_ns"], 100)
        self.assertEqual(result["boot_media_recovery_cpu_ns"], 300)
        self.assertEqual(result["budget_complete_eight_role_windows"], list(range(5, 13)))

    def business_trace(self, version, handoffs):
        dense = version in (5, 7)
        self.early_boot(dense=dense)
        # Split startup roster, entropy, and one debit per business root.
        # v4/5 captured three prepayments; v6/7 require all four.
        steps = 13 if version in (6, 7) else 12
        start = self.header[8] + 2
        wall, tick = self.rows[start - 1][:2]
        extra = []
        for n in range(1, steps + 1):
            begin = (wall // WINDOW + n) * WINDOW + 32
            extra.extend([(begin, tick + n - 1, 0, 0, 0, begin - 16, 0, 0),
                          (begin + 100, tick + n, 8_000_000, begin + 50_000_000,
                           5, begin + 84, 0, 0)])
        shift = steps * WINDOW
        self.rows[start:] = extra + [(end + shift, t + steps, quota, deadline + shift if deadline else 0,
                                      scope, lower + shift, actor, generation)
                                     for end, t, quota, deadline, scope, lower, actor, generation
                                     in self.rows[start:]]
        self.header[9] += shift
        for field in (10, 11, 18):
            self.header[field] += steps
        self.header[12] -= 100
        self.header[1] = version
        # The first dispatch shares its PMU interval with an existing
        # coordination gap. Later dispatches have no EL1 overhead.
        for index, (scope, tid, cost) in enumerate(handoffs):
            if not index:
                self.rows.pop()
            else:
                self.header[9] += 100
            self.header[10] += cost
            self.header[11] += cost
            self.rows.append((self.header[9], self.header[10], cost, 0, scope,
                              self.header[9] - 16, tid, 2))
        self.header[2] = len(self.rows)

        def replay(entropy=(1, 1, 8_000_000)):
            raw = self.evidence(SIGNED_EARLY_TRACE_BYTES, (1, 3) if dense else None)
            total = self.header[11]
            return verify_signed_trace(raw, 2, self.roles, (100, 200, 1_000) + (1,) * (steps - 1),
                                       [(total, total, 500)], media_budget=(1, 300, 8_000_000),
                                       frame_budget=(1, 400, 8_000_000) if dense else None,
                                       business_entropy_budget=entropy)
        return replay

    def test_cpu0_general_is_conserved_once_and_separate_from_class_credit(self):
        replay = self.business_trace(4, [(0x80, 0x104, 35)])
        with self.assertRaisesRegex(ValueError, "business admission"):
            replay(None)
        result = replay()
        self.assertEqual(result["cpu0_general_cpu_ns"], 35)
        self.assertEqual(result["budget_kernel_coordination_max_upper_ns"], 200)
        for field, bad in ((2, 36), (2, 136), (3, 1), (6, 0x103), (7, 3)):
            original = self.rows[-1]
            self.rows[-1] = (*original[:field], bad, *original[field+1:])
            with self.assertRaises(ValueError):
                replay()
            self.rows[-1] = original
        self.header[1] = 2
        with self.assertRaises(ValueError):
            replay()

    def test_legacy_dense_general_rejects_rt_migration_and_pool_relabel(self):
        replay = self.business_trace(5, [(0x80, 0x104, 35)])
        self.assertEqual(replay()["cpu0_general_cpu_ns"], 35)
        for field, bad in [(4, 0x81), (6, 0x101)]:
            row = self.rows[-1]
            self.rows[-1] = (*row[:field], bad, *row[field + 1:])
            with self.assertRaises(ValueError):
                replay()
            self.rows[-1] = row
        self.header[1] = 7
        with self.assertRaises(ValueError):
            replay()

    def test_pool_general_debits_follow_the_executing_thread(self):
        replay = self.business_trace(6, [(0x80, tid, 10) for tid in [0x104, 0x101, 0x102, 0x103, 0x101]])
        result = replay()
        self.assertEqual(result["cpu0_general_cpu_ns"], 50)
        self.assertEqual(result["cpu0_realtime_cpu_ns"], 0)
        self.assertEqual(result["cpu0_thread_cpu_ns"], {0x104: 10, 0x101: 20, 0x102: 10, 0x103: 10})
        self.assertEqual(result["budget_kernel_coordination_max_upper_ns"], 200)
        with self.assertRaisesRegex(ValueError, "business admission"):
            replay(None)
        self.header[1] = 4
        with self.assertRaises(ValueError):
            replay()

    def test_pool_rt_is_charged_once_to_its_own_thread(self):
        replay = self.business_trace(7, [(0x81, 0x104, 20), (0x81, 0x104, 35)])
        result = replay()
        self.assertEqual(result["cpu0_realtime_cpu_ns"], 55)
        self.assertEqual(result["cpu0_general_cpu_ns"], 0)
        self.assertEqual(result["cpu0_thread_cpu_ns"], {0x104: 55})
        self.assertEqual(result["budget_kernel_coordination_max_upper_ns"], 200)
        row = self.rows[-1]
        for field, bad in [(2, 0), (2, 34), (2, 36), (3, 1), (4, 0x80), (4, 0x82),
                           (4, 0x181), (6, 0x100), (6, 0x101), (6, 0x105), (7, 3)]:
            self.rows[-1] = (*row[:field], bad, *row[field + 1:])
            with self.subTest(field=field, bad=bad), self.assertRaises(ValueError):
                replay()
        self.rows[-1] = row
        self.header[1] = 5
        with self.assertRaises(ValueError):
            replay()

    def test_pinned_rt_cannot_share_a_prefix_with_migrated_general(self):
        replay = self.business_trace(7, [(0x81, 0x104, 20), (0x80, 0x102, 35)])
        with self.assertRaisesRegex(ValueError, "scheduling class"):
            replay()

    def test_four_prepared_roots_do_not_imply_cpu0_execution(self):
        replay = self.business_trace(7, [])
        result = replay()
        self.assertEqual(result["cpu0_thread_cpu_ns"], {})
        self.assertEqual(result["cpu0_general_cpu_ns"] + result["cpu0_realtime_cpu_ns"], 0)
        self.header[1] = 3
        with self.assertRaises(ValueError):
            replay()

    def test_package_signature_turns_are_included_in_media_recovery(self):
        # The FILE profile verifies the roster, business ELF, owner ELF and
        # client grant before its first disk operation. Replay each settlement.
        signed_units = (320, 240, 260, 210)
        self.early_boot(dense=True, media_debits=(*signed_units, 300))
        raw = self.evidence(SIGNED_EARLY_TRACE_BYTES, frame_span=(1, 3))
        args = (2, self.roles, (100, 200, 1_000), self.uart)
        frame = (1, 400, 8_000_000)
        total = sum(signed_units) + 300
        result = verify_signed_trace(raw, *args, frame_budget=frame,
                                     media_budget=(5, total, 8_000_000))
        self.assertEqual(result["boot_media_recovery_cpu_ns"], total)
        with self.assertRaisesRegex(ValueError, "signed media PMU debits differ"):
            verify_signed_trace(raw, *args, frame_budget=frame,
                                media_budget=(1, total, 8_000_000))

    def test_requires_a_separate_frame_meta_phase_before_signed_policy(self):
        self.early_boot(dense=True)
        raw = self.evidence(SIGNED_EARLY_TRACE_BYTES, frame_span=(1, 3))
        args = (2, self.roles, (100, 200, 1_000), self.uart)
        media = (1, 300, 8_000_000)
        result = verify_signed_trace(raw, *args, media_budget=media,
                                     frame_budget=(1, 400, 8_000_000))
        self.assertEqual(result["boot_frame_meta_recovery_cpu_ns"], 400)
        self.assertEqual(result["boot_frame_meta_accounting_intervals"], 2)
        self.assertEqual(result["budget_complete_eight_role_windows"], list(range(6, 14)))
        with self.assertRaisesRegex(ValueError, "missing or unexpected FrameMeta"):
            verify_signed_trace(raw, *args, media_budget=media)
        with self.assertRaisesRegex(ValueError, "FrameMeta PMU debits"):
            verify_signed_trace(raw, *args, media_budget=media, frame_budget=(1, 401, 8_000_000))
        invalid = self.evidence(SIGNED_EARLY_TRACE_BYTES, frame_span=(1, 5))
        with self.assertRaisesRegex(ValueError, "precede policy and media"):
            verify_signed_trace(invalid, *args, media_budget=media, frame_budget=(1, 400, 8_000_000))

    def test_uart_runtime_recovery_must_be_inside_the_sealed_trace(self):
        self.early_boot(dense=True)
        raw = self.evidence(SIGNED_EARLY_TRACE_BYTES, frame_span=(1, 3))
        with self.assertRaisesRegex(ValueError, "runtime Recovery PMU debits"):
            verify_signed_trace(raw, 2, self.roles, (100, 200, 1_000), self.uart,
                                media_budget=(1, 300, 8_000_000),
                                frame_budget=(1, 400, 8_000_000),
                                runtime_recovery=[(1, 250, 8_000_000)])

    def test_sec_s_load_rejects_a_missing_or_mismatched_terminal_witness(self):
        self.early_boot(dense=True)
        raw = self.evidence(SIGNED_EARLY_TRACE_BYTES, frame_span=(1, 3))
        args = (raw, 2, self.roles, (100, 200, 1_000), self.uart)
        budgets = {"media_budget": (1, 300, 8_000_000), "frame_budget": (1, 400, 8_000_000)}
        with self.assertRaisesRegex(ValueError, "requires a terminal dense trace"):
            verify_signed_trace(*args, **budgets, sec_s_load=True)
        with self.assertRaisesRegex(ValueError, "differs from the terminal UART witness"):
            verify_signed_trace(*args, **budgets, sec_s_load=True,
                                trace_final=(self.header[9] // WINDOW, len(self.rows) + 1, self.header[11]))


if __name__ == "__main__":
    unittest.main()
