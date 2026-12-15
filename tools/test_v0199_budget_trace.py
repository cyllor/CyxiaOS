"""Independent checker regressions for measured diagnostic CPU0 evidence."""

import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from verify_v0199_eight_packages import Bringup

from verify_v020_g1_joint_budget import shared_load_overlap
from verify_v020_sec_s import loaded_role_windows, saturated_windows

from v0199_budget_trace import (FAILURE_MAGIC, HEADER, MAGIC, ROW, SEC_S_ROLE_TURNS, SUSTAINED_FAILURE_MAGIC,
                                TRACE_BYTES, WINDOW, inspect_failure_trace, inspect_sustained_failure,
                                verify_sustained, verify_trace)


class BudgetTraceTests(unittest.TestCase):
    def setUp(self):
        self.start = WINDOW - 400_000
        controller = 3 | (3 << 8) | (1 << 16) | (1 << 32)
        self.rows = [
            (WINDOW - 300_000, 1_100, 0, 0, 0, WINDOW - 300_016),
            (WINDOW - 1, 1_600, 250_000, WINDOW, controller, WINDOW - 16),
            (2 * WINDOW + 20, 2_100, 0, 0, 0, 2 * WINDOW + 4),
            (2 * WINDOW + 400, 2_200, 2_000_000, 2 * WINDOW + 50_000_020, 5, 2 * WINDOW + 384),
        ]
        self.summary = [1_200, 1_200, 1_100, 1, self.start, self.rows[-1][0], 0, 0, 500, 600, 100, 0]

    def evidence(self, version=3):
        raw = bytearray(TRACE_BYTES)
        HEADER.pack_into(raw, 0, MAGIC, version, len(self.rows), self.start, 1_000, self.start - 16)
        for index, row in enumerate(self.rows):
            ROW.pack_into(raw, HEADER.size + index * ROW.size, *row)
        return raw

    def failure_evidence(self):
        raw = self.evidence(version=4)
        struct.pack_into("<Q", raw, 0, FAILURE_MAGIC)
        return raw

    def test_failed_prefix_is_not_a_successful_trace(self):
        raw = self.failure_evidence()
        detail = inspect_failure_trace(raw)
        self.assertEqual(detail["scope"], "terminal_failure_prefix_only")
        self.assertEqual(detail["intervals"], 4)
        self.assertEqual(detail["sampled_cpu_ns"], 1_200)
        self.assertEqual(detail["last_debit_ns"], 100)
        with self.assertRaisesRegex(ValueError, "unsealed CPU0 trace"):
            verify_trace(raw, self.summary, boot_accounting=(1, self.rows[0][0], 100))

    def test_failed_prefix_rejects_incomplete_and_wrong_identity(self):
        for raw in (self.evidence(version=4), self.failure_evidence()[:-1], bytes(TRACE_BYTES)):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                inspect_failure_trace(raw)
        for offset, value in ((16, 0), (16, 4097), (HEADER.size + 8, 999), (TRACE_BYTES - 8, 1)):
            raw = self.failure_evidence()
            struct.pack_into("<Q", raw, offset, value)
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                inspect_failure_trace(raw)

    def test_failed_capture_retains_raw_bytes_even_if_validation_fails(self):
        bringup = Bringup.__new__(Bringup)
        bringup.trace = {"pa": 0x42000000}
        with tempfile.TemporaryDirectory() as root:
            output = Path(root)
            path = output / "cpu0-budget-failure-prefix.bin"
            qmp = Mock()
            for raw in (self.failure_evidence(), self.evidence(version=4)):
                qmp.execute.side_effect = lambda cmd, args: Path(args["filename"]).write_bytes(raw)
                if struct.unpack_from("<Q", raw)[0] == FAILURE_MAGIC:
                    self.assertEqual(bringup.capture_overrun(qmp, output)["intervals"], 4)
                else:
                    with self.assertRaises(ValueError):
                        bringup.capture_overrun(qmp, output)
                qmp.execute.assert_called_with("pmemsave", {"val": 0x42000000,
                    "size": TRACE_BYTES, "filename": str(path)})
                self.assertEqual(path.read_bytes(), raw)

    def test_panic_capture_preserves_raw_bytes_and_rejects_unsealed_location(self):
        bringup = Bringup.__new__(Bringup)
        bringup.sustained_load = True
        bringup.panic_extent = {"pa": 0x41000000, "size": 64}
        bringup.trace = {"pa": 0x42000000, "size": TRACE_BYTES}
        bringup.native_extent = {"pa": 0x43000000, "size": 4096}
        with tempfile.TemporaryDirectory() as root:
            output = Path(root)
            qmp = Mock()
            for values in ((0x435950414e490001, 0, 123, 45, 67, 8, 9, 10),
                           (0, 0, 123, 45, 67, 8, 9, 10),
                           (0x435950414e490001, 4, 123, 45, 67, 8, 9, 10),
                           (0x435950414e490001, 0, 0, 45, 67, 8, 9, 10)):
                raw = struct.pack("<8Q", *values)
                def save(cmd, args):
                    Path(args["filename"]).write_bytes(raw if args["size"] == 64
                                                       else bytes(args["size"]))
                qmp.execute.side_effect = save
                if values[0] and values[1] == 0 and values[2] == 123:
                    detail = bringup.capture_panic(qmp, output)
                    self.assertEqual((detail["scope"], detail["line"], detail["column"]),
                                     ("terminal_panic_only", 123, 45))
                else:
                    with self.assertRaises(ValueError):
                        bringup.capture_panic(qmp, output)
                self.assertEqual((output / "panic-location.bin").read_bytes(), raw)
                self.assertEqual((output / "cpu0-budget-panic-raw.bin").stat().st_size, TRACE_BYTES)
                self.assertEqual((output / "native-panic-page.bin").stat().st_size, 4096)
            bringup.sustained_load = False
            qmp.reset_mock()
            self.assertIsNone(bringup.capture_panic(qmp, output))
            qmp.execute.assert_not_called()

    def test_sustained_failure_overlay_is_terminal_and_bound_to_actual_grants(self):
        raw = bytearray(TRACE_BYTES)
        page = bytearray(4096)
        trace = []
        tick = 10_000
        struct.pack_into("<2Q", page, 128 * 8, SUSTAINED_FAILURE_MAGIC, 16)
        for i, window in enumerate(range(2, 10)):
            wall = window * WINDOW + 32
            trace.append((wall, tick, 0, 0, 0, wall - 16))
            begin = len(trace)
            for j, index in enumerate((2, 3)):
                wall += 1_000
                tick += 100
                scope = (2 << 32) | (1 << 16) | ((index + 1) << 8) | 3
                trace.append((wall, tick, 250_000, wall + 10_000, scope, wall - 16))
                # Controller never completes ReadSnapshot; publisher does.
                struct.pack_into("<8Q", page, (130 + (2 * i + j) * 8) * 8,
                                 window, index, 0x11000, 0x11004, 1-j, 0, 0, j)
            struct.pack_into("<6Q", page, (80 + i * 6) * 8,
                             window, begin, len(trace), 0xfb, 3, 4)
        HEADER.pack_into(raw, 0, FAILURE_MAGIC, 4, len(trace), WINDOW + 32, 10_000, WINDOW + 16)
        for index, row in enumerate(trace):
            ROW.pack_into(raw, HEADER.size + index * ROW.size, *row)
        detail = inspect_sustained_failure(page, raw)
        self.assertEqual(detail["missing_role_indices"], [2])
        self.assertEqual(len(detail["decision_returns"]), 16)
        self.assertEqual(detail["budget_prefix"]["intervals"], 24)
        with self.assertRaisesRegex(ValueError, "unsealed CPU0 trace"):
            verify_trace(raw, self.summary)
        for offset, value in ((0, 1), (72 * 8, 1), (129 * 8, 15),
                              (131 * 8, 4), (137 * 8, 1), (83 * 8, 0xff)):
            corrupt = bytearray(page)
            struct.pack_into("<Q", corrupt, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                inspect_sustained_failure(corrupt, raw)
        corrupt = bytearray(raw)
        struct.pack_into("<Q", corrupt, HEADER.size + ROW.size + 32, 0)
        with self.assertRaisesRegex(ValueError, "missing exact terminal decision grant"):
            inspect_sustained_failure(page, corrupt)

    def test_boundary_stop_and_gap_crossing_debit_once(self):
        result = verify_trace(self.evidence(), self.summary, recovery_slices=(1, 100))
        self.assertEqual(result["budget_intervals_replayed"], 4)
        self.assertEqual(result["budget_grants_replayed"], 2)
        self.assertEqual(result["budget_max_window_upper_ns"], 1_100)

    def test_boot_coordination_matches_the_sealed_trace_prefix(self):
        boundary = (1, self.rows[0][0], 100)
        result = verify_trace(self.evidence(version=4), self.summary, boot_accounting=boundary)
        self.assertEqual(result["early_boot_coordination_intervals"], 1)
        self.assertEqual(result["early_boot_coordination_cpu_ns"], 100)
        with self.assertRaisesRegex(ValueError, "early boot accounting"):
            verify_trace(self.evidence(version=4), self.summary)
        with self.assertRaisesRegex(ValueError, "early boot accounting"):
            verify_trace(self.evidence(), self.summary, boot_accounting=boundary)
        with self.assertRaisesRegex(ValueError, "early boot debit differs"):
            verify_trace(self.evidence(version=4), self.summary,
                         boot_accounting=(1, self.rows[0][0], 99))
        with self.assertRaisesRegex(ValueError, "role grant during early boot"):
            verify_trace(self.evidence(version=4), self.summary,
                         boot_accounting=(2, self.rows[1][0], 600))

    def test_early_boot_replenishment_keeps_both_window_bounds_and_full_debit(self):
        self.start = 10_000_000
        self.rows = [
            (12_000_000, 1_201_000, 0, 0, 0, 11_999_984),
            (WINDOW + 10_000, 1_251_000, 0, 0, 0, WINDOW + 9_984),
            (WINDOW + 2_000_000, 2_451_000, 0, 0, 0, WINDOW + 1_999_984),
            (WINDOW + 2_200_000, 2_551_000, 0, 0, 0, WINDOW + 2_199_984),
        ]
        self.summary = [2_550_000, 2_550_000, 1_350_000, 1, self.start,
                        self.rows[-1][0], 0, 0, 0, 2_550_000, 0, 0]
        boundary = (3, self.rows[2][0], 2_450_000)
        result = verify_trace(self.evidence(version=4), self.summary, boot_accounting=boundary)
        self.assertEqual(result["early_boot_coordination_cpu_ns"], 2_450_000)
        self.assertEqual(result["budget_max_window_upper_ns"], 1_350_000)
        # A mere extra sample without an actual window crossing cannot reset
        # the 2ms coordination credit. Keep the same measured execution.
        self.rows = [(end - (WINDOW - 20_000_000) if i else end, tick,
                      quota, deadline, scope, lower - (WINDOW - 20_000_000) if i else lower)
                     for i, (end, tick, quota, deadline, scope, lower) in enumerate(self.rows)]
        with self.assertRaisesRegex(ValueError, "EL1 coordination sublimit"):
            verify_trace(self.evidence(version=4), self.summary,
                         boot_accounting=(3, self.rows[2][0], 2_450_000))

    def test_256m_early_boot_overrun_cannot_be_accepted_as_success(self):
        # Reproduce both measured debit shapes from 46130235312, not an
        # attestation of a new QEMU run. Extra rows alone cannot replenish
        # coordination credit; the second capture exceeds it in one gap.
        for debits in ((1_880_699, 220_990), (2_351_746,)):
            with self.subTest(debits=debits):
                self.start = 10_000_000
                wall, counter = self.start, 1_000
                self.rows = []
                for debit in (*debits, 100):
                    wall += 10_000_000
                    counter += debit
                    self.rows.append((wall, counter, 0, 0, 0, wall - 16))
                total = sum(debits) + 100
                self.summary = [total, total, total, 0, self.start, wall,
                                0, 0, 0, total, 0, 0]
                with self.assertRaisesRegex(ValueError, "EL1 coordination sublimit"):
                    verify_trace(self.evidence(version=4), self.summary,
                                 boot_accounting=(len(debits), self.rows[-2][0], sum(debits)))

    def test_boot_reports_follow_timer_readiness_in_diagnostic_source(self):
        # Supplemental wiring guard, never a native timing or G4 proof.
        root = Path(__file__).resolve().parents[1] / "kernel/src/arch/aarch64"
        boot = (root / "boot.rs").read_text()
        smp = (root / "smp.rs").read_text()
        self.assertEqual(boot.count('budget.observe_boot_phase();'), 1)
        before = boot.split('budget.observe_boot_phase();', 1)[0]
        self.assertIn('assert_eq!(vbar, core::ptr::addr_of!(exception_vectors) as u64);', before)
        for block in ('log(b"BOOT_ENTRY', 'log(b"HIGH_VA_OK'):
            self.assertIn('#[cfg(not(feature = "v0199-control-bringup"))]\n    {\n        ' + block, before)
        run = smp.split('pub fn run(', 1)[1]
        early = run.split('gic().enable(irq).unwrap();', 1)[1].split('init_memory();', 1)[0]
        markers = ['super::log(b"BOOT_ENTRY', 'super::log(b"PLATFORM_OK',
                   'super::log(b"HIGH_VA_OK', 'super::clock::init(info);']
        for marker in markers:
            before_marker, early = early.split(marker, 1)
            self.assertIn('budget.boot_checkpoint();', before_marker)
        self.assertIn('budget.boot_checkpoint();', early)

    def test_supervisor_bootstrap_keeps_initialized_request_and_output_only_reply(self):
        # Supplemental source check, not a replacement for the actual role ELF
        # or its native EAGAIN/authorization/progress and budget verification.
        root = Path(__file__).resolve().parents[1]
        code = (root / "user/v0199-control/main.rs").read_text()
        role = code.split('#[cfg(all(control_role="11", not(file_receipt_query_probe)))]', 1)[1]
        role = role.split('#[unsafe(no_mangle)]', 1)[0]
        self.assertIn('let mut req=[0u8;64];', role)
        self.assertIn('let mut out=core::mem::MaybeUninit::<[u8;192]>::uninit();', role)
        self.assertIn('call(0x50,[cap,req.as_ptr() as u64,64,0,out.as_mut_ptr() as u64,192])', role)
        self.assertIn('core::hint::black_box(result);', role)
        self.assertNotIn('out[', role)
        self.assertNotIn('assume_init', role)
        self.assertIn('put64(&mut req,40,now.saturating_add(50_000_000))', role)
        self.assertIn('if let Some(boot_epoch) = audit::probe_boot_epoch(cap, target)', code)
        self.assertIn('audit::run(cap, boot_epoch, generation);', code)

    def test_catalog_probe_uses_current_d01_snapshot_helper(self):
        # Supplemental source check for the actual cfg-only E0061 build failure.
        root = Path(__file__).resolve().parents[1]
        code = (root / "user/v0199-control/main.rs").read_text()
        catalog = (root / "user/v0199-control/catalog.rs").read_text()
        self.assertIn('fn snapshot(cap:u64,target:u64)->i64', code)
        self.assertIn('call(0x40,[cap,1,target,reply.as_mut_ptr() as u64,264,0])', code)
        self.assertIn('clock() >= 0 && snapshot(cap, target) == 0', catalog)
        self.assertNotIn('snapshot(cap, target, 1)', catalog)
        self.assertIn('expect_refusal(LIST_SELECTOR, request(LIST, 100, 0), E_AUTH)', catalog)
        self.assertIn('fn read_snapshot(cap:u64,target:u64,reply:&mut[u8;264])->i64', code)
        self.assertIn('snapshot_load_fixture::run(cap,target,generation)', code)

    def test_snapshot_bootstrap_callers_and_diagnostic_domain(self):
        # Supplemental regression: the cfg build/native matrix remains required.
        root = Path(__file__).resolve().parents[1]
        code = (root / "user/v0199-control/main.rs").read_text()
        builder = (root / "kernel/build/v0199_roles.rs").read_text()
        dispatch = (root / "kernel/src/arch/aarch64/v0199_control_bringup.rs").read_text()
        file_read = (root / "user/v0199-control/file_read.rs").read_text()
        helper = code.split('fn snapshot(cap:u64,target:u64)->i64{', 1)[1].split('\n}', 1)[0]
        self.assertIn('clock() >= 0 && snapshot(cap, target) == 0', file_read)
        self.assertNotIn('snapshot(cap, target, 1)', file_read)
        self.assertIn('cfg!(all(control_role="7",model_operator_probe))', helper)
        self.assertIn('{12} else {1}', helper)
        self.assertIn('call(0x40,[cap,domain,target,reply.as_mut_ptr() as u64,264,0])', helper)
        self.assertIn('let model_operator_probe = env::var_os("CARGO_FEATURE_V020_PRODUCTION").is_none()', builder)
        self.assertIn('if model_operator_probe && matches!(role, 6 | 7)', builder)
        self.assertIn('view == SnapshotView::RedactedSecurity && a[1] == 12', dispatch)
        self.assertIn('&& a[1] == 12', dispatch.split('pub(super) fn disk_security_run(', 1)[1])
        self.assertIn('call(0x40,[cap,1,target,reply.as_mut_ptr() as u64,264,0])', code.split('fn read_snapshot(', 1)[1].split('\n}', 1)[0])
        self.assertIn('snapshot_load_fixture::run(cap,target,generation)', code)

    def test_late_decision_timer_is_diagnostic_and_keeps_existing_grant(self):
        # Supplemental wiring check; the native three-profile matrix still
        # decides whether the role actually makes progress within the budget.
        root = Path(__file__).resolve().parents[1]
        cargo = (root / "kernel/Cargo.toml").read_text()
        self.assertEqual(cargo.count('cyxia-arch-aarch64/diagnostic-decision-timer'), 1)
        self.assertIn('v0199-control-bringup = ["v0199-cpu0-role-selftest", '
                      '"cyxia-arch-aarch64/diagnostic-decision-timer"]', cargo)
        code = (root / "kernel/src/arch/aarch64/v0199_control_bringup.rs").read_text()
        self.assertIn('const DECISION_SLICE_NS: u64 = 20_000;', code)
        self.assertIn('const DECISION_EXIT_GUARD_NS: u64 = 150_000;', code)
        self.assertIn('Role::DeterministicController | Role::Publisher => (Class::Decision, 1, 250_000)', code)
        turn = code.split('fn turn(', 1)[1].split('fn exercise_sustained(', 1)[0]
        self.assertIn('let trap_limit = if class == Class::Decision { 1 } else { 32 };', turn)
        self.assertEqual(turn.count('reserve_indexed_role_with_wall('), 1)
        self.assertEqual(turn.count('budget.settle(token, began)'), 1)
        self.assertIn('deadline_ticks_floor(token.deadline_ns().saturating_sub(exit_guard))', turn)
        self.assertIn('interval = interval.min(DECISION_SLICE_NS);', turn)
        self.assertIn('began.checked_add(quota - exit_guard).unwrap()', turn)
        self.assertIn('began.checked_add(actual).unwrap()', turn)
        self.assertIn('if receipt.overrun || receipt.crossed_window', turn)
        self.assertLess(turn.index('if cpu_left <= exit_guard || wall_left <= exit_guard'),
                        turn.index('user::enter_pinned_until_retired_timed('))
        self.assertIn('if r.context.kind == 9 {\n            r.preemptions += 1;\n            break;', turn)

    def test_late_timer_epilogue_preserves_privilege_and_deadline_bounds(self):
        root = Path(__file__).resolve().parents[1]
        asm = (root / "crates/arch-aarch64/src/user.S").read_text()
        block = asm.split('.if {diagnostic_decision_timer}', 1)[1].split('.endif', 1)[0]
        instructions = [line.strip() for line in block.splitlines()
                        if line.strip() and not line.lstrip().startswith('//')]
        ordered = ['cbz x3, .Lentry_timer_done', 'mrs x9, pmccntr_el0', 'cmp x9, x4',
                   'b.lo .Lentry_timer_bad_clock', 'subs x10, x5, x9',
                   'b.ls .Lentry_timer_expired', 'cmp x10, x6', 'csel x10, x10, x6, lo',
                   'mrs x9, cntfrq_el0', 'mul x10, x10, x9', 'udiv x10, x10, x9',
                   'b .Lentry_timer_wall', '.Lentry_timer_bad_clock:', 'brk #0x199',
                   'b .Luser_admission_closed', '.Lentry_timer_expired:', 'mov x10, xzr',
                   '.Lentry_timer_wall:', 'mrs x9, cntpct_el0', 'adds x10, x9, x10',
                   'csel x10, x10, x3, cc', 'cmp x10, x3', 'csel x10, x10, x3, lo',
                   'msr cntp_cval_el0, x10', 'msr cntp_ctl_el0, x9', '.Lentry_timer_done:']
        self.assertEqual([op for op in instructions if op in ordered], ordered)
        self.assertLess(asm.index('ldp q30, q31'), asm.index('.if {diagnostic_decision_timer}'))
        self.assertLess(asm.index('.Lentry_timer_done:'), asm.index('ldr x9, =EXCEPTION_ADMISSION_CLOSED'))
        self.assertLess(asm.index('ldr x9, =EXCEPTION_ADMISSION_CLOSED'), asm.index(' eret'))

    def test_grant_must_precede_deadline_and_have_enough_credit(self):
        end, counter, _, deadline, scope, lower = self.rows[1]
        self.rows[1] = end, counter, 310_000, deadline, scope, lower
        with self.assertRaisesRegex(ValueError, "grant expiry, window, or measured quota"):
            verify_trace(self.evidence(), self.summary)

    def test_credit_of_both_gap_endpoint_windows_is_checked(self):
        self.start = WINDOW - 50_000_000
        self.rows = [(WINDOW - 600_010, 1_601_000, 0, 0, 0, WINDOW - 600_026),
                     (WINDOW + 20, 2_101_000, 0, 0, 0, WINDOW + 4)]
        with self.assertRaisesRegex(ValueError, "EL1 coordination sublimit"):
            verify_trace(self.evidence(), self.summary)

    def test_balanced_but_forged_summary_cannot_reclassify_cpu_time(self):
        self.summary[-2] -= 50
        self.summary[-3] += 50
        with self.assertRaisesRegex(ValueError, "does not conserve"):
            verify_trace(self.evidence(), self.summary)

    def test_balanced_trace_cannot_charge_more_cpu_than_wall_brackets_allow(self):
        end, _, quota, deadline, scope, lower = self.rows[-1]
        self.rows[-1] = end, 2_600, quota, deadline, scope, lower
        self.summary[0:2] = [1_600, 1_600]
        self.summary[-2] = 500
        with self.assertRaisesRegex(ValueError, "CPU0 execution exceeds wall-clock bounds"):
            verify_trace(self.evidence(), self.summary, recovery_slices=(1, 500))

    def test_counter_rollback_and_wrong_role_class_are_rejected(self):
        end, counter, quota, deadline, scope, lower = self.rows[1]
        self.rows[1] = end, counter, quota, deadline, scope ^ (2 << 8), lower
        with self.assertRaisesRegex(ValueError, "incorrect role grant class"):
            verify_trace(self.evidence(), self.summary)
        self.rows[1] = end, 999, quota, deadline, scope, lower
        with self.assertRaisesRegex(ValueError, "regressed CPU0"):
            verify_trace(self.evidence(), self.summary)

    def test_boundary_ambiguous_sample_and_wrong_recovery_grant_are_rejected(self):
        crossing = self.rows[2]
        self.rows[2] = (*crossing[:5], 2 * WINDOW - 1)
        with self.assertRaisesRegex(ValueError, "sample straddles a window"):
            verify_trace(self.evidence(), self.summary)
        self.rows[2] = crossing
        with self.assertRaisesRegex(ValueError, "recovery slices differ"):
            verify_trace(self.evidence(), self.summary, recovery_slices=(1, 99))
        end, tick, _, deadline, scope, lower = self.rows[-1]
        self.rows[-1] = (end, tick, 8_000_000, deadline, scope, lower)
        with self.assertRaisesRegex(ValueError, "incorrect EL1 prepayment"):
            verify_trace(self.evidence(), self.summary)

    def test_sustained_window_claim_requires_all_native_role_admissions(self):
        raw = bytearray(TRACE_BYTES)
        trace = []
        windows = []
        tick = 10_000
        for window in range(2, 10):
            start = window * WINDOW + 32
            trace.append((start, tick, 0, 0, 0, start - 16))
            begin = len(trace)
            for actor in (1, 2, 2, 2, 2, 3, 4, 5, 6, 7, 8):
                start += 1_000
                tick += 100
                trace.append((start, tick, 0, 0, (2 << 32) | (actor << 8) | 4, start - 16))
            serviced = 255 ^ (1 << (2 + window % 2))
            windows.append((window, begin, len(trace), serviced, 3, 4))
        trace.append((10 * WINDOW + 32, tick, 0, 0, 0, 10 * WINDOW + 16))
        HEADER.pack_into(raw, 0, MAGIC, 4, len(trace), WINDOW + 32, 10_000, WINDOW + 16)
        for index, row in enumerate(trace):
            ROW.pack_into(raw, HEADER.size + index * ROW.size, *row)
        result = verify_sustained(raw, windows)
        self.assertEqual(result["sustained_windows"], 8)
        self.assertEqual(result["sustained_slot_refusals"], 16)
        self.assertEqual(result["sustained_role_grants"], [8, 32, 8, 8, 8, 8, 8, 8])
        self.assertEqual(result["sustained_role_calls_mask_by_window"], [251, 247] * 4)
        missing_publisher = [(window, begin, end, mask & ~(1 << 3), refused, reads)
                             for window, begin, end, mask, refused, reads in windows]
        with self.assertRaisesRegex(ValueError, "missing sustained decision or publisher syscall"):
            verify_sustained(raw, missing_publisher)
        last = windows[0][2] - 1
        struct.pack_into("<Q", raw, HEADER.size + last * ROW.size + 32, (2 << 32) | (7 << 8) | 4)
        with self.assertRaisesRegex(ValueError, "missing sustained role grant"):
            verify_sustained(raw, windows)


    def test_joint_load_requires_same_window_evidence_and_replays_recovery_gap(self):
        complete = [window for window in range(10, 29) if window != 18]
        replay = {"budget_complete_eight_role_windows": complete,
                  "budget_window_replay": [
                      {"window": window, "upper_ns": 40_000_000,
                       "role_cpu_ns": [23_000_000, 6_000_000], "role_returned_turns": SEC_S_ROLE_TURNS}
                      for window in complete
                  ]}
        audit = {"holds": [15, 16, 17, 18], "drains": [20, 21],
                 "first_read_ns": 15 * WINDOW, "first_ack_ns": 19 * WINDOW + 10}
        io = {"open_writes": {"windows_with_io": [16]},
              "file_fsync": {"windows_with_io": [17, 18, 19], "last_ns": 19 * WINDOW + 9},
              "audit": {"windows_with_flush": [20]}}
        d01 = {16, 17, 18, 19, 20, 21}
        loaded = list(loaded_role_windows(replay))
        overlap = shared_load_overlap(loaded, audit, io, d01)
        self.assertTrue(all(overlap.values()))
        self.assertEqual(overlap["fsync_with_full_audit_and_held_dma"], [17])
        self.assertEqual([row["window"] for row in saturated_windows(replay)], list(range(10, 18)))
        d01.remove(20)
        self.assertEqual(shared_load_overlap(loaded, audit, io, d01)["audit_drain_with_d01_and_held_dma"], [])


if __name__ == "__main__":
    unittest.main()
