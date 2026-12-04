"""Synthetic unit tests for the V0.20 wave-11 production verifier.

Every page and serial stream here is SYNTHETIC (built in-test); these tests
check the verifier's acceptance logic only and are not runtime evidence.
"""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import v020_production_media as media  # noqa: E402
import verify_v020_fsync_scratch as fsync  # noqa: E402
import verify_v020_production as v  # noqa: E402

SVC64 = 0x5600_0000
GA_MARKER = ("V020_W11_PRODUCTION frame_meta=1 recovery=1 metered=1 net=1 "
             "tcp_echo=1 tls_echo=0 media_staging_enabled=0 staging_ok=0")
STAGING_MARKER = GA_MARKER.replace("media_staging_enabled=0 staging_ok=0",
                                   "media_staging_enabled=1 staging_ok=1")


def wave10_words() -> list:
    words = [0] * 512
    words[:16] = [v.MAGIC, 1, 1, 15, 1, 14, 1, 1, 4, 1, 1, 0, 2, 1, 1, 5]
    words[16:24] = [6, SVC64, 0x50, 1, 1, 1, 7, 0]
    words[24:32] = [2, SVC64, 0x50, 1, 1, 4, 7, 0]
    words[32:40] = [8, SVC64, 0x41, 1, 1, 1, 7, 0]
    words[40:48] = [1, 1, 1, 2, 0, 180, 7, 0]
    words[48:56] = [0, 0, 0, 1, 0, 2, 2, 1]
    for slot in range(1, 4):
        words[64 + (slot - 1) * 4:68 + (slot - 1) * 4] = [slot, 3, 0, 5]
    for i in range(8):
        calls = int(i < v.SNAPSHOT_ROLE_COUNT or i == 7)
        words[80 + i * 6:86 + i * 6] = [
            0x1000 * (i + 1), 1, calls, 1 - calls, 9, v.EAGAIN_RESULT if calls else 0
        ]
    return words


def w11_words(staging: bool = False) -> list:
    words = wave10_words()
    words[128:144] = [v.W11_MAGIC, 1, 3673, 4, 15, 1, 1, 1, 0, 4, 1, 1, 1, 512, 0, 1]
    if staging:
        words[144:152] = [1] * 8
    words[152:156] = [3, 3184, 1, 68_000]
    words[156:160] = [1000, 1020, 1032, 1044]
    return words


def wave10_lines() -> list:
    lines = ["SMP_BOOT_OK a=4 b=15 c=0"]
    lines += [f"SMP_CPU_ON a={c} b={c} c=0" for c in (1, 2, 3)]
    lines += ["V020_PROD_PIE_LOAD a=8 b=0 c=0"]
    lines += [f"V020_PROD_PIE_ROLE a={role} b=1 c={int(i < v.SNAPSHOT_ROLE_COUNT or i == 7)}"
              for i, role in enumerate(v.PIE_ROLE_IDS)]
    lines += [
        f"V020_PROD_SUBMIT a=6 b={SVC64} c=1",
        "V020_PROD_REVIEW a=4 b=1 c=0",
        f"V020_PROD_REGISTER a=2 b={SVC64} c=1",
        "V020_PROD_REGISTER_RETRY a=2 b=2 c=0",
        f"V020_PROD_PUBLISH a=8 b={SVC64} c=1",
        "V020_PROD_PUBLISH_REPLAY a=8 b=2 c=1",
        f"V020_PROD_RECOVERY_REJECT a=8 b={v.E_AUTH_RESULT} c=1",
        "V020_SEC_S_TARGET_LOCK a=192 b=512 c=704",
        "V020_SEC_S_TARGET_INSTALL a=7 b=4 c=0",
        "V020_PROD_APPLY a=1 b=180 c=4",
        "V020_PROD_SETTLE a=1 b=1 c=2",
        "V020_PROD_CHAIN a=1 b=1 c=1",
        "V020_PROD_NEG a=0 b=0 c=0",
        "V020_PROD_WRONG_CPU a=1 b=0 c=0",
        "V020_PROD_BAD_PUBLISH a=6 b=0 c=0",
    ]
    lines += [f"V020_PROD_BUSINESS a={s} b=3 c=5" for s in (1, 2, 3)]
    return lines


def w11_lines(staging: bool = False) -> list:
    lines = wave10_lines()
    lines += ["V020_W11_FRAME_META_ROWS a=3673 b=3868 c=195",
              "V020_W11_FRAME_META_ARENA a=3184 b=489 c=0",
              "V020_W11_RECOVERY_GATE_REJECTS a=0 b=1 c=2",
              "V020_W11_RECOVERY_HANDOFF a=14 b=15 c=15",
              "V020_W11_POLICY_LOCK_METER a=0 b=1 c=3",
              "V020_W11_NET_LISTEN a=7 b=0 c=0",
              "V020_W11_NET_GUEST_END a=0 b=0 c=0",
              f"V020_W11_NET_ADMISSION a=1 b={v.QEMU_GATEWAY_IPV4} c=1",
              "V020_W11_NET_RELAY a=71 b=1 c=512"]
    for queue in (0, 1):
        proof = struct.pack("<IHHQIHHQQQIIQ", 0x43595250, 1, 64, 1, 1,
                            queue, 0, 1, 1, 1, 0, 0, 5_000_000)
        lines.append("V020_SEC_D_NET_RESET_PROOF " + proof.hex())
    lines += ["V020_SEC_D_NET_RESET_CUSTODY a=1 b=1 c=0",
              "V020_SEC_D_NET_RESET_CHAIN_PUBLISHED a=0 b=0 c=1"]
    if staging:
        listen = lines.index("V020_W11_NET_LISTEN a=7 b=0 c=0")
        lines[listen:listen] = [f"V020_W11_MEDIA_STEP a={index} b=1 c={detail}"
                                for index, detail in enumerate((1, 5, 151, 1, 1), start=1)]
        lines += [f"V020_W11_MEDIA_SNAPSHOT_0X40 a=3 b={v.EAGAIN_RESULT} c=0",
                  "V020_W12_MEDIA_EPOCH a=0 b=1 c=0",
                  "V020_W11_MEDIA_IO a=135359 b=4138 c=6",
                  "V020_W11_MEDIA_SCOPE persistence=false format_golden=false signed_config=false",
                  "V020_W11_MEDIA_STAGING golden_vector_pending=1"]
    lines += [STAGING_MARKER if staging else GA_MARKER, v.SCOPE,
              "V020_PRODUCTION_SKELETON_PASS cpus=4 roles=8 chain=advice-disposition-plan-receipt"]
    return lines


def encode(words: list, lines: list):
    return ("\n".join(lines) + "\n").encode("ascii"), struct.pack("<512Q", *words)


def volatile_write_fixture(epoch: int) -> tuple[list, list]:
    words = [0] * 512
    words[148] = words[240] = epoch
    words[288:296] = [epoch, 768, 2, 2, 2, 1, 15, 9]
    lines = [f"V020_W21_WRITE a={epoch} b=768 c=2",
             "V020_W21_WRITE_READBACK a=2 b=2 c=1",
             "V020_W21_WRITE_CHECKS a=9 b=15 c=0"]
    return words, lines


class CopyWindowEvidence(unittest.TestCase):
    def test_snapshot_requires_linked_window(self):
        with patch.object(v, "symbol", side_effect=ValueError("missing symbol __copy_window_l3")):
            with self.assertRaisesRegex(ValueError, "missing symbol __copy_window_l3"):
                v.supervisor_copy_windows(b"", None, None, [], snapshot_lists=2)

    def test_file_path_requires_window_witness(self):
        with patch.object(v, "symbol", return_value={"pa": 4096}):
            with self.assertRaisesRegex(ValueError, "missing one Supervisor file copy-window witness"):
                v.supervisor_copy_windows(b"", None, None, [], file_copy=True)

    def test_syscall_path_requires_a_closed_copy_window(self):
        with patch.object(v, "symbol", return_value={"pa": 4096}):
            with self.assertRaisesRegex(ValueError, "missing one syscall copy-window witness"):
                v.supervisor_copy_windows(b"", None, None, [], syscall_copy=True)
            for fields in ("a=6 b=0 c=1", "a=7 b=0 c=0", "a=7 b=1 c=1"):
                with self.assertRaisesRegex(ValueError, "invalid syscall copy-window close counts"):
                    v.supervisor_copy_windows(
                        b"", None, None, [f"V020_SEC_M_SYSCALL_COPY_WINDOW {fields}"],
                        syscall_copy=True,
                    )


class W11Validation(unittest.TestCase):
    def check(self, words=None, lines=None, staging=False, modes=v.Modes()):
        words = w11_words(staging) if words is None else words
        lines = w11_lines(staging) if lines is None else lines
        serial, page = encode(words, lines)
        return v.Production(staging=staging, modes=modes).validate(serial, page, 4)

    def rejects(self, pattern, **kw):
        with self.assertRaisesRegex(ValueError, pattern):
            self.check(**kw)

    def test_accepts_complete_w11_page(self):
        obs = self.check()
        self.assertTrue(obs["real_net_device"])
        self.assertTrue(obs["tcp_to_local_echo"])
        self.assertFalse(obs["tls_echo_turn_verified"])
        self.assertEqual(obs["echo_bytes_relayed"], 512)
        self.assertEqual(obs["policy_lock_settled_in_budget"]
                         + obs["policy_lock_overrun_or_unmeasured"], 4)
        self.assertFalse(obs["media_staging_enabled"])
        self.assertEqual(obs["frame_meta_registered_static_pages"], 3673)
        self.assertEqual(obs["frame_meta_service_arena_pages"], 3184)
        self.assertEqual(obs["frame_meta_permanent_rows"], 3868)
        self.assertEqual(obs["frame_meta_permanent_gap_rows"], 195)
        self.assertEqual(obs["recovery_required_publish_rejected"], 1)
        self.assertEqual(obs["recovery_writer_takeovers"], 3)
        self.assertEqual(obs["policy_lock_measured_overruns"], 1)
        self.assertEqual(obs["policy_lock_unmeasured"], 3)
        self.assertEqual(obs["target_lock_mask_and_acquire_ns"], 320)
        self.assertEqual(obs["target_lock_release_and_restore_ns"], 192)
        self.assertEqual(obs["target_lock_irq_off_ns"], 704)
        self.assertEqual(obs["target_lock_raw_ticks"], (1000, 1020, 1032, 1044))
        self.assertFalse(obs["target_lock_closed_new_work"])
        self.assertEqual(obs["admission_leases"], 1)
        self.assertTrue(obs["w11_completion_marker"].endswith("staging_ok=0"))

    def test_requires_target_lock_sample_and_enforced_overrun_flags(self):
        lines = w11_lines()
        self.rejects("target-lock interval", lines=[
            line for line in lines if not line.startswith("V020_SEC_S_TARGET_LOCK ")
        ])
        late = [
            "V020_SEC_S_TARGET_LOCK a=192 b=6000 c=6192"
            if line.startswith("V020_SEC_S_TARGET_LOCK ") else line
            for line in lines
        ]
        words = w11_words()
        words[159] = 1387
        self.rejects("target install did not enforce measured budgets", words=words, lines=late)
        closed = [
            "V020_SEC_S_TARGET_INSTALL a=7 b=4 c=2"
            if line.startswith("V020_SEC_S_TARGET_INSTALL ") else line
            for line in late
        ]
        self.assertTrue(self.check(words=words, lines=closed)["target_lock_closed_new_work"])

    def test_requires_raw_lock_counters_and_replays_the_uart_values(self):
        words = w11_words()
        words[156:160] = [0] * 4
        self.rejects("raw D01 target-lock counters", words=words)
        words[156:160] = [1000, 1020, 1033, 1044]
        self.rejects("D01 target-lock durations differ from raw counters", words=words)

    def test_target_lock_phase_ticks_preserve_the_combined_budgets(self):
        for work, release, fault in (
            (2812, 112, 0),  # 44,992 ns work + 4,992 ns overhead
            (2812, 113, 2),  # 5,008 ns overhead, exactly 50,000 ns IRQ-off
            (2812, 114, 6),  # overhead and IRQ-off overrun
            (2813, 112, 1),  # 45,008 ns work, exactly 50,000 ns IRQ-off
        ):
            with self.subTest(work=work, release=release):
                words = w11_words()
                words[156:160] = [1000, 1200, 1200 + work, 1200 + work + release]
                lines = w11_lines()
                lock_idx = lines.index("V020_SEC_S_TARGET_LOCK a=192 b=512 c=704")
                overhead = 16 * (200 + release)
                lines[lock_idx] = (
                    f"V020_SEC_S_TARGET_LOCK a={16 * work} b={overhead} c={16 * work + overhead}"
                )
                lines[lock_idx + 1] = f"V020_SEC_S_TARGET_INSTALL a=7 b=4 c={fault}"
                obs = self.check(words=words, lines=lines)
                self.assertEqual(obs["target_lock_mask_and_acquire_ns"], 3200)
                self.assertEqual(obs["target_lock_release_and_restore_ns"], 16 * release)
                self.assertEqual(obs["target_lock_overhead_ns"], overhead)
                self.assertEqual(obs["target_lock_closed_new_work"], bool(fault))

    def test_rejects_missing_net_device(self):
        words = w11_words()
        words[138] = 0
        self.rejects("real_net_device", words=words)

    def test_requires_frame_meta_arena_registration(self):
        words = w11_words()
        words[153] = 0
        self.rejects("FrameMeta Arena", words=words)

    def test_multiple_completed_overruns_remain_visible(self):
        words = w11_words()
        words[136:138] = [2, 2]
        words[154:156] = [2, 90_000]
        lines = ["V020_W11_POLICY_LOCK_METER a=2 b=2 c=0"
                 if line.startswith("V020_W11_POLICY_LOCK_METER") else line
                 for line in w11_lines()]
        obs = self.check(words=words, lines=lines)
        self.assertEqual(obs["policy_lock_measured_overruns"], 2)
        self.assertEqual(obs["policy_lock_max_elapsed_ns"], 90_000)
        self.assertEqual(obs["policy_lock_unmeasured"], 0)

    def test_overrun_count_cannot_exceed_non_budget_attempts(self):
        words = w11_words()
        words[136:138] = [2, 2]
        words[154:156] = [3, 90_000]
        self.rejects("policy_lock measured overrun", words=words)

    def test_measured_overrun_must_exceed_the_work_budget(self):
        words = w11_words()
        words[154:156] = [1, 45_000]
        self.rejects("policy_lock measured overrun", words=words)

    def test_meter_rejects_a_run_with_no_settled_measurement(self):
        words = w11_words()
        words[154:156] = [0, 0]
        lines = ["V020_W11_POLICY_LOCK_METER a=0 b=0 c=4"
                 if line.startswith("V020_W11_POLICY_LOCK_METER") else line
                 for line in w11_lines()]
        self.rejects("policy_lock requires a settled measurement", words=words, lines=lines)

    def test_requires_direct_admission_receipt(self):
        lines = [line for line in w11_lines() if not line.startswith("V020_W11_NET_ADMISSION")]
        self.rejects("Admission receipt", lines=lines)

    def test_native_net_requires_both_reset_records_in_one_generation(self):
        prefix = "V020_SEC_D_NET_RESET_PROOF "
        lines = w11_lines()
        self.assertEqual(self.check(lines=lines)["native_net_reset_queue_ids"], [0, 1])
        proof_positions = [index for index, line in enumerate(lines) if line.startswith(prefix)]
        receive, transmit = proof_positions
        self.rejects("reset proof is incomplete", lines=lines[:transmit] + lines[transmit + 1:])
        lines[transmit] = lines[receive]
        self.rejects("wrong generation or readback", lines=lines)

    def test_native_net_requires_terminal_chain_custody_after_reset(self):
        lines = w11_lines()
        self.assertEqual(
            self.check(lines=lines)["native_net_retained_chains"],
            [{"queue_id": 0, "slot": 0, "generation": 1, "state": "published"}],
        )
        row = "V020_SEC_D_NET_RESET_CHAIN_PUBLISHED a=0 b=0 c=1"
        self.rejects("retained chain counts", lines=[line for line in lines if line != row])
        at = lines.index(row)
        self.rejects("retained chain identity", lines=lines[:at] + [row] + lines[at:])

    def test_native_net_rejects_unrepresentable_chain_generation_and_order(self):
        lines = w11_lines()
        proof_at = next(i for i, line in enumerate(lines)
                        if line.startswith("V020_SEC_D_NET_RESET_PROOF "))
        custody = "V020_SEC_D_NET_RESET_CUSTODY a=1 b=1 c=1"
        rx = "V020_SEC_D_NET_RESET_CHAIN_PUBLISHED a=0 b=0 c=1"
        tx = "V020_SEC_D_NET_RESET_CHAIN_COMPLETE a=1 b=2 c=18446744073709551615"
        # The current producer emits both proofs, then custody, then RX/TX
        # chains in ascending slot order, regardless of their retained state.
        proofs = lines[proof_at:proof_at + 2]
        tail = lines[proof_at + 4:]
        prefix = lines[:proof_at]
        good = proofs + [custody, rx, tx]
        self.assertEqual(len(self.check(lines=prefix + good + tail)[
            "native_net_retained_chains"]), 2)
        cases = {
            "generation overflow": proofs + [custody, rx, tx.replace(
                "18446744073709551615", "18446744073709551616")],
            "custody before proofs": [custody] + proofs + [rx, tx],
            "chain before custody": proofs + [rx, custody, tx],
            "TX before RX": proofs + [custody, tx, rx],
            "unknown state": good + ["V020_SEC_D_NET_RESET_CHAIN_UNKNOWN a=1 b=3 c=1"],
            "bare record": good + ["V020_SEC_D_NET_RESET_CHAIN_COMPLETE"],
        }
        for name, records in cases.items():
            with self.subTest(case=name):
                self.rejects("native net retained chain identity|native net reset record order|malformed",
                             lines=prefix + records + tail)

    def test_native_net_reset_binds_terminal_window_and_rejects_truncation(self):
        lines = w11_lines()
        reset = "V020_SEC_D_NET_RESET"
        records = [line for line in lines if line.startswith(reset)]
        remaining = [line for line in lines if not line.startswith(reset)]
        self.assertEqual(len(self.check(lines=lines)["native_net_retained_chains"]), 1)
        cases = {}
        for marker in ("V020_W11_NET_LISTEN", "V020_W11_NET_GUEST_END",
                       "V020_W11_NET_ADMISSION", "V020_W11_NET_RELAY"):
            index = next(i for i, line in enumerate(remaining) if line.startswith(marker))
            cases["reset before " + marker] = remaining[:index] + records + remaining[index:]
        for marker in ("V020_W11_PRODUCTION", "V020_PROD_SCOPE",
                       "V020_PRODUCTION_SKELETON_PASS"):
            index = next(i for i, line in enumerate(remaining) if line.startswith(marker))
            cases["reset after " + marker] = remaining[:index + 1] + records + remaining[index + 1:]
        for suffix in ("", "_PROOF", "_CUSTODY", "_UNCONFIRMED", "_FUTURE a=0 b=0 c=0"):
            cases["unrecognized or truncated " + suffix] = lines + [reset + suffix]
        for marker in ("V020_W11_NET_LISTEN", "V020_W11_NET_GUEST_END"):
            cases["missing " + marker] = [line for line in lines if not line.startswith(marker)]
            cases["truncated extra " + marker] = lines + [marker]
        for name, invalid in cases.items():
            with self.subTest(case=name):
                self.rejects("native net reset|native net terminal|malformed", lines=invalid)

    def test_requires_policy_lock_accounting_consistent(self):
        for at, value in ((135, 0), (137, 3), (136, 1)):
            words = w11_words()
            words[at] = value
            with self.subTest(word=at, value=value):
                self.rejects("policy_lock", words=words)
        words = w11_words()
        words[136:138] = [2, 2]
        lines = ["V020_W11_POLICY_LOCK_METER a=2 b=1 c=1"
                 if line.startswith("V020_W11_POLICY_LOCK_METER") else line
                 for line in w11_lines()]
        self.assertEqual(self.check(words=words, lines=lines)["policy_lock_settled_in_budget"], 2)

    def test_rejects_tls_claim(self):
        words = w11_words()
        words[142] = 1
        self.rejects("tls_echo_turn_verified", words=words)

    def test_rejects_staging_words_in_ga_lane(self):
        for at in (144, 145, 151):
            words = w11_words()
            words[at] = 1
            with self.subTest(word=at):
                self.rejects("staging", words=words)

    def test_rejects_staging_marker_in_ga_lane(self):
        lines = w11_lines()
        lines.insert(-3, "V020_W11_MEDIA_STAGING golden_vector_pending=1")
        self.rejects("staging", lines=lines)

    def test_net_absent_must_agree_with_missing_network_evidence(self):
        lines = w11_lines()
        lines.insert(-3, "V020_W11_NET_ABSENT device=0 tcp_echo=0")
        self.rejects("network absence evidence", lines=lines)

    def test_net_absent_page_is_fail_closed(self):
        # What a -nic none boot really leaves: 138..141 zero, NET_ABSENT on serial.
        words = w11_words()
        words[138:142] = [0, 0, 0, 0]
        lines = [x for x in w11_lines() if not x.startswith("V020_W11_NET_")]
        lines.insert(-3, "V020_W11_NET_ABSENT device=0 tcp_echo=0")
        self.rejects("NIC|NET_ABSENT|real_net_device", words=words, lines=lines)

    def test_bounded_no_peer_has_no_grant(self):
        words = w11_words()
        words[139:143] = [0] * 4
        lines = [line for line in w11_lines() if not line.startswith("V020_W11_NET_")]
        lines.insert(-3, f"V020_W11_NET_NO_PEER a=1 b={v.NET_ACCEPT_TURNS} c=0")
        self.rejects("V020_W11_NET_NO_PEER", words=words, lines=lines)
        words[140] = 1
        self.rejects("valid bounded no-peer outcome", words=words, lines=lines)

    def test_peer_silent_exhausts_handshake_budget(self):
        words = w11_words()
        words[141] = 0
        self.rejects("peer silent", words=words)

    def test_requires_admission_lease(self):
        words = w11_words()
        words[140] = 0
        self.rejects("lease", words=words)

    def test_relay_row_must_match_memory(self):
        lines = [x.replace("c=512", "c=511") if x.startswith("V020_W11_NET_RELAY") else x
                 for x in w11_lines()]
        self.rejects("relay", lines=lines)

    def test_rejects_bad_w11_magic_and_baseline_rows(self):
        # Each word must fail for ITS OWN reason, not an unrelated check.
        for at, value, pattern in ((128, 0, "magic"),
                                   (129, 0, "frame_meta_production_statics"),
                                   (130, 0, "registered static pages"),
                                   (131, 3, "recovery_accumulators"),
                                   (132, 0, "DegradedEvent"),
                                   (133, 0, "word 133"),
                                   (133, 2, "word 133"),
                                   (134, 0, "recovery_pair_facts_staged"),
                                   (143, 0, "staged_boot_epoch")):
            words = w11_words()
            words[at] = value
            with self.subTest(word=at, value=value):
                self.rejects(pattern, words=words)

    def test_frame_meta_rows_row_must_match_word_130(self):
        for row in ("V020_W11_FRAME_META_ROWS a=3672 b=3868 c=196",
                    "V020_W11_FRAME_META_ROWS a=3673 b=3868 c=194",
                    "V020_W11_FRAME_META_ROWS a=3673 b=3600 c=0"):
            lines = [row if x.startswith("V020_W11_FRAME_META_ROWS") else x
                     for x in w11_lines()]
            with self.subTest(row=row):
                self.rejects("FrameMeta rows", lines=lines)
        lines = [x for x in w11_lines() if not x.startswith("V020_W11_FRAME_META_ROWS")]
        self.rejects("FrameMeta rows", lines=lines)

    def test_gate_refusal_counter_is_a_second_signal(self):
        for row in ("V020_W11_RECOVERY_GATE_REJECTS a=0 b=0 c=2",
                    "V020_W11_RECOVERY_GATE_REJECTS a=1 b=1 c=2",
                    "V020_W11_RECOVERY_GATE_REJECTS a=0 b=1 c=1"):
            lines = [row if x.startswith("V020_W11_RECOVERY_GATE_REJECTS") else x
                     for x in w11_lines()]
            with self.subTest(row=row):
                self.rejects("refusal counter", lines=lines)
        lines = [x for x in w11_lines()
                 if not x.startswith("V020_W11_RECOVERY_GATE_REJECTS")]
        self.rejects("refusal counter", lines=lines)

    def test_rejects_nonzero_reserved_tail(self):
        for at in (161, 177, 188, 189, 190, 191, 195, 199, 211, 223, 231, 236, 252,
                   261, 263, 268, 271, 281, 287, 296, 303, 304, 511):
            words = w11_words()
            words[at] = 1
            self.rejects("reserved", words=words)

    def test_unsigned_lane_rejects_each_signed_receipt_word(self):
        # Words 183..187 belong only to the signed receipt view.
        # Reclassifying them must not weaken the inactive-lane rejection.
        for at in range(183, 188):
            with self.subTest(word=at):
                words = w11_words()
                words[at] = 1
                self.rejects("unexpected signed scratch", words=words)

    def test_recovery_handoff_matches_the_parked_cpus(self):
        words = w11_words()
        words[152] = 1
        self.rejects("writer takeover", words=words)
        for row in ("V020_W11_RECOVERY_HANDOFF a=6 b=15 c=15",
                    "V020_W11_RECOVERY_HANDOFF a=14 b=14 c=15"):
            lines = [row if line.startswith("V020_W11_RECOVERY_HANDOFF") else line
                     for line in w11_lines()]
            self.rejects("writer handoff", lines=lines)

    def test_completion_marker_exactly_once_and_matches_memory(self):
        lines = [x for x in w11_lines() if not x.startswith("V020_W11_PRODUCTION")]
        self.rejects("completion marker", lines=lines)
        lines = w11_lines()
        lines.insert(-3, GA_MARKER)
        self.rejects("completion marker", lines=lines)
        lines = [x.replace("tls_echo=0", "tls_echo=1") for x in w11_lines()]
        self.rejects("completion marker", lines=lines)

    def test_wave10_rows_unchanged(self):
        words = w11_words()
        words[14] = 0
        self.rejects("advice-chain", words=words)

    def test_staging_requires_golden_vector_pending(self):
        self.assertTrue(self.check(staging=True)["media_staging_enabled"])
        words = w11_words(staging=True)
        words[151] = 0
        self.rejects("golden_vector_pending", words=words, staging=True)
        lines = [x for x in w11_lines(staging=True)
                 if not x.startswith("V020_W11_MEDIA_STAGING")]
        self.rejects("golden_vector_pending", lines=lines, staging=True)

    def test_scratch_queue_counts_match_both_transfers_and_flush(self):
        lines = w11_lines(staging=True)
        marker = "V020_W11_MEDIA_QUEUE a=279000 b=279000 c=139503"
        observation = self.check(lines=lines + [marker], staging=True)
        self.assertEqual(observation["scratch_virtio_requests_completed"], 279000)
        self.assertEqual(observation["scratch_virtio_doorbells"], 139503)
        for rows in ([marker.replace("b=279000", "b=278999")], [marker, marker]):
            self.rejects("scratch queue requests", lines=lines + rows, staging=True)
        self.assertNotIn("scratch_virtio_requests_completed", self.check(staging=True))

    def test_staging_requires_every_step(self):
        for at in range(144, 151):
            words = w11_words(staging=True)
            words[at] = 0
            with self.subTest(word=at):
                self.rejects("staging", words=words, staging=True)

    def test_staging_requires_snapshot_refusal_on_serial(self):
        lines = [line for line in w11_lines(staging=True)
                 if not line.startswith("V020_W11_MEDIA_SNAPSHOT_0X40")]
        self.rejects("snapshot refusal", lines=lines, staging=True)
        words = w11_words(staging=True)
        words[85] = 0
        self.rejects("return in-vector EAGAIN", words=words, staging=True)

    def test_staging_binds_serial_steps_and_boot_epoch(self):
        lines = [line for line in w11_lines(staging=True)
                 if not line.startswith("V020_W11_MEDIA_STEP")]
        self.rejects("media staging serial steps", lines=lines, staging=True)
        lines[0:0] = [f"V020_W11_MEDIA_STEP a={step} b=1 c={detail}"
                      for step, detail in enumerate((1, 5, 151, 2, 1), start=1)]
        self.rejects("BootEpoch", lines=lines, staging=True)

    def test_staging_rejects_incomplete_line(self):
        lines = w11_lines(staging=True)
        lines.insert(-3, "V020_W11_MEDIA_STAGING_INCOMPLETE step=1")
        self.rejects("INCOMPLETE", lines=lines, staging=True)

    def test_staging_marker_carries_staging_ok(self):
        obs = self.check(staging=True)
        self.assertTrue(obs["w11_completion_marker"].endswith(
            "media_staging_enabled=1 staging_ok=1"))
        # A guest claiming staging_ok=1 in the G-A lane disagrees with memory.
        lines = [x.replace("staging_ok=0", "staging_ok=1") for x in w11_lines()]
        self.rejects("completion marker", lines=lines)

    def test_staging_rejects_media_absent(self):
        lines = w11_lines(staging=True)
        lines.insert(-3, "V020_W11_MEDIA_ABSENT golden_vector_pending=1")
        self.rejects("MEDIA_ABSENT", lines=lines, staging=True)

    def test_authenticated_mode_requires_actual_rng_delivery(self):
        modes = v.Modes(authenticated_net=True)
        self.rejects("VirtIO RNG evidence", modes=modes)
        words = w11_words()
        words[160] = 96
        words[176] = 1
        lines = w11_lines() + [
            "V020_W12_NET_ENTROPY a=8 b=96 c=0",
            "V020_SEC_N_DRBG a=1 b=1024 c=96",
            "V020_SEC_N_SIGNER_SPACE a=65 b=17 c=0",
            "V020_SEC_N_SIGNER_REPLY a=1 b=1 c=1",
            f"V020_SEC_N_VERIFIER_AUTHENTICATED a=1 b={v.QEMU_GATEWAY_IPV4} c=1",
            "V020_SEC_N_SIGNER_DISCARDED a=1 b=1 c=21",
            f"V020_W13_NET_RETIRE a=1 b={v.QEMU_GATEWAY_IPV4} c=1",
        ]
        self.rejects("isolated ingress parser", words=words, lines=lines, modes=modes)
        lines += [
            "V020_SEC_N_PARSER_SPACE a=66 b=6 c=1",
            "V020_SEC_N_PARSER_FRAMES a=13 b=12 c=1",
        ]
        self.rejects("TLS package qualification", words=words, lines=lines, modes=modes)
        lines.insert(lines.index("V020_W11_NET_LISTEN a=7 b=0 c=0"),
                     "V020_SEC_N_PACKAGE_AUTHORITY a=1 b=1 c=1")
        obs = self.check(words=words, lines=lines, modes=modes)
        self.assertEqual(obs["native_parser_accepted_frames"], 12)
        self.assertEqual(obs["tls_drbg_guest_bytes"], 96)
        self.assertEqual(obs["virtio_rng_health_samples"], 1024)
        self.assertEqual(obs["tls_drbg_key_epoch"], 1)
        self.assertEqual(obs["native_admission_retirements"], 1)
        self.assertEqual(obs["native_signer_asid"], 65)
        self.assertEqual(obs["native_signer_certificate_verifies"], 1)
        self.assertEqual(obs["native_verifier_authenticated_connections"], 1)
        self.assertFalse(obs["tls_echo_turn_verified"], "page evidence alone cannot prove TLS")
        self.rejects("unexpected authenticated RNG", words=words, lines=lines)
        self.rejects("seeded DRBG evidence", words=words,
                     lines=[line for line in lines if "SEC_N_DRBG" not in line], modes=modes)
        self.rejects("CertificateVerify signer reply", words=words,
                     lines=[line for line in lines if "SIGNER_REPLY" not in line], modes=modes)
        self.rejects("TLS verifier completion", words=words,
                     lines=[line for line in lines if "VERIFIER_AUTHENTICATED" not in line], modes=modes)

    def test_authenticated_rng_rejects_unsealed_or_inconsistent_delivery(self):
        modes = v.Modes(authenticated_net=True)
        for count, serial_count, failed in ((0, 96, 0), (96, 0, 0),
                                            (96, 104, 0), (96, 96, 1),
                                            (31, 31, 0)):
            with self.subTest(count=count, serial_count=serial_count, failed=failed):
                words = w11_words()
                words[160] = count
                words[176] = 1
                lines = w11_lines() + [
                    f"V020_W12_NET_ENTROPY a=8 b={serial_count} c={failed}",
                    f"V020_W13_NET_RETIRE a=1 b={v.QEMU_GATEWAY_IPV4} c=1",
                ]
                self.rejects("matching VirtIO RNG evidence", words=words,
                             lines=lines, modes=modes)

    def test_authenticated_eof_keeps_the_admission_credit(self):
        words = w11_words()
        words[160] = 96
        lines = [
            "V020_W11_NET_GUEST_END a=0 b=1 c=0"
            if line.startswith("V020_W11_NET_GUEST_END") else line
            for line in w11_lines()
        ] + [
            "V020_W12_NET_ENTROPY a=8 b=96 c=0",
            "V020_SEC_N_DRBG a=1 b=1024 c=96",
            "V020_SEC_N_SIGNER_SPACE a=65 b=17 c=0",
            "V020_SEC_N_SIGNER_REPLY a=1 b=1 c=1",
            f"V020_SEC_N_VERIFIER_AUTHENTICATED a=1 b={v.QEMU_GATEWAY_IPV4} c=1",
            "V020_SEC_N_SIGNER_DISCARDED a=1 b=1 c=21",
        ]
        lines += [
            "V020_SEC_N_PARSER_SPACE a=66 b=6 c=1",
            "V020_SEC_N_PARSER_FRAMES a=10 b=10 c=0",
        ]
        lines.insert(lines.index("V020_W11_NET_LISTEN a=7 b=0 c=0"),
                     "V020_SEC_N_PACKAGE_AUTHORITY a=1 b=1 c=1")
        modes = v.Modes(authenticated_net=True, orderly_close=False)
        self.assertEqual(self.check(words=words, lines=lines, modes=modes)["native_admission_retirements"], 0)
        self.rejects("retirement proof", words=words, lines=lines, modes=v.Modes(authenticated_net=True))
        words[176] = 1
        lines.append(f"V020_W13_NET_RETIRE a=1 b={v.QEMU_GATEWAY_IPV4} c=1")
        self.rejects("retirement proof", words=words, lines=lines, modes=modes)

    def test_unqualified_packages_fence_device_and_listener(self):
        modes = v.Modes(authenticated_net=True)
        words = w11_words()
        words[138:143] = [0] * 5
        lines = [line for line in w11_lines()
                 if not line.startswith(("V020_W11_NET_", "V020_SEC_D_NET_RESET_"))]
        lines += ["V020_SEC_N_PACKAGE_REJECTED a=1 b=1 c=0"]
        self.rejects("V020_SEC_N_PACKAGE_REJECTED", words=words, lines=lines, modes=modes)
        lines += ["V020_W11_NET_LISTEN a=7 b=0 c=0"]
        self.rejects("before device ownership", words=words, lines=lines, modes=modes)

    def test_rng_missing_cannot_fall_back_to_listening(self):
        modes = v.Modes(authenticated_net=True)
        words = w11_words()
        words[139:143] = [0] * 4
        lines = [line for line in w11_lines() if not line.startswith("V020_W11_NET_")]
        lines += ["V020_W12_NET_ENTROPY_UNAVAILABLE a=1 b=0 c=0"]
        self.rejects("V020_W12_NET_ENTROPY_UNAVAILABLE", words=words, lines=lines, modes=modes)
        lines += ["V020_W11_NET_LISTEN a=7 b=0 c=0"]
        self.rejects("inconsistent refusal", words=words, lines=lines, modes=modes)

    def test_live_observations_require_protected_role_readback(self):
        modes = v.Modes(live_control=True)
        words = w11_words()
        words[164:168] = [5, 4, 1, 3]
        words[178:181] = [3, 3, 1]
        lines = w11_lines() + [
            "V020_W12_LIVE_SNAPSHOT a=5 b=4 c=17",
            "V020_W12_VOLATILE_AUDIT a=11 b=1 c=1",
            "V020_W12_CONTROL_UNREADY a=3 b=0 c=0",
            "V020_W13_AUDIT_SESSION a=3 b=3 c=1",
        ]
        obs = self.check(words=words, lines=lines, modes=modes)
        self.assertEqual(obs["volatile_audit_sequence"], 1)
        self.assertEqual(obs["volatile_audit_released"], 3)
        self.rejects("consume and acknowledge", words=words, lines=lines[:-1], modes=modes)
        words[179] = 2
        self.rejects("consume and acknowledge", words=words, lines=lines, modes=modes)
        words[179] = 3
        words[164] = 7
        self.rejects("authorized D01", words=words, lines=lines, modes=modes)

    def test_signed_scratch_needs_the_selected_epoch_and_scope(self):
        words = w11_words(staging=True)
        words[181:188] = [1, 1, 1, 2, 3, 4, 5]
        lines = w11_lines(staging=True) + [
            "V020_W23_RECEIPT_VIEW a=1 b=7 c=2",
            "V020_W13_SIGNED_SCRATCH a=1 b=1 c=0",
            "V020_W13_MEDIA_SCOPE test_key=true format_golden=false signed_config=true",
        ]
        modes = v.Modes(signed_media=True)
        self.rejects("confirmed TLS boot binding", words=words, lines=lines,
                     staging=True, modes=modes)
        lines.insert(lines.index("V020_W11_NET_LISTEN a=7 b=0 c=0"),
                     "V020_SEC_N_CONFIRMED_BOOT a=1 b=1 c=1")
        obs = self.check(words=words, lines=lines, staging=True, modes=modes)
        self.assertTrue(obs["signed_test_config_verified"])
        self.assertEqual(obs["signed_config_bound_boot_epoch"], 1)
        self.assertEqual(obs["native_tls_confirmed_boot_epoch"], 1)
        self.assertEqual(obs["signed_receipt_view_sha256"],
                         b"".join(word.to_bytes(8, "little") for word in (2, 3, 4, 5)).hex())
        self.rejects("signed receipt view", words=words,
                     lines=[line for line in lines if not line.startswith("V020_W23_RECEIPT_VIEW")],
                     staging=True, modes=modes)
        words[183] = 2
        self.rejects("signed receipt view", words=words, lines=lines, staging=True, modes=modes)
        words[183] = 1
        self.rejects("unexpected signed scratch", words=words, lines=lines, staging=True)
        self.rejects("signed scratch test scope", words=words, lines=lines[:-1], staging=True, modes=modes)
        words[182] = 2
        self.rejects("signed scratch verdict and BootEpoch", words=words, lines=lines, staging=True, modes=modes)

    def test_signed_reopen_requires_the_current_network_reset_epoch(self):
        modes = v.Modes(media_reopen=True, signed_media=True)
        words = w11_words(staging=True)
        words[145] = 0
        words[148] = 2
        words[162:164] = [1, 1]
        words[181:188] = [1, 2, 2, 2, 3, 4, 5]
        lines = w11_lines(staging=True)
        replacements = {
            "V020_W11_MEDIA_STEP a=4 b=1 c=1": "V020_W11_MEDIA_STEP a=4 b=1 c=2",
            "V020_W12_MEDIA_EPOCH a=0 b=1 c=0": "V020_W12_MEDIA_EPOCH a=1 b=2 c=1",
            "V020_W11_MEDIA_IO a=135359 b=4138 c=6": "V020_W11_MEDIA_IO a=8261 b=15 c=5",
        }
        lines = [replacements.get(line, line) for line in lines] + [
            "V020_W23_RECEIPT_VIEW a=2 b=7 c=2",
            "V020_W13_SIGNED_SCRATCH a=1 b=2 c=1",
            "V020_W13_MEDIA_SCOPE test_key=true format_golden=false signed_config=true",
        ]
        lines.insert(lines.index("V020_W11_NET_LISTEN a=7 b=0 c=0"),
                     "V020_SEC_N_CONFIRMED_BOOT a=2 b=1 c=1")
        self.rejects("wrong generation", words=words, lines=lines, staging=True, modes=modes)
        prefix = "V020_SEC_D_NET_RESET_PROOF "
        for index, line in enumerate(lines):
            if line.startswith(prefix):
                encoded = bytearray.fromhex(line.removeprefix(prefix))
                struct.pack_into("<Q", encoded, 8, 2)
                lines[index] = prefix + encoded.hex()
            elif line.startswith("V020_SEC_D_NET_RESET_CUSTODY "):
                lines[index] = "V020_SEC_D_NET_RESET_CUSTODY a=2 b=1 c=0"
        self.assertEqual(self.check(words=words, lines=lines, staging=True, modes=modes)
                         ["native_net_reset_boot_epoch"], 2)
        listen = "V020_W11_NET_LISTEN a=7 b=0 c=0"
        lines.remove(listen)
        lines.insert(0, listen)
        self.rejects("before durable BootEpoch", words=words, lines=lines, staging=True, modes=modes)

    def test_signed_receipt_view_host_disk_hash_rejects_modified_or_short_image(self):
        # Synthetic sparse file, not evidence of a native device run.
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "receipt-view.raw"
            offset = (media.DATA_START + 1) * media.BLOCK_BYTES
            image = bytes([0x5a]) * (7 * media.BLOCK_BYTES)
            expected = hashlib.sha256(image).hexdigest()
            with disk.open("wb") as stream:
                stream.seek(offset)
                stream.write(image)
            self.assertEqual(media.verify_signed_receipt_view(disk, expected), expected)
            with disk.open("r+b") as stream:
                stream.seek(offset + 6 * media.BLOCK_BYTES)
                stream.write(b"\\x01")
            with self.assertRaisesRegex(ValueError, "differs from actual scratch media"):
                media.verify_signed_receipt_view(disk, expected)
            with disk.open("r+b") as stream:
                stream.truncate(offset + len(image) - 1)
            with self.assertRaisesRegex(ValueError, "short signed receipt/index image"):
                media.verify_signed_receipt_view(disk, expected)

    def test_frame_pool_requires_conservation_and_matching_uart(self):
        modes = v.Modes(frame_pool=True)
        self.rejects("native FrameMeta pool", modes=modes)
        words = w11_words()
        words[192:195] = [1, 4, 4]
        lines = w11_lines() + ["V020_W14_FRAME_POOL a=1 b=4 c=4"]
        obs = self.check(words=words, lines=lines, modes=modes)
        self.assertEqual(obs["frame_pool_free_after_revoke"], 4)
        self.rejects("native FrameMeta pool", words=words, lines=lines[:-1], modes=modes)
        self.rejects("unexpected FrameMeta pool", words=words, lines=lines)
        words[194] = 3
        self.rejects("native FrameMeta pool", words=words, lines=lines, modes=modes)

    def test_snapshot_envelopes_require_all_four_bound_to_generation_one(self):
        modes = v.Modes(media_envelopes=True)
        staging_lines = [line.replace("b=4138 c=6", "b=4142 c=6")
                         if line.startswith("V020_W11_MEDIA_IO ") else line
                         for line in w11_lines(staging=True)]
        self.rejects("snapshot envelope evidence", lines=staging_lines, staging=True, modes=modes)
        words = w11_words(staging=True)
        words[196:199] = [4, 1, 1]
        marker = "V020_W14_SNAPSHOT_ENVELOPES a=4 b=1 c=1"
        lines = staging_lines + [marker]
        obs = self.check(words=words, lines=lines, staging=True, modes=modes)
        self.assertEqual(obs["snapshot_envelopes_verified"], 4)
        self.rejects("unexpected snapshot envelope", words=words,
                     lines=w11_lines(staging=True) + [marker], staging=True)
        words[197] = 2
        self.rejects("snapshot envelope evidence", words=words, lines=lines, staging=True, modes=modes)

    def test_unified_mount_requires_eight_disk_objects_and_conservation(self):
        modes = v.Modes(media_unified=True)
        words = w11_words(staging=True)
        words[196:199] = [4, 1, 1]
        lines = [
            line.replace("b=4138 c=6", "b=4276 c=6").replace(
                "V020_W11_MEDIA_STEP a=2 b=1 c=5", "V020_W11_MEDIA_STEP a=2 b=1 c=9")
            for line in w11_lines(staging=True)
        ] + ["V020_W14_SNAPSHOT_ENVELOPES a=4 b=1 c=1"]
        self.rejects("unified mount requires eight", words=words, lines=lines, staging=True, modes=modes)
        words[208:211] = [8, 151, 152]
        lines.append("V020_W15_UNIFIED_MOUNT a=8 b=151 c=152")
        obs = self.check(words=words, lines=lines, staging=True, modes=modes)
        self.assertEqual(obs["unified_mount_system_blocks"], 151)
        self.assertEqual(obs["unified_mount_data_blocks"], 152)
        words[210] = 151
        self.rejects("unified mount requires eight", words=words, lines=lines, staging=True, modes=modes)

    def test_snapshot_catalog_evidence_requires_mounted_epoch_and_real_denials(self):
        modes = v.Modes(snapshot_catalog=True)
        self.rejects("snapshot catalog", staging=True, modes=modes)
        words = w11_words(staging=True)
        words[224:231] = [1, 1, 2, 1, 7, 1, 3]
        digest = bytes(range(32))
        words[232:236] = struct.unpack("<4Q", digest)
        lines = w11_lines(staging=True) + [
            "V020_W16_CATALOG a=1 b=1 c=2",
            "V020_W16_CATALOG_CHECKS a=1 b=7 c=1",
            "V020_W16_CATALOG_BINDING a=3 b=1 c=1",
        ]
        obs = self.check(words=words, lines=lines, staging=True, modes=modes)
        self.assertEqual(obs["snapshot_catalog_sha256"], digest.hex())
        self.assertEqual(obs["snapshot_catalog_lists"], 2)
        self.assertEqual(obs["snapshot_catalog_service_generation"], 3)
        self.rejects("unexpected snapshot catalog", words=words, lines=lines, staging=True)
        words[224] = 2
        self.rejects("snapshot catalog", words=words, lines=lines, staging=True, modes=modes)
        words[224] = 1
        words[228] = 6
        self.rejects("snapshot catalog", words=words, lines=lines, staging=True, modes=modes)
        words[228] = 7
        words[230] = 1
        self.rejects("snapshot catalog", words=words, lines=lines, staging=True, modes=modes)

    def test_staged_file_evidence_binds_epoch_owner_and_result_custody(self):
        import hashlib

        digest = hashlib.sha256(b"CyxiaOS V0.20 signed scratch\n").digest()
        words = [0] * 512
        words[148] = 2
        words[240:248] = [2, 1, 1, 3, 49484, 1, 255, 3]
        words[248:252] = struct.unpack("<4Q", digest)
        lines = ["V020_W18_FILE_READ a=2 b=3 c=49484",
                 "V020_W18_FILE_CHECKS a=255 b=1 c=3",
                 "V020_W18_FILE_OWNER a=1 b=1 c=11"]
        evidence = v.file_read_evidence(words, lines, True)
        self.assertEqual(evidence["file_read_sha256"], digest.hex())
        self.assertEqual(evidence["file_read_acks"], 3)
        with self.assertRaisesRegex(ValueError, "unexpected staged file"):
            v.file_read_evidence(words, lines, False)
        for word, message in ((240, "operation"), (241, "owner"), (243, "operation"),
                              (244, "operation"), (245, "replay"), (246, "refusal"),
                              (247, "ACK"), (248, "digest")):
            with self.subTest(word=word):
                tampered = words.copy()
                tampered[word] ^= 1
                with self.assertRaisesRegex(ValueError, message):
                    v.file_read_evidence(tampered, lines, True)

    def test_snapshot_read_evidence_binds_epochs_denials_and_slot_digest(self):
        words = [0] * 512
        words[148] = words[224] = words[240] = 2
        words[256:261] = [2, 1, 1, 31, 1]
        digest = bytes(range(32))
        words[264:268] = struct.unpack("<4Q", digest)
        lines = ["V020_W19_SNAPSHOT_READ a=2 b=1 c=1", "V020_W19_SNAPSHOT_CHECKS a=31 b=1 c=0"]
        self.assertEqual(v.snapshot_read_evidence(words, lines, True), {
            "snapshot_read_boot_epoch": 2,
            "snapshot_read_query_missing": 1,
            "snapshot_read_history_missing": 1,
            "snapshot_read_denials_mask": 31,
            "snapshot_read_stale_checks": 1,
            "snapshot_read_slot_sha256": digest.hex(),
        })
        for offset, message in (
            (148, "BootEpochs"), (224, "BootEpochs"), (240, "BootEpochs"), (256, "BootEpochs"),
            (257, "missing QUERY"), (258, "missing HISTORY_OPEN"),
            (259, "denial checks"), (260, "stale HISTORY_OPEN"),
        ):
            with self.subTest(offset=offset):
                modified = words.copy()
                modified[offset] ^= 1
                with self.assertRaisesRegex(ValueError, message):
                    v.snapshot_read_evidence(modified, lines, True)
        with self.assertRaisesRegex(ValueError, "missing QUERY"):
            v.snapshot_read_evidence(words, lines + lines[:1], True)
        with self.assertRaisesRegex(ValueError, "denial checks"):
            v.snapshot_read_evidence(words, lines[:1] + [lines[1].replace("c=0", "c=1")], True)
        words[264:268] = [0] * 4
        with self.assertRaisesRegex(ValueError, "SlotStore digest"):
            v.snapshot_read_evidence(words, lines, True)

    def test_inactive_snapshot_read_rejects_sealed_and_serial_evidence(self):
        for offset in (256, 264):
            with self.subTest(offset=offset):
                words = w11_words()
                words[offset] = 1
                self.rejects("unexpected snapshot read evidence", words=words)
        for line in ("V020_W19_SNAPSHOT_READ a=1 b=1 c=1", "V020_W19_SNAPSHOT_CHECKS"):
            with self.subTest(line=line):
                self.rejects("unexpected snapshot read evidence", lines=w11_lines() + [line])

    def test_inactive_file_sessions_reject_sealed_and_serial_evidence(self):
        words = w11_words()
        words[272] = 1
        self.rejects("unexpected file session evidence", words=words)
        for line in ("V020_W20_FILE_HANDLES a=1 b=4 c=5", "V020_W20_FILE_CHECKS"):
            with self.subTest(line=line):
                self.rejects("unexpected file session evidence", lines=w11_lines() + [line])

    def test_inactive_file_volatile_write_rejects_sealed_and_serial_evidence(self):
        words = w11_words()
        words[288] = 1
        self.rejects("unexpected file volatile write evidence", words=words)
        for line in ("V020_W21_WRITE a=1 b=768 c=2", "V020_W21_WRITE_CHECKS"):
            with self.subTest(line=line):
                self.rejects("unexpected file volatile write evidence", lines=w11_lines() + [line])

    def test_reopen_needs_prior_epoch_and_cannot_claim_format(self):
        modes = v.Modes(media_reopen=True)
        words = w11_words(staging=True)
        words[145] = 0
        words[148] = 2
        words[162:164] = [1, 1]
        lines = [
            line.replace("b=1 c=1", "b=1 c=2")
            if line.startswith("V020_W11_MEDIA_STEP a=4 ") else line
            for line in w11_lines(staging=True)
        ]
        replacements = {
            "V020_W12_MEDIA_EPOCH a=0 b=1 c=0": "V020_W12_MEDIA_EPOCH a=1 b=2 c=1",
            "V020_W11_MEDIA_IO a=135359 b=4138 c=6": "V020_W11_MEDIA_IO a=8261 b=15 c=5",
        }
        lines = [replacements.get(line, line) for line in lines]
        obs = self.check(words=words, lines=lines, staging=True, modes=modes)
        self.assertEqual((obs["staging_previous_epoch"], obs["staging_confirmed_epoch"]), (1, 2))
        words[145] = 1
        self.rejects("staging steps", words=words, lines=lines, staging=True, modes=modes)
        words[145] = 0
        lines = [line.replace("b=15 c=5", "b=15 c=0") for line in lines]
        self.rejects("writes and flushes", words=words, lines=lines, staging=True, modes=modes)

    def test_fsync_reopen_counts_nonzero_log_blocks(self):
        modes = v.Modes(fsync_scratch=True, media_reopen=True)
        words = w11_words(staging=True)
        words[145] = 0
        words[148] = 2
        words[162:164] = [1, 1]
        lines = [v.STAGING_MARKER, "V020_W12_MEDIA_EPOCH a=1 b=2 c=1",
                 f"V020_W11_MEDIA_SNAPSHOT_0X40 a=3 b={v.EAGAIN_RESULT} c=0"]
        lines += [f"V020_W11_MEDIA_STEP a={index} b=1 c={detail}"
                  for index, detail in enumerate((1, 6, 151, 2, 1), start=1)]
        with tempfile.TemporaryDirectory() as temp:
            disk = Path(temp) / "fsync.raw"
            for size, seq, lsn, contents, retired in (
                (29, 7, fsync.LEGACY_FINAL_LSN, fsync.FINAL, 24),
                (29, 7, fsync.FINAL_LSN, fsync.FINAL, 28),
                (fsync.BLOCK, 49, fsync.FINAL_LSN, b"x" * fsync.BLOCK, 29),
                (fsync.BLOCK + 1, 49, fsync.GROWTH_FINAL_LSN,
                 (b"x" * (fsync.BLOCK + 1)).ljust(2 * fsync.BLOCK, b"\0"), 31),
            ):
                with self.subTest(size=size, lsn=lsn):
                    log = fsync.boot_one_log(lsn, contents, size, seq)
                    with disk.open("wb") as image:
                        image.seek(fsync.FIRST * fsync.BLOCK)
                        span = (media.FSYNC_LOG_END - fsync.FIRST) * fsync.BLOCK
                        image.write(log.ljust(span, b"\0"))
                    pending = media.count_fsync_retirement_blocks(disk)
                    self.assertEqual(pending, retired)
                    recovered = lines + [f"V020_FSYNC_RECOVERED a=2 b={lsn} c={seq}"]
                    writes = 14 + retired + 2 * (lsn == fsync.GROWTH_FINAL_LSN)
                    io = f"V020_W11_MEDIA_IO a=20950 b={writes} c=5"
                    v.check_w11_staging(tuple(words), recovered + [io], b"", True, 3, modes,
                                        pending_fsync_blocks=pending)
                    off_by_one = f"V020_W11_MEDIA_IO a=20950 b={writes - 1} c=5"
                    with self.assertRaisesRegex(ValueError, "writes and flushes"):
                        v.check_w11_staging(tuple(words), recovered + [off_by_one], b"", True,
                                            3, modes, pending_fsync_blocks=pending)

    def test_fsync_resume_initial_checkpoint_retirement_checks_remaining_writes(self):
        modes = v.Modes(fsync_scratch=True, media_reopen=True)
        words = w11_words(staging=True)
        words[145:151] = [0, 1, 1, 2, 1, 1]
        words[162:164] = [1, 1]
        lines = [v.STAGING_MARKER, "V020_W12_MEDIA_EPOCH a=1 b=2 c=1",
                 "V020_FSYNC_RECOVERED a=2 b=21 c=7",
                 f"V020_W11_MEDIA_SNAPSHOT_0X40 a=3 b={v.EAGAIN_RESULT} c=0"]
        lines += [f"V020_W11_MEDIA_STEP a={index} b=1 c={detail}"
                  for index, detail in enumerate((2, 6, 151, 2, 1), start=1)]
        for pending in (0, 1, 28):
            with self.subTest(pending=pending):
                reported = lines + [f"V020_FSYNC_CHECKPOINT_RETIRE a=1 b=21 c={pending}",
                                    f"V020_W11_MEDIA_IO a=4288 b={6 + pending} "
                                    f"c={3 + int(pending != 0)}"]
                v.check_w11_staging(tuple(words), reported, b"", True, 3, modes,
                                    pending_fsync_blocks=pending)
                with self.assertRaisesRegex(ValueError, "retirement differs"):
                    v.check_w11_staging(tuple(words), reported, b"", True, 3, modes,
                                        pending_fsync_blocks=pending + 1)

    def test_fsync_third_boot_keeps_original_receipt(self):
        modes = v.Modes(fsync_scratch=True, media_reopen=True)
        words = w11_words(staging=True)
        words[145:151] = [0, 1, 1, 3, 1, 1]
        words[162:164] = [1, 2]
        lines = [v.STAGING_MARKER, "V020_W12_MEDIA_EPOCH a=2 b=3 c=1",
                 "V020_FSYNC_RECOVERED a=3 b=21 c=49",
                 "V020_FSYNC_RECEIPT_ABI a=3 b=11 c=1",
                 "V020_W11_MEDIA_IO a=20950 b=15 c=5",
                 f"V020_W11_MEDIA_SNAPSHOT_0X40 a=3 b={v.EAGAIN_RESULT} c=0"]
        lines += [f"V020_W11_MEDIA_STEP a={index} b=1 c={detail}"
                  for index, detail in enumerate((2, 6, 151, 3, 1), start=1)]
        result = v.check_w11_staging(tuple(words), lines, b"", True, 3, modes,
                                     pending_fsync_blocks=4, expected_fsync_epoch=3)
        self.assertEqual(result["native_file_receipt_query"]["boot_epoch"], 3)

    def test_fsync_bound_reopen_confirms_only_unknown_query(self):
        modes = v.Modes(fsync_scratch=True, fsync_bound=True, media_reopen=True)
        words = w11_words(staging=True)
        words[145:151] = [0, 1, 1, 2, 1, 1]
        words[162:164] = [1, 1]
        lines = [v.STAGING_MARKER, "V020_W12_MEDIA_EPOCH a=1 b=2 c=1",
                 "V020_FSYNC_UNKNOWN_RECOVERED a=2 b=14 c=49",
                 "V020_FSYNC_RECEIPT_ABI a=2 b=11 c=1",
                 "V020_W11_MEDIA_IO a=20950 b=30 c=5",
                 f"V020_W11_MEDIA_SNAPSHOT_0X40 a=3 b={v.EAGAIN_RESULT} c=0"]
        lines += [f"V020_W11_MEDIA_STEP a={index} b=1 c={detail}"
                  for index, detail in enumerate((1, 6, 151, 2, 1), start=1)]
        result = v.check_w11_staging(tuple(words), lines, b"", True, 3, modes,
                                     pending_fsync_blocks=18, expected_fsync_epoch=2)
        self.assertEqual(result["native_file_receipt_query"]["boot_epoch"], 2)


class FileSessionsEvidence(unittest.TestCase):
    def setUp(self):
        self.words = [0] * 512
        self.words[148] = self.words[240] = 2
        self.words[272:281] = [2, 4, 5, 3, 1, 2, 12, 127, 15]
        self.lines = ["V020_W20_FILE_HANDLES a=2 b=4 c=5",
                      "V020_W20_FILE_IO a=3 b=1 c=2",
                      "V020_W20_FILE_CHECKS a=12 b=127 c=15"]

    def test_reports_exact_file_session_counts_and_masks(self):
        self.assertEqual(v.file_sessions_evidence(self.words, self.lines, True), {
            "file_session_boot_epoch": 2,
            "file_session_peak_handles": 4,
            "file_session_opens": 5,
            "file_session_reads": 3,
            "file_session_closes": 1,
            "file_session_replays": 2,
            "file_session_acks": 12,
            "file_session_denials_mask": 127,
            "file_session_revoked_mask": 15,
        })

    def test_volatile_write_consumes_three_prior_acks(self):
        with self.assertRaisesRegex(ValueError, "counts, denials or revocations"):
            v.file_sessions_evidence(self.words, self.lines, True, file_volatile_write=True)
        self.words[278] = 9
        self.lines[2] = self.lines[2].replace("a=12", "a=9")
        self.assertEqual(v.file_sessions_evidence(
            self.words, self.lines, True, file_volatile_write=True,
        )["file_session_acks"], 9)
        with self.assertRaisesRegex(ValueError, "counts, denials or revocations"):
            v.file_sessions_evidence(self.words, self.lines, True)

    def test_every_sealed_word_is_checked(self):
        for indexes, message in (
            ((148, 240, 272), "BootEpochs"),
            (range(273, 281), "counts, denials or revocations"),
            (range(281, 288), "reserved"),
        ):
            for offset in indexes:
                with self.subTest(offset=offset):
                    changed = self.words.copy()
                    changed[offset] ^= 1
                    with self.assertRaisesRegex(ValueError, message):
                        v.file_sessions_evidence(changed, self.lines, True)

    def test_rejects_missing_duplicate_and_conflicting_serial_rows(self):
        for lines in (self.lines[:-1], self.lines + self.lines[:1],
                      self.lines[:2] + [self.lines[2].replace("c=15", "c=14")],
                      self.lines + ["V020_W20_FILE_UNKNOWN"]):
            with self.subTest(lines=lines):
                with self.assertRaisesRegex(ValueError, "serial rows"):
                    v.file_sessions_evidence(self.words, lines, True)

    def test_rejected_media_requires_no_file_session_evidence(self):
        report = {
            "status": "FAIL",
            "error": "ValueError: guest reported V020_W11_MEDIA_STAGING_INCOMPLETE: a staging step failed",
            "scratch_before_sha256": "unchanged",
            "scratch_disk": {"scratch_after_sha256": "unchanged"},
        }
        lines = ["V020_W11_MEDIA_STAGING_INCOMPLETE step=2", "V020_W11_MEDIA_IO a=1 b=0 c=0"]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            page = output / "native-page.bin"
            page.write_bytes(bytes(4096))
            media.require_read_only_refusal(report, lines, output, 2)
            with self.assertRaisesRegex(ValueError, "unexpected file session evidence"):
                media.require_read_only_refusal(report, lines + self.lines[:1], output, 2)
            page.write_bytes(struct.pack("<512Q", *self.words))
            with self.assertRaisesRegex(ValueError, "unexpected file session evidence"):
                media.require_read_only_refusal(report, lines, output, 2)

    def test_reopen_summarizes_file_sessions_from_both_boots(self):
        def boot(_elf, output, _timeout, *, modes, **_):
            if output.name == "unsigned-fixture":
                self.assertEqual(modes, v.Modes(media_unified=True, live_control=True))
                return {"status": "PASS", "scratch_disk": {"scratch_after_sha256": "unsigned"}}
            if output.name in ("reopen-blank", "reopen-unsigned"):
                step = 1 if output.name == "reopen-blank" else 2
                output.mkdir()
                (output / "serial.txt").write_text(
                    f"V020_W11_MEDIA_STAGING_INCOMPLETE step={step}\n"
                    "V020_W11_MEDIA_IO a=1 b=0 c=0\n"
                    "V020_W13_SIGNED_SCRATCH a=0 b=0 c=0\n"
                    "V020_W14_SNAPSHOT_ENVELOPES a=0 b=0 c=0\n"
                    "V020_W15_UNIFIED_MOUNT a=0 b=0 c=0\n"
                )
                (output / "native-page.bin").write_bytes(bytes(4096))
                return {
                    "status": "FAIL",
                    "error": "ValueError: guest reported V020_W11_MEDIA_STAGING_INCOMPLETE: a staging step failed",
                    "scratch_before_sha256": "unsigned",
                    "scratch_disk": {"scratch_after_sha256": "unsigned"},
                }
            epoch = 2 if modes.media_reopen else 1
            words = self.words.copy()
            words[148] = words[240] = words[272] = epoch
            lines = [self.lines[0].replace("a=2", f"a={epoch}"), *self.lines[1:]]
            if modes.file_volatile_write:
                words[278] = 9
                lines[2] = lines[2].replace("a=12", "a=9")
                write_words, write_lines = volatile_write_fixture(epoch)
                words[288:304] = write_words[288:304]
                lines.extend(write_lines)
            return {
                "status": "PASS",
                "scratch_before_sha256": str(epoch - 1),
                "scratch_disk": {"scratch_after_sha256": str(epoch)},
                "snapshot_envelope_disk": {"objects": {}, "system_inodes": 8, "snapshot_blocks": 4,
                                           "file_read_sha256": "file", "file_read_dirent_sha256": "dirent"},
                "observations": {"staging_confirmed_epoch": epoch, "file_read_calls": 3,
                                 **v.file_sessions_evidence(words, lines, True,
                                                            file_volatile_write=modes.file_volatile_write),
                                 **v.file_volatile_write_evidence(words, lines, modes.file_volatile_write)},
            }

        for volatile_write, session_acks in ((False, 12), (True, 9)):
            modes = v.Modes(media_reopen=True, signed_media=True, media_unified=True, live_control=True,
                            file_read=True, file_sessions=True, file_volatile_write=volatile_write)
            with (self.subTest(volatile_write=volatile_write), tempfile.TemporaryDirectory() as directory,
                  patch.object(media, "create_scratch"), patch.object(media, "verify_envelope_rejections"),
                  patch.object(media, "verify_unified_rejections"), patch.object(media, "verify_file_rejection"),
                  patch.object(media, "verify_file_acl_rejection") as reject_acl):
                report = media.run_media_reopen(boot, Path("fresh.elf"), Path("reopen.elf"),
                                                Path(directory) / "out", 120, modes, Path("unsigned.elf"))
                self.assertEqual(report["status"], "PASS", report.get("error"))
                self.assertEqual(report["file_session_boot_epoch_per_boot"], [1, 2])
                self.assertEqual(report["file_session_peak_handles_per_boot"], [4, 4])
                self.assertEqual(report["file_session_revoked_mask_per_boot"], [15, 15])
                self.assertEqual(report["file_session_acks_per_boot"], [session_acks] * 2)
                self.assertEqual(report["file_session_acks_total"], session_acks * 2)
                self.assertIs(report["file_volatile_write_mode"], volatile_write)
                if volatile_write:
                    reject_acl.assert_called_once()
                    self.assertTrue(report["file_volatile_write_acl_mismatch_refused_without_write"])
                    self.assertEqual(report["file_volatile_write_boot_epoch_per_boot"], [1, 2])
                    self.assertEqual(report["file_volatile_write_owner_rights_per_boot"], [768, 768])
                    self.assertEqual(report["file_volatile_write_last_write_seq_per_boot"], [2, 2])
                    self.assertEqual(report["file_volatile_write_acks_per_boot"], [9, 9])
                    self.assertEqual(report["file_volatile_write_acks_total"], 18)
                    self.assertEqual(report["file_read_sha256"], "file")
                else:
                    reject_acl.assert_not_called()
                    self.assertNotIn("file_volatile_write_acks_total", report)


class FileVolatileWriteEvidence(unittest.TestCase):
    def setUp(self):
        self.words, self.lines = volatile_write_fixture(2)

    def test_reports_exact_volatile_write_counters(self):
        self.assertEqual(v.file_volatile_write_evidence(self.words, self.lines, True), {
            "file_volatile_write_boot_epoch": 2,
            "file_volatile_write_owner_rights": 768,
            "file_volatile_write_writes": 2,
            "file_volatile_write_last_write_seq": 2,
            "file_volatile_write_reads": 2,
            "file_volatile_write_replays": 1,
            "file_volatile_write_denials_mask": 15,
            "file_volatile_write_acks": 9,
        })

    def test_every_sealed_word_is_checked(self):
        for indexes, message in (
            ((148, 240, 288), "BootEpochs"),
            ((289,), "owner rights"),
            (range(290, 296), "counts, sequence or denials"),
            (range(296, 304), "reserved"),
        ):
            for offset in indexes:
                with self.subTest(offset=offset):
                    changed = self.words.copy()
                    changed[offset] ^= 1
                    with self.assertRaisesRegex(ValueError, message):
                        v.file_volatile_write_evidence(changed, self.lines, True)

    def test_rejects_missing_duplicate_conflicting_and_unknown_serial_rows(self):
        for lines in (self.lines[:-1], self.lines + self.lines[:1],
                      self.lines[:2] + [self.lines[2].replace("c=0", "c=1")],
                      self.lines + ["V020_W21_UNKNOWN"]):
            with self.subTest(lines=lines):
                with self.assertRaisesRegex(ValueError, "serial rows"):
                    v.file_volatile_write_evidence(self.words, lines, True)

    def test_rejected_media_requires_no_volatile_write_proof(self):
        report = {
            "status": "FAIL",
            "error": "ValueError: guest reported V020_W11_MEDIA_STAGING_INCOMPLETE: a staging step failed",
            "scratch_before_sha256": "unchanged",
            "scratch_disk": {"scratch_after_sha256": "unchanged"},
        }
        lines = ["V020_W11_MEDIA_STAGING_INCOMPLETE step=2", "V020_W11_MEDIA_IO a=1 b=0 c=0"]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            page = output / "native-page.bin"
            page.write_bytes(bytes(4096))
            media.require_read_only_refusal(report, lines, output, 2)
            with self.assertRaisesRegex(ValueError, "unexpected file volatile write evidence"):
                media.require_read_only_refusal(report, lines + self.lines[:1], output, 2)
            page.write_bytes(struct.pack("<512Q", *self.words))
            with self.assertRaisesRegex(ValueError, "unexpected file volatile write evidence"):
                media.require_read_only_refusal(report, lines, output, 2)

    def test_read_only_refusal_rejects_device_io_error(self):
        report = {
            "status": "FAIL",
            "error": "ValueError: guest reported V020_W11_MEDIA_STAGING_INCOMPLETE: a staging step failed",
            "scratch_before_sha256": "unchanged",
            "scratch_disk": {"scratch_after_sha256": "unchanged"},
        }
        # Even a coincidentally correct mount error cannot prove that the
        # semantic check was reached after a device failure.
        lines = [
            "V020_W11_MEDIA_STAGING_INCOMPLETE step=2",
            "V020_W11_MEDIA_IO a=319 b=0 c=0",
            "V020_W11_MEDIA_STEP a=2 b=0 c=3",
        ]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "native-page.bin").write_bytes(bytes(4096))
            media.require_read_only_refusal(report, lines, output, 2)
            for failure in (
                "V020_W11_MEDIA_IO_ERROR a=6 b=32928 c=13",
                "V020_W11_MEDIA_IO_ERROR a=0 b=32928 c=15",
            ):
                with self.subTest(failure=failure):
                    with self.assertRaisesRegex(ValueError, "device I/O failure"):
                        media.require_read_only_refusal(report, lines + [failure], output, 2)
            with self.assertRaisesRegex(ValueError, "malformed V020_W11_MEDIA_IO_ERROR"):
                media.require_read_only_refusal(
                    report, lines + ["V020_W11_MEDIA_IO_ERROR a=6 b=32928 c=bad"], output, 2
                )

    def test_acl_mode_mismatch_rejects_and_restores_the_original_record(self):
        offset = 4126 * 4096 + 64
        original = bytearray(struct.pack("<IIQQQIIQIIII", 1, 1, 1, 1, 1, 768, 0, 1, 0, 0, 0, 0))
        struct.pack_into("<I", original, 60, media.crc32c_zeroed(original, 60))
        modes = v.Modes(media_reopen=True, file_volatile_write=True)

        def boot(_elf, output, _timeout, *, staging, modes, boot_disk):
            self.assertTrue(staging and modes.file_volatile_write)
            self.assertEqual(output.name, "reopen-file-acl-mode")
            with boot_disk.open("rb") as disk:
                disk.seek(offset)
                acl = disk.read(64)
            self.assertEqual(acl[:32], original[:32])
            self.assertEqual(struct.unpack_from("<I", acl, 32), (256,))
            self.assertEqual(acl[36:60], original[36:60])
            self.assertEqual(struct.unpack_from("<I", acl, 60), (media.crc32c_zeroed(acl, 60),))
            output.mkdir()
            (output / "serial.txt").write_text(
                "V020_W11_MEDIA_STAGING_INCOMPLETE step=2\n"
                "V020_W11_MEDIA_IO a=1 b=0 c=0\n"
                f"V020_W11_MEDIA_STEP a=2 b=0 c={mount_error}\n"
                "V020_W14_SNAPSHOT_ENVELOPES a=0 b=0 c=0\n"
                "V020_W15_UNIFIED_MOUNT a=0 b=0 c=0\n"
            )
            (output / "native-page.bin").write_bytes(bytes(4096))
            digest = v.sha(boot_disk)
            return {
                "status": "FAIL",
                "error": "ValueError: guest reported V020_W11_MEDIA_STAGING_INCOMPLETE: a staging step failed",
                "scratch_before_sha256": digest,
                "scratch_disk": {"scratch_after_sha256": digest},
            }

        for mount_error in (media.MOUNT_UNAUTHORIZED, media.MOUNT_CONFLICT):
            with self.subTest(mount_error=mount_error), tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                scratch = output / "scratch.raw"
                with scratch.open("wb") as disk:
                    disk.seek(offset)
                    disk.write(original)
                digest = v.sha(scratch)
                params = (boot, Path("reopen.elf"), output, 120, modes, scratch)
                if mount_error == media.MOUNT_UNAUTHORIZED:
                    media.verify_file_acl_rejection(*params)
                else:
                    with self.assertRaisesRegex(ValueError, "expected mount error"):
                        media.verify_file_acl_rejection(*params)
                self.assertEqual(v.sha(scratch), digest)


class Labels(unittest.TestCase):
    def test_ga_metadata_is_honest(self):
        meta = v.Production().metadata()
        for key in ("tls_echo_turn_verified", "policy_lock_budget_verified",
                    "entropy_production", "admission_leases_inferred",
                    "full_authority", "real_models", "media_staging_enabled"):
            self.assertIs(meta[key], False, key)
        for key in ("recovery_pair_facts_staged", "policy_lock_timing_emulated",
                    "production_skeleton", "staged_boot_epoch"):
            self.assertIs(meta[key], True, key)
        self.assertNotIn("golden_vector_pending", meta)
        self.assertIs(meta["recovery_trigger_synthetic"], True)
        self.assertIs(meta["degraded_events_drive_gate"], False)
        self.assertIs(meta["durable_audit_consumer_takeover"], False)
        text = repr(meta) + repr(v.Production().success())
        self.assertNotIn("G4", text)

    def test_measured_flags_only_in_success(self):
        meta = v.Production().metadata()
        for key in ("real_net_device", "tcp_to_local_echo", "frame_meta_production_statics",
                    "recovery_accumulators", "policy_lock_metered", "recovery_writer_takeovers",
                    "sec_n_pools_frame_meta_registered", "admission_receipt_verified"):
            self.assertNotIn(key, meta)
            self.assertIn(key, v.Production().success())

    def test_staging_metadata(self):
        meta = v.Production(staging=True).metadata()
        self.assertIs(meta["golden_vector_pending"], True)
        self.assertIs(meta["signed_config"], False)
        self.assertIs(meta["boot_epoch_verify_staged"], True)
        self.assertIs(meta["admission_flow_fixed_inputs"], True)
        self.assertIs(meta["persistent_audit_slot"], False)
        self.assertIs(meta["media_staging_enabled"], True)
        self.assertIs(meta["file_sessions_mode"], False)
        self.assertIs(meta["file_volatile_write_mode"], False)
        selected = v.Production(staging=True, modes=v.Modes(file_sessions=True)).metadata()
        self.assertIs(selected["file_sessions_mode"], True)
        selected = v.Production(staging=True, modes=v.Modes(file_volatile_write=True)).metadata()
        self.assertIs(selected["file_volatile_write_mode"], True)


class Argv(unittest.TestCase):
    def args(self, **kw):
        return v.qemu_args("qemu", "/q.sock", Path("/k.elf"), 4242, **kw)

    def test_ga_argv_has_real_virtio_net(self):
        a = self.args()
        self.assertNotIn("-nic", a)
        self.assertEqual(a[a.index("-m") + 1], "256M")
        self.assertIn("user,id=n0,hostfwd=tcp:127.0.0.1:4242-:7", a)
        self.assertIn("virtio-net-device,netdev=n0,mac=52:54:00:12:34:56", a)
        self.assertIn("virtio-mmio.force-legacy=false", a)
        self.assertFalse(any("virtio-blk" in x for x in a))
        self.assertIn("virt-10.2,gic-version=2,secure=off,virtualization=off", a)
        self.assertEqual(a[a.index("-smp") + 1], "4")
        self.assertEqual(a[a.index("-cpu") + 1], "cortex-a53")

    def test_rng_is_attached_only_to_selected_runs(self):
        self.assertNotIn("virtio-rng-device,rng=rng0", self.args())
        self.assertIn("virtio-rng-device,rng=rng0", self.args(rng=True))

    def test_staging_argv_adds_scratch_and_1g(self):
        a = self.args(scratch=Path("/s.raw"))
        self.assertEqual(a[a.index("-m") + 1], "1024M")
        self.assertIn("virtio-blk-device,drive=scratch", a)
        self.assertIn("virtio-net-device,netdev=n0,mac=52:54:00:12:34:56", a)

    def test_no_nic_negative_argv(self):
        a = self.args(nic=False)
        self.assertEqual(a[a.index("-nic") + 1], "none")
        self.assertFalse(any("netdev" in x for x in a))

    def test_peer_sample_is_fixed_512_bytes(self):
        self.assertEqual(len(v.PEER_SAMPLE), 512)
        self.assertEqual(v.PEER_SAMPLE, bytes((i * 7 + 3) & 0xFF for i in range(512)))

    def test_qemu_pin_rejects_wrong_executable_before_any_process_starts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            elf = root / "kernel.elf"
            elf.write_bytes(b"fixture kernel")
            binary = root / "qemu-system-aarch64"
            binary.write_bytes(b"fixture QEMU executable")
            expected = hashlib.sha256(b"different QEMU build").hexdigest()
            with (patch.object(v.Production, "profile", return_value={}),
                  patch.object(v.shutil, "which", return_value=str(binary)),
                  patch.object(v.subprocess, "check_output") as version,
                  patch.object(v.subprocess, "Popen") as launch):
                report = v.run(elf, root / "evidence", expected_qemu_sha256=expected)
            self.assertEqual(report["status"], "FAIL")
            self.assertIn("wrong QEMU executable", report["error"])
            self.assertEqual(report["qemu_sha256"], v.sha(binary))
            self.assertEqual(report["expected_qemu_sha256"], expected)
            version.assert_not_called()
            launch.assert_not_called()

    def test_media_reopen_retains_the_same_qemu_pin_for_every_boot(self):
        pin = hashlib.sha256(b"locked QEMU image").hexdigest()
        argv = ["verify_v020_production.py", "--output", "/out", "--media-reopen",
                "--fresh-elf", "/first.elf", "--elf", "/reopen.elf", "--qmp-stdio"]

        def pair(boot, fresh, reopen, output, timeout, modes, unsigned):
            for elf in (fresh, reopen):
                boot(elf, output, timeout)
            return {"status": "PASS"}

        with (patch.object(sys, "argv", argv),
              patch.dict("os.environ", {"CYXIA_V020_QEMU_SHA256": pin}),
              patch.object(v, "run", return_value={"status": "PASS"}) as run,
              patch.object(v, "run_media_reopen", side_effect=pair),
              redirect_stdout(io.StringIO())):
            self.assertEqual(v.main(), 0)
        self.assertEqual([call.args[0] for call in run.call_args_list],
                         [Path("/first.elf"), Path("/reopen.elf")])
        self.assertTrue(all(call.kwargs["qmp_stdio"] for call in run.call_args_list))
        self.assertEqual([call.kwargs["expected_qemu_sha256"] for call in run.call_args_list],
                         [pin, pin])

    def test_snapshot_read_requires_a_staging_or_reopen_run(self):
        argv = ["verify_v020_production.py", "--output", "/out", "--snapshot-read"]
        with patch.object(sys, "argv", argv), redirect_stderr(io.StringIO()) as errors:
            with self.assertRaises(SystemExit) as result:
                v.main()
        self.assertEqual(result.exception.code, 2)
        self.assertIn("--snapshot-read requires a staging or reopen run", errors.getvalue())

    def test_file_sessions_requires_a_staging_or_reopen_run(self):
        argv = ["verify_v020_production.py", "--output", "/out", "--file-sessions"]
        with patch.object(sys, "argv", argv), redirect_stderr(io.StringIO()) as errors:
            with self.assertRaises(SystemExit) as result:
                v.main()
        self.assertEqual(result.exception.code, 2)
        self.assertIn("--file-sessions requires a staging or reopen run", errors.getvalue())

    def test_file_sessions_enables_file_read_without_snapshot_read(self):
        elf = Path("/kernel.elf")
        argv = ["verify_v020_production.py", "--output", "/out", "--media-staging", "--file-sessions"]
        with (patch.object(sys, "argv", argv), patch.object(v, "build", return_value=elf) as build,
              patch.object(v, "run", return_value={"status": "PASS"}) as run, redirect_stdout(io.StringIO())):
            self.assertEqual(v.main(), 0)
        modes = build.call_args.args[1]
        self.assertEqual(run.call_args.kwargs["modes"], modes)
        self.assertEqual(set(modes.features(staging=True).split(",")), {
            "v020-production-media-staging", "v020-production-file-sessions", "v020-production-file-read",
            "v020-production-media-signed", "v020-production-media-unified", "v020-production-live-control",
        })

    def test_file_volatile_write_requires_a_staging_or_reopen_run(self):
        argv = ["verify_v020_production.py", "--output", "/out", "--file-volatile-write"]
        with patch.object(sys, "argv", argv), redirect_stderr(io.StringIO()) as errors:
            with self.assertRaises(SystemExit) as result:
                v.main()
        self.assertEqual(result.exception.code, 2)
        self.assertIn("--file-volatile-write requires a staging or reopen run", errors.getvalue())
        modes = v.Modes(file_volatile_write=True)
        with self.assertRaisesRegex(ValueError, "requires a staging or reopen run"):
            modes.features(staging=False)

    def test_file_volatile_write_implies_signed_unified_file_read_and_live_control(self):
        elf = Path("/kernel.elf")
        argv = ["verify_v020_production.py", "--output", "/out", "--media-staging", "--file-volatile-write"]
        with (patch.object(sys, "argv", argv), patch.object(v, "build", return_value=elf) as build,
              patch.object(v, "run", return_value={"status": "PASS"}) as run, redirect_stdout(io.StringIO())):
            self.assertEqual(v.main(), 0)
        modes = build.call_args.args[1]
        self.assertEqual(run.call_args.kwargs["modes"], modes)
        self.assertEqual(modes, v.Modes(file_volatile_write=True))
        self.assertEqual(set(modes.features(staging=True).split(",")), {
            "v020-production-media-staging", "v020-production-file-volatile-write", "v020-production-file-read",
            "v020-production-media-signed", "v020-production-media-unified", "v020-production-live-control",
        })

    def test_snapshot_read_reopen_keeps_file_modes_opt_in_and_uses_unsigned_fixture(self):
        for file_args in ([], ["--file-sessions"], ["--file-volatile-write"],
                          ["--file-sessions", "--file-volatile-write"]):
            with self.subTest(file_args=file_args), tempfile.TemporaryDirectory() as directory:
                elf = Path(directory) / "kernel.elf"
                elf.write_bytes(b"mock ELF")
                argv = ["verify_v020_production.py", "--output", str(Path(directory) / "evidence"),
                        "--media-reopen", "--snapshot-read", *file_args]
                with (patch.object(sys, "argv", argv), patch.object(v, "build", return_value=elf) as build,
                      patch.object(v, "run_media_reopen", return_value={"status": "PASS"}),
                      redirect_stdout(io.StringIO())):
                    self.assertEqual(v.main(), 0)
                fresh, unsigned, reopen = [call.args[1] for call in build.call_args_list]
                for modes in (fresh, reopen):
                    features = modes.features(staging=True).split(",")
                    for feature in ("snapshot-read", "snapshot-catalog", "file-read", "media-signed",
                                    "media-unified", "live-control"):
                        self.assertIn("v020-production-" + feature, features)
                    for feature in ("file-sessions", "file-volatile-write"):
                        self.assertEqual("v020-production-" + feature in features, "--" + feature in file_args)
                self.assertFalse(fresh.media_reopen)
                self.assertTrue(reopen.media_reopen)
                self.assertEqual(unsigned, v.Modes(media_unified=True, live_control=True))



class MediaWorkflowPartition(unittest.TestCase):
    def test_independent_media_jobs_keep_all_ten_bounded_verifier_runs(self):
        # Host wall-clock partition only: do not weaken guest timeouts,
        # fail-closed checks, SHA provenance or the ten scratch scenarios.
        workflow = (Path(__file__).resolve().parents[1] / ".github" /
                    "workflows" / "v020-production.yml").read_text(encoding="utf-8")
        core_marker = "\n  media-staging-run:\n"
        files_marker = "\n  media-file-staging-run:\n"
        self.assertEqual(workflow.count(core_marker), 1)
        self.assertEqual(workflow.count(files_marker), 1)
        core, files = workflow.split(core_marker, 1)[1].split(files_marker, 1)
        groups = (
            (core, "core", ("media-staging", "media-reopen", "media-signed",
                            "media-envelopes", "media-unified")),
            (files, "files", ("snapshot-catalog", "file-read", "snapshot-read",
                              "file-sessions", "file-volatile-write")),
        )
        for job, suffix, names in groups:
            with self.subTest(group=suffix):
                self.assertIn("needs: [scope, arm-build, qemu-pinned]", job)
                self.assertIn("if: needs.scope.outputs.verifier_present == 'true'", job)
                self.assertIn("timeout-minutes: 20", job)
                self.assertIn("set -euo pipefail", job)
                self.assertIn('test "$(cat artifacts/v020-production/commit.txt)" = "$(git rev-parse HEAD)"', job)
                for check in ("sha256sum -c image.sha256", "sha256sum -c binary.sha256",
                              "sha256sum -c artifacts/v020-production-qemu/patch.sha256"):
                    self.assertIn(check, job)
                self.assertEqual(job.count("python3 -B tools/verify_v020_production.py"), 5)
                self.assertEqual(job.count("--timeout 240"), 5)
                self.assertNotIn("continue-on-error", job)
                self.assertIn("if: always()", job)
                self.assertIn("name: v020-production-media-" + suffix + "-staging-run-", job)
                for name in names:
                    self.assertEqual(job.count("--output artifacts/v020-production/run-" + name + " "), 1)
                    self.assertIn("artifacts/v020-production/run-" + name + "/\n", job)


    def test_qemu_host_evidence_is_retained_without_replacing_provenance(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github" /
                    "workflows" / "v020-production.yml").read_text(encoding="utf-8")
        build = workflow.split("\n  qemu-pinned:\n", 1)[1].split("\n  native-run:\n", 1)[0]
        self.assertIn('bash "$GITHUB_WORKSPACE/tools/v020_qemu_host_evidence.sh" '
                      'bin/qemu-system-aarch64 host-evidence', build)
        self.assertLess(build.index("sha256sum bin/qemu-system-aarch64 > binary.sha256"),
                        build.index("v020_qemu_host_evidence.sh"))
        core, files = workflow.split("\n  media-staging-run:\n", 1)[1].split(
            "\n  media-file-staging-run:\n", 1)
        for job in (core, files):
            capture = "bash tools/v020_qemu_host_evidence.sh "
            self.assertEqual(job.count(capture), 1)
            self.assertLess(job.index("sha256sum -c artifacts/v020-production-qemu/patch.sha256"),
                            job.index(capture))
            self.assertLess(job.index(capture), job.index("python3 -B tools/verify_v020_production.py"))
            self.assertIn("artifacts/v020-production/host-media-evidence/\n", job)
            self.assertIn("if: always()", job)


class DenseGenerationTests(unittest.TestCase):
    """Synthetic 1 GiB table; isolate retirement, not owner identity or live DMA."""

    MAX = (1 << 64) - 1
    BASE = 0x40000000
    TABLE = 0x44000000
    COUNT = 262144
    POOL = 8 * 1024 * 1024
    CONTROL = TABLE + COUNT * v.FRAME_ROW.size
    PROGRESS = CONTROL + POOL
    FRAME = PROGRESS + POOL
    FIXED = (FRAME - BASE) // 4096

    def replay(self, flags, generation, *, probe=False, overcount=False):
        row = v.FRAME_ROW
        permanent = row.pack(0xFFFFFFFF, 4, 0, 0, 0, 0, 0, 0)
        free = row.pack(0xFFFFFFFF, 0, 0, 0, 0, 0, 0, 0)
        raw = bytearray(permanent * self.FIXED + free * (self.COUNT - self.FIXED))
        row.pack_into(raw, self.FIXED * row.size, 0xFFFFFFFF, 0, 0, 2, 0, 0, 0, 0)
        index = self.FIXED + (not probe)
        row.pack_into(raw, index * row.size, 0xFFFFFFFF, flags, 0, generation, 0, 0, 0, 0)
        reserved = self.FIXED + int(flags == 4 and not overcount)
        actor = v.PIE_ROLE_IDS[-1]
        successor = generation if probe else 2
        lines = [
            f"V020_SEC_M_DENSE_FRAME_TABLE a={self.TABLE} b={self.COUNT} c={len(raw)}",
            f"V020_SEC_M_DENSE_FRAME_POOLS a={self.CONTROL} b={self.PROGRESS} c={self.POOL}",
            f"V020_SEC_M_DENSE_FRAME_ROWS a={reserved} b={self.COUNT-reserved} c=0",
            f"V020_SEC_M_DENSE_FRAME_OWNER a=7 b={actor} c=1",
            f"V020_PROD_PIE_ROLE a={actor} b=1 c=1",
            f"V020_SEC_M_DENSE_FRAME_REVOKE a={self.FRAME} b={successor-1} c={successor}",
        ]

        class Readback:
            def execute(inner, command, args):
                self.assertEqual(command, "pmemsave")
                sample = raw if args["val"] == self.TABLE else bytes(4096)
                self.assertIn(args["val"], (self.TABLE, self.FRAME))
                self.assertEqual(args["size"], len(sample))
                Path(args["filename"]).write_bytes(sample)

        with tempfile.TemporaryDirectory() as tmp, patch.object(v, "queue_dma_rows", return_value=({}, {})):
            return v.dense_frame_meta(Readback(), Path(tmp), lines, reserved, b"", set())

    def test_exhausted_free_and_dirty_free_rejected(self):
        for flags in (0, 8):
            with self.subTest(flags=flags), self.assertRaisesRegex(ValueError, "exhausted FREE"):
                self.replay(flags, self.MAX)

    def test_max_minus_one_still_free(self):
        for flags in (0, 8):
            with self.subTest(flags=flags):
                self.assertEqual(self.replay(flags, self.MAX - 1)["free_rows"], self.COUNT - self.FIXED)

    def test_permanent_retirement_removes_capacity(self):
        result = self.replay(4, self.MAX)
        self.assertEqual(result["permanent_rows"], self.FIXED + 1)
        self.assertEqual(result["free_rows"], self.COUNT - self.FIXED - 1)
        self.assertEqual(self.replay(4, 0)["permanent_rows"], self.FIXED + 1)
        with self.assertRaisesRegex(ValueError, "inventory differs"):
            self.replay(4, self.MAX, overcount=True)

    def test_exhausted_probe_not_a_successful_reuse(self):
        with self.assertRaisesRegex(ValueError, "exhausted FREE"):
            self.replay(0, self.MAX, probe=True)
        # The current native probe promises reuse and return to FREE, not retirement.
        with self.assertRaisesRegex(ValueError, "reclaimed frame row differs"):
            self.replay(4, self.MAX, probe=True)



class FixedPeerWitness(unittest.TestCase):
    """Exercise run() at the capture boundary with synthetic QMP and peer state."""

    CANONICAL_DIGEST = "c9d8e3352f9f790d8b0be13cb1c18ed7963009888be04acc065ee5efbd934076"
    MUTANT_DIGEST = "20011842dc8ca5a3792b8a663841d5f8b5b37ac6bb19c82615df1d08c9a0e783"
    DEFAULT_WITNESS = (512, CANONICAL_DIGEST)
    UNCHANGED = object()

    def capture(self, relay=512, sent_before=512, sent_after=None,
                alive=False, peer_error=None, witness_before=DEFAULT_WITNESS,
                witness_after=UNCHANGED):
        from contextlib import ExitStack
        from unittest.mock import Mock
        import base64

        words = w11_words(False)
        words[141] = relay
        lines = [line.replace('c=512', f'c={relay}')
                 if line.startswith('V020_W11_NET_RELAY ') else line
                 for line in w11_lines(False)]
        serial, page = encode(words, lines)
        peer = Mock()
        peer.result = {'sent': sent_before, 'received': 0, 'closed_by_guest': True}
        peer.fixed_send_witness = witness_before
        peer.is_alive.return_value = alive
        if peer_error:
            peer.result['error'] = peer_error
        proc = Mock(returncode=0)
        proc.poll.return_value = None
        decoder = Mock(loss=0, corrupt=0, buffer=b'', frames=1)
        decoder.feed.return_value = [serial]
        qmp = Mock(transcript=[])
        qmp.receive.return_value = {'QMP': {'version': {'qemu': {
            'major': 10, 'minor': 2, 'micro': 2}}}}
        cpus = [{'cpu-index': i, 'target': 'aarch64',
                 'qom-type': 'cortex-a53-arm-cpu'} for i in range(4)]

        def execute(command, args=None):
            if command == 'query-cpus-fast':
                return cpus
            if command == 'ringbuf-read':
                return base64.b64encode(serial).decode('ascii')
            if command == 'stop':
                if sent_after is not None:
                    peer.result['sent'] = sent_after
                if witness_after is not self.UNCHANGED:
                    peer.fixed_send_witness = witness_after
            if command == 'pmemsave':
                Path(args['filename']).write_bytes(page)
            return {}

        qmp.execute.side_effect = execute
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            elf = root / 'fixture.elf'
            binary = root / 'qemu-system-aarch64'
            elf.write_bytes(b'fixture ELF')
            binary.write_bytes(b'fixture QEMU')
            for target, name, result in (
                (v.Production, 'profile', {'pa': 4096}),
                (v, 'source_manifest', {}),
                (v.shutil, 'which', str(binary)),
                (v.subprocess, 'check_output', 'QEMU emulator version 10.2.2'),
                (v.subprocess, 'Popen', proc),
                (v, 'HostPeer', peer),
                (v, 'PipeTransport', Mock()),
                (v, 'Qmp', qmp),
                (v, 'FrameDecoder', decoder),
                (v, 'supervisor_copy_windows', {}),
                (v, 'shutdown', None),
            ):
                stack.enter_context(patch.object(target, name, return_value=result))
            return v.run(elf, root / 'evidence', timeout=10, qmp_stdio=True)

    def test_full_sample(self):
        self.assertEqual(self.capture()['status'], 'PASS')

    def test_short_sample_even_when_counts_agree(self):
        for size in (1, 64, 128, 511):
            with self.subTest(size=size):
                self.assertEqual(self.capture(relay=size, sent_before=size)['status'], 'FAIL')

    def test_late_send_publication_after_stop(self):
        for before in (0, 128):
            with self.subTest(before=before):
                self.assertEqual(self.capture(sent_before=before, sent_after=512)['status'], 'FAIL')

    def test_unfinished_or_failed_peer(self):
        for kwargs in ({'alive': True}, {'peer_error': 'send/receive failure'}):
            with self.subTest(**kwargs):
                self.assertEqual(self.capture(**kwargs)['status'], 'FAIL')

    def test_guest_host_disagreement(self):
        self.assertEqual(self.capture(relay=128)['status'], 'FAIL')

    def test_equal_length_mutant_or_missing_witness(self):
        for witness in (None, (512, self.MUTANT_DIGEST), (511, self.CANONICAL_DIGEST),
                        (512, None), (512, self.CANONICAL_DIGEST.upper()),
                        [512, self.CANONICAL_DIGEST]):
            with self.subTest(witness=witness):
                self.assertEqual(self.capture(witness_before=witness)['status'], 'FAIL')

    def test_late_or_changed_digest(self):
        for before, after in ((None, self.DEFAULT_WITNESS),
                              ((512, self.MUTANT_DIGEST), self.DEFAULT_WITNESS),
                              (self.DEFAULT_WITNESS, (512, self.MUTANT_DIGEST)),
                              (self.DEFAULT_WITNESS, None)):
            with self.subTest(before=before, after=after):
                self.assertEqual(self.capture(witness_before=before,
                                              witness_after=after)['status'], 'FAIL')

    def test_completed_host_send_witness_uses_actual_payload(self):
        import v020_production_qemu as q
        from unittest.mock import MagicMock
        sample = q.PEER_SAMPLE[:-1] + bytes([q.PEER_SAMPLE[-1] ^ 1])
        peer = q.HostPeer(1)
        peer.listening.set()
        conn = MagicMock()
        conn.__enter__.return_value = conn
        conn.recv.return_value = b''
        with patch.object(q, 'PEER_SAMPLE', sample), patch.object(q.socket, 'create_connection', return_value=conn):
            peer.run()
        conn.sendall.assert_called_once_with(sample)
        self.assertEqual(peer.fixed_send_witness, (512, self.MUTANT_DIGEST))

    def test_failed_send_does_not_publish_witness(self):
        import v020_production_qemu as q
        from unittest.mock import MagicMock
        peer = q.HostPeer(1)
        peer.listening.set()
        conn = MagicMock()
        conn.__enter__.return_value = conn
        conn.sendall.side_effect = OSError('incomplete send')
        with patch.object(q.socket, 'create_connection', return_value=conn):
            peer.run()
        self.assertIn('error', peer.result)
        self.assertIsNone(peer.fixed_send_witness)

if __name__ == "__main__":
    unittest.main()
