"""Deterministic replay of the 2026-12-19 dynamic-sdk 120s/360s pacing evidence.

The single fixture is derived only from GitHub Actions run 50432094076
(artifact 17286557791) and two earlier comparison runs.  It is an arithmetic
model, not a native rerun: the assertions correlate the captured counters and
replay candidate budget rules against captured per-window Recovery debits.
They do not prove that either candidate patch passes the native gate.
"""
from __future__ import annotations

import json
import statistics
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests/host/f02_dynamic_sdk_pacing_20261219.json"

WINDOW_NS = 100_000_000
RECOVERY_NS = 8_000_000
MEDIA_MARGIN_NS = 3_500_000
TOPUP_FLOOR_NS = 2_000_000
OWNER_LIMIT_NS = 12_000_000
CORE_LIMIT_NS = 90_000_000
READ_BYTES = 256
COMPONENT_BYTES = (8048, 201344, 1716616)  # image, loader, libc


def ceil_chunks(size: int) -> int:
    return (size + READ_BYTES - 1) // READ_BYTES


class DynamicSdkPacingEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.evidence = json.loads(FIXTURE.read_text())
        cls.standard = cls.evidence["standard"]
        cls.extended = cls.evidence["extended"]

    def test_identity_and_timeout_outcomes(self):
        captured = self.evidence["captured_from"]
        self.assertEqual(captured["run"], 50432094076)
        self.assertEqual(captured["job"], 155607933127)
        self.assertEqual(captured["artifact"], 17286557791)
        self.assertEqual(captured["source_tree"], "36a978beadf60f3d8ef937f21d9fde5f204de4f3")
        self.assertEqual(self.standard["timeout_seconds"], 120)
        self.assertEqual(self.standard["status"], "FAIL")
        self.assertEqual(self.standard["error"],
                         "protected Linux process did not retire before the capture deadline")
        self.assertEqual(self.standard["summary_sha256"],
                         "612a4ffb4a5a79d970258cfd675ef1a4ba78449979344211916faf986d128174")
        self.assertEqual(self.standard["guest_run_sha256"],
                         "cbd1e5ff6fab26eb1d0edc8efab028aa987d15b6d2c2f9f83371d15dbadf04b5")
        # The 360s diagnostic is not a standard pass, but it proves the guest
        # reached retirement and produced the expected stdout on the same tree.
        self.assertEqual(self.extended["timeout_seconds"], 360)
        self.assertEqual(self.extended["status"], "PASS")
        self.assertIs(self.extended["qualified_for_standard_ci"], False)
        self.assertEqual(self.extended["returncode"], 0)
        self.assertEqual(self.extended["run_sha256"],
                         "63064919de634a7e82312b7f71050222bfb972776040dfb7c154a8db4389bfb6")

    def test_file_fetch_count_identity(self):
        # First pass: poll_open_execution reads all three objects in 256-byte
        # fetches.  Second pass: paged metadata/page reads add read_calls.
        verify_chunks = [ceil_chunks(size) for size in COMPONENT_BYTES]
        self.assertEqual(verify_chunks, [32, 787, 6706])
        verify_total = sum(verify_chunks)
        extended = self.extended["dynamic"]
        self.assertEqual(extended["read_calls"], 7488)
        self.assertEqual(extended["map_calls"], 486)
        self.assertEqual(verify_total + extended["read_calls"], 15013)
        self.assertEqual(self.extended["custody"]["issued"], 15013)
        self.assertEqual(self.extended["custody"]["completed"], 15013)

        standard = self.standard["dynamic"]
        self.assertEqual(standard["phase"], 1)
        self.assertEqual(standard["verified_mask"], 3)
        self.assertEqual(standard["file_read_mask"], 3)
        self.assertEqual(standard["mapped_mask"], 0)
        self.assertEqual(standard["read_calls"], 0)
        self.assertEqual(standard["map_calls"], 0)
        self.assertEqual(standard["pending"], 1)
        # image + loader + 2120 libc chunks == 2939 completed fetches.
        self.assertEqual(8048 + 201344 + 2120 * READ_BYTES, 752112)
        self.assertEqual(self.standard["custody"]["verified_bytes"], 752112)
        self.assertEqual(32 + 787 + 2120, 2939)
        self.assertEqual(self.standard["custody"]["admitted"], 2939)
        self.assertEqual(self.standard["custody"]["completed"], 2939)
        self.assertEqual(self.standard["custody"]["client_acks"], 2939)
        self.assertEqual(self.standard["custody"]["issued"], 2940)
        self.assertEqual(self.standard["custody"]["fetching"], 1)

    def test_120s_snapshot_is_mid_verification_not_a_stall(self):
        # The file-owner window witness places the first dynamic FILE dispatch
        # in window 1037 (103.7s) and the last observed window at 1199 (120.0s).
        windows = self.standard["file_owner_windows"]
        self.assertEqual(windows["first_window"], 1037)
        self.assertEqual(windows["last_window"], 1199)
        window_count = windows["last_window"] - windows["first_window"] + 1
        rate = 2940 / window_count
        self.assertAlmostEqual(rate, 18.0368, places=4)
        remaining = 15013 - 2940
        predicted_finish_s = 120 + remaining / rate * 0.1
        observed_finish_s = self.extended["diagnostic"]["finished_ns"] / 1e9
        self.assertAlmostEqual(observed_finish_s, 191.229800016, places=6)
        self.assertGreater(observed_finish_s, 120.0)
        # The uniform-fetch model lands ~4.3s before the observed finish; the
        # difference is bounded (retirement/diagnostic tail), so the extended
        # pass is explained by continued progress, not a late speed-up.
        self.assertAlmostEqual(predicted_finish_s, 186.9, places=1)
        self.assertGreater(observed_finish_s - predicted_finish_s, 0)
        self.assertLess(observed_finish_s - predicted_finish_s, 10.0)
        # Dynamic phase alone is ~87.5s; boot accounts for ~103.7s.
        self.assertAlmostEqual(observed_finish_s - 103.7, 87.5, places=1)

    def test_media_recovery_replay_estimates_topup_gain(self):
        actuals = self.standard["media_trace"]["actual_ns_by_window"]
        self.assertEqual(len(actuals), 524)
        self.assertEqual(self.standard["media_trace"]["first_window"], 19)
        self.assertEqual(self.standard["media_trace"]["last_window"], 542)
        self.assertAlmostEqual(statistics.mean(actuals) / 1e6, 4.4901, places=3)
        # 519/524 sampled windows settle at the 8ms - 3.5ms checkpoint: an
        # 8ms Recovery grant leaves ~3.5ms, below the 4ms dynamic top-up floor.
        self.assertEqual(sum(1 for a in actuals if 4_500_000 <= a < 4_600_000), 519)
        self.assertLess(max(actuals), RECOVERY_NS)

        def capacity(first_actual: int) -> int:
            used = first_actual
            remaining = RECOVERY_NS - first_actual
            while remaining >= TOPUP_FLOOR_NS:
                margin = min(MEDIA_MARGIN_NS, remaining // 2)
                work = remaining - margin
                if work <= 0:
                    break
                used += work
                remaining -= work
            return used

        capacities = [capacity(a) for a in actuals]
        mean_capacity = statistics.mean(capacities)
        self.assertAlmostEqual(mean_capacity / 1e6, 6.2551, places=3)
        self.assertGreater(min(capacities), 6_000_000)
        self.assertLessEqual(max(capacities), RECOVERY_NS)
        # Same accounting as tests/host/test_f02_media_recovery_headroom.py:
        # the captured first-turn debits are replayed against the non-dynamic
        # media top-up rule L06 already introduced.  Only an estimate.
        estimated_windows = self.standard["media"]["used_ns"] / mean_capacity
        self.assertAlmostEqual(estimated_windows, 728.7, places=1)
        self.assertLess(estimated_windows, 1037)
        self.assertAlmostEqual(self.standard["media"]["used_ns"] / 1e9, 4.5582, places=3)
        self.assertEqual(self.standard["media"]["batches"], 1092)
        saved_s = (1037 - estimated_windows) * 0.1
        self.assertGreater(saved_s, 28.0)
        self.assertLess(saved_s, 36.0)

    def test_file_owner_budget_is_the_dynamic_bottleneck(self):
        closed = self.standard["file_owner_windows"]["closed"]
        steady = [row for row in closed if row["read_contexts"] >= 10]
        self.assertEqual(len(steady), 12)
        # Every steady window pins the 12ms owner reservation cap; the other
        # two budgets have slack.
        self.assertTrue(all(row["owner_peak_reserved_ns"] == OWNER_LIMIT_NS
                            for row in steady))
        self.assertTrue(all(row["owner_charged_ns"] >= 10_500_000 for row in steady))
        self.assertLess(max(row["peer_peak_reserved_ns"] for row in steady), 78_000_000)
        self.assertLess(max(row["core_peak_reserved_ns"] for row in steady), CORE_LIMIT_NS)

        owner_cost = (sum(row["owner_charged_ns"] for row in steady)
                      / sum(row["read_contexts"] for row in steady))
        peer_cost = (sum(row["peer_charged_ns"] for row in steady)
                     / sum(row["read_contexts"] for row in steady))
        self.assertAlmostEqual(owner_cost / 1e6, 0.5726, places=3)
        self.assertAlmostEqual(peer_cost / 1e6, 0.9116, places=3)
        self.assertAlmostEqual(
            sum(row["read_contexts"] for row in steady) / len(steady), 19.3333, places=3)

        def reads_per_window(owner_limit: int) -> float:
            return min(owner_limit / owner_cost,
                       (CORE_LIMIT_NS - owner_limit) / peer_cost)

        self.assertAlmostEqual(reads_per_window(OWNER_LIMIT_NS), 21.0, places=1)
        # Counterfactual only: raising the signed owner budget to 30ms (peer
        # keeps the 60ms remainder) would lift the bound to ~52 reads/window,
        # i.e. ~28.7s for 15013 fetches if per-read costs stayed constant.
        self.assertAlmostEqual(reads_per_window(30_000_000), 52.4, places=1)
        self.assertAlmostEqual(15013 / reads_per_window(30_000_000) * 0.1, 28.7, places=1)
        # Boot top-up estimate (72.9s) + dynamic model (28.7s) + observed
        # residual tail (4.3s) clears 120s; neither change alone does.
        boot_topup_s = 728.7 * 0.1
        self.assertLess(boot_topup_s + 29.1 + 4.3, 120.0)
        self.assertGreater(boot_topup_s + 87.5, 120.0)

    def test_same_workload_passed_faster_before_the_slow_runner(self):
        passing = self.evidence["passing_baseline"]
        self.assertEqual(passing["status"], "PASS")
        self.assertEqual(passing["dynamic_issued"], 15013)
        self.assertEqual(passing["read_calls"], 7488)
        self.assertEqual(passing["retirement_start_ns"], 106507859792)
        # Same fetch count and work, but boot media needed 411 batches / 1.81s
        # on 2026-12-17 (us-west-2) vs 1092 batches / 4.56s on 2026-12-19
        # (southcentralus); every media I/O count is identical (8414 reads).
        self.assertEqual(passing["media_batches"], 411)
        self.assertEqual(passing["media_io"]["reads"], 8414)
        self.assertEqual(self.standard["media_io"]["reads"], 8414)
        self.assertEqual(passing["media_io"]["slow_50ms"], 2261)
        self.assertEqual(self.standard["media_io"]["slow_50ms"], 5642)
        self.assertEqual(passing["media_io"]["max_latency_us"][0], 95376)
        self.assertEqual(self.standard["media_io"]["max_latency_us"][0], 287798)

        slow = self.evidence["slow_baseline_before_gapfix"]
        # 33f54bdc (2026-12-18, westus2) already shows the slow-boot profile
        # before any F02 gapfix commit; aarch64 code was unchanged since 12-17.
        self.assertEqual(slow["head"], "33f54bdc2c633b091fd107a5a82ea4e930455445")
        self.assertEqual(slow["media_io"]["reads"], 8414)
        self.assertEqual(slow["media_batches"], 1214)
        self.assertEqual(slow["media_io"]["slow_50ms"], 5703)


if __name__ == "__main__":
    unittest.main()
