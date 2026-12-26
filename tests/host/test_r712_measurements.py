"""Synthetic samples for R7.12 §19.3, never evidence of native performance."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tests.host.test_v0303_realtime_default import reference_qmp, rows, uart
from tools import r712_measurements as measure
from tools import r712_periodic as periodic
from tools.r712_catalog import VARIANTS


def sample(variant="B02:CPU"):
    contract = measure.catalog()["variants"][variant]
    plan = dict(run_id="fixture", variant=variant, stage=contract["stage"].split("/")[0],
                model="SERIAL_V1", profile="synthetic", workload_sha256="a" * 64, kernel_sha256="b" * 64,
                quality_rule="exact", output="byte", output_source="fixture client", clock="guest:1", max_error_ns=2,
                warmup_ns=20, max_overhead_cpu_ns=2,
                requests=["x", "y"], jobs=["t"], minimum_samples=1,
                probes={p["probe_id"]: p["owner"] for p in contract["probe_contracts"]} |
                       {"ordinary": "client", "window": "counter"})
    raw = dict(run_id="fixture", start_ns=100, end_ns=200, clock="guest:1", error_ns=1, lost=0,
               warmup_ns=20, overhead_cpu_ns=1,
               ordinary=[dict(id="x", outcome="CORRECT", quality="PASS", arrival_ns=100, admitted_ns=104,
                              terminal_ns=130, output_ns=[110]),
                         dict(id="y", outcome="REJECTED", quality="UNJUDGED",
                              arrival_ns=120, terminal_ns=122, output_ns=[])],
               rt=[dict(id="t", outcome="FINISHED", release_ns=100, ready_ns=102,
                        cpu_ns=[3, 5], deadline_ns=117, finished_ns=116, cpu=1, dispatch_ns=103)],
               supply=dict(domain="cpu", available_cpu_ns=90, consumed_cpu_ns=40, debt_cpu_ns=2,
                           lower_bound_cpu_ns=80),
               window=dict(background_correct=[3, 0, 2], migrations=4, pending_enqueue_ns=[110, 123],
                           stops=[dict(request_ns=128, stopped_ns=170, retained=0, deadline_ns=168)],
                           device=dict(domain="device0", available_ns=90, busy_ns=5, submit_ns=100, start_ns=101,
                                       complete_ns=106, ack_ns=120),
                           cpu_ns=21, failed_cpu_ns=5, tx_bytes=75, rx_bytes=20,
                           memory=dict(resident_bytes=4, retained_bytes=1, faults=2, reclaimed_bytes=3),
                           outstanding=[dict(unknown=1), dict(unknown=0)],
                           energy_uj=900, temperature_mc=[35000, 39000], sensor="soc", transitions=0,
                           temperature_ns=[100, 200],
                           energy_scope="whole_system", energy_error_uj=3, idle_uj=10,
                           input_ns=102, first_frame_ns=118, present_ns=121, control_cpu_ns=8, cold_off_cpu_ns=6,
                           cold_off_duration_ns=100,
                           cold_off_run_id="baseline", cold_off_workload_sha256=plan["workload_sha256"],
                           transport=dict(submit_ns=101, first_byte_ns=107, complete_ns=119)))
    return plan, raw


def run(plan, capture):
    encoded = json.dumps(plan).encode()
    return measure.aggregate(encoded, json.dumps(dict(capture, plan_sha256=sha256(encoded).hexdigest())).encode())


class MixedMeasurements(unittest.TestCase):
    def test_every_selected_probe_is_required_for_its_own_scope(self):
        for key in VARIANTS:
            plan, raw = sample(key)
            with self.subTest(key=key):
                result = run(plan, raw)
                self.assertFalse(result["formal_verdict"])
                self.assertEqual(result["status"], "OBSERVED_ONLY")
                self.assertTrue(set(measure.catalog()["variants"][key]["original_metric_ids"]) <=
                                result["metrics"].keys())
            for name in plan["probes"]:
                reduced = deepcopy(plan)
                del reduced["probes"][name]
                with self.subTest(key=key, missing=name):
                    self.assertEqual(run(reduced, raw)["status"], "NOT_MEASURABLE")

    def test_metric_specific_missing_data_and_specialized_probes(self):
        for key, field in zip(VARIANTS, ("migrations", "stops", "device", "stops", "memory",
                                         "temperature_mc", "present_ns", "transport")):
            plan, raw = sample(key)
            del raw["window"][field]
            with self.subTest(key=key):
                self.assertEqual(run(plan, raw)["status"], "NOT_MEASURABLE")
        plan, raw = sample()
        del raw["window"]["device"]
        self.assertEqual(run(plan, raw)["status"], "OBSERVED_ONLY")
        del raw["supply"]["lower_bound_cpu_ns"]
        self.assertEqual(run(plan, raw)["status"], "NOT_MEASURABLE")

    def test_terminal_status_and_measured_cpu_are_independent_from_deadline(self):
        plan, raw = sample()
        for end, verdict in [(116, "ON_TIME"), (117, "UNKNOWN"), (118, "UNKNOWN"), (119, "MISS")]:
            raw["rt"][0]["finished_ns"] = end
            result = run(plan, raw)
            self.assertEqual(result["rt"]["deadlines"][verdict], 1)
            self.assertEqual(result["rt"]["cpu_ns"], 8)
            self.assertEqual(result["metrics"]["B02.rt_violation"]["numerator"], int(verdict == "MISS"))
            if verdict == "UNKNOWN":
                self.assertIsNone(result["metrics"]["B02.rt_violation"]["value"])
        self.assertEqual(result["ordinary"]["counts"]["REJECTED"], 1)
        self.assertEqual(result["metrics"]["B02.total"]["CORRECT"]["p99"], 30)
        self.assertEqual(result["metrics"]["B02.pending_age"], 90)
        self.assertEqual(result["metrics"]["B02.background_progress"]["minimum"], 0)
        self.assertEqual(result["ordinary"]["correct_per_second"]["value"], 10000000)

    def test_clock_and_trace_loss_block_qualification_without_hiding_outcomes(self):
        plan, raw = sample()
        for bad in [dict(error_ns=None), dict(error_ns=3), dict(clock="host:1"), dict(lost=1)]:
            result = run(plan, dict(raw, **bad))
            self.assertEqual(result["status"], "NOT_MEASURABLE")
            self.assertEqual(result["ordinary"]["counts"]["REJECTED"], 1)
            if "lost" not in bad:
                self.assertEqual(result["rt"]["deadlines"]["UNKNOWN"], 1)
                self.assertIsNone(result["ordinary"]["correct_per_second"]["value"])

    def test_token_intervals_and_request_means_do_not_mix(self):
        plan, raw = sample()
        self.assertNotIn("B02.ttft_arrival", run(plan, raw)["metrics"])
        plan["output"] = "token"
        raw["ordinary"][0]["output_ns"] = [110, 112, 120]
        raw["ordinary"][1].update(outcome="PARTIAL", admitted_ns=121, terminal_ns=160, output_ns=[125, 137])
        result = run(plan, raw)
        metrics = result["metrics"]
        self.assertEqual(result["ordinary"]["first_valid_ns_by_outcome"]["PARTIAL"]["p50"], 5)
        self.assertEqual(metrics["B02.itl"]["samples"], 3)
        self.assertEqual(metrics["B02.itl"]["p50"], 8)
        self.assertEqual(result["supplemental"]["tpot_request_mean"]["p50"], 5)
        self.assertEqual(metrics["B02.ttft_arrival"]["p50"], 5)
        self.assertEqual(metrics["B02.ttft_admitted"]["p50"], 4)
        raw["ordinary"][0]["output_ns"] = [110]
        raw["ordinary"][1]["output_ns"] = []
        result = run(plan, raw)
        self.assertIsNone(result["metrics"]["B02.itl"]["p99"])
        self.assertEqual(result["ordinary"]["counts"]["zero_output"], 1)

    def test_zero_success_failure_stop_and_censored_outcomes(self):
        plan, raw = sample("B06:STOP_DEVICE")
        raw["ordinary"][0].update(outcome="FAILED", quality="FAIL", output_ns=[])
        raw["rt"][0].update(outcome="CENSORED", finished_ns=None)
        raw["window"]["stops"][0].update(stopped_ns=None, retained=1)
        result = run(plan, raw)
        self.assertIsNone(result["metrics"]["B06.cpu_correct"]["value"])
        self.assertEqual(result["ordinary"]["counts"]["FAILED"], 1)
        self.assertEqual(result["metrics"]["B06.quality"]["outcomes"]["FAIL"], 1)
        self.assertEqual(result["rt"]["counts"]["CENSORED"], 1)
        self.assertEqual(result["rt"]["deadlines"]["UNKNOWN"], 1)
        self.assertEqual(result["metrics"]["B06.stop"]["unknown"], 1)

    def test_denominator_loss_and_identity_mismatch(self):
        plan, raw = sample()
        raw["ordinary"].pop()
        self.assertEqual(run(plan, raw)["status"], "NOT_MEASURABLE")
        raw["ordinary"] *= 2
        with self.assertRaises(ValueError):
            run(plan, raw)
        with self.assertRaises(ValueError):
            measure.aggregate(json.dumps(plan).encode(), b'{"plan_sha256":"old"}')

    def test_unbound_output_scope_and_parallel_workers_are_not_silently_waived(self):
        plan, raw = sample()
        del plan["output_source"]
        self.assertIn("ordinary.output_contract", run(plan, raw)["missing"])
        plan["model"] = "PARALLEL_DAG_V1"
        self.assertIn("dag.worker_intervals", run(plan, raw)["missing"])
        plan["stage"] = "M4"
        with self.assertRaises(ValueError):
            run(plan, raw)

    def test_missed_release_is_counted_without_inventing_a_dispatch(self):
        plan, raw = sample()
        raw["rt"][0].update(outcome="MISSED", ready_ns=None, cpu_ns=[], dispatch_ns=None, finished_ns=None)
        rt = run(plan, raw)["rt"]
        self.assertEqual(rt["cpu_ns"], 0)
        self.assertEqual(rt["deadlines"]["MISS"], 1)
        self.assertFalse(rt["dispatch_delay_ns_by_cpu"])
        raw["rt"][0]["dispatch_ns"] = 109
        with self.assertRaises(ValueError):
            run(plan, raw)

    def test_invalid_ordinary_success_never_creates_a_rate(self):
        plan, raw = sample()
        raw["ordinary"][0]["quality"] = "FAIL"
        with self.assertRaises(ValueError):
            run(plan, raw)
        del raw["ordinary"][0]["quality"]
        self.assertIn("ordinary.quality", run(plan, raw)["missing"])
        raw["ordinary"][0]["output_ns"] = []
        with self.assertRaises(ValueError):
            run(plan, raw)
        del raw["ordinary"][0]["output_ns"]
        result = run(plan, raw)
        self.assertEqual(result["status"], "NOT_MEASURABLE")
        self.assertIsNone(result["ordinary"]["correct_per_second"]["value"])

    def test_warmup_cost_sensor_and_control_pair_are_part_of_the_contract(self):
        plan, raw = sample("EB09:IO_DESKTOP")
        self.assertEqual(run(plan, raw)["supplemental"]["transport"]["first_byte_ns"], 6)
        for bad in [dict(warmup_ns=0), dict(overhead_cpu_ns=3)]:
            self.assertIn("measurement_cost", run(plan, dict(raw, **bad))["missing"])
        raw["window"]["cold_off_workload_sha256"] = "d" * 64
        self.assertIsNone(run(plan, raw)["metrics"]["EB09.control_cost"])
        plan, raw = sample("EB04:THERMAL")
        raw["window"]["energy_scope"] = "device"
        self.assertIsNone(run(plan, raw)["metrics"]["EB04.energy"])

    def test_precise_nearest_rank_and_no_unfrozen_percentiles(self):
        stats = measure.distribution(range(1, 2001), 1000)
        self.assertEqual([stats[k] for k in ("p50", "p95", "p99", "p99.9", "max")],
                         [1000, 1900, 1980, 1998, 2000])
        for minimum in [None, 2]:
            self.assertIsNone(measure.distribution([2], minimum)["p99.9"])

    def test_physical_completion_not_ack_and_no_made_up_energy(self):
        result = run(*sample("B06:IO_DEVICE"))
        self.assertEqual(result["metrics"]["B06.device_time"]["max"], 5)
        self.assertEqual(result["metrics"]["B06.cpu_correct"]["value"], 21)
        plan, raw = sample("EB04:THERMAL")
        self.assertEqual(run(plan, raw)["metrics"]["EB04.energy"]["value"], .0009)
        del raw["window"]["sensor"]
        self.assertEqual(run(plan, raw)["status"], "NOT_MEASURABLE")

    def test_partial_native_capture_cannot_become_mixed_success(self):
        raw = uart(rows()) + b"CYX1"
        result = measure.uart_observations(raw)
        self.assertEqual(result["partial_bytes"], 4)
        self.assertEqual(result["cpu_ns"], [3000000] * 3)
        self.assertEqual(result["status"], "NOT_MEASURABLE")
        self.assertIn("rt.supply", result["missing"])
        self.assertNotIn("correct_per_second", result)

    def test_m1_wall_times_are_bound_to_original_readbacks(self):
        m1 = measure.m1
        model = m1.MODEL.read_bytes()
        with TemporaryDirectory() as folder:
            path = Path(folder) / "result.json"
            raw = dict(case=m1.CASE, status="FAIL", formal_verdict=False, clock_domain="guest_monotonic",
                       model_sha256=sha256(model).hexdigest(), workload=m1.workload(), probes={})
            blob = m1.WIRE.pack(m1.MAGIC, 6, 10, 20, 2_000_020, *m1.expected(model),
                                0, 0, 0, 0, 0, 3, 0, 2_000_030)
            path.with_name("root-0.bin").write_bytes(blob)
            path.with_name("root-1.bin").write_bytes(blob)
            path.with_name("root-3.bin").write_bytes(b"partial")
            raw["probes"]["0"] = m1.probe(blob, "0")
            path.write_text(json.dumps(raw))
            result = measure.m1_observations(path)
            self.assertEqual(result["roots"]["0"]["inference_wall_ns"], 10)
            timing = result["roots"]["0"]
            self.assertEqual(timing["load_and_batch_wall_ns"], 10)
            self.assertEqual(timing["batch_end_to_resumed_wall_ns"], 2_000_000)
            self.assertEqual(timing["resumed_after_target_ns"], 0)
            self.assertEqual(timing["resumed_to_done_wall_ns"], 10)
            self.assertIsNone(timing["model_cpu_ns"])
            self.assertIsNone(timing["file_pacing"])
            self.assertEqual(result["unobserved"], 3)
            self.assertEqual(result["correct"], 1)
            self.assertIn("predictions", result["unconfirmed_readbacks"]["1"])
            self.assertIn("error", result["unconfirmed_readbacks"]["3"])
            self.assertEqual(result["status"], "NOT_MEASURABLE")
            raw["probes"]["0"]["inference_end_ns"] = 22
            path.write_text(json.dumps(raw))
            with self.assertRaises(ValueError):
                measure.m1_observations(path)

    def test_file_waits_are_included_but_never_guessed(self):
        m1 = measure.m1
        model = m1.MODEL.read_bytes()
        with TemporaryDirectory() as folder:
            path = Path(folder) / "result.json"
            blob = m1.WIRE.pack(m1.MAGIC, 6, 10, 510_000_010, 515_000_010, *m1.expected(model),
                                0, 0, 0, 0, 44, 3, 0, 515_000_020)
            raw = dict(case=m1.CASE, status="FAIL", formal_verdict=False, clock_domain="guest_monotonic",
                       model_sha256=sha256(model).hexdigest(), workload=m1.workload(),
                       probes={"3": m1.probe(blob, "3")})
            path.with_name("root-3.bin").write_bytes(blob)
            path.write_text(json.dumps(raw))
            timing = measure.m1_observations(path)["roots"]["3"]
            self.assertEqual(timing["load_and_batch_wall_ns"], 510_000_000)
            self.assertEqual(timing["batch_end_to_resumed_wall_ns"], 5_000_000)
            self.assertEqual(timing["resumed_after_target_ns"], 3_000_000)
            self.assertEqual(timing["file_pacing"]["planned_sleeps"], 5)
            self.assertIsNone(timing["file_pacing"]["actual_wait_ns"])
            raw.update(stopped_readback=False, probes={})
            path.write_text(json.dumps(raw))
            partial = measure.m1_observations(path)
            self.assertIn("3", partial["unconfirmed_readbacks"])
            self.assertEqual(partial["correct"], 0)
            raw.update(probes={"3": m1.probe(blob, "3")})
            path.write_text(json.dumps(raw))
            with self.assertRaises(ValueError):
                measure.m1_observations(path)

    def test_periodic_default_and_absolute_have_distinct_immutable_sources(self):
        rt = measure.native
        with patch.object(rt, "assemble_business", side_effect=lambda _, __, source: source):
            baseline = rt.compile_business(None, None, "periodic")
            self.assertEqual(periodic.compile_workload(None, None, "periodic", pacing="relative"), baseline)
            absolute = periodic.compile_workload(None, None, "periodic", pacing="absolute")
        self.assertEqual(sha256(baseline.encode()).hexdigest(), measure.PERIODIC_SOURCE)
        self.assertEqual(sha256(absolute.encode()).hexdigest(), measure.ABSOLUTE_SOURCE)
        self.assertIn("add x0, x0, x25", baseline)
        self.assertIn("ldr x26, [x19, #24]", absolute)
        self.assertIn("csel x26, x0, x26, eq", absolute)
        self.assertIn("adds x26, x26, x25", absolute)
        self.assertIn("str x26, [x19, #56]", absolute)

    def test_periodic_build_isolated_and_bound_to_selected_package(self):
        rt = periodic.rt
        with TemporaryDirectory() as folder:
            work = Path(folder) / "absolute"
            kernel = work / "kernel.elf"
            fixture = work / "fixture"

            def prepare(output, rustc, case, control_plane, workload, policy):
                self.assertEqual((output, case, control_plane, policy),
                                 (fixture, "periodic", "off", rt.periodic_policy))
                workload(rustc, output / "native", case)
                return {"catalog_sha256": {}}

            with patch.object(rt, "prepare_signed_fixture", side_effect=prepare), \
                 patch.object(rt, "build", return_value=(kernel, {})) as build, \
                 patch.object(rt, "compile_periodic_business") as compile_business:
                self.assertEqual(periodic.build(work, "absolute"), (kernel, fixture))
                self.assertTrue(compile_business.call_args.kwargs["absolute"])
                self.assertEqual(build.call_args.args[:2], (work, fixture))
                with self.assertRaises(FileExistsError):
                    periodic.build(work, "relative")

    def test_concurrent_arithmetic_only_verifies_the_latest_retained_sums(self):
        rt = measure.native
        with TemporaryDirectory() as folder:
            root = Path(folder)
            capture = root / "capture"
            capture.mkdir()
            (root / "business.rs").write_bytes(b"fixture")
            (root / "business-package.elf").write_bytes(b"program")
            (root / "kernel.elf").write_bytes(b"embedded program")
            (capture / "serial.bin").write_bytes(uart(rows()))
            qmp = reference_qmp()
            cpus = qmp[-1]["message"]["return"]
            for cpu in cpus:
                cpu["thread-id"] = 100
            snapshots = [dict(pid=100, monotonic_ns=t, threads=[
                dict(name=f"CPU {i}/TCG", tid=i + 1, cpu_ns=t) for i in range(4)]) for t in (1, 2)]
            (capture / "darwin-threads.json").write_text(json.dumps(snapshots))
            (capture / "qmp.jsonl").write_text("".join(json.dumps(row) + "\n" for row in qmp))
            terms = rt.TERMS["periodic"]
            total = terms * (terms + 1) // 2
            report = dict(status="OBSERVED", case="periodic", formal_verdict=False, control_plane_contract="off",
                          linux_treatment="NOT_RUN", darwin_diagnostic=True, guest_execution=True, qemu_exit=0,
                          darwin_threads_sha256=rt.digest(capture / "darwin-threads.json"), qemu_sha256="a" * 64,
                          topology=dict(rt.reference_roster(cpus, rows()), darwin_tcg_tids=[1, 2, 3, 4]),
                          kernel_sha256=rt.digest(root / "kernel.elf"), qmp_sha256=rt.digest(capture / "qmp.jsonl"),
                          serial_sha256=rt.digest(capture / "serial.bin"), probe_sha256={})
            plan = dict(kind="DARWIN_PERIODIC_DIAGNOSTIC", case="periodic", control_plane="off", formal_verdict=False,
                        kernel_sha256=report["kernel_sha256"], qemu=dict(binary_sha256=report["qemu_sha256"]),
                        build=dict(source_sha256=rt.digest(root / "business.rs"),
                                   package_sha256=rt.digest(root / "business-package.elf")))
            (root / "plan.json").write_text(json.dumps(plan))

            def record(slot, value):
                probe = capture / f"probe-{slot}.bin"
                probe.write_bytes(struct.pack("<8Q", rt.PROBE_MAGIC, 3, value, 1, terms, terms, 0, 0))
                report["probe_sha256"][slot] = rt.digest(probe)
                (capture / "run.json").write_text(json.dumps(report))

            for slot in ("1", "2", "3"):
                record(slot, total)
            with self.assertRaises(ValueError):
                measure.periodic_observations(root)
            with patch.multiple(measure, PERIODIC_SOURCE=rt.digest(root / "business.rs"),
                                PERIODIC_IMAGE=rt.digest(root / "business-package.elf")):
                result = measure.periodic_observations(root)
                self.assertEqual(result["status"], "NOT_MEASURABLE")
                self.assertEqual(result["pacing"], "relative")
                self.assertEqual(result["ordinary"]["latest_sums_checked"], 2)
                self.assertEqual(result["ordinary"]["reported_completions"], 6)
                self.assertIsNone(result["ordinary"]["correct_per_second"])
                for pacing in ["absolute", "unregistered", None, []]:
                    (root / "plan.json").write_text(json.dumps(dict(plan, pacing=pacing)))
                    with self.assertRaises(ValueError):
                        measure.periodic_observations(root)
                with patch.multiple(measure, ABSOLUTE_SOURCE=rt.digest(root / "business.rs"),
                                    ABSOLUTE_IMAGE=rt.digest(root / "business-package.elf")):
                    (root / "plan.json").write_text(json.dumps(dict(plan, pacing="absolute")))
                    self.assertEqual(measure.periodic_observations(root)["pacing"], "absolute")
                (root / "plan.json").write_text(json.dumps(plan))
                record("3", total - 1)
                with self.assertRaises(ValueError):
                    measure.periodic_observations(root)
                record("3", total)
                (capture / "run.json").write_text(json.dumps(dict(report, status="FAIL", error="timeout")))
                failed = measure.periodic_observations(root)
                self.assertEqual(failed["producer_error"], "timeout")
                self.assertNotIn("ordinary", failed)
                (capture / "serial.bin").write_bytes(b"bad")
                with self.assertRaises(ValueError):
                    measure.periodic_observations(root)
