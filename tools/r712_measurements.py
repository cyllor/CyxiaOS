"""R7.12 §19.3 offline measurement of one declared mixed workload.

--plan PLAN --capture CAPTURE consumes one generation of normalized events.
--uart SERIAL, --periodic RUN or --m1 RESULT extracts only the local diagnostic it names.
See docs/implementation/r712-measurements.md. Never produces a gate verdict.
"""
import argparse
from collections import Counter, defaultdict
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import re

if __package__:
    from .r712_catalog import MANIFEST, load_design, require
    from . import qemu_darwin_threads
    from . import verify_v0303_realtime_default as native
    from . import verify_r712_m1 as m1
else:
    from r712_catalog import MANIFEST, load_design, require
    import qemu_darwin_threads
    import verify_v0303_realtime_default as native
    import verify_r712_m1 as m1


BOUNDARY = dict(formal_verdict=False, hardware_qualification=False, runtime="NOT_RUN",
                thresholds="UNBOUND", design_manifest_sha256=MANIFEST)
OUTCOMES = {"REJECTED", "FAILED", "CANCELLED", "TIMEOUT", "PARTIAL", "UNKNOWN", "CENSORED"}
# Local OFF periodic fixture rebuilt with compile_periodic_business(1_000_000, 500_000_000).
PERIODIC_SOURCE = "cd0eba1a37c862506765e208bdad64d0bd491612e05405329ad15225cebc8ddf"
PERIODIC_IMAGE = "f084c2afc92d312eff2f3b78b18c3965e53675749f836352c3a347451fb34deb"
ABSOLUTE_SOURCE = "523abd237f528abf101f935fd21e969ad1e1364affb0f3de2b02138788197027"
ABSOLUTE_IMAGE = "c9b543a09815cdec6ddcd9c7244a9070df85d3be192fa7a5e8b37b1b9bbc93c5"


@lru_cache(maxsize=1)
def catalog():
    return load_design(Path(__file__).resolve().parents[1] / "docs/design/v0.4/r7.12")


def named(value):
    return isinstance(value, str) and bool(value.strip())


def unsigned(value):
    return type(value) is int and 0 <= value < 1 << 64


def numbers(values):
    return isinstance(values, list) and all(unsigned(value) for value in values)


def distribution(samples, minimum):
    """Nearest rank with integer arithmetic. No calibrated sample gate means no quantile claim."""
    ordered = sorted(samples)
    n = len(ordered)
    result = {"samples": n, "max": ordered[-1] if n else None}
    for key, rank in (("p50", 500), ("p95", 950), ("p99", 990), ("p99.9", 999)):
        result[key] = ordered[(rank * n - 1) // 1000] if minimum and n >= minimum else None
    return result


def ratio(numerator, denominator, scale=1):
    value = None if numerator is None or not denominator else numerator * scale / denominator
    return dict(numerator=numerator, denominator=denominator, scale=scale, value=value)


def deadline(finish, due, error):
    if error is not None and unsigned(finish) and unsigned(due):
        if finish + error <= due:
            return "ON_TIME"
        if finish - error > due:
            return "MISS"
    return "UNKNOWN"


def checked_rows(records, expected, completed, missing):
    require(isinstance(expected, list) and expected and all(map(named, expected))
            and len(set(expected)) == len(expected), "missing/repeated planned identities")
    require(isinstance(records, list), "invalid outcome list")
    pending = set(expected)
    states = OUTCOMES | {completed}
    if completed == "FINISHED":
        states.add("MISSED")
    counts = Counter(dict.fromkeys(sorted(states), 0))
    for row in records:
        require(isinstance(row, dict) and row.get("id") in pending, "duplicate or unexpected outcome")
        pending.remove(row["id"])
        require(row.get("outcome") in states, "invalid outcome")
        counts[row["outcome"]] += 1
    if pending:
        missing.add("ordinary" if completed == "CORRECT" else "rt.outcome")
    counts.update(offered=len(expected), admitted=0, missing=len(pending))
    return counts


def ordinary(plan, raw, missing, elapsed, minimum):
    records = raw.get("ordinary", [])
    counts = checked_rows(records, plan["requests"], "CORRECT", missing)
    counts.update(first_valid=0, zero_output=0)
    quality = Counter(PASS=0, FAIL=0, UNKNOWN=0, UNJUDGED=0)
    terminal = defaultdict(list)
    first_by_outcome = defaultdict(list)
    first, after_admit, intervals, means = [], [], [], []
    kind = plan["output"]
    require(kind in ("token", "byte", "frame"), "output contract")
    for row in records:
        status = row["outcome"]
        judgement = row.get("quality")
        if judgement not in quality:
            missing.add("ordinary.quality")
            judgement = "UNKNOWN"
        elif status == "CORRECT":
            require(judgement == "PASS", "correct result failed quality rule")
        quality[judgement] += 1
        arrival, admission, end = (row.get(k) for k in ("arrival_ns", "admitted_ns", "terminal_ns"))
        if status == "REJECTED":
            require(admission is None and not row.get("output_ns"), "rejection after admission or output")
        if unsigned(admission):
            counts["admitted"] += 1
        elif status not in ("REJECTED", "UNKNOWN", "CENSORED"):
            missing.add("ordinary.admission")
        times = row.get("output_ns")
        if not numbers(times):
            missing.add("ordinary.output")
            times = []
        elif not times:
            counts["zero_output"] += 1
            require(status != "CORRECT", "correct result without valid output")
        else:
            counts["first_valid"] += 1
            require(kind == "token" or len(times) == 1, "expected first byte/frame only")
        if not unsigned(arrival):
            missing.add("ordinary.arrival")
            continue
        if end is None and status in ("UNKNOWN", "CENSORED"):
            pass
        elif not unsigned(end):
            missing.add("ordinary.terminal")
        else:
            terminal[status].append(end - arrival)
        sequence = [arrival] + ([admission] if unsigned(admission) else []) + times
        if unsigned(end):
            sequence.append(end)
        require(sequence == sorted(sequence) and raw["start_ns"] <= arrival <= sequence[-1] <= raw["end_ns"],
                "ordinary event order/window")
        if times:
            first.append(times[0] - arrival)
            first_by_outcome[status].append(times[0] - arrival)
            if unsigned(admission):
                after_admit.append(times[0] - admission)
            if kind == "token" and len(times) > 1:
                intervals.extend(right - left for left, right in zip(times, times[1:]))
                means.append((times[-1] - times[0]) / (len(times) - 1))
    complete = not any(key.startswith("ordinary") for key in missing)
    rate = ratio(counts["CORRECT"], elapsed if complete else None, 10**9)
    metrics = dict(first=distribution(first, minimum), admitted_first=distribution(after_admit, minimum),
                   total={k: distribution(v, minimum) for k, v in terminal.items()}, correct_throughput=rate,
                   quality=dict(rule=plan["quality_rule"], correct=counts["CORRECT"], outcomes=dict(quality)))
    if kind == "token":
        metrics.update(ttft_arrival=metrics["first"], ttft_admitted=metrics["admitted_first"],
                       itl=distribution(intervals, minimum), tpot_request_mean=distribution(means, minimum))
    return dict(counts=dict(counts), output=kind, quality=metrics["quality"],
                first_valid_ns=metrics["first"], correct_per_second=rate,
                first_valid_ns_by_outcome={k: distribution(v, minimum) for k, v in first_by_outcome.items()},
                terminal_ns=metrics["total"]), metrics


def realtime(plan, raw, missing, error, minimum):
    records = raw.get("rt", [])
    counts = checked_rows(records, plan["jobs"], "FINISHED", missing)
    deadlines = Counter(MISS=0, ON_TIME=0, UNKNOWN=0)
    dispatches = defaultdict(list)
    services, delays, responses = [], [], []
    for row in records:
        status = row["outcome"]
        release, ready, due, end = (row.get(k) for k in ("release_ns", "ready_ns", "deadline_ns", "finished_ns"))
        if status == "REJECTED":
            require(release is ready is end is row.get("dispatch_ns") is None and not row.get("cpu_ns"),
                    "rejected RT job executed")
            continue
        counts["admitted"] += 1
        if not unsigned(release):
            missing.add("rt.release")
            continue
        counts["released"] += 1
        require(raw["start_ns"] <= release <= raw["end_ns"], "release outside interval")
        if status == "MISSED":
            require(ready is end is row.get("dispatch_ns") is None and row.get("cpu_ns") == [],
                    "executed job marked as missed release")
        elif not unsigned(ready):
            missing.add("rt.release")
        else:
            require(release <= ready <= raw["end_ns"], "ready outside interval")
            delays.append(ready - release)
        if not unsigned(due) or (status == "FINISHED" and not unsigned(end)):
            missing.add("rt.deadline")
        if unsigned(due):
            require(due >= release, "deadline before release")
        if unsigned(end):
            require((ready if unsigned(ready) else release) <= end <= raw["end_ns"], "RT completion order")
            responses.append(end - release)
        deadlines["MISS" if status == "MISSED" else deadline(end, due, error)] += 1
        intervals = row.get("cpu_ns")
        if not numbers(intervals) or (status == "FINISHED" and not intervals):
            missing.add("rt.cpu")
        else:
            services.append(sum(intervals))
        if plan["variant"] == "B02:CPU" and status != "MISSED":
            cpu, dispatch = row.get("cpu"), row.get("dispatch_ns")
            if not all(map(unsigned, (cpu, dispatch, ready))):
                missing.add("rt.dispatch")
            else:
                require(ready <= dispatch <= (end if unsigned(end) else raw["end_ns"]), "dispatch order")
                dispatches[cpu].append(dispatch - ready)
    if not counts["released"]:
        missing.add("rt.release")
    supply = raw.get("supply") or {}
    if not named(supply.get("domain")) or not all(unsigned(supply.get(k)) for k in
                                                 ("available_cpu_ns", "consumed_cpu_ns",
                                                  "debt_cpu_ns", "lower_bound_cpu_ns")):
        missing.add("rt.supply")
    return dict(counts=dict(counts), deadlines=dict(deadlines), supply=supply, cpu_ns=sum(services) if services else None,
                ready_delay_ns=distribution(delays, minimum), response_ns=distribution(responses, minimum),
                dispatch_delay_ns_by_cpu={k: distribution(v, minimum) for k, v in dispatches.items()})


def window_metrics(bench, plan, raw, metrics, rt, missing, elapsed, error, minimum):
    window = raw.get("window") or {}
    correct = metrics["quality"]["correct"] if metrics["correct_throughput"]["denominator"] else None
    if bench in ("B02", "EB03", "EB09"):
        background = window.get("background_correct")
        if numbers(background) and background:
            metrics["background_progress"] = dict(windows=background, minimum=min(background))
        else:
            missing.add("background_progress")
    if bench == "B02":
        released = rt["counts"].get("released", 0)
        violation = ratio(rt["deadlines"]["MISS"], released)
        if rt["deadlines"]["UNKNOWN"] or rt["counts"]["missing"]:
            violation["value"] = None
        metrics["rt_violation"] = violation
        if unsigned(window.get("migrations")):
            metrics["migrations"] = window["migrations"]
        times = window.get("pending_enqueue_ns")
        if numbers(times):
            require(all(t <= raw["end_ns"] for t in times), "pending enqueue after snapshot")
            metrics["pending_age"] = raw["end_ns"] - min(times) if times else None
    if bench == "B06" or plan["variant"] == "B02:STOP":
        stops = window.get("stops", [])
        if not isinstance(stops, list) or (not stops and plan["variant"] != "B06:IO_DEVICE"):
            missing.add("rt.stop")
        else:
            spans, states = [], Counter()
            for stop in stops:
                start, end, due = (stop.get(k) for k in ("request_ns", "stopped_ns", "deadline_ns"))
                if not all(map(unsigned, (start, due, stop.get("retained")))):
                    missing.add("rt.stop")
                    continue
                require(raw["start_ns"] <= start <= raw["end_ns"] and start <= due, "stop request order")
                if unsigned(end):
                    require(start <= end <= raw["end_ns"], "stop order")
                    spans.append(end - start)
                elif not stop["retained"]:
                    missing.add("rt.stop.custody")
                states[deadline(end, due, error)] += 1
            metrics["stop"] = dict(latency_ns=distribution(spans, minimum), unknown=len(stops) - len(spans),
                                   deadlines=dict(states), events=stops)
    if bench == "B06":
        device = window.get("device") or {}
        times = [device.get(k) for k in ("submit_ns", "start_ns", "complete_ns", "ack_ns")]
        busy, available = device.get("busy_ns"), device.get("available_ns")
        if numbers(times) and unsigned(busy) and unsigned(available) and available and named(device.get("domain")):
            require(times == sorted(times) and raw["start_ns"] <= times[0] <= times[-1] <= raw["end_ns"]
                    and busy <= available, "device order")
            metrics.update(device_util=ratio(busy, available), device_time=distribution([times[2] - times[1]], minimum))
        else:
            missing.add("rt.device")
        cpu, failed = window.get("cpu_ns"), window.get("failed_cpu_ns")
        if unsigned(cpu) and unsigned(failed):
            require(failed <= cpu, "failed CPU exceeds actual")
            metrics["cpu_correct"] = dict(ratio(cpu, correct), failed_cpu_ns=failed)
    if bench == "EB03":
        memory = window.get("memory") or {}
        if not all(unsigned(memory.get(k)) for k in ("resident_bytes", "retained_bytes", "faults", "reclaimed_bytes")):
            missing.add("rt.memory")
        if unsigned(window.get("rx_bytes")) and unsigned(window.get("tx_bytes")):
            metrics["bandwidth"] = {k: ratio(window[k], elapsed, 10**9) for k in ("rx_bytes", "tx_bytes")}
        snapshots = window.get("outstanding")
        if (isinstance(snapshots, list) and snapshots and all(isinstance(s, dict) and s
                                                            and numbers(list(s.values())) for s in snapshots)):
            metrics["outstanding"] = snapshots
    if bench == "EB04":
        temps = window.get("temperature_mc")
        at = window.get("temperature_ns")
        if not (named(window.get("sensor")) and isinstance(temps, list) and temps and
                numbers(at) and len(at) == len(temps) and at == sorted(at)
                and raw["start_ns"] <= at[0] <= at[-1] <= raw["end_ns"] and
                all(type(t) is int for t in temps) and unsigned(window.get("transitions"))):
            missing.add("rt.thermal")
        else:
            metrics["heat"] = dict(sensor=window["sensor"], peak_c=max(temps) / 1000, at_ns=at,
                                   celsius=[t / 1000 for t in temps])
        if (unsigned(window.get("energy_uj")) and window.get("energy_scope") == "whole_system"
                and unsigned(window.get("energy_error_uj")) and unsigned(window.get("idle_uj"))):
            metrics["energy"] = ratio(window["energy_uj"] / 1_000_000, correct)
    if bench == "EB09":
        start, frame, end = (window.get(k) for k in ("input_ns", "first_frame_ns", "present_ns"))
        if all(map(unsigned, (start, frame, end))):
            require(raw["start_ns"] <= start <= frame <= end <= raw["end_ns"], "display order")
            metrics["display"] = distribution([end - start], minimum)
        else:
            missing.add("rt.display")
        control, cold_off = window.get("control_cpu_ns"), window.get("cold_off_cpu_ns")
        if (unsigned(control) and unsigned(cold_off) and named(window.get("cold_off_run_id"))
                and window["cold_off_run_id"] != plan["run_id"]
                and window.get("cold_off_duration_ns") == elapsed
                and window.get("cold_off_workload_sha256") == plan["workload_sha256"]):
            metrics["control_cost"] = control - cold_off
        if plan["variant"] == "EB09:IO_DESKTOP":
            transport = window.get("transport") or {}
            times = [transport.get(k) for k in ("submit_ns", "first_byte_ns", "complete_ns")]
            if not numbers(times):
                missing.add("rt.transport")
            else:
                require(times == sorted(times) and raw["start_ns"] <= times[0] <= times[-1] <= raw["end_ns"],
                        "transport order")
                metrics["transport"] = dict(first_byte_ns=times[1] - times[0], completion_ns=times[2] - times[0])


def parse(data):
    def checked(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "ambiguous JSON keys")
        return obj

    def invalid(value):
        raise ValueError(f"invalid number {value}")

    record = json.loads(data, object_pairs_hook=checked, parse_constant=invalid)
    require(isinstance(record, dict), "expected JSON object")
    return record


def aggregate(plan_bytes, capture_bytes):
    plan, raw = parse(plan_bytes), parse(capture_bytes)
    digest = sha256(plan_bytes).hexdigest()
    require(raw.get("plan_sha256") == digest and raw.get("run_id") == plan["run_id"], "wrong plan/run")
    require(all(named(plan.get(k)) for k in ("profile", "quality_rule", "run_id", "clock"))
            and all(re.fullmatch("[0-9a-f]{64}", plan[k]) for k in ("workload_sha256", "kernel_sha256")),
            "missing measurement identity")
    variant = plan["variant"]
    contract = catalog()["variants"][variant]
    require(plan["stage"] in contract["stage"].split("/")
            and plan["model"] in ("SERIAL_V1", "PARALLEL_DAG_V1"), "wrong stage or model")
    bench = variant.split(":")[0]
    missing = set()
    if plan["model"] == "PARALLEL_DAG_V1":
        missing.add("dag.worker_intervals")
    if not named(plan.get("output_source")):
        missing.add("ordinary.output_contract")
    if (not unsigned(plan.get("warmup_ns")) or raw.get("warmup_ns") != plan["warmup_ns"]
            or not unsigned(raw.get("overhead_cpu_ns")) or not unsigned(plan.get("max_overhead_cpu_ns"))
            or raw["overhead_cpu_ns"] > plan["max_overhead_cpu_ns"]):
        missing.add("measurement_cost")
    for name in ["ordinary", "window", *(p["probe_id"] for p in contract["probe_contracts"])]:
        if not named(plan.get("probes", {}).get(name)):
            missing.add(name)
    require(unsigned(raw["start_ns"]) and unsigned(raw["end_ns"]) and raw["end_ns"] > raw["start_ns"],
            "invalid measurement interval")
    error = raw.get("error_ns")
    if raw.get("clock") != plan["clock"] or not (unsigned(error) and unsigned(plan.get("max_error_ns"))
                                                 and error <= plan["max_error_ns"]):
        missing.add("clock")
        error = None
    if not unsigned(raw.get("lost")) or raw["lost"]:
        missing.add("trace_loss")
        error = None
    minimum = plan.get("minimum_samples")
    if not unsigned(minimum) or not minimum or error is None:
        missing.add("statistics")
        minimum = None
    elapsed = raw["end_ns"] - raw["start_ns"] if error is not None else None
    client, metrics = ordinary(plan, raw, missing, elapsed, minimum)
    rt = realtime(plan, raw, missing, error, minimum)
    window_metrics(bench, plan, raw, metrics, rt, missing, elapsed, error, minimum)
    # The mixed list is a set of references, not a waiver of original benchmark metrics.
    retained = set(catalog()["benchmarks"][bench]["metrics"])
    if plan["output"] != "token":
        retained -= {bench + "." + field for field in ("ttft_arrival", "ttft_admitted", "itl")}
    supplemental = {key: metrics[key] for key in ("tpot_request_mean", "itl", "ttft_arrival", "ttft_admitted",
                                                   "transport", "stop")
                    if key in metrics and bench + "." + key not in retained}
    results = {}
    for key in sorted(retained):
        name = key.split(".")[1]
        if name not in metrics:
            missing.add(key)
        results[key] = metrics.get(name)
    return dict(BOUNDARY, status="NOT_MEASURABLE" if missing else "OBSERVED_ONLY", missing=sorted(missing),
                case_id=contract["case_id"], scope=contract["scope"], plan_sha256=digest,
                capture_sha256=sha256(capture_bytes).hexdigest(), overhead_cpu_ns=raw.get("overhead_cpu_ns"),
                plan=plan, duration_ns=elapsed, error_ns=error, lost=raw.get("lost"), metrics=results,
                supplemental=supplemental, rt=rt, ordinary=client, window=raw.get("window"))


def uart_observations(data):
    """Read the original CYX1 stream. Only the periodic chain can attribute per-job debits."""
    wire = native.FrameDecoder()
    events, failures = [], []
    for payload in wire.feed(data):
        try:
            row = native.payload_row(payload)
        except native.GuestContractFailure as exc:
            failures.append(dict(error=str(exc), row=payload.decode("ascii", "replace").strip()))
            continue
        if row is not None:
            events.append(row)
    anchor = [row[2] for row in events if row[0] == "RT_ANCHOR"]
    require(wire.frames > 0 and len(anchor) <= 1, "invalid native capture")
    trace = native.periodic_rt_chain(events, anchor[0], strict=False) if anchor else {}
    return dict(BOUNDARY, status="NOT_MEASURABLE", capture_sha256=sha256(data).hexdigest(),
                missing=["ordinary_correct_throughput", "rt.ready", "rt.dispatch", "rt.supply", "clock_error_bound"],
                frames=wire.frames, partial_bytes=len(wire.buffer), lost=wire.loss, corrupt=wire.corrupt,
                failures=failures, diagnostic_chain=trace, cpu_ns=trace.get("cpu"),
                observed_rows=dict(Counter(e[0] for e in events)),
                ordinary_progress=[row[1:] for row in events if row[0] == "V020_SIGNED_BUSINESS_PROGRESS"])


def periodic_observations(root):
    """Recheck the concurrent fixed-sum fixture without assuming a per-request success history."""
    capture = root / "capture"
    report = parse((capture / "run.json").read_bytes())
    plan = parse((root / "plan.json").read_bytes())
    # Older plans predate the explicit pacing field. They must still match
    # the original relative fixture, never the new phase-locked program.
    pacing = plan.get("pacing", "relative")
    require(pacing in ("relative", "absolute"), "unregistered pacing")
    source_id, image_id = ((ABSOLUTE_SOURCE, ABSOLUTE_IMAGE) if pacing == "absolute"
                           else (PERIODIC_SOURCE, PERIODIC_IMAGE))
    require(report["case"] == "periodic" and report["control_plane_contract"] == "off"
            and report["formal_verdict"] is False and report["status"] in ("OBSERVED", "FAIL")
            and report["darwin_diagnostic"] is True
            and report["linux_treatment"] == "NOT_RUN", "wrong periodic capture")
    require(plan["kind"] == "DARWIN_PERIODIC_DIAGNOSTIC" and plan["case"] == report["case"]
            and plan["control_plane"] == "off" and plan["formal_verdict"] is False
            and plan["kernel_sha256"] == report["kernel_sha256"]
            and plan["qemu"]["binary_sha256"] == report["qemu_sha256"]
            and plan["build"]["source_sha256"] == source_id
            and plan["build"]["package_sha256"] == image_id, "periodic plan mismatch")
    image = (root / "business-package.elf").read_bytes()
    kernel = (root / "kernel.elf").read_bytes()
    require(native.digest(root / "business.rs") == source_id and sha256(image).hexdigest() == image_id
            and image in kernel and sha256(kernel).hexdigest() == report["kernel_sha256"], "periodic code mismatch")
    serial = (capture / "serial.bin").read_bytes()
    require(sha256(serial).hexdigest() == report["serial_sha256"], "periodic UART mismatch")
    if report["status"] == "FAIL":
        # There may be no stopped snapshot, even when progress was seen on the UART.
        result = uart_observations(serial) if serial else dict(BOUNDARY, status="NOT_MEASURABLE", missing=["UART"])
        result.update(variant="B02:CPU", pacing=pacing, source_sha256=source_id,
                      kernel_sha256=report["kernel_sha256"], workload_sha256=image_id,
                      producer_status=report["status"], producer_error=report.get("error"))
        result["missing"].append("completed_capture")
        return result
    require(report["guest_execution"] is True and report["qemu_exit"] == 0, "incomplete periodic run")
    probes = {slot: (capture / f"probe-{slot}.bin").read_bytes() for slot in ("1", "2", "3")}
    qmp = (capture / "qmp.jsonl").read_bytes()
    snapshots = (capture / "darwin-threads.json").read_bytes()
    require(sha256(qmp).hexdigest() == report["qmp_sha256"]
            and sha256(snapshots).hexdigest() == report["darwin_threads_sha256"]
            and {k: sha256(v).hexdigest() for k, v in probes.items()} == report["probe_sha256"],
            "periodic raw digest mismatch")
    # check() restricts coexistence to progress after RT_ANCHOR and a closed RT boundary.
    events = native.decode(serial)
    trace = native.check(events, "periodic", "off")
    cpus = native.stopped_reference_cpus(parse(line) for line in qmp.splitlines())
    tids = qemu_darwin_threads.verify(cpus, json.loads(snapshots))
    topology = dict(native.reference_roster(cpus, events), darwin_tcg_tids=tids)
    require(topology == report["topology"], "wrong stopped topology")
    checked = {slot: native.verify_probe(data, "periodic",
                                         trace["completed_jobs"] if slot == native.RT_PROBE_SLOT else 1, slot)
               for slot, data in probes.items()}
    ordinary = {slot: row for slot, row in checked.items() if slot != native.RT_PROBE_SLOT}
    result = uart_observations(serial)
    result.update(variant="B02:CPU", pacing=pacing, producer_status=report["status"],
                  scope="local concurrent signed periodic RT_SOFT and GENERAL",
                  topology=topology, qemu_sha256=report["qemu_sha256"], trace_loss=trace["trace_loss"],
                  epoch=trace["epoch"], kernel_sha256=report["kernel_sha256"], workload_sha256=image_id,
                  source_sha256=source_id, probe_sha256=report["probe_sha256"], qmp_sha256=report["qmp_sha256"],
                  rt_readback=checked[native.RT_PROBE_SLOT], completed_rt_jobs=trace["completed_jobs"],
                  ordinary_progress=trace["ordinary_progress"],
                  ordinary=dict(readbacks=ordinary, latest_sums_checked=len(ordinary), correct_per_second=None,
                                reported_completions=sum(row["completed"] for row in ordinary.values())))
    result["missing"].extend(["ordinary_request_history", "measurement_cost", "statistics"])
    if trace["trace_loss"]["observed"]:
        result["missing"].append("trace_loss")
    return result


def m1_observations(path):
    """Cold-OFF ordinary inference has no matching concurrent RT stream."""
    data = path.read_bytes()
    raw = parse(data)
    require(raw["case"] == m1.CASE and raw["formal_verdict"] is False
            and raw["status"] in ("PASS", "FAIL"), "not a G04 readback")
    probes = raw.get("probes", {})
    slots = {"0", "1", "2", "3"}
    if "stopped_readback" in raw:
        require(raw["stopped_readback"] is True or
                (raw["stopped_readback"] is False and raw["status"] == "FAIL" and not probes),
                "unconfirmed M1 readback reported as complete")
    require(set(probes) <= slots and (raw["status"] == "FAIL" or set(probes) == slots), "wrong root set")
    if probes:
        require(raw["model_sha256"] == sha256(m1.MODEL.read_bytes()).hexdigest()
                and raw["clock_domain"] == "guest_monotonic"
                and raw["workload"] == m1.workload(), "workload, model or clock mismatch")
    roots = {}
    for key, row in probes.items():
        blob = path.with_name(f"root-{key}.bin").read_bytes()
        decoded = m1.probe(blob, key)
        require(json.dumps(decoded, sort_keys=True) == json.dumps(row, sort_keys=True), "readback mismatch")
        start, end = decoded["start_ns"], decoded["inference_end_ns"]
        resumed, done = decoded["resumed_ns"], decoded["done_ns"]
        # The signed fixture requests Sleep(end + 2 ms). No probe records
        # when the SVC actually blocked or whether it was already overdue.
        target = end + 2_000_000
        pacing = (dict(planned_sleeps=5, period_ns=100_000_000, offset_ns=5_000_000, actual_wait_ns=None)
                  if key == "3" else None)
        roots[key] = dict(correct=decoded["correct"], readback_sha256=sha256(blob).hexdigest(),
                          predictions=decoded["predictions"], model_cpu_ns=None, file_pacing=pacing,
                          load_and_batch_wall_ns=end - start, sleep_target_ns=target,
                          batch_end_to_resumed_wall_ns=resumed - end, resumed_after_target_ns=resumed - target,
                          resumed_to_done_wall_ns=done - resumed, start_to_done_wall_ns=done - start,
                          # Keep these original inclusive fields for existing consumers.
                          inference_wall_ns=end - start, through_wake_wall_ns=resumed - start)
    # A failed boot can leave QMP samples taken before the final stop. Never add them to the denominator.
    unconfirmed = {}
    if raw["status"] == "FAIL" and raw.get("model_sha256") == sha256(m1.MODEL.read_bytes()).hexdigest():
        for slot in sorted(slots - set(probes)):
            sample = path.with_name(f"root-{slot}.bin")
            if sample.is_file():
                blob = sample.read_bytes()
                item = unconfirmed[slot] = dict(readback_sha256=sha256(blob).hexdigest())
                try:
                    item["predictions"] = m1.probe(blob, slot)["predictions"]
                except ValueError as failure:
                    item["error"] = str(failure)
    return dict(BOUNDARY, status="NOT_MEASURABLE", capture_sha256=sha256(data).hexdigest(),
                producer_status=raw["status"], producer_error=raw.get("error"), kernel_sha256=raw.get("kernel_sha256"),
                qemu_sha256=raw.get("qemu_sha256"), model_sha256=raw.get("model_sha256"),
                input_sha256=raw.get("workload", {}).get("input_sha256"), package_sha256=raw.get("package_sha256"),
                missing=["concurrent_rt", "rt.supply", "ordinary_cpu_ns", "clock_error_bound",
                         "model_cpu_ns", "file_pacing.actual_wait_ns"], roots=roots,
                stopped_readback=raw.get("stopped_readback"),
                unconfirmed_readbacks=unconfirmed, observed=len(roots), unobserved=4 - len(roots),
                correct=sum(row["correct"] for row in roots.values()))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    source = cli.add_mutually_exclusive_group(required=True)
    source.add_argument("--plan", type=Path)
    source.add_argument("--uart", type=Path)
    source.add_argument("--periodic", type=Path)
    source.add_argument("--m1", type=Path)
    cli.add_argument("--capture", type=Path)
    args = cli.parse_args()
    if bool(args.plan) != bool(args.capture):
        cli.error("--plan and --capture must be used together")
    try:
        if args.plan:
            result = aggregate(args.plan.read_bytes(), args.capture.read_bytes())
        elif args.uart:
            result = uart_observations(args.uart.read_bytes())
        elif args.periodic:
            result = periodic_observations(args.periodic)
        else:
            result = m1_observations(args.m1)
        print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError) as error:
        print(json.dumps(dict(BOUNDARY, status="INVALID_INPUT", error=str(error))))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
