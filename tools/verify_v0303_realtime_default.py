#!/usr/bin/env python3
"""Exercise signed RT_SOFT tasks in the default production execution path.

Two fixed disposable workloads use the public RFC 8032 test key in three cold
boots: periodic with the default control plane ON, periodic OFF, and overrun
OFF. The normal
kernel authorizes and schedules root 2 as periodic; roots 1 and 3 execute the
same signed native ELF as GENERAL tasks. This is a QEMU integration check,
never a hard-real-time or production-key qualification. No selftest feature,
guest PASS string, supplied result JSON, or unframed UART text can certify it.
"""
from __future__ import annotations

import argparse
import base64
from calendar import timegm
from datetime import datetime
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time

try:
    from .elf64 import decode as decode_elf, require, symbol
    from .transport import FrameDecoder
except ImportError:
    from elf64 import decode as decode_elf, require, symbol
    from transport import FrameDecoder
try:
    from .v0303_host_sched_samples import HostSchedSamples
except ImportError:
    from v0303_host_sched_samples import HostSchedSamples


ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-unknown-none-softfloat"
PERIOD_NS = 500_000_000
DEADLINE_NS = 400_000_000
BUDGET_NS = 30_000_000
EXIT_MARGIN_NS = 100_000
NATIVE_TURN_NS = 4_000_000  # 2 ms work limit plus a separately prepaid stop slice
ANCHOR_PRIORITY = 10
MINIMUM_JOBS = 3
# Owner-approved ceiling for the *cumulative* RT trace-loss counter (the b of
# RT_TRACE_LOST).  It is not the ring capacity (RECORDS=192): b counts every
# push suppressed while the ring is full, and a real retained periodic-on
# capture (run 50485240118) reached b=540 across 30 interleaved loss reports
# while its RELEASE/SETTLE/COMPLETE chain stayed intact.  A full 90 s capture
# must be judgeable, so 4096 covers the observed 540 with 7.6x headroom while
# keeping a finite, fail-closed ceiling.  Saturation (c!=0), b==0, b>4096,
# owner mismatch and a decreasing b remain TraceLossFailure.
TRACE_LOSS_BOUND = 4096
# The normal worker report covers four 100 ms windows. Two consecutive
# samples can fall within one 500 ms Sleep. Three span a full period.
PERIODIC_PROGRESS_SAMPLES = 3
TIMEOUT_SECONDS = 90
# Upper bound for the "four vCPU threads exist" readiness poll before the
# main-only renice.  The wait is charged to the TIMEOUT_SECONDS deadline,
# which started at Popen; it never extends that deadline.
RENICE_VCPU_WAIT_SECONDS = 1.0
# Structured non-PASS failure labels. They are diagnostic only: the verdict
# stays FAIL with the original error text, timeout, failed evidence and one
# cold boot per case. None of these labels is a PASS, retry, or relaxed gate.
TIMEOUT_INCONCLUSIVE = "TIMEOUT_INCONCLUSIVE"
TRACE_LOSS = "TRACE_LOSS"
GUEST_CONTRACT = "GUEST_CONTRACT"
EVIDENCE_INCONCLUSIVE = "EVIDENCE_INCONCLUSIVE"
HOST_OR_VERIFIER_FAILURE = "HOST_OR_VERIFIER_FAILURE"
MULTIPLE_NON_PASS_CAUSES = "MULTIPLE_NON_PASS_CAUSES"
TREATMENT_INVALID = "TREATMENT_INVALID"
FAILURE_CLASSES = frozenset({TIMEOUT_INCONCLUSIVE, TRACE_LOSS, GUEST_CONTRACT,
                             EVIDENCE_INCONCLUSIVE, HOST_OR_VERIFIER_FAILURE,
                             MULTIPLE_NON_PASS_CAUSES, TREATMENT_INVALID})
# Entry to the existing workflow host-phase telemetry. The proxy is recorded
# separately by tools/realtime_ci_inputs.py host-phase and is never an RT
# verdict input, threshold, or retry signal.
HOST_TELEMETRY = {
    "runner_speed_proxy": "artifacts/realtime-default-host/runner-speed.json",
    "producer": "tools/realtime_ci_inputs.py host-phase",
    "purpose": "host-phase runner-speed proxy for diagnosis only; never an RT verdict input",
}
PROBE_MAGIC = 0x4359585254443031
PROBE_BYTES = 64
BACKING_BYTES = 29 * 4096
RT_PROBE_SLOT = "2"
TERMS = {"periodic": 1_000_000, "budget": 1 << 32}
CASES = tuple(TERMS)
RUN_CASES = {"periodic-on": ("periodic", "on"), "periodic-off": ("periodic", "off"),
             "budget-off": ("budget", "off")}
PUBLIC_KEY = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
REQUIRED_FEATURES = {"default", "v0199-local-native", "v020-production", "v0303-realtime",
                     "v0303-linux-process-trial", "v040-ipc-wait-bridge-trial",
                     "v040-cap-validate-native-gate-trial", "v040-role-handoff"}
DOMAIN_TRIAL = "v0303-domain-budget-trial"
FORBIDDEN_FEATURES = {"v0303-realtime-selftest", "v0303-realtime-strict-selftest",
                      "v020-production-diagnostic", "v0303-linux-vm-trial",
                      "v0303-dynamic-runtime-trial", "v020-el1-kaslr"}
REQUIRED_CFGS = {"cyxia_startup_catalog", "cyxia_signed_resident", "cyxia_business_package",
                 "cyxia_business_realtime"}
RT_LABELS = {"RT_ADMIT", "RT_LIMIT", "RT_ANCHOR", "RT_RELEASE", "RT_SETTLE",
             "RT_COMPLETE", "RT_STOP", "RT_TAIL", "RT_TRACE_LOST", "RT_MISSED"}
BOOT_LABELS = {"SMP_BOOT_OK", "CYXIA_CONTROL_PLANE", "V020_SIGNED_BUSINESS_READY",
               "V020_SIGNED_BUSINESS_PROGRESS", "V020_SIGNED_CONTROL_READY",
               "V0303_CPU0_GENERAL_PROGRESS", "V0303_CPU0_RT_PROGRESS"}
# Terminal failure rows are never evidence of a passing observation: they must
# fail closed even after a reported trace gap.
FAILURE_ROWS = {
    "RT_MISSED": "missed RT release without dispatch",
    "V020_SIGNED_REPORT_LOSS": "signed deferred report loss",
    "V020_SIGNED_RECOVERY_REPORT_LOSS": "signed recovery report loss",
    "V020_SIGNED_RESIDENT_OVERRUN": "signed resident budget overrun",
    "V020_SIGNED_RESIDENT_FAULT": "signed resident fault",
    "V020_SIGNED_RESIDENT_DEADLINE": "signed resident deadline overrun",
    "V020_SIGNED_RESIDENT_COORD_OVERRUN": "signed resident coordination overrun",
    "V020_SIGNED_RESIDENT_ROLE_FAULT": "signed resident role fault",
    "V020_SIGNED_RESIDENT_EXIT": "signed resident exit",
    "SMP_ERROR": "secondary CPU failure",
    "SMP_ERROR_FAR": "secondary CPU failure",
}
ROW = re.compile(rb"([A-Z][A-Z0-9_]*) a=(0|[1-9][0-9]*) b=(0|[1-9][0-9]*) c=(0|[1-9][0-9]*)\n?")


class GuestContractFailure(ValueError):
    """Explicit guest failure or probe/contract check failure (a ValueError)."""


class TraceLossFailure(GuestContractFailure):
    """RT_TRACE_LOST evidence loss; remains a strict fail-closed ValueError.

    Out-of-bound, saturated or non-periodic loss records keep the original
    ``bounded real-time trace overflow`` error text.  A bounded periodic loss
    that is followed by too few valid closed jobs (or a trailing open job) is
    also a trace-loss failure: the missing evidence, not a proved guest
    contract violation, is what prevents the verdict.
    """


class EvidenceFailure(ValueError):
    """UART/QMP evidence is incomplete, corrupt or unusable (a ValueError)."""


class TreatmentInvalidFailure(ValueError):
    """The main-only renice treatment could not be verified (never a PASS).

    This is a treatment-validity failure, not an efficacy or guest-contract
    verdict: the case stays FAIL with failure_class TREATMENT_INVALID.
    """


def guest_require(condition, message):
    if not condition:
        raise GuestContractFailure(message)


def evidence_require(condition, message):
    if not condition:
        raise EvidenceFailure(message)


def classify_failure(error, *, default=EVIDENCE_INCONCLUSIVE):
    """Explain an existing non-PASS error; never change the verdict or error text."""
    message = str(error)
    if isinstance(error, TreatmentInvalidFailure):
        return TREATMENT_INVALID
    if isinstance(error, TraceLossFailure) or "bounded real-time trace overflow" in message:
        return TRACE_LOSS
    if isinstance(error, TimeoutError):
        return TIMEOUT_INCONCLUSIVE
    if isinstance(error, GuestContractFailure):
        return GUEST_CONTRACT
    if isinstance(error, EvidenceFailure):
        return EVIDENCE_INCONCLUSIVE
    if isinstance(error, (OSError, subprocess.SubprocessError)):
        return HOST_OR_VERIFIER_FAILURE
    return default


def summarize_failure_classes(classes):
    """Keep one class only when every failed case has the same cause."""
    unique = {value for value in classes if value}
    if len(unique) == 1 and unique <= FAILURE_CLASSES:
        return unique.pop()
    return MULTIPLE_NON_PASS_CAUSES


def judge_guest_contract(function, *args, **kwargs):
    """Run a pure guest-contract judge, tagging its ValueError as a guest failure."""
    try:
        return function(*args, **kwargs)
    except TraceLossFailure:
        raise
    except ValueError as error:
        raise GuestContractFailure(str(error)) from error


def digest(path):
    value = sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            value.update(chunk)
    return value.hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def thread_nice_snapshot(pid):
    """Read only whitelisted scheduler fields for each QEMU host thread.

    A bad or truncated per-thread record skips that thread only; the count of
    skipped entries is kept.  An unreadable /proc is not fatal here.
    """
    try:
        names = os.listdir(f"/proc/{pid}/task")
    except OSError:
        return {"pid": pid, "available": False, "at_monotonic": time.monotonic(),
                "threads": [], "unreadable": 0}
    tids = []
    unreadable = 0
    for name in names:
        try:
            tids.append(int(name))
        except (TypeError, ValueError):
            unreadable += 1
    threads = []
    for tid in sorted(tids):
        try:
            stat = Path(f"/proc/{pid}/task/{tid}/stat").read_bytes()
            comm = Path(f"/proc/{pid}/task/{tid}/comm").read_text().strip()
            fields = stat.rsplit(b")", 1)[1].split()
            threads.append({"tid": tid, "comm": comm, "state": fields[0].decode("ascii"),
                            "priority": int(fields[15]), "nice": int(fields[16]),
                            "num_threads": int(fields[17]), "starttime": int(fields[19])})
        except (OSError, IndexError, ValueError):
            unreadable += 1
            continue
    return {"pid": pid, "available": True, "at_monotonic": time.monotonic(),
            "threads": threads, "unreadable": unreadable}


def vcpu_threads(snapshot):
    """The mttcg vCPU threads this run's -smp 4 must have created."""
    return [row for row in snapshot["threads"]
            if re.fullmatch(r"CPU \d+/TCG", row["comm"])]


def mark_treatment_invalid(result, reason):
    """Record a fail-closed treatment-validity failure (never a PASS)."""
    result["qemu_main_only"] = False
    result["qemu_treatment_valid"] = False
    result["qemu_treatment_invalid_reason"] = reason
    result.setdefault("qemu_main_renice_rc", None)
    return False


def core_siblings(cpu):
    topology = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list")
    siblings = topology.read_text().strip()
    if not siblings:
        raise ValueError("empty CPU topology")
    return siblings


def timing_cores(pid):
    """Dedicated runner only. Use distinct cores and leave one for collection."""
    cores = {}
    for cpu in sorted(os.sched_getaffinity(pid)):
        cores.setdefault(core_siblings(cpu), cpu)
        if len(cores) == 6:
            break
    if len(cores) < 6:
        raise ValueError("six independent cores required on the dedicated timing host")
    return list(cores.values())


def pin_timing_threads(pid, vcpus):
    return bind_tcg_threads(pid, vcpus, timing_cores(pid), dedicated=True)


def bind_tcg_threads(pid, vcpus, cpus, *, dedicated=False):
    """Separate the four TCG workers even when main has to share the host."""
    ids = {row["comm"]: row["tid"] for row in vcpus}
    expected = [f"CPU {n}/TCG" for n in range(4)]
    if len(vcpus) != 4 or set(ids) != set(expected) or len({pid, *ids.values()}) != 5:
        raise ValueError("unexpected TCG thread identities")
    return bind_worker_ids(pid, [ids[name] for name in expected], cpus, dedicated=dedicated)


def bind_worker_ids(pid, tids, cpus, *, dedicated):
    if len(tids) != 4 or len({pid, *tids}) != 5:
        raise ValueError("four distinct vCPU workers required")
    threads = {"main": pid} if dedicated else {}
    threads.update({f"vcpu{n}": tid for n, tid in enumerate(tids)})
    if len(set(cpus[:len(threads)])) < len(threads):
        raise ValueError("insufficient distinct CPUs for TCG workers")
    assigned = dict(zip(threads, cpus))
    for role, tid in threads.items():
        os.sched_setaffinity(tid, {assigned[role]})
        if os.sched_getaffinity(tid) != {assigned[role]}:
            raise ValueError(f"failed affinity readback for {role}")
    return assigned


def bind_qmp_workers(qmp, pid, deadline, result, *, dedicated):
    """Check QMP's actual CPU-to-TID map against the launched Linux process."""
    limit = min(deadline, time.monotonic() + RENICE_VCPU_WAIT_SECONDS)
    while time.monotonic() < limit:
        rows = qmp.execute("query-cpus-fast")
        if not isinstance(rows, list) or len(rows) > 4 or any(
                not isinstance(row, dict) or type(row.get("cpu-index")) is not int
                or row["cpu-index"] not in range(4) or type(row.get("thread-id")) is not int
                for row in rows):
            raise ValueError("invalid QMP CPU inventory")
        ids = {row["cpu-index"]: row["thread-id"] for row in rows}
        if len(ids) != len(rows):
            raise ValueError("duplicate QMP CPU index")
        result["qemu_vcpu_tids"] = ids
        if len(ids) == 4 and min(ids.values()) > 0:
            tids = [ids[index] for index in range(4)]
            task = Path(f"/proc/{pid}/task")
            if not all((task / str(tid)).is_dir() for tid in tids):
                raise ValueError("QMP vCPU thread outside launched QEMU")
            cpus = timing_cores(pid) if dedicated else sorted(os.sched_getaffinity(pid))
            return bind_worker_ids(pid, tids, cpus, dedicated=dedicated)
        time.sleep(.01)
    raise ValueError("four QMP vCPU threads did not become ready")


def renice_main_after_vcpu_ready(pid, result, timeout=RENICE_VCPU_WAIT_SECONDS):
    """Raise only tid==pid, after the four vCPU threads already exist.

    The readiness wait is capped at RENICE_VCPU_WAIT_SECONDS and charged to
    the already-running TIMEOUT_SECONDS deadline (which is never extended).
    Any missing precondition or failed readback is recorded as a
    treatment-validity failure, not an efficacy verdict.
    """
    timeout = min(max(float(timeout), 0.0), RENICE_VCPU_WAIT_SECONDS)
    started = time.monotonic()
    limit = started + timeout
    before = thread_nice_snapshot(pid)
    while (before.get("available") and len(vcpu_threads(before)) != 4
           and time.monotonic() < limit):
        time.sleep(0.01)
        before = thread_nice_snapshot(pid)
    result["qemu_thread_nice_before_renice"] = before
    result["qemu_main_renice_wait_ms"] = round(
        max(time.monotonic() - started, 0.0) * 1000.0, 3)
    main_before = next((row for row in before["threads"] if row["tid"] == pid), None)
    vcpus_before = vcpu_threads(before)
    if not before.get("available"):
        return mark_treatment_invalid(result, "thread nice snapshot unavailable")
    if main_before is None:
        return mark_treatment_invalid(result, "main thread missing from snapshot")
    if main_before["nice"] != 0:
        return mark_treatment_invalid(result, "main thread nice is not 0 before renice")
    if len(vcpus_before) != 4:
        return mark_treatment_invalid(
            result, "expected 4 vCPU threads, found %d" % len(vcpus_before))
    if any(row["nice"] != 0 for row in vcpus_before):
        return mark_treatment_invalid(result, "a vCPU thread has non-zero nice before renice")
    if os.environ.get("CYXIA_RT_RUNNER") == "self-hosted":
        try:
            result["qemu_thread_affinity"] = pin_timing_threads(pid, vcpus_before)
        except (OSError, ValueError) as exc:
            return mark_treatment_invalid(result, f"dedicated runner affinity failure: {exc}")
    elif os.environ.get("CYXIA_RT_RUNNER") == "github-hosted":
        try:
            result["qemu_thread_affinity"] = bind_tcg_threads(
                pid, vcpus_before, sorted(os.sched_getaffinity(pid)))
        except (OSError, ValueError) as exc:
            return mark_treatment_invalid(result, f"hosted runner affinity failure: {exc}")
    result["qemu_main_renice_requested_nice"] = -10
    result["qemu_renice_monotonic"] = time.monotonic()
    command_started = time.monotonic()
    try:
        result["qemu_main_renice_rc"] = subprocess.run(
            ["sudo", "-n", "renice", "-n", "-10", "-p", str(pid)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5).returncode
    except OSError as error:
        result["qemu_main_renice_rc"] = None
        result["qemu_main_renice_error"] = type(error).__name__
    except subprocess.TimeoutExpired as error:
        result["qemu_main_renice_rc"] = None
        result["qemu_main_renice_error"] = type(error).__name__
    result["qemu_main_renice_command_ms"] = round(
        max(time.monotonic() - command_started, 0.0) * 1000.0, 3)
    after = thread_nice_snapshot(pid)
    result["qemu_thread_nice_after_renice"] = after
    if result.get("qemu_main_renice_rc") != 0:
        return mark_treatment_invalid(
            result, "sudo -n renice failed (rc=%r)" % (result.get("qemu_main_renice_rc"),))
    if not after.get("available"):
        return mark_treatment_invalid(result, "thread nice snapshot unavailable after renice")
    main_after = next((row for row in after["threads"] if row["tid"] == pid), None)
    vcpus_after = vcpu_threads(after)
    if main_after is None:
        return mark_treatment_invalid(result, "main thread missing after renice")
    if main_after["nice"] != -10:
        return mark_treatment_invalid(
            result, "main thread nice after renice is %d, not -10" % main_after["nice"])
    if len(vcpus_after) != 4:
        return mark_treatment_invalid(
            result, "expected 4 vCPU threads after renice, found %d" % len(vcpus_after))
    if any(row["nice"] != 0 for row in vcpus_after):
        return mark_treatment_invalid(result, "a vCPU thread has non-zero nice after renice")
    result["qemu_main_only"] = True
    result["qemu_treatment_valid"] = True
    return True


def payload_row(payload):
    guest_require(not any(marker in payload for marker in (b"PANIC_STOP", b"SECURE_DEGRADED", b"FAIL")),
                  "guest reported failure")
    match = ROW.fullmatch(payload)
    if match:
        name = match[1].decode("ascii")
        if name in FAILURE_ROWS:
            raise GuestContractFailure(FAILURE_ROWS[name])
        values = tuple(int(match[index]) for index in range(2, 5))
        guest_require(all(value < 1 << 64 for value in values), "UART integer overflow")
        guest_require(not name.startswith("RT_") or name in RT_LABELS,
                      "unexpected RT profile or selftest marker")
        if name in RT_LABELS | BOOT_LABELS:
            return (name, *values)
    else:
        prefix = payload.split(b" ", 1)[0].strip()
        guest_require(not prefix.startswith(b"RT_") and prefix not in
                      {label.encode("ascii") for label in BOOT_LABELS | set(FAILURE_ROWS)},
                      "malformed required UART marker")
    return None


def decode(raw):
    decoder = FrameDecoder()
    result = []
    for payload in decoder.feed(raw):
        row = payload_row(payload)
        if row is not None:
            result.append(row)
    evidence_require(decoder.frames > 0 and not decoder.loss and not decoder.corrupt
                     and not decoder.buffer,
                     "native UART evidence is incomplete or corrupt")
    return result


def stopped_reference_cpus(transcript):
    """Read the stopped QMP inventory. Callers must separately verify MTTCG threads."""
    # Qmp.execute has a single outstanding numbered request. A partial-frame
    # stop may resume; only the final stop can supply the topology evidence.
    pending = None
    sequence = 0
    stopped = False
    status = cpus = None
    for row in transcript:
        require(isinstance(row, dict) and isinstance(row.get("message"), dict),
                "invalid QMP record")
        msg = row["message"]
        if row.get("direction") == "send":
            sequence += 1
            require(pending is None and type(msg.get("id")) is int and msg["id"] == sequence
                    and isinstance(msg.get("execute"), str), "ambiguous QMP command")
            pending = msg["execute"]
            if status is not None:
                require(pending == ("query-cpus-fast" if cpus is None else "quit"),
                        "command interrupted stopped topology capture")
        else:
            require(row.get("direction") == "receive", "invalid QMP direction")
            if "id" not in msg:
                require("return" not in msg and "error" not in msg, "unbound QMP reply")
                if msg.get("event") in ("RESUME", "RESET"):
                    require(status is None, "VM changed during stopped topology capture")
                    stopped = False
                continue
            require(pending is not None and type(msg["id"]) is int and msg["id"] == sequence
                    and "return" in msg and "error" not in msg, "unmatched QMP reply")
            value = msg["return"]
            if pending == "stop":
                stopped = True
            elif pending == "cont":
                stopped = False
            elif pending == "query-status":
                require(stopped and status is None and isinstance(value, dict)
                        and value.get("running") is False and value.get("status") == "paused",
                        "reference topology needs a stopped VM")
                status = value
            elif pending == "query-cpus-fast":
                require(stopped and status is not None and isinstance(value, list),
                        "missing stopped CPU inventory")
                cpus = value
            pending = None
    require(stopped and pending in (None, "quit") and cpus is not None and len(cpus) == 4,
            "missing four-vCPU reference inventory")
    indices = set()
    for cpu in cpus:
        require(isinstance(cpu, dict) and cpu.get("target") == "aarch64"
                and cpu.get("qom-type") == "cortex-a53-arm-cpu"
                and type(cpu.get("cpu-index")) is int and cpu["cpu-index"] in range(4)
                and type(cpu.get("thread-id")) is int and cpu["thread-id"] > 0,
                "invalid reference CPU")
        indices.add(cpu["cpu-index"])
    require(len(indices) == 4, "duplicate CPU or shared MTTCG thread")
    return cpus


def reference_topology(transcript, events):
    """Bind this fixed boot to the final stopped VM, never to an EL0 CPU claim."""
    cpus = stopped_reference_cpus(transcript)
    require(len({cpu["thread-id"] for cpu in cpus}) == 4, "duplicate CPU or shared MTTCG thread")
    return reference_roster(cpus, events)


def reference_roster(cpus, events):
    """Check guest admission against the already verified stopped inventory."""
    indices = {cpu["cpu-index"] for cpu in cpus}
    online = sum(1 << i for i in indices)
    boot = [r[1:] for r in events if r[0] == "SMP_BOOT_OK"]
    roster = [r[1:] for r in events if r[0] == "V020_SIGNED_BUSINESS_READY"]
    epochs = [r[3] for r in events if r[0] == "CYXIA_CONTROL_PLANE"]
    guest_require(boot == [(len(indices), online, 0)] and len(epochs) == 1 and epochs[0] > 0
                  and roster == [(epochs[0], 14, 0)], "guest boot or roster differs from reference")
    # QMP indices describe provisioned vCPUs. The roster describes admission.
    # Neither is evidence that a specific thread executed on a specific CPU.
    return {"profile": "REF-A53-QEMU-4", "vcpu_indices": sorted(indices), "online_mask": online,
            "business_mask": roster[0][1], "boot_epoch": epochs[0],
            "cpu0_business_execution": "NOT_RUN", "SEC-P06": "NOT_RUN"}


def periodic_rt_chain(events, anchor, *, strict):
    """Walk retained periodic RT records across interleaved bounded losses.

    A loss report is evidence, not a state transition: it never clears valid
    completed jobs or an open RELEASE/SETTLE chain.  While the strict
    release/settle/complete rules hold across the loss reports, the chain is
    validated as if they were absent and valid completed jobs accumulate.

    If a rule fails after at least one loss report, the in-flight job is
    treated as damaged: it is abandoned, RT_SETTLE/RT_COMPLETE remnants are
    skipped until the next valid RT_RELEASE, and the walk resynchronises at
    that release (or at the mismatching RT_RELEASE itself when it is a valid
    later periodic obligation).  Completed jobs before the gap are preserved.
    Without any preceding loss a mismatch raises the original strict
    ValueError.  RT_STOP/RT_TAIL are never resynchronised.  The loss flag is
    sticky: a report delivered at the consumer position can cover rejected
    pushes produced ahead of it, so a later mismatch stays loss-explainable.

    With ``strict=False`` (readiness/boundary only) a hard chain error stops
    the walk and is reported as ``broken`` instead of raised.
    """
    metadata = {"RT_ADMIT", "RT_LIMIT", "RT_ANCHOR"}
    current = None
    expected_release = anchor
    last_release = None
    awaiting_resync = False
    loss_seen = False
    completed, cpu, response = [], [], []
    resyncs = []
    loss_positions = []
    lost = 0
    broken = None

    def resync(position, b, c):
        nonlocal current, expected_release, last_release, awaiting_resync
        require(b >= anchor and (b - anchor) % PERIOD_NS == 0
                and (last_release is None or b > last_release)
                and c == b + DEADLINE_NS,
                "trace loss did not resynchronise at a later periodic obligation")
        current = {"release": b, "deadline": c, "cpu": 0, "slices": 0}
        expected_release = b
        last_release = b
        awaiting_resync = False
        resyncs.append({"position": position, "release_ns": b, "lost": lost})

    for position, (label, a, b, c) in enumerate(events):
        if label in metadata or not label.startswith("RT_"):
            continue
        try:
            require(a == 2, "wrong RT owner or execution after stop")
        except ValueError as error:
            if strict:
                raise
            broken = str(error)
            break
        if label == "RT_TRACE_LOST":
            loss_positions.append(position)
            lost = b
            loss_seen = True
            continue
        if label in ("RT_STOP", "RT_TAIL"):
            # A terminal stop is never a chain gap that may be resynchronised.
            message = ("stop without matching job debit" if label == "RT_STOP"
                       else "cancelled grant does not match the unspent native job tail")
            if strict:
                raise ValueError(message)
            broken = message
            break
        if label not in ("RT_RELEASE", "RT_SETTLE", "RT_COMPLETE"):
            if strict:
                raise ValueError("unexpected real-time record")
            broken = "unexpected real-time record"
            break
        if awaiting_resync:
            if label != "RT_RELEASE":
                # Remnant of the damaged job: only a release restarts evidence.
                continue
            try:
                resync(position, b, c)
            except ValueError as error:
                if strict:
                    raise
                broken = str(error)
                break
            continue
        try:
            if label == "RT_RELEASE":
                require(current is None and b == expected_release and c == b + DEADLINE_NS,
                        "missed, overlapping or rephased periodic obligation")
                current = {"release": b, "deadline": c, "cpu": 0, "slices": 0}
                last_release = b
            elif label == "RT_SETTLE":
                require(current is not None and 0 < b <= NATIVE_TURN_NS
                        and c == current["cpu"] + b and c <= BUDGET_NS,
                        "actual CPU does not reconcile with job budget")
                current.update(cpu=c, slices=current["slices"] + 1)
            else:
                require(current is not None and current["slices"] > 0
                        and current["release"] <= b <= current["deadline"]
                        and current["cpu"] <= b - current["release"]
                        and c == current["release"] + PERIOD_NS,
                        "completion is not a timely explicit periodic boundary")
                completed.append({**current, "completed_at_ns": b, "next_release_ns": c})
                cpu.append(current["cpu"])
                response.append(b - current["release"])
                expected_release, current = c, None
        except ValueError as error:
            if not loss_seen:
                if strict:
                    raise
                broken = str(error)
                break
            # A mismatch after a loss: preserve the completed prefix and resync.
            if label == "RT_RELEASE":
                try:
                    resync(position, b, c)
                except ValueError as resync_error:
                    if strict:
                        raise
                    broken = str(resync_error)
                    break
                continue
            current = None
            expected_release = None
            awaiting_resync = True
            continue
    return {"completed": completed, "cpu": cpu, "response": response,
            "current": current, "awaiting_resync": awaiting_resync,
            "resyncs": resyncs, "loss_positions": loss_positions,
            "lost": lost, "broken": broken}


def periodic_capture_ready(events):
    """Choose when the stopped periodic observation may begin.

    Readiness is monotone: once at least MINIMUM_JOBS valid jobs completed and
    enough post-anchor ordinary progress was observed, a following RT_RELEASE
    starts the next in-flight job and cannot invalidate readiness.  Interleaved
    bounded RT_TRACE_LOST reports are evidence only: they do not reset
    completed jobs or the intact chain.  A mismatch after a loss abandons only
    the damaged in-flight job, so completed valid jobs still count once the
    walk has resynchronised.  Readiness alone is not a passing boundary: the
    bounded stop helper below resumes until the trace is back on a completed
    job boundary, because check() rejects an open trailing job.  Terminal
    evidence still selects the boundary immediately so check() reports it.
    """
    if any(row[0] in ("RT_STOP", "RT_TAIL", "RT_MISSED") for row in events):
        return True
    anchor = next((index for index, row in enumerate(events)
                   if row[0] == "RT_ANCHOR"), None)
    if anchor is None:
        return False
    chain = periodic_rt_chain(events, events[anchor][2], strict=False)
    return (len(chain["completed"]) >= MINIMUM_JOBS
            and sum(row[0] == "V020_SIGNED_BUSINESS_PROGRESS"
                    for row in events[anchor + 1:])
            >= PERIODIC_PROGRESS_SAMPLES)


def periodic_job_boundary(events):
    """Whether the observed periodic RT trace has no open job.

    RT_RELEASE opens a job and only RT_COMPLETE closes it.  Terminal RT_STOP,
    RT_TAIL or explicit failure evidence ends the boundary search so check()
    can report the failure instead of waiting for a completion that cannot
    arrive.  Interleaved bounded RT_TRACE_LOST reports are not terminal and do
    not clear the chain; a loss-explainable mismatch abandons the damaged job
    (waiting for the next valid RT_RELEASE), while a trailing valid release or
    settle keeps the boundary open.  No job record at all is also a closed
    (empty) current job.
    """
    terminal = {"RT_STOP", "RT_TAIL"} | set(FAILURE_ROWS)
    if any(row[0] in terminal for row in events):
        return True
    anchor = next((index for index, row in enumerate(events)
                   if row[0] == "RT_ANCHOR"), None)
    if anchor is None:
        seen = [row[0] for row in events
                if row[0] in ("RT_RELEASE", "RT_SETTLE", "RT_COMPLETE")]
        return not seen or seen[-1] == "RT_COMPLETE"
    chain = periodic_rt_chain(events, events[anchor][2], strict=False)
    return chain["current"] is None


def budget_capture_ready(events):
    """Wait until the budget case can satisfy its post-stop GENERAL check.

    The GENERAL roots each execute a 500 ms Sleep after a completed job, so
    either turn counter can legitimately stand still across the first two
    progress frames after RT_STOP.  Freezing on that early pair turned a
    sleeping root into the fixed "RT stop did not preserve GENERAL progress"
    failure (a8dc/a8be evidence: one counter moved, the other held at 6000).
    Keep the deadline and the exact check() predicate: resume the same VM
    until both GENERAL counters have grown while the RT counter stays fixed.
    """
    stops = [index for index, row in enumerate(events) if row[0] == "RT_STOP"]
    if len(stops) != 1:
        return False
    after = [row[1:] for index, row in enumerate(events)
             if index > stops[0] and row[0] == "V020_SIGNED_BUSINESS_PROGRESS"]
    return (len(after) >= 2 and after[-1][0] > after[0][0]
            and after[-1][2] > after[0][2] and after[-1][1] == after[0][1])


def stop_periodic_observation(qmp, serial_read, decoder, events, snapshot, deadline):
    """Stop at a complete UART frame and a closed periodic job boundary.

    Readiness is monotone, but a passing periodic observation must end on a
    completed job boundary.  A QMP stop can interrupt CPU0 mid-frame or while
    the next periodic job is in flight.  Resume only the same VM, within the
    original deadline, until the decoder is at a frame boundary and the
    observed trace has no open job.  Already observed serial bytes are never
    deleted or rewritten: if the deadline expires with a partial frame or an
    open job, the capture fails closed instead of trimming the evidence.

    Bounded RT_TRACE_LOST reports are evidence, not a terminal boundary and
    not a state reset: the loop resumes until the retained periodic chain is
    valid and closed after any loss-explainable gap, or the original deadline
    fails it closed.
    """
    previous = qmp.deadline
    end = deadline if previous is None else min(deadline, previous)
    qmp.deadline = end
    resumes = 0
    try:
        while time.monotonic() < end:
            qmp.execute("stop")
            snapshot()
            serial_read()
            evidence_require(not decoder.loss and not decoder.corrupt,
                             "native UART evidence is incomplete or corrupt")
            # Readiness and the closed boundary must both hold: a job damaged
            # after a loss is abandoned only at the next valid release, so the
            # loop keeps resuming until that chain closes and the preserved
            # completed jobs still meet the minimum.
            if (not decoder.buffer and periodic_job_boundary(events)
                    and periodic_capture_ready(events)):
                if time.monotonic() >= end:
                    break
                return resumes
            qmp.execute("cont")
            resumes += 1
            remaining = end - time.monotonic()
            if remaining > 0:
                time.sleep(min(0.05, remaining))
        raise TimeoutError(
            "periodic observation did not reach a complete job boundary before the capture deadline")
    finally:
        # Cleanup can still quit a timed-out VM; it never changes the verdict.
        qmp.deadline = previous


def check(events, case, control_plane="off"):
    """Replay actual obligations and cumulative CPU without a guest verdict.

    RT_TRACE_LOST is retained as an explicit observation with a bounded
    cumulative count (1 <= lost <= TRACE_LOSS_BOUND, unsaturated and
    nondecreasing).  For the periodic workload loss reports never reset valid
    completed jobs or an intact RELEASE/SETTLE/COMPLETE chain: the intact
    chain is validated across interleaved reports.  Only a chain gap or
    mismatch after a loss abandons the damaged in-flight job and resyncs at
    the next valid RT_RELEASE, preserving the completed prefix.  At least
    MINIMUM_JOBS valid closed jobs and a closed chain (no open job) are still
    required.  Any other loss is a TraceLossFailure.
    """
    require(case in CASES, "unknown fixed workload")
    require(control_plane in ("on", "off"), "unknown control-plane contract")
    require(all(isinstance(row, tuple) and len(row) == 4 and isinstance(row[0], str)
                and all(type(value) is int and 0 <= value < 1 << 64 for value in row[1:])
                for row in events), "invalid event schema")
    require(all(not row[0].startswith("RT_") or row[0] in RT_LABELS for row in events),
            "unexpected RT profile or selftest marker")
    for label, message in FAILURE_ROWS.items():
        require(not any(row[0] == label for row in events), message)

    loss_positions = [index for index, row in enumerate(events) if row[0] == "RT_TRACE_LOST"]
    if loss_positions and case != "periodic":
        raise TraceLossFailure("bounded real-time trace overflow")
    lost_total = 0
    for position in loss_positions:
        _, owner, lost, saturated = events[position]
        if (owner != 2 or not 1 <= lost <= TRACE_LOSS_BOUND
                or saturated != 0 or lost < lost_total):
            raise TraceLossFailure("bounded real-time trace overflow")
        lost_total = lost
    trace_loss = {"observed": bool(loss_positions), "lost": lost_total,
                  "bound": TRACE_LOSS_BOUND, "reports": len(loss_positions),
                  "last_loss_position": loss_positions[-1] if loss_positions else None,
                  "resyncs": [], "resync_release_ns": None, "tolerated": False}

    def one(label):
        matches = [row[1:] for row in events if row[0] == label]
        require(len(matches) == 1, "missing or repeated " + label)
        return matches[0]

    require(one("SMP_BOOT_OK") == (4, 15, 0), "not the four-CPU normal boot")
    control = one("CYXIA_CONTROL_PLANE")
    enabled = int(control_plane == "on")
    require(control[0:2] == (enabled, enabled) and control[2] > 0,
            "cold boot did not establish the registered control-plane state")
    if enabled:
        ready = one("V020_SIGNED_CONTROL_READY")
        require(ready[0] == control[2] and ready[1] > 0 and ready[2] > 0,
                "default control plane did not establish a live deterministic decision")
    else:
        require(not any(row[0] == "V020_SIGNED_CONTROL_READY" for row in events),
                "OFF guest attached a control plane")
    require(one("V020_SIGNED_BUSINESS_READY") == (control[2], 14, 0),
            "signed ordinary business roster differs from the boot epoch")
    require(one("RT_ADMIT") == (2, 258, PERIOD_NS), "RT authorization or owner differs")
    require(one("RT_LIMIT") == (2, BUDGET_NS, DEADLINE_NS), "signed RT limits differ")
    slot, anchor, priority = one("RT_ANCHOR")
    require(slot == 2 and anchor > 0 and priority == ANCHOR_PRIORITY,
            "invalid immutable activation anchor")
    anchor_position = next(index for index, row in enumerate(events)
                           if row[0] == "RT_ANCHOR")
    if case == "periodic":
        chain = periodic_rt_chain(events, anchor, strict=True)
        completed, cpu, response = chain["completed"], chain["cpu"], chain["response"]
        current = chain["current"]
        stopped = tail = stop_reason = stop_position = None
        trace_loss["resyncs"] = chain["resyncs"]
        trace_loss["resync_release_ns"] = (chain["resyncs"][0]["release_ns"]
                                           if chain["resyncs"] else None)
    else:
        current = None
        expected_release = anchor
        completed, cpu, response = [], [], []
        stopped = None
        tail = None
        stop_reason = None
        stop_position = None
        metadata = {"RT_ADMIT", "RT_LIMIT", "RT_ANCHOR"}
        for position, (label, a, b, c) in enumerate(events):
            if label in metadata or not label.startswith("RT_"):
                continue
            require(a == 2 and stopped is None, "wrong RT owner or execution after stop")
            require(tail is None or label == "RT_STOP", "execution after final cancelled turn")
            if label == "RT_RELEASE":
                require(current is None and b == expected_release and c == b + DEADLINE_NS,
                        "missed, overlapping or rephased periodic obligation")
                current = {"release": b, "deadline": c, "cpu": 0, "slices": 0}
            elif label == "RT_SETTLE":
                require(current is not None and 0 < b <= NATIVE_TURN_NS
                        and c == current["cpu"] + b and c <= BUDGET_NS,
                        "actual CPU does not reconcile with job budget")
                current.update(cpu=c, slices=current["slices"] + 1)
            elif label == "RT_COMPLETE":
                require(case == "periodic" and current is not None and current["slices"] > 0
                        and current["release"] <= b <= current["deadline"]
                        and current["cpu"] <= b - current["release"]
                        and c == current["release"] + PERIOD_NS,
                        "completion is not a timely explicit periodic boundary")
                completed.append({**current, "completed_at_ns": b, "next_release_ns": c})
                cpu.append(current["cpu"])
                response.append(b - current["release"])
                expected_release, current = c, None
            elif label == "RT_TAIL":
                require(case == "budget" and current is not None and not completed
                        and EXIT_MARGIN_NS < b < NATIVE_TURN_NS
                        and current["cpu"] + b == BUDGET_NS
                        and current["release"] + current["cpu"] <= c < current["deadline"],
                        "cancelled grant does not match the unspent native job tail")
                tail = b
            elif label == "RT_STOP":
                require(case == "budget" and current is not None and not completed
                        and c == current["cpu"], "stop without matching job debit")
                if tail is None:
                    require(b == 1 and BUDGET_NS - EXIT_MARGIN_NS <= c <= BUDGET_NS,
                            "not the registered budget-exhaustion refusal")
                    stop_reason = "Budget"
                else:
                    require(b == 7 and c + tail == BUDGET_NS, "missing native stop reserve")
                    stop_reason = "StopReserve"
                stopped, stop_position = c, position
            else:
                raise ValueError("unexpected real-time record")
    # Only observations after RT_ANCHOR are coexistence evidence: boot-time
    # progress before the immutable activation anchor must not count.
    progress = [(index, row[1:]) for index, row in enumerate(events)
                if index > anchor_position and row[0] == "V020_SIGNED_BUSINESS_PROGRESS"]
    samples = PERIODIC_PROGRESS_SAMPLES if case == "periodic" else 2
    require(len(progress) >= samples and all(value > 0 for value in progress[-1][1]),
            "ordinary and periodic native tasks did not coexist")
    require(all(all(right[index] >= left[index] for index in range(3))
                for (_, left), (_, right) in zip(progress, progress[1:])),
            "business progress regressed")
    require(progress[-1][1][0] > progress[0][1][0] and progress[-1][1][2] > progress[0][1][2],
            "GENERAL tasks did not continue executing")
    if case == "periodic":
        # A passing periodic observation must end at a completed job boundary:
        # a trailing valid RELEASE/SETTLE without RT_COMPLETE is an in-flight
        # job, not a complete observation.  Valid completed jobs are preserved
        # across loss reports and loss-explainable gap resyncs.
        if loss_positions:
            if current is not None:
                raise TraceLossFailure(
                    "bounded real-time trace overflow: periodic trace does not end at a completed job boundary")
            if len(completed) < MINIMUM_JOBS:
                raise TraceLossFailure(
                    "bounded real-time trace overflow: insufficient complete periodic jobs")
            trace_loss["tolerated"] = True
        else:
            require(current is None,
                    "periodic trace does not end at a completed job boundary")
            require(len(completed) >= MINIMUM_JOBS,
                    "insufficient complete periodic jobs")
    else:
        require(stopped is not None, "budget overrun did not close the RT owner")
        after = [row for index, row in progress if index > stop_position]
        require(len(after) >= 2 and after[-1][0] > after[0][0]
                and after[-1][2] > after[0][2] and after[-1][1] == after[0][1],
                "RT stop did not preserve GENERAL progress and fence the RT task")
    return {"status": "PASS", "case": case, "mode": "RT_SOFT", "control_plane": control_plane,
            "epoch": control[2], "completed_jobs": len(completed), "jobs": completed,
            "cpu_ns": cpu, "response_ns": response, "anchor_ns": anchor,
            "stopped_cpu_ns": stopped, "stop_reason": stop_reason, "cancelled_tail_ns": tail,
            "ordinary_progress": [list(row) for _, row in progress],
            "trace_loss": trace_loss,
            "hardware_qualification": False, "formal_verdict": False}


def verify_probe(raw, case, minimum_completed, slot=RT_PROBE_SLOT):
    """Check one slot under its own RT (slot 2) or GENERAL (slot 1/3) scope.

    Only selector/slot 2 is the signed RT owner. Slots 1 and 3 execute the
    same ELF as GENERAL tasks, so they may legitimately complete whole inner
    sums; the budget non-completion rule applies to slot 2 only.
    """
    if type(slot) is int:
        slot = str(slot)
    require(case in CASES and slot in ("1", "2", "3"), "unknown probe slot or workload")
    require(len(raw) == PROBE_BYTES, "incomplete native computation probe")
    magic, completed, total, wake, terms, progress, reserved0, reserved1 = struct.unpack("<8Q", raw)
    require(magic == PROBE_MAGIC and terms == TERMS[case] and not reserved0 and not reserved1,
            "native computation identity differs")
    require(1 < progress <= terms + 1, "EL0 computation did not execute")
    arithmetic = terms * (terms + 1) // 2
    if slot == RT_PROBE_SLOT and case == "budget":
        require(completed == total == wake == 0 and progress < terms,
                "overrun workload unexpectedly completed")
    elif case == "periodic":
        require(completed >= minimum_completed > 0 and total == arithmetic and wake > 0,
                "EL0 arithmetic or explicit sleep result differs")
    else:
        # The EL0 probe keeps one inner sum T(T+1)/2, not completed times that
        # sum: total is zero until the first completion and stays that single
        # sum afterwards. wake is written only after a sleep returns, so a
        # second completion (or later) cannot have a zero wake value.
        require(total == (arithmetic if completed else 0),
                "GENERAL EL0 arithmetic structure differs")
        require(completed != 0 or wake == 0, "GENERAL sleep result before first completion")
        require(completed < 2 or wake > 0,
                "GENERAL sleep result is inconsistent with completed jobs")
    return {"completed": completed, "sum": total, "sleep_until_ns": wake,
            "terms": terms, "last_iteration": progress}


def source_inputs():
    names = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
                                    cwd=ROOT, timeout=30).decode().split("\0")
    prefixes = ("kernel/", "crates/", "user/", "vendor/", "ports/", "tools/", ".cargo/")
    exact = {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml"}
    return {name: digest(ROOT / name) for name in sorted(set(names))
            if name and (name.startswith(prefixes) or name in exact)
            and (ROOT / name).is_file() and not name.endswith(".pyc")}


def checked_build(messages, target_dir, *, signed, control_plane="off"):
    """Require the sole Cargo-identified default RT kernel and its own OUT_DIR."""
    return checked_catalog_build(messages, target_dir, signed=signed,
                                 control_plane=control_plane, realtime=True)


def checked_catalog_build(messages, target_dir, *, signed, control_plane, realtime,
                          domain_budget_trial=False):
    """Identify the signed root build, including presence or absence of an RT policy."""
    rows = [json.loads(line) for line in Path(messages).read_text().splitlines()]
    finished = [row for row in rows if row.get("reason") == "build-finished"]
    require(len(finished) == 1 and finished[0].get("success") is True,
            "missing successful compiler completion")
    kernels = [row for row in rows if row.get("reason") == "compiler-artifact"
               and row.get("target", {}).get("name") == "cyxia-kernel" and row.get("executable")]
    require(len(kernels) == 1, "expected one exact kernel compiler artifact")
    kernel = kernels[0]
    target_dir = Path(target_dir).resolve()
    expected = target_dir / TARGET / "release/cyxia-kernel"
    require(kernel.get("package_id") and Path(kernel.get("manifest_path", "")).resolve()
            == ROOT / "kernel/Cargo.toml" and Path(kernel["executable"]).resolve() == expected
            and expected.is_file() and kernel.get("target", {}).get("kind") == ["bin"]
            and kernel.get("profile", {}).get("test") is False,
            "kernel is not the fresh real release artifact")
    features = set(kernel.get("features", []))
    # The historical selftest/smp-selftest aliases are dependencies of the
    # normal v020-production bring-up itself. No additional fixture feature
    # is allowed; the real production cfgs below identify the selected path.
    required = REQUIRED_FEATURES | ({DOMAIN_TRIAL} if domain_budget_trial else set())
    require(required <= features and not features & FORBIDDEN_FEATURES
            and features <= required | {"legacy-desktop", "selftest", "smp-selftest"},
            "kernel feature profile changed")
    scripts = [row for row in rows if row.get("reason") == "build-script-executed"
               and row.get("package_id") == kernel["package_id"]]
    require(len(scripts) == 1, "kernel build-script identity is ambiguous")
    script = scripts[0]
    cfgs = set(script.get("cfgs", []))
    if domain_budget_trial:
        require(control_plane == "off" and not realtime and "cyxia_mobile_roots" in cfgs
                and "cyxia_completion_supply" not in cfgs,
                "expected the isolated mobile GENERAL domain trial")
    require(control_plane in ("on", "off") and REQUIRED_CFGS - {"cyxia_business_realtime"} <= cfgs
            and ("cyxia_business_realtime" in cfgs) is realtime
            and ("cyxia_control_plane_disabled" in cfgs) == (control_plane == "off")
            and ("cyxia_role_services" in cfgs) == (signed and control_plane == "on")
            and "cyxia_linux_process" not in cfgs and "cyxia_business_task_services" not in cfgs
            and ("cyxia_lifecycle_package_signature" in cfgs) is signed,
            "kernel signed lifecycle, ordinary ABI or control-plane profile changed")
    out_dir = Path(script["out_dir"]).resolve()
    require(out_dir.is_relative_to(target_dir / TARGET / "release/build"), "stale lifecycle OUT_DIR")
    message = out_dir / "startup-catalog/lifecycle-packages-to-sign.bin"
    require(message.is_file(), "missing current lifecycle roster")
    return {"executable": str(expected), "message": str(message), "package_id": kernel["package_id"],
            "features": sorted(features), "cfgs": sorted(cfgs), "elf_sha256": digest(expected),
            "message_sha256": digest(message)}


def compile_business(rustc, output, case):
    require(case in CASES, "unknown fixed workload")
    return compile_periodic_business(rustc, output, TERMS[case], PERIOD_NS)


def compile_periodic_business(rustc, output, terms, period_ns, *, absolute=False):
    # Keep the original release fixture byte-identical. The optional B02
    # comparison uses the first Clock sample as the local phase. A missed
    # target is a sticky probe failure, never a silently skipped period.
    advance = """    ldr x26, [x19, #24]
    cmp x26, #0
    csel x26, x0, x26, eq
    adds x26, x26, x25
    b.vs 3f
    cmp x26, x0
    b.hi 4f
3:
    mov x26, #1
    str x26, [x19, #56]
    brk #0
4:
    mov x0, x26""" if absolute else "    add x0, x0, x25"
    source = f'''#![no_std]
core::arch::global_asm!(r#"
.section .text
.global _start
_start:
    sub sp, sp, #64
    mov x19, sp
    ldr x20, ={PROBE_MAGIC}
    str x20, [x19]
    mov x21, #0
    stp x21, x21, [x19, #8]
    str x21, [x19, #24]
    ldr x22, ={terms}
    str x22, [x19, #32]
    stp x21, x21, [x19, #40]
    str x21, [x19, #56]
2:
    mov x23, #0
    mov x24, #1
1:
    add x23, x23, x24
    str x24, [x19, #40]
    add x24, x24, #1
    cmp x24, x22
    b.ls 1b
    str x23, [x19, #16]
    add x21, x21, #1
    str x21, [x19, #8]
    mov x0, #0
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x5, #0
    mov x8, #4
    svc #0
    ldr x25, ={period_ns}
{advance}
    str x0, [x19, #24]
    mov x8, #3
    svc #0
    b 2b
.ltorg
"#);
'''
    return assemble_business(rustc, output, source)


def assemble_business(rustc, output, source):
    from v020_task_vm_fixture import LINKER
    output.mkdir()
    assembly = output / "business.rs"
    assembly.write_text(source, encoding="ascii")
    script, obj, elf = output / "business.ld", output / "business.o", output / "business-package.elf"
    script.write_text(LINKER, encoding="ascii")
    sysroot = subprocess.check_output([str(rustc), "--print", "sysroot"], text=True, timeout=10).strip()
    version = subprocess.check_output([str(rustc), "-vV"], text=True, timeout=10)
    host = next(line[6:] for line in version.splitlines() if line.startswith("host: "))
    linker = Path(sysroot) / "lib/rustlib" / host / "bin/rust-lld"
    commands = [[str(rustc), "--edition=2024", "--crate-type=lib", "--emit=obj",
                 "--target", TARGET, "-Cpanic=abort", str(assembly), "-o", str(obj)],
                [str(linker), "-flavor", "gnu", "-m", "aarch64elf", "-pie", "-z",
                 "max-page-size=4096", "-T", str(script), str(obj), "-o", str(elf)]]
    for command in commands:
        subprocess.run(command, check=True, capture_output=True, text=True, timeout=60)
    raw = elf.read_bytes()
    parsed = decode_elf(raw)
    require((parsed["kind"], parsed["machine"], parsed["entry"]) == (3, 183, 4096)
            and len(parsed["segments"]) == 1, "fixture is not a static native PIE")
    load = parsed["segments"][0]
    require((load["type"], load["flags"], load["align"]) == (1, 5, 4096)
            and 0 < load["mem"] and load["va"] + load["mem"] <= 65536,
            "fixture exceeds the normal signed image")
    return raw, {"commands": commands, "rustc_version": version, "linker_sha256": digest(linker),
                 "source_sha256": digest(assembly), "package_sha256": sha256(raw).hexdigest()}


def compile_control_roles(rustc, output, catalog):
    """Existing signed D01 client packages; no kernel trial or synthetic READY."""
    from package_v020_role_services import ROLES
    output.mkdir()
    sources = ROOT / "user/v0199-control"
    env = dict(os.environ)
    env.update(CYX_CONTROL_CATALOG_DIGEST_HEX=digest(catalog / "offline-config.bin"),
               CYX_CONTROL_RULE_HASH_HEX=digest(catalog / "rule-profile.bin"))
    commands = []
    with (output / "compile.log").open("wb") as log:
        for role in ROLES:
            source = sources / ("sec_s_control.rs" if role in (2, 8) else "main.rs")
            command = [str(rustc), str(source), "--edition=2024", "--target", TARGET,
                       "--crate-name", "cyxia_native_control_role", "--cfg", f'control_role="{role}"',
                       "-A", "dead_code", "-C", "opt-level=2", "-C", "panic=abort",
                       "-C", "relocation-model=pic", "-C", "overflow-checks=yes", "-C", "strip=debuginfo"]
            for flag in ("-pie", "--no-dynamic-linker", "-Bsymbolic", "--no-undefined",
                         "--build-id=none", "-zmax-page-size=4096", "-zcommon-page-size=4096",
                         "-T" + str(sources / "linker.ld")):
                command += ["-C", "link-arg=" + flag]
            command += ["-o", str(output / f"v0199-role-{role}.elf")]
            subprocess.run(command, cwd=ROOT, env=env, stdout=log, stderr=log, check=True, timeout=60)
            commands.append(command)
    return {"commands": commands, "packages": {path.name: digest(path) for path in sorted(output.glob("*.elf"))},
            "authority": "PUBLIC_TEST_ROSTER_SIGNATURE_REQUIRED"}


def control_rules():
    """RuleProfile v2 for the signed sec_s_control DecisionRecord v3.

    Generation 9, rule 1, target 0x100. The two candidates are static
    ordinals 0 and 1 (weights 1 and 2). Rank 0 selects ordinal 1.
    """
    header = struct.pack("<IHHQIIQ", 0x43595255, 2, 32, 9, 1, 80, 0)
    entry = struct.pack("<IHHQHHHHII", 1, 1, 1, 0x100, 0, 0, 2, 0, 48, 0)
    return header + entry + struct.pack("<HHIHHI", 0, 1, 0, 1, 0, 0)


def periodic_policy(catalog, package_digest):
    from v0303_realtime_catalog import write_fixture

    return write_fixture(catalog, [{"selector": 2, "package_digest": package_digest,
        "phase_ns": 0, "period_ns": PERIOD_NS, "deadline_ns": DEADLINE_NS,
        "budget_ns": BUDGET_NS, "priority": ANCHOR_PRIORITY}])


def prepare(output, rustc, case, control_plane="off"):
    return prepare_signed_fixture(output, rustc, case, control_plane, compile_business, periodic_policy)


def prepare_signed_fixture(output, rustc, case, control_plane, workload, policy):
    """Bind a disposable native root and optional signed RT policy to one test catalog."""
    from package_v020_file_volume import prepare as prepare_volume
    from test_v020_signed_scratch_vector import LABEL, sign_scratch_fixture, unsigned_bytes
    from v0303_linux_process_fixture import canonical_security
    from verify_ed25519 import signature as verify_signature
    import v020_g1_genesis as genesis

    output.mkdir()
    catalog = output / "catalog"
    catalog.mkdir()
    (catalog / "offline-ed25519-pubkey.bin").write_bytes(PUBLIC_KEY)
    (output / "bootstrap-public.bin").write_bytes(PUBLIC_KEY)
    signatures = []
    with tempfile.TemporaryDirectory(prefix="cyxia-default-rt-public-") as directory:
        temporary = Path(directory)

        def sign(name, message):
            value = sign_scratch_fixture(temporary, message)
            verify_signature(PUBLIC_KEY, message, value)
            signatures.append({"name": name, "message_sha256": sha256(message).hexdigest(),
                               "signature_sha256": sha256(value).hexdigest()})
            return value

        rules = control_rules()
        security = canonical_security(rustc, sha256(rules).digest(), temporary)
        config = bytearray(unsigned_bytes(bytes.fromhex("794326c1fb634988b9cb237c8c32656f")))
        config[40:48] = rules[8:16]  # OfflineConfig.rule_generation
        for name, data, offset in (("rule-profile.bin", rules, 64),
                                   ("security-profile.bin", security, 96),
                                   ("key-manifest.bin", b"realtime-default-test-no-network", 128)):
            (catalog / name).write_bytes(data)
            config[offset:offset + 32] = sha256(data).digest()
        config = bytes(config) + sign("offline-config", LABEL + config)
        (catalog / "offline-config.bin").write_bytes(config)
        (catalog / "key-generation.txt").write_text("1\n", encoding="ascii")
        volume, message = prepare_volume(config, (2, 1))
        (catalog / "file-volume.bin").write_bytes(volume)
        (catalog / "file-volume.sig").write_bytes(sign("file-volume", message))
        business, compiled = workload(rustc, output / "native", case)
        (catalog / "business-package.elf").write_bytes(business)
        message = b"CYX/STARTUP-BUSINESS-PACKAGE/v1" + sha256(config).digest() + sha256(business).digest()
        (catalog / "business-package.sig").write_bytes(sign("business-package", message))
    realtime = policy(catalog, sha256(business).digest()) if policy is not None else None
    control_roles = (compile_control_roles(rustc, output / "control-roles", catalog)
                     if control_plane == "on" else None)
    seed = genesis.generate_image(output / "seed.raw", catalog=catalog,
                                  public_key=output / "bootstrap-public.bin")
    result = {"case": case, "guest_execution": False, "test_signing_key": "PUBLIC_RFC8032_VECTOR_1",
              "business": compiled, "signature_checks": signatures, "realtime": realtime,
              "control_plane": control_plane, "control_roles": control_roles,
              "genesis": seed, "catalog_sha256": {path.name: digest(path) for path in sorted(catalog.iterdir())}}
    write_json(output / "prepare.json", result)
    return result


def build(output, fixture, cargo, rustc, control_plane="off"):
    return build_signed_fixture(output, fixture, cargo, rustc, control_plane, realtime=True)


def build_signed_fixture(output, fixture, cargo, rustc, control_plane, *, realtime,
                         domain_budget_trial=False):
    from v0303_linux_process_fixture import sign_lifecycle
    target = output / "target"
    target.mkdir()
    env = {name: value for name, value in os.environ.items()
           if not name.startswith(("CYXIA_", "CARGO_PROFILE_")) and name not in
           {"RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"}}
    require(control_plane in ("on", "off"), "unknown control-plane contract")
    env.update(RUSTC=str(rustc), CARGO_INCREMENTAL="0",
               CYXIA_STARTUP_CATALOG_DIR=str(fixture / "catalog"), CARGO_TARGET_DIR=str(target))
    if control_plane == "off":
        env["CYXIA_CONTROL_PLANE"] = "off"
    else:
        env["CYXIA_STARTUP_ROLE_PACKAGES_DIR"] = str(fixture / "control-roles")
    command = [str(cargo), "build", "--locked", "--offline", "--release", "--target", TARGET,
               "-p", "cyxia-kernel", "--message-format=json-render-diagnostics"]
    if domain_budget_trial:
        require(not realtime and control_plane == "off", "domain trial requires GENERAL roots")
        env["CYXIA_COMPLETION_SUPPLY"] = "0"
        command.extend(["--features", DOMAIN_TRIAL])
    records = []
    for stage, signed in (("unsigned", False), ("signed", True)):
        messages = output / (stage + "-cargo.jsonl")
        with messages.open("wb") as stdout, (output / (stage + "-build.log")).open("wb") as stderr:
            compiled = subprocess.run(command, cwd=ROOT, env=env, stdout=stdout, stderr=stderr, timeout=600)
        require(compiled.returncode == 0, "signed catalog " + stage + " build failed; see build log")
        record = checked_catalog_build(messages, target, signed=signed,
                                       control_plane=control_plane, realtime=realtime,
                                       domain_budget_trial=domain_budget_trial)
        records.append(record)
        if not signed:
            sign_lifecycle(fixture, Path(record["message"]))
            if control_plane == "on":
                from package_v020_role_services import prepare as prepare_roles
                from test_v020_signed_scratch_vector import sign_scratch_fixture
                from verify_ed25519 import signature as verify_signature
                catalog = fixture / "catalog"
                require((catalog / "offline-ed25519-pubkey.bin").read_bytes() == PUBLIC_KEY,
                        "only the explicit public test trust anchor may sign role grants")
                wire, message = prepare_roles(Path(record["message"]).read_bytes(),
                                              ["2:0x11", "8:0x60", "11:0x2000"], [], [])
                with tempfile.TemporaryDirectory(prefix="cyxia-default-rt-roles-") as directory:
                    signature = sign_scratch_fixture(Path(directory), message)
                verify_signature(PUBLIC_KEY, message, signature)
                for name, data in (("role-services.bin", wire), ("role-services.sig", signature)):
                    with (catalog / name).open("xb") as stream:
                        stream.write(data)
    before, after = records
    kernel = Path(after["executable"])
    signature = (fixture / "catalog/lifecycle-packages.sig").read_bytes()
    image = kernel.read_bytes()
    require(before["message_sha256"] == after["message_sha256"]
            and before["features"] == after["features"] and before["package_id"] == after["package_id"]
            and before["elf_sha256"] != after["elf_sha256"] and len(signature) == 64
            and signature in image, "signed rebuild lost the exact compiled lifecycle binding")
    files = ("business-package.elf", "business-package.sig")
    rt_files = ("business-realtime.bin", "business-realtime.sig")
    if realtime:
        files += rt_files
    else:
        require(not any((fixture / "catalog" / name).exists() for name in rt_files),
                "unexpected RT policy on a GENERAL workload")
    require(all((fixture / "catalog" / name).read_bytes() in image for name in files),
            "final kernel does not embed the exact signed workload and RT policy")
    if control_plane == "on":
        require(all((fixture / "catalog" / name).read_bytes() in image
                    for name in ("role-services.bin", "role-services.sig")),
                "final default-ON kernel does not embed its exact signed control grants")
    final = output / "kernel.elf"
    shutil.copyfile(kernel, final)
    result = {"command": command, "unsigned": before, "signed": after,
              "kernel_sha256": digest(final), "lifecycle_signature_sha256": sha256(signature).hexdigest(),
              "control_plane_environment": "UNSET" if control_plane == "on" else "off",
              "role_grant_sha256": {name: digest(fixture / "catalog" / name) for name in
                  ("role-services.bin", "role-services.sig")} if control_plane == "on" else None}
    write_json(output / "build.json", result)
    return final, result



def symbol_containing(raw, fragment):
    """Resolve a uniquely named internal symbol (for example a Rust mangled static)."""
    parsed = decode_elf(raw)
    off, size, count = parsed["section_offset"], parsed["section_size"], parsed["section_count"]
    require(size == 64 and 0 < count <= 1024 and off + size * count <= len(raw),
            "bad kernel sections")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, off + size * index)
                for index in range(count)]
    names = []
    for section in sections:
        if section[1] != 2:
            continue
        require(section[6] < count and section[9] == 24 and section[5] % 24 == 0
                and section[4] + section[5] <= len(raw), "bad kernel symbol table")
        strings = sections[section[6]]
        require(strings[1] == 3 and strings[4] + strings[5] <= len(raw),
                "bad kernel symbol strings")
        table = raw[strings[4]:strings[4] + strings[5]]
        for position in range(section[4], section[4] + section[5], 24):
            index = struct.unpack_from("<I", raw, position)[0]
            require(index < len(table), "bad symbol name offset")
            end = table.find(b"\0", index)
            require(end >= 0, "unterminated kernel symbol")
            name = table[index:end]
            if fragment in name:
                names.append(name.decode("ascii"))
    require(len(names) == 1, "missing or ambiguous kernel symbol fragment")
    return symbol(raw, names[0], [load for load in parsed["segments"] if load["type"] == 1])


def probe_locations(kernel):
    locations = root_probe_locations(kernel)
    return {str(slot): locations[str(slot)] for slot in (1, 2, 3)}


def root_probe_locations(kernel):
    """The four fixed EL0 backing records remain bound to their root across migration."""
    raw = Path(kernel).read_bytes()
    parsed = decode_elf(raw)
    off, size, count = parsed["section_offset"], parsed["section_size"], parsed["section_count"]
    require(size == 64 and 0 < count <= 1024 and off + size * count <= len(raw), "bad kernel sections")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, off + size * index) for index in range(count)]
    names = []
    for section in sections:
        if section[1] != 2:
            continue
        require(section[6] < count and section[9] == 24 and section[5] % 24 == 0
                and section[4] + section[5] <= len(raw), "bad kernel symbol table")
        strings = sections[section[6]]
        require(strings[1] == 3 and strings[4] + strings[5] <= len(raw), "bad kernel symbol strings")
        table = raw[strings[4]:strings[4] + strings[5]]
        for position in range(section[4], section[4] + section[5], 24):
            index = struct.unpack_from("<I", raw, position)[0]
            require(index < len(table), "bad symbol name offset")
            end = table.find(b"\0", index)
            require(end >= 0, "unterminated kernel symbol")
            name = table[index:end]
            if b"signed_business7BACKING" in name:
                names.append(name.decode("ascii"))
    require(len(names) == 1, "missing or ambiguous signed business backing")
    backing = symbol(raw, names[0], [load for load in parsed["segments"] if load["type"] == 1])
    require(backing["size"] == 4 * BACKING_BYTES, "normal business backing layout changed")
    return {str(slot): {"pa": backing["pa"] + record * BACKING_BYTES + 65536 + 32768 - PROBE_BYTES,
                        "size": PROBE_BYTES} for record, slot in enumerate((1, 2, 3, 0))}


STARTUP_WAIT = "V020_SIGNED_STARTUP_WAIT_TRACE"
WAIT_V2 = struct.Struct("<53Q")  # 5 header words + latest and maximum, 24 words each
IPC_WAITS = "V040_SIGNED_IPC_WAITS"
IPC_WAIT_ROW = struct.Struct("<11Qq")
IPC_WAIT_EDGES = "V040_SIGNED_IPC_WAIT_EDGES"
IPC_GATE_ROW = struct.Struct("<9Q")
CPU_ACTIVITY = "V040_SIGNED_CPU_ACTIVITY"
CPU_ACTIVITY_ROW = struct.Struct("<16Q")


def decode_cpu_activity(raw):
    """Only the latest reconciled CPU0 interval can report CPU nanoseconds."""
    require(len(raw) == CPU_ACTIVITY_ROW.size, "invalid CPU0 activity extent")
    (state, attempts, missing, limited, boot, frequency, start, end, covered,
     direct, shared, residual, virtual, estimated, unknown_clock, absent_energy) = CPU_ACTIVITY_ROW.unpack(raw)
    require(state in (0, 1, 2), "invalid CPU0 activity state")
    row = dict(scope="CPU0", authoritative=False, state=("unseen_or_incomplete", "gap", "present")[state])
    if state == 0:
        return row
    require(0 < missing <= attempts and limited in (0, 1), "invalid CPU0 coverage")
    row.update(attempts=attempts, missing=missing, limited_optional_reentry=bool(limited))
    if state == 1:
        return row  # Old payload words can still contain a prior interval.
    require((missing < attempts or attempts == (1 << 64) - 1)
            and 0 < boot < (1 << 64) - 1 and frequency > 0 and virtual in (0, 1)
            and 0 < end - start <= 1_000_000_000, "invalid CPU0 interval")
    require(covered == direct + shared + residual, "unreconciled CPU0 activity")
    require((estimated, unknown_clock, absent_energy) == (1, 1, 1), "unsupported CPU0 observation quality")
    row.update(boot_epoch=boot, frequency_hz=frequency, counter="CNTVCT" if virtual else "CNTPCT",
               start_ns=start, end_ns=end, covered_cpu_ns=covered, direct_cpu_ns=direct,
               shared_service_cpu_ns=shared, unattributed_cpu_ns=residual,
               activity_quality="ESTIMATED", clock_quality="UNKNOWN", energy_status="NOT_MEASURABLE")
    return row


def decode_ipc_waits(raw):
    """Decode latest CPU0 observations. Eligibility is a check, never an inferred wake time."""
    require(len(raw) == 8 * IPC_WAIT_ROW.size, "invalid stopped IPC observation extent")
    result = []
    phases = ("empty", "incomplete", "parked", "eligible", "retried", "retried_without_sample")
    for slot, fields in enumerate(IPC_WAIT_ROW.iter_unpack(raw)):
        state, lost, boot, gen, direction, route, seq, deadline, park, ready, retry, code = fields
        require(state < len(phases), "invalid IPC observation phase")
        if not state:
            continue
        row = dict(slot=slot, state=phases[state])
        result.append(row)
        if state == 1:
            continue  # The owner was stopped during replacement.
        sender, receiver = divmod(route, 8)
        require(boot and gen and seq and sender < 8 and sender != receiver
                and ((direction == 1 and sender == slot) or (direction == 2 and receiver == slot)),
                "invalid IPC wait identity")
        row.update(overwritten=lost, boot_epoch=boot, actor_generation=gen, route=route,
                   direction="send" if direction == 1 else "receive", sequence=seq,
                   deadline_ns=deadline, park_ns=park)
        if state in (3, 4):
            require(ready >= park, "regressed IPC eligibility clock")
            row["first_eligible_check_ns"] = ready
        if state in (4, 5):
            require(retry >= (ready if state == 4 else park), "regressed IPC retry clock")
            row.update(retry_ns=retry, result=code)
    return result


def decode_ipc_wait_edges(raw, waits):
    """Join the latest gate sample to the same stopped wait, never to an older slot."""
    require(len(raw) == 8 * IPC_GATE_ROW.size, "invalid IPC gate extent")
    current = {row["slot"]: row for row in waits}
    observations = []
    for slot, fields in enumerate(IPC_GATE_ROW.iter_unpack(raw)):
        state, lost, gate, peer, seq, boot, gen, route, request = fields
        if state == 0:
            continue
        row = current.get(slot)
        require(row is not None and state <= 4, "unbound IPC gate observation")
        if state == 1 or row["state"] == "incomplete":
            observations.append(dict(slot=slot, state="incomplete"))
            continue
        require((boot, gen, route, request, lost) == (row["boot_epoch"], row["actor_generation"],
                row["route"], row["sequence"], row["overwritten"]) and gate >= row["park_ns"],
                "stale IPC gate observation")
        if state == 4:
            require(not peer and not seq and gate >= row["deadline_ns"], "invalid IPC timeout gate")
        else:
            expected = "receive" if state == 2 else "send"
            require(row["direction"] == expected and peer and seq and gate < row["deadline_ns"],
                    "invalid IPC queue transition")
        entry = dict(row, authoritative=False, gate_sample_ns=gate,
                     cause={2: "enqueue", 3: "dequeue", 4: "timeout"}[state],
                     park_to_gate_ns=gate - row["park_ns"])
        if peer:
            entry.update(peer_generation=peer, peer_sequence=seq)
        if "first_eligible_check_ns" in row:
            ready = row["first_eligible_check_ns"]
            require(gate <= ready, "IPC gate after eligibility sample")
            entry["gate_to_check_ns"] = ready - gate
            if "retry_ns" in row:
                entry["check_to_retry_ns"] = row["retry_ns"] - ready
        elif "retry_ns" in row:
            require(gate <= row["retry_ns"], "IPC gate after retry")
        observations.append(entry)
    return observations


def decode_startup_wait(raw, expected_sha256):
    """Decode only stopped WaitProbe V2 on the pinned 1 GHz PMU QEMU profile.

    The probe records the result of idle accounting. It cannot establish
    a root cause. Other turns can fail after the last successful wait.
    """
    require(len(raw) == WAIT_V2.size, "invalid startup wait extent")
    digest = sha256(raw).hexdigest()
    require(digest == expected_sha256, "startup wait SHA-256 mismatch")
    words = WAIT_V2.unpack(raw)
    magic, version, sequence, count, ordinal = words[:5]
    result = {"authoritative": False, "sha256": digest, "count": count}
    if not any(words):
        return result  # No completed observation. No synthetic zero-duration wait.
    require((magic, version) == (0x4359585741495431, 2), "unknown startup wait format")
    require(sequence == 2 * count and 1 <= ordinal <= count,
            "uncommitted startup wait sequence or invalid maximum index")

    def sample(row):
        # Internal phase numbers from signed_resident::wait_until. V2 appends
        # phases 3 and 4 without changing the original phase 0,1,2 offsets.
        require(row[0] > row[1] and row[16] in (0, 1), "invalid wait deadline or fault")
        points = [("start", 1), ("timer_armed", 4)]
        quiescent = any(row[18:21])
        require(quiescent == any(row[21:24]), "partial quiescent wait observations")
        if quiescent:
            points.extend([("wfi_return", 18), ("timer_deasserted", 21)])
        points.extend([("irq_masked", 7), ("timer_disabled", 10), ("end", 13)])
        segments = []
        for (before, i), (after, j) in zip(points, points[1:]):
            wall, cpu, irqs = (row[j + k] - row[i + k] for k in range(3))
            require(min(wall, cpu, irqs) >= 0, "regressed startup wait counter")
            segments.append({"from": before, "to": after, "wall_ns": wall,
                             "cpu_ns": cpu, "irqs": irqs})
        require(row[17] == row[14] - row[2], "inconsistent startup wait PMU delta")
        return {"deadline_ns": row[0], "start_wall_ns": row[1], "end_wall_ns": row[13],
                "wall_ns": row[13] - row[1], "cpu_ns": row[17],
                "irqs": row[15] - row[3], "gap_fault": bool(row[16]),
                "quiescent_samples": quiescent, "segments": segments}

    latest, maximum = words[5:29], words[29:]
    result.update(version=version, sequence=sequence, maximum_ordinal=ordinal,
                  latest=sample(latest), maximum=sample(maximum))
    if ordinal == count:
        require(latest == maximum, "latest startup wait differs from its maximum copy")
    else:
        # Equal durations retain the first maximum. The writer is CPU0 only.
        require(maximum[17] >= latest[17] and all(maximum[i + 13] <= latest[i + 1] for i in range(3)),
                "inconsistent earlier startup wait maximum")
    return result


def annotate_startup_wait(output, result):
    """Best-effort offline analysis. Never spend QMP time or change the verdict."""
    observations = result.get("failure_observations")
    if result.get("status") != "FAIL" or not observations or STARTUP_WAIT in observations["errors"]:
        return
    observations.pop("startup_wait", None)  # Never retain a stale decoded sample on recheck.
    report = observations["reports"].get(STARTUP_WAIT)
    if report is None:
        return
    try:
        name = STARTUP_WAIT + ".bin"
        require(isinstance(report, dict) and report.get("file") == name and report.get("complete") is True
                and isinstance(report.get("location"), dict)
                and report.get("bytes") == report["location"].get("size") == WAIT_V2.size,
                "incomplete startup wait capture")
        with (output / name).open("rb") as stream:
            raw = stream.read(WAIT_V2.size + 1)
        observations["startup_wait"] = decode_startup_wait(raw, report.get("sha256"))
    except (OSError, ValueError) as error:
        observations["errors"][STARTUP_WAIT] = str(error)


def scratch_error_location(raw, loads):
    """Resolve only the three diagnostic AtomicU64 objects of this ELF."""
    require(any(load["flags"] & 2 for load in loads), "missing writable kernel LOAD")
    parsed = decode_elf(raw)
    off, size, count = parsed["section_offset"], parsed["section_size"], parsed["section_count"]
    require(size == 64 and 0 < count <= 1024 and off >= 64
            and off + size * count <= len(raw), "bad kernel sections")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, off + size * i) for i in range(count)]
    labels = ("LAST_ERROR_CODE", "LAST_ERROR_SITE", "LAST_ERROR_SECTOR")
    names = {label: [] for label in labels}
    pattern = re.compile(rb"_ZN12cyxia_kernel3smp11scratch_blk(?:15(LAST_ERROR_CODE|LAST_ERROR_SITE)|17(LAST_ERROR_SECTOR))17h[0-9a-f]{16}E(?:\.[0-9]+)?")
    for section in sections:
        if section[1] != 2:
            continue
        require(section[6] < count and section[9] == 24 and section[5] % 24 == 0
                and section[4] + section[5] <= len(raw), "bad scratch symbol table")
        strings = sections[section[6]]
        require(strings[1] == 3 and strings[4] + strings[5] <= len(raw), "bad scratch symbol strings")
        table = raw[strings[4]:strings[4] + strings[5]]
        for position in range(section[4], section[4] + section[5], 24):
            index, info, _, shndx, _, length = struct.unpack_from("<IBBHQQ", raw, position)
            require(index < len(table), "bad scratch symbol name offset")
            end = table.find(b"\0", index)
            require(end >= 0, "unterminated scratch symbol")
            match = pattern.fullmatch(table[index:end])
            if match:
                require(info & 15 == 1 and 0 < shndx < count and length == 8,
                        "invalid scratch error object")
                label = (match[1] or match[2]).decode("ascii")
                names[label].append(table[index:end].decode("ascii"))
    require(all(len(names[label]) == 1 for label in labels), "missing or ambiguous scratch error symbols")
    locations = [symbol(raw, names[label][0], loads) for label in labels]
    first = locations[0]
    require(all(loc["size"] == 8 and loc["pa"] == first["pa"] + i * 8
                and loc["va"] == first["va"] + i * 8
                for i, loc in enumerate(locations)) and first["pa"] % 8 == 0,
            "scratch error objects not contiguous aligned words")
    require(sum(1 for seg in loads if seg["flags"] & 2 and seg["va"] <= first["va"]
                and first["va"] + 24 <= seg["va"] + seg["mem"]
                and first["va"] - seg["va"] + seg["pa"] == first["pa"]) == 1,
            "scratch error extent not in unique writable LOAD")
    return {"pa": first["pa"], "va": first["va"], "size": 24,
            "symbols": {label: names[label][0] for label in labels}}


def capture_scratch_error(qmp, raw, loads, output, result):
    """Optional stopped read; never renew the shared deadline or alter a verdict."""
    name = "scratch-first-error"
    try:
        require(qmp.deadline is not None and math.isfinite(qmp.deadline)
                and time.monotonic() < qmp.deadline, "original stopped observation allowance exhausted")
        location = scratch_error_location(raw, loads)
        require(time.monotonic() < qmp.deadline, "original stopped observation allowance exhausted")
        path = output / (name + ".bin")
        qmp.execute("pmemsave", {"val": location["pa"], "size": location["size"], "filename": str(path)})
        data = path.read_bytes()
        result["reports"][name] = {"file": path.name, "location": location,
            "bytes": len(data), "sha256": sha256(data).hexdigest(),
            "complete": len(data) == location["size"], "authoritative": False}
        require(len(data) == location["size"], "partial scratch error observation")
    except (OSError, ValueError, RuntimeError, TimeoutError) as error:
        result["errors"][name] = str(error)


def capture_failure_observations(qmp, kernel, output):
    """Existing observations, inside the failed VM's shared stop allowance.

    An unsealed budget prefix is retained verbatim. Neither its contents nor
    missing optional observations may produce or repair a workload verdict.
    """
    require(qmp.deadline is not None and math.isfinite(qmp.deadline)
            and time.monotonic() < qmp.deadline,
            "failure observations require the existing finite QMP allowance")
    stopped = qmp.execute("query-status")
    require(stopped.get("running") is False,
            "failure observations require an already stopped VM")
    raw = kernel.read_bytes()
    loads = [load for load in decode_elf(raw)["segments"] if load["type"] == 1]
    result = {"authoritative": False, "reports": {}, "errors": {}}
    for name, bound in (("V020_SIGNED_CPU_BUDGET_TRACE", 1 << 20),
                        (STARTUP_WAIT, 4096)):
        try:
            location = symbol(raw, name, loads)
            require(0 < location["size"] <= bound and location["size"] % 8 == 0,
                    "unbounded optional startup observation")
            path = output / (name + ".bin")
            qmp.execute("pmemsave", {"val": location["pa"], "size": location["size"],
                                    "filename": str(path)})
            data = path.read_bytes()
            result["reports"][name] = {"file": path.name, "location": location,
                "bytes": len(data), "sha256": sha256(data).hexdigest(),
                "complete": len(data) == location["size"]}
            require(len(data) == location["size"], "partial stopped startup observation")
        except (OSError, ValueError, RuntimeError, TimeoutError) as error:
            result["errors"][name] = str(error)
    if stopped.get("status") == "paused":
        capture_scratch_error(qmp, raw, loads, output, result)
    else:
        result["errors"]["scratch-first-error"] = "scratch error capture requires paused VM"
    # Reuse the signed role layout already checked by the resident/D01 tools.
    # Read only the existing eight-word Controller/Publisher probe prefixes.
    # They are diagnostic user-written bytes, not authenticated progress,
    # sealed budget records, or evidence that can repair the original verdict.
    from verify_v020_role_recovery import PROBE_OFFSET, ROLE_BYTES, ROLES
    name = "V020_SIGNED_ROLE_BACKING"
    try:
        backing = symbol(raw, name, loads)
        require(backing["size"] == len(ROLES) * ROLE_BYTES
                and 0 <= PROBE_OFFSET <= ROLE_BYTES - 64,
                "signed role observation layout changed")
        locations = {role: {"pa": backing["pa"] + ROLES.index(role) * ROLE_BYTES + PROBE_OFFSET,
                            "size": 64} for role in (2, 8)}
    except (OSError, ValueError, RuntimeError, TimeoutError) as error:
        result["errors"][name] = str(error)
        return result
    for role, location in locations.items():
        name = f"V020_SIGNED_ROLE_PROBE_{role}"
        try:
            require(time.monotonic() < qmp.deadline,
                    "original stopped observation allowance exhausted")
            path = output / (name + ".bin")
            qmp.execute("pmemsave", {"val": location["pa"], "size": location["size"],
                                    "filename": str(path)})
            data = path.read_bytes()
            result["reports"][name] = {"file": path.name, "location": location,
                "role": role, "bytes": len(data), "sha256": sha256(data).hexdigest(),
                "complete": len(data) == location["size"], "authoritative": False}
            require(len(data) == location["size"], "partial stopped role observation")
        except (OSError, ValueError, RuntimeError, TimeoutError) as error:
            result["errors"][name] = str(error)
    # Optional, last, and within the original stop allowance. No live guest
    # polling, additional stop, or change to the job verdict.
    if stopped.get("status") == "paused":
        for name, size, key, decoder in (
            (IPC_WAITS, len(ROLES) * IPC_WAIT_ROW.size, "ipc_waits", decode_ipc_waits),
            (CPU_ACTIVITY, CPU_ACTIVITY_ROW.size, "cpu_activity", decode_cpu_activity),
            (IPC_WAIT_EDGES, len(ROLES) * IPC_GATE_ROW.size, "ipc_wait_edges",
             lambda data: decode_ipc_wait_edges(data, result["ipc_waits"])),
        ):
            if name == IPC_WAIT_EDGES and not result.get("ipc_waits"):
                continue
            try:
                require(time.monotonic() < qmp.deadline, "original stopped observation allowance exhausted")
                location = symbol(raw, name, loads)
                require(location["size"] == size, "unexpected stopped observation layout")
                require(time.monotonic() < qmp.deadline, "original stopped observation allowance exhausted")
                path = output / (name + ".bin")
                qmp.execute("pmemsave", {"val": location["pa"], "size": size, "filename": str(path)})
                data = path.read_bytes()
                result["reports"][name] = dict(file=path.name, location=location, bytes=len(data),
                    sha256=sha256(data).hexdigest(), complete=len(data) == size, authoritative=False)
                result[key] = decoder(data)
            except (OSError, ValueError, RuntimeError, TimeoutError) as error:
                result["errors"][name] = str(error)
    return result


# Diagnostic QEMU timer trace for the budget-off case only.  These four
# events exist in QEMU 10.2.2's default log backend (verified with
# `qemu-system-aarch64 -trace help`); no wildcard or unlisted event is used.
# The patch is for the diagnostic worktree: it is not a verdict input and
# must not become the default production run profile.
QEMU_TIMER_TRACE_EVENTS = ("arm_gt_recalc", "arm_gt_update_irq",
                           "gic_update_bestirq", "gic_update_set_irq")
QEMU_TIMER_TRACE = "qemu-trace.log"
QEMU_TIMER_TRACE_ANALYSIS = "qemu-trace-analysis.json"
TRACE_ARM = re.compile(
    r"^(\S+Z) arm_gt_recalc gt recalc: timer (\d+) next tick 0x([0-9a-f]+)$")
TRACE_UPDATE = re.compile(
    r"^(\S+Z) arm_gt_update_irq gt_update_irq: timer (\d+) irqstate (\d+)$")
TRACE_BESTIRQ = re.compile(
    r"^(\S+Z) gic_update_bestirq (cpu|vcpu) (\d+) irq (\d+) priority (\d+) "
    r"cpu priority mask (\d+) cpu running priority (\d+)$")
TRACE_SETIRQ = re.compile(
    r"^(\S+Z) gic_update_set_irq cpu\[(\d+)\]: (irq|fiq) = (\d+)$")


def trace_timestamp_us(stamp):
    """Turn a QEMU -msg timestamp=on UTC prefix into integer microseconds."""
    moment = datetime.fromisoformat(stamp[:-1] + "+00:00")
    return timegm(moment.timetuple()) * 1_000_000 + moment.microsecond


def summarize_qemu_timer_trace(path, result):
    """Summarize the budget-off trace without touching the verdict.

    arm_gt_recalc's nexttick is the guest counter value passed to timer_mod,
    so it can be compared directly with the recorded deadline tick.  The
    event carries no CPU field: a paired interval is marked ambiguous when
    several recorded deadlines are awaiting their first expiry at once.
    """
    path = Path(path)
    samples = result.get("liveness_samples") or []
    sample = samples[-1] if samples else {}
    detail = sample.get("general_budget_detail") or []
    entries = sample.get("last_timer_irq_entry_tick") or []
    records = {}
    for slot, words in enumerate(detail):
        if not (isinstance(words, list) and len(words) >= 3
                and isinstance(words[2], int) and words[2] > 0):
            continue
        entry = entries[slot] if slot < len(entries) else None
        records[words[2]] = {
            "slot": slot, "deadline_tick": words[2], "deadline_hex": hex(words[2]),
            "guest_deadline_to_vector_ns":
                (entry - words[2]) * 16 if isinstance(entry, int) and entry >= words[2] else None,
            "arm_timestamp": None, "recalc_host_ns": None,
            "expiry_timestamp": None, "gic_bestirq_cpu": None,
            "gic_bestirq_timestamp": None, "gic_set_irq_timestamp": None,
            "arm_gt_update_irq_timestamp": None, "ambiguity": 0,
        }
    state = {tick: {"arm_us": None, "expiry_us": None, "bestirq_cpu": None,
                    "bestirq_us": None} for tick in records}
    counts = {name: 0 for name in QEMU_TIMER_TRACE_EVENTS}
    summary = {"kind": "CYXIA_QEMU_TIMER_TRACE", "file": path.name,
               "bytes": path.stat().st_size, "lines": 0, "event_counts": counts,
               "expiry_markers": 0, "first_timestamp": None, "last_timestamp": None,
               "deadlines": [],
               "note": "post-verdict diagnostic; host timestamps use the trace UTC prefix "
                       "and all intervals are within-trace differences"}
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            summary["lines"] += 1
            line = line.rstrip("\n")
            match = TRACE_ARM.match(line)
            if match:
                counts["arm_gt_recalc"] += 1
                stamp = match.group(1)
                timer, ticks = int(match.group(2)), int(match.group(3), 16)
                summary["first_timestamp"] = summary["first_timestamp"] or stamp
                summary["last_timestamp"] = stamp
                if timer == 0 and ticks in records:
                    records[ticks]["arm_timestamp"] = stamp
                    state[ticks]["arm_us"] = trace_timestamp_us(stamp)
                elif timer == 0 and ticks == 0xFFFFFFFFFFFFFFFF:
                    summary["expiry_markers"] += 1
                    waiting = [tick for tick, value in state.items()
                               if value["arm_us"] is not None and value["expiry_us"] is None]
                    now = trace_timestamp_us(stamp)
                    for tick in waiting:
                        record, current = records[tick], state[tick]
                        current["expiry_us"] = now
                        record["expiry_timestamp"] = stamp
                        record["recalc_host_ns"] = (now - current["arm_us"]) * 1000
                        record["ambiguity"] += int(len(waiting) > 1)
                continue
            match = TRACE_UPDATE.match(line)
            if match:
                counts["arm_gt_update_irq"] += 1
                stamp = match.group(1)
                summary["first_timestamp"] = summary["first_timestamp"] or stamp
                summary["last_timestamp"] = stamp
                if int(match.group(2)) == 0 and int(match.group(3)) == 1:
                    now = trace_timestamp_us(stamp)
                    for tick, value in state.items():
                        if (value["expiry_us"] is not None and now >= value["expiry_us"]
                                and records[tick]["arm_gt_update_irq_timestamp"] is None):
                            records[tick]["arm_gt_update_irq_timestamp"] = stamp
                continue
            match = TRACE_BESTIRQ.match(line)
            if match:
                counts["gic_update_bestirq"] += 1
                stamp = match.group(1)
                summary["first_timestamp"] = summary["first_timestamp"] or stamp
                summary["last_timestamp"] = stamp
                if int(match.group(4)) == 30:
                    now = trace_timestamp_us(stamp)
                    waiting = [tick for tick, value in state.items()
                               if value["expiry_us"] is not None and now >= value["expiry_us"]
                               and records[tick]["gic_bestirq_timestamp"] is None]
                    for tick in waiting:
                        records[tick]["gic_bestirq_cpu"] = int(match.group(3))
                        records[tick]["gic_bestirq_timestamp"] = stamp
                        state[tick]["bestirq_cpu"] = int(match.group(3))
                        state[tick]["bestirq_us"] = now
                        records[tick]["ambiguity"] += int(len(waiting) > 1)
                continue
            match = TRACE_SETIRQ.match(line)
            if match:
                counts["gic_update_set_irq"] += 1
                stamp = match.group(1)
                summary["first_timestamp"] = summary["first_timestamp"] or stamp
                summary["last_timestamp"] = stamp
                if match.group(3) == "irq" and int(match.group(4)) == 1:
                    now = trace_timestamp_us(stamp)
                    for tick, value in state.items():
                        if (value["bestirq_us"] is not None and now >= value["bestirq_us"]
                                and value["bestirq_cpu"] == int(match.group(2))
                                and records[tick]["gic_set_irq_timestamp"] is None):
                            records[tick]["gic_set_irq_timestamp"] = stamp
                continue
    summary["deadlines"] = sorted(records.values(), key=lambda item: item["slot"])
    return summary


def record_qemu_timer_trace(path, result, output):
    """Always record trace presence; analyze only a FAIL with a nonempty trace."""
    path = Path(path)
    info = {"enabled": True, "file": path.name,
            "bytes": path.stat().st_size if path.exists() else 0}
    if result.get("status") != "FAIL" or info["bytes"] == 0:
        return info
    analysis_path = output / QEMU_TIMER_TRACE_ANALYSIS
    analysis_path.write_text(json.dumps(summarize_qemu_timer_trace(path, result),
                                        indent=2) + "\n")
    info["analysis"] = analysis_path.name
    info["analysis_bytes"] = analysis_path.stat().st_size
    return info


def capture(qemu_binary, qemu_source, kernel, fixture, output, case, control_plane="off", *,
            darwin_diagnostic=False):
    from qmp_stdio import PipeTransport
    from run_qemu import Qmp
    from v020_production_qemu import qemu_args, shutdown
    from v0303_linux_process_fixture import freeze_complete_capture
    from verify_v13_storage_faults import copy_sparse
    from verify_smp import boot_ram_mib
    import v020_g1_genesis as genesis

    if darwin_diagnostic:
        import sys
        require(sys.platform == "darwin" and (case, control_plane) == ("periodic", "off"),
                "Darwin diagnostic only supports periodic OFF")
        import qemu_darwin_threads
        snapshots = []

    output.mkdir()
    locations = probe_locations(kernel)
    retired_location = None
    retire_reason_location = None
    scheduler_budget_error_location = None
    scheduler_budget_context_location = None
    general_budget_detail_location = None
    last_timer_irq_tick_location = None
    last_timer_irq_entry_tick_location = None
    last_exception_kind_location = None
    last_exception_tick_location = None
    last_sync_exception_tick_location = None
    last_timer_irq_spsr_location = None
    if case == "budget" and locations:
        raw_kernel = Path(kernel).read_bytes()
        retired_location = symbol(
            raw_kernel, "V020_SIGNED_BUSINESS_RETIRED",
            [load for load in decode_elf(raw_kernel)["segments"] if load["type"] == 1])
        retire_reason_location = symbol(
            raw_kernel, "V020_SIGNED_BUSINESS_RETIRE_REASON",
            [load for load in decode_elf(raw_kernel)["segments"] if load["type"] == 1])
        scheduler_budget_error_location = symbol_containing(
            raw_kernel, b"SCHEDULER_BUDGET_ERROR")
        scheduler_budget_context_location = symbol_containing(
            raw_kernel, b"SCHEDULER_BUDGET_CONTEXT")
        general_budget_detail_location = symbol_containing(
            raw_kernel, b"GENERAL_BUDGET_RECEIPT_DETAIL")
        last_timer_irq_tick_location = symbol_containing(
            raw_kernel, b"LAST_TIMER_IRQ_TICK")
        last_timer_irq_entry_tick_location = symbol_containing(
            raw_kernel, b"LAST_TIMER_IRQ_ENTRY_TICK")
        last_timer_irq_spsr_location = symbol_containing(
            raw_kernel, b"LAST_TIMER_IRQ_SPSR")
        last_exception_kind_location = symbol_containing(raw_kernel, b"LAST_EXCEPTION_KIND")
        last_exception_tick_location = symbol_containing(raw_kernel, b"LAST_EXCEPTION_TICK")
        last_sync_exception_tick_location = symbol_containing(raw_kernel, b"LAST_SYNC_EXCEPTION_TICK")
    genesis.verify_image(fixture / "seed.raw", catalog=fixture / "catalog",
                         public_key=fixture / "bootstrap-public.bin")
    disk = output / "disposable.raw"
    copy_sparse(fixture / "seed.raw", disk)
    command = qemu_args(str(qemu_binary), "", kernel, 0, scratch=disk, nic=False, rng=True, qmp_stdio=True)
    # QEMU 10.2.2 names per-thread comm only when debug-threads is enabled;
    # without it every /proc/<pid>/task/*/comm is the truncated process name.
    command += ["-name", "debug-threads=on"]
    command[command.index("-m") + 1] = str(boot_ram_mib(kernel.read_bytes())) + "M"
    command += ["-L", str(qemu_source / "pc-bios")]
    trace_path = None
    if (case, control_plane) == ("budget", "off"):
        trace_path = output / QEMU_TIMER_TRACE
        command += ["-msg", "timestamp=on"]
        for event in QEMU_TIMER_TRACE_EVENTS:
            command += ["-trace", "enable=" + event]
        command += ["-D", str(trace_path)]
    result = {"status": "FAIL", "case": case, "guest_execution": False,
              "control_plane_contract": control_plane,
              "command": command, "timeout_seconds": TIMEOUT_SECONDS,
              "kernel_sha256": digest(kernel), "qemu_sha256": digest(qemu_binary),
              "probe_locations": locations, "hardware_qualification": False, "formal_verdict": False,
              "host_telemetry": dict(HOST_TELEMETRY)}
    if darwin_diagnostic:
        require(command[command.index("-accel") + 1] == "tcg,thread=multi", "expected MTTCG")
        result.update(darwin_diagnostic=True, linux_treatment="NOT_RUN")
    raw_serial, serial, events, probes = bytearray(), bytearray(), [], {}
    decoder = FrameDecoder()
    proc = transport = qmp = pid = None
    host_sched = None

    def serial_read():
        chunk = base64.b64decode(qmp.execute("ringbuf-read", {
            "device": "cyxlog", "size": 1048576, "format": "base64"}), validate=True)
        raw_serial.extend(chunk)
        evidence_require(len(raw_serial) <= 8 * 1024 * 1024, "UART capture limit")
        for payload in decoder.feed(chunk):
            serial.extend(payload + b"\n")
            row = payload_row(payload)
            if row is not None:
                events.append(row)
        evidence_require(not decoder.loss and not decoder.corrupt, "corrupt UART trace")

    def snapshot():
        for slot, location in locations.items():
            path = output / ("probe-" + slot + ".bin")
            qmp.execute("pmemsave", {"val": location["pa"], "size": location["size"], "filename": str(path)})
            probes[slot] = path.read_bytes()
        return probes

    def candidate():
        if not any(row[0] == "CYXIA_CONTROL_PLANE" for row in events):
            return False
        if case == "periodic":
            return periodic_capture_ready(events)
        return budget_capture_ready(events)

    with (output / "qemu-stderr.log").open("wb") as stderr:
        try:
            proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=stderr, bufsize=0)
            pid = getattr(proc, "pid", None)
            result["qemu_popen_monotonic"] = time.monotonic()
            if pid is not None and Path("/proc").is_dir():
                try:
                    host_sched = HostSchedSamples(pid)
                    host_sched.observe(phase="start")
                except Exception as error:  # diagnostic only; never changes the verdict
                    host_sched = None
                    result["host_sched_error"] = type(error).__name__
            deadline = time.monotonic() + TIMEOUT_SECONDS
            transport = PipeTransport(proc)
            qmp = Qmp(transport, deadline=deadline)
            require("QMP" in qmp.receive(deadline), "missing QMP greeting")
            if not darwin_diagnostic and pid is not None:
                result["qemu_thread_nice_after_greeting"] = thread_nice_snapshot(pid)
            qmp.execute("qmp_capabilities")
            # From here on the vCPUs exist and the guest has been running; the
            # flag means the registered observation window was entered.
            result["guest_execution"] = True
            if darwin_diagnostic:
                snapshots.append(qemu_darwin_threads.snapshot(pid))
            elif pid is not None:
                result["qemu_capabilities_monotonic"] = time.monotonic()
                if not renice_main_after_vcpu_ready(pid, result):
                    raise TreatmentInvalidFailure("main-only renice was not verified")
            liveness_started = time.monotonic()
            liveness_next = liveness_started
            while time.monotonic() < deadline:
                serial_read()
                # Read-only diagnostic for a frozen V020_SIGNED_BUSINESS_PROGRESS
                # counter in the budget case. A raw probe read while the vCPU
                # is running is not authoritative evidence, but it separates
                # "EL0 still executing" (progress advances) from "no dispatch"
                # (progress also frozen). It is never read by check().
                if case == "budget" and locations and time.monotonic() >= liveness_next:
                    current = snapshot()
                    retired_path = output / "liveness-retired.bin"
                    qmp.execute("pmemsave", {
                        "val": retired_location["pa"], "size": retired_location["size"],
                        "filename": str(retired_path)})
                    sample = {
                        "elapsed_ms": round((time.monotonic() - liveness_started) * 1000),
                        "retired_mask": struct.unpack("<Q", retired_path.read_bytes())[0],
                        "probes": {slot: {
                            "completed": values[1], "wake_ns": values[3],
                            "progress": values[5]}
                            for slot, raw in current.items()
                            for values in (struct.unpack("<8Q", raw),)},
                    }
                    reason_path = output / "liveness-retire-reason.bin"
                    qmp.execute("pmemsave", {
                        "val": retire_reason_location["pa"], "size": retire_reason_location["size"],
                        "filename": str(reason_path)})
                    sample["retire_reason"] = list(struct.unpack(
                        "<%dQ" % (retire_reason_location["size"] // 8),
                        reason_path.read_bytes()))
                    budget_error_path = output / "liveness-scheduler-budget-error.bin"
                    qmp.execute("pmemsave", {
                        "val": scheduler_budget_error_location["pa"],
                        "size": scheduler_budget_error_location["size"],
                        "filename": str(budget_error_path)})
                    words = struct.unpack(
                        "<%dQ" % (scheduler_budget_error_location["size"] // 8),
                        budget_error_path.read_bytes())
                    sample["scheduler_budget_error"] = [
                        list(words[index:index + 4]) for index in range(0, len(words), 4)]
                    context_path = output / "liveness-scheduler-budget-context.bin"
                    qmp.execute("pmemsave", {
                        "val": scheduler_budget_context_location["pa"],
                        "size": scheduler_budget_context_location["size"],
                        "filename": str(context_path)})
                    words = struct.unpack(
                        "<%dQ" % (scheduler_budget_context_location["size"] // 8),
                        context_path.read_bytes())
                    sample["scheduler_budget_context"] = [
                        list(words[index:index + 8]) for index in range(0, len(words), 8)]
                    detail_path = output / "liveness-general-budget-detail.bin"
                    qmp.execute("pmemsave", {
                        "val": general_budget_detail_location["pa"],
                        "size": general_budget_detail_location["size"],
                        "filename": str(detail_path)})
                    words = struct.unpack(
                        "<%dQ" % (general_budget_detail_location["size"] // 8),
                        detail_path.read_bytes())
                    sample["general_budget_detail"] = [
                        list(words[index:index + 8]) for index in range(0, len(words), 8)]
                    irq_tick_path = output / "liveness-last-timer-irq-tick.bin"
                    qmp.execute("pmemsave", {
                        "val": last_timer_irq_tick_location["pa"],
                        "size": last_timer_irq_tick_location["size"],
                        "filename": str(irq_tick_path)})
                    words = struct.unpack(
                        "<%dQ" % (last_timer_irq_tick_location["size"] // 8),
                        irq_tick_path.read_bytes())
                    sample["last_timer_irq_tick"] = list(words)
                    irq_entry_path = output / "liveness-last-timer-irq-entry-tick.bin"
                    qmp.execute("pmemsave", {
                        "val": last_timer_irq_entry_tick_location["pa"],
                        "size": last_timer_irq_entry_tick_location["size"],
                        "filename": str(irq_entry_path)})
                    words = struct.unpack(
                        "<%dQ" % (last_timer_irq_entry_tick_location["size"] // 8),
                        irq_entry_path.read_bytes())
                    sample["last_timer_irq_entry_tick"] = list(words)
                    exception_kind_path = output / "liveness-last-exception-kind.bin"
                    qmp.execute("pmemsave", {
                        "val": last_exception_kind_location["pa"],
                        "size": last_exception_kind_location["size"],
                        "filename": str(exception_kind_path)})
                    sample["last_exception_kind"] = list(struct.unpack(
                        "<%dQ" % (last_exception_kind_location["size"] // 8),
                        exception_kind_path.read_bytes()))
                    exception_tick_path = output / "liveness-last-exception-tick.bin"
                    qmp.execute("pmemsave", {
                        "val": last_exception_tick_location["pa"],
                        "size": last_exception_tick_location["size"],
                        "filename": str(exception_tick_path)})
                    sample["last_exception_tick"] = list(struct.unpack(
                        "<%dQ" % (last_exception_tick_location["size"] // 8),
                        exception_tick_path.read_bytes()))
                    sync_tick_path = output / "liveness-last-sync-exception-tick.bin"
                    qmp.execute("pmemsave", {
                        "val": last_sync_exception_tick_location["pa"],
                        "size": last_sync_exception_tick_location["size"],
                        "filename": str(sync_tick_path)})
                    sample["last_sync_exception_tick"] = list(struct.unpack(
                        "<%dQ" % (last_sync_exception_tick_location["size"] // 8),
                        sync_tick_path.read_bytes()))
                    irq_spsr_path = output / "liveness-last-timer-irq-spsr.bin"
                    qmp.execute("pmemsave", {
                        "val": last_timer_irq_spsr_location["pa"],
                        "size": last_timer_irq_spsr_location["size"],
                        "filename": str(irq_spsr_path)})
                    sample["last_timer_irq_spsr"] = list(struct.unpack(
                        "<%dQ" % (last_timer_irq_spsr_location["size"] // 8),
                        irq_spsr_path.read_bytes()))
                    # The static starts at zero, and a clean EL0 PSTATE can also
                    # be zero. Only a nonzero vector-entry tick proves that this
                    # slot took a kind9 entry; never read the raw word as
                    # evidence of I=0 without this gate.
                    sample["last_timer_irq_spsr_valid"] = [
                        entry != 0 for entry in sample["last_timer_irq_entry_tick"]]
                    result.setdefault("liveness_samples", []).append(sample)
                    liveness_next = time.monotonic() + 1.0
                if candidate():
                    if case == "periodic":
                        # Stop only at a complete UART frame and a closed
                        # periodic job boundary.  Readiness is monotone; a stop
                        # that lands mid-frame or inside the next job resumes
                        # the same VM within the deadline.  Observed bytes are
                        # never trimmed, and an open job cannot become a PASS.
                        result["periodic_boundary_resumes"] = stop_periodic_observation(
                            qmp, serial_read, decoder, events, snapshot, deadline)
                    else:
                        freeze_complete_capture(qmp, serial_read, decoder, snapshot, deadline,
                                                running_serial_read=serial_read)
                    if host_sched is not None:
                        host_sched.observe(phase="stopped")
                    # Read after the final stop to keep the guest observation window unchanged.
                    qmp.execute("query-status")
                    qmp.execute("query-cpus-fast")
                    observed = decode(bytes(raw_serial))
                    if darwin_diagnostic:
                        snapshots.append(qemu_darwin_threads.snapshot(pid))
                        cpus = stopped_reference_cpus(qmp.transcript)
                        tids = qemu_darwin_threads.verify(cpus, snapshots)
                        result["topology"] = dict(reference_roster(cpus, observed), darwin_tcg_tids=tids)
                    else:
                        result["topology"] = reference_topology(qmp.transcript, observed)
                    verdict = judge_guest_contract(check, observed, case, control_plane)
                    probe_results = {slot: judge_guest_contract(
                        verify_probe, value, case,
                        verdict["completed_jobs"] if slot == RT_PROBE_SLOT else 1,
                        slot=slot) for slot, value in probes.items()}
                    result.update(status="OBSERVED" if darwin_diagnostic else "PASS",
                                  verdict=verdict, probes=probe_results)
                    break
                require(proc.poll() is None, "QEMU exited before the registered outcome")
                if host_sched is not None:
                    host_sched.observe(phase="poll")
                time.sleep(0.05)
            else:
                raise TimeoutError("fixed native run did not reach the registered outcome")
        except (OSError, ValueError, RuntimeError, TimeoutError) as error:
            result["error"] = str(error)
            result["failure_class"] = classify_failure(error)
            if qmp:
                try:
                    # A failed trial stays failed; one finite stopped capture
                    # preserves evidence without restarting or retrying it.
                    qmp.deadline = time.monotonic() + 5
                    qmp.execute("stop")
                    snapshot()
                    result["failure_observations"] = capture_failure_observations(qmp, kernel, output)
                    serial_read()
                except (OSError, ValueError, RuntimeError, TimeoutError) as diagnostic:
                    result["capture_error"] = str(diagnostic)
        finally:
            if qmp:
                qmp.deadline = None
            if not darwin_diagnostic and pid is not None and proc is not None and proc.poll() is None:
                result["qemu_thread_nice_before_shutdown"] = thread_nice_snapshot(pid)
            if host_sched is not None:
                host_sched.observe(phase="shutdown")
            if proc:
                shutdown(proc, qmp)
                result["qemu_exit"] = proc.returncode
            if transport:
                transport.close()
            if qmp:
                (output / "qmp.jsonl").write_text("".join(json.dumps(row) + "\n" for row in qmp.transcript))
                result["qmp_sha256"] = digest(output / "qmp.jsonl")
    (output / "serial.bin").write_bytes(raw_serial)
    (output / "serial.txt").write_bytes(serial)
    result["transport"] = {"frames": decoder.frames, "lost": decoder.loss,
                           "corrupt": decoder.corrupt, "pending_bytes": len(decoder.buffer)}
    result["serial_sha256"] = sha256(raw_serial).hexdigest()
    result["probe_sha256"] = {slot: sha256(value).hexdigest() for slot, value in probes.items()}
    if darwin_diagnostic:
        write_json(output / "darwin-threads.json", snapshots)
        result["darwin_threads_sha256"] = digest(output / "darwin-threads.json")
    if result["status"] in ("PASS", "OBSERVED") and (result.get("qemu_exit") != 0 or decoder.buffer):
        result.update(status="FAIL", error="QEMU shutdown or final UART extent differs",
                      failure_class=EVIDENCE_INCONCLUSIVE)
    if host_sched is not None:
        try:
            (output / "host-sched-samples.jsonl").write_text("".join(
                json.dumps(row) + "\n" for row in host_sched.samples))
            (output / "host-sched-meta.json").write_text(
                json.dumps(host_sched.evidence()) + "\n")
            result["host_sched_samples"] = {
                "file": "host-sched-samples.jsonl", "meta_file": "host-sched-meta.json",
                "count": len(host_sched.samples),
                "limit_reached": host_sched.limit_reached,
                "total_sample_cost_ns": host_sched.evidence()["total_sample_cost_ns"],
                "diagnostic_only": True}
        except (OSError, TypeError, ValueError) as error:
            result["host_sched_samples"] = {"unavailable": type(error).__name__}
    annotate_startup_wait(output, result)
    if trace_path is not None:
        try:
            result["qemu_trace"] = record_qemu_timer_trace(trace_path, result, output)
        except Exception as error:  # diagnostic only: it must not change a verdict
            result["qemu_trace"] = {"enabled": True, "file": trace_path.name,
                                    "error": str(error)}
    write_json(output / "run.json", result)
    return result


def replay(directory, case, control_plane="off"):
    directory = Path(directory)
    serial = (directory / "serial.bin").read_bytes()
    events = decode(serial)
    verdict = check(events, case, control_plane)
    raw = {str(i): (directory / f"probe-{i}.bin").read_bytes() for i in (1, 2, 3)}
    probes = {slot: verify_probe(
        data, case, verdict["completed_jobs"] if slot == RT_PROBE_SLOT else 1, slot=slot)
        for slot, data in raw.items()}
    result = {"verdict": verdict, "probes": probes, "evidence": "RAW_UART_AND_EL0_READBACK",
              "guest_execution": "REQUIRES_MATCHING_CAPTURE_PROVENANCE"}
    # Legacy UART and probe fixtures remain replayable without acquiring a
    # topology claim. Recompute every new capture from the same bytes we hash.
    report = directory / "run.json"
    saved = json.loads(report.read_bytes()) if report.exists() else {}
    require(isinstance(saved, dict), "invalid capture summary")
    if "qmp_sha256" in saved or "topology" in saved:
        qmp = (directory / "qmp.jsonl").read_bytes()
        require(saved.get("status") == "PASS" and saved.get("qmp_sha256") == sha256(qmp).hexdigest()
                and saved.get("serial_sha256") == sha256(serial).hexdigest()
                and saved.get("probe_sha256") == {k: sha256(v).hexdigest() for k, v in raw.items()},
                "raw capture digest or status differs")
        topology = reference_topology((json.loads(line) for line in qmp.splitlines()), events)
        require(saved.get("topology") == topology, "stopped topology differs from capture")
        result.update(topology=topology, qmp_sha256=saved["qmp_sha256"])
    return result


def attest_production_qemu(binary, source):
    """Use the existing normal-media producer's exact two-patch qualification.

    The isolated RT selftest's PMU-only emulator is a different profile. Its
    attester stays unchanged and is never a fallback for this producer.
    """
    if __package__:
        from . import linux_process_native_ci as production
    else:
        import linux_process_native_ci as production
    result = production.qemu_identity(source, binary)
    require(result.get("upstream") == production.QEMU_COMMIT
            and result.get("patches") == production.QEMU_PATCHES,
            "normal production QEMU source qualification differs")
    version = subprocess.check_output([str(binary), "--version"], text=True, timeout=10)
    require(version.splitlines()[:1] == ["QEMU emulator version 10.2.2 (v10.2.2-dirty)"],
            "normal production QEMU version differs")
    return {**result, "qemu_version": version, "tool_profile": "PRODUCTION_PMU_CNTPCT",
            "qemu_pmu_patch_attested": True, "qemu_cntpct_patch_attested": True}


def execution_plan(cases):
    """Pre-register the fixed plan: one cold boot per case, no retry or threshold option."""
    return {"kind": "DEFAULT_SIGNED_RT_SOFT_INTEGRATION", "cases": list(cases), "runs_per_case": 1,
            "qemu_profile": "PRODUCTION_PMU_CNTPCT",
            "profiles": {label: {"workload": RUN_CASES[label][0], "control_plane": RUN_CASES[label][1]}
                         for label in cases},
            "timeout_seconds": TIMEOUT_SECONDS, "period_ns": PERIOD_NS,
            "deadline_ns": DEADLINE_NS, "budget_ns": BUDGET_NS, "exit_margin_ns": EXIT_MARGIN_NS,
            "native_turn_ns": NATIVE_TURN_NS,
            "minimum_periodic_progress_samples": PERIODIC_PROGRESS_SAMPLES,
            "minimum_completed_jobs": MINIMUM_JOBS, "phase_ns": 0, "priority": ANCHOR_PRIORITY,
            "trace_loss_bound": TRACE_LOSS_BOUND,
            "selector": 2, "terms": TERMS, "hardware_qualification": False, "formal_verdict": False}


def case_failure_class(run):
    """Return a recorded non-PASS class, or classify the error of an older record."""
    value = run.get("failure_class")
    if isinstance(value, str) and value in FAILURE_CLASSES:
        return value
    return classify_failure(ValueError(str(run.get("error", ""))))


def run_failure_class(result, error):
    """Preserve per-case causes at the top level; otherwise classify the run error."""
    failed = [case_failure_class(case["run"]) for case in result.get("cases", {}).values()
              if isinstance(case, dict) and isinstance(case.get("run"), dict)
              and case["run"].get("status") != "PASS"]
    if failed:
        return summarize_failure_classes(failed)
    return classify_failure(error, default=HOST_OR_VERIFIER_FAILURE)


def run(args):
    output = args.output.absolute()
    require(not output.is_relative_to(ROOT), "evidence must be outside the source checkout")
    output.mkdir()
    qemu, source = args.qemu.absolute(), args.qemu_source.absolute()
    cargo, rustc = args.cargo.absolute(), args.rustc.absolute()
    cases = tuple(RUN_CASES) if args.case == "all" else (args.case,)
    inputs = source_inputs()
    identity = {"head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                "status": subprocess.check_output(["git", "status", "--porcelain=v1"], cwd=ROOT, text=True),
                "source_sha256": inputs}
    # Written before preparing, building, or starting any guest. There is
    # exactly one boot per registered case, no retry or threshold option.
    plan = execution_plan(cases)
    write_json(output / "plan.json", plan)
    write_json(output / "source.json", identity)
    result = {"status": "FAIL", "plan": plan, "cases": {}, "guest_execution": False,
              "judge_sha256": digest(Path(__file__)), "source": identity,
              "host_telemetry": dict(HOST_TELEMETRY)}
    try:
        attestation = attest_production_qemu(qemu, source)
        require(attestation.get("qemu_pmu_patch_attested") is True, "per-vCPU actual CPU source is not attested")
        result["qemu"] = attestation
        for label in cases:
            case, control_plane = RUN_CASES[label]
            work = output / label
            work.mkdir()
            fixture = work / "fixture"
            prepared = prepare(fixture, rustc, case, control_plane)
            kernel, built = build(work, fixture, cargo, rustc, control_plane)
            require(all(digest(fixture / "catalog" / name) == value
                        for name, value in prepared["catalog_sha256"].items()),
                    "prepared signed catalog changed during the build")
            if prepared["control_roles"] is not None:
                require(all(digest(fixture / "control-roles" / name) == value
                            for name, value in prepared["control_roles"]["packages"].items()),
                        "prepared signed control packages changed during the build")
            require(source_inputs() == inputs, "source changed during the fixed run; no guest was started")
            captured = capture(qemu, source, kernel, fixture, work / "capture", case, control_plane)
            result["guest_execution"] |= captured["guest_execution"]
            result["cases"][label] = {"prepared": prepared, "build": built, "run": captured}
            if captured["status"] == "PASS":
                independently = replay(work / "capture", case, control_plane)
                require(independently.get("topology") == captured["topology"]
                        and independently.get("qmp_sha256") == captured["qmp_sha256"],
                        "QMP replay differs from capture")
                require(independently["verdict"] == captured["verdict"]
                        and independently["probes"] == captured["probes"], "raw replay differs from capture")
            write_json(output / "result.json", result)
        require(source_inputs() == inputs, "source changed before validation ended")
        require(all(value["run"]["status"] == "PASS" for value in result["cases"].values()),
                "a preregistered native case failed")
        result["status"] = "PASS"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        result["error"] = str(error)
        result["failure_class"] = run_failure_class(result, error)
    write_json(output / "result.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    native = commands.add_parser("run")
    for name in ("qemu", "qemu-source", "output"):
        native.add_argument("--" + name, type=Path, required=True)
    for name in ("cargo", "rustc"):
        native.add_argument("--" + name, type=Path, default=Path(shutil.which(name) or name))
    native.add_argument("--case", choices=("all", *RUN_CASES), default="all")
    verify = commands.add_parser("replay")
    verify.add_argument("--input", type=Path, required=True)
    verify.add_argument("--case", choices=CASES, required=True)
    verify.add_argument("--control-plane", choices=("on", "off"), required=True)
    args = parser.parse_args()
    try:
        result = run(args) if args.command == "run" else replay(args.input, args.case, args.control_plane)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + "\n")
    print(json.dumps(result, indent=2))
    if result.get("status") == "FAIL":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
