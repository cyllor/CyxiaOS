"""Optional stopped CPU1/CPU3 evidence; none of these records is a PASS oracle.

Each first-stop record has an independent publication state. Existing FILE
records keep their original layouts: independent atomics are not retroactively
made transactional, and the budget prefix shares the WINDOWS publication
sequence. Rejected window witnesses remain useful evidence; they are not a
count of scheduler budget failures.
"""
from __future__ import annotations

import struct


UNOBSERVED = (1 << 64) - 1
CPU_CAPACITY = 8
CPU_MASK = (1 << CPU_CAPACITY) - 1
MAGIC = 0x43595846574F4231
WORKER_IDENTITIES = {
    "file-worker-observation": (3, MAGIC),
    "cpu1-worker-observation": (1, 0x43595831574F4231),
}
REPORTS = {
    "file-worker-observation": ("V0303_FILE_WORKER_OBSERVATION", 37 * 8),
    "business-retired": ("V020_SIGNED_BUSINESS_RETIRED", 8),
    "file-owner-evidence": ("V020_SIGNED_FILE_OWNER_EVIDENCE", 9 * 8),
    "file-read-custody": ("V020_SIGNED_FILE_READ_CUSTODY", 4 * 8),
    "file-owner-budget": ("V020_G1_FILE_OWNER_BUDGET", (8 + 128 * 9) * 8),
    "file-owner-windows": ("V020_G1_FILE_OWNER_WINDOWS", (16 + 16 * 17 + 17) * 8),
    "cpu1-worker-observation": ("V0303_CPU1_WORKER_OBSERVATION", 37 * 8),
}
FIELDS = (
    "state", "magic", "version", "origin", "raw_error", "cpu", "expected_epoch",
    "observed_epoch", "operation_now_ns", "base_thread_id", "base_thread_generation",
    "dispatch_thread_id", "dispatch_thread_generation", "dispatch_sequence",
    "dispatch_reserved_ns", "actual_ns", "dispatch_started_ns", "finished_ns",
    "dispatch_window", "scheduler_active_mask", "scheduler_last_now_ns",
    "scheduler_quarantine_mask", "scheduler_recovery_generation_floor",
    "layout_healthy_mask", "run_state", "entered", "failed", "context_esr",
    "context_far", "context_pc", "base_turns", "reserved",
)
TIMING_FIELDS = ("setup_cpu_ns", "before_settlement_cpu_ns", "turn_path",
                 "wall_budget_ns", "exit_margin_ns")
FIELDS_V2 = FIELDS + TIMING_FIELDS
TURN_PATHS = (None, "not_entered", "file_owner", "group_child",
              "linux_continuation", "timer", "yield", "emulated",
              "terminate_task", "syscall", "entry_refused", "fail_stop")
ORIGINS = (None, "after_take_epoch", "loop_epoch", "after_permit_epoch",
           "dispatch_rejected", "settlement_failed", "unstarted_cancel_failed",
           "base_exited", "base_faulted", "retirement_requested", "retire_fallback")
ERRORS = ("Format", "Auth", "Schema", "Stale", "Capacity", "Budget", "Conflict",
          "Expired", "Unsupported", "Busy", "Again", "NotFound", "Exists",
          "NotDirectory", "IsDirectory", "NotEmpty", "Range", "Io", "Overflow",
          "NotReady", "ReadOnly")
BUDGET_HEADER = ("boot_epoch", "window_ns", "core_limit_ns", "owner_limit_ns",
                 "cpu", "owner_id", "count", "omitted")
BUDGET_ROW = ("sequence", "thread_id", "thread_generation", "window", "started_ns",
              "finished_ns", "reserved_ns", "actual_ns", "settled")
WINDOW_HEADER = ("sequence", "boot_epoch", "owner_generation", "closed", "omitted",
                 "invalid", "owner_turns", "peer_turns", "last_dispatch_sequence",
                 "last_finish_ns", "read_contexts", "read_admissions", "read_terminals",
                 "read_acks", "has_open", "reserved")
WINDOW_ROW = ("window", "first_dispatch_sequence", "last_dispatch_sequence",
              "owner_turns", "peer_turns", "owner_charged_ns", "peer_charged_ns",
              "owner_carry_ns", "peer_carry_ns", "owner_peak_reserved_ns",
              "peer_peak_reserved_ns", "core_peak_reserved_ns", "read_contexts",
              "read_admissions", "read_terminals", "read_acks", "straddled_reads")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def words(name, raw):
    extents = (32 * 8, 37 * 8) if name == "file-worker-observation" else (REPORTS[name][1],)
    require(type(raw) is bytes and len(raw) in extents,
            "incomplete optional " + name + " record")
    return struct.unpack("<" + str(len(raw) // 8) + "Q", raw)


def record(fields, values):
    return dict(zip(fields, values, strict=True))


def cpu_phases(row, dispatch):
    result = {"timing_complete": False, "timing_usable": False,
              "turn_path_name": None, "cpu_phases_ns": None, "cpu_budget_crossing_phase": None}
    if row["version"] == 1:
        return {**result, "timing_status": "NOT_RECORDED_IN_V1"}
    present = [row[field] != UNOBSERVED for field in TIMING_FIELDS]
    if not any(present):
        return {**result, "timing_status": "NOT_RECORDED_FOR_THIS_STOP"}
    if not all(present):
        return {**result, "timing_status": "INCOMPLETE_TIMING_FIELDS"}
    result["timing_complete"] = True
    path = row["turn_path"]
    if not 1 <= path < len(TURN_PATHS):
        return {**result, "timing_status": "UNKNOWN_TURN_PATH"}
    result["turn_path_name"] = TURN_PATHS[path]
    if not dispatch or row["actual_ns"] == UNOBSERVED:
        return {**result, "timing_status": "MISSING_DISPATCH_OR_TOTAL_CPU"}
    setup, before, total = (row["setup_cpu_ns"], row["before_settlement_cpu_ns"], row["actual_ns"])
    if not setup <= before <= total:
        # Preserve the actual first-stop fields. A reversed optional sample
        # must not create a wrapped duration or erase the underlying failure.
        return {**result, "timing_status": "NONMONOTONIC_CPU_SAMPLES"}
    # Only localize the first sampled interval beyond the CPU reservation.
    # A Budget error may have a different cause, including a wall constraint.
    reserved = row["dispatch_reserved_ns"]
    if total > reserved:
        result["cpu_budget_crossing_phase"] = (
            "setup" if setup > reserved else
            "turn_body" if before > reserved else "settlement_phase")
    return {**result, "timing_usable": True, "timing_status": "OBSERVED",
            "cpu_phases_ns": {"setup": setup, "turn_body": before - setup,
                              "settlement_phase": total - before},
            "timing_limitation": "Turn body includes entry, return and service work; settlement phase includes gate acquisition and work before the final CPU sample. It excludes settle_dispatch, observer publication and retirement."}


def decode_worker(raw, *, name="file-worker-observation"):
    require(name in WORKER_IDENTITIES, "unknown optional worker record")
    cpu, magic = WORKER_IDENTITIES[name]
    values = words(name, raw)
    if not any(values):
        return {"authoritative": False, "recorded": False, "state": 0,
                "state_name": "empty"}
    if values[0] == 1:
        # A QMP stop may interrupt publication. No payload field, including
        # magic or origin, is yet safe to interpret as a completed record.
        return {"authoritative": False, "recorded": False, "state": 1,
                "state_name": "incomplete", "raw_words": list(values)}
    row = record(FIELDS if len(values) == 32 else FIELDS_V2, values)
    require(row["state"] == 2 and row["magic"] == magic
            and (row["version"], len(values)) in ((1, 32), (2, 37))
            and row["reserved"] == 0, f"unsupported CPU{cpu} first-stop record")
    require(1 <= row["origin"] < len(ORIGINS), f"invalid CPU{cpu} first-stop origin")
    require(row["cpu"] == cpu and row["base_thread_id"] == 0x100 + cpu
            and 0 < row["expected_epoch"] < UNOBSERVED
            and row["base_thread_generation"] == row["expected_epoch"],
            f"invalid CPU{cpu} first-stop identity")
    require(row["raw_error"] == UNOBSERVED or row["raw_error"] < len(ERRORS),
            f"invalid CPU{cpu} first-stop raw error")
    require(row["layout_healthy_mask"] <= CPU_MASK, f"invalid CPU{cpu} healthy mask")
    for field in ("scheduler_active_mask", "scheduler_quarantine_mask"):
        require(row[field] == UNOBSERVED or row[field] <= CPU_MASK,
                f"invalid CPU{cpu} scheduler mask")
    require(row["run_state"] in (1, 2, 3, UNOBSERVED)
            and row["entered"] in (0, 1, UNOBSERVED)
            and row["failed"] in (0, 1, UNOBSERVED), f"invalid CPU{cpu} turn observation")
    dispatch = row["dispatch_sequence"] != 0
    dispatch_fields = ("dispatch_thread_id", "dispatch_thread_generation",
                       "dispatch_reserved_ns", "dispatch_started_ns", "dispatch_window")
    if dispatch:
        require(all(row[field] != UNOBSERVED for field in dispatch_fields)
                and row["dispatch_thread_id"] > 0 and row["dispatch_thread_generation"] > 0,
                f"incomplete CPU{cpu} dispatch identity")
    else:
        require(all(row[field] == UNOBSERVED for field in dispatch_fields),
                f"CPU{cpu} record invents a dispatch without a sequence")
    wall = None
    if row["dispatch_started_ns"] != UNOBSERVED and row["finished_ns"] != UNOBSERVED:
        if row["finished_ns"] >= row["dispatch_started_ns"]:
            wall = row["finished_ns"] - row["dispatch_started_ns"]
    cpu_overrun = None
    if row["actual_ns"] != UNOBSERVED and row["dispatch_reserved_ns"] != UNOBSERVED:
        cpu_overrun = row["actual_ns"] > row["dispatch_reserved_ns"]
    return {"authoritative": False, "recorded": True, **row, "state_name": "frozen",
            "origin_name": ORIGINS[row["origin"]],
            "raw_error_name": None if row["raw_error"] == UNOBSERVED else ERRORS[row["raw_error"]],
            "dispatch_observed": dispatch, "wall_elapsed_ns": wall,
            "actual_exceeds_reserved": cpu_overrun,
            "scheduler_fields_observed": row["scheduler_active_mask"] != UNOBSERVED,
            **cpu_phases(row, dispatch),
            "interpretation": f"FIRST_CPU{cpu}_WORKER_STOP_OBSERVATION_NOT_A_VERDICT"}


def decode_snapshot(name, raw):
    values = words(name, raw)
    result = {"authoritative": False, "snapshot": True}
    if name == "business-retired":
        return {**result, "retired_mask": values[0],
                "limitation": "A clear bit does not exclude retirement in progress or failed removal."}
    if name == "file-owner-evidence":
        return {**result, **record(("boot_epoch", "role_id", "role_generation", "root_pa", "asid",
                                   "unbound_admit_frames", "unbound_complete_frames",
                                   "exit_status_plus_one", "retired"), values),
                "atomic_snapshot": False,
                "limitation": "Unbound transport counters are not dynamic READ admissions or terminals; use FILE_READ_CUSTODY."}
    if name == "file-read-custody":
        return {**result, **record(("contexts", "admissions", "terminals", "acks"), values),
                "atomic_snapshot": False}
    if name == "file-owner-budget":
        header = record(BUDGET_HEADER, values[:8])
        require(header["count"] <= 128, "invalid FILE budget prefix row count")
        rows = [record(BUDGET_ROW, values[8 + index * 9:17 + index * 9])
                for index in range(header["count"])]
        return {**result, "initialized": header["boot_epoch"] != 0, "header": header, "rows": rows,
                "publication_complete": None,
                "limitation": "First 128 settlements only; shares the FILE WINDOWS publication sequence."}
    require(name == "file-owner-windows", "unknown optional FILE snapshot")
    header = record(WINDOW_HEADER, values[:16])
    if header["sequence"] & 1:
        return {**result, "publication_complete": False, "sequence": header["sequence"],
                "raw_words": list(values)}
    tag = header["reserved"]
    require(header["closed"] <= 16 and header["has_open"] in (0, 1)
            and tag in (0, int.from_bytes(b"CYXBRDG1", "little")), "invalid FILE windows header")
    rows = [record(WINDOW_ROW, values[16 + index * 17:33 + index * 17])
            for index in range(header["closed"])]
    opened = record(WINDOW_ROW, values[16 + 16 * 17:]) if header["has_open"] else None
    return {**result, "initialized": header["boot_epoch"] != 0,
            "publication_complete": True, "header": header,
            "custody_path": "execution_bridge" if tag else "peer",
            "closed_windows": rows, "open_window": opened,
            "limitation": "invalid counts rejected window witnesses, including custody/actor consistency failures; it is not a budget-failure count. last_finish_ns is the last tracker-accepted settlement, not the scheduler's latest successful settlement."}


def observations(captures):
    result = {}
    for name in REPORTS:
        try:
            raw = captures.get(name, b"")
            result[name] = (decode_worker(raw, name=name) if name in WORKER_IDENTITIES
                            else decode_snapshot(name, raw))
        except ValueError as error:
            result[name] = {"authoritative": False, "decode_error": str(error)}
    # A stop can be published before retirement completes. Conversely an
    # absent, incomplete or malformed record cannot explain a set retired bit.
    retired = result["business-retired"]
    mask = retired.get("retired_mask")
    retired["workers"] = {
        f"cpu{cpu}": {
            "retired_bit": None if mask is None else bool(mask & (1 << cpu)),
            "first_stop": result[name].get("state_name", "malformed" if name in captures else "not_captured"),
        }
        for name, (cpu, _) in WORKER_IDENTITIES.items()
    }
    prefix, windows = result["file-owner-budget"], result["file-owner-windows"]
    if "header" in prefix:
        prefix["publication_complete"] = windows.get("publication_complete")
    return result
