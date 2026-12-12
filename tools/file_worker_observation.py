"""Optional stopped CPU3 evidence; none of these records is a PASS oracle.

The new first-stop record has an explicit publication state. Existing FILE
records keep their original layouts: independent atomics are not retroactively
made transactional, and the budget prefix shares the WINDOWS publication
sequence. An invalid settlement is useful evidence, not a decoding failure.
"""
from __future__ import annotations

import struct


UNOBSERVED = (1 << 64) - 1
MAGIC = 0x43595846574F4231
REPORTS = {
    "file-worker-observation": ("V0303_FILE_WORKER_OBSERVATION", 32 * 8),
    "business-retired": ("V020_SIGNED_BUSINESS_RETIRED", 8),
    "file-owner-evidence": ("V020_SIGNED_FILE_OWNER_EVIDENCE", 9 * 8),
    "file-read-custody": ("V020_SIGNED_FILE_READ_CUSTODY", 4 * 8),
    "file-owner-budget": ("V020_G1_FILE_OWNER_BUDGET", (8 + 128 * 9) * 8),
    "file-owner-windows": ("V020_G1_FILE_OWNER_WINDOWS", (16 + 16 * 17 + 17) * 8),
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
    extent = REPORTS[name][1]
    require(type(raw) is bytes and len(raw) == extent,
            "incomplete optional " + name + " record")
    return struct.unpack("<" + str(extent // 8) + "Q", raw)


def record(fields, values):
    return dict(zip(fields, values, strict=True))


def decode_worker(raw):
    values = words("file-worker-observation", raw)
    if not any(values):
        return {"authoritative": False, "recorded": False, "state": 0,
                "state_name": "empty"}
    if values[0] == 1:
        # A QMP stop may interrupt publication. No payload field, including
        # magic or origin, is yet safe to interpret as a completed record.
        return {"authoritative": False, "recorded": False, "state": 1,
                "state_name": "incomplete", "raw_words": list(values)}
    row = record(FIELDS, values)
    require(row["state"] == 2 and row["magic"] == MAGIC and row["version"] == 1
            and row["reserved"] == 0, "unsupported CPU3 first-stop record")
    require(1 <= row["origin"] < len(ORIGINS), "invalid CPU3 first-stop origin")
    require(row["cpu"] == 3 and row["base_thread_id"] == 0x103
            and 0 < row["expected_epoch"] < UNOBSERVED
            and row["base_thread_generation"] == row["expected_epoch"],
            "invalid CPU3 first-stop identity")
    require(row["raw_error"] == UNOBSERVED or row["raw_error"] < len(ERRORS),
            "invalid CPU3 first-stop raw error")
    require(row["layout_healthy_mask"] <= 0b1111, "invalid CPU3 healthy mask")
    for field in ("scheduler_active_mask", "scheduler_quarantine_mask"):
        require(row[field] == UNOBSERVED or row[field] <= 0b1111,
                "invalid CPU3 scheduler mask")
    require(row["run_state"] in (1, 2, 3, UNOBSERVED)
            and row["entered"] in (0, 1, UNOBSERVED)
            and row["failed"] in (0, 1, UNOBSERVED), "invalid CPU3 turn observation")
    dispatch = row["dispatch_sequence"] != 0
    dispatch_fields = ("dispatch_thread_id", "dispatch_thread_generation",
                       "dispatch_reserved_ns", "dispatch_started_ns", "dispatch_window")
    if dispatch:
        require(all(row[field] != UNOBSERVED for field in dispatch_fields)
                and row["dispatch_thread_id"] > 0 and row["dispatch_thread_generation"] > 0,
                "incomplete CPU3 dispatch identity")
    else:
        require(all(row[field] == UNOBSERVED for field in dispatch_fields),
                "CPU3 record invents a dispatch without a sequence")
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
            "interpretation": "FIRST_CPU3_WORKER_STOP_OBSERVATION_NOT_A_VERDICT"}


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
    require(header["closed"] <= 16 and header["has_open"] in (0, 1)
            and header["reserved"] == 0, "invalid FILE windows header")
    rows = [record(WINDOW_ROW, values[16 + index * 17:33 + index * 17])
            for index in range(header["closed"])]
    opened = record(WINDOW_ROW, values[16 + 16 * 17:]) if header["has_open"] else None
    return {**result, "initialized": header["boot_epoch"] != 0,
            "publication_complete": True, "header": header,
            "closed_windows": rows, "open_window": opened,
            "limitation": "Failed settlements increment invalid; last_finish_ns is the last valid settlement."}


def observations(captures):
    result = {}
    for name in REPORTS:
        try:
            raw = captures.get(name, b"")
            result[name] = decode_worker(raw) if name == "file-worker-observation" else decode_snapshot(name, raw)
        except ValueError as error:
            result[name] = {"authoritative": False, "decode_error": str(error)}
    prefix, windows = result["file-owner-budget"], result["file-owner-windows"]
    if "header" in prefix:
        prefix["publication_complete"] = windows.get("publication_complete")
    return result
