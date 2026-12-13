#!/usr/bin/env python3
"""Decode the optional native application owner observation; never a verdict.

The original guest/runtime judges continue to decide retirement and PASS.
This decoder preserves unavailable dimensions and non-atomic owner samples.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct

MAGIC = 0x4359584150504F31
UNKNOWN = (1 << 64) - 1
APPLICATION_WORDS = 80
APPLICATION_BYTES = 2 * APPLICATION_WORDS * 8
CPU_BYTES = 24 * 8


def _optional(value: int) -> int | None:
    return None if value == UNKNOWN else value


def _coherent(words: tuple[int, ...]) -> bool:
    if words[0] == 0:
        if any(words):
            raise ValueError("unpublished observation contains payload")
        return False
    if words[0] & 1 or words[0] != words[-1]:
        raise ValueError("torn application observation")
    if words[1] != MAGIC or words[2] != 1:
        raise ValueError("unknown application observation schema")
    return True


def _sample(words: tuple[int, ...]) -> dict | None:
    if not _coherent(words):
        return None
    if words[8] not in (1, 2) or words[3] != words[5]:
        raise ValueError("invalid native sample stage or epoch")
    if words[21] != words[22] + words[23] + words[24]:
        raise ValueError("OFD projection does not conserve owner references")
    processes = []
    for index in range(3):
        row = words[40 + index * 12:52 + index * 12]
        if row[11] == UNKNOWN:
            if any(word != UNKNOWN for word in row):
                raise ValueError("incomplete process row")
            continue
        if row[11] != 1 or row[8] not in range(1, 6):
            raise ValueError("invalid process row")
        if row[0] != index or row[1] == 0 or row[2] == 0 or row[3] == 0:
            raise ValueError("invalid process incarnation")
        for slot, generation in ((row[4], row[5]), (row[6], row[7])):
            if (slot == UNKNOWN) != (generation == UNKNOWN):
                raise ValueError("incomplete optional process identity")
        processes.append({
            "process": {"slot": row[0], "generation": row[1]},
            "actor": {"id": row[2], "generation": row[3]},
            "parent": None if row[4] == UNKNOWN else {"slot": row[4], "generation": row[5]},
            "address_space": None if row[6] == UNKNOWN else {"slot": row[6], "generation": row[7]},
            "lifecycle": {1: "RESERVED", 2: "PREPARED", 3: "LIVE", 4: "CLOSING", 5: "ZOMBIE"}[row[8]],
            "fd_entries": _optional(row[9]), "retained_context_records": row[10],
        })
    if words[9] & 1 and words[10] != len(processes):
        raise ValueError("process count differs from original rows")
    return {
        "sequence": words[0], "coverage": "PARTIAL", "scope": "native Group owner subset",
        "stage": {1: "RETIREMENT_IN_PROGRESS", 2: "RUNTIME_AND_VM_RETIREMENT_COMPLETED"}[words[8]],
        "boot_epoch": words[3], "group": {"id": words[4], "generation": words[5]},
        "time": {"domain": "native_monotonic", "start_ns": words[6], "end_ns": words[7],
                 "ordered": bool(words[9] & 4)},
        "process_tree_known": bool(words[9] & 1), "processes": processes,
        "retained_processes": _optional(words[10]), "closing_processes": _optional(words[11]),
        "context_capacity": words[12], "pending_wait_records": words[13],
        "pipe_operations": words[14], "retained_contexts": words[15], "exiting_contexts": words[16],
        "preparation_flags": words[17], "fd_entries": _optional(words[18]),
        "prepared_fd_entries": _optional(words[19]),
        "ofd": {"live": words[20], "references": words[21], "non_message_references": words[22],
                "staged_references": words[23], "inflight_references": words[24],
                "staged_messages": words[25], "inflight_messages": words[26],
                "epolls": words[27], "watches": words[28]},
        "vm_usage": {"virtual_pages": _optional(words[29]), "committed_pages": _optional(words[30]),
                     "page_table_pages": _optional(words[31]), "metadata_bytes": _optional(words[32])},
        "unknown_request_count": _optional(words[33]), "physical_resident_pages": _optional(words[34]),
        "separate_cow_commitments": _optional(words[35]), "cross_domain_backing_sponsorship": _optional(words[36]),
        "poll_continuations": words[37], "ipc_input_preparations": words[38], "undelivered_wakes": words[39],
        "retirement_proof": False,
    }


def decode_application(data: bytes) -> dict:
    if len(data) != APPLICATION_BYTES:
        raise ValueError("application observation size mismatch")
    words = struct.unpack("<160Q", data)
    return {"schema": 1, "first": _sample(words[:80]), "latest": _sample(words[80:]),
            "formal_verdict": False, "whole_work_package_complete": False}


def decode_cpu(data: bytes) -> dict | None:
    if len(data) != CPU_BYTES:
        raise ValueError("CPU observation size mismatch")
    words = struct.unpack("<24Q", data)
    if not _coherent(words):
        return None
    return {"sequence": words[0], "group": {"id": words[3], "generation": words[4]},
            "sampled_ns": words[5], "owner_time_ns": words[6], "retained_threads": words[7],
            "runnable_state_threads": words[8], "blocked_threads": words[9], "exited_retained_threads": words[10],
            "realtime_members": words[11], "retained_actual_cpu_ns": _optional(words[12]),
            "active_reserved_ns": words[13], "active_cpu_mask": words[14], "queued_runnable_state_threads": words[15],
            "current_ready_episode_union_ns": _optional(words[16]),
            "current_ready_episode_task_ns": _optional(words[17]),
            "current_weight": words[18], "weight_version": words[19],
            "atomic_with_native_snapshot": False, "historical_psi": False, "formal_verdict": False}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("application", type=Path)
    parser.add_argument("--cpu", type=Path)
    args = parser.parse_args()
    result = decode_application(args.application.read_bytes())
    if args.cpu:
        result["scheduler"] = decode_cpu(args.cpu.read_bytes())
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
