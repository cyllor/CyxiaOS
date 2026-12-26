#!/usr/bin/env python3
"""Build and run independently signed static native-owner trials.

Each case owns its program, bounded runtime manifest and report oracle. The
Linux VM fixture supplies its existing signed boot/catalog and QMP transport;
its workload counters are neither replaced nor reused. PUBLIC test signatures,
QEMU execution and production/browser qualification remain separate claims.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import linux_process_native_ci as build_ci
import native_application_observation
import native_owner_provider_fixture as provider_input
import native_owner_runtime_fixture as runtime_input
import v0303_linux_process_fixture as process_fixture
from elf64 import decode, require, symbol
from verify_ed25519 import signature as verify_signature


ROOT = Path(__file__).resolve().parents[1]
DRIVER = Path(__file__).resolve()
FEATURE = "v0303-native-owner-trial"
TARGET = build_ci.TARGET
APPLICATION_REPORTS = {
    "application-observation": ("V0303_NATIVE_APPLICATION_OBSERVATION",
                                native_application_observation.APPLICATION_BYTES),
    "application-cpu-observation": ("V0303_NATIVE_APPLICATION_CPU_OBSERVATION",
                                    native_application_observation.CPU_BYTES),
}
LEGACY_CASES = ("jit", "jit-tombstone", "runtime-fork", "runtime-fork-vm", "runtime-thread", "runtime-continuation", "runtime-parallel", "provider", "provider-dynamic")
DERIVATION_CASES = ("runtime-linux-fork", "runtime-vfork", "runtime-vfork-exec")
CASES = (*LEGACY_CASES, "runtime-arena", "runtime-epoll", *DERIVATION_CASES)
JIT_CASES = ("jit", "jit-tombstone")
FORK_CASES = ("runtime-fork", "runtime-fork-vm")
PROVIDER_CASES = ("provider", "provider-dynamic")
# These are signed physical VM supplies, separate from sparse metadata
# capacity. Tombstone populates ten pages at once; fork-vm peaks at two parent
# pages plus three private child pages. The separately owned page stays one.
TASK_VM_PAGES = {
    "jit": 4, "jit-tombstone": 10,
    "runtime-fork": 4, "runtime-fork-vm": 5,
    "runtime-linux-fork": 4, "runtime-vfork": 4, "runtime-vfork-exec": 4,
    "runtime-arena": 56,
    "runtime-epoll": 56,
    "runtime-thread": 4, "runtime-continuation": 4, "runtime-parallel": 4,
    "provider": 4, "provider-dynamic": 4,
}
JIT_MAGIC = 0x4359584A49543131
JIT_FIELDS = ("magic", "version", "begin_completed", "end_completed", "registered",
              "retire_complete", "cache_clean_pages", "pte_breaks", "execution_seen_mask",
              "last_publication_ack_mask", "content_generation", "pending_request",
              "last_completed_request", "retained_retire_request", "live_explicit_refs",
              "vm_physically_retired")
# Diagnostic labels for the frozen control_rpc_v1::Error discriminants.
# These are native RPC values, not Linux errno and not verdicts.
NATIVE_RPC_ERRNO_NAMES = {
    -1: "Auth",
    -2: "Format",
    -3: "Schema",
    -4: "Stale",
    -5: "Conflict",
    -6: "Timeout",
    -7: "Expired",
    -8: "Capacity",
    -9: "Budget",
    -10: "Busy",
    -11: "Unsupported",
    -12: "Fault",
    -13: "Again",
    -14: "NoMemory",
    -15: "NoSpace",
    -16: "Io",
}
JIT_DIAGNOSTIC_MAGIC = 0x4359584A44473131
JIT_DIAGNOSTIC_FIELDS = ("magic", "request_id", "session_id", "wire_command", "stage",
                         "native_errno", "started_ns", "finished_ns", "deadline_ns")
ADMISSION_DIAGNOSTIC_MAGIC = 0x43595841444D3131
ADMISSION_DIAGNOSTIC_FIELDS = ("magic", "request_id", "actor_id", "actor_generation",
                               "stage", "error_domain", "raw_error", "custody_mask", "at_ns")
WAIT_DIAGNOSTIC_MAGIC = 0x4359585741495431
WAIT_DIAGNOSTIC_FIELDS = (
    "magic", "version", "sequence_begin", "valid_mask", "stage", "wait_serial",
    "terminal_actor", "terminal_generation", "terminal_code", "terminal_at_ns",
    "wait_actor", "wait_generation", "expected_child", "expected_child_generation",
    "requested_pid", "status_pointer", "options", "immediate_kind", "immediate_value",
    "probe_stage", "probe_kind", "probe_errno", "wake_value", "delivered_value",
    "delivered_actor", "delivered_generation", "delivered_status_pointer",
    "copies_completed", "copy_retry_errno", "copy_retained", "copy_permanent_errno", "sequence_end",
)
CHILD_FAILURE_MAGIC = 0x4359584346414931
CHILD_FAILURE_FIELDS = (
    "magic", "version", "sequence_begin", "cause", "cpu", "actor", "generation",
    "at_ns", "exit_code", "pc", "esr", "far", "x8", "x19", "context_kind", "sp",
    "captured_root", "context_present", "reserved_ns", "actual_ns", "finished_ns",
    "settled", "raw_d01_error", "continued", "entered", "started_ns", "dispatch_window",
    "context_source", "reserved_0", "reserved_1", "reserved_2", "sequence_end",
)
FORK_RETIREMENT_MAGIC = 0x4359584652544F31
FORK_RETIREMENT_FIELDS = (
    "state", "magic", "version", "origin", "cpu", "actor", "generation",
    "expected_epoch", "observed_epoch", "at_ns", "raw_error", "dispatch_present",
    "sequence", "reserved_ns", "actual_ns", "started_ns", "finished_ns", "window",
    "context_present", "pc", "esr", "x8", "x19", "context_kind",
)
FORK_RETIREMENT_ORIGINS = {
    1: "after_take_epoch", 2: "loop_epoch", 3: "after_permit_epoch",
    4: "dispatch_rejected", 5: "settlement_failed", 6: "unstarted_cancel_failed",
    7: "base_faulted", 8: "base_exited", 9: "retire_fallback",
    10: "parallel_settlement_failed",
}
JIT_SVCS = (29, 29, 29, 222, 29, 29, 29, 226, 215, 29, 29, 29, 93)
JIT_TOMBSTONE_SVCS = (29, 29, 29, 222, 29, 29, 29, 29, 226, 222, 215, 29, 29, 93)
PARALLEL_SVCS = (29, 29, 220, 29, 222, 29, 29, 29, 226, 215, 29, 29, 29, 98, 93, 93)
PARALLEL_MAGIC = 0x4359585041524131
PARALLEL_FIELDS = ("magic", "version", "entered_cpu_mask", "max_contexts", "overlaps",
                   "returned_cpu_mask", "metadata_contentions", "outstanding_after_retirement",
                   "reserved_0", "reserved_1", "reserved_2", "reserved_3")
PARALLEL_SETTLEMENT_MAGIC = 0x4359585053455431
PARALLEL_SETTLEMENT_FIELDS = (
    "state", "magic", "version", "cpu", "thread_id", "thread_generation",
    "sequence", "window", "reserved_ns", "actual_ns", "error", "settled",
    "reserved_0", "reserved_1", "reserved_2", "reserved_3",
)
# Fieldless cyxia_prototype::domains::Error discriminants, in enum order.
TASKS_ERROR_NAMES = {
    0: "Format", 1: "Auth", 2: "Schema", 3: "Stale", 4: "Capacity", 5: "Budget",
    6: "Conflict", 7: "Expired", 8: "Unsupported", 9: "Busy", 10: "Again",
    11: "NotFound", 12: "Exists", 13: "NotDirectory", 14: "IsDirectory",
    15: "NotEmpty", 16: "Range", 17: "Io", 18: "Overflow", 19: "NotReady",
    20: "ReadOnly",
}
FORK_SVCS = (29, 29, 59, 59, 25, 29, 64, 260, 25, 94, 29, 25, 25, 25, 25, 63, 93)
FORK_VM_SVCS = (29, 29, 59, 59, 25, 222, 226, 29, 64, 260, 25, 94, 29, 25, 25, 25, 25, 63, 93)
THREAD_SIGNAL_ROUND_SVCS = (135, 130, 136, 135, 135, 136)
# Entire finite handler graph, including every comparison, conditional edge,
# clobber and RET. Only linker-resolved address pairs and branches to the
# independently checked failure block are normalized below. A syscall list
# alone cannot prove that those calls/assertions are reachable.
THREAD_HANDLER_WORDS = tuple(int(word, 16) for word in """
d2800149 eb09001f 54000001 00000000 00000000 910003e9
00000000 00000000 eb0a013f 540000e3 00000000 00000000
eb0a013f 54000062 d280002b 14000002 aa1f03eb f94016aa
eb0a017f 54000001 aa1f03e0 910102a1 d2801088 d4000001
d2800009 eb09001f 54000001 b9404aa9 b9402aaa 6b0a013f
54000001 f94022a9 00000000 00000000 eb0a013f 54000001
f9402aa9 f140093f 54000001 aa1f03e0 aa1f03e1 910042a2
d2800103 d28010e8 d4000001 d2800009 eb09001f 54000001
f9400aa9 f94006aa d281400b aa0b014a eb0a013f 54000001
f94002a9 91000529 f90002a9 d29bd5ba 4f05e4a0 d65f03c0
""".split())
THREAD_SVCS = (59, 25, 220, 98, 98, 98, 132, 134, 178,
               *THREAD_SIGNAL_ROUND_SVCS, 134, *THREAD_SIGNAL_ROUND_SVCS, 135,
               221, 25, 25, 25, 64, 134, 132,
               29, 94, 178, 172, 98, 98, 124, 98, 98, 98, 93)
CONTINUATION_SVCS = (59, 220, 63, 63, 98, 130, 220, 130, 98, 130, 94, 178, 172,
                     124, 57, 59, 64, 93, 93)
RUNTIME_MAGIC = 0x43595852554E5431
RUNTIME_FIELDS = ("magic", "version", "state", "launches", "clones", "execs",
                  "child_entries", "futex_waits", "futex_woken", "bytes_read",
                  "bytes_written", "retired_children", "live_ofd_refs", "pending_waits",
                  "clear_tid_stores", "identity_rejects")
CONTINUATION_MAGIC = 0x4359585254434E31
CONTINUATION_FIELDS = ("magic", "version", "pipe_wait_enqueues", "pipe_resume_turns",
                       "pipe_cancellations", "thread_slot_reuses", "live_pipe_operations",
                       "completed_pipe_operations")
RUNTIME_LINKER = """ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
  . = 0x1000;
  .text : { *(.text .text.*) *(.rodata .rodata.*) } :text
  . = ALIGN(4096);
  .data : { *(.data .data.*) *(.bss .bss.*) *(COMMON) } :data
  /DISCARD/ : { *(.dynamic .dynsym .dynstr .hash .gnu.hash .comment) }
}
"""


def decode_fork_retirement_observation(raw):
    """Immutable first terminal trigger; not current custody or completion.

    The dispatch CPU charge and wall timestamps precede this observation.
    They do not measure diagnostic overhead. Missing or unfinished samples
    cannot reconstruct an earlier failure, and never change a trial verdict.
    """
    require(len(raw) == 192, "unexpected static fork retirement observation extent")
    values = struct.unpack("<24Q", raw)
    result = {"recorded": False, "authoritative": False, "formal_verdict": False,
              "static_bytes": 192, "selection": "FIRST_STATIC_FORK_RETIREMENT_TRIGGER",
              "current_custody": "UNKNOWN", "completion": "UNKNOWN",
              "later_events": "NOT_RECORDED", "diagnostic_cost_measured": False}
    if not any(values):
        return result
    row = dict(zip(FORK_RETIREMENT_FIELDS, values, strict=True))
    require(row["state"] == 2, "unpublished static fork retirement observation")
    require(row["magic"] == FORK_RETIREMENT_MAGIC and row["version"] == 1,
            "unrecognized static fork retirement observation header")
    require(row["origin"] in FORK_RETIREMENT_ORIGINS,
            "unknown static fork retirement origin")
    require(row["cpu"] == 3 or (row["cpu"] == 2 and row["origin"] == 10),
            "unexpected static fork retirement observer CPU")
    require(row["expected_epoch"] != 0 and row["generation"] == row["expected_epoch"],
            "inconsistent static fork retirement identity")
    require(row["dispatch_present"] in (0, 1) and row["context_present"] in (0, 1),
            "unknown static fork retirement validity")
    absent = (1 << 64) - 1
    optional = lambda value: None if value == absent else value
    result.update(recorded=True, raw_fields=row, published_sample_complete=True,
                  origin=FORK_RETIREMENT_ORIGINS[row["origin"]],
                  identity={name: row[name] for name in ("cpu", "actor", "generation")},
                  expected_epoch=row["expected_epoch"], observed_epoch=row["observed_epoch"],
                  at_ns=row["at_ns"], raw_d01_error=optional(row["raw_error"]),
                  dispatch_recorded=bool(row["dispatch_present"]),
                  context_recorded=bool(row["context_present"]))
    if row["dispatch_present"]:
        actual, finished = optional(row["actual_ns"]), optional(row["finished_ns"])
        result["dispatch"] = {
            "sequence": row["sequence"], "window": row["window"],
            "reserved_ns": row["reserved_ns"], "observed_dispatch_actual_ns": actual,
            "observed_dispatch_started_ns": row["started_ns"],
            "observed_dispatch_finished_ns": finished,
            "observed_elapsed_wall_ns": None if finished is None else finished - row["started_ns"],
            "excess_cpu_ns": None if actual is None else max(0, actual - row["reserved_ns"]),
        }
    if row["context_present"]:
        result["context"] = {name: row[name] for name in ("pc", "esr", "x8", "x19", "context_kind")}
        result["context"]["source"] = "OUTER_WORKER_OWNED_TASK"
    return result


def decode_child_failure_diagnostic(raw):
    """First child close cause, with optional same-dispatch D01 settlement.

    The preserved x8 is a raw register: a fault or preemption can retain an
    earlier syscall number. Only this sample's ESR/kind describes that stop.
    Neither a later parent's debit nor an auth failure alone proves a child
    budget rejection. Observation absence/malformation never changes verdicts.
    """
    require(len(raw) == 256, "unexpected child failure diagnostic extent")
    values = struct.unpack("<32Q", raw)
    result = {"recorded": any(values), "authoritative": False, "static_bytes": 256,
              "selection": "FIRST_LEGACY_CHILD_FAILURE", "atomic_snapshot": False}
    if not any(values):
        return result
    row = dict(zip(CHILD_FAILURE_FIELDS, values, strict=True))
    require(row["magic"] == CHILD_FAILURE_MAGIC and row["version"] == 1,
            "unrecognized child failure diagnostic header")
    require(row["sequence_begin"] != 0 and row["sequence_begin"] % 2 == 0
            and row["sequence_begin"] == row["sequence_end"],
            "incomplete child failure diagnostic update")
    require(row["settled"] in (0, 1, 2) and row["context_present"] in (0, 1),
            "unknown child failure diagnostic validity")
    result.update(raw_fields=row, sequence_markers_match=True,
        cause={1: "d01_settlement_rejected", 2: "prepare_root_auth_rejected",
               3: "returned_root_auth_rejected", 4: "syscall_root_auth_rejected"}.get(row["cause"], "unknown"),
        identity={name: row[name] for name in ("cpu", "actor", "generation")},
        at_ns=row["at_ns"], exit_code=row["exit_code"],
        context_recorded=bool(row["context_present"]))
    if row["context_present"]:
        result["context"] = {name: row[name] for name in
                             ("pc", "esr", "far", "x8", "x19", "context_kind", "sp", "captured_root")}
        result["context"]["source"] = {1: "auth_branch_before_close",
            2: "returned_child_before_retirement"}.get(row["context_source"], "unknown")
    if row["settled"]:
        result["d01"] = {name: row[name] for name in ("reserved_ns", "actual_ns", "finished_ns",
            "continued", "entered", "started_ns", "dispatch_window")}
        result["d01"].update(settlement="success" if row["settled"] == 1 else "rejected",
            excess_cpu_ns=max(0, row["actual_ns"] - row["reserved_ns"]),
            elapsed_wall_ns=row["finished_ns"] - row["started_ns"],
            error_domain="NONE" if row["settled"] == 1 else "D01_SCHEDULER",
            raw_error=None if row["settled"] == 1 else row["raw_d01_error"])
    return result


def decode_parallel_progress(raw):
    """Group-wide counters from a stopped snapshot, including partial runs."""
    require(len(raw) == 96, "incomplete native parallel report")
    result = {"recorded": any(raw), "authoritative": False, "atomic_snapshot": False}
    if result["recorded"]:
        row = dict(zip(PARALLEL_FIELDS, struct.unpack("<12Q", raw), strict=True))
        require(row["magic"] == PARALLEL_MAGIC and row["version"] == 1,
                "unrecognized native parallel report")
        result.update({field: row[field] for field in PARALLEL_FIELDS[2:8]})
    return result


def decode_parallel_settlement_diagnostic(raw):
    """First failed non-IPC parallel dispatch settlement; never a verdict.

    The record is published before request_failed_dispatch / request_retirement
    selects the retained finalizer. It preserves the rejected dispatch
    identity, reservation/actual pair and scheduler error that would otherwise
    be visible only as the conservative exit code 125. Missing or torn samples
    do not change any protected result.
    """
    require(len(raw) == 128, "unexpected parallel settlement diagnostic extent")
    values = struct.unpack("<16Q", raw)
    result = {"recorded": any(values), "authoritative": False, "static_bytes": 128,
              "selection": "FIRST_NON_IPC_PARALLEL_SETTLEMENT_FAILURE",
              "atomic_snapshot": False}
    if not any(values):
        return result
    row = dict(zip(PARALLEL_SETTLEMENT_FIELDS, values, strict=True))
    require(row["state"] == 2, "unpublished parallel settlement diagnostic")
    require(row["magic"] == PARALLEL_SETTLEMENT_MAGIC and row["version"] == 1,
            "unrecognized parallel settlement diagnostic header")
    require(row["settled"] == 2, "parallel settlement diagnostic is not a rejected settlement")
    require(0 <= row["cpu"] < 4, "unexpected parallel settlement diagnostic CPU")
    require(row["thread_generation"] != 0, "missing parallel settlement thread generation")
    result.update(raw_fields=row, published_sample_complete=True,
                  identity={"cpu": row["cpu"], "thread_id": row["thread_id"],
                            "thread_generation": row["thread_generation"]},
                  dispatch={"sequence": row["sequence"], "window": row["window"],
                            "reserved_ns": row["reserved_ns"], "actual_ns": row["actual_ns"],
                            "excess_cpu_ns": max(0, row["actual_ns"] - row["reserved_ns"])},
                  error=row["error"],
                  error_name=TASKS_ERROR_NAMES.get(row["error"], "Unknown"),
                  settled=False, settlement="rejected")
    return result


def decode_jit_diagnostic(raw):
    """Read the last Vm::jit error without making an execution verdict.

    A later successful retry intentionally leaves this slot unchanged. Its
    errno belongs to the native RPC domain; -13 is Again. Clock regression is
    retained as an observation, never clamped into an elapsed-time success.
    """
    require(len(raw) == 72, "unexpected native JIT diagnostic extent")
    values = struct.unpack("<9Q", raw)
    result = {"recorded": any(values), "authoritative": False, "static_bytes": 72,
              "selection": "LAST_VM_JIT_ERROR", "errno_domain": "CYXIA_NATIVE_RPC"}
    if not any(values):
        return result
    row = dict(zip(JIT_DIAGNOSTIC_FIELDS, values, strict=True))
    require(row["magic"] == JIT_DIAGNOSTIC_MAGIC, "unrecognized native JIT diagnostic header")
    if row["native_errno"] >= 1 << 63:
        row["native_errno"] -= 1 << 64
    result.update(row)
    result["native_errno_name"] = NATIVE_RPC_ERRNO_NAMES.get(row["native_errno"], "UNKNOWN")
    result["elapsed_ns"] = row["finished_ns"] - row["started_ns"]
    result["counter_regressed"] = row["finished_ns"] < row["started_ns"]
    result["stage_name"] = {
        1: "preconditions_or_receipt", 2: "reserve_receipt", 3: "validate_leaves",
        4: "metadata_gate", 5: "ledger_gate", 6: "admission_and_deadline",
        7: "transition_gate", 8: "freeze_execution_and_break_batch", 9: "accepted",
        10: "advance", 20: "register", 21: "flush", 22: "retire", 23: "stop_capture",
    }.get(row["stage"], "unknown")
    return result


def decode_admission_diagnostic(raw):
    """Read the last runtime admission observation without deriving a verdict.

    Error values belong to the named native domain of this exact revision,
    not Linux errno. Zero is a valid ControlPlane::Error::Invalid value. The
    no-native-error domain also covers an admission attempt that obtained no
    reservation, without inventing the scheduler's internal deferral reason.
    A later success intentionally does not erase this last-failure slot.
    Custody bits describe the legacy runtime control fields only, never
    the local Arena Construction or physical retirement.
    """
    require(len(raw) == 72, "unexpected native runtime admission diagnostic extent")
    values = struct.unpack("<9Q", raw)
    result = {"recorded": any(values), "authoritative": False, "static_bytes": 72,
              "selection": "LAST_RUNTIME_ADMISSION_ERROR"}
    if not any(values):
        return result
    row = dict(zip(ADMISSION_DIAGNOSTIC_FIELDS, values, strict=True))
    require(row["magic"] == ADMISSION_DIAGNOSTIC_MAGIC,
            "unrecognized native runtime admission diagnostic header")
    result.update(row)
    result["stage_name"] = {
        1: "scheduler_lock_unavailable", 2: "d02_submit", 3: "d02_rejected",
        4: "d02_start", 5: "scheduler_admit", 6: "d02_complete",
        0x122: "fork_copy", 0x200: "arena_root_prepare",
        0x220: "arena_fork_start", 0x222: "arena_fork_copy",
    }.get(row["stage"], "unknown")
    result["error_domain_name"] = {
        0: "NO_NATIVE_ERROR", 1: "CYXIA_CONTROL_PLANE_ERROR", 2: "CYXIA_SCHEDULER_ERROR",
        3: "CYXIA_NATIVE_RPC", 4: "CYXIA_SECURITY_MEMORY_ERROR",
    }.get(row["error_domain"], "unknown")
    if row["error_domain"] == 3:
        result["native_errno"] = row["raw_error"] - (1 << 64) if row["raw_error"] >= 1 << 63 else row["raw_error"]
    result["custody"] = {name: bool(row["custody_mask"] & bit) for name, bit in (
        ("pending", 1), ("admission", 2), ("receipt", 4), ("private_child", 8), ("released", 16))}
    result["unknown_custody_bits"] = row["custody_mask"] & ~31
    # The publisher reads the runtime control fields, not the local txn.
    # Neither a zero mask nor a later progress sample settles its custody.
    result["custody_scope"] = "LEGACY_RUNTIME_CONTROL_FIELDS_ONLY"
    result["arena_construction_custody"] = "UNKNOWN"
    if row["stage"] == 0x200:
        # This stage covers both ledger acquisition and prepare_step.
        result["root_prepare_error_origin"] = "UNKNOWN"
    return result


def decode_wait_diagnostic(raw):
    """Decode optional wait observations without deriving a native verdict.

    The last status probe may precede a successful copy and delivery. Terminal,
    request, wake and delivery each have independent validity. Matching actor
    generations are reported explicitly; mismatches never link two lifetimes.
    Sequence markers detect an observed update, but this is not an atomic QMP
    snapshot or a replacement for the protected retirement/success reports.
    """
    require(len(raw) == 256, "unexpected native runtime wait diagnostic extent")
    values = struct.unpack("<32Q", raw)
    result = {"recorded": any(values), "authoritative": False, "static_bytes": 256,
              "selection": "WAIT_AND_CHILD_OBSERVATIONS", "atomic_snapshot": False}
    if not any(values):
        return result
    row = dict(zip(WAIT_DIAGNOSTIC_FIELDS, values, strict=True))
    require(row["magic"] == WAIT_DIAGNOSTIC_MAGIC and row["version"] == 1,
            "unrecognized native runtime wait diagnostic header")
    require(row["sequence_begin"] == row["sequence_end"] and row["sequence_begin"] % 2 == 0,
            "native runtime wait diagnostic sampled an incomplete update")
    for field in ("terminal_code", "requested_pid", "immediate_value", "probe_errno", "wake_value", "delivered_value"):
        if row[field] >= 1 << 63:
            row[field] -= 1 << 64
    valid = {name: bool(row["valid_mask"] & bit) for name, bit in (
        ("terminal", 1), ("request", 2), ("immediate", 4), ("probe", 8), ("wake", 16), ("delivered", 32))}
    result.update(raw_fields=row, validity=valid, unknown_valid_bits=row["valid_mask"] & ~63,
                  sequence_markers_match=True)
    result["stage_name"] = {1: "wait_request", 2: "immediate_result", 3: "status_probe",
                            4: "wake_result", 5: "resume_delivered", 6: "child_terminal"}.get(row["stage"], "unknown")
    result["terminal_matches_wait_child"] = (
        (row["terminal_actor"], row["terminal_generation"])
        == (row["expected_child"], row["expected_child_generation"])
        if valid["terminal"] and valid["request"] else None)
    result["delivery_matches_wait_request"] = (
        (row["delivered_actor"], row["delivered_generation"], row["delivered_status_pointer"])
        == (row["wait_actor"], row["wait_generation"], row["status_pointer"])
        if valid["delivered"] and valid["request"] else None)
    if valid["terminal"]:
        result["child_terminal"] = {"actor": row["terminal_actor"], "generation": row["terminal_generation"],
                                    "code": row["terminal_code"], "at_ns": row["terminal_at_ns"]}
    if valid["request"]:
        result["wait_request"] = {"serial": row["wait_serial"], "actor": row["wait_actor"],
            "generation": row["wait_generation"], "expected_child": row["expected_child"],
            "expected_child_generation": row["expected_child_generation"], "pid": row["requested_pid"],
            "status_pointer": row["status_pointer"], "options": row["options"]}
        result["copyout_counts"] = {name: row[field] for name, field in (
            ("completed", "copies_completed"), ("retry_linux_errno", "copy_retry_errno"),
            ("retained", "copy_retained"), ("permanent_linux_errno", "copy_permanent_errno"))}
    if valid["immediate"]:
        kind = row["immediate_kind"]
        result["immediate"] = {"kind": {1: "returned", 2: "pending", 3: "linux_errno", 4: "retained"}.get(kind, "unknown"),
            "value": row["immediate_value"] if kind in (1, 3) else None,
            "error_domain": {1: "NONE", 2: "NONE", 3: "LINUX", 4: "RUNTIME_RETENTION"}.get(kind, "unknown")}
    if valid["probe"]:
        kind = row["probe_kind"]
        result["last_status_probe"] = {
            "stage": {1: "validation", 2: "immediate_copyout", 3: "wake_copyout"}.get(row["probe_stage"], "unknown"),
            "kind": {1: "completed", 2: "retry_linux_errno", 3: "retained", 4: "permanent_linux_errno"}.get(kind, "unknown"),
            "error_domain": {1: "NONE", 2: "LINUX", 3: "RUNTIME_RETENTION", 4: "LINUX"}.get(kind, "unknown"),
            "errno": row["probe_errno"] if kind in (2, 4) else None}
    if valid["wake"]:
        result["wake_result"] = row["wake_value"]
    if valid["delivered"]:
        result["delivery"] = {"actor": row["delivered_actor"], "generation": row["delivered_generation"],
            "status_pointer": row["delivered_status_pointer"], "value": row["delivered_value"]}
    return result


class NativeWorkload:
    """An explicit, finite in-process workload; receipts cannot select code."""

    feature = FEATURE
    input_kind = "ISOLATED_NATIVE_OWNER_EXECUTOR_TEST_INPUT"
    run_kind = "NATIVE_QEMU_PROTECTED_OWNER_EXECUTOR"
    judge_file = DRIVER
    extra_sources = (DRIVER, ROOT / "tools/native_owner_runtime_fixture.py",
                     ROOT / "tools/native_application_observation.py")
    optional_observation_reports = frozenset(("runtime-admission-diagnostic", "runtime-wait-diagnostic",
                                            *APPLICATION_REPORTS))

    def __init__(self, case, *, target_sdk=None, cxx_sources=None):
        require(case in (*LEGACY_CASES, *DERIVATION_CASES), "unsupported native owner trial case")
        self.case = case
        self.target_sdk, self.cxx_sources = target_sdk, cxx_sources
        self.source = ROOT / "tools/fixtures" / ("v0303-native-" + case + ".S")
        self.extra_reports = {"jit": ("V0303_NATIVE_JIT_REPORT", 128),
                              "jit-diagnostic": ("V0303_NATIVE_JIT_DIAGNOSTIC", 72)}
        self.profile = {"generation": 1, "template_generation": 1, "role": 0,
                        "allowed_child_roles": 0, "max_processes": 1,
                        "max_threads_per_process": 1, "max_contexts": 1,
                        "max_fds": 16, "max_ipc": 8}
        self.svcs, self.phases = JIT_SVCS, 17
        self.base_syscalls, self.base_request, self.minimum_faults = 4, 3, 1
        if case == "jit-tombstone":
            self.feature = "v0303-jit-tombstone-trial"
            self.svcs, self.phases = JIT_TOMBSTONE_SVCS, 19
            self.base_syscalls, self.base_request, self.minimum_faults = 5, 4, 10
        if case not in JIT_CASES:
            self.extra_reports = {"runtime": ("V0303_NATIVE_RUNTIME_REPORT", 128)}
            self.profile["max_contexts"] = 2
            self.svcs, self.phases = (FORK_SVCS if case in FORK_CASES else THREAD_SVCS), 14
            self.base_syscalls, self.base_request, self.minimum_faults = 1, int(case == "runtime-thread"), 0
            if case in DERIVATION_CASES:
                self.source = ROOT / "tools/fixtures/v0303-native-runtime-linux-derivation.S"
                shared = case != "runtime-linux-fork"
                self.profile.update(max_processes=2, linux_derivations=(
                    runtime_input.LINUX_VFORK if shared else runtime_input.LINUX_FORK))
                self.base_request, self.phases = 1, 11
                parent_io, child_io = (63, 64) if case == "runtime-vfork" else (64, 63)
                self.svcs = (172, 59, 220, 220, parent_io, 260, 260, 25, 25, 94,
                             172, 173, *((221, 124) if shared else ()),
                             *((221,) if case == "runtime-vfork-exec" else ()), child_io, 25, 25, 93)
            elif case in FORK_CASES:
                self.profile.update(role=1, allowed_child_roles=1 << 2, max_processes=2)
            else:
                self.profile["max_threads_per_process"] = 2
        if case == "runtime-fork-vm":
            self.feature = "v0303-native-fork-vm-trial"
            self.svcs = FORK_VM_SVCS
            self.base_syscalls, self.base_request, self.minimum_faults = 3, 2, 3
            self.extra_reports["parallel"] = ("V0303_NATIVE_PARALLEL_REPORT", 96)
            self.extra_reports["fork-retirement-observation"] = (
                "V0303_NATIVE_FORK_RETIREMENT_OBSERVATION", 192)
            self.optional_observation_reports = self.optional_observation_reports | {"fork-retirement-observation"}
            # Failure-only, after QMP stop and under the runner's existing
            # shared diagnostic allowance. These stopped CPU registers are
            # observations; they cannot satisfy any workload/retirement oracle.
            self.failure_register_cpus = (1, 2, 3)
        if case == "runtime-continuation":
            self.extra_reports["continuation"] = ("V0303_NATIVE_RUNTIME_CONTINUATION_REPORT", 64)
            self.svcs, self.phases = CONTINUATION_SVCS, 15
            self.base_request = 2
        if case == "runtime-parallel":
            self.feature = "v0303-group-parallel-trial"
            self.svcs, self.phases = PARALLEL_SVCS, 18
            self.base_syscalls, self.base_request, self.minimum_faults = 4, 4, 1
            self.extra_reports.update(jit=("V0303_NATIVE_JIT_REPORT", 128),
                                      parallel=("V0303_NATIVE_PARALLEL_REPORT", 96),
                                      **{"jit-diagnostic": ("V0303_NATIVE_JIT_DIAGNOSTIC", 72)})
        if case in ("runtime-fork-vm", "runtime-parallel"):
            # Both kernels already charge and export the first-child snapshot.
            # Preserve that earlier cause separately from the last JIT error;
            # neither optional observation may change the protected verdict.
            self.extra_reports["child-failure-diagnostic"] = ("V0303_NATIVE_CHILD_FAILURE_DIAGNOSTIC", 256)
            self.optional_observation_reports = self.optional_observation_reports | {"child-failure-diagnostic"}
            # Only non-IPC group-parallel kernels compile this record. It
            # preserves the rejected settlement cause that used to surface
            # only as the conservative exit code 125.
            self.extra_reports["parallel-settlement-diagnostic"] = (
                "V0303_NATIVE_PARALLEL_SETTLEMENT_DIAGNOSTIC", 128)
            self.optional_observation_reports = self.optional_observation_reports | {
                "parallel-settlement-diagnostic"}
        if case in PROVIDER_CASES:
            self.source = ROOT / "tools/fixtures/v0303-native-provider.cc"
            self.extra_sources = tuple(dict.fromkeys((*self.extra_sources, *provider_input.INPUTS)))
            self.extra_reports.update(jit=("V0303_NATIVE_JIT_REPORT", 128),
                                      **{"jit-diagnostic": ("V0303_NATIVE_JIT_DIAGNOSTIC", 72)})
            self.profile["execution_model"] = 3 if case == "provider-dynamic" else 2
            self.base_syscalls, self.base_request, self.minimum_faults = 1, 2, 1
        self.extra_reports["runtime-admission-diagnostic"] = (
            "V0303_NATIVE_RUNTIME_ADMISSION_DIAGNOSTIC", 72)
        self.extra_reports["runtime-wait-diagnostic"] = ("V0303_NATIVE_RUNTIME_WAIT_DIAGNOSTIC", 256)
        self.extra_reports.update(APPLICATION_REPORTS)

    def preparation_arguments(self):
        if self.case not in PROVIDER_CASES:
            return []
        require(self.target_sdk is not None and self.cxx_sources is not None,
                "provider preparation requires explicit --target-sdk and --cxx-sources")
        return ["--target-sdk", self.target_sdk.resolve(), "--cxx-sources", self.cxx_sources.resolve()]

    def instruction_contract(self, code):
        require(code and len(code) % 4 == 0, "invalid native instruction extent")
        words = struct.unpack("<" + "I" * (len(code) // 4), code)
        calls = []
        for index, word in enumerate(words):
            if word != 0xD4000001:
                continue
            require(index > 0 and words[index - 1] & 0xFFE0001F == 0xD2800008,
                    "native fixture SVC must follow MOVZ x8")
            calls.append((words[index - 1] >> 5) & 0xFFFF)
        require(tuple(calls) == self.svcs, "compiled native syscall sequence changed")
        phases = [(word >> 5) & 0xFFFF for word in words
                  if word & 0xFFE0001F == 0xD2800013]
        require(phases == list(range(1, self.phases + 1)), "compiled native assertion phase sequence changed")
        result = {"case": self.case, "compiled_success_svc_numbers": calls,
                  "compiled_success_sha256": sha256(code).hexdigest(),
                  "assertion_phases": phases, "linux_process_syscalls": self.base_syscalls,
                  "protected_request_id": self.base_request,
                  "necessary_mapping_faults": self.minimum_faults,
                  "compiled_call_semantics": "static success graph including parent/child branches; not a dynamic call count"}
        if self.case in (*JIT_CASES, "runtime-parallel"):
            result.update({"vm_requests": 3,
                "fault_counter_semantics": "handled traps including Busy retries; one required first touch",
                "owner_calls": 9, "generated_return_values": [42, 7],
                "ordinary_vm_bypass_expected_errno": 13,
                "live_code_object_retirement": "NOT_TESTED_FAIL_CLOSED",
                "physical_release": "AFTER_FULL_PROCESS_RETIREMENT"})
            if self.case == "runtime-parallel":
                result.update(expected_clones=1, expected_execs=0, child_entries_minimum=1,
                              actual_execution_mask=12, publication_ack_mask=12,
                              max_simultaneously_entered_contexts=2,
                              generated_code_values_on_each_context=[42, 7],
                              peer_stopping="REMOTE_EL0_PREEMPTION_WITHOUT_COOPERATIVE_SYSCALL",
                              clear_tid_stores=1)
            if self.case == "jit-tombstone":
                result.update(vm_requests=4, owner_calls=17, generated_return_values=[42, 7, 9],
                              live_code_object_retirement="WHOLE_PRIVATE_PAGE_VA_GUARD",
                              physical_release="WHILE_OTHER_CODE_CONTINUES",
                              fixed_mapping_expected_errno=17,
                              retired_pages=9, physical_pages_per_batch=8,
                              fault_counter_semantics="handled traps including Busy retries; ten required first touches")
        else:
            result.update(vm_requests=0, dynamic_first_touch_faults=0,
                          protected_request_counter_semantics="clone shares the existing protected request allocator",
                          child_entries_minimum=1, max_live_children=1,
                          initial_role=runtime_input.ROLES[self.profile["role"]],
                          execution_model="STATIC_SELF_CONTAINED")
            if self.case in DERIVATION_CASES:
                shared = self.case != "runtime-linux-fork"
                result.update(expected_launches=1, expected_clones=0,
                              expected_execs=int(self.case == "runtime-vfork-exec"),
                              pipe_bytes_read=1, pipe_bytes_written=1,
                              linux_derivations=self.profile["linux_derivations"],
                              shared_vm_until=("exec" if self.case == "runtime-vfork-exec"
                                               else "exit" if shared else None),
                              checks=["separate signed rights", "parent and child PID returns",
                                      "private FD flags and shared OFD", "single wait4 exit(37)",
                                      "shared writes after failed exec" if shared else "private child writes"])
            elif self.case in FORK_CASES:
                result.update(expected_launches=1, expected_clones=0, expected_execs=0,
                              pipe_bytes_read=1, pipe_bytes_written=1,
                              checks=["protected child session", "Renderer sandbox before entry",
                                      "explicit FD whitelist", "shared OFD flags", "private writable child pages"])
                if self.case == "runtime-fork-vm":
                    result.update(vm_requests=2, dynamic_first_touch_faults=3,
                                  fork_memory="EAGER_PRIVATE_ANONYMOUS_INDEPENDENT_ROOT",
                                  inherited_vm_pages=3, initially_populated_pages=2,
                                  preserved_read_only_pages=1, child_lazy_zero_pages=1,
                                  actual_execution_mask=12, returned_execution_mask=12,
                                  copy_on_write=False, file_or_shared_mappings=False)
            elif self.case == "runtime-thread":
                result.update(expected_launches=0, expected_clones=1, expected_execs=1,
                              exec_environment_entries=3,
                              exec_environment_semantics="ORDERED_DUPLICATE_KEYS_AND_EMPTY_VALUE",
                              futex_waits_minimum=1, futex_woken_minimum=1, clear_tid_stores=1,
                              ordinary_signal_deliveries=2,
                              signal_return_path="KERNEL_RX_VDSO_RT_SIGRETURN",
                              application_restorer_selected=False,
                              sa_restart_admitted=True,
                              interrupted_restart_guest_covered=False,
                              signal_masks_after_return=[1 << 13, 1 << 14],
                              signal_stack_modes=["regular", "alternate"],
                              signal_exact_sp_restored=True,
                              signal_wait_mask_eintr_covered=False,
                              signal_copy_busy_injected=False,
                              checks=["actual TPIDR_EL0", "shared thread pages", "real futex waiter/wake",
                                      "clear_child_tid", "CLOEXEC/OFD retention", "exec data/TLS/signal reset",
                                      "two blocked self-signals stay pending until the explicit unblock",
                                      "real handler and rt_sigreturn preserve integer and FPSIMD registers",
                                      "regular/alternate stacks and distinct signal masks restore exactly"])
            else:
                result.update(expected_launches=0, expected_clones=2, expected_execs=0,
                              pipe_bytes_read=1, pipe_bytes_written=1, clear_tid_stores=2,
                              pipe_wait_enqueues_minimum=1, pipe_resume_turns_minimum=1,
                              thread_slot_reuses=1, completed_pipe_operations=3,
                              checks=["actual blocked OFD read", "FD-number reuse cannot redirect continuation",
                                      "two child lifetime identities", "old TID stays absent", "clear_child_tid"])
        return result

    def contract(self, raw, parsed):
        if self.case in PROVIDER_CASES:
            return {**provider_input.contract(raw, parsed, execution_model=self.profile["execution_model"]),
                    "linux_process_syscalls": 1, "protected_request_id": 2,
                    "necessary_mapping_faults": 1,
                    "fault_counter_semantics": "handled traps including Busy retries; one required JIT first touch",
                    "expected_launches": 0, "expected_clones": 1, "expected_execs": 1,
                    "child_entries_minimum": 2, "clear_tid_stores": 1,
                    "futex_wait_wake_pairs": [[0, 0], [1, 1]],
                    "jit_last_completed_request": 10,
                    "live_code_object_retirement": "NOT_TESTED_FAIL_CLOSED",
                    "physical_release": "AFTER_FULL_PROCESS_RETIREMENT"}
        runtime_input.check_static_elf(raw)
        expected_loads = 1 if self.case in JIT_CASES else 2
        require((parsed["kind"], parsed["machine"], parsed["entry"]) == (3, 183, 4096)
                and len(parsed["segments"]) == expected_loads,
                "native trial must be the bounded static AArch64 PIE")
        load = parsed["segments"][0]
        require((load["type"], load["flags"], load["align"]) == (1, 5, 4096)
                and 0 < load["mem"] and load["va"] + load["mem"] <= 65536,
                "native fixture executable exceeds its finite layout")
        if self.case not in JIT_CASES:
            data = parsed["segments"][1]
            require((data["type"], data["flags"], data["align"]) == (1, 6, 4096)
                    and 0 < data["mem"] and data["va"] % 4096 == 0
                    and data["va"] + data["mem"] <= 65536,
                    "native runtime data must have a separate bounded RW/NX load")
        start = symbol(raw, "_start", [load])
        require(start["va"] == parsed["entry"] and start["size"] > 0
                and start["va"] + start["size"] <= load["va"] + load["size"],
                "native fixture success symbol is absent or outside executable bytes")
        offset = load["offset"] + start["va"] - load["va"]
        result = self.instruction_contract(raw[offset:offset + start["size"]])
        if self.case == "runtime-thread":
            failure = symbol(raw, "signal_failure", [load])
            failure_offset = load["offset"] + failure["va"] - load["va"]
            require(failure["size"] == 16 and failure["va"] + 16 <= load["va"] + load["size"]
                    and raw[failure_offset:failure_offset + 16] == struct.pack(
                        "<4I", 0xaa1303e0, 0xd2800bc8, 0xd4000001, 0x17fffffd),
                    "signal failure target must exit with the original failure phase")
            def branch_target(word, pc, bits, shift):
                displacement = (word >> shift) & ((1 << bits) - 1)
                if displacement & (1 << (bits - 1)):
                    displacement -= 1 << bits
                return pc + displacement * 4
            # Both ordinary delivery rounds compare the exact pre-signal SP.
            main_words = struct.unpack("<" + "I" * (start["size"] // 4),
                                       raw[offset:offset + start["size"]])
            # Exact compiled action stores bind the absence of SA_RESTORER;
            # the historical helper remains an unused negative-control target.
            regular_action = (0xd2800089, 0xf2a20009, 0xf9000409, 0xf900081f)
            alternate_action = (0xd2800089, 0xf2a30009, 0xf9000429)
            require(sum(main_words[i:i+4] == regular_action for i in range(len(main_words)-3)) == 1
                    and sum(main_words[i:i+3] == alternate_action for i in range(len(main_words)-2)) == 1,
                    "thread signal action must omit SA_RESTORER and preserve restart/stack flags")
            saved_sp = sum(main_words[i:i + 2] == (0x910003e9, 0xf9001b69)
                           for i in range(len(main_words) - 1))
            checked_sp = 0
            for i in range(len(main_words) - 3):
                if main_words[i:i + 3] == (0x910003e9, 0xf9401b6a, 0xeb0a013f):
                    word = main_words[i + 3]
                    require(word & 0xff00001f == 0x54000001 and
                            branch_target(word, start["va"] + (i + 3) * 4, 19, 5) == failure["va"],
                            "signal SP assertion must branch to the real failure target")
                    checked_sp += 1
            require((saved_sp, checked_sp) == (2, 2), "both signal rounds must save and compare exact SP")
            helpers = {}
            for name, expected in (("handler", (132, 135)), ("restorer", (139,))):
                item = symbol(raw, name, [load])
                require(item["size"] > 0 and item["size"] % 4 == 0
                        and item["va"] >= start["va"] + start["size"]
                        and item["va"] + item["size"] <= load["va"] + load["size"],
                        "signal helper exceeds the bound executable bytes")
                helper_offset = load["offset"] + item["va"] - load["va"]
                code = raw[helper_offset:helper_offset + item["size"]]
                words = struct.unpack("<" + "I" * (len(code) // 4), code)
                if name == "handler":
                    require(len(words) == len(THREAD_HANDLER_WORDS), "signal handler graph extent differs")
                    normalized = list(words)
                    for at, register, target in ((3, 21, "signal_state"), (6, 10, "thread_stack"),
                                                 (10, 10, "thread_stack_top"), (32, 10, "thread_stack")):
                        adrp, add = words[at:at + 2]
                        require(adrp & 0x9f00001f == 0x90000000 | register
                                and add & 0xffc003ff == 0x91000000 | register << 5 | register,
                                "signal handler address construction differs")
                        delta = ((adrp >> 5) & 0x7ffff) << 2 | (adrp >> 29) & 3
                        if delta & (1 << 20): delta -= 1 << 21
                        address = ((item["va"] + at * 4) & ~4095) + delta * 4096 + ((add >> 10) & 4095)
                        require(address == symbol(raw, target, parsed["segments"])["va"],
                                "signal helper address targets a different object")
                        normalized[at:at + 2] = [0, 0]
                    for at in (2, 19, 26, 30, 35, 38, 47, 53):
                        word = words[at]
                        require(word & 0xff00001f == 0x54000001 and
                                branch_target(word, item["va"] + at * 4, 19, 5) == failure["va"],
                                "signal handler assertion lost its real failure edge")
                        normalized[at] = 0x54000001
                    require(tuple(normalized) == THREAD_HANDLER_WORDS,
                            "signal handler reachable assertion/clobber graph differs")
                else:
                    require(words[:2] == (0xd2801168, 0xd4000001) and len(words) == 3
                            and words[2] & 0xfc000000 == 0x14000000
                            and branch_target(words[2], item["va"] + 8, 26, 0) == failure["va"],
                            "signal restorer must call nr139 or reach the real failure block")
                calls = []
                for index, word in enumerate(words):
                    if word == 0xd4000001:
                        require(index > 0 and words[index - 1] & 0xffe0001f == 0xd2800008,
                                "signal helper SVC must follow MOVZ x8")
                        calls.append((words[index - 1] >> 5) & 0xffff)
                require(tuple(calls) == expected, "signal helper syscall sequence differs")
                require(words[-1] == (0xd65f03c0 if name == "handler" else 0x14000001),
                        "signal helper return/failure edge differs")
                helpers[name] = {"svc_numbers": calls, "code_sha256": sha256(code).hexdigest(),
                    "terminal_instruction": "RET_TO_RESTORER" if name == "handler" else "BRANCH_TO_FAILURE",
                    "graph": "EXACT_FINITE_INSTRUCTIONS_AND_RESOLVED_TARGETS"}
            result["signal_helpers"] = helpers
        result["file_bytes"] = len(raw)
        return result

    def compile(self, clang, linker, output):
        if self.case in PROVIDER_CASES:
            self.preparation_arguments()
            parsed, commands, contract = provider_input.compile_provider(
                clang, linker, output, sdk_root=self.target_sdk, cxx_sources=self.cxx_sources,
                execution_model=self.profile["execution_model"])
            raw = output.read_bytes()
            require(contract == provider_input.contract(raw, parsed, execution_model=self.profile["execution_model"]),
                    "provider compiler receipt differs from the current ELF/source/lock closure")
            return parsed, commands, self.contract(raw, parsed)
        with tempfile.TemporaryDirectory(prefix="cyx-owner-elf-") as directory:
            temporary = Path(directory)
            obj, script = temporary / "owner.o", temporary / "owner.ld"
            script.write_text(process_fixture.native_fixture.LINKER if self.case in JIT_CASES
                              else RUNTIME_LINKER, encoding="ascii")
            defines = []
            if self.case in DERIVATION_CASES:
                defines = [f"-DVFORK={int(self.case != 'runtime-linux-fork')}",
                           f"-DEXEC={int(self.case == 'runtime-vfork-exec')}"]
            commands = [
                [str(clang), "--target=aarch64-none-elf", *defines, "-c", str(self.source), "-o", str(obj)],
                [str(linker), "-flavor", "gnu", "-m", "aarch64elf", "-pie", "-z",
                 "max-page-size=4096", "-T", str(script), str(obj), "-o", str(output)],
            ]
            for command in commands:
                subprocess.run(command, check=True, capture_output=True, text=True, timeout=60)
        raw = output.read_bytes()
        parsed = decode(raw)
        return parsed, commands, self.contract(raw, parsed)

    def task_grant(self):
        require(self.case in TASK_VM_PAGES, "native case has no declared task-service supply")
        grant = bytearray(process_fixture.native_fixture.TASK_GRANT)
        struct.pack_into("<I", grant, 28, TASK_VM_PAGES[self.case])
        return bytes(grant)

    def prepare_catalog(self, catalog):
        return runtime_input.prepare(catalog, **self.profile)

    def validate_inputs(self, catalog, prepared, kernel):
        require(prepared.get("feature") == self.feature
                and prepared.get("production_authority") is False
                and prepared.get("guest_execution") is False,
                "prepared native trial has the wrong feature or authority")
        expected_sources = {str(path.relative_to(ROOT)) for path in (
            ROOT / "tools/v0303_linux_process_fixture.py", self.source,
            ROOT / "crates/kernel-core/src/security/startup_catalog_v0199/profile.rs",
            ROOT / "crates/kernel-core/src/security/network/tls_deadline.rs",
            ROOT / "tools/v020_task_vm_fixture.py", ROOT / "tools/fixtures/v020-task-vm.S",
            *self.extra_sources)}
        require(set(prepared["source_sha256"]) == expected_sources,
                "native preparation source manifest changed")
        for name in expected_sources:
            require(prepared["source_sha256"][name] == build_ci.digest(ROOT / name),
                    "native preparation source changed: " + name)
        expected_outputs = {"catalog/" + path.name for path in catalog.iterdir()
                            if path.is_file() and path.name != "lifecycle-packages.sig"}
        require(set(prepared["outputs"]) == expected_outputs,
                "native prepared catalog file set changed")
        for name in expected_outputs:
            require(prepared["outputs"][name] == process_fixture.identity(catalog / name[8:]),
                    "native prepared catalog bytes changed: " + name)
        require((catalog / "offline-ed25519-pubkey.bin").read_bytes() == runtime_input.PUBLIC_KEY,
                "native trial trust anchor is not the PUBLIC test key")
        config = (catalog / "offline-config.bin").read_bytes()
        elf = (catalog / "linux-process.elf").read_bytes()
        manifest = (catalog / "native-owner-runtime.bin").read_bytes()
        signature = (catalog / "native-owner-runtime.sig").read_bytes()
        config_digest, elf_digest = sha256(config).digest(), sha256(elf).digest()
        verify_signature(runtime_input.PUBLIC_KEY, runtime_input.LABEL + config[:-64], config[-64:])
        verify_signature(runtime_input.PUBLIC_KEY, runtime_input.LINUX_LABEL + config_digest + elf_digest,
                         (catalog / "linux-process.sig").read_bytes())
        grant = (catalog / "business-task-services.bin").read_bytes()
        grant_signature = (catalog / "business-task-services.sig").read_bytes()
        require(grant == self.task_grant(),
                "signed task-service grant is not this case's exact finite supply")
        grant_binding = config_digest + elf_digest
        verify_signature(runtime_input.PUBLIC_KEY,
                         process_fixture.TASK_SERVICES_LABEL + grant_binding + grant,
                         grant_signature)
        require(prepared.get("task_service_supply") == process_fixture.task_service_supply(
                    self.case, grant, grant_binding, grant_signature),
                "task-service supply receipt differs from the signed grant")
        require(grant in kernel and grant_signature in kernel,
                "kernel does not embed the exact task-service grant and signature")
        require(manifest == runtime_input.encode_manifest(elf_digest, **self.profile),
                "signed runtime manifest is not this case's exact finite profile")
        domain = (runtime_input.LINUX_DERIVATION_LABEL if self.case in DERIVATION_CASES
                  else runtime_input.SIGNATURE_LABEL)
        message = domain + config_digest + elf_digest + sha256(manifest).digest()
        verify_signature(runtime_input.PUBLIC_KEY, message, signature)
        require(manifest in kernel and signature in kernel,
                "kernel does not embed the exact runtime manifest and signature")
        expected = {
            "schema_version": 1, "kind": "ISOLATED_NATIVE_OWNER_RUNTIME_INPUT", "feature": FEATURE,
            "execution_model": {1: "STATIC_SELF_CONTAINED", 2: "STATIC_TLS_RELATIVE", 3: "DYNAMIC_RELATIVE"}[self.profile.get("execution_model", 1)],
            "guest_execution": False,
            "production_authority": False, "test_signing_key": "PUBLIC_RFC8032_SECTION_7_1_TEST_VECTOR_1",
            "policy_sha256": config_digest.hex(), "elf_sha256": elf_digest.hex(),
            "manifest_sha256": sha256(manifest).hexdigest(), "manifest_bytes": 128,
            "signature_sha256": sha256(signature).hexdigest(),
            "signed_message_sha256": sha256(message).hexdigest(),
            "generation": self.profile["generation"],
            "initial_role": runtime_input.ROLES[self.profile["role"]],
            "allowed_child_roles": self.profile["allowed_child_roles"],
            "template_generation": self.profile["template_generation"],
            "limits": {"processes": self.profile["max_processes"],
                       "threads_per_process": self.profile["max_threads_per_process"],
                       "fds": self.profile["max_fds"], "ipc_endpoints": self.profile["max_ipc"],
                       "contexts": self.profile["max_contexts"]},
            "closure": [{"path": "linux-process.elf", "sha256": elf_digest.hex(), "bytes": len(elf),
                         "interpreter": None, "dynamic_dependencies": []}],
        }
        if self.case in DERIVATION_CASES:
            expected["linux_derivations"] = self.profile["linux_derivations"]
        require(prepared.get("native_inputs") == expected, "native manifest receipt differs from actual bytes")

    def verify_report(self, raw):
        require(len(raw) == process_fixture.REPORT_BYTES, "incomplete protected Linux process report")
        row = dict(zip(process_fixture.REPORT_FIELDS, struct.unpack("<12Q", raw), strict=True))
        require(row["magic"] == process_fixture.REPORT_MAGIC and row["version"] == 1,
                "unrecognized native trial process report")
        require(row["state"] == 4 and row["task_id"] != 0 and row["generation"] != 0,
                "native process has not completed physical retirement with a protected identity")
        require(row["exit_code"] == 0, "native EL0 assertion or conservative close: " + str(row["exit_code"]))
        require(row["syscalls"] == self.base_syscalls and row["request_id"] == self.base_request
                and (row["faults"] >= self.minimum_faults if self.minimum_faults else row["faults"] == 0),
                "native process progress differs from its fixed program")
        require(row["vm_live_pages"] == row["reservations"] == 0,
                "native process retains VM obligations after exit")
        return {"status": "PASS", **row}

    def verify_extra(self, captures, protected):
        require(protected.get("status") == "PASS" and protected.get("state") == 4,
                "native owner reports require the retired process snapshot")
        require(set(captures) - self.optional_observation_reports
                == set(self.extra_reports) - self.optional_observation_reports,
                "native owner report set changed")
        result = {}
        if self.case not in JIT_CASES:
            result.update(self.verify_runtime(captures["runtime"]))
            if self.case == "runtime-continuation":
                result.update(self.verify_continuation(captures["continuation"]))
        if self.case in (*JIT_CASES, *PROVIDER_CASES, "runtime-parallel"):
            result.update(self.verify_jit(captures["jit"]))
        if self.case in ("runtime-parallel", "runtime-fork-vm"):
            result.update(self.verify_parallel(captures["parallel"]))
        return result

    def verify_parallel(self, raw):
        require(len(raw) == 96, "incomplete native parallel report")
        row = dict(zip(PARALLEL_FIELDS, struct.unpack("<12Q", raw), strict=True))
        expected = {"magic": PARALLEL_MAGIC, "version": 1, "entered_cpu_mask": 12,
                    "returned_cpu_mask": 12,
                    "outstanding_after_retirement": 0,
                    **{f"reserved_{index}": 0 for index in range(4)}}
        require(all(row[name] == value for name, value in expected.items())
                and 1 <= row["max_contexts"] <= 2,
                "native CPU2/CPU3 entries or return custody differ from the signed case")
        if self.case == "runtime-parallel":
            require(row["max_contexts"] == 2 and row["overlaps"] > 0,
                    "native contexts did not execute concurrently on the actual CPU2/CPU3 roots")
        return {"parallel": {"status": "PASS", **row}}

    def verify_jit(self, raw):
        require(len(raw) == 128, "incomplete native JIT report")
        row = dict(zip(JIT_FIELDS, struct.unpack("<16Q", raw), strict=True))
        expected = {"magic": JIT_MAGIC, "version": 1, "begin_completed": 2,
                    "end_completed": 2, "registered": 1, "retire_complete": 0,
                    "cache_clean_pages": 2, "pte_breaks": 3, "content_generation": 2,
                    "pending_request": 0, "last_completed_request": 9,
                    "retained_retire_request": 0, "live_explicit_refs": 0, "vm_physically_retired": 1}
        if self.case in PROVIDER_CASES:
            expected["last_completed_request"] = 10
        if self.case == "jit-tombstone":
            expected.update(registered=10, retire_complete=1, cache_clean_pages=11, pte_breaks=21,
                            last_completed_request=17)
        require(all(row[name] == value for name, value in expected.items()),
                "native JIT publication/retirement counters differ from the signed case")
        require(0 < row["execution_seen_mask"] < 16
                and row["last_publication_ack_mask"] == row["execution_seen_mask"],
                "native JIT publication did not acknowledge its actual execution CPU set")
        if self.case == "runtime-parallel":
            require(row["execution_seen_mask"] == row["last_publication_ack_mask"] == 12,
                    "parallel JIT requires both actual execution CPUs to acknowledge publication")
        return {"jit": {"status": "PASS", **row}}

    def observations(self, captures):
        try:
            admission = decode_admission_diagnostic(captures.get("runtime-admission-diagnostic", b""))
        except ValueError as error:
            admission = {"authoritative": False, "decode_error": str(error)}
        result = {"runtime_admission_last_error": admission}
        try:
            wait = decode_wait_diagnostic(captures.get("runtime-wait-diagnostic", b""))
        except ValueError as error:
            wait = {"authoritative": False, "decode_error": str(error)}
        result["runtime_wait"] = wait
        for name, decoder in (("application-observation", native_application_observation.decode_application),
                              ("application-cpu-observation", native_application_observation.decode_cpu)):
            try:
                sample = decoder(captures.get(name, b""))
            except ValueError as error:
                result[name] = {"authoritative": False, "decode_error": str(error)}
            else:
                result[name] = {"authoritative": False, "observation": sample}
        if "child-failure-diagnostic" in self.extra_reports:
            try:
                child_failure = decode_child_failure_diagnostic(captures.get("child-failure-diagnostic", b""))
            except ValueError as error:
                child_failure = {"authoritative": False, "decode_error": str(error)}
            result["child_failure"] = child_failure
        if "parallel-settlement-diagnostic" in self.extra_reports:
            try:
                settlement = decode_parallel_settlement_diagnostic(
                    captures.get("parallel-settlement-diagnostic", b""))
            except ValueError as error:
                settlement = {"authoritative": False, "decode_error": str(error)}
            result["parallel_settlement_failure"] = settlement
        if "fork-retirement-observation" in self.extra_reports:
            try:
                fork_retirement = decode_fork_retirement_observation(
                    captures.get("fork-retirement-observation", b""))
            except ValueError as error:
                fork_retirement = {"authoritative": False, "formal_verdict": False,
                                   "recorded": None, "current_custody": "UNKNOWN",
                                   "completion": "UNKNOWN", "decode_error": str(error)}
            result["fork_retirement_first_trigger"] = fork_retirement
        if self.case in ("runtime-parallel", "runtime-fork-vm"):
            # A nonzero protected exit precedes verify_extra(). Retain the
            # counters already captured by QMP even on that rejection path.
            # Fork-VM uses this same report: its counters are not a VM cursor.
            try:
                raw = captures.get("parallel", b"")
                progress = decode_parallel_progress(raw)
                if self.case == "runtime-fork-vm":
                    require(not any(struct.unpack("<12Q", raw)[8:]),
                            "unexpected reserved native parallel fields")
            except ValueError as error:
                progress = {"authoritative": False, "decode_error": str(error)}
            if self.case == "runtime-fork-vm":
                # Add only an observation; the required parallel report and
                # verify_parallel() acceptance checks remain unchanged.
                recorded = progress.get("recorded", False)
                progress.update(recorded=recorded, atomic_snapshot=False,
                                capture_status="OBSERVED" if recorded else "UNBOUND",
                                scope="STOPPED_GROUP_COUNTERS_NOT_VM_CURSOR",
                                vm_cursor_proof=False, retirement_proof=False,
                                causal_phase_proof=False)
            result["parallel_progress"] = progress
        if self.case in (*JIT_CASES, *PROVIDER_CASES, "runtime-parallel"):
            try:
                observation = decode_jit_diagnostic(captures.get("jit-diagnostic", b""))
            except ValueError as error:
                # Preserve diagnostic failures without letting observation
                # bytes override either the protected success or failure oracle.
                observation = {"authoritative": False, "decode_error": str(error)}
            result["jit_last_error"] = observation
        return result

    def read_extra_captures(self, directory):
        captures = {}
        for name in self.extra_reports:
            try:
                captures[name] = (directory / ("native-" + name + ".bin")).read_bytes()
            except OSError:
                if name not in self.optional_observation_reports:
                    raise
                # A missing observation must neither reject valid native
                # reports nor turn an invalid protected report into a pass.
        return captures

    def verify_runtime(self, raw):
        require(len(raw) == 128, "incomplete native runtime report")
        row = dict(zip(RUNTIME_FIELDS, struct.unpack("<16Q", raw), strict=True))
        threaded = self.case in ("runtime-thread", "runtime-parallel")
        expected = {"magic": RUNTIME_MAGIC, "version": 1, "state": 4,
                    "launches": int(not threaded), "clones": int(threaded), "execs": int(self.case == "runtime-thread"),
                    "bytes_read": int(not threaded), "bytes_written": int(not threaded),
                    "retired_children": 1, "live_ofd_refs": 0, "pending_waits": 0,
                    "clear_tid_stores": int(threaded), "identity_rejects": 0}
        if self.case == "runtime-vfork-exec":
            expected.update(execs=1)
        elif self.case == "runtime-continuation":
            expected.update(launches=0, clones=2, execs=0, bytes_read=1, bytes_written=1,
                            retired_children=2, clear_tid_stores=2)
        elif self.case in PROVIDER_CASES:
            expected.update(launches=0, clones=1, execs=1, bytes_read=0, bytes_written=0,
                            retired_children=1, clear_tid_stores=1)
        require(all(row[name] == value for name, value in expected.items()),
                "native runtime lifecycle/FD counters differ from the signed case")
        require(row["child_entries"] >= (2 if self.case in PROVIDER_CASES else 1),
                "native child never completed its actual EL0 entry graph")
        if self.case in (*PROVIDER_CASES, "runtime-parallel"):
            require((row["futex_waits"], row["futex_woken"]) in ((0, 0), (1, 1)),
                    "provider clear-child-tid wait differs from its bounded scheduling branches")
        elif self.case != "runtime-continuation":
            require((row["futex_waits"] >= 1 and row["futex_woken"] >= 1) if threaded else
                    (row["futex_waits"] == row["futex_woken"] == 0),
                    "native futex completion differs from the signed case")
        return {"runtime": {"status": "PASS", **row}}

    def verify_continuation(self, raw):
        require(len(raw) == 64, "incomplete native runtime continuation report")
        row = dict(zip(CONTINUATION_FIELDS, struct.unpack("<8Q", raw), strict=True))
        expected = {"magic": CONTINUATION_MAGIC, "version": 1, "pipe_cancellations": 0,
                    "thread_slot_reuses": 1, "live_pipe_operations": 0,
                    "completed_pipe_operations": 3}
        require(all(row[name] == value for name, value in expected.items()),
                "native continuation retirement counters differ from the signed case")
        require(row["pipe_wait_enqueues"] >= 1 and row["pipe_resume_turns"] >= 1,
                "native FD-number reuse did not exercise an actual blocked OFD continuation")
        return {"continuation": {"status": "PASS", **row}}


def workload_for(case, **options):
    if case == "runtime-arena":
        from native_owner_arena_fixture import ArenaWorkload
        return ArenaWorkload(**options)
    if case == "runtime-epoll":
        from native_owner_epoll_fixture import EpollWorkload
        return EpollWorkload(**options)
    return NativeWorkload(case, **options)


def source_inputs():
    result = build_ci.source_inputs()
    for name in build_ci.git("ls-files", "-z", "tests/host", ".github/workflows/native-owner-executors.yml").split("\0"):
        if name:
            result[name] = build_ci.digest(ROOT / name)
    return dict(sorted(result.items()))


def checked_build(messages, target_dir, *, signed):
    result = build_ci.checked_build(messages, target_dir, signed=signed)
    require(FEATURE in result["features"], "kernel lacks the actual native owner feature")
    return result


def check_run(result, protected, native, *, workload, kernel_sha, qemu_sha, judge_sha, prepared):
    require(result.get("kind") == workload.run_kind and result.get("status") == "PASS"
            and result.get("guest_execution") is True and result.get("qemu_started") is True
            and result.get("production_acceptance") is False and result.get("control_plane") == "off"
            and result.get("feature") == workload.feature and result.get("qemu_exit") == 0,
            "native owner guest did not complete its bounded trial")
    require(result.get("kernel", {}).get("sha256") == kernel_sha
            and result.get("qemu", {}).get("sha256") == qemu_sha
            and result.get("judge_sha256") == judge_sha,
            "native owner evidence belongs to another kernel, emulator or judge")
    require(result.get("report") == protected and protected.get("status") == "PASS"
            and result.get("native_reports") == native,
            "native owner raw reports differ from the run verdict")
    require(result.get("linux_package") == prepared["outputs"]["catalog/linux-process.elf"]
            and result.get("offline_config") == prepared["outputs"]["catalog/offline-config.bin"]
            and result.get("native_inputs") == prepared["native_inputs"]
            and result.get("task_service_supply") == prepared["task_service_supply"]
            and result.get("workload_contract") == prepared["workload_contract"],
            "native owner run inputs or workload differ from preparation")
    transport = result.get("transport", {})
    require(all(transport.get(name) == 0 for name in ("lost", "corrupt", "pending_bytes")),
            "native owner UART evidence is incomplete")
    require(not result.get("terminal_failure"), "native owner terminal failure cannot pass")


def run(args):
    workload = workload_for(args.case, target_sdk=args.target_sdk, cxx_sources=args.cxx_sources)
    output, target = args.output.resolve(), args.target_dir.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = {"schema_version": 1, "status": "FAIL", "proof_class": "RUNTIME_QEMU",
              "case": args.case, "feature": workload.feature, "guest_execution": False,
              "production_acceptance": False, "browser_execution": "NOT_RUN",
              "native_ready": False, "formal_gate_status_changed": False, "commands": []}

    def invoke(label, command, env, timeout=1200):
        row = {"label": label, "argv": [str(value) for value in command],
               "timeout_seconds": timeout, "status": "STARTED"}
        report["commands"].append(row)
        build_ci.write_json(output / "summary.json", report)
        with (output / (label + ".jsonl")).open("wb") as stdout, \
                (output / (label + ".log")).open("wb") as stderr:
            try:
                done = subprocess.run(row["argv"], cwd=ROOT, env=env,
                                      stdout=stdout, stderr=stderr, timeout=timeout)
                row.update(status="COMPLETED", returncode=done.returncode)
                require(done.returncode == 0, label + " failed; see retained command logs")
            except subprocess.TimeoutExpired:
                row["status"] = "TIMEOUT"
                raise
        build_ci.write_json(output / "summary.json", report)

    try:
        require(not target.exists(), "native target directory must be new")
        require(build_ci.git("rev-parse", "HEAD") == args.expected_commit,
                "checkout does not match the requested native CI commit")
        require(not build_ci.git("status", "--porcelain", "--untracked-files=no"),
                "tracked source changes predate native CI capture")
        before = source_inputs()
        require(all(str(path.relative_to(ROOT)) in before for path in (
            workload.source, *workload.extra_sources)), "native case sources must be tracked")
        build_ci.write_json(output / "source-inputs.json", before)
        report.update(source_commit=args.expected_commit, source_tree=build_ci.git("rev-parse", "HEAD^{tree}"),
                      source_manifest_sha256=build_ci.digest(output / "source-inputs.json"))
        env = os.environ.copy()
        for name in list(env):
            if name.startswith(("CYXIA_", "CARGO_PROFILE_")) or name in (
                    "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
                env.pop(name)
        fixture = output / "fixture"
        env.update(RUSTC=str(args.rustc.resolve()), CYXIA_CC=str(args.clang.resolve()),
                   CYXIA_CONTROL_PLANE="off", CYXIA_STARTUP_CATALOG_DIR=str(fixture / "catalog"),
                   CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL="0",
                   CYXIA_PINNED_QEMU_FIRMWARE=str(args.qemu_source.resolve() / "pc-bios"))
        tools = {}
        for name, path, flag in (("rustc", args.rustc, "-vV"), ("cargo", args.cargo, "--version"),
                                 ("clang", args.clang, "--version"), ("qemu", args.qemu, "--version")):
            version = subprocess.check_output([str(path.resolve()), flag], text=True, timeout=15, env=env)
            tools[name] = {"path": str(path.resolve()), "sha256": build_ci.digest(path), "version": version}
        require(tools["rustc"]["version"].startswith("rustc 1.95.0 ")
                and tools["cargo"]["version"].startswith("cargo 1.95.0 "), "Rust toolchain is not pinned")
        require(tools["qemu"]["version"].splitlines()[0] ==
                "QEMU emulator version 10.2.2 (v10.2.2-dirty)", "native QEMU version differs")
        report["tools"] = tools
        report["qemu_source"] = build_ci.qemu_identity(args.qemu_source.resolve(), args.qemu.resolve())
        build_ci.write_json(output / "qemu-source.json", report["qemu_source"])
        (output / "qemu-applied.patch").write_text(build_ci.git("diff", "--binary", "HEAD", cwd=args.qemu_source) + "\n")
        invoke("prepare", [sys.executable, "-B", DRIVER, "prepare", "--case", args.case,
                           "--output", fixture, "--clang", args.clang.resolve(),
                           "--rustc", args.rustc.resolve(), *workload.preparation_arguments()], env)
        prepared = json.loads((fixture / "prepare.json").read_text())
        require(prepared.get("kind") == workload.input_kind and prepared.get("feature") == workload.feature
                and prepared.get("production_authority") is False
                and prepared.get("test_signing_key") == "PUBLIC_RFC8032_SECTION_7_1_TEST_VECTOR_1"
                and prepared.get("lifecycle_signature") == "NOT_CREATED",
                "expected the separate PUBLIC native owner input before lifecycle signing")
        build = [args.cargo.resolve(), "build", "--locked", "--offline", "--release", "-p", "cyxia-kernel",
                 "--target", TARGET, "--features", workload.feature, "--message-format=json-render-diagnostics"]
        invoke("unsigned-build", build, env)
        unsigned = checked_build(output / "unsigned-build.jsonl", target, signed=False)
        (output / "lifecycle-message.bin").write_bytes(Path(unsigned["message"]).read_bytes())
        invoke("sign-lifecycle", [sys.executable, "-B", build_ci.FIXTURE, "sign-lifecycle",
                                  "--fixture", fixture, "--message", unsigned["message"]], env, timeout=60)
        invoke("signed-build", build, env)
        signed = checked_build(output / "signed-build.jsonl", target, signed=True)
        require(workload.feature in signed["features"], "kernel lacks the case's requested feature")
        kernel = Path(signed["executable"])
        kernel_bytes = kernel.read_bytes()
        build_ci.check_rebuild(unsigned, signed,
                               (fixture / "catalog/lifecycle-packages.sig").read_bytes(), kernel_bytes)
        workload.validate_inputs(fixture / "catalog", prepared, kernel_bytes)
        report["task_service_supply"] = prepared["task_service_supply"]
        report["builds"] = {"unsigned": unsigned, "signed": signed}
        shutil.copy2(kernel, output / "kernel.elf")
        require(source_inputs() == before, "native source inputs changed during the signed builds")
        invoke("guest", [sys.executable, "-B", DRIVER, "guest", "--case", args.case,
                         "--qemu", args.qemu.resolve(), "--kernel", output / "kernel.elf",
                         "--fixture", fixture, "--output", output / "guest", "--timeout", "60",
                         *(["--host-qmp-timing"] if getattr(args, "host_qmp_timing", False) else [])],
               env, timeout=120)
        invoke("recheck-report", [sys.executable, "-B", DRIVER, "verify-report", "--case", args.case,
                                  "--capture", output / "guest"], env, timeout=30)
        result = json.loads((output / "guest/run.json").read_text())
        verified = json.loads((output / "recheck-report.jsonl").read_text())
        check_run(result, verified["report"], verified["native_reports"], workload=workload,
                  kernel_sha=signed["elf_sha256"], qemu_sha=tools["qemu"]["sha256"],
                  judge_sha=before[str(DRIVER.relative_to(ROOT))], prepared=prepared)
        require(source_inputs() == before and build_ci.digest(args.qemu) == tools["qemu"]["sha256"],
                "native source or emulator changed during execution")
        report.update(status="PASS", guest_execution=True, protected_report=verified["report"],
                      native_reports=verified["native_reports"], native_inputs=prepared["native_inputs"],
                      run_sha256=build_ci.digest(output / "guest/run.json"), inputs_unchanged=True)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        report["error"] = str(error)
    finally:
        # Failure after launch is still an executed trial, never NOT_RUN.
        receipt = output / "guest/run.json"
        if receipt.exists():
            try:
                captured = json.loads(receipt.read_text())
                require(isinstance(captured, dict), "native guest receipt must be an object")
                report["guest_execution"] = captured.get("guest_execution") is True
                report["guest_result_status"] = captured.get("status", "INVALID")
                report["run_sha256"] = build_ci.digest(receipt)
                for observation in ("native_observations", "native_observation_capture_errors",
                                    "terminal_failure", "terminal_report_locations",
                                    "terminal_observations", "terminal_observation_capture_errors",
                                    "terminal_raw_evidence", "terminal_failure_snapshot_error",
                                    "terminal_stack_bounds", "terminal_stack_samples",
                                    "terminal_stack_capture_errors"):
                    if observation in captured:
                        report[observation] = captured[observation]
                if args.case == "runtime-arena":
                    from native_owner_arena_fixture import bind_progress_to_signed_build
                    try:
                        report["arena_constructor_build_observation"] = bind_progress_to_signed_build(
                            (output / "guest/native-arena-progress-diagnostic.bin").read_bytes(),
                            (output / "kernel.elf").read_bytes(),
                            (output / "source-inputs.json").read_bytes(),
                            (output / "fixture/catalog/lifecycle-packages.sig").read_bytes(),
                            report, captured)
                    except OSError:
                        report["arena_constructor_build_observation"] = {
                            "authoritative": False, "causal_phase_proof": False,
                            "capture_status": "UNBOUND", "returned_errno": "UNKNOWN"}
                if "error" in captured:
                    report["guest_error"] = captured["error"]
                if args.case == "runtime-parallel" and report["status"] == "FAIL":
                    # The 72-byte process diagnostic covers the last observed
                    # parent turn. Child debits have their own first-failure
                    # record and the two observations may be seconds apart.
                    parent = captured.get("diagnostic")
                    if isinstance(parent, dict):
                        report["last_parent_dispatch"] = {
                            "authoritative": False, "recorded": parent.get("settled") in (1, 2),
                            "raw_fields": {name: parent[name] for name in (
                                "reserved_ns", "actual_ns", "finished_ns", "settled", "continued")
                                if name in parent},
                        }
            except (OSError, ValueError, TypeError):
                report.update(status="FAIL", error="invalid native guest receipt")
        build_ci.write_json(output / "summary.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    native = commands.add_parser("run")
    prepare = commands.add_parser("prepare")
    guest = commands.add_parser("guest")
    verify = commands.add_parser("verify-report")
    for subparser in (native, prepare, guest, verify):
        subparser.add_argument("--case", choices=CASES, required=True)
    for name in ("output", "target-dir", "rustc", "cargo", "clang", "qemu", "qemu-source"):
        native.add_argument("--" + name, type=Path, required=True)
    native.add_argument("--expected-commit", required=True)
    for name in ("output", "clang", "rustc"):
        prepare.add_argument("--" + name, type=Path, required=True)
    for subparser in (native, prepare):
        subparser.add_argument("--target-sdk", type=Path)
        subparser.add_argument("--cxx-sources", type=Path)
    for name in ("qemu", "kernel", "fixture", "output"):
        guest.add_argument("--" + name, type=Path, required=True)
    guest.add_argument("--timeout", type=int, default=60)
    for subparser in (native, guest):
        subparser.add_argument("--host-qmp-timing", action="store_true",
                              help="record optional bounded host QMP timing diagnostics")
    verify.add_argument("--capture", type=Path, required=True)
    args = parser.parse_args()
    workload = workload_for(args.case, target_sdk=getattr(args, "target_sdk", None),
                              cxx_sources=getattr(args, "cxx_sources", None))
    try:
        if args.command == "run":
            result = run(args)
        elif args.command == "prepare":
            result = process_fixture.prepare(args.output, args.clang, args.rustc, workload=workload)
        elif args.command == "guest":
            result = process_fixture.run(args.qemu, args.kernel, args.fixture, args.output,
                                         args.timeout, workload=workload,
                                         host_qmp_timing=args.host_qmp_timing)
        else:
            report = workload.verify_report((args.capture / "report.bin").read_bytes())
            extra = workload.read_extra_captures(args.capture)
            result = {"status": "PASS", "report": report,
                      "native_reports": workload.verify_extra(extra, report),
                      "native_observations": workload.observations(extra)}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + "\n")
    print(json.dumps(result, indent=2))
    return 1 if result.get("status") == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
