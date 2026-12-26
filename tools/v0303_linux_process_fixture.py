#!/usr/bin/env python3
"""Prepare and verify an isolated, signed native Linux-process trial.

Only the repository's public RFC 8032 test key is used. This tool creates a
separate disposable catalog and genesis volume; it does not repurpose the
compile-only Chromium fixture or authorize a production deployment. Native
execution is recorded only by ``run``, using a real kernel ELF and QEMU.
"""

import argparse
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time

from elf64 import decode, require, symbol
from scratch_first_error_observation import capture_scratch_first_error
from settlement_wait_attribution import capture_wait_attribution
import legacy_retirement_state_observation
from package_v020_file_volume import prepare as prepare_volume
from test_v020_signed_scratch_vector import LABEL, sign_scratch_fixture, unsigned_bytes
from verify_ed25519 import signature as verify_signature
import v020_g1_genesis as genesis
import v020_task_vm_fixture as native_fixture


ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-unknown-none-softfloat"
FEATURE = "v0303-linux-process-trial"
PUBLIC_KEY = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
UUID = bytes.fromhex("d15669e6dc8c470a9c047b10ebcbd37e")
LINUX_LABEL = b"CYX/STARTUP-LINUX-PROCESS-TRIAL/v1"
TASK_SERVICES_LABEL = b"CYX/STARTUP-BUSINESS-TASK-SERVICES/v1"
REPORT_MAGIC = 0x4359584C50524331
REPORT_SYMBOL = "V0303_LINUX_PROCESS_REPORT"
REPORT_FIELDS = ("magic", "version", "state", "task_id", "generation", "syscalls",
                 "faults", "pending_resumes", "exit_code", "vm_live_pages",
                 "reservations", "request_id")
REPORT_BYTES = 8 * len(REPORT_FIELDS)
UNMAP_DIAGNOSTIC_SYMBOL = "V0303_LINUX_UNMAP_DIAGNOSTIC"
UNMAP_DIAGNOSTIC_MAGIC = 0x435958554E4D5031
UNMAP_DIAGNOSTIC_FIELDS = (
    "magic", "version", "request_id", "fence", "owner_id", "owner_generation",
    "frame_owner_slot", "frame_owner_generation", "root_pa", "asid", "asid_generation",
    "executing_cpu", "executing_cpu_generation", "context_matches_owner", "seen_mask",
    "pending_mask_before", "target_generation_0", "target_generation_1",
    "target_generation_2", "target_generation_3", "first_page", "end_page",
    "data_retired_at_entry", "observed_turns", "last_phase", "completed_data_pages",
    "pending_mask_after", "data_retired_at_exit", "start_cpu_ticks", "ack_ns",
    "verify_ns", "data_ns", "prune_ns", "backing_ns", "finalize_ns", "exit_ns",
    "return_state", "counter_regressed", "selected_turn", "remaining_pages",
)
UNMAP_DIAGNOSTIC_BYTES = 8 * len(UNMAP_DIAGNOSTIC_FIELDS)
UNMAP_DIAGNOSTIC_SELECTION = "FIRST_LINUX_MUNMAP_MAX_CPU_RETURNED_TURN"
# Existing vectors.S scratch records and panic_stop.rs StopRecord; these are
# observations only, never a second workload or terminal-ACK success oracle.
TERMINAL_CPUS = 4
# StopRecord reserves eight ABI slots, independent of this four-vCPU fixture.
TERMINAL_STOP_CPU_CAPACITY = 8
TERMINAL_PAGE_BYTES = 4096
TERMINAL_SCRATCH_OFFSET = 400
TERMINAL_FAULT_FIELDS = ("state", "kind", "sp", "elr", "esr", "far", "reason")
TERMINAL_FAULT_BYTES = 8 * len(TERMINAL_FAULT_FIELDS)
TERMINAL_STACK_BYTES = 128
TERMINAL_SOFTWARE_KIND = 16
TERMINAL_STOP_MAGIC = 0x43595853544F5001
TERMINAL_STOP_FIELDS = ("magic", "ready", "owner_token", "expected_mask", "confirmed_mask",
                        "unknown_mask", "result", "began", "ended", "frequency", "sent_targets")
TERMINAL_STOP_CPU_FIELDS = ("affinity", "target", "ack_token", "ack_affinity", "ack_ticks", "irq_token")
TERMINAL_STOP_UART_FIELDS = ("began", "ended", "sequence", "written", "status")
TERMINAL_STOP_UART_WORD = (len(TERMINAL_STOP_FIELDS)
                           + TERMINAL_STOP_CPU_CAPACITY * len(TERMINAL_STOP_CPU_FIELDS))
FAILURE_BUDGET_TRACE_SYMBOL = "V020_SIGNED_CPU_BUDGET_TRACE"
FAILURE_BUDGET_TRACE_FILE = "failure-cpu0-budget-trace.bin"
FAILURE_BUDGET_TRACE_MAX_BYTES = 1 << 20
FAILURE_WORKER_REGISTERS_MAX_BYTES = 64 * 1024

BUSINESS_RECEIPT_DETAIL_SYMBOL = "GENERAL_BUDGET_RECEIPT_DETAIL"
BUSINESS_RETIRE_REASON_SYMBOL = "V020_SIGNED_BUSINESS_RETIRE_REASON"
BUSINESS_RECEIPT_DETAIL_FILE = "failure-business-receipt-detail.bin"
BUSINESS_RETIRE_REASON_FILE = "failure-business-retire-reason.bin"
BUSINESS_RECEIPT_DETAIL_BYTES = 256
BUSINESS_RETIRE_REASON_BYTES = 32
BUSINESS_RECEIPT_FIELDS = ("wall_ns", "exit_margin_ns", "deadline_word", "cost_ns",
                           "setup_ns", "before_settle_ns", "entered_word", "failed_word")
CONSOLE_TURN_OBSERVATION_SYMBOL = "V0303_CONSOLE_TURN_OBSERVATION"
CONSOLE_TURN_OBSERVATION_FILE = "failure-console-turn-observation.bin"
BLOCK_BUDGET_OBSERVATION_SYMBOL = "V0303_SCRATCH_BLOCK_BUDGET_OBSERVATION"
BLOCK_BUDGET_OBSERVATION_FILE = "failure-block-budget-observation.bin"
BLOCK_BUDGET_OBSERVATION_MAGIC = 0x4359584242473031
BLOCK_BUDGET_OBSERVATION_FIELDS = (
    "magic", "version", "sequence_begin", "active", "frozen", "operation_kind",
    "first_sector", "part_ordinal", "outer_phase", "driver_stage", "checkpoint_ordinal",
    "poll_checkpoint_ordinal", "previous_return_wall_before", "previous_return_cpu",
    "previous_return_wall_after", "callback_entry_wall_before", "callback_entry_cpu",
    "callback_entry_wall_after", "callback_exit_wall_before", "callback_exit_cpu",
    "callback_exit_wall_after", "work_entry_wall_before", "work_entry_cpu",
    "work_entry_wall_after", "work_exit_wall_before", "work_exit_cpu", "work_exit_wall_after",
    "error_domain", "raw_error", "wall_frequency", "validity_flags", "sequence_end",
)
ASSERTION_PHASES = 38
# Independent expectation for the signed success path, excluding the failure
# handler's exit. Parser refusals are mmap phases 5/6 and mprotect phase 13.
SUCCESS_SVCS = (64, 80, 233, 222, 222, 222, 226, 226, 226, 226, 226,
                215, 215, 222, 215, 222, 215, 222, 222, 215, 222, 215,
                222, 222, 215, 222, 93)
VM_REQUESTS = 20
# First touches of new mappings, not unique physical frames: FD4's two aliases
# each fault once per page, while their shared object owns only two frames.
NECESSARY_FAULTS_BY_PHASE = {9: 1, 17: 1, 20: 1, 23: 1, 25: 1, 28: 1,
                            31: 2, 33: 2, 37: 1}


def decode_unmap_diagnostic(raw):
    """Decode observation only; never feed these values to the guest verdict.

    The fixed slot keeps the most expensive returned turn of the first Linux
    munmap, including when the workload later passes. Retirement and subsequent
    requests cannot replace it. Each timestamp is cumulative CPU time within
    that selected turn; a skipped phase stays zero, not a measured zero cost.
    """
    require(len(raw) == UNMAP_DIAGNOSTIC_BYTES, "unexpected unmap diagnostic extent")
    values = struct.unpack("<40Q", raw)
    result = {"recorded": any(values), "authoritative": False,
              "selection": UNMAP_DIAGNOSTIC_SELECTION, "static_bytes": len(raw)}
    if not any(values):
        return result
    row = dict(zip(UNMAP_DIAGNOSTIC_FIELDS, values, strict=True))
    require(row["magic"] == UNMAP_DIAGNOSTIC_MAGIC and row["version"] == 1,
            "unsupported unmap diagnostic header")
    require(row["last_phase"] <= 6 and row["return_state"] <= 2,
            "unsupported unmap diagnostic progress")
    result.update(row)
    result["last_phase_name"] = ("entry", "ack", "verify", "data", "prune",
                                 "backing", "finalize")[row["last_phase"]]
    result["return_state_name"] = ("no_returned_turn", "returned_before_completion",
                                   "completed")[row["return_state"]]
    return result


def guest_failure_marker(serial, raw_serial=b""):
    # A truncated emergency frame can contain a complete panic marker before
    # its CRC arrives. Raw bytes are a failure hint only; they never satisfy a
    # success marker or repair the independent UART integrity checks.
    if b"PANIC_STOP" in serial or b"PANIC_STOP" in raw_serial:
        return "PANIC_STOP"
    for marker in (b"SECURE_DEGRADED", b"FAIL"):
        if marker in serial:
            return marker.decode("ascii")
    return None


def terminal_failure_uart_detail(marker, serial):
    """Bounded, non-authoritative detail from complete validated UART lines.

    Only the existing signed startup reason and preceding resident witness
    are retained. No raw UART, unrelated application text, or new QMP read is
    consumed. A diagnostic does not alter failure classification.
    """
    if marker != "SECURE_DEGRADED":
        return {}
    # serial contains only validated frame payloads. Ignore partial boundary
    # lines and parse only a bounded suffix; no raw-frame evidence is used.
    tail = serial[-4096:]
    if len(serial) > len(tail):
        _, _, tail = tail.partition(b"\n")
    lines = tail.split(b"\n")[:-1][-32:]
    reason_pattern = (
        rb"V020_STARTUP state=SECURE_DEGRADED reason="
        rb"(signed_media_unavailable|signed_roles_fenced|kaslr_unavailable|"
        rb"lifecycle_packages_unqualified|network_policy_rejected|"
        rb"role_services_unqualified|snapshot_authority_unqualified|"
        rb"business_package_unqualified) command=status"
    )
    witness_pattern = (
        rb"(V020_SIGNED_RESIDENT_(?:FAULT|OVERRUN|DEADLINE|COORD_OVERRUN|"
        rb"EXIT|ROLE_FAULT)) a=([0-9]{1,20}) b=([0-9]{1,20}) c=([0-9]{1,20})"
    )
    banners = [(index, re.fullmatch(reason_pattern, line))
               for index, line in enumerate(lines)]
    banners = [(index, reason) for index, reason in banners if reason is not None]
    if len(banners) != 1:
        # Multiple complete banners in the retained window are ambiguous.
        return {}
    index, reason = banners[0]
    detail = {"authoritative": False, "reason": reason.group(1).decode("ascii")}
    if detail["reason"] == "signed_roles_fenced":
        for line in reversed(lines[max(0, index - 8):index]):
            witness = re.fullmatch(witness_pattern, line)
            if witness is None:
                continue
            values = [int(value) for value in witness.groups()[1:]]
            if any(value >= 1 << 64 for value in values):
                break
            detail["preceding_signed_resident_witness"] = {
                "label": witness.group(1).decode("ascii"),
                **dict(zip(("a", "b", "c"), values, strict=True)),
            }
            break
    return detail


def terminal_mapped_range(loads, location, extent, name, flags=4):
    va, pa = location["va"], location["pa"]
    require(type(va) is int and type(pa) is int
            and 0 <= va < va + extent <= 1 << 64 and 0 <= pa < pa + extent <= 1 << 64,
            "invalid terminal observation address: " + name)
    matches = [load for load in loads if load["flags"] & flags == flags
               and load["va"] <= va and va + extent <= load["va"] + load["mem"]
               and pa == load["pa"] + va - load["va"]
               and load["pa"] <= pa and pa + extent <= load["pa"] + load["mem"]]
    require(len(matches) == 1, "terminal observation escapes one PT_LOAD: " + name)
    return {"va": va, "pa": pa, "size": extent}


def capture_failure_budget_trace(elf, parsed, capture):
    """Retain an optional stopped-failure trace, including an unsealed prefix.

    Resolve the exact linked extent; do not decode, require a seal, or pass
    these diagnostic bytes to any workload or budget success verifier.
    """
    evidence = {}
    try:
        loads = [segment for segment in parsed["segments"] if segment["type"] == 1]
        location = symbol(elf, FAILURE_BUDGET_TRACE_SYMBOL, loads)
        extent = location["size"]
        require(type(extent) is int and 0 < extent <= FAILURE_BUDGET_TRACE_MAX_BYTES
                and extent % TERMINAL_PAGE_BYTES == 0
                and location["va"] % TERMINAL_PAGE_BYTES == 0
                and location["pa"] % TERMINAL_PAGE_BYTES == 0,
                "unexpected optional CPU0 budget trace extent")
        location = terminal_mapped_range(loads, location, extent, FAILURE_BUDGET_TRACE_SYMBOL)
        evidence = {"authoritative": False, "symbol": FAILURE_BUDGET_TRACE_SYMBOL,
                    "location": location,
                    "interpretation": "RAW_CPU0_BUDGET_TRACE_MAY_BE_UNSEALED"}
        raw = capture(FAILURE_BUDGET_TRACE_FILE, location)
        evidence.update(file=FAILURE_BUDGET_TRACE_FILE, bytes=len(raw),
                        sha256=sha256(raw).hexdigest(), complete=len(raw) == extent)
        require(evidence["complete"], "partial optional CPU0 budget trace readback")
    except (OSError, ValueError, RuntimeError, TimeoutError, KeyError, TypeError) as error:
        return evidence, {"cpu0-budget-trace": str(error)}
    return evidence, {}


def capture_failure_startup_observations(elf, parsed, capture):
    """Optional exact-ELF observations; never inputs to a PASS verifier."""
    observations, errors = {}, {}
    loads = [segment for segment in parsed["segments"] if segment["type"] == 1]
    for name, filename in (("V020_SIGNED_STARTUP_WAIT_TRACE", "failure-startup-wait-trace.bin"),
                           ("V020_IRQ_TIMING", "failure-irq-timing.bin"),
                           (BLOCK_BUDGET_OBSERVATION_SYMBOL, BLOCK_BUDGET_OBSERVATION_FILE),
                           (CONSOLE_TURN_OBSERVATION_SYMBOL, CONSOLE_TURN_OBSERVATION_FILE)):
        try:
            try:
                location = symbol(elf, name, loads)
            except ValueError as error:
                if name in (BLOCK_BUDGET_OBSERVATION_SYMBOL, CONSOLE_TURN_OBSERVATION_SYMBOL) and str(error) == "missing symbol " + name:
                    # Optional observers are absent outside their enabled compositions.
                    observations[name] = {"authoritative": False,
                                          "capture_status": "NOT_LINKED_IN_EXACT_ELF"}
                    continue
                raise
            extent = location["size"]
            require(type(extent) is int and 0 < extent <= 4096 and extent % 8 == 0,
                    "unexpected optional startup observation extent")
            if name in (BLOCK_BUDGET_OBSERVATION_SYMBOL, CONSOLE_TURN_OBSERVATION_SYMBOL):
                require(extent == 256, "unexpected optional budget observation extent")
            location = terminal_mapped_range(loads, location, extent, name)
            raw = capture(filename, location)
            observations[name] = {"authoritative": False, "location": location,
                                  "file": filename, "bytes": len(raw),
                                  "sha256": sha256(raw).hexdigest(), "complete": len(raw) == extent}
            require(len(raw) == extent, "partial optional startup observation")
            if name == BLOCK_BUDGET_OBSERVATION_SYMBOL:
                observations[name]["observation"] = decode_block_budget_observation(raw)
        except (OSError, ValueError, RuntimeError, TimeoutError, KeyError, TypeError) as error:
            errors[name] = str(error)
    return observations, errors


def capture_stopped_worker_registers(qmp, output, cpus):
    """Sample explicitly registered CPUs once, inside the existing allowance.

    Called last on an already-failed, stopped VM. The unparsed original text
    is diagnostic evidence only: it cannot certify retirement, a budget,
    an instruction's cause, or a successful guest outcome. Never resume,
    retry, renew the shared QMP deadline, or select an implicit current CPU.
    """
    observations, errors = {}, {}
    key = "registration"
    try:
        require(type(cpus) is tuple and len(cpus) <= TERMINAL_CPUS
                and all(type(cpu) is int and 0 <= cpu < TERMINAL_CPUS for cpu in cpus)
                and len(set(cpus)) == len(cpus),
                "invalid stopped worker CPU registration")
        if not cpus:
            return observations, errors
        key = "query-status"
        deadline = qmp.deadline
        require(type(deadline) in (int, float) and 0 < deadline < float("inf"),
                "stopped registers require the existing finite QMP allowance")
        require(time.monotonic() < deadline, "stopped register capture deadline")
        status = qmp.execute("query-status")
        require(type(status) is dict and status.get("running") is False,
                "QMP did not confirm all CPUs stopped")
        for cpu in cpus:
            key = "cpu_" + str(cpu)
            require(time.monotonic() < deadline, "stopped register capture deadline")
            response = qmp.execute("human-monitor-command", {
                "command-line": "info registers", "cpu-index": cpu})
            require(time.monotonic() < deadline, "stopped register capture deadline")
            require(type(response) is str and 0 < len(response) <= FAILURE_WORKER_REGISTERS_MAX_BYTES,
                    "invalid or oversized stopped register response")
            raw = response.encode("utf-8", errors="strict")
            require(len(raw) <= FAILURE_WORKER_REGISTERS_MAX_BYTES,
                    "oversized stopped register UTF-8 response")
            filename = f"failure-cpu-{cpu}-registers.txt"
            with (output / filename).open("xb") as stream:
                stream.write(raw)
            observation = {"authoritative": False, "cpu_index": cpu,
                           "command": "info registers", "running_confirmed": False,
                           "encoding": "utf-8", "file": filename, "bytes": len(raw),
                           "sha256": sha256(raw).hexdigest(), "register_format_valid": False,
                           "interpretation": "STOPPED_CPU_REGISTER_TEXT_NOT_A_VERDICT"}
            observations[key] = observation
            require(time.monotonic() < deadline, "stopped register capture deadline")
            # A bounded HMP error string is still preserved, but not described
            # as a register dump. Do not parse these values into any oracle.
            require(all(len(re.findall(r"(?<![A-Za-z0-9_])" + register
                        + r"=[0-9a-fA-F]{16}(?![0-9a-fA-F])", response)) == 1
                        for register in ("PC", "SP", "PSTATE")),
                    "unrecognized stopped AArch64 register text")
            observation["register_format_valid"] = True
    except (OSError, ValueError, RuntimeError, TimeoutError, KeyError, TypeError, AttributeError) as error:
        errors[key] = str(error)[:1024]
    return observations, errors



def decode_business_receipt_detail(raw):
    """Decode the existing worker receipt array as a stopped diagnostic only."""
    require(len(raw) == BUSINESS_RECEIPT_DETAIL_BYTES,
            "unexpected business receipt detail extent")
    words = struct.unpack("<32Q", raw)
    rows = []
    for cpu_slot in range(4):
        row = dict(zip(BUSINESS_RECEIPT_FIELDS, words[cpu_slot * 8:(cpu_slot + 1) * 8], strict=True))
        require(row["entered_word"] in (0, 1) and row["failed_word"] in (0, 1),
                "invalid business receipt detail flag")
        rows.append({"cpu_slot": cpu_slot, **row})
    return {"authoritative": False, "recorded": any(words),
            "snapshot_may_straddle_publication": True,
            "static_bytes": BUSINESS_RECEIPT_DETAIL_BYTES,
            "source_layout": "signed_business.rs:GENERAL_BUDGET_RECEIPT_DETAIL; settlement_finish.rs:finish",
            "deadline_word_unit": "SOURCE_DEPENDENT_UNINTERPRETED", "rows": rows}


def decode_business_retire_reason(raw):
    require(len(raw) == BUSINESS_RETIRE_REASON_BYTES,
            "unexpected business retire reason extent")
    words = struct.unpack("<4Q", raw)
    return {"authoritative": False, "recorded": any(words),
            "snapshot_may_straddle_publication": True,
            "static_bytes": BUSINESS_RETIRE_REASON_BYTES,
            "source_layout": "signed_business.rs:RETIRE_REASON",
            "rows": [{"cpu_slot": slot, "reason_word": word} for slot, word in enumerate(words)]}


def capture_failure_business_observations(elf, parsed, capture):
    """Optional exact-ELF worker records; only used after the guest failed and stopped."""
    observations, errors = {}, {}
    loads = [segment for segment in parsed["segments"] if segment["type"] == 1]
    for name, filename, extent, decoder in (
            (BUSINESS_RECEIPT_DETAIL_SYMBOL, BUSINESS_RECEIPT_DETAIL_FILE,
             BUSINESS_RECEIPT_DETAIL_BYTES, decode_business_receipt_detail),
            (BUSINESS_RETIRE_REASON_SYMBOL, BUSINESS_RETIRE_REASON_FILE,
             BUSINESS_RETIRE_REASON_BYTES, decode_business_retire_reason)):
        try:
            linked = name
            if name == BUSINESS_RECEIPT_DETAIL_SYMBOL:
                names = set(re.findall(
                    rb"\x00(_ZN12cyxia_kernel3smp10production15signed_business29GENERAL_BUDGET_RECEIPT_DETAIL17h[0-9a-f]{16}E)(?=\x00)",
                    elf))
                if not names:
                    observations[name] = {"authoritative": False,
                                          "capture_status": "NOT_LINKED_IN_EXACT_ELF"}
                    continue
                require(len(names) == 1, "ambiguous business receipt detail symbol spelling")
                linked = names.pop().decode("ascii")
            try:
                location = symbol(elf, linked, loads)
            except ValueError as error:
                if name == BUSINESS_RETIRE_REASON_SYMBOL and str(error) == "missing symbol " + linked:
                    observations[name] = {"authoritative": False,
                                          "capture_status": "NOT_LINKED_IN_EXACT_ELF"}
                    continue
                raise
            require(type(location["size"]) is int and location["size"] == extent
                    and type(location["va"]) is int and location["va"] % 8 == 0
                    and type(location["pa"]) is int and location["pa"] % 8 == 0,
                    "unexpected optional business observation extent/alignment")
            location = terminal_mapped_range(loads, location, extent, linked, flags=6)
            raw = capture(filename, location)
            observations[name] = {"authoritative": False, "linked_symbol": linked,
                                  "elf_sha256": sha256(elf).hexdigest(), "location": location,
                                  "file": filename, "bytes": len(raw),
                                  "sha256": sha256(raw).hexdigest(), "complete": len(raw) == extent}
            require(len(raw) == extent, "partial optional business observation")
            observations[name]["observation"] = decoder(raw)
        except (OSError, ValueError, RuntimeError, TimeoutError, KeyError, TypeError) as error:
            errors[name] = str(error)
    return observations, errors


ROLE_FAILURE_SYMBOL = "V040_ROLE_FAILURE"
ROLE_FAILURE_FILE = "failure-role-worker-reasons.bin"
ROLE_FAILURE_BYTES = 32
ROLE_HANDOFF_SYMBOL = "V040_ROLE_HANDOFF"
ROLE_HANDOFF_FILE = "failure-role-handoff-counters.bin"
ROLE_HANDOFF_BYTES = 280
ROLE_DEADLINE_SYMBOL = "V040_ROLE_DEADLINE_DETAIL"
ROLE_DEADLINE_FILE = "failure-role-deadline-detail.bin"
ROLE_DEADLINE_BYTES = 112
ROLE_DEADLINE_MAGIC = 0x43595852444C3031
ROLE_DEADLINE_GATE_SYMBOL = "V040_ROLE_DEADLINE_GATE"
ROLE_DEADLINE_GATE_FILE = "failure-role-deadline-gate.bin"
ROLE_DEADLINE_GATE_BYTES = 40
ROLE_DEADLINE_GATE_MAGIC = 0x4359585244473031


def decode_role_deadline_observation(raw):
    """First-latched late-settlement tuple; not a cause or terminal proof."""
    require(len(raw) == ROLE_DEADLINE_BYTES, "unexpected role deadline extent")
    words = struct.unpack("<14Q", raw)
    state = words[0]
    info = {"authoritative": False, "first_fault_proof": False,
            "causal_phase_proof": False, "static_bytes": ROLE_DEADLINE_BYTES,
            "source_layout": "signed_business/role_worker.rs:DEADLINE_DETAIL",
            "publication_state": state, "recorded": False}
    if state == 0:
        require(not any(words), "unpublished role deadline tuple is not zero")
        return {**info, "capture_status": "UNRECORDED"}
    if state == 1:
        return {**info, "capture_status": "INCOMPLETE_PUBLICATION"}
    require(state == 2 and words[1] == ROLE_DEADLINE_MAGIC and words[2] == 1,
            "unsupported role deadline record")
    require(1 <= words[3] < 4 and words[10] > words[9] and words[11] > words[10]
            and words[12] > 0 and 0 < words[13] <= words[11] - words[9],
            "invalid published role deadline tuple")
    names = ("cpu_slot", "boot_cpu_topology", "boot_cpu_generation",
             "credit_sequence", "credit_core_generation", "credit_window",
             "credit_started_ns", "deadline_ns", "pre_completion_end_ns",
             "reserved_cpu_ns", "accepted_actual_cpu_ns")
    return {**info, "capture_status": "PUBLISHED", "recorded": True,
            "raw_words": list(words), **dict(zip(names, words[3:])),
            "wall_late_ns": words[11] - words[10]}


def decode_role_deadline_gate_observation(raw, parent):
    """Supplement published by the exact V1 latch; not time or cause attribution."""
    require(len(raw) == ROLE_DEADLINE_GATE_BYTES, "unexpected role deadline gate extent")
    words = struct.unpack("<5Q", raw)
    info = {"authoritative": False, "causal_phase_proof": False,
            "static_bytes": ROLE_DEADLINE_GATE_BYTES, "recorded": False,
            "source_layout": "signed_business/role_worker.rs:DEADLINE_GATE",
            "raw_words": list(words)}
    if not parent or parent.get("capture_status") != "PUBLISHED":
        if parent and parent.get("capture_status") == "UNRECORDED":
            require(not any(words), "unpublished role deadline gate tuple is not zero")
        return {**info, "capture_status": "NO_PUBLISHED_V1"}
    require(words[0] == ROLE_DEADLINE_GATE_MAGIC and words[1] == 1,
            "unsupported role deadline gate tuple")
    count, first, last = words[2:]
    require(count <= 108, "role deadline gate count exceeds exact source bound")
    if count == 0:
        require(first == 0 and last == 0, "zero role deadline retries have wall samples")
    else:
        require(parent["credit_started_ns"] <= first <= last < parent["deadline_ns"]
                and (count != 1 or first == last),
                "invalid role deadline failed-claim wall samples")
    return {**info, "capture_status": "PUBLISHED", "recorded": True,
            "failed_claim_count": count, "first_failed_claim_wall_ns": first,
            "last_failed_claim_wall_ns": last, "parent_credit_sequence": parent["credit_sequence"],
            "parent_cpu_slot": parent["cpu_slot"]}


def decode_role_failure_observation(raw):
    """Existing per-physical-slot failure-only stores; not first-latched."""
    require(len(raw) == ROLE_FAILURE_BYTES, "unexpected role failure extent")
    words = struct.unpack("<4Q", raw)
    reason_labels = ("UNRECORDED", "Instance", "Clock", "Scheduler",
                     "Deadline", "Gate", "Execution")
    require(all(word < len(reason_labels) for word in words),
            "unsupported role worker failure word")
    return {"authoritative": False, "first_fault_proof": False,
            "recorded": any(words), "static_bytes": ROLE_FAILURE_BYTES,
            "source_layout": "signed_business/role_worker.rs:FAILURE",
            "zero_does_not_exclude_other_fatal_paths": True,
            "rows": [{"cpu_slot": slot, "reason_word": word, "label": reason_labels[word]}
                     for slot, word in enumerate(words)]}


def decode_role_handoff_observation(raw):
    """Existing relaxed counters, not an atomic transaction or acceptance proof."""
    require(len(raw) == ROLE_HANDOFF_BYTES, "unexpected role handoff extent")
    words = struct.unpack("<35Q", raw)
    return {
        "authoritative": False, "recorded": any(words),
        "consistent_snapshot_proof": False,
        "role_handoff_or_qualification_proof": False,
        "source_layout": "signed_resident/role_handoff.rs:COUNTS",
        "static_bytes": ROLE_HANDOFF_BYTES, "raw_words": list(words),
        "published_offers": words[0], "withdrawals": words[1],
        "merged_remote_paid_receipts": words[2], "returned_endpoint_results": words[3],
        "architectural_entries_by_slot": list(words[4:8]),
        "architectural_captures_by_slot": list(words[8:12]),
        "settled_actor_cpu_ns_by_slot": list(words[12:16]),
        "zero_answer_endpoint_results_by_slot": list(words[16:20]),
        "local_settled_grants": words[20],
        "remote_context_grants_by_slot": list(words[21:25]),
        "remote_returns_by_slot": list(words[25:29]),
        "successful_nonempty_sends_by_slot": list(words[29:33]),
        "remote_preflight_denials": words[33],
        "remote_endpoint_turns_without_answer": words[34],
    }


def capture_failure_role_observations(elf, parsed, capture):
    """Only inspect the exact exported statics in the failed stopped ELF."""
    observations, errors = {}, {}
    loads = [segment for segment in parsed["segments"] if segment["type"] == 1]
    for name, filename, extent, decoder in (
            (ROLE_FAILURE_SYMBOL, ROLE_FAILURE_FILE, ROLE_FAILURE_BYTES,
             decode_role_failure_observation),
            (ROLE_HANDOFF_SYMBOL, ROLE_HANDOFF_FILE, ROLE_HANDOFF_BYTES,
             decode_role_handoff_observation),
            (ROLE_DEADLINE_SYMBOL, ROLE_DEADLINE_FILE, ROLE_DEADLINE_BYTES,
             decode_role_deadline_observation),
            (ROLE_DEADLINE_GATE_SYMBOL, ROLE_DEADLINE_GATE_FILE, ROLE_DEADLINE_GATE_BYTES,
             lambda raw: decode_role_deadline_gate_observation(
                 raw, observations.get(ROLE_DEADLINE_SYMBOL, {}).get("observation")))):
        try:
            try:
                location = symbol(elf, name, loads)
            except ValueError as error:
                if str(error) == "missing symbol " + name:
                    observations[name] = {"authoritative": False,
                                          "capture_status": "NOT_LINKED_IN_EXACT_ELF"}
                    continue
                raise
            require(type(location["size"]) is int and location["size"] == extent
                    and type(location["va"]) is int and location["va"] % 8 == 0
                    and type(location["pa"]) is int and location["pa"] % 8 == 0,
                    "unexpected optional role observation extent/alignment")
            location = terminal_mapped_range(loads, location, extent, name, flags=6)
            raw = capture(filename, location)
            observations[name] = {"authoritative": False, "linked_symbol": name,
                                  "elf_sha256": sha256(elf).hexdigest(), "location": location,
                                  "file": filename, "bytes": len(raw),
                                  "sha256": sha256(raw).hexdigest(), "complete": len(raw) == extent}
            require(len(raw) == extent, "partial optional role observation")
            observations[name]["observation"] = decoder(raw)
        except (OSError, ValueError, RuntimeError, TimeoutError, KeyError, TypeError) as error:
            errors[name] = str(error)[:1024]
    return observations, errors


def decode_block_budget_observation(raw):
    """Read the optional first-refusal slot; never a budget/success verifier.

    CPU samples use the pinned per-vCPU execution counter. Wall samples are
    raw architectural ticks with the captured frequency. Neither interval
    attributes cost exclusively to MMIO, QMP, the host, or a driver operation.
    A callback-exit sample after refusal is diagnostic terminal-path work,
    not an extension of the original settled grant. The slot covers only
    drive_metered transfer/flush work; attach and finish_io recovery callbacks
    are outside its scope, so an unfrozen slot cannot exclude those refusals.
    """
    require(len(raw) == 256, "unexpected block budget observation extent")
    words = struct.unpack("<32Q", raw)
    result = {"authoritative": False, "recorded": any(words), "static_bytes": 256,
              "selection": "FIRST_TRANSFER_FLUSH_METER_REFUSAL_OR_LATEST_IO",
              "scope": "drive_metered transfer/flush work; excludes attach and finish_io recovery",
              "ordinals_are_request_identities": False,
              "clock_scope": "per-vCPU CPU counter and bracketed architectural wall ticks"}
    if not any(words):
        return result
    row = dict(zip(BLOCK_BUDGET_OBSERVATION_FIELDS, words, strict=True))
    require(row["magic"] == BLOCK_BUDGET_OBSERVATION_MAGIC and row["version"] in (1, 2, 3, 4),
            "unsupported block budget observation header")
    variable_capacity_checks = row["version"] >= 2
    cpu_only_callbacks = row["version"] >= 3
    if row["version"] == 3:
        require(not any(words[i] for i in (12, 14, 15, 17, 18, 20)),
                "unexpected inner wall samples in v3 block budget observation")
    if cpu_only_callbacks:
        result["clock_scope"] = "per-vCPU callback endpoints, outer operations also bracketed by wall ticks"
    if row["version"] == 4:
        require(words[20] & ~255 == 0, "unknown Recovery callback observation stage")
    poll_stages = (*range(11, 21), *range(32, 36)) if variable_capacity_checks else tuple(range(11, 21))
    begin_stages = tuple(range(36, 41)) if cpu_only_callbacks else ()
    max_poll_checkpoints = 29 if variable_capacity_checks else 13
    require(row["sequence_begin"] == row["sequence_end"] and row["sequence_begin"] % 2 == 0,
            "incomplete block budget observation")
    require(row["active"] in (0, 1) and row["frozen"] in (0, 1)
            and not (row["active"] and row["frozen"]), "invalid block observation state")
    # Legacy bounded zero-check READ used four blocks / eight 2 KiB chains.
    # v4 whole-range READ uses a rolling queue of 4 KiB blocks on the exact
    # 512 MiB scratch medium (131072 blocks, 8 sectors/block, 4 sectors/part).
    # Only begin/copy/ACK have a range part ordinal, not drain/poll or writes.
    # This validates diagnostic coordinates, not command completion or authority.
    range_read_part = (row["version"] == 4 and row["operation_kind"] == 1
                       and row["outer_phase"] in (2, 3, 8, 9, 10, 11)
                       and row["first_sector"] % 8 == 0
                       and row["first_sector"] <= 131072 * 8 - 8
                       and 8 <= row["part_ordinal"] < (131072 * 8 - row["first_sector"]) // 4)
    require(row["operation_kind"] in (0, 1, 2, 3)
            and (row["part_ordinal"] in (0, 1, (1 << 64) - 1)
                 or (row["operation_kind"] == 1 and 2 <= row["part_ordinal"] <= 7
                     and row["outer_phase"] in (2, 3, 8, 9, 10, 11))
                 or range_read_part)
            and row["outer_phase"] in (0, *range(2, 12))
            and row["driver_stage"] in (0, *poll_stages, 29, 30, 31, *begin_stages)
            and row["poll_checkpoint_ordinal"] <= min(max_poll_checkpoints, row["checkpoint_ordinal"])
            and row["validity_flags"] & ~127 == 0, "invalid block observation fields")
    require((row["driver_stage"] not in (29, 30, 31)
             or (row["outer_phase"] in (4, 5) and row["poll_checkpoint_ordinal"] == 0))
            and (row["driver_stage"] not in poll_stages or row["outer_phase"] == 6)
            and (row["driver_stage"] not in begin_stages
                 or (row["outer_phase"] == 2 and row["poll_checkpoint_ordinal"] == 0))
            and (row["poll_checkpoint_ordinal"] == 0 or row["outer_phase"] == 6),
            "inconsistent block observation boundary")
    flags = row["validity_flags"]
    if row["frozen"]:
        require(row["error_domain"] == 1 and row["raw_error"] <= 7
                and flags & 6 == 6, "invalid block observation refusal")
    else:
        require(row["error_domain"] == row["raw_error"] == 0,
                "unfrozen block observation has an error")
    result.update(row)
    if row["version"] == 4:
        # These slots are no longer wall endpoints. Never let their new
        # meanings manufacture an inner wall interval or an admission proof.
        for index in (12, 14, 15, 17, 18, 20):
            result.pop(BLOCK_BUDGET_OBSERVATION_FIELDS[index])
    result["error_domain_name"] = "SecurityError" if row["error_domain"] == 1 else None
    result["outer_phase_name"] = ({0: "io_entry"} | {
        2 * number + after: name + ("_after" if after else "_before")
        for number, name in enumerate(("begin", "drain", "poll", "copy", "acknowledge"), 1)
        for after in (0, 1)})[row["outer_phase"]]
    result["driver_stage_name"] = ({0: "none"} | dict(enumerate((
        "queue_status", "queue_flush", "queue_used_sync", "queue_idle_ack", "queue_element_sync",
        "queue_decode", "queue_validate", "queue_payload_sync", "queue_copy_publish",
        "queue_completion_ack"), 11)) | {
            29: "block_drain_status_checked", 30: "block_drain_capacity_snapshot",
            31: "block_drain_capacity_matched", 32: "block_poll_status_checked",
            33: "block_poll_capacity_snapshot", 34: "block_response_validated",
            35: "queue_payload_skipped", 36: "block_begin_status_checked",
            37: "block_begin_capacity_snapshot", 38: "queue_submit_validated",
            39: "queue_submit_prior_batch_settled", 40: "queue_submit_prepared"})[row["driver_stage"]]
    result["clock_uncertain"] = bool(flags & 32) or row["wall_frequency"] == 0
    result["observation_uncertain"] = bool(flags & 64)
    result["callback_exit_follows_refusal"] = bool(row["frozen"])
    boundaries = {1: "block_entry_before_capacity", 2: "block_capacity_checked",
                  3: "queue_status_checked", 4: "queue_flush_done", 5: "used_index_acquired",
                  6: "empty_irq_ack_done" if row["driver_stage"] == 14 else "used_element_acquired",
                  7: "used_element_decoded", 8: "used_element_validated",
                  9: "payload_acquired" if row["driver_stage"] == 18 else "zero_length_payload_sync_skipped",
                  10: "queue_completion_published", 11: "completion_irq_ack_done",
                  12: "block_capacity_rechecked", 13: "block_response_validated"}
    if variable_capacity_checks:
        # An initial check and the completion recheck may each retry seven
        # times. Stages stay meaningful independently of those extra calls.
        by_stage = {0: "block_entry_before_capacity", 11: "queue_status_checked",
                    12: "queue_flush_done", 13: "used_index_acquired", 14: "empty_irq_ack_done",
                    15: "used_element_acquired", 16: "used_element_decoded",
                    17: "used_element_validated", 18: "payload_acquired",
                    19: "queue_completion_published", 20: "completion_irq_ack_done",
                    32: "block_status_checked_before_capacity",
                    33: "complete_capacity_snapshot_checked", 34: "block_response_validated",
                    35: "zero_length_payload_sync_skipped"}
        result["poll_checkpoint_boundary"] = (
            by_stage.get(row["driver_stage"]) if row["poll_checkpoint_ordinal"] else None)
    else:
        result["poll_checkpoint_boundary"] = boundaries.get(row["poll_checkpoint_ordinal"])
    # A last Drain marker survives after() even for a real driver error. The
    # phase5 observation means only that the call returned, never published,
    # completed, or returned Ok. before() of any next outer work clears it.
    result["drain_checkpoint_boundary"] = "explicit_drain_returned" if row["outer_phase"] == 5 else {
        29: "status_checked_before_capacity", 30: "complete_capacity_snapshot_before_retry_or_publish",
        31: "capacity_matched_before_atomic_queue_drain",
    }.get(row["driver_stage"])
    result["begin_checkpoint_boundary"] = {
        36: "status_checked_before_capacity",
        37: "complete_capacity_snapshot_before_retry_or_prepare",
        38: "queue_validated_before_prior_batch_flush",
        39: "prior_batch_settled_before_private_preparation",
        40: "private_request_recorded_before_atomic_publication",
    }.get(row["driver_stage"])

    def interval(start, end, valid):
        if flags & valid != valid:
            return {"observed": False}
        a = [row[start + suffix] for suffix in ("_wall_before", "_cpu", "_wall_after")]
        b = [row[end + suffix] for suffix in ("_wall_before", "_cpu", "_wall_after")]
        inner_cpu_only = cpu_only_callbacks and start != "work_entry"
        uncertain = (bool(flags & 32) or b[1] < a[1] or row["wall_frequency"] == 0
                     or (not inner_cpu_only and (a[0] > a[2] or b[0] > b[2] or b[0] < a[2])))
        if uncertain:
            result["clock_uncertain"] = True
            return {"observed": True, "clock_uncertain": True}
        if inner_cpu_only:
            return {"observed": True, "clock_uncertain": False,
                    "cpu_ns": b[1] - a[1], "wall_observed": False}
        frequency = row["wall_frequency"]
        return {"observed": True, "clock_uncertain": False, "cpu_ns": b[1] - a[1],
                "wall_lower_ns": (b[0] - a[2]) * 1_000_000_000 // frequency,
                "wall_upper_ns": ((b[2] - a[0]) * 1_000_000_000 + frequency - 1) // frequency}

    result["intervals"] = {
        # Successful returns replace PREVIOUS for the next callback. Only a
        # refused/in-progress callback retains its preceding return sample.
        "work_since_previous_checkpoint": (
            interval("previous_return", "callback_entry", 1 | 2)
            if row["frozen"] or not flags & 4 else {"observed": False}),
        "checkpoint_callback": interval("callback_entry", "callback_exit", 2 | 4),
        "last_outer_operation": interval("work_entry", "work_exit", 8 | 16),
    }
    if row["version"] == 4:
        stages = words[20]
        budget = {"authoritative": False, "stage_mask": stages,
                  "values_reuse_existing_budget_samples": True,
                  "original_grant_start_cpu": words[12] if stages & 1 else None,
                  "decision_cpu": words[14] if stages & 1 else None,
                  "decision_wall_ns": words[15] if stages & 2 else None,
                  "settlement_cpu": words[17] if stages & 4 else None,
                  "new_grant_start_cpu": words[18] if stages & 16 else None,
                  "full_refill_attempted": bool(stages & 8),
                  "cpu_continuation_allowed": bool(stages & 32),
                  "separate_batch": bool(stages & 64),
                  "partial_refill_attempted": bool(stages & 128)}

        def cpu_interval(a, b, valid):
            if not valid:
                return {"observed": False}
            if flags & 32 or b < a:
                result["clock_uncertain"] = True
                return {"observed": True, "clock_uncertain": True}
            return {"observed": True, "clock_uncertain": False, "cpu_ns": b - a}

        budget["intervals"] = {
            "callback_entry_to_decision": cpu_interval(words[16], words[14], stages & 1 and flags & 2),
            "grant_used_at_decision": cpu_interval(words[12], words[14], stages & 1),
            "decision_to_settlement": cpu_interval(words[14], words[17], stages & 5 == 5),
            "settlement_to_new_grant": cpu_interval(words[17], words[18], stages & 20 == 20),
        }
        result["recovery_callback"] = budget
    return result


def terminal_report_locations(elf, parsed):
    """Resolve optional observations inside exact mapped PT_LOAD extents."""
    locations, errors = {}, {}
    loads = [segment for segment in parsed["segments"] if segment["type"] == 1]

    try:
        start = symbol(elf, "__exception_scratch", loads)
        end = symbol(elf, "__exception_scratch_end", loads)
        extent = TERMINAL_CPUS * TERMINAL_PAGE_BYTES
        require(start["va"] % TERMINAL_PAGE_BYTES == start["pa"] % TERMINAL_PAGE_BYTES == 0
                and end["va"] - start["va"] == end["pa"] - start["pa"] == extent,
                "unexpected per-CPU exception scratch extent")
        terminal_mapped_range(loads, start, extent, "exception_scratch")
        for cpu in range(TERMINAL_CPUS):
            offset = cpu * TERMINAL_PAGE_BYTES + TERMINAL_SCRATCH_OFFSET
            locations["cpu_" + str(cpu)] = {"va": start["va"] + offset,
                "pa": start["pa"] + offset, "size": TERMINAL_FAULT_BYTES, "cpu": cpu}
    except (ValueError, KeyError, TypeError) as error:
        errors["exception_scratch"] = str(error)
    try:
        stop = symbol(elf, "CYXIA_STOP_EVIDENCE", loads)
        require(stop["size"] == TERMINAL_PAGE_BYTES
                and stop["va"] % TERMINAL_PAGE_BYTES == stop["pa"] % TERMINAL_PAGE_BYTES == 0,
                "unexpected terminal stop evidence extent")
        locations["stop"] = terminal_mapped_range(loads, stop, TERMINAL_PAGE_BYTES, "stop")
    except (ValueError, KeyError, TypeError) as error:
        errors["stop"] = str(error)
    return locations, errors


def decode_terminal_fault(raw, cpu):
    require(len(raw) == TERMINAL_FAULT_BYTES, "incomplete terminal exception record")
    require(type(cpu) is int and 0 <= cpu < TERMINAL_CPUS, "invalid exception CPU slot")
    values = struct.unpack("<7Q", raw)
    row = dict(zip(TERMINAL_FAULT_FIELDS, values, strict=True))
    return {"authoritative": False, "recorded": any(values), "cpu": cpu, **row,
            "state_name": {0: "unrecorded", 1: "writing", 2: "sealed",
                           3: "nested_incomplete"}.get(row["state"], "unknown"),
            "registers_hex": {name: hex(row[name]) for name in ("sp", "elr", "esr", "far")}}


def decode_terminal_stop(raw):
    require(len(raw) == TERMINAL_PAGE_BYTES, "incomplete terminal stop evidence")
    words = TERMINAL_STOP_UART_WORD + len(TERMINAL_STOP_UART_FIELDS)
    values = struct.unpack_from(f"<{words}Q", raw)
    result = {"authoritative": False, "recorded": any(values)}
    if not any(values):
        return result
    require(values[0] == TERMINAL_STOP_MAGIC, "unrecognized terminal stop evidence")
    result.update(zip(TERMINAL_STOP_FIELDS, values[:11], strict=True))
    result["cpus"] = [{"cpu": cpu, **dict(zip(TERMINAL_STOP_CPU_FIELDS,
        values[11 + cpu * 6:17 + cpu * 6], strict=True))} for cpu in range(TERMINAL_CPUS)]
    result["uart"] = dict(zip(TERMINAL_STOP_UART_FIELDS,
                              values[TERMINAL_STOP_UART_WORD:], strict=True))
    return result


def capture_terminal_reports(locations, capture):
    """Retain each bounded observation/error without replacing the verdict."""
    observations, errors, evidence = {}, {}, {}
    for name, location in locations.items():
        filename = "terminal-" + name.replace("_", "-") + ".bin"
        try:
            raw = capture(filename, location)
            evidence[name] = {"file": filename, "bytes": len(raw), "sha256": sha256(raw).hexdigest()}
            observations[name] = (decode_terminal_fault(raw, location["cpu"])
                                  if "cpu" in location else decode_terminal_stop(raw))
        except (OSError, ValueError, RuntimeError, TimeoutError) as error:
            errors[name] = str(error)
    return observations, errors, evidence


def terminal_stack_bounds(elf, parsed):
    """Resolve normal EL1 stacks from this ELF, including non-KASLR STACKS.

    The secondary linker boundary is not the non-KASLR arena. Discover only
    the existing Rust static's name; symbol() validates its actual SYMTAB
    address/extent. SMP_STACK_TOPS' declared length determines the slot count.
    No pointer stored in guest memory supplies an observation address.
    """
    bounds, errors = {}, {}
    loads = [segment for segment in parsed["segments"] if segment["type"] == 1]
    try:
        start = symbol(elf, "__stack_base", loads)
        end = symbol(elf, "__stack_top", loads)
        extent = end["va"] - start["va"]
        require(extent in (16384, 262144) and end["pa"] - start["pa"] == extent
                and start["va"] % 4096 == start["pa"] % 4096 == 0,
                "unexpected primary normal EL1 stack extent")
        bounds["cpu_0"] = {**terminal_mapped_range(loads, start, extent, "cpu_0_stack", flags=6),
            "cpu": 0, "source_symbols": ["__stack_base", "__stack_top"]}
    except (ValueError, KeyError, TypeError) as error:
        errors["cpu_0_bounds"] = str(error)
    try:
        names = set(name.decode("ascii") for name in re.findall(
            rb"\x00(_ZN12cyxia_kernel3smp6STACKS17h[0-9a-f]{16}E)(?=\x00)", elf))
        require(len(names) == 1, "missing or ambiguous normal secondary STACKS symbol")
        arena_name = names.pop()
        arena = symbol(elf, arena_name, loads)
        tops = symbol(elf, "SMP_STACK_TOPS", loads)
        require(tops["size"] >= TERMINAL_CPUS * 8 and tops["size"] % 8 == 0,
                "unexpected secondary stack slot count")
        terminal_mapped_range(loads, tops, tops["size"], "SMP_STACK_TOPS")
        slots = tops["size"] // 8
        require(arena["size"] % slots == 0, "partial secondary stack slot")
        stride = arena["size"] // slots
        require(stride - 4096 in (16384, 65536)
                and arena["va"] % 4096 == arena["pa"] % 4096 == 0,
                "unexpected secondary normal EL1 stack extent")
        terminal_mapped_range(loads, arena, arena["size"], "STACKS", flags=6)
        secondary = {}
        for cpu in range(1, TERMINAL_CPUS):
            offset = cpu * stride + 4096  # the preceding page is this slot's guard
            row = {"va": arena["va"] + offset, "pa": arena["pa"] + offset,
                   "size": stride - 4096, "cpu": cpu, "slot_stride_bytes": stride,
                   "arena_slots": slots, "source_symbols": [arena_name, "SMP_STACK_TOPS"]}
            for other in bounds.values():
                require(all(row[field] + row["size"] <= other[field]
                            or other[field] + other["size"] <= row[field] for field in ("va", "pa")),
                        "overlapping normal EL1 stack ownership")
            secondary["cpu_" + str(cpu)] = row
        bounds.update(secondary)
    except (ValueError, KeyError, TypeError) as error:
        errors["secondary_bounds"] = str(error)
    return bounds, errors


def capture_terminal_stacks(observations, bounds, capture):
    """Read a small sealed software-stop stack sample; never decode a backtrace."""
    samples, errors = {}, {}
    for cpu in range(TERMINAL_CPUS):
        name = "cpu_" + str(cpu)
        fault = observations.get(name, {})
        if fault.get("state") != 2 or fault.get("kind") != TERMINAL_SOFTWARE_KIND:
            continue
        try:
            stack = bounds.get(name)
            require(stack is not None and stack["cpu"] == fault.get("cpu") == cpu,
                    "normal EL1 stack bounds unavailable for " + name)
            sp = fault["sp"]
            require(type(sp) is int and sp % 16 == 0, "unaligned normal EL1 stack pointer")
            require(stack["va"] <= sp < stack["va"] + stack["size"],
                    "software stop SP outside this CPU's normal EL1 stack")
            location = {"va": sp, "pa": stack["pa"] + sp - stack["va"],
                        "size": min(TERMINAL_STACK_BYTES, stack["va"] + stack["size"] - sp)}
            filename = "terminal-stack-cpu-" + str(cpu) + ".bin"
            raw = capture(filename, location)
            samples[name] = {"cpu": cpu, "authoritative": False,
                "interpretation": "RAW_STACK_BYTES_NOT_A_BACKTRACE", "stack_bounds": stack,
                "location": location, "file": filename, "bytes": len(raw),
                "sha256": sha256(raw).hexdigest(), "complete": len(raw) == location["size"]}
            require(len(raw) == location["size"], "partial terminal normal stack readback")
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, TimeoutError) as error:
            errors[name] = str(error)
    return samples, errors


def validate_svc_sequence(code):
    """Check actual AArch64 MOVZ x8 / SVC encoding in the success symbol.

    This verifies the compiled workload's declared calls; it is not guest
    execution or evidence that the kernel accepted any request.
    """
    require(code and len(code) % 4 == 0, "invalid fixture instruction extent")
    words = struct.unpack("<" + "I" * (len(code) // 4), code)
    calls = []
    for index, word in enumerate(words):
        if word != 0xD4000001:  # SVC #0
            continue
        require(index > 0 and words[index - 1] & 0xFFE0001F == 0xD2800008,
                "fixture SVC must use its immediately preceding MOVZ x8")
        calls.append((words[index - 1] >> 5) & 0xFFFF)
    require(tuple(calls) == SUCCESS_SVCS, "compiled fixture syscall sequence changed")
    return calls


def workload_contract(raw, parsed):
    loads = [segment for segment in parsed["segments"] if segment["type"] == 1]
    start = symbol(raw, "_start", loads)
    require(start["va"] == parsed["entry"] and start["size"] > 0,
            "fixture success-path symbol is missing or empty")
    load = next(segment for segment in loads if segment["va"] <= start["va"]
                and start["va"] + start["size"] <= segment["va"] + segment["size"])
    offset = load["offset"] + start["va"] - load["va"]
    code = raw[offset:offset + start["size"]]
    calls = validate_svc_sequence(code)
    words = struct.unpack("<" + "I" * (len(code) // 4), code)
    phases = [(word >> 5) & 0xFFFF for word in words
              if word & 0xFFE0001F == 0xD2800013]  # MOVZ x19
    require(phases == list(range(1, ASSERTION_PHASES + 1)),
            "compiled fixture assertion phase sequence changed")
    end = parsed["section_offset"] + parsed["section_size"] * parsed["section_count"]
    require(end == len(raw) and len(raw) > 4096 and len(raw) % 4096 != 0,
            "fixture tail test requires a nonempty partial final page ending at section-table EOF")
    return {"syscalls": len(calls), "vm_requests": VM_REQUESTS,
            "necessary_mapping_faults": sum(NECESSARY_FAULTS_BY_PHASE.values()),
            "necessary_faults_by_phase": NECESSARY_FAULTS_BY_PHASE,
            "fault_counter_semantics": "handled traps including Busy retries; minimum is exact distinct first touches",
            "assertion_phases": phases, "compiled_success_svc_numbers": calls,
            "compiled_success_sha256": sha256(code).hexdigest(),
            "peak_sparse_mappings": 5, "stable_reservations": 9,
            "peak_committed_including_owned": 5, "exit_live_mapping_pages": 4,
            "exit_backings": ["file-private", "shared-object", "anonymous"],
            "file_bytes": len(raw), "tail_file_offset": len(raw) & ~4095,
            "tail_zero_from": len(raw) % 4096, "whole_page_past_eof_accessed": False}


def identity(path):
    digest = sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            digest.update(chunk)
    return {"bytes": path.stat().st_size, "sha256": digest.hexdigest()}


def canonical_rules():
    """One ordinary D01 rule, independently encoded in frozen RuleProfile v2."""
    header = struct.pack("<IHHQIIQ", 0x43595255, 2, 32, 1, 1, 80, 0)
    entry = struct.pack("<IHHQHHHHII", 1, 1, 1, 0x100, 0, 0, 2, 0, 48, 0)
    return header + entry + struct.pack("<HHIHHI", 2, 0, 0, 4, 1, 0)


def canonical_security(rustc, rule_hash, scratch):
    """Use the actual immutable profile producer, including its validation.

    No hand-copied quota bytes or relaxed parser is used. cfg(test) exposes the
    existing fixture constructor; this small host helper does not run a guest.
    """
    core = ROOT / "crates/kernel-core/src/security"
    profile = core / "startup_catalog_v0199/profile.rs"
    tls = core / "network/tls_deadline.rs"
    helper = scratch / "security_profile.rs"
    helper.write_text(f"""
#![allow(dead_code, unused_imports)]
mod security {{
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Error {{ Invalid, Conflict }}
    pub mod network {{
        #[path = {json.dumps(str(tls))}]
        pub mod tls_deadline;
    }}
    #[path = {json.dumps(str(profile))}]
    mod profile;
    pub fn encoded() -> [u8; 256] {{
        let hash = {list(rule_hash)!r};
        let wire = profile::fixture(1, hash);
        assert_eq!(profile::generation(&wire, &hash), Ok(1));
        wire
    }}
}}
fn main() {{
    use std::io::Write;
    std::io::stdout().write_all(&security::encoded()).unwrap();
}}
""", encoding="utf-8")
    binary = scratch / "security-profile"
    compiled = subprocess.run([str(rustc), "--edition=2024", "--cfg", "test", str(helper),
                               "-o", str(binary)], capture_output=True, text=True, timeout=90)
    require(compiled.returncode == 0, "canonical SecurityProfile producer: " + compiled.stderr)
    wire = subprocess.check_output([str(binary)], timeout=10)
    require(len(wire) == 256 and wire[16:48] == rule_hash, "invalid canonical SecurityProfile")
    return wire


def compile_linux(clang, linker, output):
    source = ROOT / "tools/fixtures/v0303-linux-process.S"
    with tempfile.TemporaryDirectory(prefix="cyx-linux-elf-") as directory:
        scratch = Path(directory)
        obj, script = scratch / "linux.o", scratch / "linux.ld"
        script.write_text(native_fixture.LINKER, encoding="ascii")
        commands = [
            [str(clang), "--target=aarch64-none-elf", "-c", str(source), "-o", str(obj)],
            [str(linker), "-flavor", "gnu", "-m", "aarch64elf", "-pie", "-z",
             "max-page-size=4096", "-T", str(script), str(obj), "-o", str(output)],
        ]
        for command in commands:
            subprocess.run(command, check=True, capture_output=True, text=True, timeout=60)
    raw = output.read_bytes()
    parsed = decode(raw)
    require((parsed["kind"], parsed["machine"], parsed["entry"]) == (3, 183, 4096)
            and len(parsed["segments"]) == 1, "Linux fixture must be a static AArch64 PIE")
    load = parsed["segments"][0]
    require((load["type"], load["flags"], load["align"]) == (1, 5, 4096)
            and 0 < load["mem"] and load["va"] + load["mem"] <= 65536,
            "Linux fixture image exceeds the bounded executable layout")
    return parsed, commands, workload_contract(raw, parsed)


def task_service_supply(case, grant, binding, signature):
    """Describe signed limits, not allocated frames or successful execution."""
    require(len(grant) == 32 and len(binding) == 64 and len(signature) == 64,
            "invalid signed task-service supply extent")
    owned_pages, vm_pages = struct.unpack_from("<HI", grant, 26)
    return {
        "schema_version": 1, "case": case,
        "owned_pages": owned_pages, "vm_pages": vm_pages,
        "committed_page_limit": owned_pages + vm_pages,
        "grant_bytes": len(grant), "grant_sha256": sha256(grant).hexdigest(),
        "signature_sha256": sha256(signature).hexdigest(),
        "signed_message_sha256": sha256(TASK_SERVICES_LABEL + binding + grant).hexdigest(),
    }


def prepare_task_services(catalog, binding, sign, *, workload=None):
    # The alternate selector is trusted in-process code with a finite case
    # table. Neither command-line quantities nor receipts select the grant.
    grant = native_fixture.TASK_GRANT if workload is None else workload.task_grant()
    message = TASK_SERVICES_LABEL + binding + grant
    signature = sign("linux-task-services", message)
    verify_signature(PUBLIC_KEY, message, signature)
    supply = task_service_supply("linux-process" if workload is None else workload.case,
                                 grant, binding, signature)
    (catalog / "business-task-services.bin").write_bytes(grant)
    (catalog / "business-task-services.sig").write_bytes(signature)
    return supply


def prepare(output, clang, rustc, *, workload=None):
    """Prepare this fixture, or an explicitly supplied native trial workload.

    Alternate workloads are in-process trusted code supplied by a separate
    driver, never loaded from a receipt, path, or user-controlled module name.
    The default program, counters and verifier remain this module's original
    Linux VM workload. Each alternate program owns its separate contract.
    """
    output, clang, rustc = output.absolute(), clang.absolute(), rustc.absolute()
    require(clang.is_file() and os.access(clang, os.X_OK), "clang is not executable")
    require(rustc.is_file() and os.access(rustc, os.X_OK), "rustc is not executable")
    require(shutil.which("openssl") is not None, "OpenSSL is required for test signing")
    output.mkdir()  # Never replace an existing catalog or evidence directory.
    catalog = output / "catalog"
    catalog.mkdir()
    (output / "bootstrap-public.bin").write_bytes(PUBLIC_KEY)
    (catalog / "offline-ed25519-pubkey.bin").write_bytes(PUBLIC_KEY)
    proofs = []
    previous = {name: os.environ.get(name) for name in ("RUSTC", "CYXIA_CC")}
    os.environ.update(RUSTC=str(rustc), CYXIA_CC=str(clang))
    try:
        linker = native_fixture.toolchain_bin() / "rust-lld"
        with tempfile.TemporaryDirectory(prefix="cyx-linux-sign-") as directory:
            scratch = Path(directory)

            def sign(name, message):
                signed = sign_scratch_fixture(scratch, message)
                verify_signature(PUBLIC_KEY, message, signed)
                proofs.append({"name": name, "message_sha256": sha256(message).hexdigest(),
                               "signature_sha256": sha256(signed).hexdigest()})
                return signed

            rules = canonical_rules()
            security = canonical_security(rustc, sha256(rules).digest(), scratch)
            config = bytearray(unsigned_bytes(UUID))
            for name, data, offset in (("rule-profile.bin", rules, 64),
                                       ("security-profile.bin", security, 96),
                                       ("key-manifest.bin", b"linux-process-test-no-network", 128)):
                (catalog / name).write_bytes(data)
                config[offset:offset + 32] = sha256(data).digest()
            config = bytes(config) + sign("offline-config", LABEL + config)
            (catalog / "offline-config.bin").write_bytes(config)
            (catalog / "key-generation.txt").write_text("1\n", encoding="ascii")
            volume, message = prepare_volume(config, (2, 1))
            (catalog / "file-volume.bin").write_bytes(volume)
            (catalog / "file-volume.sig").write_bytes(sign("file-volume", message))

            native = output / "native"
            native_fixture.build(catalog / "offline-config.bin", native)
            native_bytes = (native / "business-package.elf").read_bytes()
            (catalog / "business-package.elf").write_bytes(native_bytes)
            message = b"CYX/STARTUP-BUSINESS-PACKAGE/v1" + sha256(config).digest() + sha256(native_bytes).digest()
            (catalog / "business-package.sig").write_bytes(sign("native-business", message))
            compiler = compile_linux if workload is None else workload.compile
            linux_elf, commands, workload_contract_value = compiler(
                clang, linker, catalog / "linux-process.elf")
            linux_bytes = (catalog / "linux-process.elf").read_bytes()
            binding = sha256(config).digest() + sha256(linux_bytes).digest()
            (catalog / "linux-process-to-sign.bin").write_bytes(LINUX_LABEL + binding)
            (catalog / "linux-process.sig").write_bytes(sign("linux-process", LINUX_LABEL + binding))
            task_supply = prepare_task_services(catalog, binding, sign, workload=workload)
            extra_inputs = {} if workload is None else workload.prepare_catalog(catalog)
        seed_generator = (genesis.generate_image if workload is None
                          or not hasattr(workload, "generate_seed") else workload.generate_seed)
        genesis_report = seed_generator(output / "seed.raw", catalog=catalog,
                                        public_key=output / "bootstrap-public.bin")
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
    receipt = {
        "schema_version": 1,
        "kind": "ISOLATED_NATIVE_LINUX_PROCESS_TEST_INPUT" if workload is None else workload.input_kind,
        "feature": FEATURE if workload is None else workload.feature,
        "guest_execution": False, "production_authority": False,
        "test_signing_key": "PUBLIC_RFC8032_SECTION_7_1_TEST_VECTOR_1",
        "public_key_hex": PUBLIC_KEY.hex(), "lifecycle_signature": "NOT_CREATED",
        "catalog": str(catalog), "linux_elf": linux_elf, "elf_commands": commands,
        "workload_contract": workload_contract_value,
        "task_service_supply": task_supply,
        "signature_checks": proofs, "genesis": genesis_report,
        "tools": {"clang": {"path": str(clang), **identity(clang)},
                  "rustc": {"path": str(rustc), **identity(rustc)},
                  "linker": {"path": str(linker), **identity(linker)}},
        "source_sha256": {str(path.relative_to(ROOT)): identity(path)["sha256"] for path in (
            Path(__file__).resolve(),
            ROOT / "tools/fixtures/v0303-linux-process.S" if workload is None else workload.source,
            ROOT / "crates/kernel-core/src/security/startup_catalog_v0199/profile.rs",
            ROOT / "crates/kernel-core/src/security/network/tls_deadline.rs",
            ROOT / "tools/v020_task_vm_fixture.py", ROOT / "tools/fixtures/v020-task-vm.S")},
        "outputs": {str(path.relative_to(output)): identity(path)
                    for path in sorted(catalog.iterdir()) if path.is_file()},
    }
    if workload is not None:
        receipt["native_inputs"] = extra_inputs
        receipt["source_sha256"].update({str(path.relative_to(ROOT)): identity(path)["sha256"]
                                         for path in workload.extra_sources})
    (output / "prepare.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def sign_lifecycle(fixture, message):
    catalog = fixture / "catalog"
    require((catalog / "offline-ed25519-pubkey.bin").read_bytes() == PUBLIC_KEY,
            "only the explicit public test trust anchor is accepted")
    raw = message.read_bytes()
    label = b"CYX/STARTUP-LIFECYCLE-PACKAGES/v1"
    require(raw.startswith(label + sha256((catalog / "offline-config.bin").read_bytes()).digest())
            and len(raw) == len(label) + 32 + 8 * 66,
            "compiled lifecycle roster does not bind this fixture config")
    with tempfile.TemporaryDirectory(prefix="cyx-linux-lifecycle-") as directory:
        signed = sign_scratch_fixture(Path(directory), raw)
    verify_signature(PUBLIC_KEY, raw, signed)
    destination = catalog / "lifecycle-packages.sig"
    with destination.open("xb") as stream:
        stream.write(signed)
    receipt = {"kind": "PUBLIC_TEST_LIFECYCLE_SIGNATURE", "guest_execution": False,
               "message": str(message), "message_sha256": sha256(raw).hexdigest(),
               "signature_sha256": sha256(signed).hexdigest(), "rebuild_required": True}
    (fixture / "lifecycle.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def verify_report(raw):
    require(len(raw) == REPORT_BYTES, "incomplete Linux process report")
    values = dict(zip(REPORT_FIELDS, struct.unpack("<12Q", raw), strict=True))
    require(values["magic"] == REPORT_MAGIC and values["version"] == 1,
            "unrecognized Linux process report")
    require(values["state"] == 4, "Linux process has not completed physical retirement")
    require(values["task_id"] != 0 and values["generation"] != 0,
            "missing protected Linux process identity")
    code = values["exit_code"]
    if code == 125:
        raise ValueError("kernel conservatively closed the Linux process (exit 125); "
                         "this is not an EL0 fixture assertion phase")
    require(code == 0, f"Linux EL0 assertion failed at phase {code}" if 1 <= code <= ASSERTION_PHASES else
            f"Linux process returned nonzero exit code {code} outside fixture phases 1..{ASSERTION_PHASES}")
    # Exactly 27 SVCs and 20 decoded VM requests. Eleven distinct mapping first
    # touches must fault. The existing protected counter also includes Busy
    # retries; an exact trap total would falsely claim allocation on a retry.
    require(values["syscalls"] == len(SUCCESS_SVCS)
            and values["faults"] >= sum(NECESSARY_FAULTS_BY_PHASE.values())
            and values["request_id"] == VM_REQUESTS,
            "real syscall/fault progress differs from the signed workload")
    require(values["vm_live_pages"] == values["reservations"] == 0,
            "Linux process retains VM obligations after exit")
    return {"status": "PASS", **values}


def read_active_report(qmp, location):
    """Read only the fixed 96-byte retirement hint, without QEMU-side file I/O.

    QEMU 10.2.2 prints physical /96xb as twelve eight-byte rows with sixteen
    lowercase address digits and CRLF. Reject any different extent, address,
    format or trailing output. The QMP transcript retains the original reply,
    including a rejected reply; stopped pmemsave and the oracle stay separate.
    """
    pa, size = location.get("pa"), location.get("size")
    require(type(size) is int and size == REPORT_BYTES == 96,
            "invalid inline protected report extent")
    require(type(pa) is int and 0 <= pa <= (1 << 64) - size,
            "invalid inline protected report physical address")
    response = qmp.execute("human-monitor-command", {
        "command-line": f"xp /96xb 0x{pa:016x}", "cpu-index": 0})
    row_chars = 16 + 1 + 8 * 5 + 2
    require(type(response) is str and len(response) == 12 * row_chars,
            "incomplete or oversized inline protected report response")
    raw = bytearray()
    for row in range(12):
        line = response[row * row_chars:(row + 1) * row_chars]
        require(line[:17] == f"{pa + row * 8:016x}:"
                and re.fullmatch(r"(?: 0x[0-9a-f]{2}){8}\r\n", line[17:]) is not None,
                "malformed or noncontiguous inline protected report response")
        raw.extend(bytes.fromhex(line[17:-2].replace(" 0x", "")))
    return bytes(raw)


def freeze_complete_capture(qmp, stopped_serial_read, decoder, snapshot, deadline, *,
                            running_serial_read=None):
    """Freeze this VM at a complete UART frame, within its original deadline.

    A stopped CPU0 may have published only part of a frame. Retain the
    stopped snapshot, then drain that incomplete tail while the same VM
    runs. Do not repeatedly stop/snapshot an unchanged partial frame.
    Active UART can only trigger a fresh stopped capture, never a verdict.
    Legacy callers without a running-safe reader retain the bounded stopped
    polling path; the stopped-only callback is never called on a running VM.
    """
    previous = qmp.deadline
    end = deadline if previous is None else min(deadline, previous)
    qmp.deadline = end
    try:
        while time.monotonic() < end:
            qmp.execute("stop")
            if time.monotonic() >= end:
                break
            raw = snapshot()
            if time.monotonic() >= end:
                break
            stopped_serial_read()
            require(not decoder.loss and not decoder.corrupt,
                    "native UART evidence is incomplete or corrupt")
            if time.monotonic() >= end:
                break
            if not decoder.buffer:
                return raw
            qmp.execute("cont")
            if running_serial_read is None:
                remaining = end - time.monotonic()
                if remaining > 0:
                    time.sleep(min(0.05, remaining))
                continue
            # A stopped read cannot complete an in-flight publication.
            # Keep the original limit while the same VM runs; only a
            # complete active tail justifies another fresh stopped snapshot.
            while decoder.buffer:
                remaining = end - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(0.05, remaining))
                if time.monotonic() >= end:
                    break
                running_serial_read()
                require(not decoder.loss and not decoder.corrupt,
                        "native UART evidence is incomplete or corrupt")
                if time.monotonic() >= end:
                    break
        raise TimeoutError("complete UART capture did not finish before the capture deadline")
    finally:
        # Cleanup can still stop/quit a timed-out VM; it never changes the verdict.
        qmp.deadline = previous


def extra_report_locations(elf, parsed, workload):
    """Resolve report exports, keeping explicitly optional observations separate."""
    locations, errors = {}, {}
    if workload is None:
        return locations, errors
    optional = getattr(workload, "optional_observation_reports", frozenset())
    loads = [segment for segment in parsed["segments"] if segment["type"] == 1]
    for name, (export, extent) in workload.extra_reports.items():
        try:
            location = symbol(elf, export, loads)
            require(location["size"] == extent, "unexpected native owner report extent: " + name)
            locations[name] = location
        except ValueError as error:
            if name not in optional:
                raise
            errors[name] = str(error)
    return locations, errors


def capture_extra_reports(locations, capture, optional=frozenset()):
    """A diagnostic read failure cannot replace a protected report verdict."""
    captures, errors = {}, {}
    for name, location in locations.items():
        try:
            captures[name] = capture("native-" + name + ".bin", location)
        except (OSError, ValueError, RuntimeError, TimeoutError) as error:
            if name not in optional:
                raise
            errors[name] = str(error)
    return captures, errors


def extra_capture_observations(workload, captures, location_errors, read_errors):
    """Keep optional format failures with capture errors, outside the oracle."""
    observations = workload.observations(captures)
    errors = {**location_errors, **read_errors}
    for name in getattr(workload, "optional_observation_reports", frozenset()):
        observation = observations.get(name, {})
        if isinstance(observation, dict) and "decode_error" in observation:
            # Preserve the more specific missing-symbol/transport failure.
            errors.setdefault(name, observation["decode_error"])
    return observations, errors


def execution_scope(timeout, workload, extended_diagnostic=False):
    """A longer observation cannot become a standard native CI receipt."""
    if extended_diagnostic:
        require(workload is not None and workload.feature == "v0303-dynamic-runtime-trial",
                "extended observation is only available for the dynamic SDK diagnostic")
        require(120 < timeout <= 360,
                "extended diagnostic must be finite, longer than 120 and at most 360 seconds")
        return {"kind": "NATIVE_DYNAMIC_SDK_EXTENDED_DIAGNOSTIC", "diagnostic_only": True,
                "qualifies_for_standard_ci": False, "standard_timeout_seconds": 120}
    require(0 < timeout <= 120, "native trial timeout must be finite and at most 120 seconds")
    return {"kind": "NATIVE_QEMU_PROTECTED_LINUX_PROCESS" if workload is None else workload.run_kind}


def run(qemu_binary, kernel, fixture, output, timeout=30, *, workload=None,
        host_qmp_timing=False, extended_diagnostic=False):
    from qmp_stdio import PipeTransport
    from run_qemu import Qmp
    from transport import FrameDecoder
    from v020_production_modes import rows
    from v020_production_qemu import qemu_args, shutdown

    scope = execution_scope(timeout, workload, extended_diagnostic)
    qemu_binary, kernel, fixture, output = (
        path.absolute() for path in (qemu_binary, kernel, fixture, output))
    output.mkdir()
    catalog = fixture / "catalog"
    prepared = json.loads((fixture / "prepare.json").read_text())
    require(prepared["kind"] == ("ISOLATED_NATIVE_LINUX_PROCESS_TEST_INPUT"
                                  if workload is None else workload.input_kind),
            "expected a separate native process test fixture")
    source = ROOT / "tools/fixtures/v0303-linux-process.S" if workload is None else workload.source
    require(prepared["source_sha256"][str(source.relative_to(ROOT))] == identity(source)["sha256"],
            "workload source changed after fixture preparation")
    for name in ("linux-process.elf", "linux-process.sig", "offline-config.bin"):
        require(prepared["outputs"]["catalog/" + name] == identity(catalog / name),
                f"prepared input changed: {name}")
    elf = kernel.read_bytes()
    parsed = decode(elf)
    require(parsed["kind"] == 2 and parsed["machine"] == 183,
            "this fixed-address evidence reader requires a non-KASLR AArch64 kernel")
    linux_bytes = (catalog / "linux-process.elf").read_bytes()
    contract_reader = workload_contract if workload is None else workload.contract
    expected_workload = contract_reader(linux_bytes, decode(linux_bytes))
    # JSON keys are strings after loading; normalize the independently derived
    # contract before comparing it with the signed fixture's preparation log.
    require(prepared.get("workload_contract") == json.loads(json.dumps(expected_workload)),
            "prepared workload counters or resource contract changed")
    require(linux_bytes in elf, "kernel does not embed the exact tested Linux ELF")
    config = (catalog / "offline-config.bin").read_bytes()
    require(config in elf, "kernel does not embed the exact signed fixture configuration")
    verify_signature(PUBLIC_KEY, LINUX_LABEL + sha256(config).digest() + sha256(linux_bytes).digest(),
                     (catalog / "linux-process.sig").read_bytes())
    if workload is not None:
        workload.validate_inputs(catalog, prepared, elf)
    report_location = symbol(elf, REPORT_SYMBOL, [segment for segment in parsed["segments"]
                                                if segment["type"] == 1])
    require(report_location["size"] == REPORT_BYTES, "unexpected protected report extent")
    diagnostic_location = symbol(elf, "V0303_LINUX_PROCESS_DIAGNOSTIC", [
        segment for segment in parsed["segments"] if segment["type"] == 1])
    require(diagnostic_location["size"] == 72, "unexpected process diagnostic extent")
    unmap_diagnostic_location = symbol(elf, UNMAP_DIAGNOSTIC_SYMBOL, [
        segment for segment in parsed["segments"] if segment["type"] == 1])
    require(unmap_diagnostic_location["size"] == UNMAP_DIAGNOSTIC_BYTES,
            "unexpected unmap diagnostic symbol extent")
    extra_locations, extra_location_errors = extra_report_locations(elf, parsed, workload)
    terminal_locations, terminal_location_errors = terminal_report_locations(elf, parsed)
    stack_bounds, stack_bound_errors = terminal_stack_bounds(elf, parsed)
    seed_verifier = (genesis.verify_image if workload is None
                     or not hasattr(workload, "verify_seed") else workload.verify_seed)
    seed_report = seed_verifier(fixture / "seed.raw", catalog=catalog,
                               public_key=fixture / "bootstrap-public.bin")
    disk = output / "disposable.raw"
    # Clone only this disposable, verified genesis; no user disk is modified.
    subprocess.run(["cp", "--reflink=auto", "--sparse=always", "--no-clobber",
                    str(fixture / "seed.raw"), str(disk)], check=True)
    result = {
        "schema_version": 1, **scope,
        "status": "FAIL", "guest_execution": False, "production_acceptance": False,
        "qemu_started": False, "qmp_transport": "owned_stdio_pipes",
        "control_plane": "UNVERIFIED", "feature": FEATURE if workload is None else workload.feature,
        "kernel": {"path": str(kernel), **identity(kernel)},
        "qemu": {"path": str(qemu_binary), **identity(qemu_binary),
                 "version": subprocess.check_output([str(qemu_binary), "--version"],
                                                    text=True, timeout=10)},
        "linux_package": identity(catalog / "linux-process.elf"),
        "workload_contract": expected_workload,
        "offline_config": identity(catalog / "offline-config.bin"),
        "seed": seed_report, "report_location": report_location,
        "diagnostic_location": diagnostic_location,
        "unmap_diagnostic_location": unmap_diagnostic_location,
        "terminal_report_locations": terminal_locations,
        "terminal_observation_capture_errors": terminal_location_errors,
        "terminal_stack_bounds": stack_bounds,
        "terminal_stack_capture_errors": stack_bound_errors,
        "timeout_seconds": timeout,
        "judge_sha256": identity(Path(__file__).resolve() if workload is None else workload.judge_file)["sha256"],
    }
    if workload is not None:
        result["native_inputs"] = prepared["native_inputs"]
        result["task_service_supply"] = prepared["task_service_supply"]
        result["extra_report_locations"] = extra_locations
    extra_captures = {}
    raw_serial, serial = bytearray(), bytearray()
    decoder = FrameDecoder()
    proc = sock = qmp = None
    timing = None
    if host_qmp_timing:
        from qmp_host_timing import HostQmpTiming
        timing = HostQmpTiming()
    terminal_snapshot_attempted = False
    with (output / "qemu-stderr.log").open("wb") as stderr:
        command = qemu_args(str(qemu_binary), "", kernel, 0, scratch=disk,
                            nic=False, rng=True, qmp_stdio=True)
        firmware = os.environ.get("CYXIA_PINNED_QEMU_FIRMWARE")
        if firmware:
            command += ["-L", firmware]
        result["command"] = command

        def serial_read():
            chunk = base64.b64decode(qmp.execute("ringbuf-read", {
                "device": "cyxlog", "size": 1048576, "format": "base64"}), validate=True)
            raw_serial.extend(chunk)
            require(len(raw_serial) <= 8 * 1024 * 1024, "native UART capture limit")
            for payload in decoder.feed(chunk):
                serial.extend(payload + b"\n")

        def capture(name, location=report_location):
            path = output / name
            qmp.execute("pmemsave", {"val": location["pa"], "size": location["size"],
                                    "filename": str(path)})
            raw = path.read_bytes()
            require(len(raw) == location["size"], "partial protected report readback")
            return raw

        def diagnostic_read():
            raw = capture("diagnostic.bin", diagnostic_location)
            values = list(struct.unpack("<9Q", raw))
            if values[1] >= 1 << 63:
                values[1] -= 1 << 64
            result["diagnostic"] = dict(zip(("vm_stage", "vm_result", "reserved_ns",
                "actual_ns", "finished_ns", "settled", "setup_ns", "before_settle_ns",
                "continued"), values, strict=True))

        def capture_stack(name, location):
            # Optional stopped diagnostics retain short raw reads and hashes.
            # Mandatory protected readback remains exact above.
            path = output / name
            qmp.execute("pmemsave", {"val": location["pa"], "size": location["size"],
                                    "filename": str(path)})
            return path.read_bytes()

        def snapshot(*, failure=False):
            raw = capture("report.bin")
            diagnostic_read()
            result["last_report"] = dict(zip(REPORT_FIELDS,
                                             struct.unpack("<12Q", raw), strict=True))
            failure_only = getattr(workload, "failure_only_observation_reports", frozenset())
            # New failure diagnostics must not consume the successful trial's
            # capture deadline. Only stop_snapshot's already-failed path reads
            # them, within its original shared diagnostic allowance.
            capture_locations = {name: location for name, location in extra_locations.items()
                                 if failure or name not in failure_only}
            captured, capture_errors = capture_extra_reports(capture_locations, capture,
                getattr(workload, "optional_observation_reports", frozenset()))
            extra_captures.clear()
            extra_captures.update(captured)
            if workload is not None:
                # Read observations at the stopped snapshot itself: an EL0
                # assertion may reject the protected report before the
                # workload's success oracle is called.
                observations, observation_errors = extra_capture_observations(
                    workload, extra_captures, extra_location_errors, capture_errors)
                if not failure:
                    for name in failure_only:
                        observations[name] = {"authoritative": False,
                                              "capture_status": "NOT_REQUESTED_ON_SUCCESS_PATH"}
                        observation_errors.pop(name, None)
                result["native_observations"] = observations
                result["native_observation_capture_errors"] = observation_errors
            # snapshot is called only after QMP stop. This independent bounded
            # observation never replaces the report/72-byte D01 diagnostic or
            # changes any success counter, budget or conservative-close test.
            unmap_raw = capture("unmap-diagnostic.bin", unmap_diagnostic_location)
            try:
                observation = decode_unmap_diagnostic(unmap_raw)
                if observation["recorded"]:
                    observation["matches_process_owner"] = (
                        observation["owner_id"] == result["last_report"]["task_id"]
                        and observation["owner_generation"] == result["last_report"]["generation"])
                    observation["matches_latest_vm_request"] = (
                        observation["request_id"] == result["last_report"]["request_id"])
                result["unmap_diagnostic"] = observation
            except ValueError as error:
                result["unmap_diagnostic_error"] = str(error)
            return raw

        def stop_snapshot():
            nonlocal terminal_snapshot_attempted
            terminal_snapshot_attempted = True
            qmp.execute("stop")
            previous = qmp.deadline
            # The Guest has stopped and this path is already failing. Give
            # all diagnostic QMP reads one shared, finite allowance, separate
            # from the original Guest deadline. No read renews this allowance
            # and no diagnostic path resumes the Guest or changes its verdict.
            qmp.deadline = time.monotonic() + 5.0
            try:
                try:
                    return snapshot(failure=True)
                finally:
                    # Optional raw evidence survives a short read; its own
                    # decoder records the error without accepting the record.
                    observations, errors, evidence = capture_terminal_reports(terminal_locations, capture_stack)
                    samples, stack_errors = capture_terminal_stacks(observations, stack_bounds, capture_stack)
                    budget_trace, budget_errors = capture_failure_budget_trace(elf, parsed, capture_stack)
                    startup_observations, startup_errors = capture_failure_startup_observations(elf, parsed, capture_stack)
                    result["terminal_observations"] = observations
                    result["terminal_observation_capture_errors"] = {**terminal_location_errors, **errors}
                    result["terminal_raw_evidence"] = evidence
                    result["terminal_stack_samples"] = samples
                    result["terminal_stack_capture_errors"] = {**stack_bound_errors, **stack_errors}
                    result["failure_budget_trace"] = budget_trace
                    result["failure_budget_trace_capture_errors"] = budget_errors
                    result["failure_startup_observations"] = startup_observations
                    result["failure_startup_observation_errors"] = startup_errors
                    registers, register_errors = capture_stopped_worker_registers(
                        qmp, output, getattr(workload, "failure_register_cpus", ()))
                    if registers or register_errors:
                        result["failure_worker_registers"] = registers
                        result["failure_worker_register_capture_errors"] = register_errors
                    business, business_errors = capture_failure_business_observations(elf, parsed, capture_stack)
                    result["failure_business_observations"] = business
                    result["failure_business_observation_errors"] = business_errors
                    roles, role_errors = capture_failure_role_observations(elf, parsed, capture_stack)
                    result["failure_role_observations"] = roles
                    result["failure_role_observation_errors"] = role_errors
                    first_error, first_error_errors = capture_scratch_first_error(elf, qmp, capture_stack)
                    result["failure_scratch_first_error"] = first_error
                    result["failure_scratch_first_error_capture_errors"] = first_error_errors
                    wait, wait_errors = capture_wait_attribution(elf, qmp, capture_stack)
                    result["failure_wait_attribution"] = wait
                    result["failure_wait_attribution_capture_errors"] = wait_errors
                    if legacy_retirement_state_observation.applies(workload):
                        states, state_errors = legacy_retirement_state_observation.capture_legacy_retirement_states(
                            elf, qmp, capture_stack)
                        result["failure_legacy_retirement_states"] = states
                        result["failure_legacy_retirement_state_capture_errors"] = state_errors
            finally:
                qmp.deadline = previous

        def failure_snapshot(marker, phase):
            if "terminal_failure" not in result:
                terminal = {"marker": marker, "phase": phase,
                            "validated_uart_frame": marker.encode("ascii") in serial}
                if terminal["validated_uart_frame"]:
                    detail = terminal_failure_uart_detail(marker, serial)
                    if detail:
                        terminal["validated_uart_detail"] = detail
                result["terminal_failure"] = terminal
            if not terminal_snapshot_attempted:
                try:
                    stop_snapshot()
                except (OSError, ValueError, RuntimeError, TimeoutError) as error:
                    result["terminal_failure_snapshot_error"] = str(error)
            return "guest reported " + marker + " during " + phase

        def checked_capture_serial_read(phase):
            serial_read()
            marker = guest_failure_marker(serial, raw_serial)
            if marker:
                # A partial panic frame cannot send a terminal VM through
                # the ordinary CRC-completion loop until timeout.
                raise ValueError(failure_snapshot(marker, phase))

        def stopped_serial_read():
            checked_capture_serial_read("stopped_uart_capture")

        def running_serial_read():
            checked_capture_serial_read("running_uart_drain")

        try:
            proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=stderr, bufsize=0)
            result["qemu_started"] = True
            deadline = time.monotonic() + timeout
            sock = PipeTransport(proc)
            qmp = Qmp(sock)
            if timing is not None:
                qmp = timing.wrap(qmp)
            require("QMP" in qmp.receive(deadline), "missing QMP greeting")
            result["guest_execution"] = True
            qmp.execute("qmp_capabilities")
            runner = os.environ.get("CYXIA_DYNAMIC_RUNNER")
            if runner in ("github-hosted", "self-hosted"):
                # Wait for QMP's live worker IDs inside the capture deadline.
                # The greeting alone does not guarantee Linux thread names.
                import verify_v0303_realtime_default as rt
                result["qemu_thread_affinity"] = rt.bind_qmp_workers(
                    qmp, proc.pid, deadline, result, dedicated=runner == "self-hosted")
            report_polling_started = False
            while time.monotonic() < deadline:
                serial_read()
                marker = guest_failure_marker(serial, raw_serial)
                if marker:
                    raise ValueError(failure_snapshot(marker, "before_linux_retirement"))
                if not report_polling_started:
                    # This original CRC-checked boot frame is published after
                    # the signed media handoff and business admission. The
                    # report cannot establish success before that same frame,
                    # so avoid active memory-monitor reads during early boot.
                    # UART failure checks, the total deadline and stopped
                    # failure capture remain active throughout this gate.
                    report_polling_started = bool(rows(
                        serial.decode("utf-8", errors="replace").splitlines(),
                        "CYXIA_CONTROL_PLANE"))
                    if not report_polling_started:
                        require(proc.poll() is None, "QEMU exited before Linux retirement")
                        time.sleep(0.05)
                        continue
                observed = read_active_report(qmp, report_location)
                (output / "report-latest.bin").write_bytes(observed)
                if struct.unpack_from("<Q", observed, 16)[0] == 4:
                    control = rows(serial.decode("utf-8", errors="replace").splitlines(),
                                   "CYXIA_CONTROL_PLANE")
                    if not control:
                        # The retired Linux owner and CPU0's bounded log
                        # publisher are independent; wait for the actual boot
                        # state, rather than infer OFF from the host environment.
                        time.sleep(0.05)
                        continue
                    stable = freeze_complete_capture(qmp, stopped_serial_read, decoder, snapshot, deadline,
                                                     running_serial_read=running_serial_read)
                    require(struct.unpack_from("<5Q", stable) == struct.unpack_from("<5Q", observed),
                            "protected process identity/state changed during UART capture")
                    report_reader = verify_report if workload is None else workload.verify_report
                    result["report"] = report_reader(stable)
                    if workload is not None:
                        result["native_reports"] = workload.verify_extra(extra_captures, result["report"])
                    control = rows(serial.decode("utf-8", errors="replace").splitlines(),
                                   "CYXIA_CONTROL_PLANE")
                    require(control == [(0, 0, result["report"]["generation"])],
                            "trial did not establish control-plane OFF at this boot epoch")
                    result["control_plane"] = "off"
                    serial_read()
                    marker = guest_failure_marker(serial, raw_serial)
                    if marker:
                        raise ValueError(failure_snapshot(marker, "before_success"))
                    result["status"] = "PASS"
                    break
                require(proc.poll() is None, "QEMU exited before Linux retirement")
                time.sleep(0.05)
            else:
                raise TimeoutError("protected Linux process did not retire before the capture deadline")
        except (OSError, ValueError, RuntimeError, TimeoutError) as error:
            result["error"] = str(error)
            if qmp and not terminal_snapshot_attempted:
                try:
                    stop_snapshot()
                except (OSError, ValueError, RuntimeError, TimeoutError) as diagnostic_error:
                    result["terminal_failure_snapshot_error"] = str(diagnostic_error)
        finally:
            if qmp:
                try:
                    serial_read()
                except (OSError, ValueError, RuntimeError, TimeoutError):
                    pass
                marker = guest_failure_marker(serial, raw_serial)
                if marker:
                    message = failure_snapshot(marker, "final_capture")
                    if result["status"] == "PASS" or "error" not in result:
                        result["error"] = message
                    result["status"] = "FAIL"
            try:
                if proc:
                    shutdown(proc, qmp)
                    result["qemu_exit"] = proc.returncode
                if sock:
                    sock.close()
                if qmp:
                    (output / "qmp.jsonl").write_text("".join(json.dumps(row) + "\n"
                                                              for row in qmp.transcript))
            finally:
                # Independent diagnostic data, never an acceptance input.
                # Flush after cleanup attempt, including a failed shutdown;
                # no observation file I/O occurs in the command path.
                if timing is not None:
                    result["host_qmp_timing_observation"] = timing.save(output)
    (output / "serial.bin").write_bytes(raw_serial)
    (output / "serial.txt").write_bytes(serial)
    result["transport"] = {"frames": decoder.frames, "lost": decoder.loss,
                           "corrupt": decoder.corrupt, "pending_bytes": len(decoder.buffer)}
    if result["status"] == "PASS":
        control = rows(serial.decode("utf-8", errors="replace").splitlines(),
                       "CYXIA_CONTROL_PLANE")
        if decoder.loss or decoder.corrupt or decoder.buffer:
            result.update(status="FAIL", error="native UART evidence is incomplete or corrupt")
        elif control != [(0, 0, result["report"]["generation"])]:
            result.update(status="FAIL", error="conflicting final control-plane evidence")
        elif guest_failure_marker(serial, raw_serial):
            result.update(status="FAIL", error="guest reported a failure in final capture")
    result["serial_sha256"] = sha256(raw_serial).hexdigest()
    (output / "run.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    make = sub.add_parser("prepare")
    make.add_argument("--output", type=Path, required=True)
    make.add_argument("--clang", type=Path, required=True)
    make.add_argument("--rustc", type=Path, required=True)
    lifecycle = sub.add_parser("sign-lifecycle")
    lifecycle.add_argument("--fixture", type=Path, required=True)
    lifecycle.add_argument("--message", type=Path, required=True)
    verify = sub.add_parser("verify-report")
    verify.add_argument("--report", type=Path, required=True)
    guest = sub.add_parser("run")
    for name in ("qemu", "kernel", "fixture", "output"):
        guest.add_argument("--" + name, type=Path, required=True)
    guest.add_argument("--timeout", type=float, default=30)
    guest.add_argument("--host-qmp-timing", action="store_true",
                       help="record bounded diagnostic host command intervals separately from QMP")
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            receipt = prepare(args.output, args.clang, args.rustc)
            result = {"catalog": receipt["catalog"], "guest_execution": False,
                      "receipt": str(args.output.absolute() / "prepare.json")}
        elif args.command == "sign-lifecycle":
            result = sign_lifecycle(args.fixture, args.message)
        elif args.command == "run":
            result = run(args.qemu, args.kernel, args.fixture, args.output, args.timeout,
                         host_qmp_timing=args.host_qmp_timing)
        else:
            result = verify_report(args.report.read_bytes())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Linux process trial failed: {error}\n")
    print(json.dumps(result, indent=2))
    if result.get("status") == "FAIL":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
