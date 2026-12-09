#!/usr/bin/env python3
"""Observe one bounded native ASID/FrameMeta retirement fixture.

The foreground mailbox supplies per-CPU ASID receipts. Terminal CPU-stop
receipts are checked independently and never authorize frame release. Reads
use the owned QMP transport; this runner never writes guest memory/registers.
This is QEMU diagnostic evidence, not production Linux or hardware acceptance.
"""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time

from check_elf import boot_profile, inspect_elf, symbol
from check_chromium_window_maintenance import inspect as inspect_maintenance
from qmp_stdio import PipeTransport
from run_qemu import Qmp
from v020_production_qemu import connect_qmp, sha, shutdown
from verify_chromium_window_native import loaded_bytes, native_argv
from verify_smp import require
from verify_v020_panic_stop import (
    PAGE, RAM_BASE, SCRATCH_FATAL, UART, check_empty_root, stopped_cpus,
    validate_dma_record, validate_record as validate_stop_record, validate_uart,
)
from verify_v020_signed_resident import frame_geometry

HIGH = 0xFFFFFFC000000000
MAGIC = 0x4359584153494401
REQUEST = 0xA5100001
SEED = 0x4153494452455431
FRAME_COUNT = 262144
FRAME_ROW = struct.Struct("<IIQQIIII")
CASES = ("complete", "missing-ack", "stale-request", "stale-generation", "retained-pin")
USER_RX = 0x0020000000000FC3
USER_RW_NX = 0x0060000000000F43
DIRECT_RW_NX = 0x0060000000000703
DIRECT_RO_NX = 0x0060000000000783
PROBE_WORDS = (
    0xD5033A9F, 0xD5088341, 0xD5033B9F, 0xD5033FDF,
    0xD5382009, 0xD538202A, 0xD538204B, 0xD5182000,
    0xAA01014C, 0xD518202C, 0x9278F96C, 0xD518204C,
    0xD5033FDF, 0xD5087842, 0xD5033FDF, 0xD5387400,
    0xD5182009, 0xD518202A, 0xD518204B, 0xD5033FDF, 0xD65F03C0,
)


def validate_probe_instructions(body):
    require(body == struct.pack("<" + "I" * len(PROBE_WORDS), *PROBE_WORDS),
            "ASID probe instructions differ from TLBI/barrier/AT/restoration contract")
    return {"instructions": len(PROBE_WORDS), "tlbi": "aside1is x1",
            "translation_probe": "at s1e0r x2", "stack_or_data_access": False}


def inspect_fixture(raw):
    profile = symbol(raw, "CYXIA_ASID_RETIRE_PROFILE")
    require(profile["size"] == 16, "wrong ASID retirement profile size")
    schema, case = struct.unpack("<2Q", loaded_bytes(raw, profile, 4))
    require(schema == 1 and case < len(CASES), "unknown ASID retirement profile")
    names = (
        "CYXIA_ASID_RETIRE_EVIDENCE", "CYXIA_STOP_EVIDENCE", "CYXIA_DMA_STOP_EVIDENCE",
        "__exception_scratch", "__exception_scratch_end", "cyxia_stop_park", "EXCEPTION_ADMISSION_CLOSED",
        "ram_l3", "high_l1", "__copy_secondary_l1", "__copy_window_l3", "empty_l1", "smp_user_start",
        "smp_user_end", "smp_read", "__stack_base", "__stack_top",
        "cyxia_asid_retire_probe",
    )
    locations = {name: symbol(raw, name) for name in names}
    evidence = names[:3]
    for name in evidence:
        entry = locations[name]
        require(entry["size"] == PAGE and entry["pa"] % PAGE == 0,
                "invalid protected retirement evidence page: " + name)
    require(len({locations[name]["pa"] for name in evidence}) == 3,
            "protected retirement evidence pages alias")
    scratch_bytes = locations["__exception_scratch_end"]["pa"] - locations["__exception_scratch"]["pa"]
    require(scratch_bytes == 4 * PAGE, "incorrect registered exception scratch CPU capacity")
    for name in (*evidence, "__exception_scratch"):
        pa = locations[name]["pa"]
        span = scratch_bytes if name == "__exception_scratch" else PAGE
        require(pa % PAGE == 0 and any(load["flags"] == 6
                and load["pa"] <= pa < pa + span <= load["pa"] + load["mem"]
                for load in inspect_elf(raw)["loads"]),
                "diagnostic read page lacks its exact writable ELF reservation: " + name)
    probe = locations["cyxia_asid_retire_probe"]
    require(probe["size"] == len(PROBE_WORDS) * 4, "incorrect ASID probe code span")
    instructions = validate_probe_instructions(loaded_bytes(raw, probe, 5))
    code, end, read = (locations[name] for name in ("smp_user_start", "smp_user_end", "smp_read"))
    require(code["pa"] % PAGE == 0 and code["va"] % PAGE == 0
            and code["va"] < read["va"] < read["va"] + 12 <= end["va"] <= code["va"] + PAGE,
            "EL0 probe is not within its read-only isolated code page")
    read_bytes = loaded_bytes(raw, {**read, "size": 12}, 4)
    require(read_bytes == struct.pack("<3I", 0xF940002A, 0xD4000021, 0x14000000),
            "EL0 read/SVC probe instructions changed")
    require(boot_profile(raw)["ram_mib"] == 1024, "canonical FrameMeta fixture requires 1 GiB RAM")
    identity = {
        "case": case, "normal": locations["high_l1"]["pa"],
        "secondary_normal": locations["__copy_secondary_l1"]["pa"],
        "empty": locations["empty_l1"]["pa"], "code": code["pa"],
        "stack_base": locations["__stack_base"]["va"],
        "stack_top": locations["__stack_top"]["va"], "ram_mib": 1024,
    }
    return identity, locations, instructions, inspect_maintenance(raw, 1, require_trampoline=True)


def evidence_locations(data, identity, cpus, *, canonical_table):
    """Bound guest-selected read destinations before issuing QMP reads."""
    require(len(data) == PAGE, "truncated or oversized ASID retirement evidence")
    require(cpus in (1, 2, 4), "unsupported ASID retirement CPU topology")
    w = struct.unpack("<512Q", data)
    require(w[:4] == (MAGIC, 1, identity["case"], 10), "retirement evidence identity/stage mismatch")
    require(identity["case"] in range(len(CASES)), "unknown ASID retirement case")
    require(w[4:6] == (cpus, (1 << cpus) - 1), "retirement CPU topology mismatch")
    require(w[13] == canonical_table and canonical_table % PAGE == 0
            and 0x44000000 <= canonical_table < canonical_table + FRAME_COUNT * FRAME_ROW.size <= 0x80000000,
            "canonical FrameMeta identity/range mismatch")
    frames = []
    for i in range(4):
        row = w[192 + i * 16:208 + i * 16]
        pa, index, old_generation, successor, row_pa = row[:5]
        require(0x44000000 <= pa <= 0x80000000 - PAGE and pa % PAGE == 0,
                "dynamic frame lies outside aligned allocatable RAM")
        require(not canonical_table <= pa < canonical_table + FRAME_COUNT * FRAME_ROW.size,
                "dynamic frame aliases the canonical FrameMeta reservation")
        require(index == (pa - RAM_BASE) // PAGE
                and row_pa == canonical_table + index * FRAME_ROW.size,
                "dynamic frame readback is detached from its canonical row")
        require(0 < old_generation < 1 << 64, "dynamic frame lacks an issued generation")
        frames.append({"pa": pa, "index": index, "row_pa": row_pa,
                       "old_generation": old_generation, "successor_generation": successor})
    require(len({frame["pa"] for frame in frames}) == 4, "dynamic frame identities overlap")
    require(w[9] == frames[0]["pa"] and w[49] == frames[1]["pa"] | 3,
            "retirement root or original root link disagrees with dynamic frames")
    return w, frames


def validate_retirement_record(data, fatal_data, pages, frame_rows, aliases, identity, cpus,
                               *, canonical_table, cpu_affinities):
    w, frames = evidence_locations(data, identity, cpus, canonical_table=canonical_table)
    case = identity["case"]
    require(len(fatal_data) == 56 and len(pages) == len(frame_rows) == len(aliases) == 4,
            "incomplete independent retirement readbacks")
    require(all(len(page) == PAGE for page in pages)
            and all(len(row) == FRAME_ROW.size for row in frame_rows)
            and all(len(alias) == 8 for alias in aliases), "short or oversized dynamic frame readback")
    require(w[6:9] == (REQUEST, 0xA510, 7) and w[10:13] == (0xD0, 3, 1),
            "request, space, ASID or CPU generation identity mismatch")
    mask, pending = (1 << cpus) - 1, ((1 << cpus) - 1) ^ (1 << (cpus - 1))
    complete, full_ack = case == 0, case in (0, 4)
    expected_ack = mask if full_ack else pending
    require(w[17:21] == (pending, 4, 8, 0),
            "pending state lacks rejected reclaim/releases and zero-callback exclusion")
    require(w[21:27] == (expected_ack, mask, *([4 if complete else 0] * 4)),
            "ASID ACK/reclamation receipt mismatch; CPU stop is not ASID retirement")
    require(w[14] >= 4 and sum(w[14:17]) <= FRAME_COUNT
            and w[27:30] == (w[14] if complete else w[14] - 4,
                             w[15], w[16] if complete else w[16] + 4),
            "retirement inventory conservation mismatch")
    require(w[30:37] == (1, 1, int(case in (2, 3)), SEED, identity["code"], 0x400000, 0x401000),
            "root disconnect, admission or static EL0 code identity mismatch")
    require(w[39:46] == (int(case == 4), w[16] + 4, w[14] - 4, 1, 1, 0, cpus - 1)
            and w[47:49] == (identity["empty"], 4),
            "retirement retained Pin, window closure or foreground transport mismatch")
    require(not any(w[37:39]) and w[46] == 0 and not any(w[50:64])
            and not any(w[64 + cpus * 16:192]) and not any(w[256:]),
            "unused CPU or reserved retirement evidence is nonzero")
    require(len(cpu_affinities) == cpus and len(set(cpu_affinities)) == cpus,
            "invalid independently observed CPU affinity inventory")
    cpu_records = []
    accepted_mask = 0
    for cpu in range(cpus):
        c = w[64 + cpu * 16:80 + cpu * 16]
        stopped_high_root = identity["normal"] if cpu == 0 else identity["secondary_normal"]
        require(c[:7] == (cpu_affinities[cpu], 1, SEED, 0x56000001,
                          (0xD0 << 48) | w[9], identity["empty"], stopped_high_root),
                "CPU affinity, EL0 access, captured root or stopped roots mismatch")
        missing = case == 1 and cpu == cpus - 1
        if missing:
            require(not any(c[7:15]) and c[15] == 1,
                    "missing ASID participant fabricated a probe or receipt")
        else:
            require(c[7:9] == (REQUEST, 0xD0 << 48) and 0 < c[9] <= c[10],
                    "ASID probe request/operand or ordered timer witness mismatch")
            require(c[11] & 1 and (c[11] >> 1) & 0x3F == 5,
                    "AT S1E0R did not reject the disconnected L1 translation")
            ack_request = REQUEST - int(case == 2 and cpu == cpus - 1)
            ack_generation = 2 if case == 3 and cpu == cpus - 1 else 1
            require(c[12:16] == (ack_request, ack_generation, 1, 3),
                    "ASID acknowledgement request/generation or probe completion mismatch")
            if c[12] == REQUEST and c[13] == 1:
                accepted_mask |= 1 << cpu
        cpu_records.append({
            "cpu": cpu, "affinity": c[0], "cpu_generation": c[1],
            "el0_read": c[2], "el0_esr": c[3], "user_ttbr0": c[4],
            "stopped_ttbr0": c[5], "stopped_ttbr1": c[6],
            "request_observed": c[7], "tlbi_operand": c[8],
            "started_ticks": c[9], "finished_ticks": c[10], "par": c[11],
            "ack_request": c[12], "ack_cpu_generation": c[13],
            "tlbi_probe_completed": bool(c[14]), "stage": c[15],
        })
    require(accepted_mask == w[21] == expected_ack, "ASID ACK mask cannot be reconstructed from matching receipts")
    frame_results = []
    for i, frame in enumerate(frames):
        row = w[192 + i * 16:208 + i * 16]
        pa, old = frame["pa"], frame["old_generation"]
        direct, sealed = pa | DIRECT_RW_NX, pa | DIRECT_RO_NX if i < 3 else 0
        initial_word = identity["code"] | USER_RX if i == 2 else SEED if i == 3 else 0
        require(row[3] == (old + 1 if complete else 0)
                and row[5:] == (direct, sealed, direct if complete else sealed, 1, 1, 0,
                                initial_word, *([int(complete)] * 3), 0),
                "frame generation, alias, reference or reclaim receipt mismatch")
        expected_row = ((0xFFFFFFFF, 0, 0, old + 1, 0, 0, 0, 0) if complete else
                        (0xA510, 27, 7, old, 0 if case == 4 else 1,
                         int(i == 3) if case == 4 else 1, 0, 0))
        actual_row = FRAME_ROW.unpack(frame_rows[i])
        require(actual_row == expected_row, "canonical FrameMeta readback disagrees with retained or reclaimed responsibility")
        require(struct.unpack("<Q", aliases[i])[0] == (direct if complete else sealed),
                "actual direct alias differs from protected retirement state")
        expected_page = [0] * (PAGE // 8)
        if not complete:
            if i == 1:
                expected_page[2] = frames[2]["pa"] | 3
            elif i == 2:
                expected_page[:2] = [identity["code"] | USER_RX, frames[3]["pa"] | USER_RW_NX]
            elif i == 3:
                expected_page[0] = SEED
        require(pages[i] == struct.pack("<512Q", *expected_page),
                "physical frame content disagrees with zeroing or retained table/data evidence")
        frame_results.append({**frame, "kind": ("root", "middle", "leaf", "data")[i],
                              "frame_meta": dict(zip(("owner_slot", "flags", "owner_generation",
                                  "frame_generation", "mapping", "pin", "dma", "share"), actual_row)),
                              "direct_alias": struct.unpack("<Q", aliases[i])[0],
                              "reclaimed": complete, "final_page_zero": not any(pages[i])})
    state, kind, stack, _elr, _esr, _far, reason = struct.unpack("<7Q", fatal_data)
    require((state, kind, reason) == (2, 16, 0x57340000 + case)
            and identity["stack_base"] <= stack <= identity["stack_top"] and stack % 16 == 0,
            "terminal retirement reason or actual EL1 boot stack mismatch")
    return {
        "case": case, "scenario": CASES[case], "request": REQUEST,
        "space": w[7], "space_generation": w[8], "asid": w[10], "asid_generation": w[11],
        "expected_mask": mask, "pending_ack_mask": pending, "accepted_ack_mask": accepted_mask,
        "reclaimed_pages": w[23], "retained_data_pin": w[39], "frames": frame_results,
        "reclaimed_table_pages": 3 if complete else 0,
        "reclaimed_data_pages": 1 if complete else 0,
        "cpus": cpu_records, "window_closed": True, "root_disconnected": True,
        "canonical_table_pa": canonical_table, "transport": "bounded-foreground-mailbox",
        "cpu_stop_used_as_asid_ack": False, "production_linux_retirement_proven": False,
        "hardware_cache_or_realtime_claim": False,
        "inventory_receipt": {"before": list(w[14:17]), "after": list(w[27:30])},
    }


def publication_contract_candidate(result):
    """WP-08 host-side ``v8.publication_contract`` migration-ACK candidate (BR-26).

    Derives the Browser-Port-Plan §5.3.2 candidate protocol record from the already
    validated retirement evidence and re-checks two fail-closed invariants:

    * premature-reclaim — physical frames may only be reclaimed once the full
      publication/retirement ACK set is present and no data Pin is retained;
    * concurrent-rewrite / W^X — a retained frame must never keep a writable direct
      alias (the sealed read-only alias is what makes concurrent rewrite impossible).

    This is CANDIDATE bookkeeping bound to the existing native owners
    (``transitions::TransitionPage``/``Publication`` and
    ``asid_retirement::Retirement``/``CodeLifecycle``); FrameMeta stays the single
    physical authority. It claims no target JIT run, no physical cache evidence and
    no real core migration, and it never promotes a formal gate.
    """
    require(result["reclaimed_pages"] == 0 or (
        result["accepted_ack_mask"] == result["expected_mask"]
        and result["retained_data_pin"] == 0),
        "premature reclaim: frames released without the full ACK set or with a retained Pin")
    for frame in result["frames"]:
        if not frame["reclaimed"] and frame["direct_alias"] != 0:
            require(frame["direct_alias"] & 0x80,
                    "concurrent rewrite: a retained frame keeps a writable direct alias")
    return {
        "binding_key": "v8.publication_contract",
        "status": "CANDIDATE", "runtime_validation": "NOT_RUN", "formal_verdict": False,
        "state_machine": ["WRITABLE_NX", "WRITE_SEALED", "PUBLISHING",
                          "EXECUTABLE", "RETIRING", "RETIRED"],
        "owner_mapping": {
            "descriptor_transition": "security::memory::transitions::TransitionPage",
            "publication_candidate": "security::memory::transitions::Publication",
            "retirement_owner": "security::memory::asid_retirement::Retirement",
            "lifecycle_candidate": "security::memory::asid_retirement::CodeLifecycle",
            "physical_authority": "frame_meta_v0199::Ledger (single authority, no second ledger)",
        },
        "negative_coverage": ["missing-ack", "concurrent-rewrite", "premature-reclaim"],
        "migration_ack": {
            "requirement": "BR-26", "status": "CANDIDATE", "real_core_migration": "NOT_RUN",
            "rule": ("migration re-ACK resets only the publication ACK set bound to the new "
                     "protected CPU generations; the request_id and cumulative retirement/budget "
                     "obligations are never reset (BP-T26-03)"),
        },
        "target_jit_run": False, "physical_cache_evidence": False,
        "guest_memory_or_register_writes": False,
    }


# WP-03 input dependency: ports/chromium/jit_write_inventory.json (delivered,
# schema_version 1). The inventory is a CANDIDATE host source inspection at the
# pinned v8_commit (status CANDIDATE_NOT_FROZEN); the inventory-completeness
# marker lives in source_inventory.json jit_integration_state
# (CANDIDATE_INVENTORY_COMPLETE). This consumer reads the delivered stable
# wp08_interface contract: every junction carries protocol_phase (11-value
# enum), enabled_on_target and a nullable platform_branch (null, or a
# {condition, line, line_sha256} preprocessor anchor). Transitions come from
# the delivered phase_to_transition_hint; native owners below are the real
# transitions.rs/asid_retirement.rs symbols. Final machine encoding and
# transition ownership stay WP-08 CANDIDATE work; no target JIT run is claimed.
JIT_PHASE_OWNERS = {
    "allocate": "transitions::Publication::admit",
    "write": "transitions::Publication::admit/seal (WRITABLE_NX content generation)",
    "seal": "transitions::Publication::seal",
    "publish": "transitions::Publication::begin_publish/complete_publication + TransitionPage",
    "execute": "transitions::Publication::may_execute + TransitionPage",
    "modify": "transitions::Publication::begin_rewrite",
    "patch": "transitions::Publication::begin_rewrite",
    "entry_switch": "transitions::Publication::begin_rewrite",
    "sync": "transitions::Publication + TransitionPage (cache/TLB maintenance)",
    "retire": "asid_retirement::CodeLifecycle + Retirement",
    "metadata": "frame_meta_v0199::Ledger (single physical authority) + protocol bookkeeping",
}
JIT_STATE_MACHINE = ["WRITABLE_NX", "WRITE_SEALED", "PUBLISHING",
                     "EXECUTABLE", "RETIRING", "RETIRED"]


def hex_digest_value(value, length):
    return (isinstance(value, str) and len(value) == length
            and all(char in "0123456789abcdef" for char in value))


def jit_inventory_protocol_binding(inventory):
    """Bind each enabled WP-03 JIT junction to the native publication/retirement owners.

    CANDIDATE consumer of ``v8.jit_write_inventory`` (BA-02) against the delivered
    WP-03 stable interface. Fails closed when the inventory is absent, malformed,
    promoted beyond the CANDIDATE_NOT_FROZEN boundary, or any junction lacks a
    stable field or a native protocol mapping. ``platform_branch`` is nullable by
    contract (e.g. JIT-A01): null means no preprocessor branch, never "unknown".
    Junctions with ``enabled_on_target=false`` are declared out of scope by WP-03
    and skipped here, never silently treated as protected. No target JIT run.
    """
    require(isinstance(inventory, dict), "jit_write_inventory must be an object")
    require(inventory.get("schema_version") == 1,
            "unsupported jit_write_inventory schema_version")
    require(inventory.get("kind") == "v8.jit_write_inventory",
            "not a v8.jit_write_inventory document")
    require(inventory.get("status") == "CANDIDATE_NOT_FROZEN",
            "jit_write_inventory must stay at the delivered CANDIDATE_NOT_FROZEN boundary")
    v8_commit = inventory.get("v8_commit")
    require(hex_digest_value(v8_commit, 40),
            "jit_write_inventory lacks the pinned 40-hex V8 commit")
    interface = inventory.get("wp08_interface")
    require(isinstance(interface, dict), "jit_write_inventory lacks the wp08_interface contract")
    phases = interface.get("protocol_phase_enum")
    require(isinstance(phases, list) and set(phases) == set(JIT_PHASE_OWNERS),
            "wp08_interface protocol_phase_enum differs from the native owner mapping")
    require(interface.get("state_machine_states") == JIT_STATE_MACHINE,
            "wp08_interface state machine differs from the native publication states")
    hints = interface.get("phase_to_transition_hint")
    require(isinstance(hints, dict)
            and all(isinstance(hints.get(phase), str) and hints[phase] for phase in phases),
            "wp08_interface lacks a transition hint for every protocol phase")
    junctions = inventory.get("junctions")
    require(isinstance(junctions, list) and junctions, "jit_write_inventory has no junctions")
    mapped, disabled = [], 0
    for junction in junctions:
        require(isinstance(junction, dict), "junction must be an object")
        for field in ("id", "lifecycle_row", "path", "symbol", "native_obligation"):
            require(isinstance(junction.get(field), str) and junction[field],
                    "junction lacks the stable field " + field)
        require(type(junction.get("line")) is int and junction["line"] > 0,
                "junction line must be a positive integer")
        require(hex_digest_value(junction.get("line_sha256"), 64),
                "junction lacks a 64-hex line_sha256 source anchor")
        phase = junction.get("protocol_phase")
        require(phase in JIT_PHASE_OWNERS,
                "junction protocol_phase has no native owner mapping: " + str(phase))
        require("platform_branch" in junction,
                "junction lacks the nullable platform_branch field")
        branch = junction["platform_branch"]
        if branch is not None:
            require(isinstance(branch, dict)
                    and isinstance(branch.get("condition"), str) and branch["condition"]
                    and type(branch.get("line")) is int and branch["line"] > 0
                    and hex_digest_value(branch.get("line_sha256"), 64),
                    "platform_branch must be null or a condition/line/line_sha256 anchor")
        enabled = junction.get("enabled_on_target")
        require(type(enabled) is bool, "enabled_on_target must be a boolean")
        if not enabled:
            disabled += 1
            continue
        mapped.append({"id": junction["id"], "symbol": junction["symbol"],
                       "line": junction["line"], "path": junction["path"],
                       "platform_branch": branch, "protocol_phase": phase,
                       "lifecycle_row": junction["lifecycle_row"],
                       "protocol_transition": hints[phase],
                       "native_owner": JIT_PHASE_OWNERS[phase]})
    require(mapped, "no enabled junction maps to the native publication/retirement protocol")
    return {
        "dependency": "WP-03 ports/chromium/jit_write_inventory.json",
        "schema": "WP03_WP08_INTERFACE_V1", "binding_key": "v8.jit_write_inventory",
        "status": "CANDIDATE", "target_jit_run": False,
        "v8_commit": v8_commit, "inventory_status": inventory["status"],
        "junctions_total": len(junctions), "junctions_disabled_on_target": disabled,
        "mapped_junctions": mapped,
    }


def jit_inventory_binding_record(path):
    """Consume the WP-03 inventory file for one run receipt (host-side only).

    CANDIDATE only when WP-03's delivered inventory at the given path validates
    against the stable wp08_interface at the CANDIDATE_NOT_FROZEN boundary;
    otherwise the record stays BLOCKED with an explicit reason. Absent,
    unreadable, malformed or promoted input never fabricates a binding and
    never fails the independent QEMU retirement proof. The file digest is bound
    into the record when present so the evidence stays auditable.
    """
    path = Path(path)
    base = {
        "binding_key": "v8.jit_write_inventory",
        "dependency": "WP-03 ports/chromium/jit_write_inventory.json",
        "schema": "WP03_WP08_INTERFACE_V1", "target_jit_run": False,
    }
    if not path.is_file():
        return {**base, "status": "BLOCKED",
                "reason": "WP-03 jit_write_inventory.json not yet delivered"}
    try:
        digest = sha(path)
    except OSError:
        digest = None
    try:
        record = jit_inventory_protocol_binding(json.loads(path.read_bytes()))
    except (OSError, ValueError) as error:
        return {**base, "status": "BLOCKED", "reason": str(error),
                "inventory_sha256": digest}
    return {**record, "inventory_sha256": digest}


def oracle_sources():
    directory = Path(__file__).resolve().parent
    paths = {Path(__file__).resolve()}
    for module in list(sys.modules.values()):
        path = getattr(module, "__file__", None)
        if path:
            path = Path(path).resolve()
            if path.parent == directory and path.suffix == ".py":
                paths.add(path)
    return {path.name: sha(path) for path in sorted(paths)}


def failure_diagnostics(qmp, locations, output, cpus):
    """Best-effort readbacks after failure, under a separate three-second cap.

    The caller retains its original error and FAIL verdict. Only already
    validated ELF-owned physical pages are read; no guest pause/write occurs.
    Each read has its own exception boundary so one unavailable observation
    cannot replace the original failure or discard another useful readback.
    """
    result = {"scope": "READ_ONLY_FAILURE_DIAGNOSTICS", "used_for_acceptance": False,
              "budget_seconds": 3, "captured": {}, "errors": {}}
    if qmp is None:
        result["errors"]["transport"] = "QMP was not initialized"
        return result
    previous_deadline = qmp.deadline
    qmp.deadline = time.monotonic() + 3
    try:
        for name, symbol_name in (("failure-registers.txt", None),
                                  ("failure-scratch.bin", "__exception_scratch"),
                                  ("failure-retirement.bin", "CYXIA_ASID_RETIRE_EVIDENCE")):
            try:
                path = output / name
                if symbol_name is None:
                    text = qmp.execute("human-monitor-command", {"command-line": "info registers -a"})
                    require(isinstance(text, str) and len(text) <= 262144,
                            "oversized failure register dump")
                    path.write_text(text)
                else:
                    pa = locations[symbol_name]["pa"]
                    size = cpus * PAGE if symbol_name == "__exception_scratch" else PAGE
                    require(cpus in (1, 2, 4), "unsupported failure diagnostic CPU count")
                    if symbol_name == "__exception_scratch":
                        require(pa + size <= locations["__exception_scratch_end"]["pa"],
                                "failure scratch read exceeds its ELF reservation")
                    qmp.execute("pmemsave", {"val": pa, "size": size, "filename": str(path)})
                    require(path.is_file() and path.stat().st_size == size,
                            "incomplete failure page readback")
                result["captured"][name] = {"bytes": path.stat().st_size, "sha256": sha(path)}
            except (OSError, TimeoutError, ValueError, RuntimeError) as error:
                result["errors"][name] = str(error)
    finally:
        qmp.deadline = previous_deadline
    return result


def verify(elf, output, qemu_digest, timeout=30, cpus=4, *, qmp_stdio=False):
    require(cpus in (1, 2, 4) and 1 <= timeout <= 120, "invalid ASID retirement run profile")
    elf, output = elf.resolve(), output.resolve()
    raw = elf.read_bytes()
    identity, locations, instructions, maintenance = inspect_fixture(raw)
    binary = shutil.which("qemu-system-aarch64")
    require(binary and sha(Path(binary)) == qemu_digest, "incorrect QEMU executable")
    version = subprocess.check_output([binary, "--version"], text=True, timeout=10).splitlines()[0]
    require(version.startswith("QEMU emulator version 10.2.2"), "unsupported QEMU version")
    sources = oracle_sources()
    output.mkdir(parents=True, exist_ok=False)
    report = {
        "status": "FAIL", "proof_class": "RUNTIME_QEMU", "formal_verdict": False,
        "scope": "bounded-user-asid-retirement-and-canonical-frame-reclamation",
        "vcpu_count": cpus, "elf_sha256": sha(elf), "qemu_sha256": qemu_digest,
        "qemu_version": version, "identity": identity, "probe_machine_code": instructions,
        "maintenance_machine_code": maintenance, "oracle_sources": sources,
        "oracle_sha256": sha(Path(__file__)), "guest_memory_or_register_writes": False,
        "production_linux_retirement_proven": False, "hardware_cache_or_realtime_claim": False,
        "qmp_transport": "stdio" if qmp_stdio else "unix",
    }
    wire, serial = bytearray(), b""
    with tempfile.TemporaryDirectory(prefix="cyx-asid-") as tmp, (output / "qemu-stderr.log").open("wb") as err:
        tmp = Path(tmp)
        socket = str(tmp / "q")
        argv = native_argv(binary, elf, 1024, socket, cpus, qmp_stdio=qmp_stdio)
        report["argv"] = argv
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE if qmp_stdio else None,
                                stdout=subprocess.PIPE if qmp_stdio else subprocess.DEVNULL,
                                stderr=err, bufsize=0)
        qmp = None
        connection = None
        try:
            deadline = time.monotonic() + timeout
            connection = PipeTransport(proc) if qmp_stdio else connect_qmp(proc, socket, deadline)
            qmp = Qmp(connection, deadline=deadline)
            require("QMP" in qmp.receive(deadline), "QMP handshake failed")
            qmp.execute("qmp_capabilities")
            require(len(qmp.execute("query-cpus-fast")) == cpus, "wrong vCPU inventory")
            captures = {}

            def read_memory(pa, size, name, *, stable=False):
                path = output / name
                qmp.execute("pmemsave", {"val": pa, "size": size, "filename": str(path)})
                data = path.read_bytes()
                require(len(data) == size, "short QMP retirement read: " + name)
                if stable:
                    captures[name] = (pa, size, data)
                return data

            def read_page(name, filename, *, stable=False):
                return read_memory(locations[name]["pa"], PAGE, filename, stable=stable)

            def uart():
                encoded = qmp.execute("ringbuf-read", {"device": "cyxlog", "size": 65536, "format": "base64"})
                wire.extend(base64.b64decode(encoded, validate=True))
                require(len(wire) <= 65536, "oversized retirement serial evidence")

            while True:
                require(time.monotonic() < deadline, "native retirement terminal evidence deadline")
                uart()
                stop = read_page("CYXIA_STOP_EVIDENCE", "cpu-stop.bin")
                if struct.unpack_from("<Q", stop, (UART + 4) * 8)[0]:
                    break
                time.sleep(0.01)
            stop = read_page("CYXIA_STOP_EVIDENCE", "cpu-stop.bin", stable=True)
            stopped = validate_stop_record(stop, False, cpus)
            report["cpu_stop"] = stopped
            uart()
            report["owner_uart"], serial = validate_uart(stop, bytes(wire), stopped)
            table, table_bytes, permanent, reservations = frame_geometry(serial.decode("ascii").splitlines())
            report["canonical_frame_table"] = {"pa": table, "bytes": table_bytes,
                                                 "initial_permanent_rows": permanent,
                                                 "reserved_ranges": reservations}
            page = read_page("CYXIA_ASID_RETIRE_EVIDENCE", "retirement.bin", stable=True)
            _, frames = evidence_locations(page, identity, cpus, canonical_table=table)
            # Read only known RAM, excluding canonical boot reservations.
            require(all(not any(start <= frame["pa"] < end for start, end in reservations)
                        for frame in frames), "dynamic retirement frame aliases a boot reservation")
            fatal = read_memory(locations["__exception_scratch"]["pa"] + SCRATCH_FATAL,
                                56, "fault.bin", stable=True)
            pages, rows, aliases = [], [], []
            for i, frame in enumerate(frames):
                pages.append(read_memory(frame["pa"], PAGE, f"frame-{i}.bin", stable=True))
                rows.append(read_memory(frame["row_pa"], FRAME_ROW.size, f"frame-{i}-meta.bin", stable=True))
                alias_pa = locations["ram_l3"]["pa"] + frame["index"] * 8
                aliases.append(read_memory(alias_pa, 8, f"frame-{i}-alias.bin", stable=True))
            report["retirement"] = validate_retirement_record(
                page, fatal, pages, rows, aliases, identity, cpus, canonical_table=table,
                cpu_affinities=[entry["mpidr_affinity"] for entry in stopped["cpus"]])
            report["publication_contract_candidate"] = publication_contract_candidate(report["retirement"])
            report["jit_inventory_binding"] = jit_inventory_binding_record(
                Path(__file__).resolve().parents[1] / "ports/chromium/jit_write_inventory.json")
            require(all(cpu["finished_ticks"] <= stopped["started_ticks"]
                        for cpu in report["retirement"]["cpus"]),
                    "ASID probe receipt postdates terminal CPU-stop admission")
            require(read_memory(locations["EXCEPTION_ADMISSION_CLOSED"]["pa"], 8,
                                "admission.bin", stable=True) == (1).to_bytes(8, "little"),
                    "terminal admission latch remained open")
            require(read_memory(locations["__copy_window_l3"]["pa"], 16,
                                "window-slots.bin", stable=True) == bytes(16),
                    "retirement still has an open copy/table window")
            device = read_page("CYXIA_DMA_STOP_EVIDENCE", "dma-stop.bin", stable=True)
            stopped["owner_uart"] = report["owner_uart"]
            report["dma"] = validate_dma_record(device, stopped, False)
            require(qmp.execute("query-status")["running"], "VM paused before live terminal proof")
            time.sleep(0.02)
            report["terminal_registers_first"] = stopped_cpus(qmp, locations["cyxia_stop_park"], cpus)
            time.sleep(0.02)
            report["terminal_registers_second"] = stopped_cpus(qmp, locations["cyxia_stop_park"], cpus)
            for name, (pa, size, before) in captures.items():
                stable_name = name.removesuffix(".bin") + "-stable.bin"
                require(read_memory(pa, size, stable_name) == before,
                        "retirement evidence changed after terminal stop: " + name)
            report["stable_readbacks"] = sorted(captures)
            report["software_pan_root"] = check_empty_root(
                raw, qmp, output / "pan-root-check.bin", root_dump=output / "pan-empty-root.bin")
            result = report["retirement"]
            expected = (
                f"V0303_ASID_BEGIN a={identity['case']} b={cpus} c={REQUEST}\n".encode(),
                f"V0303_ASID_PENDING a={result['pending_ack_mask']} b=4 c=0\n".encode(),
                f"V0303_ASID_DONE a={result['accepted_ack_mask']} b={result['reclaimed_pages']} c={identity['case']}\n".encode(),
            )
            require(all(serial.count(marker) == 1 for marker in expected)
                    and serial.index(expected[0]) < serial.index(expected[1]) < serial.index(expected[2]),
                    "retirement serial identity or event order mismatch")
            require(elf.read_bytes() == raw and sha(Path(binary)) == qemu_digest
                    and oracle_sources() == sources, "ELF, emulator or retirement oracle sources changed during execution")
            report["inputs_unchanged"] = True
            report["status"] = "PASS"
            shutdown(proc, qmp)
        except (OSError, TimeoutError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            report["status"] = "FAIL"
            report["error"] = str(error)
            report["failure_diagnostics"] = failure_diagnostics(qmp, locations, output, cpus)
        finally:
            if qmp is not None:
                (output / "qmp-transcript.json").write_text(json.dumps(qmp.transcript, indent=2) + "\n")
            shutdown(proc, None)
            if connection is not None:
                connection.close()
    (output / "serial.txt").write_bytes(serial)
    (output / "serial-wire.bin").write_bytes(wire)
    report["artifacts"] = {
        path.name: {"sha256": sha(path), "bytes": path.stat().st_size}
        for path in sorted(output.iterdir()) if path.is_file()
    }
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qemu-sha256", required=True)
    parser.add_argument("--cpus", choices=(1, 2, 4), type=int, default=4)
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--qmp-stdio", action="store_true")
    args = parser.parse_args()
    result = verify(args.elf, args.output, args.qemu_sha256, args.timeout, args.cpus,
                    qmp_stdio=args.qmp_stdio)
    print(json.dumps(result, indent=2))
    return int(result["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
