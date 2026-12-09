#!/usr/bin/env python3
"""Bind the linked AArch64 boot reservation for private window maintenance.

This checks ELF layout and a bounded complete transition instruction shape.
It does not execute the guest or certify live PTE/TLB hardware behavior.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct

if __package__:
    from . import elf64
    from .check_elf import inspect_linked_kernel
else:
    import elf64
    from check_elf import inspect_linked_kernel

PAGE = 4096
ENTRY = 0x40200000
ARRAYS = (
    "__window_bridge_l1",
    "__window_maintenance_l1",
    "__window_maintenance_l2",
    "__window_maintenance_l3",
)
TRANSITION = "cyxia_window_maintenance_exchange"
# Reviewed fixed ABI: x0=N, x1=B, x2=M, x3=one checked maintenance descriptor,
# x4=expected, x5=next. Only x6/x7 are additional caller-saved registers.
# No stack access, call, indirect jump, literal or relocation is admitted.
# The sole conditional branch skips only the one descriptor store. Both paths
# execute the same B/TLBI/N cleanup before returning the observed old word.
TRANSITION_WORDS = (
    0xaa0003e6,  # mov x6, x0
    0xd5033b9f,  # dsb ish
    0xd5182021,  # msr ttbr1_el1, x1 (N -> B)
    0xd5033fdf,  # isb
    0xd508871f,  # tlbi vmalle1 (local, including globals)
    0xd503379f,  # dsb nsh
    0xd5033fdf,  # isb
    0xd5182022,  # msr ttbr1_el1, x2 (B -> M)
    0xd5033fdf,  # isb
    0xf9400067,  # ldr x7, [x3]
    0xeb0400ff,  # cmp x7, x4
    0x54000041,  # b.ne +8 (skip the store; enter common cleanup)
    0xf9000065,  # str x5, [x3]
    0xd5033b9f,  # dsb ish
    0xd5182021,  # msr ttbr1_el1, x1 (M -> B)
    0xd5033fdf,  # isb
    0xd508871f,  # tlbi vmalle1 (retire the maintenance translation)
    0xd503379f,  # dsb nsh
    0xd5033fdf,  # isb
    0xd5182026,  # msr ttbr1_el1, x6 (B -> saved N)
    0xd5033fdf,  # isb
    0xaa0703e0,  # mov x0, x7
    0xd65f03c0,  # ret
)


def transition_span(raw, loads):
    location = elf64.symbol(raw, TRANSITION, loads)
    size = len(TRANSITION_WORDS) * 4
    elf64.require(location["size"] == size and location["va"] % 4 == 0,
                  "maintenance transition symbol has an unreviewed span")
    elf64.require(location["va"] >= 0xffffffc000000000,
                  "maintenance transition is outside the shared high kernel text")
    candidates = [s for s in loads if s["flags"] == 5
                  and s["va"] <= location["va"]
                  and location["va"] + size <= s["va"] + s["size"]]
    elf64.require(len(candidates) == 1, "maintenance transition is not file-backed RX text")
    segment = candidates[0]
    offset = segment["offset"] + location["va"] - segment["va"]
    return location, offset


def inspect_transition(raw, loads, required, disassembly):
    try:
        location, offset = transition_span(raw, loads)
    except ValueError as error:
        if not required and str(error) == "missing symbol " + TRANSITION:
            return {"present": False, "instructions_verified": False,
                    "reason": "this linked profile has no maintenance consumer"}
        raise
    body = raw[offset:offset + location["size"]]
    words = tuple(word for word, in struct.iter_unpack("<I", body))
    elf64.require(words == TRANSITION_WORDS,
                  "maintenance transition instruction shape differs from the reviewed closed exchange")
    disassembly_bound = False
    if disassembly is not None:
        if __package__:
            from .check_v0199_el1_fp import executable_rows
        else:
            from check_v0199_el1_fp import executable_rows
        rows = {address: word for address, _, word in
                executable_rows(raw, loads, disassembly, with_words=True)}
        elf64.require(tuple(rows.get(location["va"] + index * 4)
                            for index in range(len(words))) == words,
                      "maintenance disassembly does not bind the reviewed function bytes")
        disassembly_bound = True
    return {
        "present": True, "instructions_verified": True, "symbol": TRANSITION,
        "va": location["va"], "pa": location["pa"], "bytes": len(body),
        "instruction_count": len(words), "instruction_sha256": hashlib.sha256(body).hexdigest(),
        "route": ["N", "B", "M", "B", "N"],
        "local_vmalle1_count": 2, "ttbr1_write_count": 4,
        "descriptor_loads": 1, "conditional_descriptor_stores": 1,
        "store_base_register": "x3", "store_value_register": "x5",
        "comparison_expected_register": "x4", "return_observed_old_word": True,
        "both_branches_restore_normal_before_return": True,
        "stack_accesses": 0, "calls": 0, "indirect_jumps": 0,
        "disassembly_bytes_bound": disassembly_bound,
        "caller_preconditions": "The Rust authority/path checks must provide exact N/B/M roots and one authorized maintenance descriptor; ELF shape alone does not prove those inputs.",
    }


def inspect(raw: bytes, expected_paths: int, *, require_trampoline: bool = False,
            disassembly: str | None = None) -> dict:
    require = elf64.require
    require(expected_paths in (1, 8), "maintenance path capacity must be 1 or 8")
    layout = inspect_linked_kernel(raw)
    loads = layout["loads"]

    def address(name):
        row = elf64.symbol(raw, name, loads)
        require(row["va"] == row["pa"], "boot symbol is not a fixed physical literal: " + name)
        return row["pa"]

    boot_start = address("__boot_bss_start")
    boot_end = address("__boot_bss_end")
    text_start = address("__text_phys_start")
    readonly_start = address("__window_tables_ro_start")
    readonly_end = address("__window_tables_ro_end")
    require(all(p % PAGE == 0 for p in (boot_start, boot_end, text_start,
                                        readonly_start, readonly_end)),
            "unaligned boot table reservation")
    require(boot_start <= readonly_start < readonly_end <= boot_end <= text_start,
            "window tables leave boot reservation or enter the relocated image")
    reservation = [s for s in loads if s["pa"] <= boot_start < boot_end <= s["pa"] + s["mem"]]
    require(len(reservation) == 1 and reservation[0]["flags"] == 6,
            "boot table reservation is not one writable non-executable ELF load")
    require(address("high_l1") == readonly_start, "readonly range misses the normal root")
    normal_leaf = address("__copy_window_l3")
    require(readonly_start <= normal_leaf < readonly_end and normal_leaf % PAGE == 0,
            "normal window L3 is outside the readonly range")
    if expected_paths > 1:
        require(address("__copy_secondary_l3") == normal_leaf + PAGE,
                "normal secondary L3 ordering changed")

    arrays = []
    previous = normal_leaf + expected_paths * PAGE
    for name in ARRAYS:
        start = address(name)
        end = address(name + "_end")
        require(start == previous and start % PAGE == 0 and end % PAGE == 0,
                "maintenance arrays are not page-aligned contiguous boot tables: " + name)
        require(end - start == expected_paths * PAGE,
                "maintenance array does not match the selected path capacity: " + name)
        require(readonly_start <= start < end <= readonly_end,
                "maintenance array leaves the readonly range: " + name)
        arrays.append({"symbol": name, "start_pa": start, "end_pa": end,
                       "pages": expected_paths})
        previous = end
    require(previous == readonly_end, "readonly range does not end after the maintenance leaves")
    require(address("ram_l3") >= readonly_end + 2 * PAGE,
            "maintenance reservation overlaps device/RAM mapping tables")

    boot_file_end = address("__boot_phys_file_end")
    code = [s for s in loads if s["flags"] == 5 and s["pa"] == ENTRY]
    require(len(code) == 1 and ENTRY < boot_file_end <= ENTRY + PAGE
            and boot_file_end <= code[0]["pa"] + code[0]["size"],
            "physical bootstrap no longer fits the sole executable identity page")
    transition = inspect_transition(raw, loads, require_trampoline, disassembly)
    return {
        "scope": "LINKED_BOOT_WINDOW_MAINTENANCE_LAYOUT",
        "elf_sha256": hashlib.sha256(raw).hexdigest(),
        "linked_elf_kind": layout["linked_elf_kind"],
        "linked_static_inspection_only": True,
        "runtime_relocations_validated": False,
        "maintenance_paths": expected_paths,
        "maintenance_arrays": arrays,
        "added_boot_pages": 4 * expected_paths,
        "added_boot_bytes": 4 * expected_paths * PAGE,
        "readonly_range": {"start_pa": readonly_start, "end_pa": readonly_end},
        "normal_window_l3_pages": [normal_leaf + slot * PAGE for slot in range(expected_paths)],
        "boot_reservation": {"start_pa": boot_start, "end_pa": boot_end},
        "physical_boot_code_bytes": boot_file_end - ENTRY,
        "before_relocated_image": True,
        "provenance": "BOOT_LINKER_RESERVATION_NOT_RUNTIME_LEDGER_HANDLE",
        "runtime_pte_contents_verified": False,
        "transition_instructions_verified": transition["instructions_verified"],
        "transition": transition,
        "guest_execution": False,
        "hardware_tlb_completion_verified": False,
    }


def symbol_value_offset(raw, name, loads):
    """Locate the validated unique symbol for artifact negative controls."""
    elf64.symbol(raw, name, loads)
    header = elf64.decode(raw)
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw,
                                   header["section_offset"] + index * 64)
                for index in range(header["section_count"])]
    matches = []
    for section in sections:
        if section[1] != 2:
            continue
        strings = sections[section[6]]
        table = raw[strings[4]:strings[4] + strings[5]]
        for offset in range(section[4], section[4] + section[5], 24):
            at, _, _, defined, _, _ = struct.unpack_from("<IBBHQQ", raw, offset)
            if defined and table[at:].split(b"\0", 1)[0] == name.encode():
                matches.append(offset + 8)
    elf64.require(len(matches) == 1, "negative control cannot locate one symbol value")
    return matches[0]


def negative_controls(raw, paths):
    """Reject actual ELF mutations using the finite A64 decoder directly.

    No stale objdump text is passed for mutated words, so a byte/disassembly
    mismatch cannot masquerade as a protocol rejection. Mutants are not run.
    """
    baseline = inspect(raw, paths)
    loads = inspect_linked_kernel(raw)["loads"]
    required = baseline["transition"]["present"]
    cases = []

    def reject(name, offset, after, expected_reason):
        changed = bytearray(raw)
        before = changed[offset:offset + len(after)]
        changed[offset:offset + len(after)] = after
        try:
            inspect(bytes(changed), paths, require_trampoline=required)
        except ValueError as error:
            reason = str(error)
            elf64.require(expected_reason in reason,
                          "negative control failed for an unrelated reason: " + name + ": " + reason)
        else:
            raise ValueError("negative control escaped the checker: " + name)
        cases.append({"name": name, "byte_offset": offset,
                      "before_hex": before.hex(), "after_hex": after.hex(),
                      "mutant_sha256": hashlib.sha256(changed).hexdigest(),
                      "rejection": reason, "guest_execution": False,
                      "stale_disassembly_used": False})

    at = symbol_value_offset(raw, "__window_tables_ro_end", loads)
    value, = struct.unpack_from("<Q", raw, at)
    reject("readonly-range-omits-last-maintenance-leaf", at, struct.pack("<Q", value - PAGE),
           "maintenance array leaves the readonly range")
    at = symbol_value_offset(raw, "__window_bridge_l1_end", loads)
    value, = struct.unpack_from("<Q", raw, at)
    reject("bridge-array-loses-one-cpu-page", at, struct.pack("<Q", value - PAGE),
           "maintenance array does not match the selected path capacity")
    at = symbol_value_offset(raw, "__boot_phys_file_end", loads)
    reject("bootstrap-exceeds-identity-page", at, struct.pack("<Q", ENTRY + PAGE + 4),
           "physical bootstrap no longer fits")
    # WP-05 RAM-mapping control table: the direct-map L3 array must stay clear
    # of the device/RAM-L2 pages that follow the readonly maintenance range.
    ro_end_at = symbol_value_offset(raw, "__window_tables_ro_end", loads)
    ro_end, = struct.unpack_from("<Q", raw, ro_end_at)
    at = symbol_value_offset(raw, "ram_l3", loads)
    reject("ram-mapping-overlaps-maintenance-reservation", at,
           struct.pack("<Q", ro_end + PAGE),
           "maintenance reservation overlaps device/RAM mapping tables")
    if required:
        _, offset = transition_span(raw, loads)
        for name, index, word in (
            ("missing-entry-tlbi", 4, 0xd503201f),
            ("missing-exit-tlbi", 16, 0xd503201f),
            ("missing-local-tlbi-completion", 17, 0xd503201f),
            ("restore-maintenance-instead-of-normal-root", 19, 0xd5182022),
            ("write-neighbor-descriptor", 12, 0xf9000465),
            ("conflict-branch-skips-cleanup", 11, 0x54000161),
        ):
            reject(name, offset + index * 4, struct.pack("<I", word),
                   "maintenance transition instruction shape differs")
    return {"scope": "ACTUAL_ELF_CHECKER_NEGATIVE_CONTROLS_NOT_GUEST_EXECUTION",
            "passed": len(cases), "cases": cases}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", required=True, type=Path)
    parser.add_argument("--paths", required=True, type=int, choices=(1, 8))
    parser.add_argument("--require-trampoline", action="store_true")
    parser.add_argument("--disassembly", type=Path,
                        help="optional complete llvm-objdump --disassemble --disassemble-zeroes output")
    parser.add_argument("--self-test", action="store_true",
                        help="reject bounded layout and instruction mutations of this actual ELF")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        raw = args.elf.read_bytes()
        result = {"status": "PASS", **inspect(
            raw, args.paths, require_trampoline=args.require_trampoline,
            disassembly=args.disassembly.read_text() if args.disassembly is not None else None)}
        if args.self_test:
            result["negative_controls"] = negative_controls(raw, args.paths)
    except (OSError, ValueError) as error:
        result = {"status": "FAIL", "scope": "LINKED_BOOT_WINDOW_MAINTENANCE_LAYOUT",
                  "error": str(error), "guest_execution": False}
    encoded = json.dumps(result, indent=2) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded)
    print(encoded, end="")
    return int(result["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
