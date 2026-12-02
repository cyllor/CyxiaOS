#!/usr/bin/env python3
"""Audit linked AArch64 EL1 FP/SIMD instructions under baseline §§1.2 and 13.2."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

if __package__:
    from . import elf64
    from .check_elf import inspect_elf
    from .doctor import llvm_dir
else:
    import elf64
    from check_elf import inspect_elf
    from doctor import llvm_dir


CONTEXTS = ("cyxia_enter_user", "cyxia_user_return")
ROW = re.compile(r"^\s*([0-9a-f]+):\s+(.+)$", re.IGNORECASE)
INSTRUCTION = re.compile(r"^([0-9a-f]{8})\s+(.+)$", re.IGNORECASE)
LITERAL = re.compile(r"^((?:[0-9a-f]{2}\s+){4})\.word\s+0x[0-9a-f]+$", re.IGNORECASE)
FP_REGISTER = re.compile(r"\b(?:[vqdshbzp]\d+|fpcr|fpsr|fpmr|ffr|za|zt0)\b")


def executable_rows(raw, loads, text, *, with_words=False):
    """Match disassembled words to every file-backed RX load byte in order."""
    segments = sorted((load for load in loads if load["flags"] & 1), key=lambda load: load["va"])
    elf64.require(segments and all(load["va"] % 4 == load["size"] % 4 == 0 for load in segments),
                  "unaligned executable load")
    words = ((load["va"] + i, load["offset"] + i)
             for load in segments for i in range(0, load["size"], 4))
    for line in text.splitlines():
        row = ROW.fullmatch(line)
        if row is None:
            continue
        address, decoded = int(row[1], 16), row[2].strip()
        expected = next(words, None)
        elf64.require(expected is not None and address >= expected[0],
                      "duplicate or unordered executable word")
        elf64.require(address == expected[0], f"missing executable bytes at {expected[0]:#x}")
        offset = expected[1]
        literal = LITERAL.fullmatch(decoded)
        if literal:
            witness = bytes.fromhex(literal[1])
            operation = None
        else:
            instruction = INSTRUCTION.fullmatch(decoded)
            elf64.require(instruction is not None and "<unknown>" not in instruction[2].lower(),
                          f"unrecognized executable word at {address:#x}")
            witness = int(instruction[1], 16).to_bytes(4, "little")
            operation = canonical_instruction(instruction[2])
        elf64.require(raw[offset:offset + 4] == witness, f"disassembly bytes differ at {address:#x}")
        if with_words:
            yield address, operation, int.from_bytes(witness, "little")
        else:
            yield address, operation
    elf64.require(next(words, None) is None, "missing executable bytes at end of disassembly")


def canonical_instruction(instruction):
    text = instruction.lower().split("//", 1)[0].strip()
    text = re.sub(r"\s*<[^>]*>", "", text)
    return re.sub(r",\s*", ",", " ".join(text.split()))


def uses_fp(instruction):
    text = canonical_instruction(instruction)
    mnemonic = text.partition(" ")[0]
    return bool(FP_REGISTER.search(text) or mnemonic.startswith("f") or mnemonic in ("smstart", "smstop"))


def context_sequence(name):
    restoring = name == CONTEXTS[0]
    pair_op = "ldp" if restoring else "stp"
    pairs = []
    for first in range(0, 32, 2):
        offset = f",#{first * 16:#x}" if first else ""
        pairs.append(f"{pair_op} q{first},q{first + 1},[x9{offset}]")
    base = "add x9,x30,#0x130"
    if restoring:
        return ["ldr x9,[x30,#0x330]", "msr fpcr,x9", "ldr x9,[x30,#0x338]", "msr fpsr,x9", base, *pairs]
    return [base, *pairs, "mrs x9,fpcr", "str x9,[x30,#0x330]", "mrs x9,fpsr", "str x9,[x30,#0x338]"]


def context_matches(name, instructions):
    """Check the FP move sequence only; inspect also requires linked control flow."""
    expected = context_sequence(name)
    expected_fp = [insn for insn in expected if uses_fp(insn)]
    actual_fp = [insn for insn in instructions if uses_fp(insn)]
    return expected_fp == actual_fp and any(
        instructions[start:start + len(expected)] == expected
        for start in range(len(instructions) - len(expected) + 1)
    )


def signed(value, bits):
    return (value ^ (1 << (bits - 1))) - (1 << (bits - 1))


def direct_branch(word, address):
    """Decode A64 immediate branch class and target from the linked word."""
    if word & 0x7c000000 == 0x14000000:
        return ("bl" if word & 0x80000000 else "b", address + 4 * signed(word & 0x3ffffff, 26))
    if word & 0xff000010 == 0x54000000:
        return "b.cond", address + 4 * signed((word >> 5) & 0x7ffff, 19)
    if word & 0x7e000000 == 0x34000000:
        return ("cbnz" if word & (1 << 24) else "cbz", address + 4 * signed((word >> 5) & 0x7ffff, 19))
    if word & 0x7e000000 == 0x36000000:
        return ("tbnz" if word & (1 << 24) else "tbz", address + 4 * signed((word >> 5) & 0x3fff, 14))
    return None


def text_branch(operation):
    mnemonic = operation.partition(" ")[0]
    kind = "b.cond" if mnemonic.startswith("b.") else mnemonic
    if kind not in ("b", "bl", "b.cond", "cbz", "cbnz", "tbz", "tbnz"):
        return None
    target = re.search(r"(?:^|[ ,])0x([0-9a-f]+)$", operation)
    return kind, int(target[1], 16) if target else None


def reviewed_words(name, software_pan):
    """Narrow, reviewed user.S shapes, not a general CFG/data-flow verifier.

    All in-routine words are checked so unreviewed integer instructions cannot
    silently change control flow or clobber the guard. Branch displacements are
    fixed relative to the reviewed shape. Only the admission literal is linked
    at a variable displacement. A new shape requires a separate review.
    """
    # Q pair encoding: imm7 is scaled by 16; successive pairs are 32 bytes.
    restoring = name == CONTEXTS[0]
    pairs = [(0xad400000 if restoring else 0xad000000) | (i << 15) |
             ((i + 1) << 10) | (9 << 5) | i for i in range(0, 32, 2)]
    if restoring:
        # Allocate 144-byte frame, preserve x19..x30, DAIF, context and flag.
        words = [0xd10243ff, 0xa90053f3, 0xa9015bf5, 0xa90263f7,
                 0xa9036bf9, 0xa90473fb, 0xa9057bfd, 0xd53b4229,
                 0xf90033e9, 0xd5034fdf, 0xaa0003fe, 0xf90037fe, 0xf90043e1]
        if not software_pan:
            words += [0xf90047e2]  # legacy invalidate flag
        # Guard CPACR, then guard TLS and complete FP restore as one block.
        words += [0xb4000101, 0xd5381049, 0xf9003be9, 0x926ef529,
                  0x9266f529, 0xb26c0529, 0xd5181049, 0xd5033fdf,
                  0xb4000341, 0xd53bd049, 0xf9003fe9, 0xf94097c9,
                  0xd51bd049, 0xf9419bc9, 0xd51b4409, 0xf9419fc9,
                  0xd51b4429, 0x9104c3c9, *pairs]
        # Restore ELR/SPSR/SP_EL0; admission gate must precede ERET.
        words += [0xf9407fc9, 0xd5184029, 0xf94083c9, 0xd5184009,
                  0xf94087c9, 0xd5184109, None, 0xc8dffd29,
                  0xb5000369 if software_pan else 0xb5000249]
        if software_pan:
            words += [0x9240bc49, 0xd5182009, 0xd5033fdf, 0x92503c49,
                      0xd538202a, 0x9240bd4a, 0xaa09014a, 0xd518202a, 0xd5033fdf]
        # Restore x0..x30, ERET; admission closed path is WFE + self-loop.
        words += [0xa9400000 | (i << 15) | ((i + 1) << 10) |
                  (30 << 5) | i for i in range(0, 30, 2)]
        return words + [0xf9407bde, 0xd69f03e0, 0xd503205f, 0x17ffffff]
    words = [0xd5034fdf, 0xf94043ea]  # reload the protected full-width flag
    if not software_pan:
        words += [0xf94047eb, 0xd5382049, 0xb2790129, 0xd5182049,
                  0xd5033fdf, 0xb400008b, 0xd508831f, 0xd5033b9f, 0xd5033fdf]
    # Same guard controls complete FP save and TLS/CPACR restoration.
    words += [0xf94037fe, 0xb40002ca, 0x9104c3c9, *pairs,
              0xd53b4409, 0xf9019bc9, 0xd53b4429, 0xf9019fc9,
              0xb400012a, 0xd53bd049, 0xf90097c9, 0xf9403fe9, 0xd51bd049,
              0xb400008a, 0xf9403be9, 0xd5181049, 0xd5033fdf,
              0xa94053f3, 0xa9415bf5, 0xa94263f7, 0xa9436bf9,
              0xa94473fb, 0xa9457bfd, 0xf94033e9, 0x910243ff,
              0xd51b4229, 0xd65f03c0]
    return words


def reviewed_context(name, rows, software_pan, literals, admission_address):
    expected = reviewed_words(name, software_pan)
    if len(rows) != len(expected):
        return False
    for (address, word), want in zip(rows, expected):
        if want is None:
            # LDR x9, literal. Check the linked literal pointer, not merely
            # the existence of a textual load of an unspecified address.
            target = address + 4 * signed((word >> 5) & 0x7ffff, 19)
            if (word & 0xff00001f != 0x58000009 or target % 8 or
                    target not in literals or target + 4 not in literals or
                    (literals[target] | (literals[target + 4] << 32)) != admission_address):
                return False
        elif word != want:
            # The existing caller passes a Boolean widened to u64. Accept the
            # equivalent W-register guard only for that Boolean; this local
            # subcheck does not establish all callers or exception provenance.
            if want not in (0xb4000341, 0xb40002ca) or word != (want & 0x7fffffff):
                return False
    return True


def direct_edge_errors(edges, operations, bounds):
    errors = []
    for address, owner, target in edges:
        if operations.get(target) is None:
            errors.append(f"non-instruction direct target {address:#x}->{target:#x}")
        for name, span in bounds.items():
            if owner != name and span["va"] < target < span["va"] + span["size"]:
                errors.append(f"external direct edge into {name} interior {address:#x}->{target:#x}")
    return errors


def inspect(raw, disassembly):
    loads = inspect_elf(raw)["loads"]
    bounds = {}
    for name in CONTEXTS:
        try:
            bounds[name] = elf64.symbol(raw, name, loads)
        except ValueError as error:
            if str(error) != f"missing symbol {name}":
                raise
    elf64.require(all(span["size"] > 0 and span["size"] % 4 == span["va"] % 4 == 0
                      for span in bounds.values()), "invalid FP context transition size")
    elf64.require(all(any(load["flags"] & 1 and load["va"] <= span["va"] and
                            span["va"] + span["size"] <= load["va"] + load["size"]
                            for load in loads) for span in bounds.values()),
                  "FP context not entirely file-backed executable bytes")
    spans = sorted((span["va"], span["va"] + span["size"]) for span in bounds.values())
    elf64.require(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "overlapping FP contexts")
    routines = {name: [] for name in bounds}
    routine_words = {name: [] for name in bounds}
    literals = {}
    operations = {}
    edges = []
    direct_mismatch = []
    instruction_count = literal_count = outside_count = 0
    violations = []
    for address, operation, word in executable_rows(raw, loads, disassembly, with_words=True):
        owner = next((name for name, span in bounds.items()
                      if span["va"] <= address < span["va"] + span["size"]), None)
        operations[address] = operation
        if operation is None:
            literals[address] = word
            elf64.require(owner is None, "literal inside FP context transition")
            literal_count += 1
            continue
        instruction_count += 1
        branch = direct_branch(word, address)
        if branch != text_branch(operation):
            direct_mismatch.append(f"branch decoding disagreement at {address:#x}")
        if branch is not None:
            edges.append((address, owner, branch[1]))
        if owner is not None:
            routines[owner].append(operation)
            routine_words[owner].append((address, word))
        elif uses_fp(operation):
            outside_count += 1
            if len(violations) < 32:
                violations.append({"address": f"{address:#x}", "instruction": operation})
    mismatch = [name for name in CONTEXTS if bounds and not context_matches(name, routines.get(name, []))]
    # Bind direct external edges to symbol entry addresses; reject any target
    # that is not a decoded instruction, including literal data.
    direct_mismatch.extend(direct_edge_errors(edges, operations, bounds))
    reviewed = []
    if set(bounds) == set(CONTEXTS):
        admission = elf64.symbol(raw, "EXCEPTION_ADMISSION_CLOSED", loads)["va"]
        reviewed = [pan for pan in (False, True) if all(
            reviewed_context(name, routine_words[name], pan, literals, admission)
            for name in CONTEXTS)]
        if len(reviewed) != 1:
            direct_mismatch.append("unreviewed FP transition word or control-flow shape")
    elif bounds:
        direct_mismatch.append("incomplete FP transition pair")
    context_status = "FAIL" if mismatch else "PASS" if bounds else "NOT_RUN"
    direct_status = "FAIL" if direct_mismatch else "PASS" if bounds else "NOT_RUN"
    return {"status": "FAIL" if violations or mismatch or direct_mismatch else context_status,
            "outside_context_policy": "FAIL" if violations else "PASS", "context_state_moves": context_status,
            "instruction_count": instruction_count, "elf_mapping_literal_words": literal_count,
            "fp_outside_context_count": outside_count, "fp_outside_context_sample": violations,
            "context_fp_operations": {name: sum(map(uses_fp, ops)) for name, ops in routines.items()},
            "context_sequence_mismatch": mismatch,
            "context_direct_control_flow": direct_status,
            "direct_branch_count": len(edges),
            "direct_control_flow_mismatch_count": len(direct_mismatch),
            "direct_control_flow_mismatch_sample": direct_mismatch[:32],
            "reviewed_software_pan": reviewed[0] if len(reviewed) == 1 else None,
            "unproved": ["indirect branch/return targets", "caller and exception flag/frame provenance",
                         "hardware FP isolation and asynchronous exception interleavings"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--elf-sha256", required=True)
    parser.add_argument("--objdump-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = args.elf.read_bytes()
    objdump = llvm_dir() / "llvm-objdump"
    elf64.require(sha256(raw).hexdigest() == args.elf_sha256, "ELF SHA-256 differs from pinned input")
    elf64.require(sha256(objdump.read_bytes()).hexdigest() == args.objdump_sha256,
                  "llvm-objdump SHA-256 differs from pinned input")
    args.output.mkdir(parents=True, exist_ok=False)
    command = [str(objdump), "--disassemble", "--disassemble-zeroes", "--mcpu=cortex-a53", str(args.elf)]
    summary = {"scope": "linked-el1-fp-audit-subcheck", "related_ids": ["M08", "A06"],
               "proof_class": "STATIC_EL1", "formal_verdict": False, "status": "FAIL",
               "elf_sha256": args.elf_sha256, "objdump_sha256": args.objdump_sha256,
               "argv": command, "checker_sha256": sha256(Path(__file__).read_bytes()).hexdigest()}
    try:
        disassembly = subprocess.check_output(command, timeout=60)
        (args.output / "objdump.txt").write_bytes(disassembly)
        summary["disassembly_sha256"] = sha256(disassembly).hexdigest()
        elf64.require(sha256(args.elf.read_bytes()).hexdigest() == args.elf_sha256,
                      "ELF changed during audit")
        summary.update(inspect(raw, disassembly.decode("utf-8")))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        summary["error"] = str(error)
    result = json.dumps(summary, indent=2) + "\n"
    (args.output / "summary.json").write_text(result, encoding="utf-8")
    print(result, end="")
    return int(summary["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
