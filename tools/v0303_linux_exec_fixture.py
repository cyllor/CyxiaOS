#!/usr/bin/env python3
"""Signed static ET_EXEC entry and thread trial using the protected Linux transport."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import v0303_linux_process_fixture as process
from v0303_linux_process_fixture import ROOT, require
from v0303_linux_thread_fixture import ThreadWorkload


BASE = 0x01000000
ENTRY = BASE + 4096
STACK = (0, 0, 0, 3, BASE + 64, 4, 56, 5, 1, 6, 4096, 9, ENTRY, 0, 0)
LINKER = """ENTRY(_start)
PHDRS { text PT_LOAD FILEHDR PHDRS FLAGS(5); }
SECTIONS {
  . = 0x01001000;
  .text : { *(.text) } :text
  .rodata : { *(.rodata) } :text
  /DISCARD/ : { *(.comment .note.GNU-stack) }
}
"""


def entry_check_words(failure, table):
    """Pin both failure branches, the table address and the full 15-word comparison."""
    def b_ne(pc, target):
        return 0x54000001 | (((target - pc) // 4 & 0x7ffff) << 5)

    distance = table - (ENTRY + 16)
    adr_x10 = 0x1000000a | ((distance & 3) << 29) | (((distance >> 2) & 0x7ffff) << 5)
    return (
        0xd2800193, 0x910003e9, 0xf2400d3f, b_ne(ENTRY + 12, failure),  # SP % 16
        adr_x10, 0xd280000b | (len(STACK) << 5),  # table, word count
        0x91000673, 0xf840852c, 0xf840854d,  # advance phase and read both words
        0xeb0d019f, b_ne(ENTRY + 40, failure),  # mismatch exits with current phase
        0xf100056b, b_ne(ENTRY + 48, ENTRY + 24),  # repeat until all match
    )


class ExecWorkload(ThreadWorkload):
    case = "linux-exec"
    input_kind = "ISOLATED_NATIVE_LINUX_EXEC_TEST_INPUT"
    run_kind = "NATIVE_QEMU_PROTECTED_LINUX_EXEC"
    judge_file = Path(__file__).resolve()
    source = ROOT / "tools/fixtures/v0303-linux-exec.S"
    extra_sources = (judge_file, ThreadWorkload.judge_file, ThreadWorkload.source,
                     ROOT / "tools/elf64.py")

    def compile(self, clang, linker, output):
        with tempfile.TemporaryDirectory(prefix="cyx-exec-") as directory:
            obj, script = Path(directory) / "exec.o", Path(directory) / "exec.ld"
            script.write_text(LINKER, encoding="ascii")
            commands = [
                [str(clang), "--target=aarch64-none-elf", "-c", str(self.source), "-o", str(obj)],
                [str(linker), "-flavor", "gnu", "-m", "aarch64elf", "-static", "--no-relax",
                 "-z", "max-page-size=4096", "-T", str(script), str(obj), "-o", str(output)],
            ]
            for command in commands:
                subprocess.run(command, check=True, timeout=60)
        raw = output.read_bytes()
        parsed = process.decode(raw)
        return parsed, commands, self.contract(raw, parsed)

    def contract(self, raw, parsed):
        require(len(raw) <= 65536 and (parsed["kind"], parsed["machine"], parsed["entry"],
                parsed["flags"]) == (2, 183, ENTRY, 0) and raw[7:16] == bytes(9)
                and struct.unpack_from("<Q", raw, 32)[0] == 64 and len(parsed["segments"]) == 1,
                "expected bounded AArch64 ET_EXEC with one PHDR at offset 64")
        load = parsed["segments"][0]
        require((load["type"], load["flags"], load["offset"], load["va"], load["pa"],
                 load["align"]) == (1, 5, 0, BASE, BASE, 4096)
                and 4096 < load["size"] == load["mem"] <= len(raw),
                "expected one RX LOAD covering the ELF headers and entry")
        start, body, table = (process.symbol(raw, name, [load])
                              for name in ("_start", "linux_thread_body", "expected_stack"))
        for i in range(parsed["section_count"]):
            offset = parsed["section_offset"] + i * parsed["section_size"]
            require(struct.unpack_from("<I", raw, offset + 4)[0] in (0, 1, 2, 3),
                    "unexpected section type, dynamic metadata or relocation")
        failure = body["va"] + body["size"]
        expected = entry_check_words(failure, table["va"])
        require(start["va"] == ENTRY and start["size"] == len(expected) * 4
                and body["va"] == ENTRY + start["size"] and body["size"] > 0
                and body["size"] % 4 == 0 and table["va"] == failure + 16
                and table["size"] == len(STACK) * 8
                and table["va"] + table["size"] == BASE + load["size"],
                "unexpected ET_EXEC success, failure or stack-table extent")
        require(struct.unpack_from("<13I", raw, ENTRY - BASE) == expected
                and struct.unpack_from("<4I", raw, failure - BASE)
                == (0xaa1303e0, 0xd2800ba8, 0xd4000001, 0xd4200000)
                and struct.unpack_from("<15Q", raw, table["va"] - BASE) == STACK,
                "compiled SP, argv, envp, auxv or failure checks changed")
        code = raw[body["va"] - BASE:failure - BASE]
        words = struct.unpack("<" + "I" * (len(code) // 4), code)
        calls = []
        for index, word in enumerate(words):
            if word == 0xd4000001:
                require(index and words[index - 1] & 0xffe0001f == 0xd2800008,
                        "expected MOVZ x8 before every SVC")
                calls.append((words[index - 1] >> 5) & 0xffff)
        phases = [(word >> 5) & 0xffff for word in words if word & 0xffe0001f == 0xd2800013]
        require(tuple(calls) == self.calls and phases == list(range(1, 12)),
                "compiled ET_EXEC thread workload changed")
        return {"elf_type": "ET_EXEC", "base": BASE, "entry": ENTRY, "initial_sp_alignment": 16,
                "initial_stack_words": list(STACK), "compiled_success_svc_numbers": calls,
                "assertion_phases": phases, "compiled_success_sha256":
                sha256(raw[ENTRY - BASE:failure - BASE]).hexdigest(),
                "vm_requests": 1, "necessary_mapping_faults": 1, "clear_tid_bytes": 4}

    def validate_inputs(self, catalog, prepared, kernel):
        super().validate_inputs(catalog, prepared, kernel)
        for path in self.extra_sources:
            name = str(path.relative_to(ROOT))
            require(prepared["source_sha256"].get(name) == process.identity(path)["sha256"],
                    "ET_EXEC source changed: " + name)
        require((catalog / "linux-process.sig").read_bytes() in kernel,
                "kernel lacks the exact ET_EXEC signature")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for command, paths in (("prepare", ("output", "clang", "rustc")),
                           ("verify-report", ("report",)),
                           ("run", ("qemu", "kernel", "fixture", "output"))):
        child = sub.add_parser(command)
        for name in paths:
            child.add_argument("--" + name, type=Path, required=True)
        if command == "run":
            child.add_argument("--timeout", type=float, default=30)
    args = parser.parse_args()
    workload = ExecWorkload()
    try:
        if args.command == "prepare":
            result = process.prepare(args.output, args.clang, args.rustc, workload=workload)
        elif args.command == "run":
            result = process.run(args.qemu, args.kernel, args.fixture, args.output,
                                 args.timeout, workload=workload)
        else:
            # The raw report and clear_tid have the same wire format as the PIE
            # thread trial. Only run checks which signed ELF the kernel embeds.
            report = workload.verify_report(args.report.read_bytes())
            captured = args.report.with_name("native-cleared-tid.bin").read_bytes()
            result = {**report, **workload.verify_extra({"cleared-tid": captured}, report),
                      "proof_class": "REPORT_ONLY"}
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Linux ET_EXEC trial failed: {error}\n")
    print(json.dumps(result, indent=2))
    if result.get("status") == "FAIL":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
