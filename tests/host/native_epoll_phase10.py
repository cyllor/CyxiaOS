"""Execute only phase 10's immediate mask/ONESHOT subrange.

This small, fail-closed AArch64 decoder is a fixture-oracle test. It never runs
the kernel or the preceding signal/handler/sigreturn chain. Its explicit
entry assumes an empty epfd=5, zero mask and clean scratch. The new finite
signal graph is separately bound by EpollWaitSignalFixtureTests in the
existing test_native_owner_epoll_fixture module;
production semantics use the actual-source wait/sigreturn Rust harnesses.
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess

from tools.elf64 import decode, symbol
from tools.native_owner_native_ci import RUNTIME_LINKER


SCRATCH = 0x100000
TAG = 0x1234000000000105
SCOPE = "PHASE10_IMMEDIATE_MASK_SUBRANGE"
FAULTS = frozenset((
    "reject-valid-mask", "leak-temporary-mask", "truncate-high-data",
    "drop-readiness-bit", "accept-bad-mask-size", "accept-zero-maxevents",
    "consume-on-bad-output", "drop-mod-rearm", "ignore-oneshot",
))


def require(condition, message):
    # Oracle input checks must remain enabled under Python's optimized mode.
    if not condition:
        raise AssertionError(message)


def compile_fixture(source, directory):
    clang = os.environ.get("CYXIA_CC") or shutil.which("clang")
    linker = shutil.which("ld.lld")
    if not clang or not linker:
        raise AssertionError("compiled epoll fixture test requires clang and ld.lld")
    obj, script, elf = (directory / name for name in ("epoll.o", "epoll.ld", "epoll.elf"))
    script.write_text(RUNTIME_LINKER)
    commands = [
        [clang, "--target=aarch64-none-elf", "-c", str(source), "-o", str(obj)],
        [linker, "-flavor", "gnu", "-m", "aarch64elf", "-pie", "-z",
         "max-page-size=4096", "-T", str(script), str(obj), "-o", str(elf)],
    ]
    for command in commands:
        subprocess.run(command, check=True, capture_output=True, text=True, timeout=60)
    raw = elf.read_bytes()
    parsed = decode(raw)
    load = parsed["segments"][0]
    start = symbol(raw, "_start", [load])
    offset = load["offset"] + start["va"] - load["va"]
    code = raw[offset:offset + start["size"]]
    (directory / "compiled.json").write_text(json.dumps({
        "kind": "COMPILED_FIXTURE_ASSERTION_GRAPH_WITH_CONTROLLED_SYSCALLS",
        "native_execution": False, "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "elf_sha256": hashlib.sha256(raw).hexdigest(), "commands": commands,
    }, indent=2) + "\n")
    return raw, parsed, code


def signed(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


class Phase10:
    """Explicit independent entry; never silently skip a preceding signal."""
    def __init__(self, code, fault=None, *, immediate_word):
        require(code and len(code) % 4 == 0, "invalid compiled phase code extent")
        require(fault is None or fault in FAULTS, "unknown phase fault")
        self.words = struct.unpack("<" + "I" * (len(code) // 4), code)
        positions = lambda n: [i for i, w in enumerate(self.words) if w == 0xD2800013 | n << 5]
        starts, ends = positions(10), positions(11)
        if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
            raise AssertionError("phase 10/11 machine-code boundary is not unique")
        require(type(immediate_word) is int and starts[0] < immediate_word < ends[0]
                and self.words[immediate_word - 1] == 0xa9107e9f
                and self.words[immediate_word] == 0x91038283,
                "explicit immediate-mask entry must start after cleanup at its epoll ADD")
        self.pc, self.end = immediate_word, ends[0]
        self.begin = self.pc
        self.regs = [0] * 31
        self.regs[19] = 10
        self.regs[20], self.regs[21] = SCRATCH, 5
        self.memory = bytearray(272)
        self.zero = False
        self.armed = False
        self.watch = False
        self.mask = 0
        self.fault = fault
        self.calls = []

    def reg(self, n):
        return 0 if n == 31 else self.regs[n]

    def put(self, n, value, bits=64):
        if n != 31:
            self.regs[n] = value & ((1 << bits) - 1)

    def access(self, address, size, value=None):
        offset = address - SCRATCH
        if not 0 <= offset <= len(self.memory) - size:
            raise AssertionError("compiled phase accessed outside original scratch")
        if value is None:
            return int.from_bytes(self.memory[offset:offset + size], "little")
        self.memory[offset:offset + size] = (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little")

    def syscall(self):
        r, nr = self.regs, self.regs[8]
        args = r[:6]
        entry = {"nr": nr, "args": args, "mask_before": self.mask}
        if nr == 21:
            require(r[0] == 5 and r[1] in (1, 3) and r[2] == 3,
                    "unexpected epoll control arguments")
            require(self.access(r[3], 4) == 0x40000001, "unexpected epoll events")
            require(self.access(r[3] + 8, 8) == TAG, "unexpected epoll data")
            self.watch = True
            if r[1] == 1 or self.fault != "drop-mod-rearm":
                self.armed = True
            result = 0
        elif nr == 135:
            require(r[0] == 0 and r[1] == 0 and r[3] == 8,
                    "expected a pure mask query")
            self.access(r[2], 8, self.mask)
            result = 0
        elif nr == 22:
            require(r[0] == 5 and r[3] == 0, "unexpected epoll wait arguments")
            if r[2] == 0:
                result = 0 if self.fault == "accept-zero-maxevents" else -22
            elif r[4] and r[5] != 8 and self.fault != "accept-bad-mask-size":
                result = -22
            elif r[4] and self.fault == "reject-valid-mask":
                result = -95
            elif r[1] == 0:
                if self.fault == "consume-on-bad-output":
                    self.armed = False
                result = -14
            else:
                require(r[2] == 1 and r[1] == SCRATCH + 240,
                        "unexpected epoll output extent")
                old = self.mask
                if r[4]:
                    self.mask = self.access(r[4], 8)
                    entry["temporary_mask"] = self.mask
                if self.watch and self.armed:
                    self.access(r[1], 4, 0 if self.fault == "drop-readiness-bit" else 1)
                    data = TAG & 0xFFFFFFFF if self.fault == "truncate-high-data" else TAG
                    self.access(r[1] + 8, 8, data)
                    if self.fault != "ignore-oneshot":
                        self.armed = False
                    result = 1
                else:
                    result = 0
                if self.fault != "leak-temporary-mask":
                    self.mask = old
        else:
            raise AssertionError("unexpected syscall in compiled phase: " + str(nr))
        entry.update(result=result, mask_after=self.mask)
        self.calls.append(entry)
        self.put(0, result)

    def execute(self):
        scope = {"scope": SCOPE, "signal_chain_executed": False,
                 "initial_state": "EMPTY_EPOLL_5_MASK_ZERO_CLEAN_SCRATCH"}
        for _ in range(512):
            if self.pc == self.end:
                return {**scope, "immediate_checks_completed": True, "calls": self.calls, "mask": self.mask,
                        "ppoll_timespec_after": list(self.memory[176:192])}
            if not self.begin <= self.pc < self.end:
                if self.pc != len(self.words):
                    raise AssertionError("assertion did not branch to the original .Lfailed epilogue")
                return {**scope, "immediate_checks_completed": False, "calls": self.calls,
                        "failure_phase": self.regs[19], "assertion_operand": self.regs[0],
                        "branch_word_index": self.pc}
            word, at = self.words[self.pc], self.pc
            self.pc += 1
            rd, rn, rm = word & 31, (word >> 5) & 31, (word >> 16) & 31
            bits = 64 if word >> 31 else 32
            if word == 0xD4000001:
                self.syscall()
            elif word & 0x7F800000 in (0x52800000, 0x72800000):
                shift, value = ((word >> 21) & 3) * 16, (word >> 5) & 0xFFFF
                value <<= shift
                if word & 0x7F800000 == 0x72800000:
                    value |= self.reg(rd) & ~(0xFFFF << shift)
                self.put(rd, value, bits)
            elif word & 0x1F000000 == 0x11000000:
                value = ((word >> 10) & 4095) << (12 if word & (1 << 22) else 0)
                value = self.reg(rn) - value if word & (1 << 30) else self.reg(rn) + value
                self.put(rd, value, bits)
                if word & (1 << 29):
                    self.zero = value & ((1 << bits) - 1) == 0
            elif word & 0x7FE0FC00 == 0x2A000000:
                # MOV register alias, no general logical execution.
                require(rn == 31, "unsupported logical register instruction")
                self.put(rd, self.reg(rm), bits)
            elif word & 0x1F200000 == 0x0B000000:
                require(word & (1 << 30) and word & (1 << 29) and rd == 31,
                        "expected compare-register instruction")
                require((word >> 10) & 0x3F == 0, "shifted compare is unsupported")
                self.zero = (self.reg(rn) - self.reg(rm)) & ((1 << bits) - 1) == 0
            elif word & 0x3B000000 == 0x39000000:
                size = 1 << ((word >> 30) & 3)
                address = self.reg(rn) + ((word >> 10) & 4095) * size
                if word & (1 << 22):
                    self.put(rd, self.access(address, size), size * 8)
                else:
                    self.access(address, size, self.reg(rd))
            elif word & 0x3F000000 == 0x29000000:
                require((word >> 23) & 3 == 2 and not word & (1 << 22),
                        "expected offset store-pair instruction")
                size, rt2 = (8 if word >> 31 else 4), (word >> 10) & 31
                address = self.reg(rn) + signed((word >> 15) & 127, 7) * size
                self.access(address, size, self.reg(rd))
                self.access(address + size, size, self.reg(rt2))
            elif word & 0xFF000010 == 0x54000000:
                require(word & 15 in (0, 1), "unsupported branch condition")
                if self.zero == (word & 15 == 0):
                    self.pc = at + signed((word >> 5) & 0x7FFFF, 19)
            elif word & 0x7E000000 == 0x34000000:
                zero = self.reg(rd) & ((1 << bits) - 1) == 0
                if zero != bool(word & (1 << 24)):
                    self.pc = at + signed((word >> 5) & 0x7FFFF, 19)
            elif word & 0x7E000000 == 0x36000000:
                bit = ((word >> 31) << 5) | ((word >> 19) & 31)
                zero = not self.reg(rd) & (1 << bit)
                if zero != bool(word & (1 << 24)):
                    self.pc = at + signed((word >> 5) & 0x3FFF, 14)
            else:
                raise AssertionError(f"unsupported phase instruction {word:08x} at word {at}")
        raise AssertionError("compiled phase exceeded its finite instruction allowance")
