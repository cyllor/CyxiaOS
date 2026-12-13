"""Independent PUBLIC native epoll case for the signed three-process runtime.

The original IPC fixture, its counters, the arena manifest and every retirement
check remain unchanged. This adds a separate compiled guest assertion graph;
it is not a Chromium workflow or a production support declaration.
"""
from hashlib import sha256
from pathlib import Path
import struct

from elf64 import require, symbol
from native_owner_ipc_fixture import IpcWorkload
from native_owner_native_ci import DRIVER as RUNNER, ROOT


DRIVER = Path(__file__).resolve()
EPOLL_FIELDS = ("magic", "version", "calls", "thread_parked_mask",
                "thread_terminal_mask", "arena_parked_mask", "terminals", "eintr")
EPOLL_MAGIC = 0x43595845504F4C31
WAIT_SIGNAL_CALLS = (135, 134, 135, 178, 130, 136, 22, 135, 136, 22, 134, 135)
PPOLL_SIGNAL_CALLS = (135, 134, 135, 178, 130, 136, 73, 135, 136, 134, 135)
# The entire finite graphs are bound below, not only their syscall lists.
# Linker-resolved ADRP/ADD targets and failure branches are normalized only
# after validating the actual target. Other instruction bits remain exact.
SIGNAL_GRAPHS = {
    "epoll_phase10_prefix": """
d2800153 aa1503e0 d2800728 d4000001 b5000000 aa1f03e0 d2800288 d4000001
f100141f 54000001 aa0003f5 aa1503e0 9103c281 d2800022 d2800003 aa1f03e4
d2800105 d28002c8 d4000001 b5000000
""",
    "epoll_wait_signal": """
aa1f03e0 aa1f03e1 91040282 d2800103 d28010e8 d4000001 b5000000 f9408289
b5000009 91008281 00000000 00000000 f9000029 d2800089 f2a08009 f9000429
00000000 00000000 f9000829 d2810009 f9000c29 d2800140 aa1f03e2 d2800103
d28010c8 d4000001 b5000000 d2844009 f9006289 d2800040 91030281 aa1f03e2
d2800103 d28010e8 d4000001 b5000000 d2801648 d4000001 d2800141 d2801048
d4000001 b5000000 f9402289 b5000009 91012280 d2800101 d2801108 d4000001
b5000000 f9402689 f108013f 54000001 910003e9 f9002e89 d28b4c7a d28ef109
9e670120 d28aacca 4e181d40 d2880009 f9006a89 aa1503e0 9103c281 d2800022
d2800023 91034284 d2800105 d28002c8 d4000001 b100101f 54000001 f9402289
f100053f 54000001 910003e9 f9402e8a eb0a013f 54000001 d28b4c69 eb09035f
54000001 4e083c09 d28ef10a eb0a013f 54000001 4e183c09 d28aacca eb0a013f
54000001 aa1f03e0 aa1f03e1 91042282 d2800103 d28010e8 d4000001 b5000000
f9408689 d284400a eb0a013f 54000001 91012280 d2800101 d2801108 d4000001
b5000000 f9402689 b5000009 aa1503e0 9103c281 d2800022 d2800003 aa1f03e4
d2800105 d28002c8 d4000001 b5000000 f9402289 f100053f 54000001 a9027e9f
a9037e9f d2800140 91008281 aa1f03e2 d2800103 d28010c8 d4000001 b5000000
d2800040 91040281 aa1f03e2 d2800103 d28010e8 d4000001 b5000000 a9047e9f
a9057e9f a90c7e9f f9006a9f a9107e9f
""",
    "epoll_signal_handler": """
f100281f 54000001 00000000 00000000 aa1f03e0 aa1f03e1 91014362 d2800103
d28010e8 d4000001 b5000000 f9402b69 d289400a eb0a013f 54000001 f9402369
b5000009 91000529 f9002369 d29bd5ba 4f05e4a0 d65f03c0
""",
    "epoll_signal_restorer": "d2801168 d4000001 14000000",
    "epoll_failure": "aa0003e9 aa1303e0 b3607d33 d2800bc8 d4000001 14000000",
    "ppoll_wait_signal": """
aa1f03e0 aa1f03e1 91040282 d2800103 d28010e8 d4000001 b5000000 f9408289
b5000009 91008281 00000000 00000000 f9000029 d2800089 f2a08009 f9000429
00000000 00000000 f9000829 d2804009 f9000c29 d2800180 aa1f03e2 d2800103
d28010c8 d4000001 b5000000 d2850009 f9006289 d2800040 91030281 aa1f03e2
d2800103 d28010e8 d4000001 b5000000 d2801648 d4000001 d2800181 d2801048
d4000001 b5000000 f9402289 b5000009 91012280 d2800101 d2801108 d4000001
b5000000 f9402689 f120013f 54000001 910003e9 f9002e89 d2896e5a d2911329
9e670120 d28cceea 4e181d40 d2800089 f9006a89 91028280 52800049 b9000009
52800029 b9000409 d2800021 9102c282 f900005f d2800029 d36cad29 f9000449
91034283 d2800104 d2800928 d4000001 b100101f 54000001 f9402289 f100053f
54000001 79414e89 35000009 910003e9 f9402e8a eb0a013f 54000001 d2896e49
eb09035f 54000001 4e083c09 d291132a eb0a013f 54000001 4e183c09 d28cceea
eb0a013f 54000001 aa1f03e0 aa1f03e1 91042282 d2800103 d28010e8 d4000001
b5000000 f9408689 d285000a eb0a013f 54000001 91012280 d2800101 d2801108
d4000001 b5000000 f9402689 b5000009 f9402289 f100053f 54000001 a9027e9f
a9037e9f d2800180 91008281 aa1f03e2 d2800103 d28010c8 d4000001 b5000000
d2800040 91040281 aa1f03e2 d2800103 d28010e8 d4000001 b5000000 a9047e9f
a9057e9f a90a7e9f a90b7e9f a90c7e9f f9006a9f a9107e9f
""",
    "ppoll_signal_handler": """
f100301f 54000001 00000000 00000000 aa1f03e0 aa1f03e1 91014362 d2800103
d28010e8 d4000001 b5000000 f9402b69 d281408a eb0a013f 54000001 f9402369
b5000009 91000529 f9002369 d297ddfa 4f02e740 d65f03c0
""",
    "ppoll_signal_restorer": "d2801168 d4000001 14000000",
}
SIGNAL_GRAPHS = {name: tuple(int(word, 16) for word in words.split())
                 for name, words in SIGNAL_GRAPHS.items()}
SIGNAL_ADDRESSES = {
    "epoll_wait_signal": ((10, 9, "epoll_signal_handler"),
                          (16, 9, "epoll_signal_restorer")),
    "epoll_signal_handler": ((2, 27, "storage"),),
    "ppoll_wait_signal": ((10, 9, "ppoll_signal_handler"),
                          (16, 9, "ppoll_signal_restorer")),
    "ppoll_signal_handler": ((2, 27, "storage"),),
}
# Frozen static branch graph: deterministic epoll checks execute before any
# child exists, then one further epoll wait consumes the Renderer response.
# These are source/code-identity checks, not dynamic syscall counts.
SETUP_CALLS = (
    20, 25, 21, 22,                         # create/CLOEXEC/ADD/finite timeout
    64, 22, 22,                            # LT repeats without consuming data
    21, 22, 22,                            # ET emits once
    63, 64, 22, 22,                        # drain/refill creates another edge
    21, 22, 22, 21, 22, 22,                # ONESHOT and MOD rearm
    57, 20, 22, *WAIT_SIGNAL_CALLS,         # empty epfd reuse and real EINTR
    *PPOLL_SIGNAL_CALLS,                   # independent nr73 frame restoration
    21, 22,                               # ADD and invalid maxevents
    135, 22, 22, 135, 22, 21,              # bad-size/valid mask, restore, MOD rearm
    22, 22, 22,                           # failed copyout preserves ONESHOT
    63, 21, 22, 21, 22, 21,                # drain, DEL and new target
)
CALLS = (
    29, 29, 222, 59, 199,
    *SETUP_CALLS,
    73, 211, 57, 57, 29, 57,
    22,  # Browser waits for the peer in a different protected address space.
    73, 63, 215, 73, 212, 260, 94,
    29, 172, 173, 222, 212, 29, 260, 93,
    29, 29, 173, 25, 199, 222, 73, 212, 25, 25, 222, 222, 222, 57, 222,
    215, 211, 64, 93,
)

# All nr22 calls are in the single Browser path, with no loop or child nr22.
# The full CALLS tuple otherwise remains a static, not dynamic, call count.
EPOLL_CALLS = 24
require(CALLS.count(22) == EPOLL_CALLS, "epoll lifecycle oracle differs from the guest graph")


def branch_target(word, pc, bits, shift):
    displacement = (word >> shift) & ((1 << bits) - 1)
    if displacement & (1 << (bits - 1)):
        displacement -= 1 << bits
    return pc + displacement * 4


def signal_graph(raw, parsed, name, failure):
    load = parsed["segments"][0]
    item = symbol(raw, name, [load])
    expected = SIGNAL_GRAPHS[name]
    require(item["size"] == 4 * len(expected)
            and item["va"] + item["size"] <= load["va"] + load["size"],
            "epoll signal graph extent differs: " + name)
    offset = load["offset"] + item["va"] - load["va"]
    code = raw[offset:offset + item["size"]]
    words = struct.unpack("<" + "I" * len(expected), code)
    normalized = list(words)
    for at, register, target in SIGNAL_ADDRESSES.get(name, ()):
        adrp, add = words[at:at + 2]
        require(adrp & 0x9f00001f == 0x90000000 | register
                and add & 0xffc003ff == 0x91000000 | register << 5 | register,
                "epoll signal address construction differs: " + name)
        delta = ((adrp >> 5) & 0x7ffff) << 2 | (adrp >> 29) & 3
        if delta & (1 << 20):
            delta -= 1 << 21
        address = ((item["va"] + at * 4) & ~4095) + delta * 4096 + ((add >> 10) & 4095)
        require(address == symbol(raw, target, parsed["segments"])["va"],
                "epoll signal address targets a different object: " + name)
        normalized[at:at + 2] = [0, 0]
    for at, word in enumerate(words):
        if word & 0xff000010 == 0x54000000 or word & 0x7e000000 == 0x34000000:
            bits, shift = 19, 5
        elif word & 0xfc000000 == 0x14000000:
            bits, shift = 26, 0
        else:
            continue
        require(branch_target(word, item["va"] + at * 4, bits, shift) == failure,
                "epoll signal assertion lost its real failure edge: " + name)
        normalized[at] = word & ~(((1 << bits) - 1) << shift)
    require(tuple(normalized) == expected,
            "epoll signal reachable instruction graph differs: " + name)
    calls = [(words[at - 1] >> 5) & 0xffff
             for at, word in enumerate(words) if at and word == 0xd4000001]
    return item, {"code_sha256": sha256(code).hexdigest(), "svc_numbers": calls,
                  "graph": "EXACT_FINITE_INSTRUCTIONS_AND_RESOLVED_TARGETS"}


class EpollWorkload(IpcWorkload):
    # The shared runner performs source/ELF binding, guest capture and report
    # replay. This module is included separately in its exact source closure.
    judge_file = RUNNER

    def __init__(self, *, target_sdk=None, cxx_sources=None):
        require(target_sdk is None and cxx_sources is None,
                "native epoll assembly does not consume a C++ SDK")
        super().__init__()
        self.case = "runtime-epoll"
        self.phases = 35
        self.source = ROOT / "tools/fixtures/v0303-native-epoll.S"
        self.extra_sources = (*self.extra_sources, DRIVER)
        self.extra_reports["epoll"] = ("V0303_NATIVE_EPOLL_REPORT", 64)

    def contract(self, raw, parsed):
        result = super().contract(raw, parsed)
        load = parsed["segments"][0]
        start = symbol(raw, "_start", [load])
        failure = symbol(raw, "epoll_failure", [load])
        require(failure["va"] == start["va"] + start["size"],
                "epoll signal failure block moved away from the original exit")
        items, graphs = {}, {}
        for name in SIGNAL_GRAPHS:
            items[name], graphs[name] = signal_graph(raw, parsed, name, failure["va"])
        immediate = symbol(raw, "epoll_immediate_mask", [load])
        prefix, signal = items["epoll_phase10_prefix"], items["epoll_wait_signal"]
        handler, restorer = items["epoll_signal_handler"], items["epoll_signal_restorer"]
        ppoll = items["ppoll_wait_signal"]
        ppoll_handler, ppoll_restorer = items["ppoll_signal_handler"], items["ppoll_signal_restorer"]
        main_offset = load["offset"] + start["va"] - load["va"]
        main = struct.unpack("<" + "I" * (start["size"] // 4),
                             raw[main_offset:main_offset + start["size"]])
        phase10 = [i for i, word in enumerate(main) if word == 0xd2800153]
        phase11 = [i for i, word in enumerate(main) if word == 0xd2800173]
        require(len(phase10) == len(phase11) == 1
                and prefix["va"] == start["va"] + phase10[0] * 4
                and prefix["va"] + prefix["size"] == signal["va"]
                and signal["va"] + signal["size"] == ppoll["va"]
                and ppoll["va"] + ppoll["size"] == immediate["va"]
                and immediate["size"] > 0 and immediate["size"] % 4 == 0
                and immediate["va"] + immediate["size"] == start["va"] + phase11[0] * 4,
                "epoll signal graph is not the fallthrough phase-10 path")
        # The prior zero-result check must fall through into phase 10, not
        # branch around the signal path while retaining its dead bytes.
        require(phase10[0] > 1 and main[phase10[0] - 2] == 0xd4000001
                and main[phase10[0] - 1] & 0xff00001f == 0xb5000000
                and branch_target(main[phase10[0] - 1], prefix["va"] - 4, 19, 5) == failure["va"],
                "epoll phase-10 entry is not the original zero-result fallthrough")
        require(failure["va"] + failure["size"] == handler["va"]
                and handler["va"] + handler["size"] == restorer["va"]
                and restorer["va"] + restorer["size"] == ppoll_handler["va"]
                and ppoll_handler["va"] + ppoll_handler["size"] == ppoll_restorer["va"]
                and ppoll_restorer["va"] + ppoll_restorer["size"] == load["va"] + load["size"],
                "epoll signal helper extents are not bound after the success graph")
        result["wait_signal"] = {
            "signal": 10, "handler_deliveries": 1, "wait_timeout_ms": 1,
            "original_mask": 8704, "temporary_mask": 16384, "handler_mask": 18944,
            "entry": "PRE_PENDING_SELF_SIGNAL_BEFORE_FIRST_ENROLLMENT",
            "return_path": "REAL_HANDLER_AND_RT_SIGRETURN",
            "exact_sp_and_integer_fpsimd_restoration": True,
            "ambient_mask_after_cleanup": 0, "scratch_bytes": 272,
            "ordinary_stack": True, "signal_after_parking_covered": False,
            "copy_busy_injected": False,
            "graphs": {name: graph for name, graph in graphs.items() if name.startswith("epoll_")},
        }
        result["ppoll_wait_signal"] = {
            "syscall": 73, "signal": 12, "poll_fd": 2, "handler_deliveries": 1,
            "wait_timeout_ns": 1048576,
            "original_mask": 10240, "temporary_mask": 4, "handler_mask": 2564,
            "entry": "PRE_PENDING_SELF_SIGNAL_BEFORE_FIRST_ENROLLMENT",
            "return_path": "REAL_HANDLER_AND_RT_SIGRETURN",
            "exact_sp_and_integer_fpsimd_restoration": True,
            "restored_register_assertions": ["SP", "x26", "v0.d[0]", "v0.d[1]"],
            "ambient_mask_after_cleanup": 0, "scratch_bytes": 272,
            "ordinary_stack": True, "signal_after_parking_covered": False,
            "copy_busy_injected": False,
            "graphs": {name: graph for name, graph in graphs.items() if name.startswith("ppoll_")},
        }
        result["ppoll_signal_oracle"] = {
            "calls": 1, "eintr": 1, "handler_deliveries": 1,
            "count_semantics": "FINITE_GUEST_PATH_EXPECTATIONS",
            "source": "EXACT_GUEST_ASSERTIONS_AND_ORIGINAL_SUCCESS_RETIREMENT",
            "independent_protected_kernel_counter": False,
            "ipc_completed_poll_counter_unchanged": 4,
            "interpretation": "IPC_REPORT counts completed poll outputs; EINTR is checked by the guest",
        }
        result["immediate_mask_subrange"] = {
            "begin_word": (immediate["va"] - start["va"]) // 4,
            "end_word": phase11[0],
            "host_scope": "PHASE10_IMMEDIATE_MASK_SUBRANGE",
            "host_initial_state": "EMPTY_EPOLL_5_MASK_ZERO_CLEAN_SCRATCH",
            "host_signal_chain_executed": False,
        }
        result["epoll_retirement_oracle"] = {
            "calls": EPOLL_CALLS, "terminals": EPOLL_CALLS, "eintr": 1,
            "source": "V0303_NATIVE_EPOLL_REPORT_AFTER_PHYSICAL_RETIREMENT",
        }
        return result

    def verify_extra(self, captures, protected):
        result = super().verify_extra(captures, protected)
        raw = captures["epoll"]
        require(len(raw) == 64, "incomplete epoll terminal report")
        values = struct.unpack("<8Q", raw)
        require(values == (EPOLL_MAGIC, 1, EPOLL_CALLS, 0, 0, 1, EPOLL_CALLS, 1),
                "epoll must terminate every actual call with exactly one EINTR")
        result["epoll"] = {"status": "PASS", **dict(zip(EPOLL_FIELDS, values, strict=True))}
        return result

    def instruction_contract(self, code):
        require(code and len(code) % 4 == 0, "invalid epoll code extent")
        words = struct.unpack("<" + "I" * (len(code) // 4), code)
        calls = []
        for index, word in enumerate(words):
            if word == 0xD4000001:
                require(index > 0 and words[index - 1] & 0xFFE0001F == 0xD2800008,
                        "epoll SVC must follow MOVZ x8")
                calls.append((words[index - 1] >> 5) & 0xFFFF)
        require(tuple(calls) == CALLS, "epoll compiled syscall graph changed")
        phases = [(word >> 5) & 0xFFFF for word in words
                  if word & 0xFFE0001F == 0xD2800013]
        require(phases == list(range(1, self.phases + 1)),
                "epoll assertion phases changed")
        return {
            "case": self.case,
            "compiled_success_svc_numbers": calls,
            "compiled_success_sha256": sha256(code).hexdigest(),
            "assertion_phases": phases,
            "ordinary_processes": 3,
            "independent_address_spaces": 3,
            "derivation": ["browser:exec:zygote", "zygote:fork:renderer"],
            "epoll_event_bytes": 16,
            "bounded_maxevents": 1,
            "sigmask": "TEMPORARY_8_BYTE_MASK_IMMEDIATE_AND_SIGNAL_FRAME_RESTORE",
            "checks": [
                "epoll_create1 CLOEXEC is a descriptor property",
                "empty epoll wait reaches its finite deadline",
                "level readiness repeats while socket data remains queued",
                "edge delivery occurs once and after a real drain/refill",
                "ONESHOT stays disabled until MOD rearm",
                "full-width u64 caller data survives ADD and MOD",
                "close/reuse of the epoll FD cannot inherit old subscriptions",
                "invalid maxevents, signal-mask size and output address reject",
                "nonzero temporary mask delivers full data and restores the original mask",
                "independent rt_sigprocmask queries compare original and restored masks",
                "pre-pending SIGUSR1 becomes deliverable only through the non-NULL temporary mask",
                "one EINTR reaches a real handler and rt_sigreturn restores the original context",
                "independent nr73 SIGUSR2 EINTR restores mask, exact SP and both FPSIMD halves",
                "ppoll temporary POLLIN/timespec storage is cleared before the original IPC graph",
                "signal cleanup restores the ambient mask, disposition and original scratch",
                "failed output validation does not consume ONESHOT",
                "DEL removes the subscription before retargeting",
                "Browser epoll waits for the Renderer response",
                "original IPC/page/rights/ppoll and pipe-byte assertions remain",
                "three distinct roots physically retire with zero OFD/wait balances",
            ],
            "not_covered": [
                "concurrent epfd close during an enrolled shared-table wait",
                "signal arriving after the epoll wait has parked",
                "signal arriving after ppoll has parked", "target signal-copy busy injection",
                "network sockets", "nested epoll",
                "full dynamic CLI or Chromium execution",
            ],
            "normal_chromium_capacity": False,
            "call_semantics": "STATIC_BRANCH_GRAPH_NOT_DYNAMIC_COUNT",
        }
