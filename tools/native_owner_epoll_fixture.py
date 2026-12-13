"""Independent PUBLIC native epoll case for the signed three-process runtime.

The original IPC fixture, its counters, the arena manifest and every retirement
check remain unchanged. This adds a separate compiled guest assertion graph;
it is not a Chromium workflow or a production support declaration.
"""
from hashlib import sha256
from pathlib import Path
import struct

from elf64 import require
from native_owner_ipc_fixture import IpcWorkload
from native_owner_native_ci import DRIVER as RUNNER, ROOT


DRIVER = Path(__file__).resolve()
# Frozen static branch graph: deterministic epoll checks execute before any
# child exists, then one further epoll wait consumes the Renderer response.
# These are source/code-identity checks, not dynamic syscall counts.
SETUP_CALLS = (
    20, 25, 21, 22,                         # create/CLOEXEC/ADD/finite timeout
    64, 22, 22,                            # LT repeats without consuming data
    21, 22, 22,                            # ET emits once
    63, 64, 22, 22,                        # drain/refill creates another edge
    21, 22, 22, 21, 22, 22,                # ONESHOT and MOD rearm
    57, 20, 22, 21, 22,                    # epfd reuse and invalid maxevents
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
            "sigmask": "TEMPORARY_8_BYTE_MASK_IMMEDIATE_RESTORE",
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
                "failed output validation does not consume ONESHOT",
                "DEL removes the subscription before retargeting",
                "Browser epoll waits for the Renderer response",
                "original IPC/page/rights/ppoll and pipe-byte assertions remain",
                "three distinct roots physically retire with zero OFD/wait balances",
            ],
            "not_covered": [
                "concurrent epfd close during an enrolled shared-table wait",
                "temporary-mask EINTR handler and sigreturn restoration",
                "network sockets", "nested epoll",
                "full dynamic CLI or Chromium execution",
            ],
            "normal_chromium_capacity": False,
            "call_semantics": "STATIC_BRANCH_GRAPH_NOT_DYNAMIC_COUNT",
        }
