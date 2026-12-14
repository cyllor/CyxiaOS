"""PUBLIC three-process AF_UNIX pipe and shared-page rights test for the native IPC trial.

The group manifest, launcher, exact three-root retirement and pipe-use checks
come from the arena fixture. No legacy fixture or acceptance gate is extended.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess

from elf64 import require
from native_owner_arena_fixture import ArenaWorkload
from native_owner_native_ci import ROOT
import v0303_linux_process_fixture as process_fixture


DRIVER = Path(__file__).resolve()
FIELDS = ("magic", "version", "pairs", "sendmsg", "recvmsg", "ppoll",
          "rights_queued", "rights_consumed", "sender_roles", "receiver_roles",
          "renderer_pair_denials", "renderer_shared_imports", "shared_mapping_roles",
          "shared_policy_denials", "shared_badfd_denials", "shared_mapping_admissions",
          "parked_poll_roles", "expired_polls")
EXPECTED = (0x4359584950433031, 3, 1, 2, 2, 4, 2, 2, 5, 5, 1, 1, 5, 2, 3, 2, 1, 1)
CALLS = (29, 29, 222, 59, 199, 73, 211, 57, 57, 29, 57, 73, 63, 215, 73, 212, 260, 94,
         29, 172, 173, 222, 212, 29, 260, 93,
         29, 29, 173, 25, 199, 222, 73, 212, 25, 25, 222, 222, 222, 57, 222, 215, 211, 64, 93)


STOP_FIELDS = ("magic", "version", "origin", "cpu", "actor_id", "epoch", "sequence",
               "window", "reserved_ns", "started_ns", "deadline_ns", "finished_ns",
               "actual_ns", "state", "entered", "continued", "domain_error",
               "worker_x8", "worker_esr", "worker_pc")


def decode_stop(raw):
    require(len(raw) == len(STOP_FIELDS) * 8, "unexpected IPC stop extent")
    report = {"recorded": any(raw), "authoritative": False}
    if not any(raw):
        return report
    values = dict(zip(STOP_FIELDS, struct.unpack("<20Q", raw), strict=True))
    require(values["magic"] == 0x4359584950533031 and values["version"] == 1,
            "incomplete IPC stop record or unknown version")
    require(values["origin"] in (1, 2), "unknown IPC stop origin")
    report.update(values)
    if values["origin"] == 1:
        report["reason"] = "FAILED_SETTLEMENT"
        report["over_budget"] = values["actual_ns"] > values["reserved_ns"]
    else:
        report["reason"] = "WORKER_RETIREMENT"
    return report


class IpcWorkload(ArenaWorkload):
    judge_file = DRIVER
    optional_observation_reports = ArenaWorkload.optional_observation_reports | {"ipc-first-stop"}

    def __init__(self):
        super().__init__()
        self.case = "runtime-ipc"
        self.phases = 28
        self.feature = "v0303-native-ipc-trial"
        self.source = ROOT / "tools/fixtures/v0303-native-ipc.S"
        self.extra_sources = (*self.extra_sources, DRIVER)
        self.extra_reports["ipc"] = ("V0303_NATIVE_IPC_REPORT", len(FIELDS) * 8)
        self.extra_reports["ipc-first-stop"] = ("V0303_NATIVE_IPC_FIRST_STOP", len(STOP_FIELDS) * 8)

    def observations(self, captures):
        result = super().observations(captures)
        try:
            result["ipc_first_stop"] = decode_stop(captures.get("ipc-first-stop", b""))
        except ValueError as error:
            result["ipc_first_stop"] = {"authoritative": False, "decode_error": str(error)}
        return result

    def instruction_contract(self, code):
        require(code and len(code) % 4 == 0, "invalid IPC code extent")
        words = struct.unpack("<" + "I" * (len(code) // 4), code)
        calls = []
        for index, word in enumerate(words):
            if word == 0xD4000001:
                require(index > 0 and words[index - 1] & 0xFFE0001F == 0xD2800008,
                        "IPC SVC must follow MOVZ x8")
                calls.append((words[index - 1] >> 5) & 0xFFFF)
        require(tuple(calls) == CALLS, "IPC compiled syscall graph changed")
        phases = [(word >> 5) & 0xFFFF for word in words if word & 0xFFE0001F == 0xD2800013]
        require(phases == list(range(1, self.phases + 1)), "IPC assertion phases changed")
        return {
            "case": self.case,
            "compiled_success_svc_numbers": calls,
            "compiled_success_sha256": sha256(code).hexdigest(),
            "assertion_phases": phases,
            "ordinary_processes": 3,
            "independent_address_spaces": 3,
            "derivation": ["browser:exec:zygote", "zygote:fork:renderer"],
            "checks": ["AF_UNIX stream inherited through the launch whitelist",
                       "SCM_RIGHTS carries pipe and page in one message, both sender FDs closed",
                       "zygote denied page mapping and ticket consumption",
                       "renderer denied ambient, pipe-backed, executable and post-close page mappings",
                       "renderer checks Browser data then writes through the mapping after FD close",
                       "browser reads renderer data through its original mapping, both unmap",
                       "renderer socketpair denied", "POLLIN in both directions",
                       "browser ppoll parked, timed out, then observed renderer readiness",
                       "renderer verified MSG_CMSG_CLOEXEC and used the received pipe FD",
                       "reply delivered to browser over the reverse stream"],
            "normal_chromium_capacity": False,
            "call_semantics": "STATIC_BRANCH_GRAPH_NOT_DYNAMIC_COUNT",
        }

    def verify_extra(self, captures, protected):
        result = super().verify_extra(captures, protected)
        raw = captures["ipc"]
        require(len(raw) == len(FIELDS) * 8, "incomplete IPC report")
        values = struct.unpack(f"<{len(FIELDS)}Q", raw)
        require(values == EXPECTED, "native endpoint, rights or signed role evidence differs")
        result["ipc"] = {"status": "PASS", **dict(zip(FIELDS, values, strict=True))}
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare")
    for name in ("output", "clang", "rustc"):
        prepare.add_argument("--" + name, type=Path, required=True)
    guest = commands.add_parser("guest")
    for name in ("qemu", "kernel", "fixture", "output"):
        guest.add_argument("--" + name, type=Path, required=True)
    guest.add_argument("--timeout", type=int, default=60)
    verify = commands.add_parser("verify-report")
    verify.add_argument("--capture", type=Path, required=True)
    args = parser.parse_args()
    workload = IpcWorkload()
    try:
        if args.command == "prepare":
            result = process_fixture.prepare(args.output, args.clang, args.rustc, workload=workload)
        elif args.command == "guest":
            result = process_fixture.run(args.qemu, args.kernel, args.fixture, args.output,
                                         args.timeout, workload=workload)
        else:
            report = workload.verify_report((args.capture / "report.bin").read_bytes())
            captures = workload.read_extra_captures(args.capture)
            result = {"status": "PASS", "report": report,
                      "native_reports": workload.verify_extra(captures, report),
                      "native_observations": workload.observations(captures)}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + "\n")
    print(json.dumps(result, indent=2))
    return 1 if result.get("status") == "FAIL" else 0


if __name__ == "__main__":
    raise SystemExit(main())
