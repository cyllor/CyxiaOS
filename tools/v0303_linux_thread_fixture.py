#!/usr/bin/env python3
"""Independent signed EL0 thread trial using the existing Linux QEMU transport."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import v0303_linux_process_fixture as process
from v0303_linux_process_fixture import ROOT, require


class ThreadWorkload:
    case = "linux-thread"
    feature = process.FEATURE
    input_kind = "ISOLATED_NATIVE_LINUX_THREAD_TEST_INPUT"
    run_kind = "NATIVE_QEMU_PROTECTED_LINUX_THREAD"
    judge_file = Path(__file__).resolve()
    source = ROOT / "tools/fixtures/v0303-linux-thread.S"
    extra_sources = (judge_file,)
    extra_reports = {"cleared-tid": ("V0303_LINUX_CLEARED_TID", 24)}
    calls = (172, 178, 220, 221, 260, 222, 96, 96, 96, 94)

    def compile(self, clang, linker, output):
        with tempfile.TemporaryDirectory(prefix="cyx-thread-") as directory:
            obj, script = Path(directory) / "thread.o", Path(directory) / "thread.ld"
            script.write_text(process.native_fixture.LINKER, encoding="ascii")
            commands = [
                [str(clang), "--target=aarch64-none-elf", "-c", str(self.source), "-o", str(obj)],
                [str(linker), "-flavor", "gnu", "-m", "aarch64elf", "-pie", "-z",
                 "max-page-size=4096", "-T", str(script), str(obj), "-o", str(output)],
            ]
            for command in commands:
                subprocess.run(command, check=True, timeout=60)
        raw = output.read_bytes()
        parsed = process.decode(raw)
        return parsed, commands, self.contract(raw, parsed)

    def contract(self, raw, parsed):
        require((parsed["kind"], parsed["machine"], parsed["entry"]) == (3, 183, 4096)
                and len(parsed["segments"]) == 1, "expected a static AArch64 PIE")
        load = parsed["segments"][0]
        require((load["type"], load["flags"], load["align"]) == (1, 5, 4096)
                and 0 < load["mem"] and load["va"] + load["mem"] <= 65536,
                "thread trial image exceeds the bounded executable layout")
        start = process.symbol(raw, "_start", [load])
        require(start["va"] == parsed["entry"] and start["size"] > 0
                and start["size"] % 4 == 0, "invalid thread entry")
        offset = load["offset"] + start["va"] - load["va"]
        code = raw[offset:offset + start["size"]]
        words = struct.unpack("<" + "I" * (start["size"] // 4), code)
        calls = []
        for index, word in enumerate(words):
            if word == 0xd4000001:
                require(index and words[index - 1] & 0xffe0001f == 0xd2800008,
                        "expected MOVZ x8 before every SVC")
                calls.append((words[index - 1] >> 5) & 0xffff)
        phases = [(word >> 5) & 0xffff for word in words if word & 0xffe0001f == 0xd2800013]
        require(tuple(calls) == self.calls and phases == list(range(1, 12)),
                "compiled thread workload changed")
        return {"compiled_success_svc_numbers": calls, "assertion_phases": phases,
                "compiled_success_sha256": sha256(code).hexdigest(), "vm_requests": 1,
                "necessary_mapping_faults": 1, "clear_tid_bytes": 4}

    def task_grant(self):
        return process.native_fixture.TASK_GRANT

    def prepare_catalog(self, catalog):
        return {"signed_grant": process.identity(catalog / "business-task-services.bin"),
                "signature": process.identity(catalog / "business-task-services.sig")}

    def validate_inputs(self, catalog, prepared, kernel):
        require(prepared.get("feature") == self.feature and prepared.get("production_authority") is False
                and prepared.get("guest_execution") is False
                and (catalog / "offline-ed25519-pubkey.bin").read_bytes() == process.PUBLIC_KEY,
                "invalid thread fixture authority")
        for path in (self.source, self.judge_file, Path(process.__file__).resolve()):
            name = str(path.relative_to(ROOT))
            require(prepared["source_sha256"].get(name) == process.identity(path)["sha256"],
                    "thread fixture source changed: " + name)
        grant = (catalog / "business-task-services.bin").read_bytes()
        signature = (catalog / "business-task-services.sig").read_bytes()
        binding = b"".join(sha256((catalog / name).read_bytes()).digest()
                           for name in ("offline-config.bin", "linux-process.elf"))
        process.verify_signature(process.PUBLIC_KEY, process.TASK_SERVICES_LABEL + binding + grant,
                                 signature)
        require(grant == self.task_grant() and grant in kernel and signature in kernel
                and prepared.get("native_inputs") == self.prepare_catalog(catalog)
                and prepared.get("task_service_supply") ==
                process.task_service_supply(self.case, grant, binding, signature),
                "thread trial task-service grant changed")

    def verify_report(self, raw):
        require(len(raw) == process.REPORT_BYTES, "incomplete thread report")
        values = dict(zip(process.REPORT_FIELDS, struct.unpack("<12Q", raw), strict=True))
        require(values["magic"] == process.REPORT_MAGIC and values["version"] == 1
                and values["state"] == 4 and 0 < values["task_id"] <= 0x7fffffff
                and values["generation"] != 0, "missing retired thread identity")
        require(values["exit_code"] == 0, f"thread assertion or terminal exit {values['exit_code']}")
        require(values["syscalls"] == len(self.calls) and values["faults"] >= 1
                and values["request_id"] == 1 and values["pending_resumes"] >= 2,
                "thread trial progress differs from its signed workload")
        require(values["vm_live_pages"] == values["reservations"] == 0,
                "thread trial retains VM obligations")
        return {"status": "PASS", **values}

    def observations(self, captures):
        return {name: {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
                for name, raw in captures.items()}

    def verify_extra(self, captures, report):
        require(set(captures) == {"cleared-tid"} and captures["cleared-tid"] == struct.pack(
            "<3Q", report["task_id"], report["generation"], 4),
            "missing or mismatched protected clear_tid write")
        return {"clear_tid_bytes": 4}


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
    workload = ThreadWorkload()
    try:
        if args.command == "prepare":
            result = process.prepare(args.output, args.clang, args.rustc, workload=workload)
        elif args.command == "run":
            result = process.run(args.qemu, args.kernel, args.fixture, args.output,
                                 args.timeout, workload=workload)
        else:
            report = workload.verify_report(args.report.read_bytes())
            captured = args.report.with_name("native-cleared-tid.bin").read_bytes()
            result = {**report, **workload.verify_extra({"cleared-tid": captured}, report)}
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Linux thread trial failed: {error}\n")
    print(json.dumps(result, indent=2))
    if result.get("status") == "FAIL":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
