#!/usr/bin/env python3
"""Run one isolated window fixture and bind faults to real EL1 evidence.

CPU stop, descriptor closure, translation rejection and table-page retirement
are distinct facts. This verifier never upgrades terminal CPU ACKs into a
window or page-reclamation proof; the callback-fault case must retain its slot.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import closing
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time

from check_elf import boot_profile, inspect_elf, symbol
from check_chromium_window_maintenance import inspect as inspect_maintenance
from run_qemu import Qmp
from qmp_stdio import PipeTransport
from v020_production_qemu import connect_qmp, sha, shutdown
from verify_smp import require
from verify_v020_panic_stop import (
    PAGE, RAM_BASE, SCRATCH_FATAL, UART, check_empty_root, fixture_argv,
    stopped_cpus, validate_dma_record, validate_record, validate_uart,
)

HIGH = 0xFFFFFFC000000000
MAGIC = 0x43595857494E4E01
SUCCESS_REASON = 0x57330000
CASES = (
    "roundtrip", "l3-ro", "copy-closed", "table-closed",
    "maintenance-closed", "bridge-fault", "maintenance-fault", "callback-fault",
)
RW_NX_NG = 0x0060000000000F03
RO_NX_NG = RW_NX_NG | 0x80


def loaded_bytes(raw, location, flags):
    matches = [s for s in inspect_elf(raw)["loads"] if s["flags"] == flags
               and s["va"] <= location["va"]
               and location["va"] + location["size"] <= s["va"] + s["size"]]
    require(len(matches) == 1, "fixture symbol lacks exact file-backed permissions")
    s = matches[0]
    start = s["offset"] + location["va"] - s["va"]
    return raw[start:start + location["size"]]


def inspect_fixture(raw):
    profile = symbol(raw, "CYXIA_WINDOW_NATIVE_PROFILE")
    require(profile["size"] == 16, "wrong native window profile size")
    schema, case = struct.unpack("<2Q", loaded_bytes(raw, profile, 4))
    require(schema == 1 and case < len(CASES), "unknown native window fixture profile")
    locations = {name: symbol(raw, name) for name in (
        "CYXIA_WINDOW_NATIVE_EVIDENCE", "CYXIA_WINDOW_NATIVE_PAGE",
        "CYXIA_STOP_EVIDENCE", "CYXIA_DMA_STOP_EVIDENCE", "__exception_scratch",
        "cyxia_stop_park", "EXCEPTION_ADMISSION_CLOSED", "ram_l3",
        "high_l1", "__copy_window_l2", "__copy_window_l3",
        "__window_bridge_l1", "__window_maintenance_l1",
        "__window_maintenance_l2", "__window_maintenance_l3", "empty_l1",
        "__stack_base", "__stack_top",
    )}
    for name in ("CYXIA_WINDOW_NATIVE_EVIDENCE", "CYXIA_WINDOW_NATIVE_PAGE",
                 "CYXIA_STOP_EVIDENCE", "CYXIA_DMA_STOP_EVIDENCE"):
        row = locations[name]
        require(row["size"] == PAGE and row["pa"] % PAGE == 0,
                "invalid protected fixture page: " + name)
    require(len({locations[n]["pa"] for n in (
        "CYXIA_WINDOW_NATIVE_EVIDENCE", "CYXIA_WINDOW_NATIVE_PAGE",
        "CYXIA_STOP_EVIDENCE", "CYXIA_DMA_STOP_EVIDENCE")}) == 4,
        "protected evidence and fixture pages alias")
    identity = {
        "case": case, "normal": locations["high_l1"]["pa"],
        "bridge": locations["__window_bridge_l1"]["pa"],
        "maintenance": locations["__window_maintenance_l1"]["pa"],
        "leaf": locations["__copy_window_l3"]["pa"],
        "fixture": locations["CYXIA_WINDOW_NATIVE_PAGE"]["pa"],
        "empty": locations["empty_l1"]["pa"],
        "stack_base": locations["__stack_base"]["va"],
        "stack_top": locations["__stack_top"]["va"],
        "load_pc": 0, "store_pc": 0, "root_pc": 0,
    }
    if case:
        # All injection functions share one opt-in input section. Verify its
        # complete machine code; an arbitrary matching PC/marker is inadequate.
        expected = {
            "cyxia_window_test_load": (0xF9400000, 0xD65F03C0),
            "cyxia_window_test_store": (0xF9000001, 0xD65F03C0),
            "cyxia_window_test_root_fault": (
                0xD5033B9F, 0xD5182020, 0xD5033FDF, 0xD508871F,
                0xD503379F, 0xD5033FDF, 0xD5382022, 0xF9000022,
                0xD5033B9F, 0xD420E660, 0x17FFFFFF,
            ),
        }
        for name, words in expected.items():
            row = symbol(raw, name)
            require(row["size"] == len(words) * 4, "fault injection span changed: " + name)
            body = loaded_bytes(raw, row, 5)
            require(body == struct.pack("<" + "I" * len(words), *words),
                    "fault injection instructions changed: " + name)
        for key, site, entry, offset in (
            ("load_pc", "cyxia_window_test_load_fault", "cyxia_window_test_load", 0),
            ("store_pc", "cyxia_window_test_store_fault", "cyxia_window_test_store", 0),
            ("root_pc", "cyxia_window_test_root_brk", "cyxia_window_test_root_fault", 36),
        ):
            identity[key] = symbol(raw, site)["va"]
            require(identity[key] == symbol(raw, entry)["va"] + offset,
                    "fault site detached from injection instruction")
    return identity, locations, inspect_maintenance(raw, 1, require_trampoline=True)


def validate_native_record(data, fatal_data, leaf_data, identity, cpus):
    require(len(data) == PAGE and len(fatal_data) == 56 and len(leaf_data) == 16,
            "truncated or oversized native window evidence")
    w = struct.unpack_from("<32Q", data)
    require(not any(data[256:]) and not any(w[28:]), "native window reserved evidence is nonzero")
    require(w[:3] == (MAGIC, 1, identity["case"]), "native window evidence identity mismatch")
    case = identity["case"]
    require(case in range(len(CASES)), "unknown window case")
    require(cpus in (1, 4) and (w[4], w[5]) == (cpus, 0), "native window CPU topology mismatch")
    require(w[6:11] == tuple(identity[k] for k in ("normal", "bridge", "maintenance", "leaf", "fixture")),
            "native window roots or backing differ from linked symbols")
    require(w[11] == 0x3F and w[27] == 0, "incomplete prelude or unauthorized fault return")
    readonly, writable = identity["fixture"] | RO_NX_NG, identity["fixture"] | RW_NX_NG
    require((w[12], w[13]) == (readonly, writable), "fixture descriptor rights or target mismatch")
    slots = struct.unpack("<2Q", leaf_data)
    if case == 7:
        require(w[3] == 4 and w[14] == writable and slots == (0, writable),
                "callback-fault must preserve its retained lease")
    else:
        require(w[3] == 3 and w[14] == 0 and slots == (0, 0),
                "closed slots lack complete lease exit evidence")
    target = {0: 0, 1: HIGH + identity["leaf"], 2: HIGH + 0x80000000,
              3: HIGH + 0x80001000, 4: HIGH + 0xC0000000, 5: 0, 6: 0,
              7: HIGH + 0x100000000}[case]
    pc = (identity["store_pc"] if case == 1 else identity["load_pc"] if case in (2, 3, 4, 7)
          else identity["root_pc"] if case in (5, 6) else 0)
    root = identity["bridge"] if case == 5 else identity["maintenance"] if case == 6 else identity["normal"]
    require((w[15], w[16], w[17], w[18]) == (target, pc, root, identity["empty"]),
            "fault target, PC, TTBR0 or observed TTBR1 mismatch")
    require(w[19] == 0x3C0 and w[20] & ~0x80 == 0x2B5593519,
            "fault context lacks masked DAIF or fixed translation configuration")
    state, kind, stack, elr, esr, far, reason = struct.unpack("<7Q", fatal_data)
    require(state == 2 and identity["stack_base"] <= stack <= identity["stack_top"]
            and stack % 16 == 0,
            "terminal exception scratch was not sealed on the expected EL1 stack")
    ordinary = case in (1, 2, 3, 4, 7)
    if case == 0:
        require((kind, reason) == (16, SUCCESS_REASON), "positive fixture did not complete its terminal origin")
        require(not any(w[21:27]), "positive fixture encountered ordinary dispatch")
    elif ordinary:
        require((kind, reason) == (16, 44), "normal-root fault bypassed original terminal dispatcher")
        require(w[21:27] == (1, 4, esr, far, elr, root),
                "normal-root fault lacks one exact original dispatch observation")
        require(elr == pc, "fault ELR differs from expected load/store")
        require(far == target, "fault FAR differs from expected inaccessible address")
        fsc = 0x4F if case == 1 else 0x05 if case in (4, 7) else 0x07
        require(esr == 0x96000000 | fsc, "fault ESR is not the expected EL1 permission/translation abort")
    else:
        require((kind, reason) == (4, 0), "B/M exception lacks direct vector termination")
        require(not any(w[21:27]), "B/M exception reached ordinary dispatch")
        require(elr == pc and esr == 0xF2000733, "B/M root BRK ELR or ESR mismatch")
    return {
        "case": case, "scenario": CASES[case], "window_cpu": 0,
        "prelude_mask": w[11], "stage": w[3], "normal_dispatch": ordinary,
        "fault_pc": pc, "fault_target": target, "fault_esr": esr if case else None,
        "observed_ttbr1": root, "observed_ttbr0": w[18],
        "window_closed": case != 7, "retained_descriptor": w[14],
        "translation_rejection_observed": case in (2, 3, 4),
        "table_pages_reclaimed": False, "cpu_stop_used_as_window_ack": False,
        "retirement_scope": "permanently reserved fixture/control pages; no frame reclamation",
    }


def native_argv(binary, elf, ram_mib, socket, cpus, *, qmp_stdio=False):
    argv = fixture_argv(binary, elf, ram_mib, socket, cpus, None, None)
    if qmp_stdio:
        # Only the host command transport changes. UART remains the bounded
        # ring buffer and there is no listening socket or guest memory write.
        require(argv.count("-qmp") == 1, "ambiguous QMP transport endpoint")
        argv[argv.index("-qmp") + 1] = "stdio"
    return argv


def verify(elf, output, qemu_digest, timeout=30, cpus=1, *, qmp_stdio=False):
    require(cpus in (1, 4) and 1 <= timeout <= 120, "invalid native window run profile")
    elf, output = elf.resolve(), output.resolve()
    raw = elf.read_bytes()
    identity, locations, maintenance = inspect_fixture(raw)
    binary = shutil.which("qemu-system-aarch64")
    require(binary and sha(Path(binary)) == qemu_digest, "incorrect QEMU executable")
    version = subprocess.check_output([binary, "--version"], text=True, timeout=10).splitlines()[0]
    require(version.startswith("QEMU emulator version 10.2.2"), "unsupported QEMU version")
    output.mkdir(parents=True, exist_ok=False)
    report = {
        "status": "FAIL", "required_status": "FAIL", "proof_class": "RUNTIME_QEMU", "formal_verdict": False,
        "scope": "isolated-window-lease-and-terminal-fault", "vcpu_count": cpus,
        "elf_sha256": sha(elf), "qemu_sha256": qemu_digest, "qemu_version": version,
        "identity": identity, "maintenance_machine_code": maintenance,
        "oracle_sha256": sha(Path(__file__)), "hardware_cache_or_realtime_claim": False,
        "qmp_transport": "stdio" if qmp_stdio else "unix",
    }
    wire, serial = bytearray(), b""
    with tempfile.TemporaryDirectory(prefix="cyx-window-") as tmp, (output / "qemu-stderr.log").open("wb") as err:
        tmp = Path(tmp)
        socket = str(tmp / "q")
        argv = native_argv(binary, elf, boot_profile(raw)["ram_mib"], socket, cpus, qmp_stdio=qmp_stdio)
        report["argv"] = argv
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE if qmp_stdio else None,
                                stdout=subprocess.PIPE if qmp_stdio else subprocess.DEVNULL,
                                stderr=err, bufsize=0)
        qmp = None
        try:
            deadline = time.monotonic() + timeout
            with closing(PipeTransport(proc) if qmp_stdio else connect_qmp(proc, socket, deadline)) as connection:
                qmp = Qmp(connection, deadline=deadline)
                require("QMP" in qmp.receive(deadline), "QMP handshake failed")
                qmp.execute("qmp_capabilities")
                require(len(qmp.execute("query-cpus-fast")) == cpus, "wrong vCPU inventory")

                def read_memory(pa, size, name):
                    path = output / name
                    qmp.execute("pmemsave", {"val": pa, "size": size, "filename": str(path)})
                    data = path.read_bytes()
                    require(len(data) == size, "short QMP evidence read: " + name)
                    return data

                def read_page(name, filename):
                    return read_memory(locations[name]["pa"], PAGE, filename)

                def uart():
                    encoded = qmp.execute("ringbuf-read", {"device": "cyxlog", "size": 65536, "format": "base64"})
                    wire.extend(base64.b64decode(encoded, validate=True))
                    require(len(wire) <= 65536, "oversized native window serial evidence")

                while True:
                    require(time.monotonic() < deadline, "native window terminal evidence deadline")
                    uart()
                    stop = read_page("CYXIA_STOP_EVIDENCE", "cpu-stop.bin")
                    if struct.unpack_from("<Q", stop, (UART + 4) * 8)[0]:
                        break
                    time.sleep(0.01)
                stop = read_page("CYXIA_STOP_EVIDENCE", "cpu-stop.bin")
                stopped = validate_record(stop, False, cpus)
                report["cpu_stop"] = stopped
                page = read_page("CYXIA_WINDOW_NATIVE_EVIDENCE", "window.bin")
                fatal = read_memory(locations["__exception_scratch"]["pa"] + SCRATCH_FATAL, 56, "fault.bin")
                leaves = read_memory(identity["leaf"], 16, "window-slots.bin")
                report["window"] = validate_native_record(page, fatal, leaves, identity, cpus)
                backing = read_page("CYXIA_WINDOW_NATIVE_PAGE", "fixture-page.bin")
                require(backing[:8] == (0x57494E444F570003).to_bytes(8, "little")
                        and not any(backing[8:]),
                        "actual fixture page lacks bounded native window writes")
                require(read_memory(locations["EXCEPTION_ADMISSION_CLOSED"]["pa"], 8, "admission.bin") == (1).to_bytes(8, "little"),
                        "terminal admission latch remained open")
                # Inspect actual hardware-walk descriptors independently of
                # the guest marker. No host memory writes or QMP pause occur.
                aliases = []
                for name in ("high_l1", "__copy_window_l2", "__copy_window_l3", "__window_bridge_l1",
                             "__window_maintenance_l1", "__window_maintenance_l2", "__window_maintenance_l3"):
                    pa = locations[name]["pa"]
                    leaf_pa = locations["ram_l3"]["pa"] + (pa - RAM_BASE) // PAGE * 8
                    data = read_memory(leaf_pa, 8, "alias-" + name + ".bin")
                    descriptor, = struct.unpack("<Q", data)
                    require(descriptor == pa | (RO_NX_NG & ~(1 << 11)), "control page lacks exact normal RO/NX alias")
                    aliases.append({"symbol": name, "pa": pa, "descriptor": descriptor})
                report["control_page_aliases"] = aliases
                require(qmp.execute("query-status")["running"], "VM paused before live terminal proof")
                time.sleep(0.02)
                report["terminal_registers_first"] = stopped_cpus(qmp, locations["cyxia_stop_park"], cpus)
                time.sleep(0.02)
                report["terminal_registers_second"] = stopped_cpus(qmp, locations["cyxia_stop_park"], cpus)
                require(read_page("CYXIA_WINDOW_NATIVE_EVIDENCE", "window-stable.bin") == page,
                        "fixture evidence changed after terminal stop")
                require(read_memory(identity["leaf"], 16, "window-slots-stable.bin") == leaves,
                        "window descriptors changed after terminal stop")
                require(read_page("CYXIA_STOP_EVIDENCE", "cpu-stop-stable.bin") == stop,
                        "CPU stop result changed after terminal proof")
                report["software_pan_root"] = check_empty_root(
                    raw, qmp, output / "pan-root-check.bin", root_dump=output / "pan-empty-root.bin")
                uart()
                report["owner_uart"], serial = validate_uart(stop, bytes(wire), stopped, split_timing=True)
                expected = (
                    f"V0303_WINDOW_BEGIN a={identity['case']} b={cpus} c=0\n".encode(),
                    f"V0303_WINDOW_PRELUDE a={identity['case']} b=63 c=1\n".encode(),
                    f"V0303_WINDOW_ARM a={identity['case']} b={report['window']['fault_target']} c={report['window']['stage']}\n".encode(),
                )
                require(all(serial.count(marker) == 1 for marker in expected)
                        and serial.index(expected[0]) < serial.index(expected[1]) < serial.index(expected[2]),
                        "native window serial identity or event order mismatch")
                device_record = read_page("CYXIA_DMA_STOP_EVIDENCE", "dma-stop.bin")
                stopped["owner_uart"] = report["owner_uart"]
                report["dma"] = validate_dma_record(device_record, stopped, False)
                require(elf.read_bytes() == raw and sha(Path(binary)) == qemu_digest,
                        "ELF or emulator changed during execution")
                shutdown(proc, qmp)
                # A timing-only violation remains FAIL in the original aggregate.
                # Every independent UART content, CPU, window and DMA check above
                # must succeed before the necessary engineering gate can pass.
                report["required_status"] = "PASS"
                report["status"] = report["owner_uart"]["timing"]["status"]
        except (OSError, TimeoutError, ValueError, RuntimeError) as error:
            report["error"] = str(error)
        finally:
            if qmp is not None:
                (output / "qmp-transcript.json").write_text(json.dumps(qmp.transcript, indent=2) + "\n")
            shutdown(proc, None)
    (output / "serial.txt").write_bytes(serial)
    (output / "serial-wire.bin").write_bytes(wire)
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qemu-sha256", required=True)
    parser.add_argument("--cpus", choices=(1, 4), type=int, default=1)
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--qmp-stdio", action="store_true",
                        help="use this runner's owned subprocess pipes instead of a Unix socket")
    args = parser.parse_args()
    result = verify(args.elf, args.output, args.qemu_sha256, args.timeout, args.cpus,
                    qmp_stdio=args.qmp_stdio)
    print(json.dumps(result, indent=2))
    return int(result["required_status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
