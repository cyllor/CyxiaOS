#!/usr/bin/env python3
"""Verify recorded guest outcomes and re-run the final native report decoders."""
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from native_browser_runtime_fixture import BrowserWorkload, SegmentedWorkload
from native_dynamic_sdk_fixture import DynamicWorkload, PUBLIC_KEY, verify_signature
from native_owner_ipc_fixture import IpcWorkload
from native_owner_arena_fixture import LABEL as GROUP_LABEL


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def unpack(archive, root, expected):
    with zipfile.ZipFile(archive) as z:
        raw = z.read("inventory.json")
        require(sha256(raw).hexdigest() == expected, "inventory")
        files = json.loads(raw)
        require(sorted(z.namelist()) == sorted([*files, "inventory.json"]), "member set")
        for name, key in files.items():
            path = (root / name).resolve()
            require(path.is_relative_to(root), name)
            data = z.read(name)
            require(sha256(data).hexdigest() == key, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(data)


def metadata(elf):
    header = struct.pack("<QQ", 0x4359584D45544131, 1)
    require(elf.count(header) == 1, "ambiguous metadata")
    used, limit = struct.unpack_from("<QQ", elf, elf.index(header) + len(header))
    return dict(bytes=used, limit=limit, available=limit-used)


def verify_trace(root, data):
    checks = root / "checks"
    record = read(checks / "cpu-trace-window.json")
    raw = checks / "cpu-trace-v1.qemu.log"
    guest = root / "volume-v1/guest-trace-v1/run.json"
    require(digest(raw) == record["trace_sha256"], "host trace")
    require(digest(guest) == record["guest_sha256"], "trace guest")
    events = raw.read_text().splitlines()
    for line, event in record["host_events"].items():
        require(events[int(line)-1] == event, line)
    def stamp(line):
        return datetime.fromisoformat(events[line-1].split()[0])
    for name, start in [("submit_to_return_callback", 3838), ("reset_to_return_callback", 4298)]:
        require(round((stamp(4299)-stamp(start)).total_seconds()*1e6) == data["trace"][name], name)


def verify_joint(root, data):
    checks = root / "checks"
    joint = checks / "joint"
    elf = (checks / "joint8.elf").read_bytes()
    require(metadata(elf) == data["joint"]["metadata"], "combined kernel")
    policy = sha256((joint / "offline-config.bin").read_bytes()).digest()
    package = sha256((joint / "linux-process.elf").read_bytes()).digest()
    owner = (checks / "joint-owner.bin").read_bytes()
    bundle = (joint / "dynamic-sdk-manifest.bin").read_bytes()
    require(owner[:8] == b"CYXGRP01" and bundle[:8] == b"CYXDSDK3", "domains")
    require(owner[48:80] == bundle[88:120] == package, "bootstrap")
    verify_signature(PUBLIC_KEY, GROUP_LABEL + policy + package + sha256(owner).digest(),
                     (checks / "joint-owner.sig").read_bytes())
    verify_signature(PUBLIC_KEY, b"CYXIA-DYNAMIC-SDK-BUNDLE-V3\0" + policy + bundle,
                     (joint / "dynamic-sdk-manifest.sig").read_bytes())
    require(b"::signed_segments_cannot_transfer_a_single_owners_loader_to_a_group ... ok" in
            (checks / "core-joint.log").read_bytes(), "group isolation test")


def workload_for(feature, inputs):
    if feature == "v0303-segmented-runtime-trial":
        return SegmentedWorkload({}, resident_pages=inputs["workload_contract"]["resident_pages"])
    if feature == "v0303-native-ipc-trial":
        return IpcWorkload()
    if feature == "v0303-browser-runtime-trial":
        return BrowserWorkload({})
    require(feature == "v0303-dynamic-runtime-trial", feature)
    return DynamicWorkload({})


def verify_capture(path, row, attempt, data, workload):
    receipt = path / "run.json"
    j = read(receipt)
    require(digest(receipt) == attempt["run_sha256"] and j["status"] == attempt["status"], receipt)
    require(j["production_acceptance"] is False and j["guest_execution"] is True
            and j["feature"] == row["feature"] and j["kernel"]["sha256"] == row["kernel_sha256"]
            and j["qemu"]["sha256"] == data["qemu_sha256"]
            and j["seed"]["image_sha256"] == attempt["seed_sha256"]
            and (j.get("diagnostic") or {}).get("finished_ns") == attempt["last_finished_ns"]
            and (j.get("last_report") or {}).get("exit_code") == attempt["exit_code"], path)
    if j.get("serial_sha256"):
        require(digest(path / "serial.bin") == j["serial_sha256"], path)
    if j["status"] == "FAIL":
        require(j["error"] == attempt["error"], path)
        deadlines = re.findall(r"V020_SIGNED_RESIDENT_DEADLINE a=0 b=(\d+) c=(\d+)",
                               (path / "serial.txt").read_text())
        require([int(end)-int(due) for end, due in deadlines] == attempt.get("cpu0_late_ns", []), path)
        if "file_snapshot" in attempt:
            snap = attempt["file_snapshot"]
            custody = j["native_observations"]["dynamic-file-custody"]
            custody = custody.get("observation", custody)
            require(all(custody[k] == v for k, v in snap.items()), path)
            raw = (path / "native-dynamic-file-custody.bin").read_bytes()
            require(list(struct.unpack("<16Q", raw)[12:]) ==
                    [snap[k] for k in ("issued", "admitted", "completed", "client_acks")], path)
        return "failed"
    require(j["status"] == "PASS" and j["qemu_exit"] == 0 and j["control_plane"] == "off", path)
    if "read_issued_admitted_completed_acked" in attempt:
        counters = list(struct.unpack("<16Q", (path / "native-dynamic-file-custody.bin").read_bytes())[12:])
        require(counters == attempt["read_issued_admitted_completed_acked"]
                and counters[0] > 0 and len(set(counters)) == 1, path)
    if workload is None:
        return "intermediate_pass"
    report = workload.verify_report((path / "report.bin").read_bytes())
    native = workload.verify_extra(workload.read_extra_captures(path), report)
    require(report == j["report"] and native == j["native_reports"], path)
    if "resident" in attempt:
        require(native["browser-resident"] == attempt["resident"], path)
    if "ipc" in attempt:
        require(all(native["ipc"][k] == v for k, v in attempt["ipc"].items())
                and native["arena"]["retired_processes"] == attempt["retired_processes"], path)
    if "dynamic-sdk" in native:
        actual = native["dynamic-sdk"]["observation"]
        for field in ("mapped_mask", "read_calls", "map_calls", "stdout_hex",
                      "live_vm_pages", "live_fds", "live_leases", "pending"):
            require(actual[field] == attempt[field], field)
    return "current_pass"


def verify(root, data):
    verified = set()
    outcomes = {"current_pass": 0, "intermediate_pass": 0, "failed": 0}
    for label, row in data["runs"].items():
        folder = root / label
        inputs = folder / "source-inputs.json"
        elf = (folder / "kernel.elf").read_bytes()
        require(digest(inputs) == row["source_manifest_sha256"]
                and sha256(elf).hexdigest() == row["kernel_sha256"]
                and metadata(elf) == row["metadata"], label)
        workload = None
        if row["exact_final_sources"]:
            if digest(inputs) not in verified:
                sources = read(inputs)
                require(len(sources) == data["source_count"], "input count")
                for name, expected in sources.items():
                    source = (ROOT / name).resolve()
                    require(source.is_relative_to(ROOT) and digest(source) == expected, name)
                verified.add(digest(inputs))
            prepared = read(folder / "fixture/prepare.json")
            require(prepared["test_signing_key"] == "PUBLIC_RFC8032_SECTION_7_1_TEST_VECTOR_1"
                    and prepared["production_authority"] is False, label)
            workload = workload_for(row["feature"], prepared)
            catalog = folder / "fixture/catalog"
            workload.validate_inputs(catalog, prepared, elf)
            lifecycle = (catalog / "lifecycle-packages.sig").read_bytes()
            verify_signature(PUBLIC_KEY, (folder / "lifecycle-message.bin").read_bytes(), lifecycle)
            require(lifecycle in elf, "lifecycle")
            if isinstance(workload, SegmentedWorkload):
                loader = workload.rows[1]
                require(loader["offset"] < 8 << 20 < loader["offset"] + loader["bytes"], label)
        for attempt in row["attempts"]:
            kind = verify_capture(folder / attempt["capture"], row, attempt, data, workload)
            outcomes[kind] += 1
    require(len(verified) == 1 and outcomes["current_pass"] > 0, "missing final captures")
    verify_trace(root, data)
    verify_joint(root, data)
    print(json.dumps(dict(outcomes=outcomes, captures=sum(outcomes.values()),
                          source_count=data["source_count"], guest_rerun=False,
                          production_acceptance=False, chromium_execution=False)))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: replay.py runtime-evidence.zip")
    data = read(HERE / "measurements.json")
    with tempfile.TemporaryDirectory(prefix="runtime-replay-") as tmp:
        root = Path(tmp).resolve()
        unpack(Path(sys.argv[1]), root, data["inventory_sha256"])
        verify(root, data)
