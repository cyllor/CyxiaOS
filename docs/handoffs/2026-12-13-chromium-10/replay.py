#!/usr/bin/env python3
"""Recheck the local fixture archive, including the expected failed trials."""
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

from native_browser_runtime_fixture import (
    BrowserImageWorkload, ChannelWorkload, SegmentedWorkload, ThreadWorkload,
)
from native_dynamic_sdk_fixture import DynamicWorkload, OUTPUT_NAMES, verify_bundle
from native_owner_ipc_fixture import IpcWorkload


def require(ok, name):
    if not ok:
        raise ValueError(str(name))


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def check_case(base, name, info, expected_qemu):
    guest = base / "guest"
    require(digest(guest / "run.json") == info["run_sha256"], name)
    require(digest(base / "source-inputs.json") == info["source_index_sha256"], name)
    run = read(guest / "run.json")
    elf = (base / "kernel.elf").read_bytes()
    require(run["kernel"]["sha256"] == info["kernel_sha256"] == sha256(elf).hexdigest(), name)
    require(run["status"] == info["status"] and run["feature"] == info["feature"], name)
    require(run["guest_execution"] and run["production_acceptance"] is False, name)
    require(run["qemu"]["sha256"] == expected_qemu, name)
    require(run["seed"]["image_sha256"] == info["seed_sha256"], name)
    require(run.get("diagnostic", {}).get("finished_ns") == info["last_finished_ns"], name)
    if run.get("serial_sha256"):
        require(digest(guest / "serial.bin") == run["serial_sha256"], name)
    if "last_turn" in info:
        words = struct.unpack("<9Q", (guest / "diagnostic.bin").read_bytes())
        require(info["last_turn"] == {
            "reserved_ns": words[2], "actual_ns": words[3], "continued": words[8],
        }, name)
    if "elf_bytes" in info:
        require([o["bytes"] for o in run["native_inputs"]["objects"]] == info["elf_bytes"], name)
    if "file_issued_admitted_completed_acked" in info:
        raw = (guest / "native-dynamic-file-custody.bin").read_bytes()
        counters = list(struct.unpack("<16Q", raw)[12:])
        require(counters == info["file_issued_admitted_completed_acked"], name)
        if run["status"] == "PASS":
            require(counters[0] and len(set(counters)) == 1, name)
    if run["status"] == "FAIL":
        serial = (guest / "serial.txt").read_text()
        late = re.findall(r"V020_SIGNED_RESIDENT_DEADLINE a=0 b=(\d+) c=(\d+)", serial)
        media = re.findall(r"V020_W11_MEDIA_IO_ERROR [^\n\r]+", serial)
        require(run["error"] == info["error"] and media == info["media_errors"], name)
        require([int(end) - int(due) for end, due in late] == info["cpu0_late_ns"], name)
        if "failure_snapshot" in info:
            words = struct.unpack("<32Q", (guest / "native-dynamic-sdk.bin").read_bytes()[:256])
            require(info["failure_snapshot"] == {
                "verified_mask": words[7], "read_mask": words[8],
                "mapped_mask": words[9], "last_syscall": words[23],
            }, name)
        return "EXPECTED_FAILURE"
    factories = {
        "cpu0-ssd": lambda: DynamicWorkload({}),
        "cpu0-pressure": lambda: SegmentedWorkload({}, resident_pages=2048),
        "ipc": IpcWorkload,
        "threads": lambda: ThreadWorkload({}),
        "channels": lambda: ChannelWorkload({}),
        "resident": lambda: BrowserImageWorkload({}, resident_pages=3072),
        "large": lambda: BrowserImageWorkload({}, resident_pages=32, large_elf=True),
        "combined": lambda: BrowserImageWorkload({}, resident_pages=3072, large_elf=True),
        "combined-repeat": lambda: BrowserImageWorkload({}, resident_pages=3072, large_elf=True),
    }
    require(run["status"] == "PASS" and run["qemu_exit"] == 0 and run["control_plane"] == "off", name)
    work = factories[name]()
    require(work.feature == info["feature"], name)
    prepared = read(base / "fixture/prepare.json")
    require(prepared["production_authority"] is False, name)
    catalog = base / "fixture/catalog"
    sources = read(base / "source-inputs.json")
    require(all(sources.get(k) == v for k, v in prepared["source_sha256"].items()), name)
    for relative, record in prepared["outputs"].items():
        output = (base / "fixture" / relative).resolve()
        require(output.parent == catalog and digest(output) == record["sha256"], name)
    if name in ("resident", "large", "combined", "combined-repeat", "ipc"):
        work.validate_inputs(catalog, prepared, elf)
    elif name == "cpu0-ssd":
        # Historical A/B inputs predate the new FILE client. Check the
        # original signed bytes without asserting today's source identity.
        manifest, signature, container = [(catalog / key).read_bytes() for key in OUTPUT_NAMES]
        verify_bundle(catalog, manifest, signature, container)
        require(manifest in elf and signature in elf, name)
        work.manifest = manifest
    else:
        work.rows, _ = work.verify_catalog(catalog)
        require(work.rows == prepared["native_inputs"]["objects"], name)
    report = work.verify_report((guest / "report.bin").read_bytes())
    native = work.verify_extra(work.read_extra_captures(guest), report)
    require(report == run["report"] and native == run["native_reports"], name)
    require(report["exit_code"] == info["exit_code"] == 0, name)
    if "resident" in info:
        require(native["browser-resident"] == info["resident"], name)
    if "dynamic" in info:
        actual = native["dynamic-sdk"]["observation"]
        require(all(actual[k] == v for k, v in info["dynamic"].items()), name)
    return "PASS"


def main(path):
    doc = read(HERE / "measurements.json")
    require(digest(path) == doc["zip_sha256"], "archive digest mismatch")
    cases = doc["cases"]
    for key in ("kernel_sha256", "seed_sha256"):
        require(cases["cpu0-ssd"][key] == cases["cpu0-volume"][key], "SSD and volume differ")
        require(cases["combined-first"][key] == cases["combined-retry"][key], "different retry inputs")
        require(cases["combined"][key] == cases["combined-repeat"][key], "inconsistent final inputs")
    require(cases["combined-first"]["seed_sha256"] == cases["combined"]["seed_sha256"], "changed seed")
    require(cases["combined"]["source_index_sha256"] == cases["combined-repeat"]["source_index_sha256"],
            "different final source inputs")
    for label in ("large", "combined-first", "combined-retry"):
        if label in cases:
            require(cases[label]["source_index_sha256"] == cases["resident"]["source_index_sha256"],
                    "different integrated sources")
    with tempfile.TemporaryDirectory() as directory, zipfile.ZipFile(path) as archive:
        root = Path(directory).resolve()
        names = archive.namelist()
        require(len(names) == len(set(names)), "duplicate archive entry")
        require({Path(key).parts[0] for key in names} == set(doc["cases"]), "case list")
        for key in names:
            file = (root / key).resolve()
            require(file.is_relative_to(root), key)
            file.parent.mkdir(parents=True, exist_ok=True)
            with file.open("xb") as stream:
                stream.write(archive.read(key))
        if "combined" in cases:
            before = read(root / "combined-first/source-inputs.json")
            after = read(root / "combined/source-inputs.json")
            changed = {key for key in set(before) | set(after) if before.get(key) != after.get(key)}
            require(changed == {
                "kernel/src/arch/aarch64/production/signed_business/task_vm.rs",
                "ports/chromium/profile_binding_candidates.json",
                "ports/chromium/sandbox_profiles.json",
                "ports/chromium/upstream.lock.json",
            }, "unexpected source change during unmap retest")
            require(cases["combined-first"]["elf_bytes"] == cases["combined"]["elf_bytes"], "ELF sizes")
        for name, info in doc["cases"].items():
            print(name, check_case(root / name, name, info, doc["qemu_sha256"]))


if __name__ == "__main__":
    default = ROOT / "target/chromium-10-20261213/evidence.zip"
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else default)
