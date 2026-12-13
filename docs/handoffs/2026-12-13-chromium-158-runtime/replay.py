"""Check an archived run, including the failed cold boots, without launching QEMU."""
import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf64 import require
from native_browser_runtime_fixture import BrowserImageWorkload, ChannelWorkload
from native_dynamic_sdk_fixture import DynamicWorkload
from native_owner_ipc_fixture import IpcWorkload


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def words(elf, magic, count):
    pos = elf.index(struct.pack("<Q", magic))
    return struct.unpack_from(f"<{count}Q", elf, pos)


def inspect(archive, name, qemu_sha256):
    guest = archive / name
    base = guest.parent
    scope = read(base / "scope.json")
    receipt = read(base / "fixture/prepare.json")
    run = read(guest / "run.json")
    elf = (base / "kernel.elf").read_bytes()
    kernel = sha256(elf).hexdigest()
    require(kernel == run["kernel"]["sha256"] == read(base / "builds.json")["signed"]["elf_sha256"], name)
    require(run["qemu"]["sha256"] == qemu_sha256 == read(base / "qemu-source.json")["binary_sha256"], name)
    require(run["guest_execution"] and run["qemu_started"] and not run["production_acceptance"], name)
    require(not scope["content_shell_executed"] and not receipt["production_authority"], name)
    require(receipt["test_signing_key"] == "PUBLIC_RFC8032_SECTION_7_1_TEST_VECTOR_1", name)
    require(run["serial_sha256"] == digest(guest / "serial.bin"), name)
    require(run["seed"]["image_sha256"] == receipt["genesis"]["image_sha256"], name)
    serial = (guest / "serial.txt").read_text()
    _, revision, charged, limit = words(elf, 0x4359584D45544131, 4)
    capacity = words(elf, 0x435958564D434150, 9)
    require(revision == 1 and limit == 524288 and capacity[3] > 0, name)
    case = scope["kind"]
    workloads = {"image": BrowserImageWorkload({}, resident_pages=3072),
                 "channels": ChannelWorkload({}), "ipc": IpcWorkload(), "sdk": DynamicWorkload({})}
    workload = workloads[case]
    require(run["feature"] == workload.feature == receipt["feature"] and run["kind"] == workload.run_kind, name)
    if run["status"] == "PASS":
        require(run["qemu_exit"] == 0 and run["control_plane"] == "off" and charged <= limit, name)
        require(f"V0303_KERNEL_METADATA_CHARGE a={charged} b={limit} " in serial, name)
        require(read(base / f"{guest.name}-recheck.exit.json") == 0, name)
        workload.validate_inputs(base / "fixture/catalog", receipt, elf)
        report = workload.verify_report((guest / "report.bin").read_bytes())
        native = workload.verify_extra(workload.read_extra_captures(guest), report)
        require(report == run["report"] and native == run["native_reports"], name)
        require(report["exit_code"] == report["vm_live_pages"] == report["reservations"] == 0, name)
        outcome = "PASS"
    else:
        require(run["status"] == "FAIL", name)
        if charged > limit:
            require("V020_SIGNED_RESIDENT_FAULT a=5 " in serial and "SECURE_DEGRADED" in serial, name)
            outcome = "METADATA_LIMIT"
        elif "V020_SIGNED_RESIDENT_DEADLINE" in serial:
            outcome = "STARTUP_DEADLINE"
        else:
            outcome = run["error"]
    return dict(case=case, outcome=outcome, run_sha256=digest(guest / "run.json"),
                serial_txt_sha256=digest(guest / "serial.txt"), kernel_sha256=kernel,
                sources_sha256=digest(base / "sources.json"), seed_sha256=run["seed"]["image_sha256"],
                metadata_bytes=charged, limit_bytes=limit, rows=capacity[3],
                row_bytes=capacity[8] // capacity[3])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    ref = read(HERE / "measurements.json")
    seeds = {}
    for name, expected in ref["captures"].items():
        actual = inspect(args.archive, name, ref["qemu_sha256"])
        require(actual == expected, f"capture mismatch in {name}")
        seed = seeds.setdefault(actual["case"], actual["seed_sha256"])
        require(seed == actual["seed_sha256"], f"input changed for {name}")
        print(name, actual["outcome"])
    for name, expected in ref["files"].items():
        require(digest(args.archive / name) == expected, f"file mismatch in {name}")
    source_digests = set()
    for name in ref["current_builds"]:
        require(any(path.startswith(name + "/") and row["outcome"] == "PASS"
                    for path, row in ref["captures"].items()), f"no successful trial for {name}")
        manifest = read(args.archive / name / "sources.json")
        source_digests.add(digest(args.archive / name / "sources.json"))
        for path in ref["bound_changes"]:
            require(digest(ROOT / path) == manifest[path], f"{name} source drift in {path}")
    require(len(source_digests) == 1, "different source snapshots across final builds")
    print("Captured controls and package diagnostics verified. Chromium did not run.")


if __name__ == "__main__":
    main()
