#!/usr/bin/env python3
"""Check a local diagnostic archive against this worktree without running any guest."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from native_browser_runtime_fixture import BrowserWorkload
from native_dynamic_sdk_fixture import DynamicWorkload
from native_owner_ipc_fixture import IpcWorkload


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_text())


def verify(root):
    data = read(HERE / "measurements.json")
    factories = {
        "v0303-browser-runtime-trial": lambda: BrowserWorkload({}),
        "v0303-dynamic-runtime-trial": lambda: DynamicWorkload({}),
        "v0303-native-ipc-trial": IpcWorkload,
    }
    verified = set()
    total = failures = replayed = 0
    for label, row in data["runs"].items():
        case = root / label
        kernel = case / "kernel.elf"
        manifest = case / "source-inputs.json"
        require(digest(manifest) == row["source_manifest_sha256"], label + " source manifest")
        require(digest(kernel) == row["kernel_sha256"], label + " kernel")
        current = row["exact_final_sources"]
        if current:
            if row["source_manifest_sha256"] not in verified:
                for name, expected in read(manifest).items():
                    path = (ROOT / name).resolve()
                    require(path.is_relative_to(ROOT) and digest(path) == expected, name)
                verified.add(row["source_manifest_sha256"])
            workload = factories[row["feature"]]()
            prepared = read(case / "fixture/prepare.json")
            require(prepared["test_signing_key"] == "PUBLIC_RFC8032_SECTION_7_1_TEST_VECTOR_1",
                    label + " signing scope")
            workload.validate_inputs(case / "fixture/catalog", prepared, kernel.read_bytes())
        for attempt in row["attempts"]:
            total += 1
            path = case / attempt["capture"]
            require(digest(path / "run.json") == attempt["run_sha256"], str(path))
            result = read(path / "run.json")
            require(result["production_acceptance"] is False and result["guest_execution"] is True
                    and result["feature"] == row["feature"]
                    and result["kernel"]["sha256"] == row["kernel_sha256"]
                    and result["qemu"]["sha256"] == data["qemu_sha256"]
                    and result["status"] == attempt["status"], str(path))
            if result["status"] == "FAIL":
                failures += 1
                require(result["error"] == attempt["error"], str(path))
                continue
            require(result["status"] == "PASS" and result["qemu_exit"] == 0, str(path))
            if not current:
                continue
            protected = workload.verify_report((path / "report.bin").read_bytes())
            native = workload.verify_extra(workload.read_extra_captures(path), protected)
            require(protected == result["report"] and native == result["native_reports"], str(path))
            if "read_issued_admitted_completed_acked" in attempt:
                raw = (path / "native-dynamic-file-custody.bin").read_bytes()
                amounts = list(struct.unpack("<16Q", raw)[12:])
                require(amounts == attempt["read_issued_admitted_completed_acked"]
                        and amounts[0] > 0 and len(set(amounts)) == 1, str(path))
            replayed += 1
    require(len(verified) == 1 and replayed > 0, "incomplete source or capture set")
    print(json.dumps(dict(captures=total, failed_captures_preserved=failures,
                          current_successes_rechecked=replayed, guest_rerun=False,
                          production_acceptance=False)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="extracted local evidence archive")
    verify(parser.parse_args().directory.resolve())
