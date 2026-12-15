#!/usr/bin/env python3
"""Check retained bytes and diagnostic arithmetic, never native acceptance."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import tarfile

ROOT = Path(__file__).resolve().parent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def word(elf, va):
    offset = struct.unpack_from("<Q", elf, 32)[0]
    width, count = struct.unpack_from("<HH", elf, 54)
    for i in range(count):
        kind, _, file_at, start, _, file_bytes, _, _ = struct.unpack_from(
            "<IIQQQQQQ", elf, offset + i * width)
        if kind == 1 and start <= va and va + 4 <= start + file_bytes:
            return struct.unpack_from("<I", elf, file_at + va - start)[0]
    raise ValueError("instruction outside retained ELF loads")


def verify():
    manifest = json.loads((ROOT / "manifest.json").read_text())
    check(manifest["authoritative"] is False and manifest["production_acceptance"] is False,
          "diagnostic manifest acquired authority")
    for name, expected in manifest["artifacts"].items():
        data = (ROOT / name).read_bytes()
        check(len(data) == expected["bytes"] and digest(data) == expected["sha256"],
              "artifact mismatch: " + name)
    archive = gzip.decompress((ROOT / "native-records.tar.gz").read_bytes())
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        check({m.name for m in tar.getmembers()} == set(manifest["archive_files"]),
              "archive member set differs")
        files = {}
        for name, expected in manifest["archive_files"].items():
            member = tar.getmember(name)
            check(member.isfile(), "non-file evidence member")
            data = tar.extractfile(member).read()
            check(len(data) == expected["bytes"] and digest(data) == expected["sha256"],
                  "raw record mismatch: " + name)
            files[name] = data
    kernels = {}
    for label, binding in manifest["runs"].items():
        elf = gzip.decompress((ROOT / binding["kernel_artifact"]).read_bytes())
        check(digest(elf) == binding["kernel_sha256"], "ELF bytes differ")
        kernels[label] = elf
        summary = json.loads(files[label + "/summary.json"])
        source = files[label + "/source-inputs.json"]
        check(summary["source_commit"] == binding["source_commit"]
              and summary["source_tree"] == binding["source_tree"]
              and digest(source) == binding["source_manifest_sha256"], "source binding differs")
        check(summary["status"] == "FAIL" and summary["guest_execution"] is True
              and summary["production_acceptance"] is False, "original failure was altered")
        check(summary["builds"]["signed"]["elf_sha256"] == digest(elf), "signed ELF binding differs")
    analysis = json.loads((ROOT / "analysis.json").read_text())
    label = "probe" if "probe" in manifest["runs"] else "callback"
    wait = struct.unpack("<53Q", files[label + "/guest/failure-startup-wait-trace.bin"])
    check(wait[1] == 2 and wait[2] % 2 == 0, "unsupported/incomplete wait record")
    current = wait[5:29]
    endpoints = [current[i] for i in (2, 5, 19, 22, 8, 11, 14)]
    check(all(b >= a for a, b in zip(endpoints, endpoints[1:])), "regressed wait CPU")
    check(sum(b - a for a, b in zip(endpoints, endpoints[1:])) == current[17], "wait arithmetic differs")
    expected = analysis["probe_failure"]["wait"] if label == "probe" else analysis["wait"]
    check(endpoints == expected["cpu_endpoints"] and current[17] == expected["total_cpu_ns"],
          "wait analysis differs from retained bytes")
    check(current[17] > 2_000_000, "original Coordination violation disappeared")
    if "baseline" in kernels:
        elf = kernels["baseline"]
        check(word(elf, 0xffffffc0404c14d4) == 0xd503207f, "recorded idle WFI differs")
        check(word(elf, 0xffffffc0404c14d8) == 0xd50342df, "recorded ELR is not DAIFSet")
        call_at = 0xffffffc040475ee8
        instruction = word(elf, call_at)
        check(instruction >> 26 == 0b100101, "shared tail does not BL")
        displacement = instruction & 0x3ffffff
        if displacement & 0x2000000:
            displacement -= 1 << 26
        check(call_at + 4 * displacement == 0xffffffc0404ef1c4, "fatal BL target differs")
        stack = files["baseline/guest/terminal-stack-cpu-2.bin"]
        check(struct.unpack_from("<Q", stack, 16)[0] == call_at + 4, "retained caller LR differs")
    else:
        block = files["callback/guest/failure-block-budget-observation.bin"]
        check(len(block) == 256, "block metadata footprint differs")
        words = struct.unpack("<32Q", block)
        check(words[1] == 4 and words[20] == 13, "callback branch observation differs")
        check(words[14] - words[16] == 926 and words[17] - words[14] == 3736,
              "decision/settlement arithmetic differs")
        check(words[17] - words[12] == 4_522_701 < 8_000_000,
              "normal Recovery was misreported")
        check(words[18] == 0, "an unobserved new grant was invented")
    return {"integrity": "VERIFIED", "artifacts": len(manifest["artifacts"]),
            "raw_records": len(files), "production_acceptance": False,
            "native_failures_preserved": True}


if __name__ == "__main__":
    print(json.dumps(verify(), indent=2))
