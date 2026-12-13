#!/usr/bin/env python3
"""Verify this retained evidence bundle without Git, network, builds or guests."""

import gzip
import hashlib
import json
from pathlib import Path
import re
import struct


ROOT = Path(__file__).resolve().parent
CASES = ("runtime-thread", "runtime-continuation", "runtime-arena")
COUNT_FIELDS = ("passed", "failed", "ignored", "measured", "filtered_out")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def safe_path(relative):
    name = Path(relative)
    require(not name.is_absolute() and ".." not in name.parts, f"unsafe path: {name}")
    path = ROOT / name
    require(not path.is_symlink() and path.resolve().is_relative_to(ROOT),
            f"linked or escaping path: {name}")
    return path


def rust_counts(raw):
    rows = re.findall(
        rb"^test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
        rb"(\d+) measured; (\d+) filtered out;", raw, re.M)
    return {"rust_test_summaries": len(rows),
            **{key: sum(int(row[index + 1]) for row in rows)
               for index, key in enumerate(COUNT_FIELDS)}}


def python_result(raw, count, outcome):
    result = re.search(rb"\nRan (\d+) tests? in [^\n]+\n\n([^\n]+)\s*\Z", raw)
    require(result is not None and int(result[1]) == count and result[2] == outcome,
            f"Python entry-point verdict: expected {count} / {outcome!r}")


def cargo_finished(raw):
    messages = []
    for line in raw.splitlines():
        try:
            row = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(row, dict) and row.get("reason") == "build-finished":
            messages.append(row["success"])
    return messages


def main():
    manifest = json.loads((ROOT / "final-evidence.json").read_text())
    require(manifest["schema"] == "cyxia-refactoring-final-evidence-v1"
            and manifest["package_state"] == "FROZEN", "bundle schema/state")
    require(manifest["formal_verdict"] is False
            and manifest["overall_acceptance"] == "NOT_PASSED", "acceptance boundary")
    originals, stored_paths = {}, set()
    for name, record in manifest["artifacts"].items():
        require(record["path"] not in stored_paths, f"duplicate stored path: {name}")
        stored_paths.add(record["path"])
        stored = safe_path(record["path"]).read_bytes()
        require(len(stored) == record["stored_bytes"]
                and digest(stored) == record["stored_sha256"], f"stored bytes/hash: {name}")
        if record["encoding"] == "gzip":
            require(stored[:2] == b"\x1f\x8b" and int.from_bytes(stored[4:8], "little") == 0,
                    f"gzip header/mtime: {name}")
            raw = gzip.decompress(stored)
        else:
            require(record["encoding"] == "identity", f"unknown encoding: {name}")
            raw = stored
        require(len(raw) == record["original_bytes"]
                and digest(raw) == record["original_sha256"], f"original bytes/hash: {name}")
        parts = Path(name).parts
        require(not {"target", "targets"}.intersection(parts)
                and not name.endswith((".elf", ".raw", ".o", ".pem", ".key")),
                f"excluded binary/key/target: {name}")
        require(not ("fixture" in parts and Path(name).suffix not in (".json", ".jsonl", ".txt")),
                f"fixture binary included: {name}")
        originals[name] = raw
    require(len(originals) == manifest["storage"]["original_artifacts"] == 221,
            "original artifact inventory")
    require(sum(map(len, originals.values())) == manifest["storage"]["original_bytes"],
            "original byte total")
    require(sum(row["stored_bytes"] for row in manifest["artifacts"].values())
            == manifest["storage"]["stored_record_bytes"], "stored byte total")

    def read(name):
        return json.loads(originals[name])

    # Every runner's own log hash is checked in addition to the package hashes.
    metadata_log_links = 0
    for name, raw in originals.items():
        if not name.endswith(".json"):
            continue
        data = json.loads(raw)
        if isinstance(data, dict) and "log_sha256" in data:
            log = name[:-5] + ".log"
            require(digest(originals[log]) == data["log_sha256"], f"runner/log link: {name}")
            metadata_log_links += 1

    checks = manifest["checks"]
    source = read("source-equivalence-final.json")
    delivery = read("source-equivalence-delivery.json")
    require(source == manifest["source_identity"]
            and delivery == manifest["delivery_source_identity"], "source identity records")
    host_head, native_head = source["preceding_host_source_commit"], source["local_source_commit"]
    delivery_head = delivery["local_source_commit"]
    for stem, key, head in (
            ("workspace-host-final", "workspace_host_final", host_head),
            ("workspace-host-delivery", "workspace_host_delivery", delivery_head)):
        require(read(stem + ".json")["returncode"] == 0
                and read(stem + ".json")["source_head"] == head, f"workspace source/verdict: {stem}")
        count = rust_counts(originals[stem + ".log"])
        require(count == checks[key]["counts"] == dict(rust_test_summaries=266, passed=3499,
                failed=0, ignored=1, measured=0, filtered_out=0), f"workspace counts: {stem}")

    for stem, count in (("final-focused-host", 37), ("ci-harness-green", 5),
                        ("cdcf-source-gate", 13), ("inline-cdcf-gate-final", 13)):
        require(read(stem + ".json")["returncode"] == 0, f"successful host runner: {stem}")
        python_result(originals[stem + ".log"], count, b"OK")
    require(read("final-focused-host.json")["source_head"] == host_head, "focused source binding")
    require(read("inline-cdcf-gate-final.json")["source_head"] == delivery_head, "final CDCF source")
    for stem in ("final-focused-host", "ci-harness-green"):
        require(rust_counts(originals[stem + ".log"])["failed"] == 7,
                f"retained expected inner controls: {stem}")
        require(b"negative-control missing-active-grant-proof" in originals[stem + ".log"],
                f"negative-control context: {stem}")
    require(read("ci-harness-red.json")["returncode"] == 1, "historical harness failure")
    python_result(originals["ci-harness-red.log"], 2, b"FAILED (errors=2)")
    require(b"cannot import name 'host_owner_module'" in originals["ci-harness-red.log"]
            and b"ValueError: substring not found" in originals["ci-harness-red.log"],
            "historical harness causes")
    for stem in ("final-format", "delivery-format"):
        require(read(stem + ".json")["returncode"] == 0 and originals[stem + ".log"] == b"",
                f"empty successful format log: {stem}")
    require(read("delivery-format.json")["source_head"] == delivery_head, "delivery formatting source")
    require(read("final-inline-format.json")["returncode"] == 1
            and b"Diff in" in originals["final-inline-format.log"], "initial inline formatting failure")
    require(read("inline-cdcf-gate.json")["returncode"] == 1, "initial inline source inventory failure")
    python_result(originals["inline-cdcf-gate.log"], 13, b"FAILED (errors=1)")
    require(b"missing, linked, or external native build source" in originals["inline-cdcf-gate.log"],
            "retained missing indexed source error")

    patch = read("device/patch-identity.json")
    negative = read("device/negative-control.json")
    require(digest(originals["device/wp08-cold-reset.patch"]) == patch["patch_sha256"], "WP08 patch hash")
    for stage, count in (("default", 192), ("features", 197), ("focused", 8)):
        require(read(f"device/{stage}.json")["returncode"] == 0, f"WP08 successful runner: {stage}")
        actual = rust_counts(originals[f"device/{stage}.log"])
        require(actual["passed"] == count and actual["failed"] == 0, f"WP08 counts: {stage}")
        recorded = read(f"device/{stage}.json")["source"]["source_hashes"]
        expected = {name: value for name, value in patch["files"].items()
                    if stage != "focused" or name != "crates/driver-virtio/src/lib.rs"}
        require(recorded == expected, f"WP08 recorded source scope: {stage}")
    for result in negative["results"]:
        stage = result["label"]
        require(result["returncode"] == read(f"device/{stage}.json")["returncode"] == 101,
                f"expected old-loop rejection: {stage}")
        require(rust_counts(originals[f"device/{stage}.log"])["failed"] == 1,
                f"old-loop failed case: {stage}")
        require(read(f"device/{stage}.json")["source"]["source_hashes"]
                ["crates/driver-virtio/src/transport.rs"] == negative["mutant_source_sha256"],
                f"old-loop mutant binding: {stage}")
    require(negative["restored_source_sha256"] == patch["files"]["crates/driver-virtio/src/transport.rs"],
            "restored helper source")
    require(read("inline-driver-host.json")["returncode"] == 0
            and rust_counts(originals["inline-driver-host.log"])["passed"] == 197,
            "inline driver working-tree test result")

    captured, guest_count = {}, 0
    rows = {row["id"]: row for row in manifest["native_runs"]}
    for prefix, head, tree in (("native-owner", host_head, source["preceding_identical_tree"]),
                               ("native-owner-bound", native_head, source["identical_tree"])):
        plan, results = read(prefix + "-plan.json"), read(prefix + "-results.json")
        require(plan == results["plan"] and tuple(plan["cases"]) == CASES
                and plan["runs_per_case"] == 1 and plan["source_commit"] == head,
                f"native plan: {prefix}")
        require(len(results["runs"]) == 3, f"native runner inventory: {prefix}")
        for index, case in enumerate(CASES):
            base = prefix + "-" + case
            runner, summary = read(base + ".json"), read(base + "/summary.json")
            require(runner == results["runs"][index] and runner["returncode"] == 1,
                    f"native runner summary: {base}")
            require(runner["source_commit"] == summary["source_commit"] == rows[base]["source_commit"] == head
                    and summary["source_tree"] == tree, f"native source: {base}")
            require(summary["status"] == rows[base]["official_status"] == "FAIL"
                    and summary["production_acceptance"] is False, f"native acceptance: {base}")
            require(digest(originals[base + "/source-inputs.json"]) == summary["source_manifest_sha256"],
                    f"captured source inventory hash: {base}")
            snapshot = read(base + "/source-inputs.json")
            require(len(snapshot) == 3474, f"source inventory count: {base}")
            require(all(snapshot.get(name) == value for name, value in patch["files"].items()),
                    f"WP08 patch incorporated in source snapshot: {base}")
            if prefix in captured:
                require(captured[prefix] == snapshot, f"stable source across cases: {base}")
            captured[prefix] = snapshot
            require(read(base + "/qemu-source.json") == summary["qemu_source"], f"QEMU source record: {base}")
            require(read(base + "/prepare.jsonl") == read(base + "/fixture/prepare.json"),
                    f"fixture prepare record: {base}")
            commands = {row["label"]: row for row in summary["commands"]}
            if prefix == "native-owner":
                require(summary["guest_execution"] is False and "guest" not in commands
                        and commands["unsigned-build"]["returncode"] == 101, f"no guest after CDCF rejection: {base}")
                require(cargo_finished(originals[base + "/unsigned-build.jsonl"]) == [False]
                        and b"CDCF: review cyxia-driver-virtio inputs:" in originals[base + "/unsigned-build.log"],
                        f"real CDCF build rejection: {base}")
                continue
            guest_count += 1
            guest = base + "/guest/"
            run = read(guest + "run.json")
            require(digest(originals[guest + "run.json"]) == summary["run_sha256"], f"guest summary hash: {base}")
            require(run["guest_execution"] is True and summary["guest_execution"] is True
                    and run["status"] == "FAIL" and run["production_acceptance"] is False,
                    f"guest failure verdict: {base}")
            for stage in ("unsigned", "signed"):
                require(commands[stage + "-build"]["returncode"] == 0
                        and "--release" in commands[stage + "-build"]["argv"]
                        and cargo_finished(originals[base + "/" + stage + "-build.jsonl"]) == [True],
                        f"successful release compilation: {base}/{stage}")
            require("cyxia_lifecycle_package_signature" in summary["builds"]["signed"]["cfgs"]
                    and summary["builds"]["signed"]["elf_sha256"] == run["kernel"]["sha256"],
                    f"signed image binding: {base}")
            require(run["qemu"]["sha256"] == summary["qemu_source"]["binary_sha256"], f"guest QEMU binding: {base}")
            require(run["terminal_failure"] == summary["terminal_failure"] == rows[base]["terminal_failure"]
                    and run["terminal_failure"]["phase"] == "before_linux_retirement", f"guest failure phase: {base}")
            require(digest(originals[guest + "serial.bin"]) == run["serial_sha256"], f"raw UART hash: {base}")
            serial = originals[guest + "serial.txt"]
            markers = re.findall(rb"V020_SIGNED_RESIDENT_COORD_OVERRUN a=(\d+) b=(\d+) c=(\d+)", serial)
            require(len(markers) == 1, f"single coordination failure: {base}")
            a, b, c = map(int, markers[0])
            require(rows[base]["uart_failure"] == dict(marker="V020_SIGNED_RESIDENT_COORD_OVERRUN", a=a, b=b, c=c),
                    f"UART failure fields: {base}")
            require(b"state=SECURE_DEGRADED reason=signed_roles_fenced" in serial
                    and not any(originals[guest + "report.bin"])
                    and not any(originals[guest + "native-runtime.bin"]), f"startup failure/business evidence: {base}")
            evidence = list(run["terminal_raw_evidence"].values())
            evidence += [run["failure_budget_trace"], *run["failure_startup_observations"].values()]
            for capture in evidence:
                raw = originals[guest + capture["file"]]
                require(len(raw) == capture["bytes"] and digest(raw) == capture["sha256"],
                        f"captured diagnostic snapshot: {base}/{capture['file']}")
            require(run["failure_budget_trace"]["authoritative"] is False
                    and struct.unpack_from("<3Q", originals[guest + "failure-cpu0-budget-trace.bin"]) == (0, 0, 0),
                    f"unsealed diagnostic trace: {base}")
    require(guest_count == 3 and manifest["native_summary"]["guest_fail"] == 3
            and manifest["native_summary"]["guest_pass"] == 0
            and manifest["native_summary"]["timing_regression_excluded"] is False,
            "native result boundary")
    delta = [name for name in sorted(captured["native-owner"])
             if captured["native-owner"][name] != captured["native-owner-bound"].get(name)]
    require(delta == source["delta_after_host_suite"] == ["kernel/build/cdcf-policy.json"],
            "single reviewed digest delta")

    failed_x86, diagnosis = read("x86-final-official.json"), read("x86-final-official-diagnosis.json")
    require(failed_x86["returncode"] == 1 and failed_x86["source_head"] == native_head
            and diagnosis["cargo_build_succeeded"] is True and diagnosis["manifest_created"] is False,
            "first x86 receipt failure")
    require(digest(originals["x86-final-official-driver.d"]) == diagnosis["dep_info_sha256"]
            and b"src/transport/reset_tests.rs" not in originals["x86-final-official-driver.d"],
            "actual production dep-info excludes external test module")
    x86, build = read("x86-final-official-r2.json"), read("x86-final-official-r2-artifacts/build-manifest.json")
    require(x86["source_head"] == x86["source_head_end"] == delivery_head
            and x86["returncode"] == x86["verification_returncode"] == 0,
            "delivery x86 official build/validation")
    require(digest(originals["x86-final-official-r2-artifacts/build-manifest.json"]) == x86["manifest_sha256"],
            "official manifest hash")
    require(build["status"] == x86["manifest_status"] == "BUILT_NOT_RUN"
            and build["full_os_verified"] is False and build["cosmic_session_verified"] is False,
            "x86 execution boundary")
    require(build["source_sha256"] == x86["source_sha256"] and build["artifacts"] == x86["artifacts"]
            and b"OFFICIAL_BUILD_VALIDATED" in originals["x86-final-official-r2.log"], "official receipt links")
    for name, value in manifest["delivery_source_binding_review"]["unchanged_validator_sha256"].items():
        require(captured["native-owner-bound"][name] == value == build["producer_sources"][name],
                f"unchanged exact validator: {name}")
    require("crates/driver-virtio/src/transport/reset_tests.rs" not in build["sources"],
            "external test file removed from delivery source layout")
    require(b"03813360f5a5dcf4ddce32801b5f1b22c565b30e" in originals["ci-job-150941791287.log"]
            and b"FAILED (errors=2)" in originals["ci-job-150941791287.log"], "historical host CI failure")
    require(b"5fe39c9d8e8001c20fbe841b121d63e687b91032" in originals["ci-job-150942394572.log"]
            and b"terminal stop failed: owner did not seal the expected software terminal origin"
            in originals["ci-job-150942394572.log"], "historical merge-commit terminal failure")

    listed = set()
    for line in (ROOT / "SHA256SUMS").read_text().splitlines():
        expected, relative = line.split("  ", 1)
        require(relative not in listed and digest(safe_path(relative).read_bytes()) == expected,
                f"package checksum: {relative}")
        listed.add(relative)
    actual = {str(path.relative_to(ROOT)) for path in ROOT.rglob("*")
              if path.is_file() and path.name != "SHA256SUMS"}
    require(actual == listed, "unlisted or missing package files")
    print(json.dumps({"integrity": "VERIFIED", "original_artifacts": len(originals),
                      "metadata_log_hash_links": metadata_log_links,
                      "workspace_delivery": checks["workspace_host_delivery"]["counts"],
                      "focused_python_entries_at_8267": 37, "native_build_rejections_at_8267": 3,
                      "native_guest_failures_at_ee79": 3, "native_guests_at_delivery_head": "NOT_RUN",
                      "x86_delivery": "BUILT_NOT_RUN", "product_tests_reexecuted": False,
                      "network_or_git_access": False, "formal_verdict": False}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
