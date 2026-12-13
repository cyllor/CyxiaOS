#!/usr/bin/env python3
"""Verify preserved native failure evidence without running product code."""

import gzip
import hashlib
import json
from pathlib import Path
import re
import struct


ROOT = Path(__file__).resolve().parent
SUITES = ("rt-default-native", "rt-default-native-fixed", "rt-baseline-native")
CASES = ("periodic-on", "periodic-off", "budget-off")
WINDOW = 100_000_000
HEADER = struct.Struct("<20Q")
ROW = struct.Struct("<8Q")
WAIT_FIELDS = (
    "deadline_ns", "start_wall_ns", "start_cpu_counter", "start_irqs",
    "arm_wall_ns", "arm_cpu_counter", "arm_irqs",
    "masked_after_wait_wall_ns", "masked_after_wait_cpu_counter", "masked_after_wait_irqs",
    "disabled_after_mask_wall_ns", "disabled_after_mask_cpu_counter", "disabled_after_mask_irqs",
    "settled_end_wall_ns", "settled_end_cpu_counter", "settled_end_irqs", "fault",
    "elapsed_cpu_counter", "quiescent_wfi_return_wall_ns", "quiescent_wfi_return_cpu_counter",
    "quiescent_wfi_return_irqs", "quiescent_deassert_wall_ns",
    "quiescent_deassert_cpu_counter", "quiescent_deassert_irqs",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def failure_from_serial(serial):
    records = re.findall(
        r"(V020_SIGNED_RESIDENT_(?:COORD_OVERRUN|OVERRUN)) a=(\d+) b=(\d+) c=(\d+)",
        serial,
    )
    require(len(records) == 1, "missing or ambiguous startup budget failure")
    marker, *values = records[0]
    a, b, c = map(int, values)
    if marker.endswith("COORD_OVERRUN"):
        return dict(marker=marker, kind="coordination_gap", used_ns=a,
                    ended_ns=b, crossed_window=bool(c))
    return dict(marker=marker, kind="grant_budget", actor_id=a, used_ns=b, prepaid_ns=c)


def diagnostic_prefix(raw, features):
    """Decode only unsealed diagnostic bytes, never issue a budget verdict."""
    require(len(raw) == 266240, "unexpected early budget trace size")
    header = HEADER.unpack_from(raw)
    require(header[:3] == (0, 0, 0), "failure trace no longer has the recorded unsealed header")
    offset = HEADER.size + (16 if "prototype-memory" in features else 0)
    previous_wall, previous_counter = header[3:5]
    rows = []
    window, spent = None, 0
    for index in range(4096):
        words = ROW.unpack_from(raw, offset + index * ROW.size)
        if not any(words):
            break
        require(words[0] >= previous_wall and words[1] >= previous_counter,
                "regressed diagnostic clock/counter")
        start = previous_wall // WINDOW
        end = max(previous_wall, words[0] - 1) // WINDOW
        delta = words[1] - previous_counter
        if start != window:
            window, spent = start, 0
        early = spent + delta if words[4] == 0 else None
        if end != window:
            window, spent = end, 0
        late = spent + delta if words[4] == 0 else None
        if words[4] == 0:
            spent += delta
        rows.append(dict(index=index, start_wall_ns=previous_wall, end_wall_ns=words[0],
                         cpu_delta=delta, quota_ns=words[2], scope=words[4],
                         start_window=start, end_window=end,
                         early_kernel_coordination_upper_ns=early,
                         late_kernel_coordination_upper_ns=late))
        previous_wall, previous_counter = words[:2]
    require(rows and not any(raw[offset + len(rows) * ROW.size:]),
            "diagnostic prefix has a nonzero unpublished suffix")
    return header, rows


def main():
    manifest = json.loads((ROOT / "native-evidence.json").read_text())
    require(manifest["schema"] == "cyxia-refactoring-native-evidence-v1", "manifest schema")
    require(manifest["official_native_acceptance"] == "FAIL"
            and manifest["formal_verdict"] is False, "changed acceptance claim")
    originals, stored_paths = {}, set()
    for name, record in manifest["artifacts"].items():
        relative = Path(record["path"])
        require(not relative.is_absolute() and ".." not in relative.parts,
                f"invalid artifact path: {name}")
        path = ROOT / relative
        require(not path.is_symlink() and path.resolve().is_relative_to(ROOT),
                f"linked or escaping artifact: {name}")
        require(record["path"] not in stored_paths, f"duplicate stored path: {name}")
        stored_paths.add(record["path"])
        stored = path.read_bytes()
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
        require("target" not in Path(name).parts
                and not name.endswith((".elf", ".raw", ".o", ".pem")),
                f"excluded artifact included: {name}")
        originals[name] = raw
    require(len(originals) == manifest["storage"]["original_artifacts"] == 127,
            "original artifact count")
    require(sum(len(raw) for raw in originals.values()) == manifest["storage"]["original_bytes"],
            "original byte total")
    require(sum(row["stored_bytes"] for row in manifest["artifacts"].values())
            == manifest["storage"]["stored_record_bytes"], "stored byte total")

    def read(name):
        return json.loads(originals[name])

    comparison = read("rt-baseline-comparison.json")
    require(comparison["authoritative"] is False and comparison["formal_verdict"] is False,
            "comparison must remain diagnostic")
    summaries = {row["id"]: row for row in manifest["runs"]}
    captured_sources, judge_hashes, qemu_hashes = {}, set(), set()
    guest_count, failure_kinds = 0, []
    for suite in SUITES:
        runner, result = read(suite + ".json"), read(suite + "/result.json")
        source, plan = read(suite + "/source.json"), read(suite + "/plan.json")
        summary = summaries[suite]
        require(digest(originals[suite + ".log"]) == runner["log_sha256"],
                f"runner log link: {suite}")
        require(runner["returncode"] == 1 and result["status"] == "FAIL"
                and summary["official_status"] == "FAIL", f"official failed attempt: {suite}")
        require(result["source"] == source and result["plan"] == plan, f"source/plan link: {suite}")
        require(source["head"] == runner["source_head"] == summary["source_head"],
                f"source HEAD link: {suite}")
        require(plan["runs_per_case"] == 1 and tuple(plan["cases"]) == CASES,
                f"one-run preregistration: {suite}")
        judge_hashes.add(result["judge_sha256"])
        qemu_hashes.add(result["qemu"]["binary_sha256"])
        require(source["source_sha256"]["tools/verify_v0303_realtime_default.py"]
                == result["judge_sha256"], f"judge/source link: {suite}")
        captured_sources[suite] = source["source_sha256"]
        if suite == "rt-default-native":
            require(result["guest_execution"] is False and result["cases"] == {},
                    "initial compilation failure unexpectedly ran a guest")
            require(b"error[E0583]" in originals[suite + "/periodic-on/unsigned-build.log"]
                    and b"file not found for module `observation`"
                    in originals[suite + "/periodic-on/unsigned-build.log"], "module-path compiler error")
            messages = [json.loads(line) for line in
                        originals[suite + "/periodic-on/unsigned-cargo.jsonl"].splitlines()]
            require([row["success"] for row in messages if row.get("reason") == "build-finished"]
                    == [False], "initial Cargo failure")
            continue

        require(result["guest_execution"] is True and tuple(result["cases"]) == CASES,
                f"guest case inventory: {suite}")
        for case in CASES:
            base = f"{suite}/{case}/"
            capture = base + "capture/"
            build, run = read(base + "build.json"), read(capture + "run.json")
            detail = comparison["suites"][suite]["cases"][case]
            summary_case = summary["cases"][case]
            require(result["cases"][case]["build"] == build
                    and result["cases"][case]["run"] == run, f"official case links: {base}")
            require(run["guest_execution"] is True and run["status"] == "FAIL"
                    and run["error"] == "guest reported failure", f"guest failure: {base}")
            require(build["kernel_sha256"] == build["signed"]["elf_sha256"] == run["kernel_sha256"],
                    f"kernel hash link: {base}")
            require("--release" in build["command"] and "cyxia_lifecycle_package_signature"
                    in build["signed"]["cfgs"], f"signed release profile: {base}")
            for stage in ("unsigned", "signed"):
                messages = [json.loads(line) for line in originals[base + stage + "-cargo.jsonl"].splitlines()]
                require([row["success"] for row in messages if row.get("reason") == "build-finished"]
                        == [True], f"Cargo success: {base}{stage}")
            require(run["qemu_sha256"] == result["qemu"]["binary_sha256"], f"QEMU hash: {base}")
            require(digest(originals[capture + "serial.bin"]) == run["serial_sha256"],
                    f"raw UART hash: {base}")
            serial = originals[capture + "serial.txt"].decode()
            failure = failure_from_serial(serial)
            require(failure == detail["failure"] == summary_case["failure"], f"failure summary: {base}")
            require("V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status"
                    in serial, f"startup fence: {base}")
            for number in (1, 2, 3):
                probe = originals[capture + f"probe-{number}.bin"]
                require(len(probe) == 64 and not any(probe)
                        and digest(probe) == run["probe_sha256"][str(number)], f"business probe: {base}{number}")
            observed = run["failure_observations"]
            require(observed["authoritative"] is False and observed["errors"] == {},
                    f"capture diagnostic classification: {base}")
            for report in observed["reports"].values():
                raw = originals[capture + report["file"]]
                require(report["complete"] is True and len(raw) == report["bytes"]
                        and digest(raw) == report["sha256"], f"captured snapshot hash: {base}{report['file']}")
            budget_raw = originals[capture + "V020_SIGNED_CPU_BUDGET_TRACE.bin"]
            header, rows = diagnostic_prefix(budget_raw, build["signed"]["features"])
            trace = detail["trace"]
            require(trace["sealed"] is False and trace["official_verifier_rejection"]
                    == "unsealed signed CPU0 trace", f"unsealed diagnostic boundary: {base}")
            require(digest(budget_raw) == trace["file_sha256"]
                    and len(rows) == trace["populated_prefix_count"], f"diagnostic prefix binding: {base}")
            require(not any(row["scope"] & 0xff00 for row in rows)
                    and trace["role_grant_rows"] == 0, f"pre-role diagnostic prefix: {base}")
            require([header[7], header[8]] == [trace["media_start_row"], trace["media_end_row"]],
                    f"media span diagnostic: {base}")
            if failure["kind"] == "coordination_gap":
                matches = [row for row in rows if row["scope"] == 0
                           and row["end_wall_ns"] == failure["ended_ns"]
                           and row["cpu_delta"] == failure["used_ns"]]
            else:
                matches = [row for row in rows if row["scope"] != 0
                           and row["cpu_delta"] == failure["used_ns"]
                           and row["quota_ns"] == failure["prepaid_ns"]]
            require(len(matches) == 1 and matches == trace["matching_failure_rows"],
                    f"overrun interval diagnostic: {base}")
            wait_raw = originals[capture + "V020_SIGNED_STARTUP_WAIT_TRACE.bin"]
            require(len(wait_raw) == 424, f"wait probe extent: {base}")
            wait = struct.unpack("<53Q", wait_raw)
            require(wait[0] == 0x4359585741495431 and wait[1] == 2 and wait[2] % 2 == 0,
                    f"wait probe header: {base}")
            wait_detail = detail["wait_probe"]
            require(digest(wait_raw) == wait_detail["file_sha256"]
                    and list(wait[:5]) == wait_detail["magic_version_sequence_count_peak_index"]
                    and dict(zip(WAIT_FIELDS, wait[5:29])) == wait_detail["last"]
                    and dict(zip(WAIT_FIELDS, wait[29:53])) == wait_detail["peak"],
                    f"wait probe diagnostic binding: {base}")
            guest_count += 1
            failure_kinds.append(failure["kind"])

    require(len(judge_hashes) == len(qemu_hashes) == 1, "judge or QEMU changed between sources")
    require(guest_count == manifest["count_policy"]["completed_guest_boots"] == 6,
            "guest execution count")
    require(failure_kinds.count("coordination_gap") == 5 and failure_kinds.count("grant_budget") == 1,
            "do not conflate the baseline Recovery failure with Coordination")
    require(digest(originals["rt-baseline-native/result.json"])
            == read("rt-baseline-native.json")["native_result_sha256"], "baseline result hash")
    changed = [path for path in sorted(set(captured_sources[SUITES[0]]) | set(captured_sources[SUITES[1]]))
               if captured_sources[SUITES[0]].get(path) != captured_sources[SUITES[1]].get(path)]
    require(changed == manifest["source"]["captured_code_map_changed_paths_for_path_fix"],
            "module fix captured source-map difference")
    for path, values in comparison["source_matches"].items():
        require(captured_sources[SUITES[1]][path] == values["changed_run_sha256"]
                == captured_sources[SUITES[2]][path] == values["baseline_run_sha256"]
                and values["identical"] is True, f"captured baseline source comparison: {path}")

    for record_name, prefix in (("source-equivalence.json", "first_refactor"),
                                ("source-equivalence-path-fix.json", "path_fix")):
        equivalence = read(record_name)
        require(equivalence["local_source_commit"] == manifest["source"][prefix + "_local"]
                and equivalence["published_source_commit"] == manifest["source"][prefix + "_published"]
                and equivalence["identical_tree"] == manifest["source"][prefix + "_tree"],
                f"preserved source-equivalence record: {record_name}")
    host = read("observation-path-host.json")
    host_log = originals["observation-path-host.log"]
    require(host["returncode"] == 0 and digest(host_log) == host["log_sha256"], "path-fix host log")
    require(re.findall(rb"Ran (\d+) tests? in", host_log) == [b"20"], "path-fix host wrapper count")
    require(host["source_head"] == manifest["module_path_fix"]["host_followup"]["recorded_head"]
            == manifest["source"]["first_refactor_published"], "preserved precommit host HEAD")
    baseline = read("baseline-refactor-prepare.json")
    require(baseline["result"] == "PASS" and baseline["head"] == manifest["source"]["baseline"]
            and baseline["status"] == "", "baseline checkout preparation")

    listed = set()
    for line in (ROOT / "SHA256SUMS").read_text().splitlines():
        expected, relative = line.split("  ", 1)
        path = Path(relative)
        require(not path.is_absolute() and ".." not in path.parts and relative not in listed,
                "checksum path/inventory")
        require(digest((ROOT / path).read_bytes()) == expected, f"package checksum: {relative}")
        listed.add(relative)
    actual = {str(path.relative_to(ROOT)) for path in ROOT.rglob("*")
              if path.is_file() and path.name != "SHA256SUMS"}
    require(actual == listed, "checksum inventory differs from package files")
    print(json.dumps(dict(integrity="VERIFIED", original_artifacts=len(originals),
                          official_attempts_fail=3, guest_boots=guest_count,
                          guest_pass=0, guest_fail=6, budget_traces="UNSEALED_DIAGNOSTIC_ONLY",
                          product_tests_reexecuted=False, formal_verdict=False), indent=2))


if __name__ == "__main__":
    main()
