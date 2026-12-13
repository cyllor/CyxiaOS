"""Verify shared immutable inputs and complete results for the dynamic CI lane.

Only locked source archives cross jobs. Each native worker materializes and
rechecks its own SDK/runtime; no mutable build tree or authorization is shared.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil

if __package__:
    from . import chromium_sdk as sdk
    from . import chromium_debian_runtime as runtime
    from . import linux_process_native_ci as build_ci
else:
    import chromium_sdk as sdk
    import chromium_debian_runtime as runtime
    import linux_process_native_ci as build_ci


MANIFEST = "dynamic-input-manifest.json"
CASES = ("dynamic-sdk", "dynamic-epoll")
REQUIRED_JOBS = ("host-contracts", "runtime-inputs", "qemu-inputs", "native-cases")
require = build_ci.require


def lock_identity():
    return {str(path.relative_to(sdk.ROOT)): sdk.digest(path)["sha256"]
            for path in (sdk.DEFAULT_LOCK, sdk.MATERIALIZATION_LOCK, runtime.DEFAULT_LOCK)}


def checked_archives(dist):
    """Recheck the fixed SDK, signed package index and every locked .deb."""
    dist = sdk.plain(dist)
    sdk_inputs = sdk.lock_inputs()
    identities = {}
    for name in ("clang", "sysroot"):
        entry = sdk_inputs[name]
        filename = entry["archive_sha256"] + ".tar.xz"
        sdk.verify_archive(dist / filename, entry)
        identities[filename] = {"bytes": entry["archive_bytes"],
                                "sha256": entry["archive_sha256"]}
    lock, _ = runtime.authenticated_inputs()
    runtime.validate_index(dist / "Packages-arm64.xz", lock)
    identities["Packages-arm64.xz"] = {key: lock["package_index"][key]
                                       for key in ("bytes", "sha256")}
    for row in lock["packages"]:
        filename = Path(sdk.archive_path(row["Filename"])).name
        require(filename not in identities, "duplicate dynamic input filename")
        identity = {"bytes": int(row["Size"]), "sha256": row["SHA256"]}
        runtime.checked(dist / filename, identity)
        identities[filename] = identity
    actual = {path.name for path in dist.iterdir()}
    require(actual in (set(identities), set(identities) | {MANIFEST})
            and all(path.is_file() and not path.is_symlink() for path in dist.iterdir()),
            "unexpected dynamic input distribution contents")
    return dict(sorted(identities.items()))


def seal_runtime(dist, source, producer, records=None):
    require(re.fullmatch(r"[0-9a-f]{40}", source) is not None, "invalid source identity")
    require(set(producer) == {"run_id", "run_attempt"}
            and all(isinstance(value, str) and value.isdecimal() and int(value) > 0
                    for value in producer.values()), "invalid dynamic input producer")
    manifest = sdk.plain(dist / MANIFEST, fresh=True)
    receipt = {"schema_version": 1, "kind": "NATIVE_DYNAMIC_CI_INPUTS",
               "source_commit": source, "producer": producer,
               "locks": lock_identity(), "files": checked_archives(dist),
               "fetch_receipts": records or {}}
    build_ci.write_json(manifest, receipt)
    return build_ci.digest(manifest)


def verify_runtime(dist, source, expected):
    require(re.fullmatch(r"[0-9a-f]{64}", expected or "") is not None,
            "missing producer manifest digest")
    dist = sdk.plain(dist)
    manifest = sdk.plain(dist / MANIFEST)
    require(build_ci.digest(manifest) == expected, "dynamic manifest differs from producer output")
    receipt = sdk.document(manifest)
    require(receipt.get("schema_version") == 1 and receipt.get("kind") == "NATIVE_DYNAMIC_CI_INPUTS"
            and receipt.get("source_commit") == source and receipt.get("locks") == lock_identity(),
            "dynamic input source or locks differ")
    require(receipt.get("files") == checked_archives(dist), "dynamic archive identity changed")
    return receipt


def restore_runtime(dist, destination, evidence, source, expected):
    receipt = verify_runtime(dist, source, expected)
    destination = sdk.plain(destination, fresh=True)
    destination.mkdir(parents=True)
    entries = sdk.lock_inputs()
    sdk.assemble(destination / "sdk", dist / (entries["clang"]["archive_sha256"] + ".tar.xz"),
                 dist / (entries["sysroot"]["archive_sha256"] + ".tar.xz"))
    runtime.assemble(dist, destination / "runtime")
    # Extraction must not mutate the shared source archives.
    require(verify_runtime(dist, source, expected) == receipt, "runtime inputs changed during assembly")
    evidence = sdk.plain(evidence)
    evidence.mkdir(parents=True, exist_ok=True)
    for name, path in (("sdk-receipt.json", destination / "sdk/sdk-receipt.json"),
                       ("runtime-receipt.json", destination / "runtime/runtime-receipt.json"),
                       (MANIFEST, dist / MANIFEST)):
        shutil.copyfile(path, evidence / name)
    build_ci.write_json(evidence / "fetch-receipt.json", receipt["fetch_receipts"])


def check_native_result(output, case, source):
    require(case in CASES, "unknown native dynamic case")
    report = sdk.document(output / "summary.json")
    require(report.get("kind") == "NATIVE_DYNAMIC_SDK_CI" and report.get("case") == case
            and report.get("status") == "PASS" and report.get("proof_class") == "RUNTIME_QEMU"
            and report.get("source_commit") == source and report.get("guest_execution") is True
            and report.get("inputs_unchanged") is True and report.get("guest_result_status") == "PASS"
            and report.get("production_acceptance") is False
            and report.get("formal_gate_status_changed") is False
            and report.get("browser_execution") == "NOT_RUN", "incomplete native dynamic result")
    commands = report.get("commands", [])
    require(isinstance(commands, list) and commands
            and {"guest", "recheck-capture"} <= {row.get("label") for row in commands}
            and all(row.get("status") == "COMPLETED" and row.get("returncode") == 0 for row in commands),
            "native dynamic commands did not all complete successfully")
    capture = output / "guest/run.json"
    require(report.get("run_sha256") == build_ci.digest(capture), "native capture differs from result")
    raw = sdk.document(capture)
    require(raw.get("status") == "PASS" and raw.get("guest_execution") is True
            and raw.get("qemu_started") is True and raw.get("qemu_exit") == 0
            and raw.get("timeout_seconds") == 120 and raw.get("diagnostic_only") is not True
            and raw.get("production_acceptance") is False and raw.get("control_plane") == "off",
            "native capture is missing, failed or diagnostic-only")
    return report


def check_jobs(needs):
    require(isinstance(needs, dict) and set(needs) == set(REQUIRED_JOBS)
            and all(isinstance(value, dict) and value.get("result") == "success"
                    for value in needs.values()), "required dynamic validation jobs did not all succeed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("fetch-runtime", "restore-runtime", "check-case", "check-jobs"))
    parser.add_argument("--case", choices=CASES)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.operation == "check-jobs":
        needs = json.loads(os.environ["NEEDS_JSON"])
        print(json.dumps({name: row.get("result") for name, row in needs.items()}, indent=2))
        check_jobs(needs)
        return
    source = os.environ["EXPECTED_SOURCE"]
    if args.operation == "check-case":
        require(args.case is not None and args.output is not None, "native case and output are required")
        check_native_result(args.output, args.case, source)
        return
    temp = Path(os.environ["RUNNER_TEMP"])
    dist = temp / "native-dynamic-sdk-archives"
    if args.operation == "fetch-runtime":
        sdk.plain(dist, fresh=True).mkdir()
        records = {"sdk": sdk.fetch(dist), "runtime": runtime.fetch(dist)}
        print(seal_runtime(dist, source,
                           {"run_id": os.environ["GITHUB_RUN_ID"],
                            "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"]}, records))
    else:
        restore_runtime(dist, temp / "native-dynamic-sdk-inputs",
                        Path("artifacts/native-dynamic-sdk/tools"), source,
                        os.environ["RUNTIME_MANIFEST_SHA256"])


if __name__ == "__main__":
    main()
