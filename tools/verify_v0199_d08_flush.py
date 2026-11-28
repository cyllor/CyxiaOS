#!/usr/bin/env python3
"""Exercise SEC-D08 on the signed scratch mount path of locked A53 QEMU.

Seed a writable signed volume with the existing resident verifier. Reopen the
same volume with the same ELF twice, toggling only the block cache feature
that advertises FLUSH. Judge the guest and device traces on the host.
"""

import argparse
import base64
import json
from pathlib import Path
import subprocess
import time

from qmp_stdio import PipeTransport
from run_qemu import Qmp
from transport import FrameDecoder
from v020_production_modes import rows
from v020_production_qemu import SCRATCH_BYTES, create_scratch, qemu_args, sha, shutdown
from verify_smp import boot_ram_mib, require
from verify_unified import attest_qemu
from verify_v020_signed_resident import ROLES, STARTUP, boot, verify_disk


FLUSH = "VIRTIO_BLK_F_FLUSH"
READ_ONLY = "VIRTIO_BLK_F_RO"
VERSION_1 = "VIRTIO_F_VERSION_1"
DRIVER_OK = "VIRTIO_CONFIG_S_DRIVER_OK"
FAILED = "VIRTIO_CONFIG_S_FAILED"
COUNTERS = ("rd_operations", "wr_operations", "flush_operations")
# A failed or invalid request can leave the successful operation counters at
# zero. The pinned QEMU exposes these counters separately. Do not interpret
# zero successes as proof that a refused mount never accessed the device.
OTHER_COUNTERS = ("unmap_operations", "zone_append_operations")
ERROR_COUNTERS = tuple(f"{prefix}_{counter}" for prefix in ("failed", "invalid")
                       for counter in COUNTERS + OTHER_COUNTERS)


def names(labels):
    return {label.partition(":")[0] for label in labels}


def device_snapshot(qmp, disk: Path) -> dict:
    device, = qmp.execute("x-query-virtio")
    status = qmp.execute("x-query-virtio-status", {"path": device["path"]})
    drive, = (item for item in qmp.execute("query-block") if item["device"] == "scratch")
    stats, = (item["stats"] for item in qmp.execute("query-blockstats")
              if item.get("device") == "scratch")
    require(drive.get("qdev") == "d08" and drive["inserted"]["file"] == str(disk),
            "QEMU block backend differs from the writable scratch input")
    require(stats.get("account_failed") is True and stats.get("account_invalid") is True,
            "QEMU block failure/invalid accounting is disabled or missing")
    require(all(type(stats.get(key)) is int and 0 <= stats[key] < 2**64
                for key in COUNTERS + OTHER_COUNTERS + ERROR_COUNTERS),
            "missing or invalid QEMU block operation counter")
    require(all(stats[key] == 0 for key in OTHER_COUNTERS + ERROR_COUNTERS),
            "unexpected failed, invalid or non-mount block operation")
    return {"virtio": status, "drive": drive["inserted"], "operations": {k: stats[k] for k in COUNTERS}}


def replay_reopen_qmp(transcript: list, raw: bytes, disk: Path) -> tuple:
    """Reconstruct both device observations and the serial input from raw QMP.

    This is a host replay of the live checker inputs, not a formal Verdict or
    an authentication of the producer. A clean process exit is checked separately.
    """
    require(bool(transcript) and transcript[0]["direction"] == "receive"
            and "QMP" in transcript[0]["message"], "missing replay QMP greeting")
    calls = []
    pending = None
    for record in transcript[1:]:
        msg = record["message"]
        if record["direction"] == "send":
            require(pending is None and type(msg.get("id")) is int
                    and msg["id"] == len(calls) + 1, "invalid replay QMP request order")
            pending = msg
        else:
            require(record["direction"] == "receive", "invalid replay QMP direction")
            if "event" in msg and "id" not in msg:
                require(msg["event"] in ("RESUME", "STOP", "SHUTDOWN"),
                        "unexpected replay QMP event")
                continue
            require(pending is not None and msg.get("id") == pending["id"]
                    and type(msg.get("id")) is int and "return" in msg and "error" not in msg,
                    "unmatched or failed replay QMP response")
            calls.append((pending, msg["return"]))
            pending = None
    # A clean quit can disconnect before its response reaches the host.
    if pending is not None:
        require(pending.get("execute") == "quit", "unfinished replay QMP request")
        calls.append((pending, None))
    cursor = 0

    class Replay:
        def execute(self, command, args=None):
            nonlocal cursor
            require(cursor < len(calls), "missing replay QMP command: " + command)
            request, response = calls[cursor]
            expected = {"execute": command, "id": cursor + 1}
            if args is not None:
                expected["arguments"] = args
            require(request == expected, "unexpected replay QMP command: " + command)
            cursor += 1
            return response

    qmp = Replay()
    qmp.execute("qmp_capabilities")
    cpus = qmp.execute("query-cpus-fast")
    memory = qmp.execute("query-memory-size-summary")
    require({(cpu["cpu-index"], cpu["qom-type"]) for cpu in cpus}
            == {(index, "cortex-a53-arm-cpu") for index in range(4)} and len(cpus) == 4
            and memory == {"base-memory": 1024**3, "plugged-memory": 0},
            "unexpected replay QEMU topology")
    initial = device_snapshot(qmp, disk)
    qmp.execute("cont")
    serial = bytearray()
    while cursor < len(calls) and calls[cursor][0].get("execute") == "ringbuf-read":
        chunk = qmp.execute("ringbuf-read", {"device": "cyxlog", "size": 65536, "format": "base64"})
        serial.extend(base64.b64decode(chunk, validate=True))
        require(len(serial) <= 1024 * 1024, "replay serial evidence exceeded its limit")
    require(bytes(serial) == raw and bool(raw), "replay QMP serial differs from raw capture")
    qmp.execute("stop")
    final = device_snapshot(qmp, disk)
    qmp.execute("quit")
    require(cursor == len(calls), "unexpected trailing replay QMP commands")
    return initial, final


def check_device(snapshot: dict, flush: bool) -> dict:
    device = snapshot["virtio"]
    media = snapshot["drive"]
    features = names(device["host-features"]["dev-features"])
    require(device["device-id"] == 2 and VERSION_1 in names(device["host-features"]["transports"]),
            "expected a modern VirtIO block device")
    require(media["ro"] is False and media["drv"] == "raw" and READ_ONLY not in features
            and media["image"]["virtual-size"] == SCRATCH_BYTES,
            "expected a writable 512 MiB raw block backend")
    require((FLUSH in features) == flush and media["cache"]["no-flush"] is False,
            "observed device FLUSH support differs from the test input")
    return {"host_features": sorted(features), "status": sorted(names(device["status"]["statuses"]))}


def check_reopen(lines: list, snapshot: dict, *, flush: bool, before: str, after: str) -> dict:
    detail = check_device(snapshot, flush)
    operations = snapshot["operations"]
    require(rows(lines, "SMP_BOOT_OK") == [(4, 15, 0)], "four-vCPU boot did not complete")
    require(not any(line.startswith(("FAIL", "PANIC", "SMP_ERROR")) for line in lines), "guest failed")
    # A semantic mount refusal must not hide a transport failure or UNKNOWN
    # custody; nor can a successful writable mount carry either witness.
    for marker in ("V020_W11_MEDIA_IO_ERROR", "V020_SEC_D_BLOCK_MMIO_UNKNOWN"):
        require(not rows(lines, marker), "unexpected device failure: " + marker)
    attach_errors = rows(lines, "V020_W11_MEDIA_ATTACH_ERROR")
    boot_rows = rows(lines, "V020_SIGNED_RESIDENT_BOOT")
    media_steps = rows(lines, "V020_W11_MEDIA_STEP")
    states = [line for line in lines if line.startswith("V020_STARTUP ")]
    if flush:
        require(DRIVER_OK in detail["status"] and FAILED not in detail["status"]
                and FLUSH in names(snapshot["virtio"]["guest-features"]["dev-features"]),
                "driver did not negotiate FLUSH")
        require(not attach_errors and not states and boot_rows == [(2, len(ROLES), 0)]
                and (4, 1, 2) in media_steps, "signed mount did not confirm the next BootEpoch")
        require(lines.index("V020_W11_MEDIA_STEP a=4 b=1 c=2")
                < lines.index(f"V020_SIGNED_RESIDENT_BOOT a=2 b={len(ROLES)} c=0"),
                "signed roles started before durable BootEpoch confirmation")
        require(all(operations[key] > 0 for key in COUNTERS) and before != after,
                "the writable mount lacks observed media I/O and FLUSH")
    else:
        require(FAILED in detail["status"] and DRIVER_OK not in detail["status"],
                "driver did not refuse the device before setting DRIVER_OK")
        require(attach_errors == [(3, 0, 0)] and states == [STARTUP] and not boot_rows and not media_steps
                and not rows(lines, "V020_W11_MEDIA_IO") and not rows(lines, "V020_SIGNED_RESIDENT_ROLE")
                and not rows(lines, "V020_SIGNED_RESIDENT_PROGRESS")
                and not rows(lines, "V020_SIGNED_RESIDENT_CPU"),
                "guest did not fence the writable mount at device attachment")
        require(all(operations[key] == 0 for key in COUNTERS) and before == after,
                "rejected device performed media I/O or changed the volume")
    return {**detail, "operations": operations, "before_sha256": before, "after_sha256": after,
            "boot_rows": boot_rows, "attach_errors": attach_errors}


def reopen_argv(binary: Path, elf: Path, disk: Path, *, flush: bool) -> list:
    require("," not in str(disk), "scratch path cannot contain a comma in QEMU drive options")
    argv = qemu_args(str(binary), "", elf, 0, disk, nic=False, qmp_stdio=True)
    cache = "on" if flush else "off"
    argv[argv.index("virtio-blk-device,drive=scratch")] += f",id=d08,write-cache={cache},config-wce=off"
    argv.append("-S")
    return argv


def reopen(binary: Path, elf: Path, disk: Path, output: Path, timeout: float,
           *, flush: bool, offline_config: bytes | None = None) -> dict:
    output.mkdir()
    before = sha(disk)
    argv = reopen_argv(binary, elf, disk, flush=flush)
    (output / "argv.json").write_text(json.dumps(argv, indent=2) + "\n")
    raw = bytearray()
    frames = []
    decoder = FrameDecoder()
    with (output / "qemu-stderr.log").open("wb") as stderr:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, bufsize=0)
        qmp = None
        try:
            deadline = time.monotonic() + timeout
            qmp = Qmp(PipeTransport(proc))
            require("QMP" in qmp.receive(deadline), "invalid QMP greeting")
            qmp.execute("qmp_capabilities")
            cpus = qmp.execute("query-cpus-fast")
            memory = qmp.execute("query-memory-size-summary")
            require({(cpu["cpu-index"], cpu["qom-type"]) for cpu in cpus}
                    == {(index, "cortex-a53-arm-cpu") for index in range(4)} and len(cpus) == 4
                    and memory == {"base-memory": 1024**3, "plugged-memory": 0}, "unexpected QEMU topology")
            initial = device_snapshot(qmp, disk)
            check_device(initial, flush)
            require(all(initial["operations"][k] == 0 for k in COUNTERS), "unexpected I/O before guest start")
            qmp.execute("cont")
            while time.monotonic() < deadline:
                data = qmp.execute("ringbuf-read", {"device": "cyxlog", "size": 65536, "format": "base64"})
                chunk = base64.b64decode(data, validate=True)
                raw.extend(chunk)
                require(len(raw) <= 1024 * 1024, "serial evidence exceeded its limit")
                frames.extend(decoder.feed(chunk))
                if any(frame.startswith((b"V020_STARTUP ", b"V020_SIGNED_RESIDENT_PROGRESS ",
                                         b"FAIL", b"PANIC", b"SMP_ERROR")) for frame in frames):
                    qmp.execute("stop")
                    final = device_snapshot(qmp, disk)
                    break
                time.sleep(0.015)
            else:
                raise TimeoutError("no guest mount result")
            require(decoder.loss == decoder.corrupt == 0, "serial evidence contains lost or corrupt frames")
        finally:
            shutdown(proc, qmp)
            proc.stdin.close()
            proc.stdout.close()
            (output / "serial.bin").write_bytes(raw)
            (output / "serial.txt").write_bytes(b"".join(frames))
            (output / "process-exit.json").write_text(json.dumps({"returncode": proc.returncode}) + "\n")
            if qmp is not None:
                (output / "qmp.jsonl").write_text("".join(json.dumps(row) + "\n" for row in qmp.transcript))
    require(proc.returncode == 0, "QEMU did not shut down cleanly")
    transcript = [json.loads(line) for line in (output / "qmp.jsonl").read_text().splitlines()]
    replayed = replay_reopen_qmp(transcript, (output / "serial.bin").read_bytes(), disk)
    require(replayed == (initial, final), "replay differs from live device observations")
    lines = b"".join(frames).decode("ascii").splitlines()
    detail = check_reopen(lines, final, flush=flush, before=before, after=sha(disk))
    if flush:
        detail["policy_sha256"] = verify_disk(disk, 2, rows(lines, "V020_SIGNED_RESIDENT_ROLE"),
                                              expected_policy_envelope=offline_config)
    detail["qmp_replay_checked"] = True
    detail["capture_sha256"] = {name: sha(output / name) for name in
                                ("argv.json", "serial.bin", "serial.txt", "qmp.jsonl",
                                 "qemu-stderr.log", "process-exit.json")}
    return detail


def preserve_disk(disk: Path, output: Path, expected: str) -> str:
    """Retain independently replayable bytes before the next writable boot."""
    require(disk.stat().st_size == SCRATCH_BYTES, "unexpected scratch image size")
    zero = bytes(1024 * 1024)
    with disk.open("rb") as source, output.open("xb") as target:
        for block in iter(lambda: source.read(len(zero)), b""):
            if block == zero[:len(block)]:
                target.seek(len(block), 1)
            else:
                target.write(block)
        target.truncate()
    require(output.stat().st_size == SCRATCH_BYTES and sha(output) == expected
            and sha(disk) == expected, "preserved disk differs from the observed image")
    return expected


def seal_seed_capture(seed: dict, seed_dir: Path, disk: Path) -> None:
    """Seal a returned boot's raw evidence even when its semantic check failed."""
    seed["capture_sha256"] = {
        name: sha(seed_dir / name) for name in ("serial.bin", "serial.txt", "qemu-stderr.log")
    }
    # Successful budget capture has its own stopped bytes and QMP transcript.
    # Failed-progress capture is separately recorded by the resident verifier.
    for name in ("cpu0-budget-trace.bin", "budget-qmp.jsonl", "role-syscall-abi.bin",
                 "decision-returns.bin"):
        if (seed_dir / name).is_file():
            seed["capture_sha256"][name] = sha(seed_dir / name)
    seed["preserved_disk_sha256"] = preserve_disk(disk, seed_dir / "scratch-after.raw", sha(disk))
    require(seed["status"] == "PASS",
            "could not seed a signed volume at BootEpoch 1: " + str(seed.get("error", "unknown")))


def bind_pre_run(args, binary: Path, fresh: Path, reopen_elf: Path, output: Path) -> dict:
    """Validate the externally pinned run before starting a formal capture."""
    if args.pre_run is None:
        return {}
    import sys

    import check_v0199_d08_verdict as checker
    from v0199_formal_run import _read_manifest, load_frozen_run, verify_artifact
    from verify_v0199_verdicts import safe_file, strict_json

    root = args.input_root.resolve(strict=True)
    run = load_frozen_run(_read_manifest(args.pre_run), args.pre_run_sha256, root)
    declared = [row for row in run["proofs"]
                if (row["test_id"], row["proof_class"]) == (checker.TEST_ID, "RUNTIME_QEMU")]
    require(len(declared) == 1, "expected one frozen D08 runtime proof")
    proof = declared[0]
    require(proof["checker"]["sha256"] == sha(Path(checker.__file__)), "wrong frozen D08 checker")
    config = strict_json(verify_artifact(root, proof["checker_config"], read_limit=16 * 1024))
    require(isinstance(config, dict) and set(config) == {"schema", "python", "support_sha256"}
            and isinstance(config["support_sha256"], dict), "invalid frozen D08 checker configuration")
    support = config.get("support_sha256", {})
    require(sys.implementation.name == "cpython" and config.get("python") == list(sys.version_info[:3])
            and set(support) == set(checker.SUPPORT_SOURCES)
            and all(sha(Path(__file__).resolve().parent / name) == expected for name, expected in support.items()),
            "wrong frozen D08 Python implementation or support files")
    actual = {"qemu": binary, "fresh_elf": fresh, "reopen_elf": reopen_elf,
              "offline_config": args.offline_config.resolve(strict=True)}
    frozen = {**proof.get("artifacts", {}), "reopen_elf": proof["binary"]}
    require(all(name in frozen and file.stat().st_size == frozen[name]["bytes"]
                and sha(file) == frozen[name]["sha256"] for name, file in actual.items()),
            "observed D08 startup artifacts differ from the frozen case")
    descriptors = {"plan": proof["input"], "checker_config": proof["checker_config"],
                   **{name: run[name] for name in ("security_profile", "rule_profile", "platform")}}
    inputs = {**actual, **{name: safe_file(root, ref["path"]) for name, ref in descriptors.items()}}
    _, original_paths, _, timeout = checker._frozen_configuration(proof, inputs)
    require(original_paths == {"qemu_path": binary, "fresh_elf_path": fresh, "reopen_elf_path": reopen_elf,
                               "scratch_path": output / "scratch.raw"} and timeout == args.timeout,
            "actual D08 invocation differs from the frozen case plan")
    return {"run_id": run["run_id"], "pre_run_sha256": args.pre_run_sha256}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("fresh-elf", "reopen-elf", "qemu", "qemu-source", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--qemu-sha256", required=True)
    parser.add_argument("--offline-config", type=Path,
                        help="exact signed config installed in both catalog-built ELF files")
    parser.add_argument("--catalog", type=Path, help="exact canonical signed D08 test catalog")
    parser.add_argument("--pre-run", type=Path)
    parser.add_argument("--pre-run-sha256")
    parser.add_argument("--input-root", type=Path)
    parser.add_argument("--timeout", type=float, default=45)
    args = parser.parse_args()
    if args.catalog is not None and args.offline_config is None:
        parser.error("--catalog requires --offline-config to identify the exact signed envelope")
    binding = (args.pre_run, args.pre_run_sha256, args.input_root)
    if any(binding) and (not all(binding) or args.offline_config is None):
        parser.error("formal capture requires --pre-run, --pre-run-sha256, --input-root and --offline-config")
    require(1 <= args.timeout <= 120, "invalid run timeout")
    binary = args.qemu.resolve(strict=True)
    fresh = args.fresh_elf.resolve(strict=True)
    reopen_elf = args.reopen_elf.resolve(strict=True)
    offline_config = None if args.offline_config is None else args.offline_config.read_bytes()
    images = {"fresh_elf_sha256": sha(fresh), "reopen_elf_sha256": sha(reopen_elf)}
    require(all(boot_ram_mib(image.read_bytes()) == 1024 for image in (fresh, reopen_elf)),
            "expected linked 1 GiB boot profiles")
    output = args.output.resolve()
    run_binding = bind_pre_run(args, binary, fresh, reopen_elf, output)
    identity = attest_qemu(binary, args.qemu_source)
    require(identity["qemu_pmu_patch_attested"] and identity["qemu_sha256"] == args.qemu_sha256,
            "unexpected QEMU binary or source")
    output.mkdir(parents=True, exist_ok=False)
    result = {"id": "D08", "proof_class": "RUNTIME_QEMU", "scope": "signed-scratch-mount-flush",
              "formal_status": "NOT_RUN", "status": "FAIL", "checker_sha256": sha(Path(__file__)),
              "timeout_seconds": args.timeout,
              **identity, **images, **run_binding}
    try:
        catalog = args.catalog.resolve(strict=True) if args.catalog else None
        if catalog:
            # Diagnostic capture input validation; formal replay uses its own
            # frozen profile/config inputs, not this public test root.
            from v020_g4_d08_catalog import read_catalog
            policy, catalog_hashes = read_catalog(catalog)
            require(policy == offline_config, "catalog differs from the signed offline config")
        else:
            catalog_hashes = None
        result["policy_input_scope"] = "canonical-test-catalog" if catalog else ("explicit-offline-config" if offline_config is not None else "legacy-opaque-scratch")
        result["catalog_sha256"] = catalog_hashes
        disk = output / "scratch.raw"
        require("," not in str(disk), "scratch path cannot contain a comma in QEMU drive options")
        create_scratch(disk)
        result["initial_disk_sha256"] = sha(disk)
        seed_dir = output / "seed"
        result["seed"] = boot(str(binary), fresh, seed_dir, args.timeout, disk, 1,
                              budget_trace=True, expected_policy_envelope=offline_config)
        seed = result["seed"]
        seal_seed_capture(seed, seed_dir, disk)
        negative_dir = output / "without-flush"
        result["without_flush"] = reopen(binary, reopen_elf, disk, negative_dir, args.timeout,
                                         flush=False, offline_config=offline_config)
        negative = result["without_flush"]
        negative["preserved_disk_sha256"] = preserve_disk(
            disk, negative_dir / "scratch-after.raw", negative["after_sha256"])
        require(seed["preserved_disk_sha256"] == negative["before_sha256"]
                == negative["preserved_disk_sha256"], "retained negative media differs from the seed")
        result["with_flush"] = reopen(binary, reopen_elf, disk, output / "with-flush", args.timeout,
                                      flush=True, offline_config=offline_config)
        positive = result["with_flush"]
        require(negative["after_sha256"] == positive["before_sha256"]
                and set(positive["host_features"]) - {FLUSH} == set(negative["host_features"]),
                "paired boots used different media or another device feature changed")
        require(sha(fresh) == images["fresh_elf_sha256"] and sha(reopen_elf) == images["reopen_elf_sha256"]
                and sha(binary) == identity["qemu_sha256"], "an input binary changed during the run")
        if catalog:
            require(read_catalog(catalog) == (offline_config, catalog_hashes), "catalog changed during the run")
        result["status"] = "PASS"
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        result["error"] = str(error)
    report = json.dumps(result, indent=2) + "\n"
    (output / "summary.json").write_text(report)
    print(report, end="")
    return int(result["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
