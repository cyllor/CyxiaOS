"""Replay SEC-D08 from authenticated, frozen inputs and retained raw evidence.

The formal dispatcher authenticates both the run and the archive envelope
before invoking this checker. A diagnostic runner's status is never used as
the verdict. Invocation paths refer to the original run and are never opened.
"""

from collections.abc import Mapping
from hashlib import sha256
from pathlib import Path, PurePosixPath
import struct

from check_elf import boot_profile, inspect_elf
from transport import FrameDecoder
from v020_production_media import BLOCK_BYTES, REDO_HEADER_BYTES, SECURITY_HOME
from v020_production_modes import rows
from v020_production_qemu import SCRATCH_BYTES
from v020_snapshot_envelopes import DATA_START, crc32c_zeroed
from verify_qemu_attestation import PINNED_QEMU_COMMIT, PINNED_QEMU_PATCH_SHA256, PATCHED_QEMU_SOURCE_SHA256
from verify_v0199_d08_flush import (
    COUNTERS, FLUSH, ROLES, check_device, check_reopen, reopen_argv, replay_reopen_qmp, verify_disk,
)
from verify_v0199_verdicts import sha_path, strict_json
from verify_v020_sec_f import append_redo


TEST_ID = 0x00050008
CHECKER_ID = 0x00050008
CHECKER_VERSION = 1
PLAN_SCHEMA = "cyxia-sec-d08-plan/v1"
CHECKER_SCHEMA = "cyxia-sec-d08-checker/v1"
QMP_VERSION = {"qemu": {"major": 10, "minor": 2, "micro": 2}, "package": "v10.2.2-dirty"}
PATH_FIELDS = ("qemu_path", "fresh_elf_path", "reopen_elf_path", "scratch_path")
INPUTS = ("plan", "qemu", "fresh_elf", "reopen_elf", "offline_config", "checker_config",
          "security_profile", "rule_profile", "platform")
SUPPORT_SOURCES = (
    "check_elf.py", "check_prototype_evidence.py", "check_v13_disk.py", "elf64.py",
    "issue_v0199_verdict.py", "qmp_stdio.py", "run_qemu.py", "transport.py", "v0199_formal_run.py",
    "v020_production_media.py", "v020_production_modes.py", "v020_production_qemu.py",
    "v020_snapshot_envelopes.py", "verify_smp.py", "verify_qemu_attestation.py", "verify_v0199_a53_handoff.py",
    "verify_v0199_d08_flush.py", "verify_v0199_verdicts.py", "verify_v020_g0_freeze.py",
    "verify_v020_sec_f.py", "verify_v020_signed_resident.py",
)
PHASES = ("without-flush", "with-flush")
PHASE_FILES = ("argv.json", "qmp.jsonl", "serial.bin", "process-exit.json")
SERIAL_FIELDS = (
    "SMP_BOOT_OK", "V020_W11_MEDIA_IO_ERROR", "V020_SEC_D_BLOCK_MMIO_UNKNOWN",
    "V020_W11_MEDIA_ATTACH_ERROR", "V020_W11_MEDIA_STEP", "V020_W11_MEDIA_IO",
    "V020_SIGNED_RESIDENT_BOOT", "V020_SIGNED_RESIDENT_ROLE",
    "V020_SIGNED_RESIDENT_PROGRESS", "V020_SIGNED_RESIDENT_CPU",
)
EVIDENCE = (
    "summary.json", "seed/serial.bin", "seed/scratch-after.raw", "without-flush/scratch-after.raw",
    "scratch.raw",
    *(f"{phase}/{name}" for phase in PHASES for name in PHASE_FILES),
)


class D08VerdictError(ValueError):
    def __init__(self, reason_code, message):
        super().__init__(message)
        self.reason_code = reason_code


def _require(condition, reason, message):
    if not condition:
        raise D08VerdictError(reason, message)


def _available(paths, names, reason):
    missing = [name for name in names if name not in paths or not paths[name].is_file()]
    _require(not missing, reason, "missing D08 input: " + ", ".join(missing))


def _read(path, limit, reason):
    with path.open("rb") as src:
        data = src.read(limit + 1)
    _require(0 < len(data) <= limit, reason, f"invalid D08 input size: {path.name}")
    return data


def _json(path, limit, reason):
    try:
        return strict_json(_read(path, limit, reason))
    except (UnicodeError, RecursionError, ValueError) as exc:
        raise D08VerdictError(reason, f"invalid D08 JSON: {path.name}") from exc


def frozen_platform(qemu_sha256):
    return {
        "schema": "cyxia-verdict-qemu-platform/v1",
        "machine": "virt-10.2,gic-version=2,secure=off,virtualization=off",
        "cpu": "cortex-a53", "cpus": 4, "ram_mib": 1024,
        "qemu_sha256": qemu_sha256,
        "qemu_source_commit": PINNED_QEMU_COMMIT,
        "qemu_patch_sha256": PINNED_QEMU_PATCH_SHA256,
        "qemu_source_sha256": PATCHED_QEMU_SOURCE_SHA256,
    }


def _frozen_configuration(expected, inputs):
    _require(expected.get("test_id") == TEST_ID and expected.get("proof_class") == "RUNTIME_QEMU"
             and expected.get("checker_id") == CHECKER_ID and expected.get("checker_version") == CHECKER_VERSION
             and expected.get("boot_epoch") == 2, 9, "inapplicable D08 checker, key or BootEpoch")
    checker = _json(inputs["checker_config"], 16 * 1024, 9)
    _require(isinstance(checker, dict) and checker.get("schema") == CHECKER_SCHEMA, 9,
             "inapplicable D08 checker configuration")
    plan_raw = _read(inputs["plan"], 16 * 1024, 9)
    try:
        plan = strict_json(plan_raw)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise D08VerdictError(9, "invalid D08 case plan") from exc
    _require(isinstance(plan, dict) and set(plan) == {"schema", "timeout_seconds", *PATH_FIELDS}
             and plan["schema"] == PLAN_SCHEMA and type(plan["timeout_seconds"]) is int
             and 1 <= plan["timeout_seconds"] <= 120 and sha256(plan_raw).hexdigest() == expected.get("input_hash"),
             9, "inapplicable frozen D08 case plan")
    original_paths = {}
    for name in PATH_FIELDS:
        text = plan[name]
        _require(isinstance(text, str) and "\x00" not in text, 9, "invalid D08 invocation path")
        path = PurePosixPath(text)
        _require(path.is_absolute() and path.name and path.as_posix() == text and ".." not in path.parts,
                 9, "noncanonical D08 invocation path")
        original_paths[name] = Path(text)
    _require(len(set(original_paths.values())) == len(PATH_FIELDS) and "," not in plan["scratch_path"],
             9, "ambiguous D08 invocation paths")

    qemu_sha256 = sha_path(inputs["qemu"])
    platform = _json(inputs["platform"], 16 * 1024, 9)
    _require(platform == frozen_platform(qemu_sha256)
             and type(platform["cpus"]) is int and type(platform["ram_mib"]) is int,
             7, "frozen platform does not apply to the D08 QEMU procedure")

    profile = _read(inputs["security_profile"], 256, 9)
    rule = _read(inputs["rule_profile"], 65_536, 9)
    config = _read(inputs["offline_config"], 588, 9)
    profile_sha = sha256(profile).digest()
    rule_sha = sha256(rule).digest()
    _require(len(profile) == 256 and struct.unpack_from("<IHH", profile) == (0x43595350, 3, 256)
             and not any(profile[221:]) and profile[16:48] == rule_sha
             and len(rule) >= 32 and struct.unpack_from("<IHH", rule) == (0x43595255, 2, 32)
             and len(config) == 588 and struct.unpack_from("<IHHII", config) == (0x43594F46, 1, 256, 588, 268)
             and profile[8:16] == config[48:56] and config[64:128] == rule_sha + profile_sha
             and expected.get("security_profile_hash") == profile_sha.hex()
             and expected.get("rule_hash") == rule_sha.hex(), 9, "D08 signed policy binding differs")

    images = {name: _read(inputs[name], 128 * 1024 * 1024, 9) for name in ("fresh_elf", "reopen_elf")}
    for image in images.values():
        try:
            _require(boot_profile(image)["ram_mib"] == 1024, 9, "D08 requires the linked 1 GiB platform")
            loads = inspect_elf(image)["loads"]
        except (ValueError, struct.error) as exc:
            raise D08VerdictError(9, "inapplicable D08 linked AArch64 image") from exc
        # The optimizer may split the fixed SecurityProfile bytes. The signed
        # envelope must be loaded intact and binds both profile digests.
        _require(any(image.find(config, seg["offset"], seg["offset"] + seg["size"]) != -1
                     for seg in loads if not seg["flags"] & 2),
                 9, "D08 ELF does not contain the frozen signed configuration")
    hashes = {name + "_sha256": sha256(image).hexdigest() for name, image in images.items()}
    _require(hashes["reopen_elf_sha256"] == expected.get("binary_hash"), 9, "wrong frozen D08 reopen ELF")
    hashes["qemu_sha256"] = qemu_sha256
    return config, original_paths, hashes, plan["timeout_seconds"]


def _serial_lines(raw):
    decoder = FrameDecoder()
    try:
        frames = decoder.feed(raw)
        lines = b"".join(frames).decode("ascii").splitlines()
        for label in SERIAL_FIELDS:
            rows(lines, label)
    except (UnicodeError, ValueError) as exc:
        raise D08VerdictError(5, "invalid D08 serial frames") from exc
    _require(bool(lines) and decoder.loss == decoder.corrupt == 0 and not decoder.buffer, 5,
             "missing, partial or corrupt D08 serial frames")
    return lines


def _reopen(evidence, phase, original_paths, before, after):
    flush = phase == "with-flush"
    argv = _json(evidence[f"{phase}/argv.json"], 32 * 1024, 5)
    _require(isinstance(argv, list) and all(isinstance(arg, str) for arg in argv), 5, "invalid D08 argv")
    _require(argv == reopen_argv(original_paths["qemu_path"], original_paths["reopen_elf_path"],
                                 original_paths["scratch_path"], flush=flush), 3, "D08 observed argv differs")
    exit_record = _json(evidence[f"{phase}/process-exit.json"], 512, 5)
    _require(isinstance(exit_record, dict) and set(exit_record) == {"returncode"}
             and type(exit_record["returncode"]) is int, 5, "invalid D08 process exit record")
    _require(exit_record["returncode"] == 0, 2, "D08 reopen did not complete with a clean QEMU exit")
    raw = _read(evidence[f"{phase}/serial.bin"], 1024 * 1024, 5)
    lines = _serial_lines(raw)
    try:
        stream = _read(evidence[f"{phase}/qmp.jsonl"], 8 * 1024 * 1024, 5)
        transcript = [strict_json(line) for line in stream.splitlines()]
        version = transcript[0]["message"]["QMP"]["version"]
        initial, final = replay_reopen_qmp(transcript, raw, original_paths["scratch_path"])
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError) as exc:
        raise D08VerdictError(5, f"invalid D08 QMP replay in {phase}") from exc
    _require(version == QMP_VERSION, 3, "D08 QMP version differs from the pinned runtime")
    try:
        initial_features = check_device(initial, flush)["host_features"]
        final_features = check_device(final, flush)["host_features"]
    except ValueError as exc:
        raise D08VerdictError(3, f"D08 observed device configuration differs in {phase}") from exc
    except (KeyError, IndexError, TypeError, AttributeError) as exc:
        raise D08VerdictError(5, f"invalid D08 device observation in {phase}") from exc
    for snapshot in (initial, final):
        operations = snapshot["operations"]
        _require(all(type(operations[key]) is int and operations[key] >= 0 for key in COUNTERS), 5,
                 "invalid D08 device counters")
    _require(initial_features == final_features and not any(initial["operations"].values()), 3,
             "D08 pre-run device features or I/O contradict the frozen scenario")
    try:
        check_reopen(lines, final, flush=flush, before=before, after=after)
    except ValueError as exc:
        raise D08VerdictError(4, str(exc)) from exc
    except (KeyError, TypeError, AttributeError, IndexError) as exc:
        raise D08VerdictError(5, f"invalid D08 semantic evidence in {phase}") from exc
    return lines, set(final_features)


def _boot_pair(disk, epoch, config, lines):
    with disk.open("rb") as src:
        src.seek(2 * BLOCK_BYTES)
        group = src.read(6 * BLOCK_BYTES)
        src.seek(SECURITY_HOME * BLOCK_BYTES)
        home = src.read(BLOCK_BYTES)
    _require(len(group) == 6 * BLOCK_BYTES, 5, "truncated D08 BootPair redo")
    state_at = BLOCK_BYTES + REDO_HEADER_BYTES
    epoch_at = 3 * BLOCK_BYTES + REDO_HEADER_BYTES
    state = group[state_at:state_at + BLOCK_BYTES]
    boot = group[epoch_at:epoch_at + BLOCK_BYTES]
    config_digest = sha256(config).digest()
    for page in (home, state):
        _require(len(page) == BLOCK_BYTES and struct.unpack_from("<IHH", page) == (0x43595353, 2, 248)
                 and struct.unpack_from("<I", page, 72)[0] == crc32c_zeroed(page, 72), 5,
                 "invalid D08 SecurityStateStore v2 image")
        _require(page[88:120] == config_digest, 3, "D08 durable policy hash differs from the frozen config")
    try:
        verify_disk(disk, epoch, rows(lines, "V020_SIGNED_RESIDENT_ROLE"), expected_policy_envelope=config)
    except ValueError as exc:
        raise D08VerdictError(4, str(exc)) from exc
    records = {}
    append_redo(records, 2, 4 * (epoch - 1) + 1, epoch,
                ((SECURITY_HOME, state), (DATA_START, boot)), epoch=epoch)
    _require(group == b"".join(records.values()), 4, "D08 BootPair lacks the exact durable COMMIT")


def judge_d08(expected: Mapping[str, object], inputs: Mapping[str, Path],
              evidence: Mapping[str, Path]) -> None:
    """Return successfully only if the archived writable FLUSH gate replays."""
    _available(inputs, INPUTS, 1)
    config, original_paths, hashes, timeout = _frozen_configuration(expected, inputs)
    _available(evidence, EVIDENCE, 2)
    summary = _json(evidence["summary.json"], 256 * 1024, 5)
    _require(isinstance(summary, dict), 5, "D08 capture summary must be an object")
    _require(type(expected.get("run_id")) is int and expected["run_id"] > 0
             and isinstance(expected.get("pre_run_sha256"), str)
             and type(summary.get("run_id")) is int and summary["run_id"] == expected["run_id"]
             and summary.get("pre_run_sha256") == expected["pre_run_sha256"], 2,
             "D08 capture did not originate under this frozen run")
    captured = {**hashes, "id": "D08", "proof_class": "RUNTIME_QEMU",
                "scope": "signed-scratch-mount-flush", "timeout_seconds": timeout,
                "qemu_source_commit": PINNED_QEMU_COMMIT, "qemu_patch_sha256": PINNED_QEMU_PATCH_SHA256,
                "qemu_source_sha256": PATCHED_QEMU_SOURCE_SHA256}
    _require(all(summary.get(key) == value for key, value in captured.items())
             and summary.get("qemu_pmu_patch_attested") is True, 3,
             "D08 observed QEMU, image or run configuration differs")

    seed_disk = evidence["seed/scratch-after.raw"]
    negative_disk = evidence["without-flush/scratch-after.raw"]
    positive_disk = evidence["scratch.raw"]
    _require(all(disk.stat().st_size == SCRATCH_BYTES for disk in (seed_disk, negative_disk, positive_disk)),
             5, "D08 retained raw disk has the wrong capacity")
    seed_hash, negative_hash, positive_hash = map(sha_path, (seed_disk, negative_disk, positive_disk))
    try:
        reported = (summary["seed"]["preserved_disk_sha256"],
                    summary["without_flush"]["before_sha256"], summary["without_flush"]["after_sha256"],
                    summary["without_flush"]["preserved_disk_sha256"],
                    summary["with_flush"]["before_sha256"], summary["with_flush"]["after_sha256"])
    except (TypeError, KeyError) as exc:
        raise D08VerdictError(5, "invalid D08 raw-image continuity record") from exc
    _require(reported == (seed_hash, seed_hash, negative_hash, negative_hash, negative_hash, positive_hash),
             3, "D08 observed raw disk hashes contradict the retained images")
    _negative_lines, negative_features = _reopen(evidence, PHASES[0], original_paths, seed_hash, negative_hash)
    positive_lines, positive_features = _reopen(evidence, PHASES[1], original_paths, negative_hash, positive_hash)
    _require(positive_features - {FLUSH} == negative_features, 3,
             "D08 comparison changed more than FLUSH availability")

    seed_lines = _serial_lines(_read(evidence["seed/serial.bin"], 1024 * 1024, 5))
    _require(rows(seed_lines, "SMP_BOOT_OK") == [(4, 15, 0)]
             and rows(seed_lines, "V020_SIGNED_RESIDENT_BOOT") == [(1, len(ROLES), 0)]
             and (4, 1, 1) in rows(seed_lines, "V020_W11_MEDIA_STEP")
             and not any(line.startswith(("FAIL", "PANIC", "SMP_ERROR", "V020_STARTUP "))
                         for line in seed_lines), 4, "D08 seed did not produce a signed writable volume")
    _boot_pair(seed_disk, 1, config, seed_lines)
    _boot_pair(positive_disk, 2, config, positive_lines)
