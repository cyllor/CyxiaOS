#!/usr/bin/env python3
"""Summarize fixed CI producers without changing formal acceptance or running QEMU."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REGISTRY = ROOT / "docs/design/v0.30.2-test-registry-candidate.json"
STATUSES = ("PASS", "FAIL", "NOT_RUN", "INCOMPLETE", "INVALID_EVIDENCE")
JOB_RESULTS = ("success", "failure", "cancelled", "skipped", "unknown")
RUN_URL = re.compile(r"https://github\.com/[^/\s]+/[^/\s]+/actions/runs/([0-9]+)/?\Z")
HASH = re.compile(r"[a-f0-9]{64}\Z")
COMMIT = re.compile(r"[a-f0-9]{40}\Z")


class InvalidEvidence(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise InvalidEvidence(message)


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key: " + key)
            result[key] = value
        return result

    def constant(value):
        raise InvalidEvidence("non-finite JSON value: " + value)

    def finite(value):
        result = float(value)
        require(math.isfinite(result), "non-finite JSON number")
        return result

    try:
        result = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant, parse_float=finite)
    except RecursionError as error:
        raise InvalidEvidence("JSON nesting exceeds the decoder limit") from error
    require(isinstance(result, dict), "JSON report must be an object")
    return result


class Evidence:
    def __init__(self, context):
        self.context = context
        self.files = []
        self.captures = []

    def path(self, root, relative):
        base = self.context[root]
        require(base is not None, "missing " + root)
        relative = Path(relative)
        require(not relative.is_absolute() and ".." not in relative.parts,
                "evidence path escapes its input root")
        path = base / relative
        require(path.resolve().is_relative_to(base), "evidence path escapes its input root")
        cursor = base
        for part in relative.parts:
            cursor = cursor / part
            require(not cursor.is_symlink(), "linked evidence path: " + str(relative))
        return path

    def exists(self, root, relative):
        return self.path(root, relative).exists()

    def _checked_file(self, root, relative, limit):
        path = self.path(root, relative)
        require(path.is_file(), "missing evidence file: " + root + "/" + str(relative))
        require(path.stat().st_size <= limit, "oversized evidence file: " + str(relative))
        return path

    def _record(self, root, relative, digest):
        entry = dict(root=root, path=Path(relative).as_posix(), sha256=digest)
        if entry not in self.files:
            self.files.append(entry)

    def read(self, root, relative, limit=8 * 1024 * 1024):
        raw = self._checked_file(root, relative, limit).read_bytes()
        require(len(raw) <= limit, "evidence file grew beyond its bound")
        self._record(root, relative, hashlib.sha256(raw).hexdigest())
        return raw

    def json(self, root, relative):
        return strict_json(self.read(root, relative))

    def hashed(self, root, relative, expected):
        require(isinstance(expected, str) and HASH.fullmatch(expected), "invalid SHA-256: " + str(relative))
        remaining = 512 * 1024 * 1024
        digest = hashlib.sha256()
        with self._checked_file(root, relative, remaining).open("rb") as stream:
            while chunk := stream.read(min(256 * 1024, remaining + 1)):
                remaining -= len(chunk)
                require(remaining >= 0, "evidence file grew beyond its bound")
                digest.update(chunk)
        actual = digest.hexdigest()
        self._record(root, relative, actual)
        require(actual == expected, "hash mismatch: " + root + "/" + str(relative))

    def bind(self, root, prefix="", *, optional_source=False):
        source = Path(prefix) / "source.txt"
        run = Path(prefix) / "run.txt"
        if optional_source and not self.exists(root, source):
            require(not self.exists(root, run), "capture run identity exists without its source identity")
            return
        lines = self.read(root, source).decode("ascii").splitlines()
        require(1 <= len(lines) <= 2 and lines[0] == self.context["source_sha"],
                "source SHA mismatch: " + root + "/" + str(source))
        require(len(lines) == 2 and lines[1] == self.context["source_tree"],
                "source tree missing or mismatched: " + root + "/" + str(source))
        capture = dict(root=root, source_sha=lines[0], source_tree=lines[1], binding="source/tree without run identity",
                       run_id=None, capture_attempt=None)
        if self.exists(root, run):
            fields = self.read(root, run).decode("ascii").splitlines()
            require(len(fields) == 2 and all(re.fullmatch(r"[0-9]+", s) for s in fields),
                    "invalid capture run identity")
            run_id, attempt = fields
            require(run_id == self.context["run_id"], "capture run ID mismatch")
            require(1 <= int(attempt) <= self.context["run_attempt"], "capture attempt is newer than report attempt")
            capture.update(binding="recorded CI run", run_id=run_id, capture_attempt=int(attempt))
        self.captures.append(capture)


def runtime_report(report):
    require(report.get("formal_verdict") is False, "runtime producer must retain formal_verdict=false")
    require(report.get("status") in ("PASS", "FAIL"), "unsupported runtime producer status")


def bind_cdcf(evidence):
    evidence.bind("build_root")
    evidence.bind("evidence_root", optional_source=True)


def build_receipt(evidence, profile, plane, mode):
    relative = Path("cdcf") / profile
    receipt = evidence.json("build_root", relative / "receipt.json")
    config = receipt.get("configuration", {})
    require(config.get("control_plane") == plane, "compiled control-plane mode mismatch")
    require(config.get("linux_ring_compat_compiled") is (mode == "linux-event-idx")
            and config.get("port_rust_rng_compiled") is (mode == "port-rust-rng"),
            "compiled driver mode mismatch")
    evidence.hashed("build_root", relative / "kernel.elf", receipt.get("kernel_elf_sha256"))
    return receipt


def device_inputs(evidence, directory, report, profile, plane, mode, unavailable=False):
    receipt = build_receipt(evidence, profile, plane, mode)
    require(report.get("proof_class") == "RUNTIME_QEMU" and report.get("mode") == mode
            and report.get("without_event_idx") is unavailable and report.get("vcpu_count") == 4,
            "device report scope mismatch")
    require(report.get("elf_sha256") == receipt["kernel_elf_sha256"], "device/build ELF mismatch")
    require(isinstance(report.get("qemu_sha256"), str) and HASH.fullmatch(report["qemu_sha256"]),
            "missing device QEMU identity")
    directory = Path(directory)
    terminal = directory if unavailable else directory / "terminal"
    evidence.hashed("evidence_root", terminal / "serial.txt", report.get("serial_sha256"))
    evidence.hashed("evidence_root", terminal / "mmio-writes.log", report.get("mmio_trace_sha256"))
    if unavailable:
        require(report.get("queue_programmed") is False, "refused device programmed its queue")
    else:
        require(report.get("terminal") == "terminal/summary.json", "unexpected terminal report path")
        stop_inputs(evidence, terminal, report)
        require(report.get("confirmed_cpus") == 15 and report.get("confirmed_dma") == 7,
                "device completion custody is incomplete")


def stop_inputs(evidence, directory, report):
    stop = evidence.json("evidence_root", directory / "summary.json")
    runtime_report(stop)
    require(stop["status"] == "PASS" and stop.get("elf_sha256") == report.get("elf_sha256")
            and stop.get("qemu_sha256") == report.get("qemu_sha256"), "terminal report identity/status mismatch")
    require(stop.get("confirmed_mask") == 15 and stop.get("unknown_mask") == 0
            and stop.get("dma", {}).get("confirmed_mask") == 7
            and type(stop.get("dma", {}).get("unknown_mask")) is int
            and stop["dma"]["unknown_mask"] == 0, "terminal stop is incomplete")


def check_device(evidence, directory, report, profile, plane, mode, unavailable=False):
    bind_cdcf(evidence)
    device_inputs(evidence, directory, report, profile, plane, mode, unavailable)


def check_irq(evidence, directory, report, profile):
    bind_cdcf(evidence)
    receipt = build_receipt(evidence, profile, "off", "native")
    require(report.get("elf_sha256") == receipt["kernel_elf_sha256"]
            and report.get("proof_class") == "RUNTIME_QEMU", "IRQ report identity mismatch")
    terminal = Path(directory) / "terminal"
    stop_inputs(evidence, terminal, report)
    evidence.hashed("evidence_root", terminal / "serial.txt", report.get("serial_sha256"))
    evidence.hashed("evidence_root", terminal / "mmio-writes.log", report.get("trace_sha256"))
    require(report.get("confirmed_dma_mask") == 7 and report.get("route_generations") == [1, 2],
            "IRQ route/completion evidence missing")
    require(("storm" in report) == (profile == "irq-storm-off"), "IRQ storm scope mismatch")


def compiled_source_hash():
    if __package__:
        from .build_sources import code_source_map
    else:
        from build_sources import code_source_map
    raw = json.dumps(code_source_map(ROOT), sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def expected_compiled_source(evidence):
    if "compiled_source_sha256" not in evidence.context:
        evidence.context["compiled_source_sha256"] = compiled_source_hash()
    return evidence.context["compiled_source_sha256"]


def check_benchmark(evidence, directory, report, plane, mode):
    bind_cdcf(evidence)
    require(report.get("control_plane") == plane and report.get("vcpus") == 4,
            "benchmark control-plane/CPU configuration mismatch")
    require(report.get("source_sha256") == expected_compiled_source(evidence), "benchmark compiled-source mismatch")
    modes = {"native": "native-" + plane,
             mode: ("linux-" if mode == "linux-event-idx" else "port-") + plane}
    hashes = report.get("elf_sha256", {})
    require(set(hashes) == set(modes), "benchmark ELF modes mismatch")
    runs = report.get("runs")
    expected = {f"{i:02d}-{m}" for i in (1, 2) for m in modes}
    require(isinstance(runs, list) and len(runs) == 4
            and all(isinstance(r, dict) for r in runs)
            and {r.get("path") for r in runs} == expected, "expected two complete paired driver rounds")
    require(set(report.get("results", {})) == set(modes), "benchmark result modes missing")
    for run in runs:
        mode = run.get("mode")
        require(mode in modes and run["path"].endswith("-" + mode), "benchmark run mode mismatch")
        child = Path(directory) / run["path"]
        result = evidence.json("evidence_root", child / "summary.json")
        runtime_report(result)
        require(result["status"] == "PASS" and result.get("elf_sha256") == hashes[mode]
                and result.get("qemu_sha256") == report.get("qemu_sha256"), "benchmark child identity/status mismatch")
        device_inputs(evidence, child, result, modes[mode], plane, mode)


def check_x86(evidence, directory, report, kind):
    bind_cdcf(evidence)
    build = Path("cdcf/x86-off/build")
    manifest = evidence.json("evidence_root", build / "build-manifest.json")
    evidence.hashed("evidence_root", build / "build-manifest.json", report.get("build_manifest_sha256"))
    evidence.hashed("evidence_root", build / "kernel.elf", report.get("kernel_sha256"))
    require(report.get("control_plane") == manifest.get("control_plane") == "off",
            "x86 control-plane mismatch")
    require(report.get("source_sha256") == manifest.get("source_sha256") == expected_compiled_source(evidence),
            "x86 compiled-source mismatch")
    require(report.get("physical_power_loss_verified") is False, "unexpected physical power-loss claim")
    hashes = report.get("evidence_sha256")
    require(isinstance(hashes, dict) and 1 <= len(hashes) <= 256, "missing or oversized x86 evidence index")
    for path, digest in hashes.items():
        evidence.hashed("evidence_root", Path(directory) / path, digest)
    check_x86_storage_receipts(evidence, Path(directory), report, kind, hashes)


_STORAGE_COUNTERS = ("rd_operations", "wr_operations", "wr_bytes", "flush_operations",
                     "failed_rd_operations", "failed_wr_operations", "failed_flush_operations")
_STORAGE_GUEST_FILES = ("argv.json", "commands.json", "qmp.json", "qemu-stderr.log", "serial.raw")
_MEDIA_CUTS = {"before-payload-flush": (1, "before", 0),
               "before-header-flush": (1, "before", 1),
               "after-header-flush-ack": (2, "after-ack", 2),
               "torn-header": (1, None, None), "torn-payload": (1, None, None)}


def storage_counters(value):
    require(isinstance(value, dict) and set(value) == set(_STORAGE_COUNTERS)
            and all(type(n) is int and n >= 0 for n in value.values()),
            "missing or invalid storage counters")
    return value


def storage_read_only(value):
    counters = storage_counters(value)
    require(counters["rd_operations"] >= 3
            and all(counters[k] == 0 for k in _STORAGE_COUNTERS if k != "rd_operations"),
            "cold verification did not remain read-only")


def storage_guest_files(prefix):
    return {prefix + "/" + name for name in _STORAGE_GUEST_FILES}


def check_x86_storage_receipts(evidence, directory, report, kind, hashes):
    # Mandatory producer files are derived from the fixed scenario layout, not
    # from the producer-supplied digest keys. Raw media are bound separately
    # because the original producers omit them from evidence_sha256.
    required = storage_guest_files("seed")
    if kind == "media-cut":
        cases = report.get("cases")
        require(isinstance(cases, dict) and set(cases) == set(_MEDIA_CUTS),
                "media-cut cases incomplete")
        for name in ("complete", "before-payload-flush", "before-header-flush", "after-header-flush-ack"):
            required |= storage_guest_files(name + "/guest")
            required |= {name + "/" + path for path in
                         ("inputs.json", "nbd/start.json", "nbd/events.jsonl",
                          "nbd/requests.bin", "nbd/capture.json")}
        for name in cases:
            required |= storage_guest_files(name + "/reboot")
    else:
        require(kind == "pci-recovery", "unknown x86 storage case")
        required |= storage_guest_files("fault") | storage_guest_files("reboot") | {"fault/blkdebug.ini"}
    require(required <= hashes.keys(), "mandatory x86 storage evidence missing from digest index")

    def media(path, digest):
        relative = directory / path
        # The pinned storage producer creates an exact 2 MiB two-slot medium.
        require(evidence.path("evidence_root", relative).stat().st_size == 2 * 1024 * 1024,
                "x86 storage medium size mismatch")
        evidence.hashed("evidence_root", relative, digest)

    media("committed.raw", report.get("seed_disk_sha256"))
    if kind == "media-cut":
        media("complete/disk.raw", report.get("stable_disk_sha256"))
        second = report.get("second")
        require(isinstance(second, dict) and type(second.get("length")) is int
                and 0 < second["length"] <= 768 * 512 - 512, "invalid second checkpoint length")
        sectors = (second["length"] + 511) // 512
        for name, (generation, phase, flushes) in _MEDIA_CUTS.items():
            case = cases[name]
            require(isinstance(case, dict) and isinstance(case.get("cold"), dict),
                    "missing media-cut recovery receipt")
            cold = case["cold"]
            require(type(cold.get("generation")) is int and cold["generation"] == generation
                    and type(cold.get("slot")) is int and cold["slot"] == generation - 1,
                    "media-cut recovery generation/slot mismatch")
            storage_read_only(cold.get("qmp"))
            media(name + "/disk.raw", cold.get("disk_sha256"))
            if phase is not None:
                wire = case.get("wire")
                require(isinstance(wire, dict) and isinstance(wire.get("cut"), dict),
                        "missing media-cut boundary receipt")
                cut = wire["cut"]
                mutation = sectors + (1 if name == "before-payload-flush" else 3)
                # The wire summary counts preparation FLUSHes too. Bind the
                # post-arm count to the actual arm and cut records, not zero.
                events = evidence.read("evidence_root", directory / name / "nbd/events.jsonl")
                require(events.endswith(b"\n"), "incomplete media-cut event framing")
                arms, cuts = [], []
                for line in events.splitlines():
                    event = strict_json(line)
                    if event.get("event") == "arm":
                        arms.append(event)
                    elif event.get("event") == "cut":
                        cuts.append(event)
                require(len(arms) == len(cuts) == 1 and cuts[0] == cut
                        and type(arms[0].get("flushes")) is int and arms[0]["flushes"] >= 0
                        and type(cut.get("flushes")) is int
                        and cut["flushes"] - arms[0]["flushes"] == flushes,
                        "media-cut event boundary mismatch")
                require(cut.get("phase") == phase and type(cut.get("mutation")) is int
                        and cut["mutation"] == mutation
                        and type(wire.get("acknowledged_flushes")) is int
                        and wire["acknowledged_flushes"] == cut["flushes"]
                        and wire.get("disk_final_sha256") == cold.get("disk_sha256"),
                        "media-cut boundary/ACK/medium mismatch")
                inputs = evidence.json("evidence_root", directory / name / "inputs.json")
                require(inputs.get("phase") == phase and type(inputs.get("mutation")) is int
                        and inputs["mutation"] == mutation
                        and inputs.get("seed_sha256") == report.get("seed_disk_sha256")
                        and inputs.get("build_manifest_sha256") == report.get("build_manifest_sha256"),
                        "media-cut input binding mismatch")
    else:
        media("fault.raw", report.get("final_disk_sha256"))
        seed = storage_counters(report.get("seed_stats"))
        require(seed["flush_operations"] == 2 and seed["failed_flush_operations"] == 0,
                "PCI seed durability counters mismatch")
        before = storage_counters(report.get("before"))
        verified = storage_counters(report.get("verified"))
        rejected = storage_counters(report.get("rejected"))
        committed = report.get("committed")
        attempted = report.get("attempted_bytes")
        require(isinstance(committed, dict) and type(committed.get("length")) is int
                and 0 < committed["length"] <= 768 * 512 - 512
                and type(attempted) is int and 0 < attempted <= 768 * 512 - 512,
                "invalid PCI checkpoint length")
        delta = {key: verified[key] - before[key] for key in _STORAGE_COUNTERS}
        sectors = (attempted + 511) // 512
        require(delta["wr_operations"] == sectors and delta["wr_bytes"] == sectors * 512
                and delta["failed_flush_operations"] == 1 and delta["flush_operations"] == 0
                and delta["failed_wr_operations"] == delta["failed_rd_operations"] == 0
                and delta["rd_operations"] == 2 + (committed["length"] + 511) // 512
                and rejected == verified, "PCI recovery counters mismatch")
        storage_read_only(report.get("reboot_stats"))


def cdcf_specs():
    result = []
    for prefix, mode in (("native", "native"), ("linux", "linux-event-idx"), ("port", "port-rust-rng")):
        for plane in ("off", "on"):
            profile = prefix + "-" + plane
            result.append((profile, plane, f"cdcf/{profile}/available", check_device, (profile, plane, mode)))
    result.append(("linux-off-unavailable", "off", "cdcf/linux-off/unavailable", check_device,
                   ("linux-off", "off", "linux-event-idx", True)))
    for profile in ("irq-off", "irq-storm-off"):
        result.append((profile, "off", "cdcf/" + profile, check_irq, (profile,)))
    for prefix, mode in (("benchmark", "linux-event-idx"), ("port-benchmark", "port-rust-rng")):
        for plane in ("off", "on"):
            name = prefix + "-" + plane
            result.append((name, plane, "cdcf/" + name, check_benchmark, (plane, mode)))
    for kind in ("pci-recovery", "media-cut"):
        result.append(("x86-off-" + kind, "off", "cdcf/x86-off/" + kind, check_x86, (kind,)))
    return result


def assess_cdcf(context, spec):
    case_id, plane, directory, check, arguments = spec
    evidence = Evidence(context)
    status, reason = "NOT_RUN", "No producer output for this configured case."
    try:
        summary = Path(directory) / "summary.json"
        if evidence.exists("evidence_root", summary):
            report = evidence.json("evidence_root", summary)
            runtime_report(report)
            if report["status"] == "FAIL":
                status, reason = "FAIL", str(report.get("error", "Producer reported failure."))
            else:
                check(evidence, directory, report, *arguments)
                status, reason = "PASS", "Producer passed; recorded identity and evidence hashes agree."
        elif evidence.exists("evidence_root", directory) or context["job_result"] == "success":
            status, reason = "INCOMPLETE", "Producer directory exists without its terminal summary."
            if not evidence.exists("evidence_root", directory):
                reason = "Producer job succeeded but its case evidence is unavailable; execution cannot be inferred."
    except (ValueError, OSError, UnicodeError, KeyError, TypeError, AttributeError) as error:
        status, reason = "INVALID_EVIDENCE", str(error)
    return dict(id=case_id, control_plane=plane, status=status, reason=reason,
                evidence=evidence.files, capture_identity=evidence.captures)


def realtime_exits(evidence):
    lines = evidence.read("evidence_root", "exit-status.txt").decode("ascii").splitlines()
    require(len(lines) <= 5, "extra realtime exit records")
    exits = {}
    for line in lines:
        match = re.fullmatch(r"([1-5]) ([0-9]{1,3})", line)
        require(match is not None, "malformed realtime exit record")
        number, code = map(int, match.groups())
        require(number not in exits and code <= 255, "duplicate or invalid realtime exit record")
        exits[number] = code
    return exits


def assess_realtime(context, number):
    evidence = Evidence(context)
    directory = Path(f"run-{number}")
    status, reason = "NOT_RUN", "No capture or exit record for this predetermined cold start."
    try:
        exits = realtime_exits(evidence) if evidence.exists("evidence_root", "exit-status.txt") else {}
        if number in exits and exits[number] != 0:
            status, reason = "FAIL", f"Realtime producer exited {exits[number]}; partial files are retained."
        elif evidence.exists("evidence_root", directory) or number in exits:
            required = ("result.json", "inputs.json", "uart.bin")
            if number not in exits or not all(evidence.exists("evidence_root", directory / p) for p in required):
                status, reason = "INCOMPLETE", "Capture lacks its successful exit record or terminal evidence."
            else:
                evidence.bind("evidence_root", "tools")
                require(evidence.exists("evidence_root", "tools/run.txt"), "missing realtime capture run identity")
                result = evidence.json("evidence_root", directory / "result.json")
                inputs = evidence.json("evidence_root", directory / "inputs.json")
                require(inputs.get("worktree_base") == context["source_sha"], "realtime source SHA mismatch")
                require(inputs.get("formal_verdict") is False and result.get("formal_verdict") is False
                        and result.get("evidence_kind") == "QEMU_NATIVE", "realtime evidence scope mismatch")
                evidence.hashed("evidence_root", directory / "inputs.json", result.get("inputs_sha256"))
                evidence.hashed("evidence_root", directory / "uart.bin", result.get("uart_sha256"))
                evidence.hashed("evidence_root", "rt.elf", inputs.get("elf_sha256"))
                evidence.hashed("evidence_root", "tools/qemu-system-aarch64", inputs.get("qemu_sha256"))
                if __package__:
                    from .verify_v0303_realtime import replay
                else:
                    from verify_v0303_realtime import replay
                # The existing offline verifier reads this bounded capture; it never runs QEMU.
                replay(evidence.path("evidence_root", directory))
                status, reason = "PASS", "Successful cold-start producer, matching identity/hashes and offline trace replay."
        elif context["job_result"] == "success":
            status, reason = "INCOMPLETE", "Producer job succeeded but this capture is unavailable; execution cannot be inferred."
    except (ValueError, OSError, UnicodeError, KeyError, TypeError, AttributeError) as error:
        status, reason = "INVALID_EVIDENCE", str(error)
    return dict(id=f"rt-cold-off-{number}", control_plane="off", status=status, reason=reason,
                evidence=evidence.files, capture_identity=evidence.captures)


def formal_snapshot(path):
    scope = "Design registry snapshot only; CI runtime summaries do not promote formal acceptance."
    snapshot = dict(path=str(path))
    try:
        require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 8 * 1024 * 1024,
                "missing, linked or oversized design registry")
        raw = path.read_bytes()
        registry = strict_json(raw)
        snapshot.update(sha256=hashlib.sha256(raw).hexdigest(), source_commit=registry.get("source_commit"),
                        document_revision=registry.get("document_revision"))
        return dict(scope=scope, snapshot=snapshot, **{key: registry.get(key, "UNKNOWN")
                    for key in ("schema", "status", "G0", "G1", "runtime_status")},
                    case_count=len(registry.get("cases", [])))
    except (ValueError, OSError, UnicodeError, TypeError) as error:
        return dict(scope=scope, snapshot=snapshot, status="UNAVAILABLE", runtime_status="UNKNOWN", reason=str(error))


def build_summary(*, suite, evidence_root, source_sha, source_tree, run_url, run_attempt, job_result,
                  build_root=None, registry=None):
    require(suite in ("cdcf", "realtime"), "unsupported suite")
    require(isinstance(source_sha, str) and COMMIT.fullmatch(source_sha), "source SHA must be 40 lowercase hex digits")
    require(isinstance(source_tree, str) and COMMIT.fullmatch(source_tree), "source tree must be 40 lowercase hex digits")
    match = RUN_URL.fullmatch(run_url)
    require(match is not None, "run URL must identify a GitHub Actions run")
    require(type(run_attempt) is int and run_attempt > 0, "run attempt must be positive")
    require(job_result in JOB_RESULTS, "unsupported job result")
    context = dict(evidence_root=Path(evidence_root).resolve(),
                   build_root=Path(build_root).resolve() if build_root is not None else None,
                   source_sha=source_sha, source_tree=source_tree, run_id=match[1], run_attempt=run_attempt, job_result=job_result)
    cases = [assess_cdcf(context, spec) for spec in cdcf_specs()] if suite == "cdcf" else [
        assess_realtime(context, i) for i in range(1, 6)]
    counts = {status: sum(case["status"] == status for case in cases) for status in STATUSES}
    if counts["FAIL"]:
        status = "FAIL"
    elif counts["INVALID_EVIDENCE"]:
        status = "INVALID_EVIDENCE"
    elif counts["INCOMPLETE"] or 0 < counts["NOT_RUN"] < len(cases):
        status = "INCOMPLETE"
    elif counts["NOT_RUN"] == len(cases):
        status = "NOT_RUN"
    else:
        status = "PASS"
    return dict(schema="cyxia-control-plane-runtime-summary/v1", suite=suite, source_sha=source_sha,
                source_tree=source_tree,
                run_url=run_url, run_attempt=run_attempt, formal_verdict=False,
                execution=dict(status=status, job_result=job_result, counts=counts, cases=cases,
                               scope="Fixed CI producer cases; counts exclude nested evidence and formal registry cases."),
                formal_acceptance=formal_snapshot(Path(registry) if registry is not None else DEFAULT_REGISTRY),
                full_on_off_comparison=dict(status="NOT_ASSESSED", reason=
                    "Driver benchmarks compare implementations within one configured mode. Paired runtime "
                    "ATTACHED/DETACHED states, equivalent system workloads and complete ON/OFF performance are not assessed."))


def render_markdown(summary):
    def cell(value):
        return str(value).replace("|", "\\|").replace("\n", " ").replace("\r", " ")
    execution = summary["execution"]
    formal = summary["formal_acceptance"]
    lines = ["# Control-plane runtime evidence", "", f"**Execution: {execution['status']}**",
             f"Source: `{summary['source_sha']}` · [CI run]({summary['run_url']}) · report attempt {summary['run_attempt']}",
             f"Producing job result: **{execution['job_result']}** (reported separately from these cases). "
             f"[Run artifacts]({summary['run_url']}#artifacts).",
             "", "This summarizes existing producer output. It does not run QEMU or change formal acceptance.", "",
             "| Case | Configured control plane | Runtime result | Reason | Evidence |", "|---|---|---|---|---|"]
    for case in execution["cases"]:
        primary = next((e for e in case["evidence"] if e["path"].endswith(("/result.json", "/summary.json"))),
                       next(iter(case["evidence"]), None))
        reference = "—" if primary is None else f"`{primary['root']}/{primary['path']}` ({len(case['evidence'])} linked files)"
        lines.append("| " + " | ".join(cell(case[k]) for k in ("id", "control_plane", "status", "reason"))
                     + " | " + cell(reference) + " |")
    lines += ["", "Counts: " + ", ".join(f"{k}={v}" for k, v in execution["counts"].items()), "",
              "## Formal acceptance snapshot", "", formal["scope"], "",
              f"Registry runtime status: **{formal.get('runtime_status', 'UNKNOWN')}**; "
              f"G1: **{formal.get('G1', 'UNKNOWN')}**. Registry snapshot: `{cell(formal['snapshot']['path'])}`.",
              "", "## Full ON/OFF comparison", "", "**NOT_ASSESSED** — " + summary["full_on_off_comparison"]["reason"], "",
              "Recorded capture attempts, paths and hashes are retained in the JSON report. "
              "An earlier successful capture reused by a rerun remains identified by its original attempt.", ""]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("cdcf", "realtime"), required=True)
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--build-root", type=Path)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--source-tree", help="Independently verified tree for offline replay; defaults to the local Git commit tree.")
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--run-attempt", type=int, required=True)
    parser.add_argument("--job-result", choices=JOB_RESULTS, required=True)
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    parser.add_argument("--json", type=Path, required=True)
    parser.add_argument("--markdown", type=Path, required=True)
    args = vars(parser.parse_args(argv))
    json_path, markdown_path = args.pop("json"), args.pop("markdown")
    try:
        require(json_path.resolve() != markdown_path.resolve(), "JSON and Markdown outputs must differ")
        if args["source_tree"] is None:
            # Resolve from Git, never from the downloaded evidence receipt.
            require(COMMIT.fullmatch(args["source_sha"]), "invalid source SHA")
            try:
                args["source_tree"] = subprocess.check_output(
                    ["git", "-C", str(ROOT), "rev-parse", "--verify", args["source_sha"] + "^{tree}"],
                    text=True, stderr=subprocess.PIPE).strip()
            except subprocess.CalledProcessError as error:
                raise InvalidEvidence("cannot resolve trusted source tree") from error
        summary = build_summary(**args)
        for path in (json_path, markdown_path):
            path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")
        markdown_path.write_text(render_markdown(summary), encoding="utf-8")
    except (ValueError, OSError, TypeError) as error:
        parser.exit(1, f"control-plane summary: {error}\n")
    print(json.dumps(dict(suite=summary["suite"], execution=summary["execution"]["status"],
                          counts=summary["execution"]["counts"], formal_verdict=False)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
