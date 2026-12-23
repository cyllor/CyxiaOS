"""Fetch, build, seal and distribute the two exact RT QEMU variants."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import time

if __package__:
    from . import linux_process_native_ci as build_ci
else:
    import linux_process_native_ci as build_ci

BINARY = "qemu-system-aarch64"
PACK = "qemu-source.pack"
MANIFEST = "qemu-manifest.json"
LOGS = ("qemu-configure.log", "qemu-build.log")
BUILD_TIMING = "qemu-build-timing.json"
METADATA = ("source.txt", "design-source.txt", "rt-design-check.log", BUILD_TIMING)
VARIANTS = {
    "pmu": ("cyxia-per-vcpu-pmu.patch",),
    "production": ("cyxia-per-vcpu-pmu.patch", "cyxia-mttcg-cntpct.patch"),
}
QEMU_URL = "https://github.com/qemu/qemu.git"
QEMU_TAG = "v10.2.2"
FETCH_LOG = "qemu-fetch.log"
# Three 480 s attempts plus 15 s + 45 s backoff take at most 25 minutes, which
# leaves room for dependencies and the build inside the unchanged 45-minute job.
FETCH_ATTEMPTS = 3
FETCH_DELAYS = (15.0, 45.0)
FETCH_TIMEOUT = 480.0
FETCH_BUDGET_SECONDS = 1500.0
# QEMU's scripts/decodetree.py builds decode-*.c.inc from unordered Python sets.
# Without a fixed hash seed each runner emits a different iteration order, and
# the generated code layout (and binary SHA-256) changes even for the exact same
# pinned sources and patches.  The seed must cover configure and ninja, because
# meson runs decodetree as a ninja custom target.  LC_ALL/TZ keep the
# configure/build logs independent of the runner locale and time zone.
QEMU_BUILD_ENV = {"LC_ALL": "C", "PYTHONHASHSEED": "0", "TZ": "UTC"}
BUILD_PHASES = {
    "pmu": (
        ("configure", "./configure", (
            "--target-list=aarch64-softmmu", "--disable-docs", "--disable-gtk",
            "--disable-sdl", "--disable-opengl", "--disable-werror"), "qemu-configure.log"),
        ("build", "ninja", ("-C", "build", "qemu-system-aarch64"), "qemu-build.log"),
    ),
    "production": (
        ("build", "ninja", ("-C", "build", "qemu-system-aarch64"), "qemu-build.log"),
    ),
}
# Single-threaded delta search keeps the source pack bytes reproducible across
# runners with different CPU counts or a user-level pack.threads setting.
PACK_COMMAND = ("git", "-c", "pack.threads=1", "pack-objects", "--stdout", "--revs")
HOST_UNITTEST_TIMING = re.compile(r"(?m)^Ran (\d+) tests? in ([0-9.]+)s$")
RUNNER_ENV = ("RUNNER_NAME", "RUNNER_OS", "RUNNER_ARCH", "RUNNER_ENVIRONMENT",
              "ImageOS", "ImageVersion", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")


def patches(variant):
    return {name: build_ci.QEMU_PATCHES[name] for name in VARIANTS[variant]}


def binding(attempt):
    source = build_ci.git("rev-parse", "HEAD", cwd=build_ci.ROOT)
    build_ci.require(source == os.environ["GITHUB_SHA"], "RT input source differs from checkout")
    return {
        "source_commit": source,
        "source_tree": build_ci.git("rev-parse", "HEAD^{tree}", cwd=build_ci.ROOT),
        "run_id": os.environ["GITHUB_RUN_ID"],
        "run_attempt": attempt,
    }


def identity(source, binary, variant):
    build_ci.require(build_ci.git("rev-parse", "HEAD", cwd=source) == build_ci.QEMU_COMMIT,
                     "RT QEMU upstream commit changed")
    build_ci.require(binary.resolve() == (source / "build" / BINARY).resolve(),
                     "RT QEMU binary differs from supplied source build")
    changed = set()
    expected_patches = patches(variant)
    for name, expected in expected_patches.items():
        patch = build_ci.ROOT / "tools/qemu" / name
        build_ci.require(build_ci.digest(patch) == expected, "RT QEMU patch changed: " + name)
        subprocess.run(["git", "apply", "--reverse", "--check", str(patch)], cwd=source,
                       check=True, capture_output=True, timeout=30)
        changed.update(line.split(" b/", 1)[1] for line in patch.read_text().splitlines()
                       if line.startswith("diff --git "))
    build_ci.require(set(build_ci.git("diff", "--name-only", "HEAD", cwd=source).splitlines()) == changed,
                     "RT QEMU changes differ from selected variant")
    subprocess.run(["git", "diff", "--check"], cwd=source,
                   check=True, capture_output=True, timeout=30)
    return {"upstream": build_ci.QEMU_COMMIT, "patches": expected_patches,
            "changed_source_sha256": {name: build_ci.digest(source / name) for name in sorted(changed)},
            "binary_sha256": build_ci.digest(binary)}


def build_environment(base=None):
    """Return the child environment for QEMU configure and ninja.

    PYTHONHASHSEED is fixed for the whole build (meson's decodetree custom
    target runs under ninja); ambient values are overridden so a runner profile
    cannot reintroduce hash randomisation.  Unrelated variables are inherited.
    """
    environment = dict(os.environ if base is None else base)
    environment.update(QEMU_BUILD_ENV)
    return environment


def _run_logged(command, cwd, log, environment):
    """Run one build command, streaming stdout+stderr to console and log."""
    with Path(log).open("wb") as output:
        process = subprocess.Popen(list(command), cwd=cwd, env=environment,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            for line in iter(process.stdout.readline, b""):
                output.write(line)
                output.flush()
                sys.stdout.write(line.decode("utf-8", "replace"))
                sys.stdout.flush()
            returncode = process.wait()
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            process.stdout.close()
    if returncode != 0:
        raise subprocess.CalledProcessError(returncode, list(command))


def _record_build_timing(evidence, records):
    """Append phase timings to the producer evidence without replacing it."""
    evidence = Path(evidence)
    evidence.mkdir(parents=True, exist_ok=True)
    path = evidence / BUILD_TIMING
    if path.exists():
        payload = json.loads(path.read_text(encoding="utf-8"))
        build_ci.require(isinstance(payload, dict) and payload.get("schema_version") == 1
                         and isinstance(payload.get("phases"), list),
                         "RT QEMU build timing evidence is malformed")
        build_ci.require(payload.get("build_environment") == QEMU_BUILD_ENV,
                         "RT QEMU build environment changed between phases")
        build_ci.require(payload.get("upstream") == build_ci.QEMU_COMMIT,
                         "RT QEMU build timing belongs to another upstream")
        payload["phases"].extend(records)
    else:
        payload = {"schema_version": 1, "upstream": build_ci.QEMU_COMMIT,
                   "build_environment": dict(QEMU_BUILD_ENV),
                   "host": {"platform": platform.platform(), "cpu_count": os.cpu_count()},
                   "phases": list(records)}
    build_ci.write_json(path, payload)


def build(source, dist, evidence, variant, *, monotonic=time.monotonic, wall_clock=time.time):
    """Build the pinned QEMU variant under the fixed build environment.

    The PMU variant configures and builds; the production variant only reruns
    ninja after the CNTPCT patch is applied to the same checkout.  Build logs
    keep their historical names.  Each phase and the exact environment are
    written to BUILD_TIMING so a slow runner can be told apart from a source
    or build-configuration change.
    """
    build_ci.require(variant in VARIANTS, "unknown RT QEMU variant")
    source, dist, evidence = Path(source), Path(dist), Path(evidence)
    build_ci.require(source.is_dir(), "RT QEMU source directory is missing")
    build_ci.require(dist.is_dir(), "RT QEMU build output directory is missing")
    environment = build_environment()
    records = []
    for phase, executable, arguments, log_name in BUILD_PHASES[variant]:
        command = [executable, *arguments]
        record = {"variant": variant, "phase": phase, "command": command, "log": log_name,
                  "status": "failed", "started_unix": round(wall_clock(), 3)}
        tick = monotonic()
        try:
            _run_logged(command, source, dist / log_name, environment)
            record["status"] = "completed"
        finally:
            record["elapsed_seconds"] = round(monotonic() - tick, 3)
            records.append(record)
            _record_build_timing(evidence, [record])
    return records


def host_phase(host_log, output, *, phase_file=None, wall_clock=time.time, environ=None,
               loadavg=None):
    """Record the host validation suite as a runner-speed proxy in the artifact.

    This is diagnostic evidence only: it never derives, changes or replaces an
    RT verdict, budget, threshold or retry.  ``host_phase.wall_seconds`` is the
    wall time of the host validation step (cargo tests plus the unittest
    suite), while the unittest duration is the same proxy the D06 diagnosis
    used.  A missing phase file leaves the wall time null instead of failing.
    """
    host_log, output = Path(host_log), Path(output)
    text = host_log.read_text(encoding="utf-8", errors="replace")
    matches = HOST_UNITTEST_TIMING.findall(text)
    build_ci.require(len(matches) == 1, "host log must contain one unittest timing line")
    tests, seconds = matches[0]
    phase = None
    if phase_file is not None and Path(phase_file).is_file():
        lines = Path(phase_file).read_text(encoding="utf-8").split()
        build_ci.require(len(lines) == 2 and all(line.isdigit() for line in lines),
                         "host phase timing file is malformed")
        started, finished = int(lines[0]), int(lines[1])
        build_ci.require(finished >= started, "host phase timing is reversed")
        phase = {"started_unix": started, "finished_unix": finished,
                 "wall_seconds": finished - started}
    environment = os.environ if environ is None else environ
    if loadavg is None:
        try:
            loadavg = list(os.getloadavg())
        except OSError:
            loadavg = None
    payload = {
        "schema_version": 1,
        "purpose": "host-phase runner-speed proxy for diagnosis only; never an RT verdict input",
        "host_log": host_log.name,
        "host_log_sha256": build_ci.digest(host_log),
        "unittest": {"tests": int(tests), "seconds": float(seconds)},
        "host_phase": phase,
        "recorded_unix": round(wall_clock(), 3),
        "host": {
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "load_average": loadavg,
            "runner": {name: environment[name] for name in RUNNER_ENV if name in environment},
        },
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    build_ci.write_json(output, payload)
    return payload


def package(source, dist, metadata, variant):
    binary = source / "build" / BINARY
    actual = identity(source, binary, variant)
    with (dist / PACK).open("xb") as output:
        subprocess.run(list(PACK_COMMAND), cwd=source,
                       input=b"HEAD\n", stdout=output, check=True)
    shutil.copyfile(binary, dist / BINARY)
    for name in METADATA:
        shutil.copyfile(metadata / name, dist / name)
    build_ci.write_json(dist / MANIFEST, {
        "variant": variant, "identity": actual,
        "producer": binding(os.environ["GITHUB_RUN_ATTEMPT"]),
        "files": {name: build_ci.digest(dist / name) for name in (PACK, *LOGS, *METADATA)},
    })


def verify(dist, variant, attempt):
    files = {BINARY, PACK, *LOGS, *METADATA, MANIFEST}
    build_ci.require(not dist.is_symlink() and {p.name for p in dist.iterdir()} == files
                     and all(p.is_file() and not p.is_symlink() for p in dist.iterdir()),
                     "unexpected RT QEMU distribution contents")
    receipt = json.loads((dist / MANIFEST).read_text())
    actual = receipt["identity"]
    build_ci.require(receipt["variant"] == variant
                     and receipt["producer"] == binding(attempt)
                     and actual["upstream"] == build_ci.QEMU_COMMIT
                     and actual["patches"] == patches(variant)
                     and actual["binary_sha256"] == build_ci.digest(dist / BINARY)
                     and receipt["files"] == {
                         name: build_ci.digest(dist / name) for name in (PACK, *LOGS, *METADATA)},
                     "RT QEMU distribution identity changed")
    return build_ci.digest(dist / MANIFEST)


def restore(dist, source, evidence, variant, expected, attempt):
    build_ci.require(verify(dist, variant, attempt) == expected,
                     "RT QEMU manifest differs from producer output")
    source.mkdir()
    build_ci.git("init", "-q", cwd=source)
    with (dist / PACK).open("rb") as stream:
        subprocess.run(["git", "index-pack", "--stdin"], cwd=source, stdin=stream,
                       stdout=subprocess.DEVNULL, check=True)
    (source / ".git/shallow").write_text(build_ci.QEMU_COMMIT + "\n")
    build_ci.git("checkout", "--quiet", "--detach", build_ci.QEMU_COMMIT, cwd=source)
    for name, digest in patches(variant).items():
        patch = build_ci.ROOT / "tools/qemu" / name
        build_ci.require(build_ci.digest(patch) == digest, "RT QEMU patch identity changed")
        build_ci.git("apply", "--check", str(patch), cwd=source)
        build_ci.git("apply", str(patch), cwd=source)
    binary = source / "build" / BINARY
    binary.parent.mkdir()
    shutil.copyfile(dist / BINARY, binary)
    actual = identity(source, binary, variant)
    build_ci.require((source / "pc-bios").is_dir()
                     and actual == json.loads((dist / MANIFEST).read_text())["identity"],
                     "RT QEMU source or binary differs from producer")
    binary.chmod(0o755)
    evidence.mkdir(parents=True, exist_ok=True)
    for name in (BINARY, *LOGS, *METADATA, MANIFEST):
        shutil.copyfile(dist / name, evidence / name)
    (evidence / "qemu-applied.patch").write_text(build_ci.git("diff", "--binary", "HEAD", cwd=source) + "\n")
    (evidence / "qemu-upstream.txt").write_text(actual["upstream"] + "\n")
    (evidence / "qemu.sha256").write_text(f"{actual['binary_sha256']}  {evidence / BINARY}\n")


def _run_attempt(command, timeout):
    """Run one clone attempt in its own process group and capture its output.

    A timeout kills the whole git process group so the next attempt starts
    from a clean slate. Returns (exit_code, output, timed_out).
    """
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, encoding="utf-8", errors="replace",
                               start_new_session=True)
    timed_out = False
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        output, _ = process.communicate()
    return process.returncode, output or "", timed_out


def fetch(target, evidence, *, attempts=FETCH_ATTEMPTS, delays=FETCH_DELAYS,
          attempt_timeout=FETCH_TIMEOUT, run=None, sleep=time.sleep,
          wall_clock=time.time, monotonic=time.monotonic):
    """Acquire the pinned QEMU tag with bounded, audited clone retries.

    Only the clone is retried, always into a fresh target directory. Every
    attempt keeps its raw output in evidence/qemu-fetch.log, which the workflow
    uploads even when this step fails. Exhausting the budget, or resolving any
    commit other than the pinned upstream commit, raises; neither a retry nor
    an exhausted attempt can change the identity verified by package/restore.
    """
    build_ci.require(type(attempts) is int and 1 <= attempts <= 5,
                     "RT QEMU fetch attempt count is invalid")
    build_ci.require(isinstance(delays, (tuple, list)) and len(delays) == attempts - 1
                     and all(type(delay) in (int, float) and 0 <= delay <= 120 for delay in delays),
                     "RT QEMU fetch backoff budget is invalid")
    build_ci.require(type(attempt_timeout) in (int, float) and 0 < attempt_timeout <= 900,
                     "RT QEMU fetch per-attempt timeout is invalid")
    build_ci.require(attempts * attempt_timeout + sum(delays) <= FETCH_BUDGET_SECONDS,
                     "RT QEMU fetch exceeds its bounded time budget")
    build_ci.require(not target.exists() and not target.is_symlink(),
                     "RT QEMU fetch target must not already exist")
    evidence.mkdir(parents=True, exist_ok=True)
    log = evidence / FETCH_LOG
    command = ["git", "-c", "http.lowSpeedLimit=1000", "-c", "http.lowSpeedTime=60",
               "clone", "--depth=1", "--single-branch", "--branch", QEMU_TAG,
               QEMU_URL, str(target)]
    run = _run_attempt if run is None else run
    with log.open("a", encoding="utf-8") as stream:
        def write(text):
            stream.write(text)
            stream.flush()
            print(text, end="", flush=True)

        def record(line):
            write(line + "\n")

        def relay(text):
            if text:
                write(text if text.endswith("\n") else text + "\n")

        record(f"RT QEMU fetch begin: url={QEMU_URL} tag={QEMU_TAG} target={target} "
               f"attempts={attempts} attempt_timeout_seconds={attempt_timeout} "
               f"budget_seconds={FETCH_BUDGET_SECONDS}")
        record("command: " + " ".join(command))
        for attempt in range(1, attempts + 1):
            build_ci.require(not target.exists() and not target.is_symlink(),
                             f"RT QEMU fetch target exists before attempt {attempt}")
            started = wall_clock()
            tick = monotonic()
            record(f"attempt {attempt}/{attempts} start: unix={started:.3f}")
            exit_code, output, timed_out = run(command, attempt_timeout)
            elapsed = monotonic() - tick
            relay(output)
            outcome = ("timeout" if timed_out else
                       "succeeded" if exit_code == 0 else "failed")
            record(f"attempt {attempt}/{attempts} result: outcome={outcome} "
                   f"exit_code={exit_code} timed_out={str(timed_out).lower()} "
                   f"elapsed_seconds={elapsed:.3f}")
            if outcome == "succeeded":
                break
            if target.is_symlink():
                target.unlink()
            elif target.exists():
                shutil.rmtree(target)
            if attempt < attempts:
                delay = delays[attempt - 1]
                record(f"retry: sleeping {delay}s before attempt {attempt + 1}/{attempts}")
                sleep(delay)
        else:
            record("RT QEMU fetch result: outcome=exhausted; FAIL")
            raise ValueError(f"RT QEMU fetch exhausted {attempts} attempts; see {log}")
        try:
            resolved = build_ci.git("rev-parse", "HEAD", cwd=target)
        except subprocess.SubprocessError as error:
            record("RT QEMU fetch result: outcome=unreadable_checkout; FAIL")
            raise ValueError("RT QEMU fetch did not produce a readable checkout") from error
        if resolved != build_ci.QEMU_COMMIT:
            record(f"RT QEMU fetch result: outcome=identity_mismatch resolved={resolved} "
                   f"expected={build_ci.QEMU_COMMIT}; FAIL")
            raise ValueError("RT QEMU fetch resolved commit differs from the pinned QEMU commit")
        record(f"RT QEMU fetch result: outcome=success commit={resolved} attempts_used={attempt}")
    return resolved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation",
                        choices=("fetch", "build", "package", "verify", "restore", "host-phase"))
    parser.add_argument("--variant", choices=VARIANTS)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--dist", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--host-log", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--phase-file", type=Path)
    args = parser.parse_args()
    if args.operation == "fetch":
        build_ci.require(args.source is not None and args.evidence is not None
                         and args.dist is None and args.variant is None,
                         "fetch accepts --source and --evidence only")
        fetch(args.source, args.evidence)
        return
    if args.operation == "host-phase":
        build_ci.require(args.host_log is not None and args.output is not None
                         and args.variant is None and args.source is None
                         and args.dist is None and args.evidence is None,
                         "host-phase accepts --host-log, --output and optional --phase-file only")
        host_phase(args.host_log, args.output, phase_file=args.phase_file)
        return
    build_ci.require(args.variant is not None and args.source is not None
                     and args.dist is not None and args.evidence is not None,
                     "build, package, verify and restore require --variant, --source, --dist and --evidence")
    if args.operation == "build":
        build(args.source, args.dist, args.evidence, args.variant)
    elif args.operation == "package":
        package(args.source, args.dist, args.evidence, args.variant)
    elif args.operation == "verify":
        print(verify(args.dist, args.variant, os.environ["GITHUB_RUN_ATTEMPT"]))
    else:
        restore(args.dist, args.source, args.evidence, args.variant,
                os.environ["RT_QEMU_MANIFEST_SHA256"], os.environ["RT_INPUTS_ATTEMPT"])


if __name__ == "__main__":
    main()
