#!/usr/bin/env python3
"""V0.30.3 mainline acceptance harness (post-integration gate / pre-integration baseline).

Runs the full acceptance suite for the V0.30.3 development mainline and prints a
PASS/FAIL/NOT_RUN table. Exits nonzero if any step FAILs. NOT_RUN means the
step's inputs (tool script, cargo feature, or regression test) are absent from
this tree; an absent input is never reported as PASS.

Standard library only; requires Python 3.11+ (tomllib). cargo is located on PATH
or in ~/.cargo/bin. Every step's combined output is captured to a per-step log
under the log directory (default target/v0303-mainline-acceptance) together with
a summary.json; the table reports real exit codes and output tails only.

Steps:
  posix-host-tests           cargo test -p cyxia-posix (host)
  net-transport-host-tests   cargo test -p cyxia-net-transport --features smoltcp,dhcpv4 (host)
  kernel-core-lib-tests      cargo test -p cyxia-kernel-core --lib (host)
  kernel-check-aarch64       cargo check -p cyxia-kernel --target aarch64-unknown-none-softfloat (default)
  kernel-check-x86_64        cargo check -p cyxia-kernel --target x86_64-unknown-none --no-default-features (base)
  native-security-guards     python3 tools/test_v19_native_security_source.py
  app-net-optin-check        netconfig guest pre-build + tools/net_profile.py profile
                             + CYXIA_NET_PROFILE_FILE cargo check -p cyxia-kernel
                             --features v0303-app-net
  app-net-qemu-functional    python3 tools/verify_app_net.py (QEMU functional suite)
  spawn-ofd-r244-regression  r244 atomic-preflight regression added by commit 5d825893:
                             spawn::tests::mixed_new_descriptions_use_distinct_slots_or_reject_before_commit
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AARCH64 = "aarch64-unknown-none-softfloat"
X86_64 = "x86_64-unknown-none"
R244_TEST = "mixed_new_descriptions_use_distinct_slots_or_reject_before_commit"
R244_PATH = "spawn::tests::" + R244_TEST
TAIL_LINES = 20
CARGO_TIMEOUT = 1800
QEMU_TIMEOUT = 2400

_FEATURE_CACHE: dict[str, dict | None] = {}


def ensure_cargo() -> None:
    if shutil.which("cargo") is None:
        candidate = Path.home() / ".cargo" / "bin"
        if (candidate / "cargo").exists():
            os.environ["PATH"] = str(candidate) + os.pathsep + os.environ.get("PATH", "")


def features_of(package_dir: str) -> dict | None:
    """Local [features] table of a workspace package (features are never workspace-inherited)."""
    if package_dir not in _FEATURE_CACHE:
        manifest = ROOT / package_dir / "Cargo.toml"
        data = None
        if manifest.is_file():
            with manifest.open("rb") as handle:
                data = tomllib.load(handle).get("features", {})
        _FEATURE_CACHE[package_dir] = data
    return _FEATURE_CACHE[package_dir]


def run_logged(argv: list[str], log_path: Path, env: dict | None = None,
               timeout: int = CARGO_TIMEOUT) -> tuple[int | None, str, str | None]:
    """Run argv at ROOT, capture combined output; return (exit_code, output, error)."""
    error = None
    code = None
    try:
        with log_path.open("wb") as log:
            proc = subprocess.run(argv, cwd=ROOT, env=env, stdout=log,
                                  stderr=subprocess.STDOUT, timeout=timeout)
        code = proc.returncode
    except subprocess.TimeoutExpired:
        error = f"timeout after {timeout}s"
    except OSError as exc:
        error = f"spawn failed: {exc}"
    output = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
    return code, output, error


def tail(output: str) -> list[str]:
    return output.splitlines()[-TAIL_LINES:]


def passed_count(output: str) -> int:
    return sum(int(n) for n in re.findall(r"test result: \S+\. (\d+) passed", output))


def not_run(step_id: str, title: str, reason: str, commands: list[list[str]]) -> dict:
    return {"id": step_id, "title": title, "status": "NOT_RUN", "exit_code": None,
            "detail": reason, "commands": commands, "log": None, "tail": []}


def verdict(step_id: str, title: str, commands: list[list[str]], code: int | None,
            output: str, error: str | None, log_path: Path, *,
            require_tests: bool = False, exact_test: str | None = None) -> dict:
    notes: list[str] = []
    status = "PASS"
    if error is not None:
        status, notes = "FAIL", [error]
    elif code != 0:
        status, notes = "FAIL", [f"exit {code}"]
    else:
        if require_tests:
            count = passed_count(output)
            if count == 0:
                status = "FAIL"
                notes.append("exit 0 but no tests executed")
            else:
                notes.append(f"{count} passed")
        if exact_test is not None:
            if f"test {exact_test} ... ok" in output:
                notes.append(exact_test.rsplit("::", 1)[-1] + " ok")
            else:
                status = "FAIL"
                notes.append(f"{exact_test} did not run ok")
        if not notes:
            notes.append("exit 0")
    return {"id": step_id, "title": title, "status": status, "exit_code": code,
            "detail": "; ".join(notes), "commands": commands,
            "log": str(log_path), "tail": tail(output)}


def cargo_run(step_id: str, title: str, argv: list[str], log_dir: Path, *,
              timeout: int = CARGO_TIMEOUT, require_tests: bool = False,
              exact_test: str | None = None) -> dict:
    log_path = log_dir / f"{step_id}.log"
    code, output, error = run_logged(argv, log_path, timeout=timeout)
    return verdict(step_id, title, [argv], code, output, error, log_path,
                   require_tests=require_tests, exact_test=exact_test)


def step_posix(log_dir: Path) -> dict:
    return cargo_run("posix-host-tests", "cargo test -p cyxia-posix (host)",
                     ["cargo", "test", "-p", "cyxia-posix"], log_dir, require_tests=True)


def step_net_transport(log_dir: Path) -> dict:
    step_id = "net-transport-host-tests"
    title = "cargo test -p cyxia-net-transport --features smoltcp,dhcpv4 (host)"
    argv = ["cargo", "test", "-p", "cyxia-net-transport", "--features", "smoltcp,dhcpv4"]
    features = features_of("crates/net-transport")
    if features is None:
        return not_run(step_id, title, "crates/net-transport/Cargo.toml absent", [argv])
    missing = [name for name in ("smoltcp", "dhcpv4") if name not in features]
    if missing:
        return not_run(step_id, title,
                       "feature(s) absent from cyxia-net-transport: " + ", ".join(missing), [argv])
    return cargo_run(step_id, title, argv, log_dir, require_tests=True)


def step_kernel_core(log_dir: Path) -> dict:
    return cargo_run("kernel-core-lib-tests", "cargo test -p cyxia-kernel-core --lib (host)",
                     ["cargo", "test", "-p", "cyxia-kernel-core", "--lib"], log_dir,
                     require_tests=True)


def step_kernel_aarch64(log_dir: Path) -> dict:
    return cargo_run("kernel-check-aarch64",
                     f"cargo check -p cyxia-kernel --target {AARCH64} (default)",
                     ["cargo", "check", "-p", "cyxia-kernel", "--target", AARCH64], log_dir)


def step_kernel_x86_64(log_dir: Path) -> dict:
    # Coordinator ruling: kernel/build/x86_64.rs guards x86 to the base/selftest/
    # smp-selftest profiles BY DESIGN and must not be relaxed. The default feature
    # set (v0199-local-native/v020-production) trips that guard, so the acceptance
    # check uses the repo's x86 base profile (--no-default-features), matching
    # tools/x86_64.py.
    return cargo_run("kernel-check-x86_64",
                     f"cargo check -p cyxia-kernel --target {X86_64} --no-default-features (base)",
                     ["cargo", "check", "-p", "cyxia-kernel", "--target", X86_64,
                      "--no-default-features"], log_dir)


def step_source_guards(log_dir: Path) -> dict:
    step_id = "native-security-guards"
    title = "python3 tools/test_v19_native_security_source.py"
    argv = [sys.executable, "tools/test_v19_native_security_source.py"]
    if not (ROOT / "tools/test_v19_native_security_source.py").is_file():
        return not_run(step_id, title, "tools/test_v19_native_security_source.py absent", [argv])
    result = cargo_run(step_id, title, argv, log_dir, timeout=600)
    if result["status"] == "PASS":
        output = Path(result["log"]).read_text(encoding="utf-8", errors="replace")
        if "Ran 0 tests" in output:
            result["status"] = "FAIL"
            result["detail"] = "exit 0 but no guard tests executed"
    return result


def step_app_net_optin(log_dir: Path) -> dict:
    step_id = "app-net-optin-check"
    title = ("net_profile.py + CYXIA_NET_PROFILE_FILE cargo check -p cyxia-kernel "
             f"--target {AARCH64} --features v0303-app-net")
    check_argv = ["cargo", "check", "-p", "cyxia-kernel", "--target", AARCH64,
                  "--features", "v0303-app-net"]
    if not (ROOT / "tools/net_profile.py").is_file():
        return not_run(step_id, title, "tools/net_profile.py absent", [check_argv])
    features = features_of("kernel")
    if features is None or "v0303-app-net" not in features:
        return not_run(step_id, title, "kernel feature v0303-app-net absent", [check_argv])
    with tempfile.TemporaryDirectory(prefix="v0303-net-profile-") as tmp:
        profile = Path(tmp) / "net-profile.bin"
        gen_argv = [sys.executable, "tools/net_profile.py",
                    "--ip", "10.0.2.15", "--prefix", "24", "--gateway", "10.0.2.2",
                    "--egress-ip", "10.0.2.2", "--egress-port", "7", "--out", str(profile)]
        gen_log = log_dir / f"{step_id}-profile.log"
        code, output, error = run_logged(gen_argv, gen_log, timeout=120)
        if error is not None or code != 0:
            result = verdict(step_id, title, [gen_argv], code, output, error, gen_log)
            result["detail"] = "profile generation failed: " + result["detail"]
            return result
        if not profile.is_file() or profile.stat().st_size != 64:
            size = profile.stat().st_size if profile.is_file() else "missing"
            return {"id": step_id, "title": title, "status": "FAIL", "exit_code": code,
                    "detail": f"profile is {size} bytes, expected 64",
                    "commands": [gen_argv], "log": str(gen_log), "tail": tail(output)}
        # Documented fail-closed prerequisite: the kernel build script embeds
        # target/aarch64-unknown-none/release/netconfig, and that bin carries
        # required-features = ["guest"]. Build it here so a fresh checkout
        # passes this step without manual preparation. The guest target is
        # aarch64-unknown-none (not the kernel's softfloat target).
        guest_argv = ["cargo", "build", "--locked", "--release", "-p", "cyxia-net-user",
                      "--features", "guest", "--target", "aarch64-unknown-none"]
        guest_log = log_dir / f"{step_id}-guest.log"
        code, output, error = run_logged(guest_argv, guest_log, timeout=CARGO_TIMEOUT)
        if error is not None or code != 0:
            result = verdict(step_id, title, [gen_argv, guest_argv], code, output, error, guest_log)
            result["detail"] = "netconfig guest pre-build failed: " + result["detail"]
            return result
        env = dict(os.environ)
        env["CYXIA_NET_PROFILE_FILE"] = str(profile)
        # Preflight ruling P2: the startup-catalog env would reroute production
        # wiring; the opt-in app-net check must not carry it.
        env.pop("CYXIA_STARTUP_CATALOG_DIR", None)
        check_log = log_dir / f"{step_id}.log"
        code, output, error = run_logged(check_argv, check_log, env=env, timeout=CARGO_TIMEOUT)
        result = verdict(step_id, title, [gen_argv, guest_argv, check_argv], code, output, error, check_log)
        result["profile_log"] = str(gen_log)
        result["guest_log"] = str(guest_log)
        if result["status"] == "PASS":
            result["detail"] += "; profile 64B"
        return result


def step_app_net_qemu(log_dir: Path) -> dict:
    step_id = "app-net-qemu-functional"
    title = "python3 tools/verify_app_net.py (QEMU functional suite)"
    argv = [sys.executable, "tools/verify_app_net.py"]
    if not (ROOT / "tools/verify_app_net.py").is_file():
        return not_run(step_id, title, "tools/verify_app_net.py absent", [argv])
    return cargo_run(step_id, title, argv, log_dir, timeout=QEMU_TIMEOUT)


def step_spawn_r244(log_dir: Path) -> dict:
    step_id = "spawn-ofd-r244-regression"
    title = f"cargo test -p cyxia-posix --lib {R244_PATH} -- --exact"
    argv = ["cargo", "test", "-p", "cyxia-posix", "--lib", R244_PATH, "--", "--exact"]
    source = ROOT / "crates/posix/src/spawn.rs"
    if not source.is_file() or f"fn {R244_TEST}" not in source.read_text(encoding="utf-8", errors="replace"):
        return not_run(step_id, title,
                       f"regression test {R244_TEST} absent from crates/posix/src/spawn.rs", [argv])
    return cargo_run(step_id, title, argv, log_dir, require_tests=True, exact_test=R244_PATH)


STEPS = (step_posix, step_net_transport, step_kernel_core, step_kernel_aarch64,
         step_kernel_x86_64, step_source_guards, step_app_net_optin,
         step_app_net_qemu, step_spawn_r244)


def git_head() -> str | None:
    try:
        proc = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                              capture_output=True, text=True, timeout=30)
        return proc.stdout.strip() if proc.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def print_table(results: list[dict]) -> None:
    print("\n== V0.30.3 mainline acceptance summary ==")
    print(f"{'STEP':<28} {'RESULT':<8} {'EXIT':<5} DETAIL")
    for row in results:
        exit_text = "-" if row["exit_code"] is None else str(row["exit_code"])
        print(f"{row['id']:<28} {row['status']:<8} {exit_text:<5} {row['detail']}")
    counts = {status: sum(1 for row in results if row["status"] == status)
              for status in ("PASS", "FAIL", "NOT_RUN")}
    print(f"TOTAL {len(results)} steps: {counts['PASS']} PASS, "
          f"{counts['FAIL']} FAIL, {counts['NOT_RUN']} NOT_RUN")
    for row in results:
        if row["status"] == "FAIL" and row["tail"]:
            print(f"\n-- tail: {row['id']} ({row['log']}) --")
            for line in row["tail"]:
                print(line)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--log-dir", type=Path, default=None,
                        help="evidence directory (default: target/v0303-mainline-acceptance)")
    args = parser.parse_args()
    ensure_cargo()
    log_dir = (args.log_dir or ROOT / "target" / "v0303-mainline-acceptance").expanduser().resolve()
    log_dir.mkdir(parents=True, exist_ok=True)
    head = git_head()
    print(f"V0.30.3 mainline acceptance harness @ {head or 'unknown commit'}")
    print(f"root: {ROOT}\nlogs: {log_dir}")
    results = []
    for index, step in enumerate(STEPS, 1):
        print(f"\n[{index}/{len(STEPS)}] running {step.__name__} ...", flush=True)
        row = step(log_dir)
        results.append(row)
        print(f"    {row['id']}: {row['status']} ({row['detail']})", flush=True)
    print_table(results)
    summary = {"generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "git_head": head, "root": str(ROOT), "steps": results}
    (log_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"\nsummary: {log_dir / 'summary.json'}")
    return 1 if any(row["status"] == "FAIL" for row in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
