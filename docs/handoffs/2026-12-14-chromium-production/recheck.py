"""Replay the archived controls and the Chromium 158 admission decision offline."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def check(condition, name):
    if not condition:
        raise ValueError(f"Unexpected evidence for {name}")


def verify_digest(path, expected):
    with path.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    check(checksum == expected, path)


def invoke(tool, *args, expected=0):
    proc = subprocess.run([sys.executable, "-B", ROOT / "tools" / tool, *args],
                          cwd=ROOT, stdout=subprocess.PIPE, timeout=240)
    check(proc.returncode == expected, f"{tool} {args[0]} exit code {proc.returncode}")
    return json.loads(proc.stdout)


def verify_guest(evidence, archive, name, group):
    folder = evidence / name
    kernel = folder / "kernel.elf"
    verify_digest(kernel, group["kernel_sha256"])
    verify_digest(folder / "sources.json", archive["kernel_sources_sha256"])
    verify_digest(folder / "fixture/seed.raw", group["runs"][0]["seed_sha256"])
    check(len(group["runs"]) == 3, name)
    for row in group["runs"]:
        capture = evidence / row["directory"]
        verify_digest(capture / "run.json", row["report_sha256"])
        run = json.loads((capture / "run.json").read_bytes())
        check(run["status"] == row["status"] == "PASS" and run["guest_execution"] is True
              and run["production_acceptance"] is False and run["control_plane"] == "off"
              and run["feature"] == group["feature"] and run["qemu_exit"] == 0
              and run["qemu"]["sha256"] == archive["qemu_sha256"]
              and run["kernel"]["sha256"] == group["kernel_sha256"]
              and run["seed"]["image_sha256"] == row["seed_sha256"] == group["runs"][0]["seed_sha256"],
              capture)
        if name == "profile5":
            raw = invoke("native_browser_runtime_fixture.py", "verify-capture", "--segmented",
                         "--browser-image", "--browser-profile", "--resident-pages", "3072",
                         "--kernel", kernel, "--fixture", folder / "fixture", "--capture", capture)
            check(raw["native_reports"]["browser-vm"] == row["sample"], capture)
        else:
            raw = invoke("native_owner_ipc_fixture.py", "verify-report", "--capture", capture)
            for label, section in (("processes", "arena"), ("ipc", "ipc")):
                fields = raw["native_reports"][section]
                check(all(fields[key] == value for key, value in row[label].items()), capture)
        check(raw["status"] == "PASS" and raw["report"] == run["report"]
              and raw["native_reports"] == run["native_reports"]
              and all(raw["report"][key] == 0 for key in ("exit_code", "vm_live_pages", "reservations")),
              capture)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("package", type=Path)
    args = parser.parse_args()
    evidence = args.evidence.resolve(strict=True)
    archive = json.loads((HERE / "measurements.json").read_bytes())
    for lane in archive["host_tests"]:
        verify_digest(evidence / "final" / str(lane["lane"]) / "log", lane["log_sha256"])
    for label, result in archive["rust_tests"].items():
        verify_digest(evidence / f"final-{label}.log", result["log_sha256"])
    extra = archive["additional_tests"]
    for lane in extra["lanes"]:
        verify_digest(evidence / "supplement-final" / str(lane["lane"]) / "log", lane["log_sha256"])
    for path, digest in extra["unmodified_control_plane"].items():
        verify_digest(ROOT / path, digest)
    verify_digest(evidence / "supplement-wayland.log", extra["wayland_log_sha256"])
    for name, row in archive["wayland_compile"]["objects"].items():
        verify_digest(evidence / f"wayland-{name}.o", row["sha256"])
    verify_digest(ROOT / "ports/chromium/wayland/resource-policy.json",
                  archive["wayland_compile"]["policy"]["policy_sha256"])
    for name in ("profile5", "integratedipc"):
        verify_guest(evidence, archive, name, archive["qemu"][name])
    profile = evidence / "profile5"
    for source, digest in json.loads((profile / "sources.json").read_bytes()).items():
        verify_digest(ROOT / source, digest)
    verify_digest(evidence / "linked.json", archive["linked_report_sha256"])
    reference = invoke("chromium_port.py", "layout-check", "--sandbox-profile",
                       "cyxiaos-arm64-small-va", expected=2)
    check(reference["blockers"] == archive["reference_blockers"], "ordinary task")
    options = ("--browser-kernel", profile / "kernel.elf", "--browser-fixture", profile / "fixture",
               "--browser-capture", profile / "guest", "--browser-package", args.package.resolve(strict=True),
               "--closure-sha256", archive["package"]["closure_sha256"])
    linked = invoke("chromium_port.py", "layout-check", *options, expected=2)
    check(linked == json.loads((evidence / "linked.json").read_bytes())
          and linked["blockers"] == archive["linked_blockers"]
          and linked["status"] == archive["status"] == "BLOCKED_NATIVE_RUNTIME"
          and linked["native_ready"] is False and linked["production_authority"] is False
          and linked["content_shell_executed"] is False and linked["package"] == archive["package"]
          and linked["capacity"] == archive["limits"] and linked["control"] == archive["control"],
          "linked profile")
    plan = invoke("chromium_port.py", "build-plan", "--native-runtime", *options)
    check(plan["ready_to_build"] is False and not plan["commands_executed"]
          and plan["layout_check"].items() <= linked.items(), "native build plan")
    print(json.dumps(dict(status=linked["status"], raw_controls_verified=6, blockers=linked["blockers"],
                          ready_to_build=plan["ready_to_build"], production_authority=False), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as error:
        sys.exit(f"Recheck failed. {error}")
