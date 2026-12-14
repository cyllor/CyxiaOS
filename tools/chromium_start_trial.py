"""Observe native EL0 startup in the isolated AArch64 selftest kernel."""
import argparse
from hashlib import file_digest
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

if __package__:
    from . import linux_process_native_ci as ci
    from .transport import FrameDecoder
    from . import chromium_start_evidence as evidence
else:
    import linux_process_native_ci as ci
    from transport import FrameDecoder
    import chromium_start_evidence as evidence


def save(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True)+"\n")


def digest(p):
    with p.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def execute(source, image, kernel, capture, negative=False):
    image, kernel = image.resolve(strict=True), kernel.resolve(strict=True)
    if not image.is_file() or image.stat().st_size != evidence.IMAGE_BYTES or ',' in str(image):
        raise ValueError("media size or path")
    if not kernel.is_file() or ',' in str(capture):
        raise ValueError("kernel or capture path")
    initial_hash = digest(image)
    if (initial_hash == evidence.IMAGE_SHA256) == negative:
        raise ValueError("expected pinned media or explicitly requested negative control")
    initial_kernel = digest(kernel)
    source = source.resolve(strict=True)
    qemu = source / "build/qemu-system-aarch64"
    identity = ci.qemu_identity(source, qemu)
    if identity["binary_sha256"] != "2b2212ff132655c3de5a0b893e2782b4d885021d9948b1c7dd75356d29d603bc":
        raise ValueError("QEMU identity")
    capture.mkdir()
    save(capture/"qemu-source.json", identity)
    serial = capture/"serial.bin"
    trace = capture/"trace.log"
    region = evidence.ranges()
    with tempfile.TemporaryDirectory(dir=capture) as tmp:
        random = Path(tmp)/"entropy"
        random.write_bytes(os.urandom(65536))
        cmd = [str(qemu), "-machine", "virt-10.2,gic-version=2,secure=off,virtualization=off",
               "-cpu", "cortex-a53", "-smp", "4", "-m", "1024M", "-accel", "tcg,thread=multi",
               "-nic", "none", "-display", "none", "-monitor", "none", "-no-reboot",
               "-L", str(source/"pc-bios"), "-serial", "file:"+str(serial),
               "-device", f"loader,file={image},addr=0x4b000000,force-raw=on",
               "-device", f"loader,file={random},addr=0x4aff0000,force-raw=on",
               "-kernel", str(kernel), "-qmp", "stdio", "-d", "exec,nochain", "-dfilter", region, "-D", str(trace)]
        save(capture/"command.json", cmd)
        decoder = FrameDecoder()
        output = bytearray()
        pos = 0
        with (capture/"qmp.log").open("xb") as qmp, (capture/"stderr.log").open("xb") as err:
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=qmp, stderr=err)
            start = time.monotonic()
            try:
                proc.stdin.write(b'{"execute":"qmp_capabilities"}\n')
                proc.stdin.flush()
                while proc.poll() is None and time.monotonic()-start < 90:
                    if serial.exists():
                        with serial.open("rb") as stream:
                            stream.seek(pos)
                            block = stream.read()
                            pos += len(block)
                        output.extend(b"".join(decoder.feed(block)))
                    if b"V5_STOP " in output or b"PANIC" in output:
                        break
                    if len(output) > 1_000_000 or (trace.exists() and trace.stat().st_size > 32<<20):
                        break
                    time.sleep(0.05)
            finally:
                if proc.poll() is None:
                    try:
                        proc.stdin.write(b'{"execute":"quit"}\n')
                        proc.stdin.flush()
                        proc.wait(4)
                    except (BrokenPipeError, subprocess.TimeoutExpired):
                        proc.kill()
                        proc.wait()
        if serial.exists():
            output.extend(b"".join(decoder.feed(serial.read_bytes()[pos:])))
    (capture/"serial.txt").write_bytes(output)
    report = dict(kernel_sha256=digest(kernel), image_sha256=digest(image),
                  serial_sha256=digest(serial) if serial.exists() else None,
                  seconds=time.monotonic()-start, qemu_exit=proc.returncode, frames=decoder.frames,
                  lost=decoder.loss, corrupt=decoder.corrupt, pending=len(decoder.buffer),
                  production_authority=False, ai_control_plane="off", negative_control=negative,
                  trace_sha256=digest(trace) if trace.is_file() else None,
                  qemu_sha256=identity["binary_sha256"], command_sha256=digest(capture/"command.json"))
    save(capture/"run.json",report)
    if (proc.returncode or decoder.loss or decoder.corrupt or decoder.buffer
            or b"V5_STOP " not in output or not trace.is_file() or b"PANIC" in output
            or initial_hash != report["image_sha256"] or initial_kernel != report["kernel_sha256"]):
        raise SystemExit("incomplete capture")
    result, diagnostic = evidence.classify(bytes(output), trace.read_text(), initial_hash)
    result["run_sha256"] = digest(capture/"run.json")
    (capture/"application.log").write_text(diagnostic)
    save(capture/"milestones.json", result)
    print(output[-380:].decode("ascii", "replace"))
    print(result["runtime_status"])
    if negative:
        log, _ = evidence.records(bytes(output))
        if (not result["complete_capture"] or result["executions"] or "SPAWN" in log
                or not (("ENTER" not in log and log["STOP"][0][0] in (1, 2))
                        or ("CORRUPT" in log and log["STOP"][0][0] == 3))):
            raise SystemExit("negative control did not fail closed")
        print("REJECTED_TEST_MEDIA")
    else:
        # A rejected graphical connection must remain nonzero, even if
        # application and child startup were independently observed.
        raise SystemExit(2 if result["runtime_status"] == "BLOCKED_X11" else 1)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for k in ["qemu-source","image","kernel","capture"]:
        cli.add_argument("--"+k, type=Path, required=True)
    cli.add_argument("--negative-control", action="store_true")
    a = cli.parse_args()
    execute(a.qemu_source, a.image, a.kernel, a.capture, a.negative_control)
