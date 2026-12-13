"""Run the COSMIC + xdg-shell control on CPU0 and check the real QMP scanout."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import time


BLUE = bytes((17, 92, 181))
GREEN = bytes((28, 193, 73))
HEADER = b"P6\n1024 768\n255\n"
# The guest console writes at most 64 bytes at a time. Require the timestamp
# from the second write before sending an echoing command over the same UART.
READY = b"CYXIA_COMP_PHASE_V1 pid=1 phase=first_full_scanout_complete elapsed_ns="
RUNTIME = b"SESSION_RUNTIME_READY path=/run/user/1000 mode=0700 uid=1000"
FAILED = re.compile(rb"FAIL panic|EL0 pid=\d+ (?:Exited|Fault|Timeout|Killed)|MMAP_DENIED|panicked at")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check(value, message):
    if not value:
        raise ValueError(message)


def rectangle(ppm, rgb):
    """Locate an opaque 192 by 128 inner area of the 320 by 240 surface."""
    check(ppm.startswith(HEADER) and len(ppm) == len(HEADER) + 1024*768*3,
          "unexpected scanout size or format")
    body = ppm[len(HEADER):]
    row = rgb * 192
    for y in range(0, 768 - 127, 8):
        offset = body.find(row, y*3072, (y+1)*3072)
        if offset < 0 or offset % 3:
            continue
        if all(body.startswith(row, offset + dy*3072) for dy in range(1, 128)):
            return (offset // 3 % 1024 + 96, y + 64)
    return None


def ordered(serial, markers):
    start = 0
    for marker in markers:
        found = serial.find(marker, start)
        check(found >= 0, f"missing or out of order: {marker!r}")
        start = found + len(marker)


def validate(serial):
    check(not FAILED.search(serial), "compositor or client failed")
    ordered(serial, (
        RUNTIME, b"posix exec cosmic-comp", b"ELF pid=1 started", b"phase=state_end",
        b"phase=egl_context_end", b"phase=first_render_end", READY,
        b"posix exec wayland-client-probe", b"ELF pid=2 started",
        b"WAYLAND_CLIENT_BEGIN uid=1000 display=wayland-1 runtime=/run/user/1000",
        b"WAYLAND_ROUNDTRIP_ACK", b"WAYLAND_XDG_CONFIGURE", b"WAYLAND_COMMIT buffer=0",
        b"WAYLAND_POINTER button=272 state=Pressed", b"WAYLAND_POINTER button=272 state=Released",
        b"WAYLAND_KEYBOARD key=30 state=Pressed", b"WAYLAND_COMMIT buffer=1",
        b"WAYLAND_KEYBOARD key=30 state=Released",
    ))


def resources(listing):
    """Require both processes to remain active after the final presentation."""
    result = {}
    for pid, name in ((1, "compositor"), (2, "client")):
        prefix = f"EL0 UserStatus {{ pid: {pid}, ".encode()
        rows = [line for line in listing.splitlines() if line.startswith(prefix)]
        check(len(rows) == 1 and re.search(rb", state: (Running|Waiting), code: 0,", rows[0]),
              f"missing or inactive {name}")
        fields = dict(re.findall(rb"([a-z_]+): (\d+)", rows[0]))
        keys = ("image_pages", "thread_peak", "thread_denials", "heap_pages", "heap_free",
                "heap_peak", "heap_largest_free")
        check(all(k.encode() in fields for k in keys), f"incomplete {name} counters")
        stats = result[name] = {k: int(fields[k.encode()]) for k in keys}
        check(stats["thread_denials"] == 0, f"{name} worker admission failed")
        check(stats["heap_pages"] + stats["heap_free"] == 12288, f"wrong {name} heap profile")
    return result


def await_output(guest, marker, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        guest.poll()
        check(not FAILED.search(guest.text), "guest failure, see console.txt")
        if marker in guest.text:
            return
        time.sleep(.03)
    raise TimeoutError(f"missing {marker!r}")


def scanout(guest, target, color=None, seconds=1):
    deadline = time.monotonic() + seconds
    while True:
        guest.qmp.execute("screendump", {"filename": str(target)})
        if color is None:
            return
        point = rectangle(target.read_bytes(), color)
        if point:
            return point
        check(time.monotonic() < deadline, f"expected RGB {tuple(color)} absent in {target}")
        for _ in range(25):
            guest.poll()
            check(not FAILED.search(guest.text), "guest failed during presentation")
            time.sleep(.04)


def exercise(guest, out, timeout):
    from verify_x11 import move, button, key, pump  # QMP input only
    guest.until(b"cyxia:/> ", timeout=30)
    ordered(guest.text, (b"USER_HEAP_RESERVED 144MiB", b"EXEC_MEMORY_RESERVED 64MiB",
                         b"SHARED_MEMORY_RESERVED 16MiB", RUNTIME))
    guest.command("posix exec cosmic-comp")
    await_output(guest, READY, timeout)
    scanout(guest, out / "compositor.ppm")
    before = (out / "compositor.ppm").read_bytes()
    check(not any(rectangle(before, c) for c in (BLUE, GREEN)), "control visible before launch")
    guest.command("posix exec wayland-client-probe")
    await_output(guest, b"WAYLAND_COMMIT buffer=0", timeout)
    x, y = scanout(guest, out / "client.ppm", BLUE, timeout)
    check(rectangle((out / "client.ppm").read_bytes(), GREEN) is None, "premature color change")
    move(guest, -10000, -10000)
    pump(guest, .35)
    move(guest, x, y)
    pump(guest, .35)
    button(guest, True)
    button(guest, False)
    await_output(guest, b"WAYLAND_POINTER button=272 state=Released", timeout)
    key(guest, "a", True)
    key(guest, "a", False)
    await_output(guest, b"WAYLAND_KEYBOARD key=30 state=Released", timeout)
    scanout(guest, out / "interaction.ppm", GREEN, timeout)
    check(rectangle((out / "interaction.ppm").read_bytes(), BLUE) is None, "old surface remains")
    counters = resources(guest.command("posix list"))
    validate(guest.text)
    return (x, y), counters


def run(args):
    from doctor import env
    from shell import Guest
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    qemu = shutil.which("qemu-system-aarch64", path=env()["PATH"])
    check(qemu and digest(Path(qemu)) == args.qemu_sha256, "unexpected QEMU build")
    image = args.elf.read_bytes()
    report = dict(status="failed", browser_executed=False, qemu_sha256=args.qemu_sha256,
                  kernel_sha256=hashlib.sha256(image).hexdigest())
    for binary in ("cosmic-comp", "wayland-client-probe"):
        path = args.catalog / (binary + ".elf")
        content = path.read_bytes()
        check(content.startswith(b"\x7fELF\x02\x01\x01") and content[16:20] == b"\x02\0\xb7\0"
              and content in image, f"{binary} is missing from the kernel or not AArch64")
        report[binary + "_sha256"] = hashlib.sha256(content).hexdigest()
    guest = Guest(args.elf, out, graphics=True, rng=True)
    try:
        with guest:
            report["pointer"], report["resources"] = exercise(guest, out, args.timeout)
        check(guest.proc.returncode == 0, "QEMU did not stop cleanly")
        check(digest(args.elf) == report["kernel_sha256"], "kernel changed during run")
        report["scanout"] = {p.name: digest(p) for p in out.glob("*.ppm")}
        report["status"] = "passed"
    finally:
        if guest.qmp:
            (out / "qmp.json").write_text(json.dumps(guest.qmp.transcript, indent=2))
        (out / "control.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--elf", type=Path, required=True)
    cli.add_argument("--catalog", type=Path, required=True)
    cli.add_argument("--qemu-sha256", required=True)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--timeout", type=int, default=240, help="seconds per phase")
    run(cli.parse_args())
