"""Single-machine COSMIC/Chromium observation on an isolated QEMU AArch64 guest."""
import argparse
import json
import os
from pathlib import Path
import shutil
import time

import chromium_wayland_session_check as check
import chromium_wayland_image as media
from chromium_start_trial import ci, digest, save
from doctor import env, ROOT
from shell import Guest
from verify_x11 import button, key, move, pump

QEMU = "2b2212ff132655c3de5a0b893e2782b4d885021d9948b1c7dd75356d29d603bc"
PROFILE = ROOT / "kernel/src/arch/aarch64/smp/browser_start/wayland_medium.rs"
PAGE = PROFILE.with_name("page.url")
READY = b"CYXIA_COMP_PHASE_V1 pid=1 phase=first_full_scanout_complete elapsed_ns="
DEAD = (b"EL0 pid=1 Exited", b"EL0 pid=1 Fault", b"panicked at", b"PANIC", b"resource runtime fault")


class Session(Guest):
    media_base = media.BASE

    def __init__(self, kernel, output, image, display="none"):
        super().__init__(kernel, output, graphics=True, rng=True, display=display)
        self.image = image

    def boot_args(self):
        seed = Path(self.temp.name) / "seed"
        with seed.open("xb") as stream:
            stream.write(os.urandom(65536))
        return ["-device", f"loader,file={self.image},addr={self.media_base:#x},force-raw=on",
                "-device", f"loader,file={seed},addr={self.media_base - 65536:#x},force-raw=on"]

    def poll(self):
        data = super().poll()
        if data:
            # A human-readable live log is diagnostic only. Final verification
            # decodes the independently saved, framed UART bytes.
            with (self.output / "live.log").open("ab") as stream:
                stream.write(data)
        if len(self.raw) >= 7 << 20 or len(self.qmp.transcript) >= 990:
            raise RuntimeError("observation budget exhausted")
        return data

    def frame(self, filename):
        path = self.output / filename
        self.qmp.execute("screendump", {"filename": str(path)})
        return path.read_bytes()

    def observe(self, marker, timeout):
        until = time.monotonic() + timeout
        while marker not in self.text:
            if time.monotonic() > until:
                raise TimeoutError("missing " + marker.decode())
            self.poll()
            self.check_running()
            time.sleep(.01)

    def check_running(self):
        if any(m in self.text[-4096:] for m in DEAD):
            raise RuntimeError("desktop stopped")
        if b"V5_STOP " in self.text[-4096:]:
            raise RuntimeError("browser session stopped")

    def paint(self, stage, region):
        # Presenting every frame in a separate Cocoa window can take
        # considerably longer under TCG. Bound all three phases within
        # the same UART, QMP and guest budgets. Never advance on time.
        first, repaint = (360, 180) if self.display == "cocoa" else (260, 115)
        deadline = time.monotonic() + (repaint if stage else first)
        attempt = 0
        last = None
        while time.monotonic() < deadline:
            self.check_running()
            raw = self.frame("sample.ppm")
            last = check.diagnose(raw, stage, region)
            view = last["view"]
            if view:
                attempt += 1
                filename = f"page-{stage}-{attempt}.ppm"
                measured = check.viewport(self.frame(filename), stage, view["region"])
                if measured:
                    return dict(measured, filename=filename)
            pump(self, 1.75)
        detail = "" if last is None else " " + json.dumps({
            k: last[k] for k in ("region", "candidate_rows", "matches", "tested",
                                 "foreground", "columns", "lines", "failed")})
        raise TimeoutError("page scanout phase " + str(stage) + detail)


def observe(guest, views):
    guest.until(b"cyxia:/> ", timeout=45)
    if b"SESSION_RUNTIME_READY path=/run/user/1000 mode=0700 uid=1000" not in guest.text:
        raise RuntimeError("private Wayland runtime unavailable")
    guest.command("posix exec cosmic-comp")
    guest.observe(READY, 180)
    # Directory listings expose the lock, not the live Unix socket.
    # Require the successful path-specific connect and protocol below.
    guest.command("ls /run/user/1000")
    guest.frame("cosmic.ppm")
    guest.send(b"\x1d")
    guest.observe(b"V5_BOOT ", 20)
    guest.observe(b"V5_WL_CONNECT a=258 b=3 c=0", 240)
    guest.observe(b"V5_WL_TOP ", 100)
    guest.observe(b"V5_WL_COMMIT ", 195)
    views.append(guest.paint(0, None))
    left, top, right, bottom = region = views[0]["region"]
    move(guest, -10000, -10000)
    move(guest, (left + right) // 2, (top + bottom) // 2)
    button(guest, True)
    button(guest, False)
    views.append(guest.paint(1, region))
    key(guest, "a", True)
    key(guest, "a", False)
    views.append(guest.paint(2, region))
    # Allow the final xdg_toplevel.set_title and key release to drain.
    pump(guest, 2)
    guest.check_running()

def validate(session, views, qmp, profile, pages):
    serial, events, table, details = check.decode((session / "serial.bin").read_bytes())
    root_map = check.roots(events)
    channels = check.ipc(events)
    surface = check.find_surface(events)
    files = [str(session / v["filename"]) for v in views]
    verified = table.get("VERIFIED") == [(profile.files, profile.elfs, pages)]
    complete = {
        "cosmic": READY in serial and not any(m in serial for m in DEAD)
                  and b"posix exec cosmic-comp" in serial and b"posix exec wayland-client-probe" not in serial,
        "one_guest": table.get("BOOT") == [(media.BASE, 0x52000000, 0x80000000)] and verified,
        "ipc": bool(channels),
        "wayland": bool(surface and not table.get("X11") and table.get("WL_MAP")),
        "roles": bool(root_map and any(
            (a, b) == (root_map[260], root_map[512]) and n for a,b,n in table.get("FORK_COPY", []))
            and any(pid == 260 and fd == 3 and n for pid,fd,n in table.get("FORK_RECEIVED", []))),
        "input": len(files) == 3 and check.check_qmp(qmp, files) and check.focused_input(events, surface),
        "page_titles": bool(surface and surface["titles"] == [1, 2, 3]),
        "rendering": len(views) == 3 and all(
            check.viewport(Path(path).read_bytes(), phase, views[0]["region"]) == {k: v for k, v in views[phase].items() if k != "filename"}
            for phase, path in enumerate(files)),
        "shutdown": bool(table.get("OBSERVATION_END") and len(table.get("RETIRED", [])) == 5
                         and len(table.get("STOP", [])) == 1 and table["STOP"][0][:2] == (0, 0)),
        "healthy": not any(table.get(k) for k in ("FAULT", "TRAP", "CORRUPT", "ROLE_EXIT", "SIGNAL",
                                                      "ROLE_REFUSED", "ROLE_DENIED", "WL_TRACE_STOP")),
    }
    (session / "chromium.log").write_text(details)
    save(session / "records.json", table)
    return dict(checks=complete, roots=root_map, ipc=channels, surface=surface, stop=table.get("STOP"))


def run(qemu_source, kernel, image, binding, compositor, capture, display="none"):
    pin = media.v5.Binding(**json.loads(binding.read_text()))
    verified = media.v5.verify(image, pin)
    if pin.base != media.BASE or PROFILE.read_text() != media.rust_pin(pin, verified):
        raise ValueError("wayland image differs from kernel binding")
    blob = kernel.read_bytes()
    if (bytes.fromhex(pin.root) not in blob or compositor.read_bytes() not in blob or
            PAGE.read_bytes() not in blob or b"--ozone-platform=wayland" not in blob):
        raise ValueError("missing signed image, page, compositor, or native backend in kernel")
    del blob
    binary = qemu_source / "build/qemu-system-aarch64"
    identity = ci.qemu_identity(qemu_source, binary)
    if (identity["binary_sha256"] != QEMU or
            Path(shutil.which("qemu-system-aarch64", path=env()["PATH"]) or ".").resolve() != binary.resolve()):
        raise ValueError("wrong QEMU build")
    capture.mkdir(exist_ok=False)
    save(capture / "qemu-source.json", identity)
    views = []
    hashes = {name: digest(p) for name, p in (("kernel", kernel), ("image", image),
                                               ("page", PAGE), ("cosmic_comp", compositor))}
    summary = dict(status="INCOMPLETE", sha256=hashes, backend="wayland", views=views,
                   production_acceptance=False, target="content_shell")
    save(capture / "result.json", summary)
    try:
        with Session(kernel, capture / "session", image, display) as guest:
            try:
                observe(guest, views)
            except (TimeoutError, RuntimeError, ValueError) as exc:
                summary["observation_error"] = str(exc)[-500:]
            if b"V5_BOOT " in guest.text and b"V5_STOP " not in guest.text:
                guest.send(b"\x1d")
                until = time.monotonic() + 30
                while b"V5_STOP " not in guest.text and time.monotonic() < until:
                    guest.poll()
                    time.sleep(.02)
            guest.frame("last.ppm")
            rows = guest.qmp.transcript.copy()
            save(capture / "qmp.json", rows)
        if guest.proc.returncode or digest(kernel) != hashes["kernel"] or digest(image) != hashes["image"]:
            raise RuntimeError("QEMU failed or session inputs changed")
        summary.update(validate(guest.output, views, rows, pin, verified["pages"]))
        summary["status"] = ("PASS" if not summary.get("observation_error") and all(summary["checks"].values())
                             else "BLOCKED")
        return 0 if summary["status"] == "PASS" else 2
    finally:
        save(capture / "result.json", summary)
        print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("qemu-source", "kernel", "image", "binding", "compositor", "capture"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--display", choices=("none", "cocoa"), default="none",
                        help="Show the same virtual GPU on macOS while running the input checks")
    options = vars(parser.parse_args())
    display = options.pop("display")
    raise SystemExit(run(display=display, **{k: v.resolve() for k, v in options.items()}))
