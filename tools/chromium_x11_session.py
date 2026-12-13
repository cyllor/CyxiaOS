"""Run the cold AArch64 browser and X.Org in a single pinned QEMU guest."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import time

import chromium_start_evidence as evidence
from chromium_start_trial import ci, digest, save
from chromium_x11_session_check import PAGE_URL, check_session, _input_receipts
from chromium_x11_interaction import content_shell_client
from desktop_session import embedded_programs, windows
from doctor import env
from shell import Guest
from transport import FrameDecoder
from verify_x11 import FATAL, button, key, move, pump, wait

QEMU_SHA256 = "2b2212ff132655c3de5a0b893e2782b4d885021d9948b1c7dd75356d29d603bc"
X_READY = b"CYXIA_XORG_READY 1024x768 input=keyboard,mouse"
ROLES = {2: "renderer", 3: "network", 4: "graphics"}


class SessionStopped(RuntimeError):
    pass


class BrowserGuest(Guest):
    def __init__(self, kernel, output, image):
        super().__init__(kernel, output, graphics=True, rng=True)
        self.image = image
        self.observing = False

    def boot_args(self):
        seed = Path(self.temp.name) / "seed"
        with seed.open("xb") as stream:
            stream.write(os.urandom(65536))
        return ["-device", f"loader,file={self.image},addr=0x4b000000,force-raw=on",
                "-device", f"loader,file={seed},addr=0x4aff0000,force-raw=on",
                "-d", "exec,nochain", "-dfilter", evidence.ranges(),
                "-D", str(self.output / "trace.log")]

    def poll(self):
        data = super().poll()
        if self.observing and b"V5_STOP " in self.text[-4096:]:
            raise SessionStopped("guest browser stopped")
        if len(self.raw) > 6 << 20:
            raise RuntimeError("UART capture exceeds diagnostic budget")
        return data


class InspectorChannel:
    """Read the foreground shell stream without splicing in browser records.

    All frames remain present in serial.bin and console.txt. Display traffic
    and kernel reports can interrupt a single stdout line from Xlib.
    """
    def __init__(self, guest):
        self.guest = guest
        self.text = bytearray()
        self.decoder = FrameDecoder()
        self.pos = 0
        self._read()

    def _read(self):
        raw = self.guest.raw
        while self.pos < len(raw):
            data = raw[self.pos:self.pos + 65536]
            self.pos += len(data)
            for frame in self.decoder.feed(bytes(data)):
                if (frame != b"UNIX_ADMISSION AI_DIRECT model=8193 committed=true\n"
                        and not evidence.SERIAL.fullmatch(frame.rstrip(b"\n"))):
                    self.text.extend(frame)
        if self.decoder.loss or self.decoder.corrupt:
            raise RuntimeError("incomplete inspection transport")

    def command(self, command):
        self.guest.command(command)
        self._read()

    def poll(self):
        self.guest.poll()
        self._read()


def moved(before, after):
    return (all(before[k] == after[k] for k in ("pid", "id", "width", "height", "class", "instance"))
            and after["x"] == before["x"] + 80 and after["y"] == before["y"] + 60)


def wait_for_empty_desktop(guest, timeout=15):
    deadline = time.monotonic() + timeout
    pump(guest, .8)
    while (remaining := deadline - time.monotonic()) > 0:
        clients = windows(guest, timeout=remaining, wm="twm")
        # A completed inspector can precede TWM's root registration on TCG.
        # Never start or retry past a nonempty display or a protocol error.
        if clients is None:
            pump(guest, .2)
        elif clients:
            raise RuntimeError("expected a fresh TWM session without client windows")
        else:
            return
    raise TimeoutError("TWM did not register on the guest root window")


def capture_desktop(guest, output, observations):
    guest.until(b"cyxia:/> ")
    guest.command("posix exec xorg")
    wait(guest, 0, X_READY)
    guest.command("posix exec twm")
    wait_for_empty_desktop(guest)
    guest.qmp.execute("screendump", {"filename": str(output / "desktop.ppm")})
    start = len(guest.text)
    guest.send(b"\x1d")
    wait(guest, start, b"V5_BOOT ")
    wait(guest, start, b"V5_XFD ", timeout=60)

    channel = InspectorChannel(guest)
    initial = None

    def inspect(current, timeout):
        nonlocal initial
        clients = windows(channel, timeout=timeout, wm="twm")
        if clients is not None:
            observations.append(dict(serial_bytes=len(current.raw), clients=clients))
            if len(clients) == 1 and content_shell_client(clients[0]) and clients[0].get("pid") == 258:
                client = clients[0]
                if initial is None:
                    initial = client
                    current.qmp.execute("screendump", {"filename": str(output / "client.ppm")})
                    # Verify TWM itself separately from the page interaction.
                    # The pinned system.twmrc binds Button1 on the title to f.move.
                    start = current.qmp.seq
                    move(current, -10000, -10000)
                    move(current, client["x"] + 100, client["y"] - 10)
                    # Give X.Org time for EnterNotify and TWM's grab on TCG.
                    pump(current, .5)
                    button(current, True)
                    pump(current, .35)
                    move(current, 40, 30)
                    pump(current, .5)
                    move(current, 40, 30)
                    pump(current, .25)
                    button(current, False)
                    observations[-1]["drag_input"] = _input_receipts(current.qmp, start, 6)
                    return []
                if moved(initial, client) and not (output / "after-drag.ppm").exists():
                    current.qmp.execute("screendump", {"filename": str(output / "after-drag.ppm")})
                    # An empty client may exist before renderer startup. Test
                    # native focus and a non-navigating key separately. Never
                    # count these as the page script's click / KeyA sequence.
                    if not client["title"]:
                        start = current.qmp.seq
                        move(current, 60, 90)
                        pump(current, .25)
                        button(current, True)
                        button(current, False)
                        key(current, "b", True)
                        key(current, "b", False)
                        observations[-1]["native_input"] = _input_receipts(current.qmp, start, 5)
        return clients

    guest.observing = True
    try:
        return check_session(guest, output / "page", inspect=inspect)
    finally:
        guest.observing = False


def load_records(raw):
    # A desktop command echo or log may end without a newline. Preserve the
    # UART frame boundary when extracting the kernel's structured records.
    decoder = FrameDecoder()
    frames = []
    for i in range(0, len(raw), 65536):
        frames.extend(decoder.feed(raw[i:i+65536]))
    if not frames or decoder.loss or decoder.corrupt or decoder.buffer:
        raise ValueError("incomplete CYX1 transport")
    serial = b"".join(frames)
    if any(value in serial for value in (*FATAL, b"PANIC")):
        raise ValueError("desktop failed")
    records = b"".join(frame for frame in frames if frame.startswith(b"V5_"))
    return serial, records, decoder.frames


def x11_traffic(log):
    # The XCB setup request and reply must use the same connected socket.
    connects = log.get("X11", [])
    fds = log.get("XFD", [])
    if not any(pid == 258 and which in (1, 2) and code == 0 for pid, which, code in connects):
        return None
    for pid, fd, handle in fds:
        if pid != 258 or not handle:
            continue
        ops = [(n, size) for n, current, size in log.get("XIO", []) if current == fd and size]
        reads = [size for n, size in ops if n in (63, 65, 207, 212)]
        writes = [size for n, size in ops if n in (64, 66, 206, 211)]
        if (len(reads) >= 2 and len(writes) >= 2 and ops[0][0] in (64, 66, 206, 211)
                and writes[0] >= 12 and sum(reads) > 8):
            return dict(fd=fd, handle=handle, reads=len(reads), writes=len(writes),
                        sent_bytes=sum(writes), received_bytes=sum(reads))
    return None


def classify(raw, trace, image_hash, interaction, observations):
    serial, records, frames = load_records(raw)
    log, _ = evidence.records(records)
    if log.get("BOOT") != [(0x4b000000, 0x46400000, 0x80000000)]:
        raise ValueError("wrong trial layout")
    ordered = (X_READY, b"X11_INSPECT TWM_READY", b"X11_INSPECT PASS windows=0", b"V5_BOOT ")
    pos = 0
    for marker in ordered:
        pos = serial.index(marker, pos) + len(marker)
    # TCG can announce an interrupted chain. These lines are not executions.
    trace = re.sub(r"(?m)^Stopped execution of TB chain before 0x[0-9a-f]+ \[[0-9a-f]{16}\] *\n",
                   "", trace)
    runtime, diagnostic = evidence.classify(records, trace, image_hash)
    traffic = x11_traffic(log)
    connected = bool(runtime["browser_main_and_x11_init"] and traffic)
    clients = [client for obs in observations for client in obs["clients"]
               if content_shell_client(client) and client.get("pid") == 258]
    symbols = [row["symbol"] for row in runtime["executions"] if row["pid"] == 258]
    visible = connected and bool(clients) and evidence.ordered(
        symbols, ("X11Window::CreateXWindow", "X11Window::Map"))
    dragged = bool(visible and any(
        row.get("drag_input") and row["clients"] == [clients[0]] and
        any(moved(clients[0], after) for later in observations[i+1:] for after in later["clients"]
            if after.get("pid") == 258)
        for i, row in enumerate(observations)))
    # The isolated startup verdict describes a deliberately absent X0.
    # Report the common execution evidence and this session's own verdict.
    runtime = {k: v for k, v in runtime.items() if k not in ("desktop_verified", "runtime_status")}
    passed = bool(visible and "NavigationRequest::StartNavigation" in symbols
                  and interaction and interaction.get("status") == "PASS"
                  and len(interaction["frames"]) == 3
                  and all(frame["window"] in clients for frame in interaction["frames"])
                  and not any(k in log for k in ("FAULT", "SIGNAL", "TRAP", "CORRUPT", "STALLED", "RIGHTS_DENIED", "ROLE_DENIED")))
    return dict(status="PASS" if passed else "BLOCKED" if connected else "INCOMPLETE",
                transport_frames=frames, runtime=runtime, x11_connected=connected, x11_traffic=traffic,
                load_url_seen="Shell::LoadURL" in symbols or
                              "NavigationControllerImpl::LoadURLWithParamsForResult" in symbols,
                navigation_started="NavigationRequest::StartNavigation" in symbols,
                x11_key_decoded=visible and "x11::ReadEvent<KeyEvent>" in symbols,
                x11_button_decoded=visible and "x11::ReadEvent<ButtonEvent>" in symbols,
                key_dispatch_seen=visible and "WindowEventDispatcher::PreDispatchKeyEvent" in symbols,
                mouse_dispatch_seen=visible and "WindowEventDispatcher::PreDispatchMouseEvent" in symbols,
                client_observed=visible, window_drag_verified=dragged, client=clients[0] if visible else None,
                native_input_sent=any(row.get("native_input") for row in observations),
                page_and_input_verified=passed, production_acceptance=False,
                denied_roles=[dict(pid=pid, role=ROLES[role], sequence=seq)
                              for pid, role, seq in log.get("ROLE_DENIED", [])],
                denied_rights=log.get("RIGHTS_DENIED", []),
                faults={k: log[k] for k in ("SIGNAL", "TRAP", "FAULT", "STALLED") if k in log},
                tasks=log.get("TASK", [])), diagnostic


def run(source, image, kernel, output):
    source, image, kernel = (p.resolve(strict=True) for p in (source, image, kernel))
    output = output.resolve()
    if image.stat().st_size != evidence.IMAGE_BYTES or any("," in str(p) for p in (output, image)):
        raise ValueError("media size or QEMU path")
    image_hash, kernel_hash = digest(image), digest(kernel)
    if image_hash != evidence.IMAGE_SHA256 or PAGE_URL.encode("ascii") not in kernel.read_bytes():
        raise ValueError("need the pinned V5 media and X11 kernel with the offline test page")
    embedded = embedded_programs(kernel, ["Xcyxia", "twm", "x11-inspect"])
    binary = source / "build/qemu-system-aarch64"
    identity = ci.qemu_identity(source, binary)
    if (identity["binary_sha256"] != QEMU_SHA256 or
            Path(shutil.which("qemu-system-aarch64", path=env()["PATH"]) or ".").resolve()
            != binary.resolve()):
        raise ValueError("place the pinned QEMU build first in PATH")
    output.mkdir(exist_ok=False)
    save(output / "qemu-source.json", identity)
    result = dict(status="INCOMPLETE", kernel_sha256=kernel_hash, image_sha256=image_hash,
                  desktop=embedded, production_acceptance=False)
    observations, interaction = [], None
    try:
        with BrowserGuest(kernel, output / "session", image) as guest:
            try:
                interaction = capture_desktop(guest, output, observations)
            except (SessionStopped, TimeoutError, RuntimeError) as exc:
                result["observation_error"] = str(exc)[-600:]
            finally:
                guest.observing = False
                save(output / "windows.json", observations)
            # Bound the observation by the trial's own deadline. Even a blocked
            # launch must retain both VM retirements and the terminal record.
            deadline = time.monotonic() + 60
            while (b"V5_BOOT " in guest.text and b"V5_STOP " not in guest.text
                   and time.monotonic() < deadline):
                guest.poll()
                time.sleep(.01)
            guest.qmp.execute("screendump", {"filename": str(output / "final.ppm")})
            save(output / "qmp.json", guest.qmp.transcript)
        if guest.proc.returncode or digest(kernel) != kernel_hash or digest(image) != image_hash:
            raise RuntimeError("QEMU failed or boot inputs changed")
        trace = guest.output / "trace.log"
        if trace.stat().st_size > 32 << 20:
            raise ValueError("TCG budget exceeded")
        if b"V5_BOOT " not in guest.text:
            result.setdefault("observation_error", "browser trial did not start")
            print("INCOMPLETE", result["observation_error"])
            return 1
        summary, stderr = classify(guest.raw, trace.read_text(), image_hash, interaction, observations)
        (output / "application.log").write_text(stderr)
        result.update(summary, trace_sha256=digest(trace), serial_sha256=digest(guest.output / "serial.bin"),
                      command_sha256=digest(guest.output / "qemu-command.json"))
        print(result["status"], result["x11_traffic"], result["denied_roles"], result["denied_rights"])
        return {"PASS": 0, "BLOCKED": 2, "INCOMPLETE": 1}[result["status"]]
    finally:
        save(output / "result.json", result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("qemu-source", "image", "kernel", "capture"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    raise SystemExit(run(args.qemu_source, args.image, args.kernel, args.capture))
