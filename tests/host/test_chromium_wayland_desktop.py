"""Run the actual guest Wayland runtime-directory and executable arena code."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


class WaylandDesktop(unittest.TestCase):
    def test_private_runtime_and_executable_pool(self):
        packages = ("cyxia-posix", "cyxia-ai-fs", "cyxia-contracts", "cyxia-kernel-core")
        build = [os.environ.get("CARGO", "cargo"), "build", "--locked", "--offline",
                 "--lib", "--config", 'profile.dev.panic="unwind"', "--message-format=json",
                 "--features", "cyxia-posix/browser-wayland-session"]
        for package in packages:
            build.extend(["-p", package])
        result = subprocess.run(build, cwd=ROOT, capture_output=True, text=True, timeout=180)
        self.assertEqual(result.returncode, 0, result.stderr)
        with tempfile.TemporaryDirectory(prefix="cyx-wl-desktop-") as tmp:
            harness = Path(__file__).with_name("chromium_wayland_desktop.rs.in")
            source = Path(tmp) / "desktop.rs"
            source.write_text(harness.read_text().replace("__ROOT__", str(ROOT)))
            binary = source.with_suffix("")
            rustc = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(source),
                     "--cfg", 'feature="v0303-browser-wayland-selftest"', "-o", str(binary)]
            for row in map(json.loads, result.stdout.splitlines()):
                name = row.get("target", {}).get("name", "")
                if row.get("reason") == "compiler-artifact" and name.replace("_", "-") in packages:
                    for filename in row["filenames"]:
                        if filename.endswith(".rlib"):
                            folder = Path(filename).parent
                            deps = folder if folder.name == "deps" else folder / "deps"
                            rustc.extend(["--extern", f"{name}={filename}", "-L", f"dependency={deps}"])
            for command in (rustc, [str(binary), "--test-threads=1"]):
                result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=90,
                                        env={**os.environ, "RUST_MIN_STACK": "8388608"})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class ControlEvidence(unittest.TestCase):
    def test_processes_must_survive_the_interaction_within_budget(self):
        from tools.check_cosmic_comp_aarch64 import resources
        status = (b"EL0 UserStatus { pid: 1, state: Waiting, code: 0, thread_peak: 8, "
                  b"thread_denials: 0, heap_pages: 11416, heap_free: 872, heap_peak: 11436, "
                  b"heap_largest_free: 858, image_pages: 7804 }\r\n")
        client = status.replace(b"pid: 1", b"pid: 2").replace(b"Waiting", b"Running")
        self.assertEqual(resources(status + client)["compositor"]["heap_peak"], 11436)
        for bad in (b"", status, client + client, client.replace(b"Running", b"Fault"),
                    client.replace(b"denials: 0", b"denials: 1"),
                    client.replace(b"heap_free: 872", b"heap_free: 0"),
                    client.replace(b"image_pages", b"omitted")):
            with self.subTest(row=bad), self.assertRaises(ValueError):
                resources(status + bad)

    def test_scanout_requires_a_solid_aligned_surface(self):
        from tools.check_cosmic_comp_aarch64 import BLUE, GREEN, HEADER, rectangle
        blank = b"\0" * (1024 * 3)
        row = BLUE * 192 + blank[192 * 3:]
        self.assertEqual(rectangle(HEADER + row * 128 + blank * 640, BLUE), (96, 64))
        self.assertIsNone(rectangle(HEADER + row * 128 + blank * 640, GREEN))
        self.assertIsNone(rectangle(HEADER + row * 127 + blank * 641, BLUE))
        self.assertIsNone(rectangle(HEADER + (b"\0" + row[:-1]) * 768, BLUE))
        with self.assertRaises(ValueError):
            rectangle(HEADER + row * 128, BLUE)

    def test_input_requires_both_press_and_release_in_order(self):
        from tools.check_cosmic_comp_aarch64 import READY, RUNTIME, validate
        # Parser fixture only. The guest test additionally checks real QMP pixels.
        events = [
            RUNTIME, b"posix exec cosmic-comp", b"ELF pid=1 started", b"phase=state_end",
            b"phase=egl_context_end", b"phase=first_render_end", READY + b"38866126000",
            b"posix exec wayland-client-probe", b"ELF pid=2 started",
            b"WAYLAND_CLIENT_BEGIN uid=1000 display=wayland-1 runtime=/run/user/1000",
            b"WAYLAND_ROUNDTRIP_ACK count=54", b"WAYLAND_XDG_CONFIGURE serial=1",
            b"WAYLAND_COMMIT buffer=0", b"WAYLAND_POINTER button=272 state=Pressed",
            b"WAYLAND_POINTER button=272 state=Released", b"WAYLAND_KEYBOARD key=30 state=Pressed",
            b"WAYLAND_COMMIT buffer=1", b"WAYLAND_KEYBOARD key=30 state=Released",
        ]
        validate(b"\n".join(events))
        for i in range(len(events)):
            with self.subTest(missing=events[i]), self.assertRaises(ValueError):
                validate(b"\n".join(events[:i] + events[i+1:]))
        with self.assertRaises(ValueError):
            validate(b"\n".join(events + [b"EL0 pid=1 Exited code=134"]))
        # A partial console write can already include the name of the phase.
        # Echoing the next shell command before the tail arrives corrupts it.
        with self.assertRaises(ValueError):
            validate(b"\n".join(events).replace(READY, READY[:64]))
        events[-1], events[-2] = events[-2], events[-1]
        with self.assertRaises(ValueError):
            validate(b"\n".join(events))
