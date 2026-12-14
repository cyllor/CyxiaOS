"""Exercise the shared desktop socket implementation and cold capture checks."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import chromium_x11_session as trial


def frame(n, text):
    data = struct.pack("<4sBBHQQ", b"CYX1", 1, 0, len(text), 1, n) + text
    return data + struct.pack("<I", zlib.crc32(data))


class SessionTests(unittest.TestCase):
    def test_require_reply_on_authenticated_display_fd(self):
        log = dict(X11=[(258, 2, 0)], XFD=[(258, 22, 772)],
                   XIO=[(66, 22, 12), (207, 22, 8), (207, 22, 252), (66, 22, 220)])
        self.assertEqual(trial.x11_traffic(log)["received_bytes"], 260)
        for changes in (dict(X11=[(258, 1, 2)]), dict(XFD=[(260, 22, 772)]),
                        dict(XFD=[(258, 23, 772)]), dict(XIO=log["XIO"][:2]),
                        dict(XIO=[(66, 22, 12), (207, 25, 32), (66, 22, 32)])):
            with self.subTest(changes=changes):
                self.assertIsNone(trial.x11_traffic(dict(log, **changes)))

    def test_frame_boundaries_and_loss(self):
        marker = b"V5_XFD a=258 b=22 c=772\n"
        raw = frame(1, b"X11_INSPECT ") + frame(2, marker) + frame(3, b"TWM_READY\n")
        self.assertEqual(trial.load_records(raw)[1:], (marker, 3))
        guest = type("Guest", (), {"raw": raw})()
        channel = trial.InspectorChannel(guest)
        self.assertEqual(channel.text, b"X11_INSPECT TWM_READY\n")
        for malformed in (raw[:-1], raw[2:], raw + frame(5, b"lost"), raw + frame(4, b"PANIC")):
            with self.assertRaises(ValueError):
                trial.load_records(malformed)

    def test_browser_class_observed_on_pinned_binary(self):
        cls = "chromium-content_shell"
        self.assertTrue(trial.content_shell_client(dict(instance=cls, **{"class": cls})))
        for wrong in ("x11-interactive", "chromium", "shell"):
            self.assertFalse(trial.content_shell_client(dict(instance=wrong, **{"class": cls})))

    def test_wait_for_empty_twm_requires_a_completed_empty_inspection(self):
        with patch.object(trial, "pump"), patch.object(trial, "windows", side_effect=[None, []]) as read:
            trial.wait_for_empty_desktop(object())
            self.assertEqual(read.call_count, 2)
        with patch.object(trial, "pump"), patch.object(trial, "windows", return_value=[{"id": 3}]):
            with self.assertRaises(RuntimeError):
                trial.wait_for_empty_desktop(object())
        with patch.object(trial, "pump"), self.assertRaises(TimeoutError):
            trial.wait_for_empty_desktop(object(), timeout=0)

    def test_drag_preserves_the_exact_client_and_size(self):
        before = dict(id=4194306, pid=258, x=50, y=50, width=804, height=627,
                      instance="chromium-content_shell", **{"class": "chromium-content_shell"})
        after = dict(before, x=130, y=110)
        self.assertTrue(trial.moved(before, after))
        for key, value in (("id", 4194307), ("pid", 260), ("class", "probe"), ("instance", ""),
                           ("width", 803), ("height", 626), ("x", 129), ("y", 109)):
            with self.subTest(key=key):
                self.assertFalse(trial.moved(before, dict(after, **{key: value})))
        self.assertFalse(trial.moved(before, before))

    def test_guest_socket_operations_and_rejection(self):
        with tempfile.TemporaryDirectory(prefix="cyx-xstream-") as directory:
            source = Path(directory) / "streams.rs"
            path = Path(__file__).with_name("chromium_x11_streams.rs.in")
            source.write_text(path.read_text().replace("__ROOT__", str(ROOT)))
            command = [os.environ.get("CARGO", "cargo"), "build", "--locked", "--offline",
                       "--lib", "-p", "cyxia-posix", "-p", "cyxia-ai-runtime", "-p", "cyxia-ai-fs",
                       "--features", "cyxia-posix/linux-elf,cyxia-posix/browser-x11-session",
                       "--config", 'profile.dev.panic="unwind"', "--message-format=json"]
            built = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=180)
            self.assertEqual(built.returncode, 0, built.stderr)
            binary = source.with_suffix("")
            rustc = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(source),
                     "--cfg", 'feature="v0303-browser-x11-selftest"', "--cfg", 'feature="ported"',
                     "-o", str(binary)]
            for row in map(json.loads, built.stdout.splitlines()):
                name = row.get("target", {}).get("name")
                if (row.get("reason") == "compiler-artifact" and
                        name in {"cyxia_posix", "cyxia_ai_runtime", "cyxia_ai_fs"}):
                    for filename in row["filenames"]:
                        if filename.endswith(".rlib"):
                            parent = Path(filename).parent
                            deps = parent if parent.name == "deps" else parent / "deps"
                            rustc.extend(["--extern", name + "=" + filename, "-L", "dependency=" + str(deps)])
            for cmd in (rustc, [str(binary)]):
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=90,
                                        env=dict(os.environ, RUST_MIN_STACK=str(8 << 20)))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
