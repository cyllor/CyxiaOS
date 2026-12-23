"""Adversarial checks of guest evidence. No host test grants a runtime pass."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import chromium_wayland_session_check as s
from tools import chromium_wayland_image as w


class WaylandMedia(unittest.TestCase):
    def test_desktop_media_window_preserves_the_verified_chromium_image(self):
        from dataclasses import replace
        pin = w.v5.Binding("ab" * 32, "cd" * 32, "ef" * 32, 4, 2, w.CHROME_BASE, w.END)
        size = w.END - w.CHROME_BASE
        result = dict(root=pin.root, closure=pin.closure, elf=2, assets=2,
                      bytes=size, pages=size // 4096 - 2, data_offset=8192)
        desktop = replace(pin, base=w.DESKTOP_BASE, end=w.DESKTOP_END)
        self.assertEqual(w.rust_pin(pin, result), w.rust_pin(desktop, result))
        with self.assertRaises(ValueError):
            w.rust_pin(replace(pin, end=w.DESKTOP_END), result)
        with self.assertRaises(ValueError):
            w.rust_pin(desktop, dict(result, bytes=size + 1))

    def stage(self, directory, snapshots, skip_write=None):
        out = Path(directory)
        names = ("content_shell", *w.LIBS, "content_shell.pak", "icudtl.dat",
                 "vk_swiftshader_icd.json", "etc/fonts/fonts.conf", "test_fonts/LICENSE",
                 "test_fonts/Arimo-Regular.ttf", "test_fonts/Arimo-Bold.ttf",
                 "test_fonts/Tinos-Regular.ttf", "test_fonts/Cousine-Regular.ttf", *snapshots)
        (out / "content_shell.runtime_deps").write_text("\n".join(names))
        for name in names:
            if name != skip_write:
                (out / name).parent.mkdir(parents=True, exist_ok=True)
                (out / name).write_bytes(name.encode())

        def capture(app, runtime, output, entry, *, extra_libraries, assets):
            for name in assets:
                src = Path(name).relative_to("/app")
                self.assertEqual((app / src).read_bytes(), (out / src.relative_to(w.GUEST)).read_bytes())
            return [s for s in assets if s.endswith(".bin")]

        with patch.object(w.rp, "package", side_effect=capture):
            return w.stage(out, out, out)

    def test_linux_uses_context_even_when_gn_also_lists_the_default_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.stage(tmp, ["snapshot_blob.bin", "v8_context_snapshot.bin"]),
                             ["/app/out/CyxiaOSArm64/v8_context_snapshot.bin"])

    def test_mac_cross_build_keeps_default_even_with_a_stale_context_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "v8_context_snapshot.bin").write_bytes(b"stale")
            self.assertEqual(self.stage(tmp, ["snapshot_blob.bin"]),
                             ["/app/out/CyxiaOSArm64/snapshot_blob.bin"])

    def test_missing_context_cannot_fall_back_to_the_default_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises((ValueError, FileNotFoundError)):
            self.stage(tmp, ["snapshot_blob.bin", "v8_context_snapshot.bin"], "v8_context_snapshot.bin")

    def test_no_snapshot_in_gn_cannot_use_files_left_in_the_build_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "snapshot_blob.bin").write_bytes(b"stale")
            with self.assertRaisesRegex(ValueError, "Missing from GN runtime: snapshot_blob"):
                self.stage(tmp, [])

    def test_empty_snapshot_is_rejected_before_packaging(self):
        for selected in ("snapshot_blob.bin", "v8_context_snapshot.bin"):
            with self.subTest(selected=selected), tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / selected).touch()
                with self.assertRaisesRegex(ValueError, "Invalid file: " + selected):
                    self.stage(tmp, [selected], skip_write=selected)


class SessionProof(unittest.TestCase):
    def test_configure_ack_and_buffer_are_same_surface_same_fd(self):
        valid = [
            ("WL_CONNECT", 258, 3, 0), ("WL_FD", 258, 24, 902),
            ("WL_SURFACE", 902, 41, 8), ("WL_XDG", 902, 42, 41), ("WL_TOP", 902, 45, 42),
            ("WL_CONFIG", 902, 42, 900), ("WL_ACK", 902, 42, 900),
            ("WL_POOL", 902, 13, 307200), ("WL_BUFFER", 902, 14, 13),
            ("WL_ATTACH", 902, 41, 14), ("WL_COMMIT", 902, 41, 14),
        ]
        self.assertEqual(s.find_surface(valid)["toplevel"], 45)
        cursor = ("WL_SURFACE", 902, 901, 8)
        self.assertEqual(s.find_surface(valid[:3]+[cursor]+valid[3:])["surface"], 41)
        self.assertIsNone(s.find_surface(valid + [("WL_TRACE_STOP", 902, 1, 0)]))
        input_rows = [
            ("WL_KEY_ENTER", 902, 3, 41), ("WL_PTR_ENTER", 902, 5, 41),
            ("WL_BUTTON", 902, 41, 1), ("WL_BUTTON", 902, 41, 0),
            ("WL_KEY", 902, 41, 1), ("WL_KEY", 902, 41, 0),
        ]
        surface = s.find_surface(valid)
        self.assertTrue(s.focused_input(valid+input_rows, surface))
        for i in range(len(input_rows)):
            self.assertFalse(s.focused_input(valid+input_rows[:i]+input_rows[i+1:], surface))
        self.assertFalse(s.focused_input(valid+input_rows[:-1]+[("WL_KEY", 902, 40, 0)], surface))
        for i in range(len(valid)):
            self.assertIsNone(s.find_surface(valid[:i] + valid[i+1:]))
            name, a, b, c = valid[i]
            if i > 1:
                self.assertIsNone(s.find_surface(valid[:i] + [(name, a+1, b, c)] + valid[i+1:]))
        self.assertIsNone(s.find_surface(valid[:-1] + [("WL_COMMIT", 902, 41, 19)]))
        self.assertIsNone(s.find_surface(valid[:6] + [("WL_ACK", 902, 42, 1)] + valid[7:]))
        self.assertIsNone(s.find_surface([("X11",258,1,0)] + valid[1:]))
        self.assertIsNone(s.find_surface(valid + [("WL_TOP",902,47,42)]))

    def test_distinct_entered_roots_before_counting_roles(self):
        rows = [("SPAWN", 100, 200, 260)]
        for i,(pid,parent) in enumerate(s.ORDER.items(),1):
            if i >= 3:
                rows.append(("ROLE_COMMIT",parent,pid,i*100))
            rows.extend([("ROLE_PC",pid,i*100,336 << 30),("OWNER",2,9,pid)])
            if pid in (384,448):
                rows.append(("RESOURCE",pid,i*100,10))
        self.assertEqual(len(s.roots(rows)),5)
        # Browser PC and first exec can be observed before generic Zygote startup.
        reordered=rows[1:3]+rows[5:9]+rows[:1]+rows[3:5]+rows[9:]
        self.assertEqual(len(s.roots(reordered)),5)
        self.assertIsNone(s.roots(rows+[("RESOURCE",448,300,11)]))
        self.assertIsNone(s.roots(rows+[("ROLE_PC",512,500,336 << 30)]))
        for i in range(len(rows)):
            self.assertIsNone(s.roots(rows[:i]+rows[i+1:]))
        self.assertIsNone(s.roots([*rows[:-3],("ROLE_COMMIT",258,512,500),*rows[-2:]]))
        self.assertIsNone(s.roots([*rows[:-3],("ROLE_COMMIT",260,512,200),("ROLE_PC",512,200,99),rows[-1]]))

    def test_each_service_delivers_its_own_broker_endpoint(self):
        events = []
        for pid, channel in ((384, 77), (448, 81), (512, 93)):
            events.extend([("BROKER_SEND", pid, channel, 128), ("BROKER_RECV", 258, pid, channel)])
        self.assertEqual(s.ipc(events), {384: 77, 448: 81, 512: 93})
        for i in range(len(events)):
            self.assertIsNone(s.ipc(events[:i]+events[i+1:]))
        self.assertIsNone(s.ipc(events[:-1] + [("BROKER_RECV", 258, 512, 77)]))
        self.assertIsNone(s.ipc(events + events[:2]))

    def test_same_visible_rectangle_across_real_input_transitions(self):
        def frame(phase, dx=0, width=56):
            raw = bytearray(s.HEADER + bytes(1024*768*3))
            for y in range(122, 275):
                at = len(s.HEADER) + (1024*y+130+dx)*3
                raw[at:at+180*3] = s.COLORS[phase]*180
            for y in range(190, 206):
                at = len(s.HEADER) + (1024*y+190+dx)*3
                raw[at:at+width*3] = bytes([255]) * width*3
            return bytes(raw)
        self.assertIsNone(s.viewport(frame(0, width=0), 0))
        self.assertIsNone(s.viewport(frame(0, width=16), 0))
        rect = s.viewport(frame(0), 0)["region"]
        self.assertIsNone(s.viewport(frame(1, width=16), 1, rect))
        self.assertIsNotNone(s.viewport(frame(1),1,rect))
        self.assertIsNotNone(s.viewport(frame(2),2,rect))
        self.assertIsNone(s.viewport(frame(1,300),1,rect))
        self.assertIsNone(s.viewport(frame(1),2,rect))
        self.assertIsNone(s.viewport(s.HEADER + bytes(1024*768*3),0))
        with self.assertRaises(ValueError):
            s.viewport(frame(0)[:-1],0)

    def test_diagnose_reports_the_criterion_that_stopped_the_sample(self):
        def frame(phase=0, text=True, dx=0):
            raw = bytearray(s.HEADER + bytes(1024*768*3))
            for y in range(122, 275):
                at = len(s.HEADER) + (1024*y+130+dx)*3
                raw[at:at+180*3] = s.COLORS[phase]*180
            if text:
                for y in range(190, 206):
                    at = len(s.HEADER) + (1024*y+190+dx)*3
                    raw[at:at+56*3] = bytes([255]) * 56*3
            return bytes(raw)
        # The blue background is perfect but no glyph is near white.
        empty = s.diagnose(frame(0, text=False), 0)
        self.assertFalse(empty["passed"])
        self.assertEqual(empty["failed"], "foreground")
        self.assertEqual((empty["foreground"], empty["columns"], empty["lines"]), (0, 0, 0))
        self.assertGreaterEqual(empty["matches"] * 100, empty["tested"] * 85)
        self.assertIsNone(s.viewport(frame(0, text=False), 0))
        # The white page before the body background paints stops earlier.
        white = s.diagnose(s.HEADER + bytes(1024*768*3), 0)
        self.assertEqual(white["failed"], "background_rows")
        self.assertEqual(white["candidate_rows"], 0)
        # The same blue frame for the orange phase is a coverage failure.
        wrong = s.diagnose(frame(0), 1, s.diagnose(frame(0), 0)["region"])
        self.assertEqual(wrong["failed"], "background_coverage")
        # A passing sample reports the same view object viewport() returns.
        good = s.diagnose(frame(0), 0)
        self.assertTrue(good["passed"])
        self.assertEqual(good["view"], s.viewport(frame(0), 0))

    def test_build_and_image_pins_are_separate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"receipt.json"
            path.write_text(json.dumps(dict(status="GN_GRAPH_VERIFIED_NOT_BUILT", gn_args={},
                                            binary={"path":"out/content_shell"})))
            with self.assertRaises(ValueError):
                w.check_build(path)
        with self.assertRaises(ValueError):
            w.v5.layout(100,0x80000000-w.BASE,0x80000000-w.BASE)
        with self.assertRaises(ValueError):
            w.rust_pin(w.v5.LEGACY,{})
        with self.assertRaises(ValueError):
            s.decode(b"V5_OWNER a=2 b=1 c=258\n")
