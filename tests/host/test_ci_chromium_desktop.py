import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
import ci_chromium_desktop as desktop


class DesktopAcceptance(unittest.TestCase):
    def test_omnibox_ignores_caret_but_distinguishes_edits(self):
        header = desktop.check.HEADER
        frame = bytearray(header + b'\xff' * (1024 * 768 * 3))

        def glyph(x, columns):
            for offset, count in enumerate(columns):
                for y in range(16):
                    i = len(header) + 3 * ((169 + y) * 1024 + x + offset)
                    frame[i:i+3] = (b'\0' if y < count else b'\xff') * 3

        self.assertIsNone(desktop.omnibox_text(frame))
        glyph(330, [4, 3, 3, 3, 6, 5, 1, 16])
        self.assertEqual(desktop.omnibox_text(frame), 'a')
        glyph(337, [0])
        self.assertEqual(desktop.omnibox_text(frame), 'a')
        glyph(338, [5, 2, 2, 2, 3, 0, 2, 4, 5, 3, 3, 2, 1, 0, 4, 4, 3, 4, 4, 0, 0, 8])
        self.assertEqual(desktop.omnibox_text(frame), 'acyxi')
        glyph(362, [4, 3, 3, 3, 6, 5, 1])
        self.assertEqual(desktop.omnibox_text(frame), 'acyxia')
        glyph(370, [4])
        self.assertIsNone(desktop.omnibox_text(frame))
        with self.assertRaises(ValueError):
            desktop.omnibox_text(frame[:-1])

    def test_hvf_needs_explicit_opt_in_and_matching_timer(self):
        from unittest.mock import patch
        guest = object.__new__(desktop.Desktop)
        guest.hvf = False
        with patch.dict(desktop.os.environ, CYXIA_QEMU_CPU='max'):
            self.assertEqual(guest.cpu_and_accelerator(), ('max', 'tcg'))
        guest.hvf = True
        self.assertEqual(guest.cpu_and_accelerator(), ('host', 'hvf'))
        desktop.check_timer_profile(b'physical kernel', False)
        desktop.check_timer_profile(b'V5_DESKTOP_CNTV', True)
        for blob, hvf in [(b'physical kernel', True), (b'V5_DESKTOP_CNTV', False)]:
            with self.assertRaisesRegex(ValueError, 'timer'):
                desktop.check_timer_profile(blob, hvf)

    def test_initial_timeout_never_uses_a_pre_resize_frame_for_input(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, call
        guest = SimpleNamespace(check_running=Mock(), frame=Mock(return_value=b'old'))
        with self.assertRaisesRegex(TimeoutError, 'initial.ppm'):
            desktop.Desktop.wait_frame(guest, 'initial.ppm', 0, lambda raw: False)
        self.assertEqual(guest.frame.call_args_list, [call('sample.ppm'), call('initial.ppm')])
        guest.frame.side_effect = [b'stable', b'changed']
        with self.assertRaisesRegex(TimeoutError, 'initial.ppm'):
            desktop.Desktop.wait_frame(guest, 'initial.ppm', 0, lambda raw: raw == b'stable')
        guest.frame.side_effect = [b'stable', b'stable']
        self.assertEqual(desktop.Desktop.wait_frame(
            guest, 'initial.ppm', 0, lambda raw: raw == b'stable'), b'stable')

    def test_snapshot_waits_for_split_uart_record_and_rejects_truncation(self):
        import struct
        import zlib
        from types import SimpleNamespace
        from unittest.mock import Mock
        payload = b'V5_WL_BUTTON a=864 b=38 c=1\n'
        body = struct.pack('<4sBBHQQ', b'CYX1', 1, 0, len(payload), 1, 1) + payload
        raw = body + struct.pack('<I', zlib.crc32(body))
        guest = SimpleNamespace(decoder=desktop.check.FrameDecoder(), raw=bytearray(raw[:-3]),
                                check_running=Mock())
        guest.decoder.feed(guest.raw)
        def finish():
            guest.raw.extend(raw[-3:])
            guest.decoder.feed(raw[-3:])
        guest.poll = finish
        with self.assertRaises(TimeoutError):
            desktop.Desktop.capture_events(guest, timeout=0)
        self.assertEqual(bytes(guest.raw), raw[:-3])
        text, events, _, _ = desktop.Desktop.capture_events(guest)
        self.assertEqual(text, payload)
        self.assertEqual(events, [('WL_BUTTON', 864, 38, 1)])
        guest.raw[-1] ^= 1
        with self.assertRaises(ValueError):
            desktop.Desktop.capture_events(guest)

    def test_blank_scanout_never_counts_as_a_page_or_desktop(self):
        white = desktop.check.HEADER + b'\xff' * (1024 * 768 * 3)
        self.assertFalse(desktop.ready(white))
        self.assertEqual(desktop.center_white_fraction(white), 1.0)
        for stage in range(3):
            self.assertFalse(desktop.check.diagnose(white, stage)['passed'])
        with self.assertRaises(ValueError):
            desktop.ready(white[:-1])

    def test_browser_must_be_launched_from_dock(self):
        before = b'CHROMIUM_DOCK_READY\nCHROMIUM_DOCK_ACTIVATE\n'
        after = b'V5_BOOT a=2181038080 b=1912602624 c=3221225472\nV5_WL_CONNECT a=258 b=3 c=0\n'
        self.assertTrue(desktop.launched(before + after))
        self.assertFalse(desktop.launched(after + before))
        self.assertFalse(desktop.launched(before + after + after))
        self.assertFalse(desktop.launched(after))

    def test_menu_needs_actions_items_and_zoom_controls(self):
        header = desktop.check.HEADER
        raw = bytearray(header + b'\xff' * (1024 * 768 * 3))
        def rect(x, y, w, h, color):
            for row in range(y, y + h):
                start = len(header) + 3 * (1024 * row + x)
                raw[start:start + 3 * w] = bytes(color) * w
        self.assertFalse(desktop.menu_visible(raw))
        rect(540, 305, 290, 270, (237, 242, 250))
        rect(550, 330, 80, 12, (4, 30, 73))
        rect(540, 630, 290, 44, (242, 242, 242))
        rect(585, 645, 30, 6, (20, 20, 20))
        self.assertFalse(desktop.menu_visible(raw))
        rect(570, 224, 40, 8, (11, 87, 208))
        self.assertTrue(desktop.menu_visible(raw))
        rect(540, 630, 290, 44, (255, 255, 255))
        self.assertFalse(desktop.menu_visible(raw))
        with self.assertRaises(ValueError):
            desktop.menu_visible(raw[:-1])

    def test_second_dock_click_must_reach_the_running_guest_before_first_paint(self):
        ready = b'CHROMIUM_DOCK_READY\n'
        click = b'CHROMIUM_DOCK_ACTIVATE\n'
        boot = b'V5_BOOT a=2181038080 b=1912602624 c=3221225472\n'
        connect = b'V5_WL_CONNECT a=258 b=3 c=0\n'
        paint = b'V5_WL_COMMIT a=858 b=38 c=47\n'
        launch = ready + click + boot
        for accepted in (launch + click + connect + paint, launch + connect + click + paint):
            self.assertTrue(desktop.launched(accepted, repeat=True))
            self.assertFalse(desktop.launched(accepted))
        for bad in (launch + connect + paint, ready + click * 2 + boot + connect + paint,
                    launch + connect + paint + click, launch + click + boot + connect + paint,
                    launch + click * 2 + connect + paint, launch + click + connect):
            self.assertFalse(desktop.launched(bad, repeat=True))

    def test_report_retains_both_keyboard_and_rendering_failures(self):
        result = dict(desktop=True, network=True, surface={'handle': 1}, dock=True,
                      qmp=True, focused_input=False, paints=[{'passed': False}] * 3)
        self.assertEqual(desktop.missing_checks(result), ['focused_input', *desktop.FRAMES])
        result.update(focused_input=True, paints=[{'passed': True}] * 2)
        self.assertEqual(desktop.missing_checks(result), ['key.ppm'])
        result['paints'].append({'passed': True})
        self.assertEqual(desktop.missing_checks(result), [])
        result['memfd_exhaustions'] = [('MEMFD_ERROR', 258, 129, 12)]
        self.assertEqual(desktop.missing_checks(result), ['memfd_capacity'])

    def test_resize_requires_latest_ack_and_browser_commit(self):
        def event(name, obj, value):
            return f"V5_WL_{name} a=860 b={obj} c={value}\n".encode()

        initial = b'V5_WL_CONNECT a=258 b=3 c=0\nV5_WL_FD a=258 b=27 c=860\n'
        initial += b''.join(event(*row) for row in [
            ('SURFACE', 38, 4), ('XDG', 44, 38), ('TOP', 45, 44),
            ('CONFIG', 44, 17), ('ACK', 44, 17), ('POOL', 41, 1792000),
            ('BUFFER', 47, 41), ('ATTACH', 38, 47), ('COMMIT', 38, 47)])
        self.assertTrue(desktop.configured(initial))
        self.assertFalse(desktop.configured(initial, require_resize=True))
        self.assertFalse(desktop.configured(initial + event('CONFIG', 44, 17) +
                                            event('ACK', 44, 17) + event('COMMIT', 38, 47),
                                            require_resize=True))
        resize = initial + event('CONFIG', 44, 18) + event('CONFIG', 44, 20)
        self.assertFalse(desktop.configured(resize + event('ACK', 44, 18) + event('COMMIT', 38, 47)))
        resize += event('ACK', 44, 20)
        self.assertFalse(desktop.configured(resize + event('COMMIT', 35, 47)))
        self.assertTrue(desktop.configured(resize + event('ATTACH', 38, 47) + event('COMMIT', 38, 47)))
        self.assertTrue(desktop.configured(resize + event('ATTACH', 38, 47) +
                                           event('COMMIT', 38, 47), require_resize=True))

    def test_pointer_is_positioned_without_sending_a_button(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        guest = SimpleNamespace(text=b'')
        def poll(guest, _seconds):
            if move.call_count == 3:
                guest.text = b'V5_WL_PTR_ENTER a=860 b=32 c=38\n'
        with patch.object(desktop, 'move') as move, patch.object(desktop, 'pump', side_effect=poll), \
                patch.object(desktop, 'button') as button:
            desktop.Desktop.focus_page(guest)
            self.assertEqual(move.call_count, 3)
            button.assert_not_called()


class DesktopResourcePressure(unittest.TestCase):
    def test_competing_workers_must_all_advance_and_be_preemptible(self):
        import desktop_resource_pressure as pressure

        first = dict(ai_slices=4, preemptions=6, last_slice_ms=1)
        next_row = dict(ai_slices=5, preemptions=7, last_slice_ms=1)
        a = {1: first, 2: first}
        b = {1: next_row, 2: next_row}
        pressure.check_progress([1, 2], a, b)
        for pids, second in [
            ([1, 1], {1: next_row}),
            ([1, 2], {1: next_row}),
            ([1, 2], {1: next_row, 2: dict(next_row, ai_slices=4)}),
            ([1, 2], {1: next_row, 2: dict(next_row, preemptions=6)}),
            ([1, 2], {1: next_row, 2: dict(next_row, last_slice_ms=8)}),
        ]:
            with self.subTest(pids=pids, second=second), self.assertRaises(RuntimeError):
                pressure.check_progress(pids, a, second)

    def test_snapshot_uses_new_records_and_distinguishes_object_capacity(self):
        import desktop_resource_pressure as pressure

        class Guest:
            text = b'AI_DOMAIN name=process grant_units=0 release_units=0\nAI_SYSTEM_END\n'

            def command(self, _):
                self.text += (b'AI_DOMAIN name=process failed=0 capacity=1 grant_units=320 release_units=0\n'
                              b'OFD_OBJECTS live=120 references=120 retired=0 capacity=1024\n')

            def poll(self):
                self.text += b'AI_SYSTEM_END\n'

        self.assertEqual(pressure.snapshot(Guest()), dict(grant_units=320, release_units=0,
                         live=120, references=120, retired=0, capacity=1024))
