"""Host-only protocol fixtures for the checker. No guest browser verdict."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import chromium_x11_session_check as check
from desktop_session import windows
from run_qemu import Qmp


def client(phase, **changes):
    return {'id': 10, 'x': 100, 'y': 60, 'width': 640, 'height': 480,
            'class': 'Content_shell', 'instance': 'content_shell',
            'title': check.PHASES[phase][0] + ' - Content Shell', **changes}


def frame(phase):
    rgb = check.PHASES[phase][1]
    row = bytes(100 * 3) + rgb * 640 + bytes((1024 - 740) * 3)
    return b'P6\n1024 768\n255\n' + bytes(60 * 3072) + row * 480 + bytes(228 * 3072)


class SyntheticGuest:
    """Supply canned UART and PPM observations to the real host QMP client."""
    def __init__(self, observations, images=(), marker='TWM_READY'):
        self.observations = iter(observations)
        self.images = iter(images)
        self.marker = marker
        self.text = bytearray()
        self.wire = Mock()
        self.wire.sendall.side_effect = self.reply
        self.qmp = Qmp(self.wire)

    def command(self, command):
        if command != 'posix exec x11-inspect':
            raise AssertionError(command)
        clients = next(self.observations)
        lines = ['X11_INSPECT START pid=7', 'X11_INSPECT ' + self.marker]
        lines.extend('X11_INSPECT WINDOW ' + json.dumps(c) for c in clients)
        lines += [f'X11_INSPECT PASS windows={len(clients)}', 'EL0 pid=7 Exited code=0']
        self.text.extend(('\n'.join(lines) + '\n').encode())

    def poll(self):
        pass

    def reply(self, data):
        request = json.loads(data)
        if request['execute'] == 'screendump':
            ppm = next(self.images)
            if ppm is not None:
                Path(request['arguments']['filename']).write_bytes(ppm)
        self.wire.recv.return_value = (json.dumps({'id': request['id'], 'return': {}}) + '\n').encode()


class SessionChecks(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='cyxia-x11-session-')
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name) / 'check'
        # Leave the real QMP and UART expiry clocks alone. Each phase gets
        # exactly one inspection with timeout=2 unless the test asks for more.
        clock = Mock()
        clock.monotonic.side_effect = range(100)
        for hook in (patch.object(check, 'time', clock), patch.object(check, 'pump'),
                     patch('verify_x11.pump')):
            hook.start()
            self.addCleanup(hook.stop)

    def test_single_argument_is_identical_to_signed_trial_page(self):
        # The signed production source is hash-bound. Keep the opt-in selftest
        # copy byte-identical without editing that source or updating its pin.
        source = (ROOT / 'kernel/src/arch/aarch64/production/signed_business/'
                  'task_services/dynamic_image.rs').read_text()
        literal = source.split('const X11_PAGE: &[u8] = concat!(', 1)[1].split(')\n.as_bytes();', 1)[0]
        signed = ''.join(json.loads(line.strip().rstrip(',')) for line in literal.splitlines() if line.strip())
        self.assertEqual(check.PAGE_URL, signed)
        self.assertTrue(signed.startswith('data:text/html,<!doctype html>'))
        self.assertTrue(signed.endswith('</script>'))
        self.assertNotRegex(signed, r'[\x00\r\n]|https?:|src=')
        self.assertIn('e.isTrusted&&e.button===0', signed)
        self.assertIn("clicked&&e.isTrusted&&e.code==='KeyA'", signed)
        for title, rgb in check.PHASES:
            self.assertIn(title, signed)
            self.assertIn('rgb(' + ','.join(map(str, rgb)) + ')', signed)

    def test_twm_inspection_requires_opt_in(self):
        self.assertEqual(windows(SyntheticGuest([[]], marker='WM_READY')), [])
        self.assertEqual(windows(SyntheticGuest([[]]), wm='twm'), [])
        for wm, marker in [('openbox', 'TWM_READY'), ('twm', 'WM_READY'),
                           ('openbox', 'WM_READY\nX11_INSPECT TWM_READY')]:
            with self.subTest(wm=wm, marker=marker), self.assertRaisesRegex(RuntimeError, 'Expected'):
                windows(SyntheticGuest([[]], marker=marker), wm=wm)

    def test_qmp_sequence_and_all_three_observations(self):
        images = [frame(i) for i in range(3)]
        guest = SyntheticGuest([[client(i)] for i in range(3)], images)
        result = check.check_session(guest, self.out, timeout=2)
        self.assertEqual(result, json.loads((self.out / 'interaction.json').read_text()))
        self.assertFalse(result['executable_identity_verified'])
        self.assertFalse(result['production_acceptance'])
        frames = result['frames']
        self.assertEqual(len(frames), 3)
        for index, row in enumerate(frames):
            self.assertEqual(row['window'], client(index))
            self.assertEqual(row['framebuffer_sha256'], sha256(images[index]).hexdigest())
            self.assertEqual((self.out / row['file']).read_bytes(), images[index])
        events = [entry['message']['arguments']['events'] for f in frames for entry in f.get('input', [])
                  if entry['direction'] == 'send']
        self.assertEqual([[e['data']['value'] for e in group] for group in events[:2]],
                         [[-10000, -10000], [420, 380]])
        self.assertEqual([group[0]['data'] for group in events[2:4]],
                         [{'button': 'left', 'down': value} for value in (True, False)])
        self.assertEqual([group[0]['data'] for group in events[4:]],
                         [{'key': {'type': 'qcode', 'data': 'a'}, 'down': value} for value in (True, False)])
        with self.assertRaises(FileExistsError):
            check.check_session(guest, self.out)

    def failure(self, guest, error, message, timeout=2):
        with self.assertRaisesRegex(error, message):
            check.check_session(guest, self.out, timeout=timeout)
        self.assertFalse((self.out / 'interaction.json').exists())
        self.assertEqual(json.loads((self.out / 'failure.json').read_text())['status'], 'FAIL')

    def test_probe_or_title_alone_cannot_trigger_input(self):
        guest = SyntheticGuest([[client(0, **{'class': 'X11_PROBE'})]])
        self.failure(guest, TimeoutError, 'Cyxia input ready')
        self.assertEqual(guest.qmp.seq, 0)

    def test_wrong_pixels_do_not_send_key(self):
        guest = SyntheticGuest([[client(0)], [client(1)]], [frame(0), frame(0)])
        self.failure(guest, TimeoutError, 'Cyxia pointer accepted')
        self.assertEqual(guest.qmp.seq, 6)  # two dumps and four pointer messages

    def test_truncated_frame_stops_before_click(self):
        guest = SyntheticGuest([[client(0)]], [frame(0)[:-1]])
        self.failure(guest, ValueError, 'framebuffer')
        self.assertEqual(guest.qmp.seq, 1)

    def test_missing_new_screendump_cannot_reuse_previous_capture(self):
        guest = SyntheticGuest([[client(0)], [client(0)]], [frame(1), None])
        self.failure(guest, FileNotFoundError, 'frame-0.ppm', timeout=3)

    def test_different_window_cannot_finish_click(self):
        guest = SyntheticGuest([[client(0)], [client(1, id=99)]], [frame(0)])
        self.failure(guest, ValueError, 'replaced')

    def test_changed_instance_cannot_finish_keyboard(self):
        guest = SyntheticGuest([[client(0)], [client(1)], [client(2, instance='probe')]],
                               [frame(0), frame(1)])
        self.failure(guest, ValueError, 'identity changed')

    def test_input_must_have_actual_qmp_receipts(self):
        guest = SyntheticGuest([[client(0)], [client(1)]], [frame(0), frame(1)])
        with patch.object(check, 'key'):
            self.failure(guest, RuntimeError, 'Incomplete QMP input')


if __name__ == '__main__':
    unittest.main()
