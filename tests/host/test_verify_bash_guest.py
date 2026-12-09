"""Guest-evidence protocol tests only; no host run is labeled native."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from tools import verify_bash as suite
from tools import verify_bash_guest as guest


def frame(case, stdout=None, stderr=None, code=None):
    stdout = case.stdout.encode() if stdout is None else stdout
    stderr = case.stderr.encode() if stderr is None else stderr
    code = case.returncode if code is None else code
    return (f'BASH_CASE stdout {case.id} {stdout.hex()}\r\n'
            f'BASH_CASE stderr {case.id} {stderr.hex()}\r\n'
            f'BASH_CASE result {case.id} {code}\r\n').encode()


class GuestEvidenceTests(unittest.TestCase):
    def test_shared_owner_must_be_available_and_fully_reclaimed(self):
        row = (b'SHARED_OBJECTS available=true objects=0 pages=0 mappings=0 description_refs=0 '
               b'mapping_refs=0 free_pages=4096 grant_reserved=0 grant_used=0 metadata_capacity=16 '
               b'page_capacity=4096 MECHANISM\r\n')
        self.assertEqual(guest.require_shared_reclaimed(row)['free_pages'], 4096)
        bad = [b'', row + row, row.replace(b'available=true', b'available=false'),
               row.replace(b'free_pages=4096', b'free_pages=4095'),
               row.replace(b'metadata_capacity=16 ', b'')]
        for field in (b'objects', b'pages', b'mappings', b'description_refs', b'mapping_refs',
                      b'grant_reserved', b'grant_used'):
            bad.append(row.replace(b' ' + field + b'=0', b' ' + field + b'=1'))
        for raw in bad:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                guest.require_shared_reclaimed(raw)

    def test_exact_bytes_and_nonzero_exit_are_not_normalized_away(self):
        case = next(c for c in suite.CASES if c.id == 'exit_status')
        self.assertEqual(guest.parse_case(frame(case), case)['status'], 'PASS')
        self.assertEqual(guest.parse_case(b'cyxia:/> ' + frame(case), case)['status'], 'PASS')
        self.assertEqual(guest.parse_case(frame(case, code=0), case)['status'], 'FAIL')
        self.assertEqual(guest.parse_case(frame(case, stdout=case.stdout.rstrip().encode()), case)['status'], 'FAIL')
        self.assertEqual(guest.parse_case(frame(case, stderr=b'error\n'), case)['status'], 'FAIL')

    def test_incomplete_mixed_duplicate_and_malformed_captures_fail_closed(self):
        case = suite.CASES[0]
        valid = frame(case)
        bad = [b'', valid.splitlines()[0], valid + valid,
               valid.replace(b'language', b'arguments', 1),
               valid.replace(b'stdout language ', b'stdout language f', 1),
               valid.replace(b'result language 0', b'result language 256')]
        for raw in bad:
            with self.subTest(raw=raw[:80]), self.assertRaises(ValueError):
                guest.parse_case(raw, case)

    def test_every_original_case_remains_in_guest_allowlist(self):
        self.assertEqual(len(suite.CASES), 20)
        script = guest.wrapper()
        self.assertIn('|'.join(c.id for c in suite.CASES).encode(), script)
        self.assertIn(b'"$CYX_BASH" --noprofile --norc', script)

    def test_capture_wrapper_preserves_trailing_newlines_on_real_host_bash(self):
        # Run the exact capture function and control flow on the host. Replace
        # only the guest script location with this test's isolated fixture.
        case = next(c for c in suite.CASES if c.id == 'exit_status')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'glob').mkdir()
            (root / '.case').write_text(case.id)
            script = root / (case.id + '.sh')
            script.write_bytes(case.script)
            source = guest.wrapper(str(root)).replace(b'/tests/bash/cases/', (str(root) + '/').encode())
            result = subprocess.run(['/usr/bin/bash', '--noprofile', '--norc'], input=source,
                                    env={'CYX_BASH': '/usr/bin/bash', 'PATH': '', 'LC_ALL': 'C'},
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(guest.parse_case(result.stdout, case)['status'], 'PASS')


if __name__ == '__main__':
    unittest.main()
