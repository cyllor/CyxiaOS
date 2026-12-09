"""Fail-closed transcript checks; synthetic fixtures are not guest evidence."""
import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))


class BashProbeTranscriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = ROOT / "tools/verify_bash_probe_guest.py"
        spec = importlib.util.spec_from_file_location("verify_bash_probe_guest", path)
        cls.verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.verifier)

    def transcript(self, case="fork-wait"):
        return (b"ELF pid=7 started; ABI=Linux-x86_64-subset image\r\n"
                + f"BASH_PROBE case={case} PASS\r\n".encode()
                + b"USER pid=7 Exited code=0 free_pages=64 fault=0x0 far=0x0\r\n")

    def test_accepts_one_exact_case_between_matching_launch_and_exit(self):
        self.assertEqual(self.verifier.validate_transcript(self.transcript(), "fork-wait"), 7)

    def test_rejects_marker_only_wrong_pid_and_nonzero_exit(self):
        raw = self.transcript()
        for invalid in [raw.splitlines(keepends=True)[1],
                        raw.replace(b"USER pid=7", b"USER pid=8"),
                        raw.replace(b"Exited code=0", b"Exited code=1"),
                        raw.replace(b"Exited code=0", b"Fault code=139")]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.verifier.validate_transcript(invalid, "fork-wait")

    def test_rejects_duplicate_wrong_case_failure_and_reordered_records(self):
        raw = self.transcript()
        for invalid in [raw + b"BASH_PROBE case=fork-wait PASS\n",
                        raw.replace(b"case=fork-wait", b"case=exec"),
                        raw + b"BASH_PROBE case=fork-wait FAIL step=late errno=1\n",
                        b"\n".join(reversed(raw.splitlines()))]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.verifier.validate_transcript(invalid, "fork-wait")

    def test_unknown_case_rejected(self):
        with self.assertRaises(ValueError):
            self.verifier.validate_transcript(self.transcript(), "unknown")

    def test_child_reclamation_is_required_even_after_clean_parent_exit(self):
        values = dict(pid=1, state='Exited', code=0, free_pages=64, heap_pages=0,
                      image_pages=0, thread_count=0, heap_free=4096, heap_allocations=0,
                      heap_largest_free=4096, image_free=4096, esr=0, far=0)
        capacity = dict(free_pages=64, heap_pages=4096, exec_pages=4096)
        def row(fields):
            return ('EL0 UserStatus { ' + ', '.join(f'{k}: {v}' for k, v in fields.items())
                    + ' }\r\n').encode()
        parent = row(values)
        child = dict(values, pid=2, code=37)
        self.assertEqual(len(self.verifier.require_processes_reclaimed(
            parent + row(child), 1, capacity)), 2)
        for change in (dict(state='Waiting'), dict(heap_pages=1), dict(image_pages=1),
                       dict(thread_count=1), dict(heap_free=4095), dict(esr=1), dict(far=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.verifier.require_processes_reclaimed(parent + row(dict(child, **change)),
                                                          1, capacity)


if __name__ == "__main__":
    unittest.main()
