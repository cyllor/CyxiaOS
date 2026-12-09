"""Evidence-oracle regressions; no native execution is implied by these tests."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import verify_job_control as verifier


class JobControlTranscript(unittest.TestCase):
    def test_complete_ordered_transcript_is_accepted(self):
        raw = b"unrelated kernel output\r\nJOB_CONTROL_PROBE READ PASS\r\nJOB_CONTROL_PROBE WRITE PASS\r\nJOB_CONTROL_PROBE PASS\r\n"
        self.assertEqual(verifier.parse_stages(raw, "JOB_CONTROL_PROBE", ("READ", "WRITE")),
                         ["JOB_CONTROL_PROBE READ PASS", "JOB_CONTROL_PROBE WRITE PASS", "JOB_CONTROL_PROBE PASS"])

    def test_final_pass_does_not_replace_missing_case_evidence(self):
        with self.assertRaises(ValueError):
            verifier.parse_stages(b"JOB_CONTROL_PROBE PASS\n", "JOB_CONTROL_PROBE", ("READ",))

    def test_duplicate_or_reordered_case_is_rejected(self):
        for raw in (
            b"JOB_CONTROL_PROBE READ PASS\nJOB_CONTROL_PROBE READ PASS\nJOB_CONTROL_PROBE PASS\n",
            b"JOB_CONTROL_PROBE WRITE PASS\nJOB_CONTROL_PROBE READ PASS\nJOB_CONTROL_PROBE PASS\n",
        ):
            with self.assertRaises(ValueError):
                verifier.parse_stages(raw, "JOB_CONTROL_PROBE", ("READ", "WRITE"))

    def test_fail_before_pass_cannot_be_hidden(self):
        raw = b"JOB_CONTROL_PROBE FAIL read errno=5\nJOB_CONTROL_PROBE READ PASS\nJOB_CONTROL_PROBE PASS\n"
        with self.assertRaises(ValueError):
            verifier.parse_stages(raw, "JOB_CONTROL_PROBE", ("READ",))

    def test_uart_prompt_prefix_is_accepted_without_relaxing_other_text(self):
        raw = b"cyxia:/> JOB_CONTROL_PROBE READ PASS\r\nJOB_CONTROL_PROBE PASS\r\n"
        self.assertEqual(len(verifier.parse_stages(raw, "JOB_CONTROL_PROBE", ("READ",))), 2)


class JobControlReclamation(unittest.TestCase):
    def snapshot(self, **changes):
        fields = {key: 0 for key in verifier.OFD_FIELDS}
        fields["capacity"] = 4096
        fields.update(changes)
        return b"OFD_OBJECTS " + b" ".join(
            f"{key}={value}".encode() for key, value in sorted(fields.items())) + b"\r\n"

    def test_complete_empty_snapshot_is_accepted(self):
        self.assertEqual(verifier.parse_ofd_snapshot(self.snapshot())["capacity"], 4096)

    def test_capacity_without_object_counters_is_rejected(self):
        with self.assertRaises(ValueError):
            verifier.parse_ofd_snapshot(b"OFD_OBJECTS capacity=4096\n")

    def test_duplicate_missing_unknown_and_malformed_fields_are_rejected(self):
        valid = self.snapshot()
        for raw in (
            valid + valid,
            valid.replace(b"live=0", b"references=0"),
            valid.replace(b"live=0 ", b""),
            valid.replace(b"live=0", b"unknown=0"),
            valid.replace(b"live=0", b"live=0oops"),
            valid.replace(b"live=0", b"live=-1"),
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                verifier.parse_ofd_snapshot(raw)

    def test_each_unreclaimed_object_counter_is_rejected(self):
        for key in verifier.OFD_FIELDS - {"capacity"}:
            with self.subTest(counter=key), self.assertRaises(ValueError):
                verifier.parse_ofd_snapshot(self.snapshot(**{key: 1}))
        with self.assertRaises(ValueError):
            verifier.parse_ofd_snapshot(self.snapshot(capacity=0))


if __name__ == "__main__":
    unittest.main()
