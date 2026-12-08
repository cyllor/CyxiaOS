import unittest

from tools import verify_openssh_guest as verifier


def transcript(case="fork-exec", status="PASS", errno=0, code=0, pid=12):
    return (
        f"ELF pid={pid} started; image_pages=10\r\n"
        f"OPENSSH_PROBE case={case} status={status} errno={errno}\r\n"
        f"USER pid={pid} Exited code={code} heap_pages=0\r\n"
    ).encode()


class ProbeTranscriptTests(unittest.TestCase):
    def test_pass_requires_matching_launch_and_exit(self):
        row = verifier.parse_probe(transcript(), "fork-exec")
        self.assertEqual((row["pid"], row["status"], row["errno"]), (12, "PASS", 0))

    def test_blocked_is_never_pass(self):
        row = verifier.parse_probe(transcript("credentials", "BLOCKED", 1, 77), "credentials")
        self.assertEqual(row["status"], "BLOCKED")
        self.assertEqual(row["exit_code"], 77)

    def test_diagnostic_detail_does_not_hide_real_blocked_result(self):
        raw = transcript("credentials", "BLOCKED", 1, 77).replace(
            b"OPENSSH_PROBE case=", b"OPENSSH_PROBE_DETAIL stage=setgroups\r\nOPENSSH_PROBE case=")
        self.assertEqual(verifier.parse_probe(raw, "credentials")["status"], "BLOCKED")
        with self.assertRaises(ValueError):
            verifier.parse_probe(raw + b"OPENSSH_PROBE malformed\r\n", "credentials")

    def test_fail_requires_real_nonzero_exit(self):
        self.assertEqual(verifier.parse_probe(transcript("random", "FAIL", 38, 1), "random")["status"], "FAIL")
        with self.assertRaises(ValueError):
            verifier.parse_probe(transcript("random", "FAIL", 38, 0), "random")

    def test_marker_alone_or_wrong_pid_is_rejected(self):
        raw = transcript()
        for changed in (raw.split(b"USER")[0], raw.replace(b"USER pid=12", b"USER pid=13"), raw.split(b"\r\n", 1)[1]):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                verifier.parse_probe(changed, "fork-exec")

    def test_late_failure_and_duplicate_receipts_are_rejected(self):
        raw = transcript()
        for extra in (b"OPENSSH_PROBE case=fork-exec status=FAIL errno=5\r\n", raw, b"USER pid=12 Fault code=1\r\n"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                verifier.parse_probe(raw + extra, "fork-exec")

    def test_wrong_case_errno_and_execution_order_are_rejected(self):
        for raw in (transcript("random"), transcript(errno=5), b"\r\n".join(reversed(transcript().split(b"\r\n")))):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                verifier.parse_probe(raw, "fork-exec")

    def test_fixed_denominator_cannot_shrink(self):
        rows = [{"case": "fork-exec", "status": "PASS"}]
        summary = verifier.summarize(rows)
        self.assertEqual(summary["status"], "PARTIAL")
        self.assertEqual(summary["total"], 8)
        self.assertEqual(summary["counts"]["NOT_RUN"], 7)
        with self.assertRaises(ValueError):
            verifier.summarize(rows + rows)

    def test_all_pass_and_failure_are_distinct(self):
        rows = [{"case": case, "status": "PASS"} for case in verifier.PROBE_CASES]
        self.assertEqual(verifier.summarize(rows)["status"], "PASS")
        rows[-1]["status"] = "FAIL"
        self.assertEqual(verifier.summarize(rows)["status"], "FAIL")
        rows[-1]["status"] = "BLOCKED"
        self.assertEqual(verifier.summarize(rows)["status"], "BLOCKED")


if __name__ == "__main__":
    unittest.main()
