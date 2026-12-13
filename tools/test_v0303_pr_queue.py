"""Exercise queue routing without contacting GitHub or updating real branch refs."""
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools import v0303_pr_queue as queue


class QueueRouting(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 13, 2, 40, tzinfo=timezone.utc)
        self.head = "a" * 40
        self.check = dict(status="queued", started_at="2026-12-13T02:39:00Z",
                          head_sha=self.head, app={"slug": "github-actions"},
                          pull_requests=[dict(number=342, head={"sha": self.head},
                                              base={"ref": "work/v0303-unified-integration"})])

    def test_only_current_pr_with_a_real_backlog(self):
        self.assertTrue(queue.waiting([self.check], self.head, 342, self.now))
        for change in ({"status": "completed"}, {"status": "in_progress"}, {"status": "waiting"},
                       {"head_sha": "b" * 40}, {"pull_requests": []}, {"started_at": None},
                       {"started_at": "2026-12-13T02:39:58Z"}, {"app": {"slug": "other"}}):
            self.assertFalse(queue.waiting([{**self.check, **change}], self.head, 342, self.now))
        self.assertFalse(queue.waiting([self.check], self.head, 340, self.now))
        self.check["pull_requests"][0]["base"]["ref"] = "validation/v0303-pr"
        self.assertFalse(queue.waiting([self.check], self.head, 342, self.now))

    def test_isolated_merge_uses_exact_files_and_changes_no_branch(self):
        with tempfile.TemporaryDirectory() as root:
            def git(*args):
                return subprocess.check_output(["git", "-C", root, "-c", "user.name=Test",
                    "-c", "user.email=test@example.invalid", "-c", "commit.gpgSign=false",
                    *args], text=True).strip()

            git("init", "-q")
            git("commit", "--allow-empty", "-qm", "base")
            base = git("rev-parse", "HEAD")
            git("update-ref", queue.VALIDATION, base)
            Path(root, "file").write_text("pr")
            git("add", ".")
            git("commit", "-qm", "pr")
            head = git("rev-parse", "HEAD")
            self.assertIsNone(queue.candidate(root, head, base))
            result = queue.candidate(root, head, head)
            self.assertEqual(git("show", "-s", "--format=%P", result), base + " " + head)
            self.assertEqual(git("rev-parse", result + "^{tree}"), git("rev-parse", "HEAD^{tree}"))
            self.assertEqual(git("rev-parse", queue.VALIDATION), base)
            self.assertEqual(git("rev-parse", "HEAD"), head)
            self.assertEqual(git("status", "--porcelain"), "")
