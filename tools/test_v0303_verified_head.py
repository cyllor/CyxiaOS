"""Reuse a complete, identical integration check only on a validation PR."""
import copy
from unittest import TestCase

from tools import v0303_verified_head as verified


class ReuseTests(TestCase):
    def setUp(self):
        self.sha = "b" * 40
        self.run = {
            "id": 90, "event": "pull_request", "head_sha": self.sha,
            "path": ".github/workflows/chromium-runtime-sdk.yml",
            "head_repository": {"full_name": "cyllor/CyxiaOS"},
            "status": "completed", "conclusion": "success", "run_attempt": 1,
            "pull_requests": [{"head": {"sha": self.sha}, "base": {
                "sha": "a" * 40, "ref": "work/v0303-unified-integration"}}],
        }
        self.artifacts = [{"name": f"chromium-target-runtime-sdk-{self.sha}-1", "expired": False}]
        self.tree = "c" * 40

    def lookup(self, route):
        if "/runs?" in route:
            return {"workflow_runs": [self.run]}
        if route.startswith("git/commits/"):
            return {"tree": {"sha": self.tree if route.endswith("a" * 40) else "c" * 40}}
        if route.startswith("actions/runs/90/artifacts"):
            return {"artifacts": self.artifacts}
        raise AssertionError(route)

    def check(self, workflow="chromium-runtime-sdk.yml"):
        return verified.find_run(self.lookup, "cyllor/CyxiaOS", workflow, self.sha, "d" * 40)

    def test_matching_integration_artifacts(self):
        self.assertEqual(self.check(), 90)
        self.artifacts[0]["expired"] = True
        self.assertIsNone(self.check())
        self.artifacts.clear()
        self.assertIsNone(self.check())

    def test_different_source_or_incomplete_result_runs_fresh(self):
        original = copy.deepcopy(self.run)
        for change in ({"head_sha": "e" * 40}, {"head_repository": {"full_name": "fork/repo"}},
                       {"event": "push"}, {"pull_requests": []}, {"conclusion": "failure"},
                       {"status": "in_progress"}, {"run_attempt": 2}, {"path": "different.yml"}):
            with self.subTest(change=change):
                self.run = {**original, **change}
                self.assertIsNone(self.check())
        self.run = original
        self.run["pull_requests"][0]["base"]["ref"] = "validation/v0303-pr"
        self.assertIsNone(self.check())

    def test_different_base_tree_runs_fresh(self):
        self.tree = "e" * 40
        self.assertIsNone(self.check())

    def test_all_ten_native_cases_and_host_must_have_evidence(self):
        workflow = "native-owner-executors.yml"
        self.run["path"] = ".github/workflows/" + workflow
        self.artifacts = [{"name": f"native-owner-{case}-{self.sha}-1", "expired": False}
                          for case in ("host", "jit", "jit-tombstone", "provider", "provider-dynamic",
                                       "runtime-arena", "runtime-fork", "runtime-fork-vm", "runtime-thread",
                                       "runtime-parallel", "runtime-continuation")]
        self.assertEqual(self.check(workflow), 90)
        self.artifacts.pop()
        self.assertIsNone(self.check(workflow))
