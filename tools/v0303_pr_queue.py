"""Select runner-local validation only for an integration PR with queued sibling checks."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess

BASE = "work/v0303-unified-integration"
VALIDATION = "refs/remotes/origin/validation/v0303-pr"
QUEUE_SECONDS = 60


def waiting(checks, head, number, now):
    for check in checks:
        if (check.get("status") != "queued" or check.get("head_sha") != head
                or check["app"]["slug"] != "github-actions" or not check.get("started_at")):
            continue
        start = datetime.fromisoformat(check["started_at"].replace("Z", "+00:00"))
        if (now - start).total_seconds() < QUEUE_SECONDS:
            continue
        if any(pr["number"] == number and pr["head"]["sha"] == head and pr["base"]["ref"] == BASE
               for pr in check["pull_requests"]):
            return True
    return False


def candidate(repo, head, expected):
    """Build an unreferenced merge object. No branch is created, advanced or pushed."""
    def git(*args):
        return subprocess.check_output(
            ["git", "-C", repo, "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", *args],
            stderr=subprocess.PIPE, text=True, timeout=15).strip()

    validation = git("rev-parse", "--verify", VALIDATION + "^{commit}")
    tree = git("merge-tree", "--write-tree", validation, head)
    if tree != git("rev-parse", expected + "^{tree}"):
        return None
    return git("commit-tree", tree, "-p", validation, "-p", head, "-m", "Temporary PR validation")


def main():
    if os.getenv("GITHUB_EVENT_NAME") != "pull_request" or os.getenv("GITHUB_BASE_REF") != BASE:
        return
    try:
        pr = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())["pull_request"]
        head = pr["head"]["sha"]
        if pr.get("draft") or not re.fullmatch("[0-9a-f]{40}", head):
            return
        path = f"repos/{os.environ['GITHUB_REPOSITORY']}/commits/{head}/check-runs?filter=latest&per_page=100"
        checks = json.loads(subprocess.check_output(["gh", "api", path], timeout=10))["check_runs"]
        if not waiting(checks, head, pr["number"], datetime.now(timezone.utc)):
            print("No waiting integration checks. Keeping the regular order.")
            return
        sha = candidate(".", head, os.environ["GITHUB_SHA"])
    except (OSError, TypeError, KeyError, ValueError, subprocess.SubprocessError):
        print("::warning::Queue or validation ref unavailable. Running the full integration checks.")
        return
    if sha is None:
        print("::warning::Validation tree differs. Running the full integration checks.")
        return
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        print(f"candidate={sha}", file=stream)
    print(f"::notice::PR #{pr['number']} has queued checks. Testing validation/v0303-pr plus {head} first.")


if __name__ == "__main__":
    main()
