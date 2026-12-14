"""Select optional app-net coverage from the checked-out merge result."""

import os
from pathlib import Path
import re
import subprocess


def needs_app_net(paths):
    # Skip only inputs known not to affect the guest, kernel, QEMU or oracle.
    def unrelated(path):
        return (path == "README.md"
                or (path.startswith("docs/") and path.endswith(".md"))
                or (path.startswith(("tools/chromium_", "tests/host/test_chromium_"))
                    and path.endswith(".py"))
                or path in (".github/workflows/chromium-runtime-sdk.yml",
                            ".github/workflows/chromium-port-foundation.yml",
                            ".github/workflows/v0303-preparation.yml"))
    return not paths or not all(map(unrelated, paths))


def run_app_net(repo, base, tip):
    if not all(re.fullmatch("[a-f0-9]{40}", rev or "") for rev in (base, tip)):
        return True

    def git(*args):
        return subprocess.check_output(["git", "-C", repo, *args], stderr=subprocess.PIPE)

    try:
        # A shallow, stale or rewritten base must never suppress a test.
        if git("rev-parse", tip + "^1").strip() != base.encode():
            return True
        diff = git("diff", "--name-only", "--no-renames", "-z", base, tip, "--")
    except (OSError, subprocess.CalledProcessError):
        return True
    return needs_app_net([os.fsdecode(p) for p in diff.split(b"\0") if p])


if __name__ == "__main__":
    run = run_app_net(Path.cwd(), os.getenv("BASE_SHA"), os.getenv("GITHUB_SHA"))
    print("app-net checks required" if run else "app-net unaffected by documentation or Chromium-only changes")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(f"required={str(run).lower()}", file=output)
