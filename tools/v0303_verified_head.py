"""Find existing evidence for a validation PR without replacing any integration checks."""
import json
import os
import re
import subprocess

CASES = ("host", "jit", "jit-tombstone", "runtime-fork", "runtime-fork-vm", "runtime-arena",
         "runtime-thread", "runtime-continuation", "runtime-parallel", "provider", "provider-dynamic")
EVIDENCE = {
    "native-owner-executors.yml": ["native-owner-" + case for case in CASES],
    "chromium-runtime-sdk.yml": ["chromium-target-runtime-sdk"],
}


def find_run(get, repo, workflow, head, base):
    """Only the two workflows that check out the exact PR head qualify."""
    if workflow not in EVIDENCE or not all(re.fullmatch("[a-f0-9]{40}", s) for s in (base, head)):
        return None
    runs = get(f"actions/workflows/{workflow}/runs?event=pull_request&head_sha={head}&per_page=20")
    for run in runs["workflow_runs"]:
        if (run["event"] != "pull_request" or run["head_sha"] != head
                or run["path"] != ".github/workflows/" + workflow
                or run["head_repository"]["full_name"] != repo):
            continue
        if len(run["pull_requests"]) != 1:
            continue
        pr = run["pull_requests"][0]
        if pr["head"]["sha"] != head or pr["base"]["ref"] != "work/v0303-unified-integration":
            continue
        # A newer failed or pending check supersedes older successes.
        if run["status"] != "completed" or run["conclusion"] != "success":
            return None
        prior = pr["base"]["sha"]
        if not re.fullmatch("[a-f0-9]{40}", prior):
            return None
        tree = get("git/commits/" + base)["tree"]["sha"]
        if not re.fullmatch("[a-f0-9]{40}", tree) or tree != get("git/commits/" + prior)["tree"]["sha"]:
            return None
        run_id = int(run["id"])
        artifacts = get(f"actions/runs/{run_id}/artifacts?per_page=100")["artifacts"]
        evidence = {a["name"] for a in artifacts if a["expired"] is False}
        if all(f"{prefix}-{head}-{run['run_attempt']}" in evidence for prefix in EVIDENCE[workflow]):
            return run_id
        return None
    return None


def main():
    env = os.environ
    if (env.get("GITHUB_EVENT_NAME") != "pull_request" or env.get("GITHUB_BASE_REF") != "validation/v0303-pr"
            or env.get("GITHUB_RUN_ATTEMPT") != "1"):
        return
    repo = env["GITHUB_REPOSITORY"]

    def get(path):
        return json.loads(subprocess.check_output(
            ["gh", "api", f"repos/{repo}/{path}"], timeout=15, text=True))

    try:
        run = find_run(get, repo, env["WORKFLOW_FILE"], env["PR_HEAD"], env["PR_BASE"])
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError):
        print("Could not confirm equivalent evidence. Running all checks.")
        return
    if run is not None:
        url = f"{env['GITHUB_SERVER_URL']}/{repo}/actions/runs/{run}"
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            print(f"Using [integration evidence]({url}) for the same head and base tree. "
                  "Re-run all jobs for a fresh validation.", file=summary)
        with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            print("verified=true", file=out)


if __name__ == "__main__":
    main()
