#!/usr/bin/env python3
"""Run a fixed Bash behavior suite on an explicitly selected host executable.

This tool produces HOST_REFERENCE evidence only.  Exported cases are NOT_RUN
inputs for a future guest launcher; neither mode certifies native CyxiaOS support.
The cases need Bash builtins and the same explicitly selected Bash executable,
not host coreutils.  Every case runs independently with a clean environment.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import tempfile
import time
from typing import Sequence


TIMEOUT_SECONDS = 10
SCHEMA = "cyxia-bash-behavior-v1"


@dataclass(frozen=True)
class Case:
    id: str
    purpose: str
    body: str
    stdout: str
    returncode: int = 0
    stderr: str = ""

    @property
    def script(self) -> bytes:
        return ("# Bash behavior case: " + self.id + "\n" + self.body.strip() + "\n").encode("utf-8")


CASES = (
    Case("language", "arrays, associative arrays, [[ ]], expansion, arithmetic, functions", r'''
items=(zero "two words" "")
declare -A lookup=([alpha]="map value" [beta]=2)
[[ ${#items[@]} == 3 && ${items[1]} == "two words" && ${items[2]} == "" ]] || exit 71
[[ ${lookup[alpha]} == "map value" && sample == s* && 42 =~ ^[0-9]+$ ]] || exit 72
word=prefix-value
unset missing
sum=0
for n in 1 2 3; do ((sum += n)); done
decorate() { printf '<%s>' "$1"; }
printf '%s|%s|%s|%s|%s\n' "${word#prefix-}" "${missing:-fallback}" "${lookup[alpha]}" "$sum" "$(decorate "${items[1]}")"
''', "value|fallback|map value|6|<two words>\n"),
    Case("arguments", "quoted positional parameters, empty arguments, shift and functions", r'''
set -- alpha "two words" ""
[[ $# == 3 && $2 == "two words" && $3 == "" ]] || exit 71
emit() { printf '[%s]' "$@"; }
emit "$@"
shift
printf '\nremaining=%s first=%s\n' "$#" "$1"
''', "[alpha][two words][]\nremaining=2 first=two words\n"),
    Case("exit_status", "nonzero top-level exit is preserved", r'''
printf 'before-exit\n'
exit 23
''', "before-exit\n", returncode=23),
    Case("external_bash", "external process execution using the selected Bash", r'''
"$CYX_BASH" --noprofile --norc -c 'printf "external:%s\n" "$1"; exit 7' child "two words"
result=$?
[[ $result == 7 ]] || exit 71
printf 'child-status=%s\n' "$result"
''', "external:two words\nchild-status=7\n"),
    Case("environment", "exported environment and exclusion of startup/environment injection", r'''
[[ -z ${BASH_ENV+x} && -z ${ENV+x} && -z ${LD_PRELOAD+x} && -z ${LD_LIBRARY_PATH+x} ]] || exit 71
[[ $- != *e* && $- != *u* ]] || exit 72
shopt -q failglob && exit 73
[[ $(type -t printf) == builtin ]] || exit 74
export CYX_ACCEPT_TOKEN='value with spaces'
"$CYX_BASH" --noprofile --norc -c '[[ $CYX_ACCEPT_TOKEN == "value with spaces" && -z ${BASH_ENV+x} && -z ${ENV+x} ]] || exit 75; printf "environment:%s\n" "$CYX_ACCEPT_TOKEN"' || exit 76
''', "environment:value with spaces\n"),
    Case("subshell", "subshell variable and working-directory changes stay isolated", r'''
value=parent
original=$PWD
( value=child; cd subdir || exit 71; printf '%s:%s\n' "$value" "${PWD##*/}" ) || exit 72
[[ $value == parent && $PWD == "$original" ]] || exit 73
printf '%s:unchanged\n' "$value"
''', "child:subdir\nparent:unchanged\n"),
    Case("command_substitution", "command substitution captures output and strips trailing newlines", r'''
value=parent
captured=$(value=child; printf '%s\n\n' "$value")
[[ $captured == child && $value == parent ]] || exit 71
readback=$(printf '%s\n%s\n' first second)
[[ $readback == $'first\nsecond' ]] || exit 72
printf 'capture=%s lines=%s\n' "$captured" "${readback//$'\n'/,}"
''', "capture=child lines=first,second\n"),
    Case("pipeline", "three-stage pipeline and complete PIPESTATUS under pipefail", r'''
set -o pipefail
printf 'item\n' | "$CYX_BASH" --noprofile --norc -c 'while IFS= read -r line; do printf "middle:%s\n" "$line"; done; exit 7' | "$CYX_BASH" --noprofile --norc -c 'while IFS= read -r line; do printf "last:%s\n" "$line"; done'
observed=("$?" "${PIPESTATUS[@]}")
[[ ${observed[*]} == '7 0 7 0' ]] || exit 71
printf 'pipeline=%s stages=%s,%s,%s\n' "${observed[@]}"
''', "last:middle:item\npipeline=7 stages=0,7,0\n"),
    Case("pipefail", "pipefail changes pipeline status without losing individual statuses", r'''
set +o pipefail
"$CYX_BASH" --noprofile --norc -c 'exit 6' | "$CYX_BASH" --noprofile --norc -c 'exit 0'
off=("$?" "${PIPESTATUS[@]}")
set -o pipefail
"$CYX_BASH" --noprofile --norc -c 'exit 6' | "$CYX_BASH" --noprofile --norc -c 'exit 0'
on=("$?" "${PIPESTATUS[@]}")
[[ ${off[*]} == '0 6 0' && ${on[*]} == '6 6 0' ]] || exit 71
printf 'off=%s on=%s\n' "${off[0]}" "${on[0]}"
''', "off=0 on=6\n"),
    Case("redirection_order", "left-to-right descriptor duplication and stderr routing", r'''
{ printf 'OUT\n'; printf 'ERR\n' >&2; } > combined 2>&1
[[ $(< combined) == $'OUT\nERR' ]] || exit 71
{ printf 'OUT\n'; printf 'ERR\n' >&2; } 2>&1 > separate
[[ $(< separate) == OUT ]] || exit 72
exec 3> descriptor
printf 'FD3\n' >&3
exec 3>&-
[[ $(< descriptor) == FD3 ]] || exit 73
printf 'combined=OUT,ERR separate=OUT fd=FD3\n'
''', "ERR\ncombined=OUT,ERR separate=OUT fd=FD3\n"),
    Case("append_truncate", "file create, truncation, append and empty truncation", r'''
printf 'obsolete contents\n' > data
printf 'new' > data
printf ':appended\n' >> data
[[ $(< data) == new:appended ]] || exit 71
printf 'data=%s\n' "$(< data)"
: > data
[[ -f data && ! -s data ]] || exit 72
printf 'empty=yes\n'
''', "data=new:appended\nempty=yes\n"),
    Case("heredoc", "literal and expanded here-documents plus a here-string", r'''
value=expanded
IFS= read -r literal <<'LITERAL'
$value literal
LITERAL
[[ $literal == '$value literal' ]] || exit 71
printf 'literal=%s\n' "$literal"
while IFS= read -r line; do printf 'document=%s\n' "$line"; done <<EXPANDED
$value
second line
EXPANDED
IFS= read -r line <<< 'here string'
[[ $line == 'here string' ]] || exit 72
printf 'string=%s\n' "$line"
''', "literal=$value literal\ndocument=expanded\ndocument=second line\nstring=here string\n"),
    Case("glob_cwd", "directory changes, pathname expansion, glob ordering and nullglob", r'''
origin=$PWD
cd glob || exit 71
set -- *.txt
[[ $# == 2 && $1 == a.txt && $2 == b.txt ]] || exit 72
printf 'glob=%s,%s cwd=%s\n' "$1" "$2" "${PWD##*/}"
shopt -s nullglob
absent=(*.absent)
[[ ${#absent[@]} == 0 ]] || exit 73
cd .. || exit 74
[[ $PWD == "$origin" ]] || exit 75
printf 'cwd-restored=yes\n'
''', "glob=a.txt,b.txt cwd=glob\ncwd-restored=yes\n"),
    Case("trap_wait", "signal traps, asynchronous child exit, wait status and EXIT trap", r'''
trap 'printf "parent:USR1\n"' USR1
kill -USR1 "$$" || exit 71
seen=0
trap 'seen=1' CHLD
"$CYX_BASH" --noprofile --norc -c 'trap '\''printf "child:EXIT\n"'\'' EXIT; exit 7' > child.log &
child=$!
wait "$child"
status=$?
[[ $status == 7 && $seen == 1 && $(< child.log) == child:EXIT ]] || exit 72
printf 'wait=%s %s\n' "$status" "$(< child.log)"
trap 'printf "parent:EXIT\n"' EXIT
printf 'parent:done\n'
''', "parent:USR1\nwait=7 child:EXIT\nparent:done\nparent:EXIT\n"),
    Case("command_failure", "command-not-found status and shell continuation", r'''
command cyxia_bash_missing_command_8d962 > missing.stdout 2> missing.stderr
status=$?
[[ $status == 127 && -s missing.stderr && ! -s missing.stdout ]] || exit 71
false
false_status=$?
[[ $false_status == 1 ]] || exit 72
printf 'missing=%s false=%s continued=yes\n' "$status" "$false_status"
''', "missing=127 false=1 continued=yes\n"),
    Case("wait_next", "wait -n selects one child and preserves the other's wait status", r'''
"$CYX_BASH" --noprofile --norc -c 'for ((i=0; i<5000; i++)); do :; done; exit 17' &
first=$!
"$CYX_BASH" --noprofile --norc -c 'for ((i=0; i<10000; i++)); do :; done; exit 19' &
second=$!
wait -n -p completed
status=$?
if [[ $completed == "$first" ]]; then
    [[ $status == 17 ]] || exit 71
    wait "$second"
    [[ $? == 19 ]] || exit 72
elif [[ $completed == "$second" ]]; then
    [[ $status == 19 ]] || exit 73
    wait "$first"
    [[ $? == 17 ]] || exit 74
else
    exit 75
fi
printf 'wait-next=one child statuses=17,19\n'
''', "wait-next=one child statuses=17,19\n"),
    Case("process_substitution", "input/output process substitution, descriptor closure and child wait", r'''
exec {input}< <("$CYX_BASH" --noprofile --norc -c 'printf "alpha\nbeta\n"')
producer=$!
IFS= read -r first <&"$input" || exit 71
IFS= read -r second <&"$input" || exit 72
IFS= read -r extra <&"$input"
[[ $? == 1 && $first == alpha && $second == beta && -z $extra ]] || exit 73
exec {input}<&-
wait "$producer" || exit 74
exec {output}> >("$CYX_BASH" --noprofile --norc -c 'while IFS= read -r line; do printf "sink:%s\n" "$line"; done' > sink)
consumer=$!
printf 'gamma\n' >&"$output" || exit 75
exec {output}>&-
wait "$consumer" || exit 76
[[ $(< sink) == sink:gamma ]] || exit 77
printf 'input=alpha,beta output=sink:gamma\n'
''', "input=alpha,beta output=sink:gamma\n"),
    Case("coprocess", "coproc bidirectional I/O, EOF and nonzero child status", r'''
coproc CYX_WORKER { "$CYX_BASH" --noprofile --norc -c 'while IFS= read -r line; do printf "reply:%s\n" "$line"; done; exit 7'; }
worker=$CYX_WORKER_PID
input=${CYX_WORKER[0]}
output=${CYX_WORKER[1]}
printf 'request\n' >&"$output" || exit 71
IFS= read -r reply <&"$input" || exit 72
[[ $reply == reply:request ]] || exit 73
exec {output}>&-
exec {input}<&-
wait "$worker"
[[ $? == 7 ]] || exit 74
printf 'coproc=reply:request status=7\n'
''', "coproc=reply:request status=7\n"),
    Case("large_pipeline", "256 KiB through three concurrent pipeline stages, validating every block", r'''
CYX_BLOCK=$(printf '%1024s' '')
CYX_BLOCK=${CYX_BLOCK// /x}
export CYX_BLOCK
set -o pipefail
"$CYX_BASH" --noprofile --norc -c 'for ((i=0; i<256; i++)); do printf "%s" "$CYX_BLOCK"; done' | "$CYX_BASH" --noprofile --norc -c 'while IFS= read -r -N 1024 block; do [[ $block == "$CYX_BLOCK" ]] || exit 72; printf "%s" "$block"; done' | "$CYX_BASH" --noprofile --norc -c 'bytes=0; while IFS= read -r -N 1024 block; do [[ $block == "$CYX_BLOCK" ]] || exit 73; ((bytes += ${#block})); done; [[ $bytes == 262144 ]] || exit 74; printf "bytes=%s\n" "$bytes"'
observed=("$?" "${PIPESTATUS[@]}")
[[ ${observed[*]} == '0 0 0 0' ]] || exit 75
printf 'stages=0,0,0\n'
''', "bytes=262144\nstages=0,0,0\n"),
    Case("large_heredoc", "128 KiB here-document exercises the upstream temporary-file path", r'''
payload=$(printf '%131072s' '')
payload=${payload// /h}
"$CYX_BASH" --noprofile --norc -c 'IFS= read -r line || exit 71; [[ ${#line} == 131072 && $line != *[!h]* ]] || exit 72; IFS= read -r extra; [[ $? == 1 && -z $extra ]] || exit 73; printf "heredoc-bytes=%s eof=yes\n" "${#line}"' <<PAYLOAD
$payload
PAYLOAD
''', "heredoc-bytes=131072 eof=yes\n"),
)

FIXTURES = {"glob/a.txt": b"alpha\n", "glob/b.txt": b"beta\n", "glob/z.bin": b"other\n"}
DIRECTORIES = ("home", "tmp", "subdir", "glob")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def artifact(path: Path, root: Path) -> dict:
    return {"path": str(path.relative_to(root)), "bytes": path.stat().st_size,
            "sha256": sha256(path)}


def fresh_output(path: Path) -> Path:
    path = path.absolute()
    if path.exists() or path.is_symlink():
        raise FileExistsError(f"output must be a new directory: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.mkdir()
    (path / "cases").mkdir()
    return path


def write_json(path: Path, value: dict) -> None:
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2)
        stream.write("\n")


def prepare_work(path: Path) -> None:
    for name in DIRECTORIES:
        (path / name).mkdir()
    for name, contents in FIXTURES.items():
        (path / name).write_bytes(contents)


def clean_environment(bash: Path, work: Path) -> dict[str, str]:
    # Construct an allowlist, never copy the caller's environment.  In particular
    # BASH_ENV/ENV, exported functions, option variables and loader hooks vanish.
    return {"PATH": "", "LC_ALL": "C", "LANG": "C", "TZ": "UTC", "TERM": "dumb",
            "HOME": str(work / "home"), "TMPDIR": str(work / "tmp"), "CYX_BASH": str(bash)}


def execute(argv: Sequence[str], *, cwd: Path, env: dict[str, str],
            stdout_path: Path, stderr_path: Path,
            timeout_seconds: float = TIMEOUT_SECONDS) -> dict:
    """Capture complete byte logs and stop every descendant in our new session."""
    if os.name != "posix":
        raise ValueError("this host-reference runner requires POSIX process sessions")
    started = time.monotonic()
    result = {"argv": list(argv), "returncode": None, "timed_out": False,
              "launch_error": None, "timeout_seconds": timeout_seconds}
    with stdout_path.open("xb") as stdout, stderr_path.open("xb") as stderr:
        try:
            process = subprocess.Popen(
                argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, close_fds=True, start_new_session=True,
            )
        except OSError as error:
            result["launch_error"] = str(error)
        else:
            try:
                try:
                    process.wait(timeout=timeout_seconds)
                except subprocess.TimeoutExpired:
                    result["timed_out"] = True
            finally:
                # Also collect abandoned children after a normally exiting shell.
                # We own only this newly created process group, never host groups.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
                result["returncode"] = process.returncode
    result["duration_seconds"] = round(time.monotonic() - started, 6)
    return result


def case_input(case: Case, output: Path) -> dict:
    path = output / "cases" / (case.id + ".bash")
    path.write_bytes(case.script)
    return {"id": case.id, "purpose": case.purpose, "script": artifact(path, output),
            "expected": {"returncode": case.returncode, "stdout": case.stdout,
                         "stderr": case.stderr}, "timeout_seconds": TIMEOUT_SECONDS}


def suite_digest() -> str:
    payload = [{"id": case.id, "script": case.script.decode("utf-8"),
                "returncode": case.returncode, "stdout": case.stdout, "stderr": case.stderr}
               for case in CASES]
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def common_report() -> dict:
    return {"schema": SCHEMA, "suite_sha256": suite_digest(), "denominator": len(CASES),
            "native_support_claim": False,
            "scope": "Noninteractive Bash behavior; interactive TTY/job-control and CyxiaOS native execution require separate evidence.",
            "runner": {"path": str(Path(__file__).resolve()), "sha256": sha256(Path(__file__))}}


def export_cases(output: Path) -> dict:
    output = fresh_output(output)
    fixtures = output / "fixtures"
    fixtures.mkdir()
    prepare_work(fixtures)
    report = common_report()
    report.update({"status": "NOT_RUN", "evidence_class": None,
                   "required_environment": {
                       "CYX_BASH": "absolute guest path to the exact tested Bash",
                       "PATH": "", "LC_ALL": "C", "LANG": "C", "TZ": "UTC", "TERM": "dumb",
                       "HOME": "private case working directory/home",
                       "TMPDIR": "private case working directory/tmp"},
                   "launch_contract": "For each case create a fresh private working directory from fixtures; use only the listed environment; invoke the fixed Bash with --noprofile --norc and that case script. Preserve all cases and raw results; this export performs no execution.",
                   "directories": list(DIRECTORIES),
                   "fixtures": [artifact(fixtures / name, output) for name in FIXTURES],
                   "cases": []})
    for case in CASES:
        entry = case_input(case, output)
        entry["status"] = "NOT_RUN"
        report["cases"].append(entry)
    write_json(output / "manifest.json", report)
    return report


def run_suite(bash: Path, output: Path) -> dict:
    if not bash.is_absolute():
        raise ValueError("--bash must be an explicit absolute executable path")
    requested = str(bash)
    bash = bash.resolve(strict=True)
    if not bash.is_file() or not os.access(bash, os.X_OK):
        raise ValueError(f"--bash is not an executable regular file: {bash}")
    output = fresh_output(output)
    (output / "logs").mkdir()
    report = common_report()
    report.update({"status": "FAIL", "evidence_class": "HOST_REFERENCE",
                   "created_utc": datetime.now(timezone.utc).isoformat(),
                   "platform": {"system": platform.system(), "release": platform.release(),
                                "machine": platform.machine(), "python": platform.python_version()},
                   "binary": {"requested_path": requested, "resolved_path": str(bash),
                              "bytes": bash.stat().st_size, "sha256_before": sha256(bash)},
                   "cases": [], "passed": 0})
    with tempfile.TemporaryDirectory(prefix=".work-version-", dir=output) as temporary:
        work = Path(temporary)
        prepare_work(work)
        version = execute([str(bash), "--noprofile", "--norc", "--version"], cwd=work,
                          env=clean_environment(bash, work),
                          stdout_path=output / "logs/version.stdout.log",
                          stderr_path=output / "logs/version.stderr.log")
    version_raw = (output / "logs/version.stdout.log").read_bytes()
    version["text"] = version_raw.decode("utf-8", errors="replace")
    version["stdout"] = artifact(output / "logs/version.stdout.log", output)
    version["stderr"] = artifact(output / "logs/version.stderr.log", output)
    report["version"] = version
    version_ok = (version["returncode"] == 0 and not version["timed_out"]
                  and version_raw.startswith(b"GNU bash, version "))
    for case in CASES:
        entry = case_input(case, output)
        if not version_ok:
            entry.update(status="NOT_RUN", reason="selected executable did not pass the Bash version gate")
            report["cases"].append(entry)
            continue
        stdout_path = output / "logs" / (case.id + ".stdout.log")
        stderr_path = output / "logs" / (case.id + ".stderr.log")
        with tempfile.TemporaryDirectory(prefix=".work-" + case.id + "-", dir=output) as temporary:
            work = Path(temporary)
            prepare_work(work)
            entry.update(execute(
                [str(bash), "--noprofile", "--norc", str(output / entry["script"]["path"])],
                cwd=work, env=clean_environment(bash, work),
                stdout_path=stdout_path, stderr_path=stderr_path,
            ))
        actual_stdout, actual_stderr = stdout_path.read_bytes(), stderr_path.read_bytes()
        entry.update(stdout=artifact(stdout_path, output), stderr=artifact(stderr_path, output))
        entry["checks"] = {"exit": entry["returncode"] == case.returncode,
                           "stdout": actual_stdout == case.stdout.encode(),
                           "stderr": actual_stderr == case.stderr.encode()}
        if entry["timed_out"]:
            entry["status"] = "TIMEOUT"
        elif entry["launch_error"] is not None:
            entry["status"] = "ERROR"
        elif all(entry["checks"].values()):
            entry["status"] = "PASS"
            report["passed"] += 1
        else:
            entry["status"] = "FAIL"
        report["cases"].append(entry)
    try:
        report["binary"]["sha256_after"] = sha256(bash)
    except OSError as error:
        report["binary"]["sha256_after"] = None
        report["binary"]["readback_error"] = str(error)
    report["binary"]["unchanged"] = report["binary"]["sha256_before"] == report["binary"]["sha256_after"]
    if not version_ok:
        report["status"] = "BLOCKED"
    elif report["passed"] == len(CASES) and report["binary"]["unchanged"]:
        report["status"] = "PASS"
    report["not_passed"] = len(CASES) - report["passed"]
    write_json(output / "report.json", report)
    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bash", type=Path, help="explicit absolute path; never inferred from PATH")
    parser.add_argument("--output", type=Path, required=True, help="new output directory; existing paths are rejected")
    parser.add_argument("--evidence-class", choices=("HOST_REFERENCE",), default="HOST_REFERENCE")
    parser.add_argument("--export-cases", action="store_true", help="export NOT_RUN scripts/fixtures for a future guest launcher")
    args = parser.parse_args(argv)
    if args.export_cases and args.bash is not None:
        parser.error("--export-cases does not execute a Bash binary; omit --bash")
    if not args.export_cases and args.bash is None:
        parser.error("--bash is required for execution")
    try:
        report = export_cases(args.output) if args.export_cases else run_suite(args.bash, args.output)
    except (OSError, ValueError) as error:
        parser.exit(2, f"verify_bash: {error}\n")
    print(json.dumps({"status": report["status"], "evidence_class": report["evidence_class"],
                      "denominator": report["denominator"], "passed": report.get("passed"),
                      "output": str(args.output.absolute())}, ensure_ascii=False))
    return 0 if report["status"] in ("PASS", "NOT_RUN") else 1


if __name__ == "__main__":
    raise SystemExit(main())
