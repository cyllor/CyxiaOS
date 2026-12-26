#!/usr/bin/env python3
"""Select and collect host regression tests for R7.12 development work packages.

No arguments prints a plan. Repeat --wp to select packages. A new --run DIR
runs exact tests once per profile. Supply --cargo-log default=workspace.log,
--cargo-log all-features=net.log, --cargo-log unified-cpu-pool=prototype.log,
--cargo-log v040-cap-validate-bridge-trial=view.log or --python-log host.log to check existing combined verbose logs instead.
Imported logs have no attested source, invocation or exit code. --replay DIR
checks the saved bytes against the current plan without executing any tests.
These records confer no runtime, hardware, benchmark or release qualification.
"""
import argparse
import ast
import csv
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from functools import lru_cache

if sys.version_info >= (3, 11):
    import tomllib
else:
    tomllib = None

if __package__:
    from .r712_catalog import MANIFEST, checked_inputs, require, unique
    from .r712_test_logs import check_cargo, check_python
else:
    from r712_catalog import MANIFEST, checked_inputs, require, unique
    from r712_test_logs import check_cargo, check_python


ROOT = Path(__file__).resolve().parents[1]
TABLE = ROOT / "docs/implementation/r712-work-packages.md"
STATES = ("运行路径", "选配路径", "候选实现", "验证工具", "待接入")
MAPPING = TABLE.with_name("r712-work-package-tests.csv")
FEATURES = {
    "default": [],
    "all-features": ["--all-features"],
    "unified-cpu-pool": ["--features", "unified-cpu-pool"],
    "v040-cap-validate-bridge-trial": ["--features", "v040-cap-validate-bridge-trial"],
}
BOUNDARY = dict(runtime="NOT_RUN", formal_verdict=False, hardware_qualification=False)


def check_rows(lines, expected):
    """Verify identity, scope and local source references only. No verdict is inferred."""
    seen = {}
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if not re.match(r"\|\s*R6-", line):
            continue
        columns = [cell.strip() for cell in line.split("|")]
        require(len(columns) == 8 and not columns[-1], f"expected six columns at line {number}")
        _, key, title, state, source, implementation, remaining, _ = columns
        require(key not in seen, f"duplicate work package {key}")
        require(expected.get(key) == title, f"unknown work package or changed title at line {number}: {key}")
        require(state in STATES, f"{key} requires a development state, got {state!r}")
        for name, value in (("implementation", implementation), ("remaining scope", remaining)):
            require(value.upper() not in {"", "-", "—", "无", "N/A", "TBD", "PASS", "运行通过", "正式通过"},
                    f"{key} requires explicit {name}")
        link = re.fullmatch(r"\[[^\]]+\]\(([^#()\s]+)(?:#L\d+(?:-L\d+)?)?\)", source)
        require(link and not Path(link[1]).is_absolute(), f"{key} requires a local relative source link")
        path = (TABLE.parent / link[1]).resolve()
        require(path.is_relative_to(ROOT) and path != TABLE and path.is_file(), f"{key} invalid source {source}")
        with path.open("rb") as stream:
            require(stream.read(1), f"{key} empty source {source}")
        seen[key] = dict(title=title, state=state, source=path.relative_to(ROOT).as_posix(), remaining=remaining)
    require(seen.keys() == expected.keys(), f"missing work packages: {sorted(expected.keys() - seen.keys())}")
    return seen


def title_index():
    data = checked_inputs(ROOT / "docs/design/v0.4/r7.12")["implementation_map.csv"]
    rows = unique(csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline="")), "work_package")
    require(len(rows) == 60 and all(row["runtime"] == "NOT_RUN" for row in rows.values()),
            "expected the 60 original unexecuted R7.12 design rows")
    return {key: row["title"] for key, row in rows.items()}


def bind_package(key, item, specs):
    """Keep each test attached to its own executable, including cross-crate coverage."""
    entry, profile = specs[0]["entry"], specs[0]["profile"]
    require(all(row["entry"] == entry and row["profile"] == profile for row in specs),
            f"{key} inconsistent implementation or profile")
    source = ROOT / item["source"]
    body = source.read_bytes()
    if source.suffix == ".yml":
        require(f"python3 -B tools/{entry} " in body.decode(), f"unbound workflow step {key}")
    else:
        require(re.search(r"^\s*(?:pub(?:\([^)]+\))?\s+)?(?:(?:const|unsafe|async)\s+)*"
                          r"(?:fn|def) " + re.escape(entry) + r"\b", body.decode(), re.M),
                f"{key} missing entry {entry} in {source}")
    return dict(item, entry=entry, source_sha256=sha256(body).hexdigest(), profile=profile,
                targets=[bind_test(key, spec) for spec in specs])


@lru_cache(maxsize=1)
def cargo_manifests():
    """Python 3.10 has no tomllib. Ask Cargo offline for its own feature graph."""
    output = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--offline", "--locked", "--format-version", "1"],
        cwd=ROOT,
    )
    return {Path(package["manifest_path"]).resolve(): {
                "package": {"name": package["name"]},
                "features": package["features"],
                "test": [t for t in package["targets"] if "test" in t["kind"]],
            } for package in json.loads(output)["packages"]}


def require_test_features(key, manifest, profile, target):
    """A single selected WP cannot rely on an unrelated crate enabling its target."""
    if profile == "all-features":
        return
    required = {feature for test in manifest.get("test", []) if test.get("name") == target
                for feature in test.get("required-features", [])}
    if not required:
        return
    features = manifest.get("features", {})
    active = set()
    pending = ["default"]
    if profile != "default":
        pending.append(profile)
    while pending:
        name = pending.pop()
        if name not in active:
            active.add(name)
            pending.extend(item for item in features.get(name, []) if "/" not in item)
    require(required <= active, f"{key} {target} lacks required features: {sorted(required - active)}")


def bind_test(key, spec):
    relative = spec["test_source"]
    require(re.fullmatch(r"(?:tests/host/test_\w+\.py|crates/[\w-]+/(?:src|tests)/(?:\w+/)*\w+\.rs)",
                         relative), f"{key} invalid test source")
    path = ROOT / relative
    raw = path.read_bytes()
    names = spec["tests"].split(";")
    profile = spec["profile"]
    row = dict(test_source=relative, test_sha256=sha256(raw).hexdigest())
    if profile == "python":
        require(path.suffix == ".py", f"{key} expected unittest module")
        methods = {c.name + "." + m.name for c in ast.parse(raw).body if isinstance(c, ast.ClassDef)
                   for m in c.body if isinstance(m, ast.FunctionDef) and m.name.startswith("test_")}
        require(set(names) <= methods, f"{key} missing methods: {set(names) - methods}")
        return dict(row, tests=[f"tests.host.{path.stem}.{name}" for name in names])
    require(profile in FEATURES and path.suffix == ".rs", f"{key} invalid Cargo test profile")
    _, crate, tree, *parts = Path(relative).parts
    package = "cyxia-" + crate
    manifest_path = ROOT / "crates" / crate / "Cargo.toml"
    manifest_bytes = manifest_path.read_bytes()
    manifest = (tomllib.loads(manifest_bytes.decode()) if tomllib is not None
                else cargo_manifests()[manifest_path.resolve()])
    require(manifest["package"]["name"] == package, key)
    row["manifest_sha256"] = sha256(manifest_bytes).hexdigest()
    unit = tree == "src"
    target = package.replace("-", "_") if unit else Path(parts[0]).stem
    if profile not in ("default", "all-features"):
        require(profile in manifest.get("features", {}), f"{key} unknown feature {profile}")
    if not unit:
        require_test_features(key, manifest, profile, target)
    module = parts if unit else parts[1:]
    prefix = "".join(Path(component).stem + "::" for component in module)
    for name in names:
        require(re.fullmatch(r"(?:\w+::)*\w+", name) and name.startswith(prefix), f"{key} wrong module: {name}")
        function = re.escape(name.split("::")[-1])
        require(re.search(r"^\s*#\[test\]\s*(?:#\[[^\n]+\]\s*)*fn " + function + r"\s*\(",
                          raw.decode(), re.M), f"{key} missing Rust test {name}")
    return dict(row, tests=names, package=package, target=target, unit=unit)


def command(profile, rows):
    """Use Cargo target selection and exact libtest names. Never run commands from a log."""
    names = list(dict.fromkeys(name for row in rows for name in row["tests"]))
    if profile == "python":
        return ["python3", "-B", "-m", "unittest", "-b", "-v", *names]
    args = ["cargo", "test", "--locked", "--offline", "--color", "never", "-j1", *FEATURES[profile]]
    for package in sorted({row["package"] for row in rows}):
        args.extend(["-p", package])
    if any(row["unit"] for row in rows):
        args.append("--lib")
    for target in sorted({row["target"] for row in rows if not row["unit"]}):
        args.extend(["--test", target])
    return [*args, "--", "--exact", *names]


def host_source_digest(root):
    """Bind working bytes beyond representative symbols, including new test helpers.

    HEAD and a dirty bit cannot distinguish two edits in the same worktree.
    Keep captures outside the source directories so replay sees the original inputs.
    """
    root = root.resolve()
    paths = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo", "vendor",
             "kernel", "crates", "user", "ports", "tools", "tests",
             ".github/workflows", "docs/implementation/r712*")
    names = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", *paths],
        cwd=root).split(b"\0")
    digest = sha256()
    for name in sorted(set(names) - {b""}):
        path = root / os.fsdecode(name)
        require(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root),
                f"missing or linked host input: {path}")
        digest.update(name + b"\0" + sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def plan(selection):
    titles = title_index()
    table = check_rows(TABLE.read_text(encoding="utf-8").splitlines(), titles)
    mapping = {}
    with MAPPING.open(encoding="utf-8", newline="") as stream:
        for spec in csv.DictReader(stream):
            require(None not in spec and all(spec.values()), "malformed work package test mapping")
            mapping.setdefault(spec["work_package"], []).append(spec)
    require(mapping.keys() == titles.keys(), "incomplete work package test map")
    require(len(set(selection)) == len(selection) and set(selection) <= titles.keys(),
            "duplicate or unknown work package")
    rows, groups, identities = {}, {}, set()
    for key in sorted(selection or titles):
        row = bind_package(key, table[key], mapping[key])
        # A single cross-owner transaction can exercise two WPs. Run it once
        # and retain both references, but reject a duplicate inside one WP.
        package_tests = set()
        for target in row["targets"]:
            for test in target["tests"]:
                identity = (row["profile"], target.get("target"), test)
                require(identity not in package_tests, f"duplicate test binding: {identity}")
                package_tests.add(identity)
        identities.update(package_tests)
        rows[key] = row
        groups.setdefault(row["profile"], []).extend(row["targets"])
    commit, tree = subprocess.check_output(["git", "rev-parse", "HEAD", "HEAD^{tree}"],
                                           cwd=ROOT, text=True).splitlines()
    dirty = subprocess.check_output(["git", "status", "--porcelain=v1", "--untracked-files=no"], cwd=ROOT)
    inputs = (TABLE, MAPPING, ROOT / "Cargo.lock", ROOT / "tools/r712_catalog.py",
              ROOT / "tools/r712_work_packages.py", ROOT / "tools/r712_test_logs.py")
    return dict(BOUNDARY, packages=rows, batches={k: command(k, v) for k, v in groups.items()},
                host_tests=len(identities), design_manifest_sha256=MANIFEST,
                checkout=dict(commit=commit, tree=tree, tracked_changes=bool(dirty),
                              host_source_sha256=host_source_digest(ROOT)),
                input_sha256={p.relative_to(ROOT).as_posix(): sha256(p.read_bytes()).hexdigest() for p in inputs})


def write_json(path, value):
    with path.open("x", encoding="utf-8") as output:
        print(json.dumps(value, ensure_ascii=False, indent=2), file=output)


def collect(directory, selection, logs):
    frozen = plan(selection)
    require(logs.keys() <= frozen["batches"].keys(), "log for an unselected profile")
    frozen["imported_profiles"] = sorted(logs)
    directory.mkdir(parents=True)
    write_json(directory / "plan.json", frozen)
    receipts = {}
    env = dict(os.environ, CARGO_TERM_COLOR="never", CARGO_BUILD_JOBS="1",
               PYTHON_COLORS="0", PYTHONPATH=os.pathsep.join(("tools", "tests/host", ".")))
    for profile, args in frozen["batches"].items():
        output = directory / f"{profile}.log"
        code = None
        if profile in logs:
            output.write_bytes(logs[profile].read_bytes())
        else:
            if profile == "python":
                args = [sys.executable, *args[1:]]
            with output.open("xb") as stream:
                code = subprocess.run(args, cwd=ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT).returncode
        receipts[profile] = dict(imported=profile in logs, returncode=code,
                                 sha256=sha256(output.read_bytes()).hexdigest())
    write_json(directory / "receipts.json", receipts)
    result = replay(directory, selection, verify_result=False)
    write_json(directory / "result.json", result)
    return result


def replay(directory, selection, verify_result=True):
    """Reconstruct the plan and result from the current bindings, receipts and raw logs."""
    raw_plan = (directory / "plan.json").read_bytes()
    saved = json.loads(raw_plan)
    require(isinstance(saved, dict) and isinstance(saved.get("packages"), dict) and saved["packages"],
            "missing saved selection")
    frozen = plan(selection or list(saved["packages"]))
    frozen["imported_profiles"] = sorted(set(saved["imported_profiles"]) & frozen["batches"].keys())
    changed = [key for key, row in frozen["packages"].items() if saved["packages"].get(key) != row]
    require(frozen == saved, f"checkout, mapped sources or test selection changed (packages: {changed})")
    receipts = json.loads((directory / "receipts.json").read_bytes())
    require(isinstance(receipts, dict) and receipts.keys() == frozen["batches"].keys(),
            "missing or extra test receipts")
    results, errors = {}, {}
    for profile, receipt in receipts.items():
        rows = {key: row for key, row in frozen["packages"].items() if row["profile"] == profile}
        raw = (directory / f"{profile}.log").read_bytes()
        require(sha256(raw).hexdigest() == receipt["sha256"], f"changed log: {profile}")
        imported, code = receipt["imported"], receipt["returncode"]
        require(imported == (profile in frozen["imported_profiles"]), f"changed log origin: {profile}")
        require((imported is True and code is None) or (imported is False and type(code) is int),
                f"invalid producer receipt: {profile}")
        try:
            require(imported or code == 0, f"test process exited {code}")
            targets = [target for row in rows.values() for target in row["targets"]]
            if profile == "python":
                check_python(raw.decode(), {name for target in targets for name in target["tests"]})
            else:
                check_cargo(raw.decode(), {(t["target"], name) for t in targets for name in t["tests"]})
        except ValueError as error:
            errors[profile] = str(error)
        status = "LOG_MATCHED" if imported else "HOST_TESTS_OBSERVED"
        for key, row in rows.items():
            tests = [(target["target"] + "::" if "target" in target else "") + name
                     for target in row["targets"] for name in target["tests"]]
            results[key] = dict(origin="EXTERNAL_LOG_UNBOUND" if imported else "LOCAL_HOST",
                                status="REJECTED" if profile in errors else status,
                                profile=profile, state=row["state"], tests=tests,
                                log_sha256=receipt["sha256"])
    result = dict(BOUNDARY, results=results, errors=errors, plan_sha256=sha256(raw_plan).hexdigest())
    if verify_result:
        require(result == json.loads((directory / "result.json").read_bytes()), "changed host report")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--wp", action="append", default=[], metavar="R6-F01-D1")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--run", type=Path, metavar="NEW_DIRECTORY")
    actions.add_argument("--replay", type=Path, metavar="DIRECTORY")
    parser.add_argument("--cargo-log", action="append", default=[], metavar="PROFILE=PATH")
    parser.add_argument("--python-log", type=Path, metavar="PATH")
    args = parser.parse_args()
    try:
        logs = {}
        for spec in args.cargo_log:
            profile, _, path = spec.partition("=")
            require(profile in FEATURES and profile not in logs and path, f"invalid or repeated log: {spec}")
            logs[profile] = Path(path)
        if args.python_log:
            logs["python"] = args.python_log
        require(not logs or args.run, "external logs require --run")
        if args.run:
            result = collect(args.run, args.wp, logs)
        elif args.replay:
            result = replay(args.replay, args.wp)
        else:
            result = plan(args.wp)
    except (OSError, ValueError, KeyError, TypeError, SyntaxError, csv.Error, subprocess.SubprocessError) as error:
        print(json.dumps(dict(BOUNDARY, error=str(error))))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return int(bool(result.get("errors")))


if __name__ == "__main__":
    raise SystemExit(main())
