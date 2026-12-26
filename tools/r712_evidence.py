#!/usr/bin/env python3
"""G06. Index R7.12 source sites and replay local host receipts, never an exit Judge."""
import argparse
import ast
import csv
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

if __package__:
    from . import r712_catalog as rc, r712_work_packages as wp
    from .verify_v020_g1_parameter_use import mask_rust
else:
    import r712_catalog as rc
    import r712_work_packages as wp
    from verify_v020_g1_parameter_use import mask_rust

ROOT = wp.ROOT
DESIGN = ROOT / "docs/design/v0.4/r7.12"
MAP = ROOT / "docs/implementation/r712-interface-evidence.csv"
PRIORITY = MAP.with_name("r712-priority-sites.csv")
FIELDS = "interface_id owner operation scope definition symbol caller_source caller".split()
require = rc.require

# Some callers invoke unrelated operations with the same leaf name.
CALL_NAMES = {
    "R2-ICD-027": "ReplayManifest::new",
    "R2-ICD-049": "signed_business::open",
    "F02-D2.1": "group.wake",
    "F03-D1.1": "vm.fault",
}


def end_block(code, opening):
    depth = 0
    for match in re.compile(r"[{}]").finditer(code, opening):
        depth += 1 if match[0] == "{" else -1
        if not depth:
            return match.end()
    raise ValueError("unterminated Rust block")


def function(code, symbol):
    """Return a single definition and body range in comment/literal-masked Rust."""
    require(re.fullmatch(r"(?:\w+::)?\w+", symbol), f"invalid symbol: {symbol}")
    owner, _, name = symbol.rpartition("::")
    ranges = [(0, len(code))]
    if owner:
        ranges = [(m.end(), end_block(code, m.end() - 1)) for m in re.finditer(
            rf"\bimpl(?:<[^\n]*>)?\s+{owner}\b[^{{]*\{{", code)]
    pattern = re.compile(rf"\bfn\s+{name}\b(?:[^;{{}}\[\]]|\[[^\]]*\])*\{{")
    matches = [m for start, end in ranges for m in pattern.finditer(code, start, end)]
    require(len(matches) == 1, f"missing or ambiguous function: {symbol}")
    match = matches[0]
    return match.start(), match.end(), end_block(code, match.end() - 1)


def calls(code, caller, symbol, expression=None):
    _, start, end = function(code, caller)
    name = symbol.split("::")[-1]
    expression = expression or name
    require(re.split(r"::|\.", expression)[-1] == name, f"inconsistent call: {expression}")
    pattern = re.compile(rf"\b{re.escape(expression)}\s*\(")
    lines = [1 + code.count("\n", 0, m.start()) for m in pattern.finditer(code, start, end)
             if not re.search(r"\bfn\s+$", code[start:m.start()])]
    require(lines, f"missing call to {symbol} in {caller}")
    return lines


def source(cache, path):
    if path not in cache:
        require(re.fullmatch(r"(?:kernel|crates)/(?:[\w-]+/)+\w+\.rs", path)
                and (ROOT / path).resolve() == ROOT / path, f"invalid source path: {path}")
        raw = (ROOT / path).read_bytes()
        cache[path] = mask_rust(raw.decode())[1], sha256(raw).hexdigest()
    return cache[path]


def rust_site(cache, row):
    definition, row["definition_sha256"] = source(cache, row["definition"])
    caller, row["caller_sha256"] = source(cache, row["caller_source"])
    start, _, _ = function(definition, row["symbol"])
    row["definition_line"] = 1 + definition.count("\n", 0, start)
    key = row.get("slice", row.get("interface_id"))
    row["call_expression"] = CALL_NAMES.get(key, row["symbol"].split("::")[-1])
    row["call_lines"] = calls(caller, row["caller"], row["symbol"], row["call_expression"])


def priority_sites(raw, selected):
    reader = csv.DictReader(io.StringIO(raw.decode(), newline=""))
    require(reader.fieldnames == "slice definition symbol caller_source caller limitation".split(),
            "wrong priority site header")
    rows = rc.unique(reader, "slice")
    require(set(selected) == rows.keys(), "incomplete M0/M1 priority sites")
    cache = {}
    for key, row in rows.items():
        require(None not in row and all(row.values()), f"missing site or limitation: {key}")
        path = row["definition"]
        if not key.startswith("F15-"):
            require(row["caller_source"].startswith("kernel/src/") and "/src/" in path,
                    f"expected kernel site for {key}")
            rust_site(cache, row)
            row["kind"] = "STATIC_KERNEL_SITE"
            continue
        require(row["caller_source"] == path and re.fullmatch(r"tools/\w+\.py", path)
                and (ROOT / path).resolve() == ROOT / path, f"invalid tool path: {key}")
        data = (ROOT / path).read_bytes()
        functions = rc.unique([dict(name=n.name, node=n) for n in ast.parse(data).body
                               if isinstance(n, ast.FunctionDef)], "name")
        caller = functions[row["caller"]]["node"]
        lines = [n.lineno for n in ast.walk(caller) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Name) and n.func.id == row["symbol"]]
        require(lines, f"missing host tool call: {key}")
        digest = sha256(data).hexdigest()
        row.update(kind="STATIC_HOST_TOOL", definition_sha256=digest, caller_sha256=digest,
                   definition_line=functions[row["symbol"]]["node"].lineno, call_lines=lines)
    return rows


def interfaces(text, catalog):
    reader = csv.DictReader(io.StringIO(text, newline=""))
    require(reader.fieldnames == FIELDS, "wrong interface evidence header")
    rows = rc.unique(reader, "interface_id")
    require(rows.keys() == catalog["interfaces"].keys(), "incomplete interface evidence")
    files = rc.checked_inputs(DESIGN)

    def design_rows(name, key):
        return rc.unique(csv.DictReader(io.StringIO(files[name].decode("utf-8-sig"), newline="")), key)

    criteria = design_rows("interface_cases.csv", "case_id")
    specs = design_rows("interface_catalog.csv", "interface_id")
    cache = {}
    for key, row in rows.items():
        entry = catalog["interfaces"][key]
        require(None not in row and all(row.values()) and row["owner"] == entry["owner"]
                and row["operation"] == entry["name"], f"wrong owner/operation for {key}")
        scope, path = row["scope"], row["caller_source"]
        test = "/tests/" in path or path.endswith("_fixture.rs")
        require(scope == "PARTIAL_SITE" or (scope == "TEST_SITE" and test)
                or (scope == "OPT_IN_SITE" and not test)
                or (scope == "KERNEL_SITE" and path.startswith("kernel/src/") and not test),
                f"inconsistent scope for {key}")
        require("/src/" in row["definition"], f"not a source definition: {key}")
        rust_site(cache, row)
        spec = specs[key]
        row.update(logical_schema_revision=spec["logical_schema_revision"],
                   evidence_type="STATIC_SOURCE_SITE", formal_binding="UNBOUND", judge_revision=None, runtime="NOT_RUN",
                   criteria={}, rt_references_only=entry["rt_semantic_refs"])
        for suffix in ("N", "E", "C"):
            case = key + "-" + suffix
            criterion = criteria.pop(case)
            require(criterion["owner"] == row["owner"] and criterion["interface"] == row["operation"]
                    and criterion["status"] == "NOT_RUN", f"incorrect criterion: {case}")
            row["criteria"][case] = criterion
    require(not criteria, "unmapped interface cases")
    return rows


def registry(selection):
    catalog = rc.load_design(DESIGN)
    raw = MAP.read_bytes()
    rows = interfaces(raw.decode(), catalog)
    plan = wp.plan([])
    require(len(selection) == len(set(selection)) and set(selection) <= plan["packages"].keys(),
            "unknown or duplicate work package")
    by_case = {}
    for key, spec in catalog["interfaces"].items():
        for case in spec["mandatory_on_selected_case_semantics"]:
            by_case.setdefault(case, []).append(key)
    priority = rc.select_slices(catalog, "M1", {"CPU": True})
    priority["purpose"] = "CPU_ONLY_REFERENCE_NOT_ACTUAL_APPLICABILITY"
    priority_raw = PRIORITY.read_bytes()
    sites = priority_sites(priority_raw, priority["selected"])
    slices = {}
    for key, item in catalog["slices"].items():
        reason = ("CPU_SCOPE" if key in priority["selected"] else
                  "UNKNOWN_FACTS" if key in priority["unresolved"] else "AFTER_M1")
        slices[key] = dict(owner=item["owner"], wp=item["wp"], stage=item["stage"],
                           scope=item["scope"], selection=item["selection"], priority_reason=reason,
                           site=sites.get(key), actual_binding=item["actual_binding"],
                           exit_status=item["exit_status"],
                           if_selected={case: by_case.get(case, []) for case in item["direct_case_ids"]},
                           contracts=[dict(edge, source_wp=catalog["slices"][edge["slice"]]["wp"],
                                           exit_status="NOT_RUN") for edge in item["contracts"]])
    return dict(schema="R7.12-source-evidence-v1", design_manifest_sha256=rc.MANIFEST,
                priority_sites_sha256=sha256(priority_raw).hexdigest(),
                map_sha256=sha256(raw).hexdigest(), checkout=plan["checkout"],
                input_sha256=plan["input_sha256"], packages=plan["packages"],
                host_selection=sorted(selection or plan["packages"]),
                interfaces=rows, slices=slices, priority=priority, formal_exit="NOT_RUN")


def observed(data, results):
    """Match only a named test whose own body contains the indexed site."""
    matches = {}
    for key, result in results.items():
        require(result["origin"] == "LOCAL_HOST" and result["status"] == "HOST_TESTS_OBSERVED",
                f"unverified run: {key}")
        for target in data["packages"][key]["targets"]:
            for iid, row in data["interfaces"].items():
                if row["caller_source"] != target["test_source"]:
                    continue
                for name in target["tests"]:
                    if name.split("::")[-1] == row["caller"]:
                        matches.setdefault(iid, []).append(dict(wp=key, test=name,
                            profile=result["profile"], log_sha256=result["log_sha256"]))
    return matches


def build_identity(plan):
    build = dict(system=platform.system(), machine=platform.machine(), python=sys.version,
                 interpreter_sha256=sha256(Path(sys.executable).read_bytes()).hexdigest(),
                 commands=plan["batches"])
    if plan["batches"].keys() - {"python"}:
        for tool, flag in (("cargo", "--version"), ("rustc", "-vV")):
            build[tool] = subprocess.check_output([tool, flag], cwd=ROOT, text=True).strip()
        build["flags_sha256"] = {k: sha256(os.environ[k].encode()).hexdigest() for k in
                                 ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET",
                                  "RUSTUP_TOOLCHAIN", "RUSTC_WRAPPER") if k in os.environ}
    return build


def observation(directory, data, result):
    require(not result["errors"], f"host failures: {result['errors']}")
    require(sorted(result["results"]) == data["host_selection"], "different host selection")
    files = {p: sha256((directory / p).read_bytes()).hexdigest() for p in
             ("registry.json", "build.json", "wp/plan.json", "wp/receipts.json", "wp/result.json")}
    return dict(formal_exit="NOT_RUN", registry_binding="UNBOUND", files=files,
                evidence_type="LOCAL_HOST_TESTS_ONLY", observed_callers=observed(data, result["results"]))


def capture(directory, selection):
    data = registry(selection)
    build = build_identity(wp.plan(selection))
    directory.mkdir(parents=True)
    wp.write_json(directory / "registry.json", data)
    wp.write_json(directory / "build.json", build)
    result = wp.collect(directory / "wp", selection, {})
    require(registry(selection) == data, "source changed during collection")
    require(build_identity(wp.plan(selection)) == build, "build environment changed during collection")
    record = observation(directory, data, result)
    wp.write_json(directory / "observation.json", record)
    return record


def replay(directory, selection):
    require(not any(path.is_symlink() for path in directory.rglob("*")), "linked evidence file")
    result = wp.replay(directory / "wp", selection)
    keys = list(result["results"])
    data = registry(keys)
    require(data == json.loads((directory / "registry.json").read_bytes()), "registry changed")
    require(build_identity(wp.plan(keys)) == json.loads((directory / "build.json").read_bytes()),
            "build environment changed")
    record = observation(directory, data, result)
    require(record == json.loads((directory / "observation.json").read_bytes()), "observation changed")
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wp", action="append", default=[])
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--run", type=Path)
    group.add_argument("--replay", type=Path)
    args = parser.parse_args()
    try:
        directory = args.run or args.replay
        if directory:
            require(directory.resolve().is_relative_to(ROOT / "artifacts"), "use artifacts/ for captures")
            report = (capture if args.run else replay)(directory, args.wp)
        else:
            report = registry(args.wp)
        print(json.dumps(report, ensure_ascii=False, indent=2))
    except (ValueError, KeyError, OSError, TypeError, subprocess.CalledProcessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
