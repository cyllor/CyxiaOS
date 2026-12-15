#!/usr/bin/env python3
"""Validate the live V0.30.3 design. No runtime verdicts or gate promotion."""
from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit


if __package__:
    from . import design_archive
else:
    import design_archive

DESIGN = Path("docs/design/v0.30.3")
ARCHIVE = design_archive.ARCHIVE
GENERATED = {"manifest.json", "SHA256SUMS.txt"}
GATES = {"G0": "REVIEW_PENDING", "G1": "NOT_READY", "G2": "NOT_RUN",
         "G3": "NOT_RUN", "G4-QEMU": "NOT_RUN", "G5-ARCH": "NOT_RUN"}
GUIDES = ["README.md", "01_总体架构设计.md", "02_架构决策与接口契约.md",
          "03_需求与验收追溯矩阵.md", "04_实施阶段与开放事项.md"]
RT = "verification/rt/CyxiaOS_RT_"
SOURCES = "verification/sources.json"
BROWSER = "verification/browser/verification_plan.json"
LAC = "verification/lac/verification_plan.json"
BUILD = "contracts/build_features.json"


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_inputs(folder):
    files = {}
    for path in sorted(folder.rglob("*")):
        require(not path.is_symlink(), f"symlink in design: {path}")
        name = path.relative_to(folder).as_posix()
        if path.is_file() and name not in GENERATED:
            files[name] = path.read_bytes()
    return files


def check_links(root, docs, files):
    folder = root / DESIGN
    targets = {name: (folder / name).resolve() for name in set(files) | GENERATED}
    anchors = {}
    for name, body in docs.items():
        ids = re.findall(r'<a id="([^"]+)"></a>', body)
        require(len(ids) == len(set(ids)), f"duplicate anchor in {name}")
        anchors[targets[name]] = set(ids)
    count = 0
    for name, body in docs.items():
        for line_no, line in enumerate(body.splitlines(), 1):
            links = re.findall(r'\]\(([^)\n]+)\)', line) + re.findall(r'^\[[^]]+\]:\s*(\S+)', line)
            for link in links:
                url = urlsplit(link)
                if url.scheme in ("http", "https", "mailto"):
                    continue
                path = unquote(url.path)
                target = (targets[name].parent / path).resolve() if path else targets[name]
                location = f"{name}:{line_no} -> {link}"
                require(not url.scheme and not url.netloc and not Path(path).is_absolute()
                        and target.is_relative_to(root), "nonportable link: " + location)
                if target.is_relative_to(folder):
                    require(target in targets.values(), "missing local target: " + location)
                    if url.fragment:
                        require(unquote(url.fragment) in anchors.get(target, ()), "missing anchor: " + location)
                else:
                    require(target.exists(), "missing evidence: " + location)
                    if url.fragment and target == root / ARCHIVE.with_name("README.md"):
                        if target not in anchors:
                            anchors[target] = set(re.findall(r'<a id="([^"]+)"></a>',
                                                             target.read_text(encoding="utf-8")))
                        require(url.fragment in anchors[target], "missing archive anchor: " + location)
                count += 1
    return count


def numbered(prefix, n, start=1, width=2):
    return {f"{prefix}{i:0{width}d}" for i in range(start, start + n)}


def catalog(rows, expected, label, key="id"):
    result = {row[key]: row for row in rows}
    require(len(rows) == len(result) and set(result) == expected, "invalid inventory: " + label)
    return result


def trace_rows(text):
    rows = defaultdict(list)
    for line in text.splitlines():
        if line.startswith("| "):
            fields = [v.strip() for v in line.strip("|").split("|")]
            rows[fields[0]].append(fields[1:])
    return rows


def check_plan(plan, trace, browser):
    req, test, cond, n, c = ("BR-", "BP-T", "BP-C", 28, 15) if browser else ("LA-R", "LA-T", "LA-C", 19, 31)
    require(plan["runtime_validation"] == "NOT_RUN" and plan["status"] == "Proposed", "runtime promotion")
    requirements = catalog(plan["requirements"], numbered(req, 28 if browser else 10), req)
    groups = catalog(plan["test_groups"], numbered(test, n), test)
    conditions = catalog(plan["conditions"], numbered(cond, c), cond)
    for key, row in requirements.items():
        require(row["test_groups"] and all(k in groups and key in groups[k]["requirements"]
                                           for k in row["test_groups"]), "test mapping: " + key)
        require(any(len(v) > 1 and v[0] == row["title"] and v[1] == ", ".join(row["test_groups"])
                    for v in trace[key]), "requirement trace: " + key)
    for key, row in groups.items():
        require(row["execution_status"] == "NOT_RUN" and all(k in requirements and key in requirements[k]["test_groups"]
                for k in row["requirements"]), "group evidence: " + key)
        require(any(len(v) > 1 and v[0] == row["title"] and v[1] == ", ".join(row["requirements"])
                    for v in trace[key]), "group trace: " + key)
    for key, row in conditions.items():
        expected = [row[k] for k in ("producer_stage", "consumer_stage", "purpose", "evidence_kind")]
        require(any(v[:4] == expected and v[-1] == row["status"] for v in trace[key]), "condition trace: " + key)
    if browser:
        catalog(plan["stages"], numbered("B", 6, start=0, width=1), "browser stages")
        for row in plan["stages"]:
            key = row["id"]
            admitted, exits = row["admission_conditions"], row["exit_conditions"]
            for ids, purpose in ((admitted, "admission"), (exits, "exit")):
                expected = [k for k, v in conditions.items() if v["consumer_stage"] == key
                            and purpose in v["purpose"]]
                require(ids == expected, "browser condition use: " + key)
            produced = row["case_evidence_produced"]
            cases = [c["id"] for g in groups.values() for c in g["cases"] if c["producer_stage"] == key]
            require(sorted(cases) == sorted(produced), "browser production: " + key)
            require(trace[key] == [[row["title"], "、".join(admitted) or "—", "、".join(exits) or "—",
                                    str(len(produced))]], "browser stage trace: " + key)
        for row in catalog(plan["audit_followups"], numbered("BA-", 7), "BA").values():
            values = [row["description"], ", ".join(row["requirements"]), ", ".join(row["test_groups"]),
                      row["finding_status"] + "/" + row["verification_status"]]
            require(values in trace[row["id"]], "browser audit trace: " + row["id"])
    else:
        for row in catalog(plan["audit_followups"], numbered("V", 5), "LAC follow-ups").values():
            values = [row["classification"], ", ".join(row["test_groups"]), row["execution_status"], row["reference"]]
            require(values in trace[row["id"]], "LAC audit trace: " + row["id"])
        fields = ("depends_on", "conditional_depends_on", "required_test_groups", "conditional_test_groups")
        for row in plan["stages"]:
            values = ["、".join(row[k]) or "—" for k in fields]
            require(any(v[:4] == values for v in trace[row["id"]]), "stage trace: " + row["id"])
    return groups


def browser_cases(groups, trace, bindings):
    cases = {}
    for group in groups.values():
        consumers = defaultdict(list)
        for usage in group["case_consumption"]:
            for case in usage["cases"]:
                consumers[case["case_id"]].append(usage["consumer_stage"] + " " + case["purpose"])
        require(set(consumers) == {case["id"] for case in group["cases"]}, "unconsumed browser case")
        for row in group["cases"]:
            key = row["id"]
            require(key not in cases and row["execution_status"] == "NOT_RUN" and row["result"] is None
                    and not row["evidence_refs"], "browser result: " + key)
            expected = [row["scenario"], row["condition"] or row["obligation"], row["producer_stage"],
                        "、".join(consumers[key]), "NOT_RUN"]
            require(trace[key] == [expected], "browser case trace: " + key)
            cases[key] = row
    optional = {k: v["condition"] for k, v in cases.items() if v["obligation"] != "REQUIRED"}
    require(len(cases) == 124 and optional == {"BP-T17-06": "selected_build_enables_wasm"}, "Wasm condition")
    b1 = {k for k, v in cases.items() if v["producer_stage"] == "B1"}
    require(len(b1) == 21, "B1 denominator")
    catalog(bindings["cases"], b1, "B1", "case_id")


def realtime(plan, matrix, trace):
    keys = numbered("RT-T", 66)
    rows = catalog(matrix, keys, "RT matrix", "test_id")
    require(set(plan["case_index"]) == keys and plan["runtime_validation"] == "NOT_RUN", "RT index")
    ids = set()
    cases = defaultdict(list)
    kinds = Counter()
    for item in plan["obligations"]:
        key = item["obligation_id"]
        require(key not in ids and item["case_id"] in rows, "invalid RT obligation: " + key)
        require(item["result"]["status"] == "NOT_RUN" and item["result"]["evidence_reference"] is None,
                "RT result: " + key)
        ids.add(key)
        cases[item["case_id"]].append(key)
        kinds[item["evidence_kind"]] += 1
    require(kinds == {"STATIC_MODEL_HOST": 75, "QEMU_NATIVE": 94, "HARDWARE_TIMING": 43, "ANALYTIC_BOUND": 66}
            and len(ids) == plan["obligation_count"] == 278, "RT evidence inventory")
    for key, row in rows.items():
        require(row["runtime_status"] == "NOT_RUN" and sorted(cases[key]) == sorted(plan["case_index"][key]),
                "RT obligation index: " + key)
        expected = [row["requirement_ids"].replace(";", "、"), row["owner"], str(len(cases[key])),
                    row["topic"], row["pass_criterion"]]
        require(trace[key] == [expected], "RT case trace: " + key)


def check_build(root, features, progress):
    declared = trace_rows(progress)
    require(set(features) == {"kernel/Cargo.toml", "crates/kernel-core/Cargo.toml"}, "Cargo inputs")
    for name, expected in features.items():
        # These two Cargo manifests use one line per v0303 feature. Support Python 3.10 too.
        raw = (root / name).read_text(encoding="utf-8")
        lines = re.findall(r"^(v0303-[\w-]+)\s*=\s*(\[.*?\])", raw, re.M | re.S)
        actual = {k: ast.literal_eval(v) for k, v in lines}
        require(expected == actual and len(lines) == len(actual), "build feature drift: " + name)
        package = Path(name).parent.name
        rows = [[f"`{key}`", "、".join(value) or "—"] for key, value in actual.items()]
        require(sorted(declared[package]) == sorted(rows), "build table drift: " + name)


def check_sources(root, files, sources):
    require(sources["archive"] == ARCHIVE.as_posix()
            and sources["archive_sha256"] == design_archive.EXPECTED_SHA256
            and (root / ARCHIVE).is_file(), "archive identity")
    history = design_archive.archived_root(root)
    metadata = json.loads((root / ARCHIVE.with_name("manifest.json")).read_bytes())
    require(sources["base_commit"] == metadata["source_commit"]
            and sources["rt_input_commit"] == metadata["realtime_commit"], "archive provenance")
    for name, expected in {**sources["archived_inputs"], **sources["rt_document_hashes"]}.items():
        path = (history / name).resolve()
        require(path.is_relative_to(history) and digest(path.read_bytes()) == expected,
                "archive input drift: " + name)
    profiles = sources["port_profile"]
    require(profiles["file"] == "verification/browser/profile_binding_candidates.json"
            and profiles["source"] == "ports/chromium/profile_binding_candidates.json"
            and files[profiles["file"]] == (root / profiles["source"]).read_bytes(), "browser profile snapshot")
    for name, record in sources["machine_inputs"].items():
        require(digest(files[name]) == record["sha256"], "changed snapshot: " + name)
        if not record["source"].startswith("docs/design/"):
            require(record["source"] in {"ports/chromium/b1_case_bindings.json",
                                         "docs/implementation/refactoring-r1-map.json"}
                    and record["revision"] == sources["base_commit"], "baseline snapshot: " + name)
            continue
        source = (history / record["source"]).resolve()
        require(source.is_relative_to(history) and files[name] == source.read_bytes(),
                "archive mismatch: " + name)
        if "revision" in record:
            require(record["revision"] == sources["rt_input_commit"], "RT input revision")
    for original, value in sources["logical_paths"].items():
        source = (history / original).resolve()
        require(source.is_relative_to(history) and source.is_file(), "missing archive: " + original)
        path, _, tag = value.partition("#")
        require((path in GENERATED and not tag) or
                (path in files and (not tag or f'<a id="{tag}">'.encode() in files[path])),
                "source link: " + value)
    return set(sources["machine_inputs"]) | {profiles["file"], SOURCES, BUILD}


def validate(root, files):
    docs = {p: data.decode("utf-8") for p, data in files.items() if p.endswith(".md")}
    chapters = {p[3:6]: p for p in docs if p.startswith("分册/")}
    require(set(chapters) == numbered("F", 15) and set(docs) == set(GUIDES) | set(chapters.values()),
            "expected README, four guides and F01–F15")
    index, architecture, interfaces, matrix, progress = (docs[p] for p in GUIDES)
    for key, name in chapters.items():
        require(name in index and name in interfaces and key in docs[name], "missing chapter: " + key)
    trace = trace_rows(matrix)
    for prefix, size, width in [("REQ-303-", 13, 2), ("LA-A", 14, 2), ("LA-ADR-", 8, 3), ("RT-R", 28, 2)]:
        for key in numbered(prefix, size, width=width):
            require(key in trace, "missing requirement: " + key)
    for key in numbered("ADR-303-", 7, width=3) | numbered("RT-ADR", 10):
        require("### " + key in interfaces, "missing decision: " + key)
    for key in ["#lac", "#browser", "#rt-1"]:
        require('id="' + key[1:] + '"' in architecture, "missing scope: " + key)
    for key, terms in {
        "F02": ["PARALLEL_DAG_V1", "SIGCONT"], "F03": ["MADV_DONTNEED", "ASID"],
        "F04": ["SIGTTIN", "ipcz"], "F07": ["CYXNP01C", "DHCPv4", "OpenSSH"],
        "F08": ["v0303-browser-wayland-selftest"], "F11": ["full_on_off_comparison"],
        "F12": ["RtJobGrant"], "F15": ["NOT_ASSESSED"],
    }.items():
        require(all(term in docs[chapters[key]] for term in terms), "missing feature: " + key)
    require("BLOCKED_NATIVE_RUNTIME" in progress and "dynamic-epoll" in progress, "missing implementation limits")
    measurements = json.loads((root / "docs/handoffs/2026-12-14-chromium-production/measurements.json").read_bytes())
    require(measurements["status"] == "BLOCKED_NATIVE_RUNTIME"
            and len(set(measurements["linked_blockers"])) == 4
            and all(key in progress for key in measurements["linked_blockers"]), "missing runtime admission blocker")
    data = {p: json.loads(raw) for p, raw in files.items() if p.endswith(".json")}
    register = data["contracts/g1/freeze_register.json"]
    require(register["formal_gates"] == GATES and len(register["families"]) == 9, "G1 formal gates")
    contracts = trace_rows(interfaces)
    for item in catalog(register["families"], numbered("G1-IF-", 9), "G1 families").values():
        fields = ("owners", "consumers", "requirements", "related_test_ids", "contract_dependencies")
        row = [item["name"]] + ["、".join(item[k]) or "—" for k in fields] + ["8 OPEN"]
        require(row in contracts[item["id"]], "G1 contract trace: " + item["id"])
        require(len(item["gaps"]) == 8
                and all(v["status"] == "OPEN" for v in item["gaps"]), "G1 gap: " + item["id"])
    params = data["contracts/g1/profile_candidate.json"]["parameters"]
    bp = data["contracts/browser/profile_candidate.json"]["bindings"]
    require(len(params) == 14 and all(v["value"] is None and v["status"] == "UNBOUND" for v in params.values())
            and len(bp) == 38 and all(v["value"] is None and v["binding_status"] == "UNBOUND" for v in bp.values()),
            "unapproved profile")
    inherited = data["verification/inherited_199.json"]
    require(len(set(inherited["inherited_ids"] + inherited["r3_candidate_ids"])) == 199, "inherited inventory")
    candidates = catalog(data["verification/candidates_8.json"]["cases"], numbered("V303-ARCH-", 8, 101), "AVP")
    require(all(key in matrix for key in candidates), "missing AVP case")
    check_plan(data[LAC], trace, False)
    groups = check_plan(data[BROWSER], trace, True)
    require(data["contracts/lac/runtime_bundle_candidate.json"]["admission_gate"]["production_admission"]
            == "BLOCKED", "production admission")
    bindings = "verification/browser/b1_case_bindings.json"
    browser_cases(groups, trace, data[bindings])
    port_bindings = data["verification/browser/profile_binding_candidates.json"]
    for pin, name in (("design_source", "contracts/browser/profile_candidate.json"), ("design_plan", BROWSER)):
        require(port_bindings[pin]["path"] == (DESIGN / name).as_posix()
                and port_bindings[pin]["sha256"] == digest(files[name]), "browser source: " + pin)
    require(files[bindings] == (root / "ports/chromium/b1_case_bindings.json").read_bytes()
            and data[bindings]["governance"]["verification_plan_sha256"] == digest(files[BROWSER]),
            "B1 plan mismatch")
    for kind, count in [("", 77), ("Parallel_", 118)]:
        profile = data[RT + kind + "Profile_Candidate_R1_2.json"]
        require(profile["activation_state"] == "NOT_ACTIVE" and len(profile["unbound_fields"]) == count,
                "RT profile: " + kind)
    tables = {p: list(csv.DictReader(io.StringIO(v.decode("utf-8-sig"))))
              for p, v in files.items() if p.endswith(".csv")}
    realtime(data[RT + "Evidence_Plan_R1_2.json"], tables[RT + "Verification_Matrix_R1_2.csv"], trace)
    packages = numbered("WP", 11, 0)
    catalog(data["verification/r1/refactoring-r1-map.json"]["work_packages"], packages, "R1")
    live = json.loads((root / "docs/implementation/refactoring-r1-map.json").read_bytes())
    catalog(live["work_packages"], packages, "current R1 implementation map")
    for key, name in (("lac", LAC), ("browser", BROWSER)):
        require(live["catalogs"][key]["path"] == (DESIGN / name).as_posix(), "R1 plan reference: " + key)
    for part, field, ids in [("Work_Packages", "work_package", packages),
                             ("Verification_", "case_id", numbered("RF-T", 18)),
                             ("Findings", "id", numbered("RFA-S", 4) | {"RFA-R01"})]:
        rows, = [v for k, v in tables.items() if "/r1/" in k and part in k]
        for key, row in catalog(rows, ids, part, field).items():
            require(any(v[0] == row["title"] for v in trace[key]), "R1 trace: " + key)
    check_build(root, data[BUILD], progress)
    links = check_links(root, docs, files)
    machine = check_sources(root, files, data[SOURCES])
    require(set(files) == set(docs) | machine, "unregistered design file")
    return {"documents": len(docs), "machine_inputs": len(machine), "local_links": links,
            "browser_cases": 124, "rt_obligations": 278, "formal_gates": GATES}

def self_test(root, files):
    """Mutate in-memory copies and require the intended diagnostic for each rejection."""
    matrix = GUIDES[3]
    rt_plan = RT + "Evidence_Plan_R1_2.json"
    plan = json.loads(files[rt_plan])
    plan["obligations"].pop()
    browser = json.loads(files[BROWSER])
    browser["test_groups"][0]["cases"][0]["execution_status"] = "PASS"
    network, = (k for k in files if k.startswith("分册/F07_"))
    inputs = [
        ("missing requirement", matrix, files[matrix].replace(b"| REQ-303-13 |", b"| OMITTED |")),
        ("missing decision", GUIDES[2], files[GUIDES[2]].replace(b"### ADR-303-007", b"### OMITTED")),
        ("missing anchor", matrix, files[matrix] + b"\n[bad](#missing-anchor)\n"),
        ("missing local target", matrix, files[matrix] + b"\n[bad](absent.md)\n"),
        ("stage trace", matrix, files[matrix].replace(b"| L5 | L3 | L4 |", b"| L5 | L3 | -- |")),
        ("browser result", BROWSER, json.dumps(browser).encode()),
        ("browser stage trace", matrix, files[matrix].replace("BP-C04、BP-C05".encode(), b"BP-C04", 1)),
        ("browser audit trace", matrix, files[matrix].replace(b"OPEN/NOT_RUN", b"CLOSED/NOT_RUN", 1)),
        ("G1 contract trace", GUIDES[2], files[GUIDES[2]].replace(b"8 OPEN", b"7 OPEN", 1)),
        ("build table drift", GUIDES[4], files[GUIDES[4]].replace(b"`v0303-browser-profile` |", b"`old` |")),
        ("missing runtime admission blocker", GUIDES[4],
         files[GUIDES[4]].replace(b"NATIVE_JIT_PUBLICATION_UNBOUND", b"OMITTED")),
        ("archive identity", SOURCES, files[SOURCES].replace(design_archive.EXPECTED_SHA256.encode(), b"0" * 64)),
        ("RT evidence inventory", rt_plan, json.dumps(plan).encode()),
        ("missing feature", network, files[network].replace(b"CYXNP01C", b"OMITTED")),
        ("G1 gap", "contracts/g1/freeze_register.json",
         files["contracts/g1/freeze_register.json"].replace(b'"OPEN"', b'"CLOSED"', 1)),
        ("unregistered design file", "unexpected.txt", b"unexpected"),
    ]
    for diagnostic, name, raw in inputs:
        try:
            validate(root, {**files, name: raw})
        except ValueError as error:
            require(str(error).startswith(diagnostic), f"{diagnostic}: wrong rejection: {error}")
        else:
            raise ValueError(f"negative control accepted: {diagnostic}")
    return len(inputs)


def inventory(files):
    digests = {name: digest(raw) for name, raw in sorted(files.items())}
    record = {
        "version": "V0.30.3", "revision": "consolidated-r1", "status": "Proposed",
        "entry": "README.md", "formal_gates": GATES, "formal_MODEL_CHECK": "NOT_RUN",
        "runtime_tests_executed": False,
        "files": [{"path": name, "bytes": len(files[name]), "sha256": sha} for name, sha in digests.items()],
    }
    manifest = (json.dumps(record, ensure_ascii=False, indent=2) + "\n").encode()
    digests["manifest.json"] = digest(manifest)
    sums = "".join(f"{value}  {name}\n" for name, value in sorted(digests.items())).encode()
    return {"manifest.json": manifest, "SHA256SUMS.txt": sums}


def verify(root, *, refresh=False, controls=False):
    folder = root / DESIGN
    files = read_inputs(folder)
    report = validate(root, files)
    if controls:
        report["negative_controls"] = self_test(root, files)
    for name, expected in inventory(files).items():
        if refresh:
            (folder / name).write_bytes(expected)
        require((folder / name).read_bytes() == expected, f"stale {name}: review changes before --refresh")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--refresh", action="store_true", help="regenerate the manifest and SHA256SUMS after validation")
    parser.add_argument("--self-test", action="store_true", help="run in-memory rejection tests")
    args = parser.parse_args()
    try:
        report = verify(args.root.resolve(strict=True), refresh=args.refresh, controls=args.self_test)
    except (OSError, SyntaxError, ValueError, KeyError, TypeError, csv.Error) as error:
        print(f"V0.30.3 design: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
