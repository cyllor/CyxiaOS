#!/usr/bin/env python3
"""F15 offline consumer for R7.12 and existing default signed-task captures.

Use --index to export the routed catalog, --plan for declared RT tests and
--evidence for the output directory of verify_v0303_realtime_default.py run.
Neither an offline selection nor a diagnostic replay writes a formal verdict.

--profile accepts {"stage":"M1","facts":{"CPU":true,"PLATFORM_IO":false}}.
Use actual_consumes:<source slice>:<target slice> only for direct-consumption
conditions. An exclusion needs provenance from the consuming slice's owner:
{"stage":"M1","facts":{"CPU":true,"actual_consumes:F05-D1.1:F08-D1.1":false},
 "exclusion_sources":{"actual_consumes:F05-D1.1:F08-D1.1":
   {"owner":"F05","reason":"RAM file","scope":"read","source_identity":"example-plan"}}}
Missing provenance leaves the dependency unresolved. True requires the target.
--plan accepts a list of requests such as
[{"case_id":"RT-T51","consumer_gate":"RT-PAR1_NATIVE_SEMANTICS",
  "scope_profile_id":"PAR_MODEL_SEMANTICS","model":"PARALLEL_DAG_V1",
  "case_intent":true,"consumes_scope":true}].
Exclusion requires an exclusion_source with owner, reason, scope and source_identity.
"""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess

if __package__:
    from . import linux_process_native_ci as production
    from . import verify_v0303_realtime_default as rt
    from .r712_catalog import MANIFEST, load_design, require, select_slices, unique
else:
    import linux_process_native_ci as production
    import verify_v0303_realtime_default as rt
    from r712_catalog import MANIFEST, load_design, require, select_slices, unique


ROOT = Path(__file__).resolve().parents[1]
DESIGN = Path(os.environ.get("CYXIA_R712_DESIGN_DIR", ROOT / "docs/design/v0.4/r7.12"))
MODELS = {
    "SERIAL_V1": {"SERIAL_V1"},
    "PARALLEL_DAG_V1 with independent matching configuration identity": {"PARALLEL_DAG_V1"},
    "explicit PARALLEL_DAG_V1 or named cross-model composition": {"PARALLEL_DAG_V1", "NAMED_COMPOSITION"},
}


def checkout():
    commit, tree = subprocess.check_output(
        ["git", "rev-parse", "HEAD", "HEAD^{tree}"], cwd=ROOT, text=True).splitlines()
    changes = subprocess.check_output(["git", "status", "--porcelain=v1"], cwd=ROOT)
    return dict(commit=commit, tree=tree, dirty=bool(changes))


def legacy_bindings(interfaces):
    """Join by stable ID. Never rewrite the design with a symbol from another scope."""
    with (ROOT / "docs/implementation/r710_implementation_binding.csv").open(
            encoding="utf-8-sig", newline="") as stream:
        ledger = unique(csv.DictReader(stream), "interface_id")
    require(interfaces.keys() == ledger.keys(), "legacy interface set differs")
    refs = {}
    for key, row in ledger.items():
        item = interfaces[key]
        require(item["name"] == row["candidate_interface"] and item["owner"] == row["owner"], key)
        if row["binding_status"] == "BOUND":
            source = ROOT / row["source_path"]
            refs[key] = dict(symbol=row["implementation_symbol"], path=row["source_path"],
                             source_matches=source.is_file() and rt.digest(source) == row["source_sha256"],
                             r712_equivalence="UNBOUND")
    return refs


def named(value):
    return isinstance(value, str) and bool(value.strip())


def select(catalog, request):
    """Resolve a declared experiment. Actual authorization and outcomes never select it."""
    keys = {"case_id", "scope_profile_id", "consumer_gate", "model", "case_intent", "consumes_scope",
            "configuration_identity", "composition_identity", "observations", "exclusion_source"}
    require(isinstance(request, dict) and request.keys() <= keys, "unknown RT request field")
    unresolved = {"status": "UNBOUND_NOT_RUN", "request": request}
    model = request.get("model")
    if not named(model) or (model == "NAMED_COMPOSITION" and not named(request.get("composition_identity"))):
        return unresolved
    matches = [(o, gate) for o in catalog["obligations"].values()
               if o["case_id"] == request.get("case_id") and o["scope_profile_id"] == request.get("scope_profile_id")
               and model in MODELS[o["configuration_result_scope"]]
               for gate in o["consumer_gates"] if gate["gate"] == request.get("consumer_gate")]
    if not matches or any(type(request.get(k)) is not bool for k in ("case_intent", "consumes_scope")):
        return unresolved
    require(len(matches) == 1, "ambiguous RT selection")
    item, gate = matches[0]
    result = dict(request=request, role=gate["role"], obligation_id=item["obligation_id"],
                  evidence_kind=item["evidence_kind"], producer_stage=item["producer_stage"])
    if not request["case_intent"] or not request["consumes_scope"]:
        source = request.get("exclusion_source")
        if not isinstance(source, dict) or not all(named(source.get(k)) for k in
                                                  ("owner", "reason", "scope", "source_identity")):
            return unresolved
        return dict(result, status="EXCLUDED_WITH_SOURCE", exclusion_source=source)
    return dict(result, status="SELECTED_UNBOUND_NOT_RUN", required_identity_fields=item["required_identity_fields"],
                judge="UNBOUND", registry="UNBOUND")


def resolve_plan(catalog, requests):
    """Separate the consumer's prior dependencies from evidence produced by this scope."""
    require(isinstance(requests, list) and requests, "empty or invalid request list")
    records, prior, exit_ids, seen = [], [], [], set()
    for request in requests:
        record = select(catalog, request)
        records.append(record)
        if "obligation_id" not in record:
            continue
        key = (record["obligation_id"], request["consumer_gate"], request["model"],
               request.get("configuration_identity"), request.get("composition_identity"))
        require(key not in seen, f"duplicate selection: {key}")
        seen.add(key)
        if record["status"] == "EXCLUDED_WITH_SOURCE":
            continue
        target = prior if record["role"] == "MATCHED_PRIOR_EVIDENCE_AT_CONSUMER" else exit_ids
        target.append(record["obligation_id"])
    return dict(records=records, prior=prior, exit=exit_ids, status="NOT_RUN")


def default_measurements(verdict):
    """Keep ordinary progress separate from correct completions and RT time."""
    lost = verdict["trace_loss"]["lost"]
    return dict(completed_jobs=verdict["completed_jobs"], jobs=verdict["jobs"],
                cpu_ns=verdict["cpu_ns"], response_ns=verdict["response_ns"],
                stop_reason=verdict["stop_reason"], stopped_cpu_ns=verdict["stopped_cpu_ns"],
                ordinary_progress=verdict["ordinary_progress"], lost=lost,
                trace_status="INCOMPLETE" if lost else "NO_REPORTED_LOSS",
                soft_percentiles="UNBOUND", mixed_benchmark="NOT_MEASURABLE",
                missing=["ordinary_correct_throughput", "rt.supply", "clock_error_bound"])


def check_signed_inputs(work, record, case, control):
    """Compare the prepared signed package and policy to the boot image."""
    fixture = work / "fixture"
    prepared = json.loads((fixture / "prepare.json").read_bytes())
    build = json.loads((work / "build.json").read_bytes())
    image = (work / "kernel.elf").read_bytes()
    require(record["prepared"] == prepared and record["build"] == build and prepared["case"] == case
            and prepared["control_plane"] == control
            and build["control_plane_environment"] == ("UNSET" if control == "on" else "off")
            and build["kernel_sha256"] == build["signed"]["elf_sha256"] == sha256(image).hexdigest(),
            "signed build or preparation mismatch")
    names = ("business-package.elf", "business-package.sig", "business-realtime.bin", "business-realtime.sig")
    if control == "on":
        names += ("role-services.bin", "role-services.sig")
    for name in names:
        expected = build["role_grant_sha256"] if name.startswith("role-") else prepared["catalog_sha256"]
        raw = (fixture / "catalog" / name).read_bytes()
        require(raw and sha256(raw).hexdigest() == expected[name] and raw in image,
                f"signed input mismatch: {name}")
    return build["kernel_sha256"]


def replay_default(directory, require_full=False):
    """Reopen the producer's original run. A summary alone cannot qualify a capture."""
    report = json.loads((directory / "result.json").read_bytes())
    source = json.loads((directory / "source.json").read_bytes())
    plan = json.loads((directory / "plan.json").read_bytes())
    judge = rt.digest(Path(rt.__file__))
    require(isinstance(report, dict) and isinstance(report.get("cases"), dict), "invalid default case report")
    require(source == report["source"] and source["head"] == checkout()["commit"] and
            source["source_sha256"] == rt.source_inputs() and report["judge_sha256"] == judge,
            "source or default Judge mismatch")
    labels = plan["cases"]
    require(isinstance(labels, list) and labels and len(set(labels)) == len(labels) and set(labels) <= rt.RUN_CASES.keys()
            and report["plan"] == plan == rt.execution_plan(labels), "default execution plan mismatch")
    if require_full:
        require(labels == list(rt.RUN_CASES), "full default replay requires all three registered cold boots")
    cases = {}
    for label in labels:
        work = directory / label
        capture = work / "capture"
        if label not in report["cases"]:
            cases[label] = {"status": "NOT_RUN"}
            continue
        record = report["cases"][label]
        run = json.loads((capture / "run.json").read_bytes())
        qemu = report["qemu"]
        require(qemu["upstream"] == production.QEMU_COMMIT and qemu["patches"] == production.QEMU_PATCHES
                and qemu["tool_profile"] == plan["qemu_profile"] and qemu["qemu_pmu_patch_attested"] is True
                and qemu["qemu_cntpct_patch_attested"] is True and qemu["binary_sha256"] == run["qemu_sha256"],
                f"QEMU profile mismatch: {label}")
        case, control = rt.RUN_CASES[label]
        require(record["run"] == run and run["case"] == case
                and run["control_plane_contract"] == control and run["formal_verdict"] is False
                and run["status"] in ("PASS", "FAIL")
                and run["hardware_qualification"] is False
                and run["kernel_sha256"] == check_signed_inputs(work, record, case, control),
                f"capture identity mismatch: {label}")
        if run["status"] != "PASS":
            cases[label] = dict(status=run["status"], failure_class=rt.case_failure_class(run),
                                original_error=run.get("error"), run_sha256=rt.digest(capture / "run.json"))
            continue
        replay = rt.replay(capture, case, control)
        require(run["guest_execution"] is True and run["qemu_exit"] == 0
                and all(run["transport"][k] == 0 for k in ("lost", "corrupt", "pending_bytes"))
                and all(replay[k] == run[k] for k in ("topology", "qmp_sha256", "verdict", "probes")),
                f"unmatched raw replay: {label}")
        cases[label] = dict(default_measurements(replay["verdict"]), status="REPLAYED",
                            ordinary_slot_readback={k: replay["probes"][k] for k in ("1", "3")},
                            raw={k: run[k] for k in ("kernel_sha256", "qmp_sha256", "serial_sha256", "probe_sha256")})
    require(report["status"] in ("PASS", "FAIL") and report["cases"].keys() <= set(labels)
            and (report["status"] != "PASS" or all(item["status"] == "REPLAYED" for item in cases.values())),
            "incomplete or inconsistent default run")
    return dict(cases=cases, producer_status=report["status"], judge_sha256=judge,
                producer_failure=report.get("failure_class"), original_error=report.get("error"),
                source_sha256=rt.digest(directory / "source.json"), plan_sha256=rt.digest(directory / "plan.json"),
                result_sha256=rt.digest(directory / "result.json"), formal_verdict=False, runtime="NOT_RUN")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--design-dir", type=Path, default=DESIGN)
    parser.add_argument("--plan", type=Path, help="JSON list of preregistered RT requests")
    parser.add_argument("--profile", type=Path, help="ordinary stage and tri-state feature facts (JSON)")
    parser.add_argument("--evidence", type=Path, help="default signed RT evidence directory")
    parser.add_argument("--require-full-default", action="store_true", help="require all three registered boots")
    parser.add_argument("--index", action="store_true", help="include the complete routed index")
    args = parser.parse_args()
    report = {"formal_verdict": False, "runtime": "NOT_RUN"}
    try:
        catalog = load_design(args.design_dir)
        report.update(status="STATIC_INDEX_CHECKED", source=checkout(), design_manifest_sha256=MANIFEST,
                      counts={key: len(rows) for key, rows in catalog.items()},
                      legacy_references=legacy_bindings(catalog["interfaces"]),
                      verification_fields=Counter(r["field"] for r in catalog["verification"].values()),
                      case_roles=Counter(r["role"] for r in catalog["cases"].values()),
                      evidence_kinds=Counter(r["evidence_kind"] for r in catalog["obligations"].values()),
                      gate_roles=Counter(g["role"] for r in catalog["obligations"].values()
                                         for g in r["consumer_gates"]),
                      profile_models=Counter(r["model"] for r in catalog["pointers"].values()),
                      probe_references=sum(len(r["probe_contracts"]) for r in catalog["variants"].values()),
                      ci={key: os.environ.get(key) for key in
                          ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB", "RT_INPUTS_ATTEMPT")})
        if args.index:
            report["index"] = catalog
        if args.plan:
            requests = json.loads(args.plan.read_bytes())
            report["selections"] = resolve_plan(catalog, requests)
        if args.profile:
            profile = json.loads(args.profile.read_bytes())
            report["ordinary"] = select_slices(catalog, profile["stage"], profile["facts"],
                                               exclusion_sources=profile.get("exclusion_sources"))
        require(not args.require_full_default or args.evidence, "--require-full-default requires --evidence")
        if args.evidence:
            report["diagnostic"] = replay_default(args.evidence, args.require_full_default)
    except (OSError, ValueError, KeyError, IndexError, TypeError, csv.Error, subprocess.SubprocessError) as error:
        report.update(status="INVALID_INPUT", error=str(error))
        print(json.dumps(report, indent=2))
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return int(report.get("diagnostic", {}).get("producer_status") == "FAIL")


if __name__ == "__main__":
    raise SystemExit(main())
