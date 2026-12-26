"""Read-only R7.12 evidence bridge; exact design inputs, no runtime promotion."""
from collections import Counter
import csv
import hashlib
import io
import json
from pathlib import Path
import sys

if __package__:
    from . import verify_r710_implementation_binding as legacy
else:
    import verify_r710_implementation_binding as legacy

DESIGN = Path("docs/design/v0.4/r7.12")
RT = "verification/rt/"
# Reviewed original Git blob identities. Markdown-only mirror formatting does
# not change these source inputs. SHA-256 pins accompany the original Git IDs.
PINS = {
    "r712_schema.json": "bf248c06e253f549cfb578dcc137a02f9ec59fa7",
    "r711_schema.json": "ae7470ff9808bf23e5b524fd8c91a6f7366a66fb",
    "r710_schema.json": "9d0bf9356ac1e17d61f1270839cc2407df59bddd",
    "interface_catalog.csv": "00ea2e1dbdc8d27e2aedc24bedd90879f082034e",
    "implementation_map.csv": "a3bf24b17783a481d8d5ccaae6d60531b61f146f",
    "verification_matrix.csv": "4e910e99a35c2403622ea262c67ac56599848c7c",
    "cross_module_cases.csv": "55ea8aa413f80d272fdfa29950ef55a334480cff",
    "profile_parameters.csv": "bc5b5013da5f0fd5e204b1e5cbc37803caa1d45c",
    RT + "CyxiaOS_RT_Verification_Matrix_R1_2.csv": "6ce6d9bbdab286a5f8cc00683b77bf1352c2ee7e",
    RT + "CyxiaOS_RT_Evidence_Plan_R1_2.json": "a1e6b87250c605e1d6af335653cfe6cb325f2141",
    RT + "CyxiaOS_RT_Profile_Candidate_R1_2.json": "48aa944980f19ea6774a1ab3658e616a2c743fc4",
    RT + "CyxiaOS_RT_Parallel_Profile_Candidate_R1_2.json": "c777caaf6eeb60621e1e76fb97b142b04dfaed76",
}
SHA256_PINS = {
    'r712_schema.json': 'ac43bec88a34c6d4a9c62e14d790e274a0bcb7d77dc7b11acd6c4d0802b02943',
    'r711_schema.json': 'ed674fe3eba92332752991d7501a3bf098c9d8582230eb1e1db85e0d7539571a',
    'r710_schema.json': '87d2c74a1589c1ad53e9c671a4320a1961fa7bd6f679025cd6d1a0fdb572f399',
    'interface_catalog.csv': 'c4c2103367ac969b5f20624da32ed4f060659d18a267851aab5b23a8a33d37f9',
    'implementation_map.csv': 'e3d705c0965b625a1ad31c681a08d7fe627048b38cb07568f7805f10b6bed095',
    'verification_matrix.csv': 'b9ef3161b9673e260cd0357e0ba8e4b4469e54747a5648a9bafb6c5312156981',
    'cross_module_cases.csv': '3ccdb10e7994521ba856d246d11979ae22660ca4333d4a1be37ddd3d67cfbafc',
    'profile_parameters.csv': '095c24353bd7f96ad26bddee226fa660ff756d379109e375d5bb6f04c283e918',
    'verification/rt/CyxiaOS_RT_Verification_Matrix_R1_2.csv': '141eb6589aed1199cd73dff067c07e0a12d268dbfc6d622f5f7d186d5e1b1f35',
    'verification/rt/CyxiaOS_RT_Evidence_Plan_R1_2.json': '7e148a6609ffb6ffa0d7d67479b51a1bbc4646b959fe35c7e5dd69bd609c6467',
    'verification/rt/CyxiaOS_RT_Profile_Candidate_R1_2.json': '154a6bf86803bb6f43a16c3695874857573c893abc0166e2fb1c249861f7bbaa',
    'verification/rt/CyxiaOS_RT_Parallel_Profile_Candidate_R1_2.json': 'ef458db385c5a1a40b1c020de92610215b0fda304d3dafac4bd2cc5a024835da',
}


class Invalid(ValueError):
    pass


def need(ok, label):
    if not ok:
        raise Invalid(label)


def keyed(rows, field):
    result = {}
    for row in rows:
        k = row[field]
        need(k not in result, f"duplicate {field}: {k}")
        result[k] = row
    return result


def pointer(obj, path):
    need(path.startswith("/"), "invalid JSON pointer")
    for token in path.split("/")[1:]:
        token = token.replace("~1", "/").replace("~0", "~")
        obj = obj[int(token)] if isinstance(obj, list) else obj[token]
    return obj


def validate(files):
    def j(name):
        return json.loads(files[name])

    def t(name, key):
        return keyed(csv.DictReader(io.StringIO(files[name].decode("utf-8-sig"), newline="")), key)

    d = j("r712_schema.json")
    plan = j(RT + "CyxiaOS_RT_Evidence_Plan_R1_2.json")
    matrix = t(RT + "CyxiaOS_RT_Verification_Matrix_R1_2.csv", "test_id")
    interfaces = t("interface_catalog.csv", "interface_id")
    packages = t("implementation_map.csv", "work_package")
    verification = t("verification_matrix.csv", "candidate_test_id")
    cross = t("cross_module_cases.csv", "case_id")
    groups = t("profile_parameters.csv", "parameter_group")
    slices = keyed([x for row in packages.values()
                    for x in json.loads(row["r710_effective_slices"])], "key")
    cases = d["case_bridges"]
    obligations = keyed(plan["obligations"], "obligation_id")
    bridges = keyed(d["obligation_bridges"], "obligation_id")
    need(d["revision"] == "R7.12" and d["runtime"] == "NOT_RUN"
         and d["formal_verdict"] is False and d["actual_registry"] is None
         and d["actual_judge"] is None and d["new_formal_ids"] == 0,
         "design cannot claim actual result")
    need(tuple(map(len, (interfaces, packages, slices, verification, cross,
                         groups, matrix, obligations))) == (89, 60, 115, 527, 502, 60, 66, 278),
         "original counts")
    need(set(cases) == set(matrix) and set(bridges) == set(obligations), "original ID sets")
    for cid, bridge in cases.items():
        row = matrix[cid]
        need(bridge["case_id"] == cid and bridge["scope"] == row["configuration_result_scope"]
             and bridge["case_specific_criterion"] == row["pass_criterion"]
             and bridge["entitlement_is_observation_not_selector"] is True, "case identity " + cid)
        need({x["owner"] for x in bridge["links"]} == set(row["owner"].split("/")),
             "owner coverage " + cid)
        for link in bridge["links"]:
            sl = slices.get(link["slice"])
            need(sl is not None and (sl["owner"], sl["wp"], sl["stage"]) ==
                 (link["owner"], link["work_package"], link["engineering_stage"])
                 and link["binding"] == "UNBOUND"
                 and link["ordinary_slice_scope_not_rt_selector"] is True, "owner anchor " + cid)
    for oid, bridge in bridges.items():
        original = obligations[oid]
        need(all(bridge[k] == original[k] for k in
                 ("case_id", "scope_profile_id", "configuration_result_scope", "producer_stage"))
             and bridge["source_owner"] == original["owner"], "obligation identity " + oid)
        case = cases[original["case_id"]]
        need(bridge["rt_work_package"] == case["original_rt_wp"]
             and set(bridge["producer_binding_anchors"]) ==
             {x["slice"] for x in case["links"] if x["owner"] in original["owner"].split("/")},
             "obligation anchors " + oid)
        need([x["gate"] for x in bridge["consumer_gates"]] == original["consumer_gates"],
             "gate identity " + oid)
        for gate in bridge["consumer_gates"]:
            source = plan["consumer_gates"][gate["gate"]]
            role = ("SAME_STAGE_EXIT" if gate["stage"] == original["producer_stage"]
                    else "MATCHED_PRIOR_EVIDENCE_AT_CONSUMER")
            need(gate["stage"] == source["stage"] and gate["purpose"] == source["purpose"]
                 and gate["role"] == role and gate["actual_evidence"] is None,
                 "gate-role/result " + oid)
        entry, exit_ = bridge["entry"], bridge["exit"]
        need(entry["not_future_result"] is True and entry["actual_profile"] is None
             and entry["actual_judge"] is None and exit_["actual_result"] is None
             and exit_["runtime"] == "NOT_RUN", "entry/exit " + oid)

    expected = {}
    for filename, model in (("CyxiaOS_RT_Profile_Candidate_R1_2.json", "SERIAL_V1"),
                            ("CyxiaOS_RT_Parallel_Profile_Candidate_R1_2.json", "PARALLEL_DAG_V1")):
        name = RT + filename
        obj = j(name)
        for record in obj["unbound_fields"]:
            key = model + ":" + record["json_pointer"]
            need(key not in expected, "duplicate profile pointer")
            expected[key] = (name, obj, record)
    ptrs = keyed([dict(x, key=x["model"] + ":" + x["pointer"])
                  for x in d["profile_pointer_bridges"]], "key")
    need(set(ptrs) == set(expected) and len(ptrs) == 195, "profile pointer identity")
    for key, bridge in ptrs.items():
        name, obj, raw = expected[key]
        need(bridge["source"] == name and bridge["source_record"] == raw
             and bridge["consumer_gate_original"] == raw["consumer_gate"]
             and pointer(obj, bridge["pointer"]) is None and bridge["group"] in groups
             and bridge["status"] == "UNBOUND" and bridge["not_future_result"] is True
             and all(bridge[k] is None for k in
                     ("source_value", "actual_binding", "actual_units", "clock_domain", "generation")),
             "profile input " + key)

    roles = Counter()
    for key, row in verification.items():
        sel = json.loads(row["r712_consumer"])
        field = sel["field"]
        need(field in ("r710_proof_graph", "r711_proof_graph"), "proof field " + key)
        q = json.loads(row[field])
        roles[sel["role"]] += 1
        need(q["row_id"] == key and q["status"] == "NOT_RUN"
             and q["actual_registry"] is None and q["actual_judge"] is None,
             "verification identity " + key)
        if key in matrix:
            need(field == "r711_proof_graph" and sel["case_bridge"] == key
                 and q["original_matrix"] == matrix[key]
                 and q["proofs"] == [obligations[z] for z in plan["case_index"][key]],
                 "RT proof selection " + key)
        else:
            need(field == "r710_proof_graph" and q["role"] != "MISSING_ATOMIC_PLAN",
                 "non-RT proof selection " + key)
    need(roles == {"RT_ORIGINAL_ATOMIC": 66, "NON_RT_INHERITED": 461}, "verification roles")
    need(Counter(json.loads(row["r712_consumer"])["role"] for row in cross.values()) ==
         {"NON_RT_INHERITED": 498, "MIXED_DESIGN_CANDIDATE": 4}, "case roles")
    need(all(row["implementation_symbol"] == "UNBOUND" for row in interfaces.values()),
         "authoritative design must remain unbound")
    return interfaces


def check(root):
    root = Path(root)
    d = root / DESIGN
    report = {"revision": "R7.12", "static_bridge_status": "SOURCE_NOT_PRESENT",
              "runtime": "NOT_RUN", "formal_verdict": False, "actual_registry": None,
              "actual_judge": None, "current_bindings": [], "historical_narrow_refs": [],
              "historical_status": "NOT_VERIFIED", "missing_sources": [], "errors": []}
    if not d.is_dir():
        report["missing_sources"] = list(PINS)
        return report
    report["missing_sources"] = [p for p in PINS if not (d / p).is_file()]
    try:
        need(not report["missing_sources"], "partial R7.12 source")
        files = {p: (d / p).read_bytes() for p in PINS}
        for name, raw in files.items():
            blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            need(blob == PINS[name] and hashlib.sha256(raw).hexdigest() == SHA256_PINS[name],
                 "source identity mismatch " + name)
        interfaces = validate(files)
        report["current_bindings"] = [{"interface_id": key, "owner": row["owner"],
                                        "status": "UNBOUND", "runtime": "NOT_RUN"}
                                       for key, row in interfaces.items()]
        report["counts"] = {"interface_rows": 89, "RT_cases": 66, "RT_obligations": 278,
                            "profile_pointers": 195, "new_formal_ids": 0}
        report["source_sha256"] = {p: hashlib.sha256(raw).hexdigest() for p, raw in files.items()}
        report["static_bridge_status"] = "STATIC_BRIDGE_OK"
    except (OSError, ValueError, KeyError, TypeError, IndexError) as e:
        report["static_bridge_status"] = "INVALID_SOURCE_OR_BRIDGE"
        report["errors"].append(str(e))
        return report
    try:
        old = legacy.check(root)
        if old["ok"]:
            with (root / legacy.LEDGER_REL).open(encoding="utf-8-sig", newline="") as fp:
                for row in csv.DictReader(fp):
                    if row["binding_status"] == "BOUND" and row["verification_status"] == "NOT_RUN":
                        report["historical_narrow_refs"].append({
                            "status": "HISTORICAL_NARROW", "interface_id": row["interface_id"],
                            "owner": row["owner"], "symbol": row["implementation_symbol"],
                            "source": row["source_path"], "sha256": row["source_sha256"],
                            "scope": row["notes"], "runtime": "NOT_RUN"})
            report["historical_status"] = "VERIFIED_HISTORICAL_NARROW"
        else:
            report["legacy_guard_errors"] = old["errors"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        report["legacy_guard_errors"] = [str(e)]
    return report


if __name__ == "__main__":
    result = check(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[1])
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(0 if result["static_bridge_status"] == "STATIC_BRIDGE_OK" else 1)
