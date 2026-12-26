"""Materialize the frozen R7.12 §19 index without running code from a design directory."""
from collections import Counter
import csv
from hashlib import sha256
import io
import json


# PR #447 at 13d4d0e658e8013f5ef83e234fc51ea8b99880cd. Update with the consumer
# contract when adopting another revision. Never use a mutable branch as its identity.
MANIFEST = "cb6c71048bbb7a001db0bbd904bd830c289b92ca3ae5708f2ed0f3cdf1a6a4f9"
COMMON = {"rt.release", "rt.cpu", "rt.deadline", "rt.supply", "rt.outcome"}
VARIANTS = {
    "B02:CPU": ("01", "rt.dispatch"),
    "B02:STOP": ("04", "rt.stop"),
    "B06:IO_DEVICE": ("03", "rt.device"),
    "B06:STOP_DEVICE": ("04", "rt.stop"),
    "EB03:MEM": ("02", "rt.memory"),
    "EB04:THERMAL": ("03", "rt.thermal"),
    "EB09:CPU_DESKTOP": ("01", "rt.display"),
    "EB09:IO_DESKTOP": ("03", "rt.transport"),
}


def require(valid, context):
    if not valid:
        raise ValueError(context)


def unique(rows, key):
    result = {}
    for row in rows:
        identity = row[key]
        require(identity and identity not in result, f"missing/duplicate {key}: {identity}")
        result[identity] = row
    return result


def checked_inputs(directory):
    raw = (directory / "manifest.json").read_bytes()
    require(sha256(raw).hexdigest() == MANIFEST, "manifest.json does not match R7.12")
    files = {}
    for name, entry in unique(json.loads(raw)["files"], "path").items():
        data = (directory / name).read_bytes()
        require(len(data) == entry["bytes"] and sha256(data).hexdigest() == entry["sha256"],
                f"design identity mismatch: {name}")
        files[name] = data
    return files


def check_variant(key, variant):
    suffix, special = VARIANTS[key]
    probes = unique(variant["probe_contracts"], "probe_id")
    require(variant["case_id"] == "R711-RT-MIX-" + suffix and
            variant["variant"] == key.split(":")[1] and set(probes) == COMMON | {special},
            f"incorrect mixed probe set: {key}")
    for name, probe in probes.items():
        require(probe["owner"] and probe["unit"] and probe["semantics"] and
                probe["state"] == "UNBOUND" and all(probe[field] is None for field in
                ("actual_probe", "clock_domain", "clock_error_bound", "quality", "threshold", "minimum_samples")),
                f"invalid mixed probe: {key}/{name}")


def profile_pointers(files, schema, groups, slices):
    pointers = {}
    for model, filename in (("SERIAL_V1", "CyxiaOS_RT_Profile_Candidate_R1_2.json"),
                            ("PARALLEL_DAG_V1", "CyxiaOS_RT_Parallel_Profile_Candidate_R1_2.json")):
        source = "verification/rt/" + filename
        profile = json.loads(files[source])
        conditions = profile["unbound_field_applicability"]["conditional_fields"]
        for pointer, record in unique(profile["unbound_fields"], "json_pointer").items():
            value = profile
            for part in pointer.split("/")[1:]:
                value = value[int(part)] if isinstance(value, list) else value[part]
            require(value is None, f"unexpected profile value: {model}:{pointer}")
            pointers[model + ":" + pointer] = (source, record, conditions.get(pointer))
    result = {}
    for row in schema["profile_pointer_bridges"]:
        key = row["model"] + ":" + row["pointer"]
        source, record, condition = pointers.pop(key)
        require(row["source"] == source and row["source_record"] == record and
                row["conditional_scope"] == condition and row["consumer_gate_original"] == record["consumer_gate"]
                and key in groups[row["group"]]["rt_pointer_refs"] and row["anchor_slices"]
                and set(row["anchor_slices"]) <= slices.keys() and row["not_future_result"]
                and row["phase"] in ("DIRECT_INPUT_IF_CONSUMED", "RESULT_OR_PRIOR_INPUT_BY_ORIGINAL_GATE")
                and row["status"] == "UNBOUND" and all(row[k] is None for k in
                ("actual_units", "actual_binding", "source_value", "generation", "clock_domain")), key)
        result[key] = row
    require(not pointers and len(result) == 195, "incomplete RT pointer bridges")
    return result


def rt_obligations(plan, matrix, schema, slices):
    cases = schema["case_bridges"]
    require(cases.keys() == matrix.keys() == plan["case_index"].keys() and len(cases) == 66,
            "RT case index mismatch")
    for key, case in cases.items():
        source = matrix[key]
        owners = set(source["owner"].split("/"))
        require(case["case_id"] == key and case["original_matrix_topic"] == source["topic"] and
                case["scope"] == source["configuration_result_scope"] and
                case["case_specific_criterion"] == source["pass_criterion"] and
                set(case["original_owners"]) == owners == {link["owner"] for link in case["links"]},
                f"RT criterion mismatch: {key}")
        for link in case["links"]:
            target = slices[link["slice"]]
            require(target["owner"] == link["owner"] and target["wp"] == link["work_package"]
                    and target["stage"] == link["engineering_stage"]
                    and link["ordinary_slice_scope_not_rt_selector"] is True, key)
    originals = unique(plan["obligations"], "obligation_id")
    result = unique(schema["obligation_bridges"], "obligation_id")
    require(len(result) == 278 and result.keys() == originals.keys(), "RT obligation index mismatch")
    for key, bridge in result.items():
        origin = originals[key]
        case = cases[origin["case_id"]]
        require(all(bridge[k] == origin[k] for k in ("case_id", "producer_stage", "scope_profile_id",
                                                   "configuration_result_scope")) and
                bridge["source_owner"] == origin["owner"] and bridge["rt_work_package"] == case["original_rt_wp"]
                and [x["gate"] for x in bridge["consumer_gates"]] == origin["consumer_gates"]
                and bridge["entry"]["not_future_result"] and origin["result"]["status"] == "NOT_RUN", key)
        for gate in bridge["consumer_gates"]:
            stage = plan["consumer_gates"][gate["gate"]]["stage"]
            role = ("SAME_STAGE_EXIT" if stage == origin["producer_stage"]
                    else "MATCHED_PRIOR_EVIDENCE_AT_CONSUMER")
            require(gate["stage"] == stage and gate["role"] == role, f"wrong entry/exit role: {key}")
        scope = plan["scope_profiles"][origin["scope_profile_id"]]
        result[key] = dict(bridge, evidence_kind=origin["evidence_kind"],
                           criterion_revision=origin["criterion_revision"],
                           required_identity_fields=scope["required_identity_fields"])
    return originals, result


def load_design(directory):
    files = checked_inputs(directory)

    def table(stem, key):
        text = io.StringIO(files[stem + ".csv"].decode("utf-8-sig"), newline="")
        return unique(csv.DictReader(text), key)

    def consume(table_name, key, field):
        for name, row in table(table_name, key).items():
            role = json.loads(row["r712_consumer"])
            require(role["field"] == field, f"wrong {table_name} consumer: {name}")
            yield name, role, json.loads(row[field]), row

    schema = json.loads(files["r712_schema.json"])
    inherited = json.loads(files["r710_schema.json"])
    features = dict(inherited["feature_facts"], CPU=inherited["CPU"])
    plan = json.loads(files["verification/rt/CyxiaOS_RT_Evidence_Plan_R1_2.json"])
    matrix = table("verification/rt/CyxiaOS_RT_Verification_Matrix_R1_2", "test_id")
    work = list(consume("implementation_map", "work_package", "r710_effective_slices"))
    packages = {key: dict(role, slices=[s["key"] for s in selected])
                for key, role, selected, _ in work}
    slices = unique((s for _, _, selected, _ in work for s in selected), "key")
    originals, obligations = rt_obligations(plan, matrix, schema, slices)
    groups, fields = {}, []
    for key, role, entries, _ in consume("profile_parameters", "parameter_group", "r710_field_contract"):
        groups[key] = role
        fields.extend(entries)
    pointers = profile_pointers(files, schema, groups, slices)
    interfaces = {}
    for key, role, item, row in consume("interface_catalog", "interface_id", "r710_selection_contract"):
        require(item["interface_id"] == key and item["owner"] == row["owner"], key)
        interfaces[key] = dict(item, name=row["candidate_interface"], rt_semantic_refs=role["rt_semantic_refs"])
    associations = schema["semantic_interface_associations"]
    require({name for item in interfaces.values() for name in item["rt_semantic_refs"]} == associations.keys(),
            "missing RT interface association")
    for name, relation in associations.items():
        linked = {key for key, entry in interfaces.items() if name in entry["rt_semantic_refs"]}
        require(relation["status"] == "UNBOUND" and relation["actual_operations"] is None
                and set(relation["candidate_interface_ids"]) == linked, f"semantic interface mismatch: {name}")
    requirements = {}
    for key, row in table("requirements_traceability", "requirement").items():
        route = json.loads(row["r712_consumer"])
        expected = "r711_rt_relation" if key.startswith("RT-R") else "r710_relation"
        require(route["field"] == expected, key)
        requirements[key] = json.loads(row[expected])

    verification = {}
    for key, row in table("verification_matrix", "candidate_test_id").items():
        route = json.loads(row["r712_consumer"])
        rt = key in matrix
        field = "r711_proof_graph" if rt else "r710_proof_graph"
        require(route["field"] == field and route["role"] == ("RT_ORIGINAL_ATOMIC" if rt else "NON_RT_INHERITED"),
                f"wrong proof graph: {key}")
        graph = json.loads(row[field])
        require(graph["row_id"] == key and graph["status"] == "NOT_RUN" and
                graph["actual_registry"] is None and graph["actual_judge"] is None, key)
        if rt:
            require(route["case_bridge"] == key and graph["original_matrix"] == matrix[key] and
                    graph["proofs"] == [originals[o] for o in plan["case_index"][key]], key)
        else:
            require(graph["role"] != "MISSING_ATOMIC_PLAN", key)
        verification[key] = dict(graph, field=field)

    metrics, variants, benchmarks = [], {}, {}
    for key, role, profile, _ in consume("benchmark_profiles", "id", "r710_metric_contract"):
        available = unique(profile["metrics"], "metric_id")
        benchmarks[key] = dict(role, metrics=list(available))
        metrics.extend(available.values())
        mixed = schema["mixed_benchmarks"].get(key, [])
        require(role["rt_variants"] == [v["variant"] for v in mixed], key)
        for item in mixed:
            name = key + ":" + item["variant"]
            require(name in VARIANTS and name not in variants and item["original_metric_ids"] and
                    set(item["original_metric_ids"]) <= available.keys(), name)
            check_variant(name, item)
            variants[name] = item
    require(variants.keys() == VARIANTS.keys(), "mixed variant collection")
    cases = {}
    for key, row in table("cross_module_cases", "case_id").items():
        route = json.loads(row["r712_consumer"])
        refs = {k for k, v in variants.items() if v["case_id"] == key}
        require(set(route["benchmark_variants"]) == refs, key)
        if refs:
            require(route["role"] == "MIXED_DESIGN_CANDIDATE" and
                    route["field"] == "r712_schema.mixed_benchmarks" and row["status"] == "NOT_RUN", key)
        else:
            require(route["role"] == "NON_RT_INHERITED" and route["field"] == "r710_selection", key)
            route["selection"] = json.loads(row[route["field"]])
            require(route["selection"]["case_id"] == key, key)
        cases[key] = route
    require(Counter(v["role"] for v in cases.values()) ==
            {"NON_RT_INHERITED": 498, "MIXED_DESIGN_CANDIDATE": 4}, "wrong cross-case split")
    audit = {key: row["r712_status"] for key, row in table("audit_closure_matrix", "finding_id").items()}
    return dict(verification=verification, cases=cases, obligations=obligations, pointers=pointers,
                case_bridges=schema["case_bridges"], semantic_interfaces=associations,
                variants=variants, requirements=requirements, interfaces=interfaces, slices=slices,
                work_packages=packages, benchmarks=benchmarks, parameter_groups=groups, audit=audit,
                features=features, fields=unique(fields, "key"), metrics=unique(metrics, "metric_id"))


def predicate(expr, facts):
    """The inherited predicate algebra keeps unknowns distinct from false."""
    if "fact" in expr:
        return facts.get(expr["fact"])
    if "not" in expr:
        value = predicate(expr["not"], facts)
        return None if value is None else not value
    op, terms = next(iter(expr.items()))
    require(op in ("any", "all"), "unknown predicate")
    decisive = op == "any"
    values = [predicate(term, facts) for term in terms]
    if decisive in values:
        return decisive
    return None if None in values else not decisive


def select_slices(catalog, stage, facts, *, exclusion_sources=None):
    """Resolve only ordinary slices. RT semantic anchors do not enable features."""
    require(stage in ("M0", "M1", "M2", "M3", "M4", "M5"), "unknown engineering stage")
    slices = catalog["slices"]
    # Direct consumption is an edge fact, never a feature or a way to waive
    # a required contract. Only the declared pairs have such a predicate.
    consumption = {f"actual_consumes:{key}:{edge['slice']}"
                   for key, item in slices.items() for edge in item["contracts"]
                   if edge["necessity"] == "CONDITIONAL_DIRECT_CONSUMPTION"}
    require(isinstance(facts, dict) and facts.keys() <= (catalog["features"].keys() | consumption)
            and all(value is None or type(value) is bool for value in facts.values()), "invalid feature facts")
    if exclusion_sources is None:
        exclusion_sources = {}
    require(isinstance(exclusion_sources, dict) and exclusion_sources.keys() <= consumption
            and all(facts.get(name) is False for name in exclusion_sources), "invalid exclusion sources")
    missing = []
    for name, value in facts.items():
        if value is True and name in catalog["features"]:
            for parent in catalog["features"][name].get("parents", []):
                require(facts.get(parent) is not False, f"{name} requires {parent}")
                if facts.get(parent) is None:
                    missing.append([name, parent])
    states = {key: predicate(item["selection"], facts)
              for key, item in slices.items() if item["stage"] <= stage}
    selected = [k for k, v in states.items() if v is True]
    edges, pending, excluded = [], [], {}
    for key in selected:
        for edge in slices[key]["contracts"]:
            condition = predicate(edge["when"], facts)
            target = edge["slice"]
            if condition is False:
                if edge["necessity"] != "CONDITIONAL_DIRECT_CONSUMPTION":
                    continue
                name = f"actual_consumes:{key}:{target}"
                source = exclusion_sources.get(name)
                if (isinstance(source, dict) and source.get("owner") == slices[key]["owner"]
                        and all(isinstance(source.get(k), str) and source[k].strip()
                                for k in ("reason", "scope", "source_identity"))):
                    excluded[name] = source
                else:
                    # An unsupported denial of consumption is unknown, even
                    # if the target feature was independently disabled.
                    pending.append([key, target])
                continue
            if condition is None or states.get(target) is None:
                pending.append([key, target])
            else:
                require(states[target] is True and predicate(edge["target_selection"], facts) is True,
                        f"missing required slice: {key} -> {target}")
                edges.append([key, target, edge["role"]])
    return dict(stage=stage, facts=facts, selected=selected, unresolved=[k for k, v in states.items() if v is None],
                missing_parents=missing, dependencies=edges, unresolved_dependencies=pending,
                excluded_dependencies=excluded, exit="NOT_RUN")
