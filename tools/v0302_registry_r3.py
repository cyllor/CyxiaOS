"""Project the R3 registry delta from its original, locally pinned Markdown."""
from pathlib import Path
import re

from . import design_archive
from . import verify_v0302_design_custody as custody
from .verify_v0199_verdicts import strict_json


PACKAGE = Path("docs/design/v0.30.2-attachment-r3-cdcf")
DESIGN_COMMIT = "b06c713e544daf81187bd61d62436b00780cc599"
MANIFEST_SHA256 = "d8522346807d2b1a42b2e1b8a3e41505cb3b15d1feb6734d84ec2af47459daa6"
REVISION = "attachment-r3-cdcf"
MAPPING = "02_复核附件/文档映射.json"
NAVIGATION = "02_复核附件/新增验收矩阵.md"
CASE_ID = re.compile(r"(?:CDCF-T|V302-DB)[0-9]{2}")

# Development input profiles for the assertions in F08 §8.11A.10 and F15
# §11.13. Numeric limits, deployment applicability and formal judges are
# supplied when G1 is frozen; a source assertion alone can never issue PASS.
INPUTS = {
    "CDCF-T01": ["bus_enumeration", "hardware_revision", "registrations", "binding_result"],
    "CDCF-T02": ["upstream_source_and_api", "execution_context", "ordered_differential_vectors"],
    "CDCF-T03": ["source_closure", "interface_and_language_policy", "rejected_build_or_load"],
    "CDCF-T04": ["package_and_firmware_bytes", "licenses", "authorized_configuration", "identity"],
    "CDCF-T05": ["function_generation", "old_and_new_owner", "revocation_and_reuse_interleaving"],
    "CDCF-T06": ["domain_and_authority", "register_range_width_and_mask", "observed_register_effects"],
    "CDCF-T07": ["pinned_pages_and_mapping", "scatter_gather_and_mask", "direction_and_cache_sync"],
    "CDCF-T08": ["original_request", "outstanding_dma", "exit_timeout_or_reset", "pins_and_credits"],
    "CDCF-T09": ["original_queue_generation", "duplicate_late_or_invalid_completions", "initialized_ranges"],
    "CDCF-T10": ["irq_allowed_and_cpu_topology", "route_generation", "delivery_ack_and_register_trace"],
    "CDCF-T11": ["old_and_new_binding", "update_or_unplug", "submit_irq_and_reset_interleavings"],
    "CDCF-T12": ["ordinary_pool_exhaustion", "physical_and_authority_ledgers", "reserved_completion_and_recovery"],
    "CDCF-T13": ["cold_detached_image", "loaded_packages", "device_io_and_recovery", "local_decision"],
    "CDCF-T14": ["attachment_session_switch", "accepted_io", "doorbell_trace", "outstanding_dma"],
    "CDCF-T15": ["advice_or_driver_request", "actual_authority", "hardware_completion_and_disposition"],
    "CDCF-T16": ["isolation_group_and_identity", "mapping_invalidation", "reset_and_bypass_observations"],
    "CDCF-T17": ["original_write_and_flush", "power_loss_or_torn_write", "durable_state_and_snapshot"],
    "CDCF-T18": ["configuration_and_capacity_versions", "update_or_rollback", "old_obligations_and_revocations"],
    "CDCF-T19": ["isa_and_platform", "single_multi_and_sparse_cpus", "eligibility_and_measured_budget"],
    "CDCF-T20": ["paired_backend_and_workload", "correct_completions_and_failures", "raw_latency_cpu_memory_and_copy_cost"],
    "V302-DB01": ["fast_and_slow_paths", "same_authority_state_and_deadline", "call_graph_and_completion"],
    "V302-DB02": ["cached_admission", "revocation_reuse_and_configuration", "shared_gate_order"],
    "V302-DB03": ["original_request_key", "fast_to_slow_handoff", "deadline_and_resource_charges"],
    "V302-DB04": ["shards_and_ancestor_quotas", "physical_capacity", "cpu_migration_and_budget"],
    "V302-DB05": ["exhausted_ordinary_resources", "model_or_controller_failure", "reserved_completion_and_recovery"],
    "V302-DB06": ["cold_detached_packages", "local_services", "shadow_and_assisted_decisions"],
    "V302-DB07": ["scope_capability_and_epoch", "six_subsystem_proof_types", "actual_effects"],
    "V302-DB08": ["paired_reference_and_fast_paths", "same_configuration_and_completion", "raw_costs_by_control_mode"],
}


def read_source(root, name):
    root = design_archive.archived_root(root)
    path = root / PACKAGE / name
    custody.require(path.resolve() == root.resolve() / PACKAGE / name, "linked R3 registry input")
    return path.read_bytes()


def table_rows(raw, *, navigation=False):
    result = {}
    for line in raw.decode("utf-8").splitlines():
        if not line.startswith(("| CDCF-T", "| V302-DB")):
            continue
        parts = [part.strip() for part in line.split("|")]
        custody.require(len(parts) == (6 if navigation else 5) and parts[0] == parts[-1] == "",
                        "invalid R3 registry row")
        test_id, assertion, symbols = parts[1], parts[-3], parts[-2].split(",")
        custody.require(CASE_ID.fullmatch(test_id) and test_id not in result and assertion
                        and set(symbols) <= {"S", "M", "Q", "A"} and len(set(symbols)) == len(symbols)
                        and (not navigation or parts[2] == "NOT_RUN"), "invalid R3 assertion or proof")
        result[test_id] = assertion, symbols
    return result


def extend(root, registry, proof_classes):
    manifest_raw = read_source(root, custody.MANIFEST)
    custody.require(custody.digest(manifest_raw) == MANIFEST_SHA256, "R3 manifest digest mismatch")
    manifest = custody.parse_manifest(manifest_raw)

    def checked(name):
        raw = read_source(root, name)
        custody.require(custody.digest(raw) == manifest.get(name), f"R3 source digest mismatch: {name}")
        return raw

    mapping = strict_json(checked(MAPPING))
    parent = mapping["revision_source"]
    inherited_ids = mapping["original_stable_test_ids"] + mapping["retained_v302_test_ids"] + mapping["added_attachment_test_ids"]
    rows = {row["id"]: row for row in registry["cases"]}
    navigation = table_rows(checked(NAVIGATION), navigation=True)
    custody.require(mapping["document_revision"] == REVISION and mapping["status"] == registry["status"]
                    and parent["document_revision"] == registry["document_revision"]
                    and parent["manifest_sha256"] == registry["design_manifest_sha256"]
                    and mapping["gates"]["G0"] == registry["G0"] and mapping["gates"]["G1"] == registry["G1"]
                    and mapping["candidate_new_ids_status"] == registry["runtime_status"] == "NOT_RUN"
                    and custody.same_ids(inherited_ids, rows) and set(INPUTS).isdisjoint(rows)
                    and custody.same_ids(mapping["candidate_new_ids"], INPUTS) and navigation.keys() == INPUTS.keys(),
                    "R3 manifest does not extend the declared R2 cases and gate states")
    documents = {d["id"]: d for d in mapping["documents"]}
    for module, prefix, section in [("F08", "CDCF-T", "8.11A.10"), ("F15", "V302-DB", "11.13")]:
        document = documents[module]
        name = document["source_markdown"]
        raw = checked(name)
        source = (design_archive.archived_root(root) / custody.DESIGN / name).read_bytes()
        custody.require(custody.digest(source) == document["source_markdown_sha256"]
                        and custody.digest(raw) == document["target_markdown_sha256"],
                        f"R3 {module} differs from the verified R2 text or its pinned R3 extension")
        cases = table_rows(raw)
        custody.require(cases == {i: v for i, v in navigation.items() if i.startswith(prefix)},
                        f"R3 {module} declarations disagree with the navigation table")
        for key, (assertion, labels) in cases.items():
            rows[key] = {
                "id": key, "source_module": module, "source_path": (PACKAGE / name).as_posix(),
                "source_section": section, "introduced_in": f"v0.30.2-{REVISION}",
                "semantic_revision": f"v0.30.2-{REVISION}", "assertion": assertion,
                "assertion_sha256": custody.digest(assertion.encode("utf-8")),
                "declared_proof_symbols": labels, "declared_proof_classes": [proof_classes[i] for i in labels],
                "input_profile": INPUTS[key], "runtime_status": "NOT_RUN",
            }
    return {
        **registry,
        "document_revision": REVISION,
        "source_commit": parent["commit"],
        "design_commit": DESIGN_COMMIT,
        "design_manifest_sha256": MANIFEST_SHA256,
        "f15_sha256": documents["F15"]["target_markdown_sha256"],
        "inherited_registry_source": {k: registry[k] for k in (
            "document_revision", "source_commit", "design_manifest_sha256", "f15_sha256")},
        "r3_judge": {
            "source_section": "F15 §11.13",
            "criterion": "assertion",
            "required_run_identity": ["source_commit", "elf_sha256", "configuration_and_profile",
                                      "schema_version", "test_id", "proof_class", "raw_evidence_refs"],
            "physical_proof_scope": "ARCH_A53 applies to the declared A53 profile; other architectures require their own approved proof class.",
            "frozen_judge": None, "frozen_thresholds": None,
        },
        "cases": [rows[key] for key in sorted(rows)],
    }
