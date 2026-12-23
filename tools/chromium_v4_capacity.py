#!/usr/bin/env python3
"""V4 BrowserProfile capacity revision model (T13 option-A first slice).

This is an offline arithmetic model, not an admission gate and not authority.
It reads the pinned `content_shell` lower bound (the only measured V4 input so
far; full `chrome` is NOT measured) and the compiled baseline observations, and
answers three questions:

  1. What minimum capacity does the measured closure require on each V4 layer
     (objects, assets, bytes, entry span, manifest, container parts, G1 grants,
     page-table leaves/nodes, region slots, per-object metadata)?
  2. What does raising each structural ceiling cost against the *real* compiled
     aggregate metadata budget (576,613 / 589,824 B headroom = 13,211 B)?
  3. What owner decision does the result force before option A can proceed?

Nothing in this module edits a V4 bound, a validator, a profile or a gate. The
`provisional_envelope` block is a rounding policy applied to the measured lower
bound, explicitly NOT_ADMITTED and NOT a substitute for a real `chrome`
measurement.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOWER_BOUND = ROOT / "ports/chromium/v4_lower_bound_content_shell.json"

PAGE_BYTES = 4096
SEGMENT_BYTES = 8 * 1024 * 1024
LEAF_PAGES = 512                     # one 2 MiB page-table leaf over 4 KiB pages
MIDDLE_LEAVES = 512                  # one 1 GiB middle covers 512 leaves
FIXED_TABLE_PAGES_PER_SUBJECT = 5
TABLE_ACCOUNTS = 2                   # owner and child roots share the group budget
GRANT_BYTES_PER_PART = 64
MANIFEST_HEADER_BYTES = 128
MANIFEST_OBJECT_BYTES = 160
KIB = 1024
CONTROL_POOL_KIB = 8192


class CapacityModelError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CapacityModelError(message)


def ceil_div(value, unit):
    return (value + unit - 1) // unit


def next_multiple(value, unit):
    return ceil_div(value, unit) * unit


def load(path=None):
    doc = json.loads(Path(path or LOWER_BOUND).read_text())
    validate(doc)
    return doc


def validate(doc):
    """Reject ambiguous or inconsistent measurements; never coerce them."""
    require(isinstance(doc, dict) and doc.get("schema_version") == 1,
            "Unsupported V4 capacity lower-bound document")
    require(doc.get("status") == "MEASURED_LOWER_BOUND_ONLY"
            and doc.get("authority") == "NONE"
            and doc.get("scope") == "CONTENT_SHELL_MINIMAL_OFFLINE_PACKAGE",
            "Lower bound must stay a measured candidate-only content_shell scope")
    pkg = doc.get("package")
    prov = doc.get("provenance")
    require(isinstance(pkg, dict) and isinstance(prov, dict), "Missing package/provenance block")
    require(prov.get("full_product_measured") is False and prov.get("rss_measured") is False,
            "A full-product or RSS claim cannot be an input to this model")
    require(len(prov.get("closure_sha256", "")) == 64, "Missing measured closure digest")
    integers = ("verified_paths", "distinct_files", "package_elf_paths", "package_bytes",
                "entry_bytes", "startup_paths", "non_elf_assets", "non_elf_assets_bytes",
                "distinct_startup_elf", "distinct_startup_bytes", "entry_load_span_pages",
                "entry_pt_load_segments", "startup_distinct_load_span_pages",
                "elf_path_alias_duplicates",
                "all_elf_span_pages_path_sum", "all_elf_span_pages_distinct",
                "non_startup_elf", "non_startup_elf_span_pages", "entry_leaves_2mib",
                "all_elf_leaves_2mib_upper_bound")
    for key in integers:
        value = pkg.get(key)
        require(isinstance(value, int) and not isinstance(value, bool) and value >= 0,
                "Invalid non-negative integer: " + key)
    require(pkg["entry"].startswith("/app/") and pkg["entry"].endswith("/content_shell"),
            "Lower bound must stay the measured content_shell entry")
    require(pkg["non_elf_assets"] + pkg["package_elf_paths"] == pkg["verified_paths"],
            "Package file partition does not add up")
    require(pkg["distinct_startup_elf"] + pkg["non_startup_elf"]
            + pkg["elf_path_alias_duplicates"] == pkg["package_elf_paths"],
            "Startup/non-startup ELF partition does not add up")
    require(pkg["entry_bytes"] <= pkg["package_bytes"], "Entry larger than package")
    require(pkg["entry_load_span_pages"] <= pkg["startup_distinct_load_span_pages"]
            <= pkg["all_elf_span_pages_distinct"] <= pkg["all_elf_span_pages_path_sum"],
            "Measured page-span ordering is inconsistent")
    require(pkg["entry_leaves_2mib"] == ceil_div(pkg["entry_load_span_pages"], LEAF_PAGES),
            "Entry 2 MiB leaf count disagrees with measured entry span")
    require(pkg["all_elf_leaves_2mib_upper_bound"] >= pkg["entry_leaves_2mib"],
            "All-ELF leaf upper bound is below the entry leaf bound")
    for name in ("entry", "startup", "all_elf", "all_elf_plus_assets"):
        require(isinstance(doc["padded_bundle_bytes"].get(name), int)
                and doc["padded_bundle_bytes"][name] >= pkg["entry_bytes"],
                "Missing padded bundle size: " + name)
    base = doc.get("kernel_baseline")
    require(isinstance(base, dict), "Missing compiled kernel baseline")
    for key in ("kernel_metadata_used", "kernel_metadata_limit", "vm_metadata_used",
                "vm_metadata_limit", "pool_bytes", "page_states_bytes", "continuation_bytes",
                "sparse_pages", "region_slots", "table_path_slots", "page_table_pages",
                "group_table_pages", "object_limit", "fd_limit", "read_bytes", "max_parts",
                "max_container_bytes"):
        value = base.get(key)
        require(isinstance(value, int) and not isinstance(value, bool) and value > 0,
                "Invalid kernel baseline field: " + key)
    require(base["vm_metadata_used"] == base["pool_bytes"] + base["page_states_bytes"]
            + base["continuation_bytes"], "VM metadata charge does not add up")
    require(base["vm_metadata_used"] <= base["vm_metadata_limit"]
            and base["kernel_metadata_used"] <= base["kernel_metadata_limit"],
            "Baseline metadata must satisfy the current gates")
    require(base["page_states_bytes"] == base["sparse_pages"] * doc["measured_struct_bytes"]["page_state_row"],
            "Page-state bytes disagree with measured per-row size")
    require(len(base.get("blockers") or []) == 4 and all(b.startswith(("NATIVE_", "BROWSER_"))
                                                         for b in base["blockers"]),
            "The four NATIVE/physical blockers must remain recorded")
    sizes = doc.get("measured_struct_bytes")
    require(isinstance(sizes, dict) and all(
        isinstance(sizes.get(k), int) and sizes[k] > 0 for k in
        ("page_state_row", "table_node_row", "region_row", "dynamic_state_at_8_objects",
         "per_object_dynamic_state", "lease_slot", "leases_at_8_slots",
         "execution_bridge_slot_word")), "Missing compiled struct probe sizes")
    require(sizes["leases_at_8_slots"] == base["object_limit"] * sizes["lease_slot"]
            + sizes["lease_incarnation_bytes"],
            "Lease size does not agree with the 8-slot baseline")
    limits = doc.get("v4_limits")
    require(isinstance(limits, dict) and all(isinstance(v, int) and v >= 0 for v in limits.values()),
            "Invalid current V4 limits")
    return doc


def derive(doc):
    """Required minima from the measured lower bound; pure arithmetic."""
    pkg = doc["package"]
    sizes = doc["measured_struct_bytes"]
    base = doc["kernel_baseline"]

    parts = {name: ceil_div(value, SEGMENT_BYTES)
             for name, value in doc["padded_bundle_bytes"].items()}
    grants = {name: count * GRANT_BYTES_PER_PART for name, count in parts.items()}

    manifest = {
        "startup_distinct_elf": MANIFEST_HEADER_BYTES + MANIFEST_OBJECT_BYTES * pkg["distinct_startup_elf"],
        "package_elf_paths": MANIFEST_HEADER_BYTES + MANIFEST_OBJECT_BYTES * pkg["package_elf_paths"],
        "elf_plus_asset_records": MANIFEST_HEADER_BYTES + MANIFEST_OBJECT_BYTES * (
            pkg["package_elf_paths"] + pkg["non_elf_assets"]),
    }

    entry_leaves = pkg["entry_leaves_2mib"]
    all_leaves = pkg["all_elf_leaves_2mib_upper_bound"]
    # A leaf path also needs its middle ancestor; the root is one of the five
    # fixed table pages per subject. Entry/holes are contiguous enough for 1-2
    # middles; only a scattered worst case needs one middle per object.
    nodes = {
        "entry_floor": entry_leaves + 1,
        "entry_worst": entry_leaves + 2,
        "all_elf_floor": all_leaves + 1,
        "all_elf_worst": all_leaves + pkg["package_elf_paths"],
    }
    owner_pages = {name: FIXED_TABLE_PAGES_PER_SUBJECT + count for name, count in nodes.items()}
    group_pages = {name: TABLE_ACCOUNTS * FIXED_TABLE_PAGES_PER_SUBJECT + count
                   for name, count in nodes.items()}

    object_floor = pkg["package_elf_paths"]
    per_object_bytes = (sizes["per_object_dynamic_state"] + sizes["lease_slot"]
                        + sizes["execution_bridge_slot_word"])
    leases_at_floor = sizes["leases_at_8_slots"] + (
        object_floor - base["object_limit"]) * sizes["lease_slot"]
    region_floor = pkg["package_elf_paths"] + 2   # every image + main-stack/anonymous slack
    return {
        "parts": parts,
        "g1_file_client_grant_bytes": grants,
        "g1_part_limit_floor": max(parts.values()),
        "manifest_bytes": manifest,
        "manifest_object_limit_floor": object_floor,
        "assets_floor": pkg["non_elf_assets"],
        "startup_elf_floor": pkg["distinct_startup_elf"],
        "startup_bytes_floor": pkg["distinct_startup_bytes"],
        "entry_span_pages_floor": pkg["entry_load_span_pages"],
        "manifest_vm_pages_floor": pkg["startup_distinct_load_span_pages"],
        "all_object_span_pages_floor": pkg["all_elf_span_pages_path_sum"],
        "page_table": {
            "entry_leaves_2mib": entry_leaves,
            "all_elf_leaves_2mib_upper_bound": all_leaves,
            "dynamic_nodes": nodes,
            "owner_table_pages": owner_pages,
            "group_table_pages": group_pages,
            "current": {
                "table_path_slots": base["table_path_slots"],
                "page_table_pages": base["page_table_pages"],
                "group_table_pages": base["group_table_pages"],
            },
            "shortfall": {
                "table_path_slots_vs_entry_floor": nodes["entry_floor"] - base["table_path_slots"],
                "page_table_pages_vs_entry_floor": owner_pages["entry_floor"] - base["page_table_pages"],
                "group_table_pages_vs_all_elf_floor": group_pages["all_elf_floor"]
                - base["group_table_pages"],
            },
        },
        "region_slots_floor": region_floor,
        "per_object_metadata_bytes": per_object_bytes,
        "lease_slot_bytes": sizes["lease_slot"],
        "leases_at_object_floor": leases_at_floor,
        "lease_metadata_guard_floor": next_multiple(leases_at_floor, 256),
        "object_floor": object_floor,
    }


def _row(doc, *, page_slots=0, nodes=0, regions=0, objects=0, label=""):
    """Cost of a structural change against the compiled baseline."""
    base = doc["kernel_baseline"]
    sizes = doc["measured_struct_bytes"]
    page_delta = (page_slots - base["sparse_pages"]) * sizes["page_state_row"] if page_slots else 0
    node_delta = (nodes - base["table_path_slots"]) * sizes["table_node_row"] if nodes else 0
    region_delta = (regions - base["region_slots"]) * sizes["region_row"] if regions else 0
    per_object = (sizes["per_object_dynamic_state"] + sizes["lease_slot"]
                  + sizes["execution_bridge_slot_word"])
    object_delta = (objects - base["object_limit"]) * per_object if objects else 0
    delta = page_delta + node_delta + region_delta + object_delta
    used = base["kernel_metadata_used"] + delta
    return {
        "label": label,
        "page_slots": page_slots or base["sparse_pages"],
        "table_path_slots": nodes or base["table_path_slots"],
        "region_slots": regions or base["region_slots"],
        "object_slots": objects or base["object_limit"],
        "added_bytes": {"page_states": page_delta, "table_nodes": node_delta,
                        "region_rows": region_delta, "object_state": object_delta},
        "added_total_bytes": delta,
        "kernel_metadata_used": used,
        "kernel_metadata_limit": base["kernel_metadata_limit"],
        "over_by_bytes": max(0, used - base["kernel_metadata_limit"]),
        "headroom_remaining_bytes": max(0, base["kernel_metadata_limit"] - used),
        "fits_current_gate": used <= base["kernel_metadata_limit"],
    }


def provisional_envelope(doc, derived):
    """Mechanically rounded lower bound. NOT_ADMITTED, NOT final V4 limits."""
    pkg = doc["package"]
    nodes_candidate = next_multiple(derived["page_table"]["dynamic_nodes"]["all_elf_worst"], 64)
    group_candidate = TABLE_ACCOUNTS * FIXED_TABLE_PAGES_PER_SUBJECT + nodes_candidate
    return {
        "status": "PROVISIONAL_ROUNDED_LOWER_BOUND_NOT_ADMITTED",
        "admissible": False,
        "policy": ("round measured minimums up: bytes to next 64 MiB, page spans to next 512 pages, "
                   "table nodes to next 64 over the all-ELF worst case, region slots to next 64, "
                   "objects to next 16; no headroom beyond that rounding"),
        "not_a_substitute_for_full_chrome_measurement": True,
        "values": {
            "non_elf_assets": next_multiple(pkg["non_elf_assets"], 16),
            "distinct_startup_elf": next_multiple(derived["object_floor"], 16),
            "distinct_startup_bytes": next_multiple(pkg["distinct_startup_bytes"], 64 * 1024 * 1024),
            "entry_load_span_pages": next_multiple(pkg["entry_load_span_pages"], 512),
            "manifest_vm_pages": next_multiple(derived["manifest_vm_pages_floor"], 512),
            "all_object_span_pages": next_multiple(derived["all_object_span_pages_floor"], 512),
            "max_file_parts": derived["g1_part_limit_floor"],
            "table_path_slots": nodes_candidate,
            "page_table_pages": group_candidate - FIXED_TABLE_PAGES_PER_SUBJECT,
            "group_table_pages": group_candidate,
            "region_slots": next_multiple(derived["region_slots_floor"], 64),
            "objects": next_multiple(derived["object_floor"], 16),
            "manifest_bytes": derived["manifest_bytes"]["elf_plus_asset_records"] + 64,
        },
    }


def report(doc):
    """Full model report. Pure function; no file or bound is modified."""
    base = doc["kernel_baseline"]
    derived = derive(doc)
    env = provisional_envelope(doc, derived)
    sizes = doc["measured_struct_bytes"]

    page_targets = {
        "entry_span": doc["package"]["entry_load_span_pages"],
        "startup_span_sum": doc["package"]["startup_distinct_load_span_pages"],
        "all_elf_span_sum": doc["package"]["all_elf_span_pages_path_sum"],
    }
    page_rows = [_row(doc, page_slots=slots, label="page_states_to_" + name)
                 for name, slots in page_targets.items()]

    node_candidate = env["values"]["table_path_slots"]
    region_candidate = env["values"]["region_slots"]
    object_candidate = env["values"]["objects"]
    table_rows = [
        _row(doc, nodes=derived["page_table"]["dynamic_nodes"]["entry_floor"],
             label="table_nodes_to_entry_floor"),
        _row(doc, nodes=derived["page_table"]["dynamic_nodes"]["all_elf_floor"],
             label="table_nodes_to_all_elf_floor"),
        _row(doc, nodes=node_candidate, label="table_nodes_to_provisional"),
    ]
    region_rows = [_row(doc, regions=derived["region_slots_floor"], label="regions_to_floor"),
                   _row(doc, regions=region_candidate, label="regions_to_provisional")]
    object_rows = [_row(doc, objects=derived["object_floor"], label="objects_to_floor"),
                   _row(doc, objects=object_candidate, label="objects_to_provisional")]

    combined = [
        _row(doc, page_slots=page_targets["entry_span"], nodes=node_candidate,
             regions=region_candidate, objects=derived["object_floor"],
             label="content_shell_entry_span_plus_structures_and_objects"),
        _row(doc, page_slots=page_targets["startup_span_sum"], nodes=node_candidate,
             regions=region_candidate, objects=derived["object_floor"],
             label="content_shell_startup_sum_plus_structures_and_objects"),
        _row(doc, page_slots=page_targets["all_elf_span_sum"], nodes=node_candidate,
             regions=region_candidate, objects=derived["object_floor"],
             label="content_shell_all_elf_sum_plus_structures_and_objects"),
        _row(doc, nodes=derived["page_table"]["dynamic_nodes"]["all_elf_worst"],
             regions=region_candidate, objects=object_candidate,
             label="structural_and_objects_no_page_state_change"),
    ]

    entry_cost = next(r for r in page_rows if r["page_slots"] == page_targets["entry_span"])
    structural = next(r for r in combined
                      if r["label"] == "structural_and_objects_no_page_state_change")
    entry_scenario = next(r for r in combined
                          if r["label"] == "content_shell_entry_span_plus_structures_and_objects")
    all_elf_scenario = next(r for r in combined
                            if r["label"] == "content_shell_all_elf_sum_plus_structures_and_objects")
    headroom = base["kernel_metadata_limit"] - base["kernel_metadata_used"]
    return {
        "schema_version": 1,
        "id": "CYX-V4-CAPACITY-REVISION-MODEL-V1",
        "status": "MODEL_ONLY_NOT_ADMISSION",
        "authority": "NONE",
        "provenance": doc["provenance"],
        "measured_lower_bound": {
            key: doc["package"][key] for key in (
                "verified_paths", "distinct_files", "package_elf_paths", "package_bytes",
                "entry", "entry_bytes", "startup_paths", "non_elf_assets",
                "non_elf_assets_bytes", "distinct_startup_elf", "distinct_startup_bytes",
                "entry_load_span_pages", "startup_distinct_load_span_pages",
                "all_elf_span_pages_path_sum", "all_elf_span_pages_distinct",
                "entry_leaves_2mib", "all_elf_leaves_2mib_upper_bound")},
        "derived_requirements": derived,
        "baseline_budget": {
            "kernel_metadata": {"used": base["kernel_metadata_used"],
                                "limit": base["kernel_metadata_limit"], "headroom": headroom},
            "vm_metadata": {"used": base["vm_metadata_used"], "limit": base["vm_metadata_limit"],
                            "headroom": base["vm_metadata_limit"] - base["vm_metadata_used"]},
            "vm_parts": {"pool_bytes": base["pool_bytes"],
                         "page_states_bytes": base["page_states_bytes"],
                         "continuation_bytes": base["continuation_bytes"]},
            "layout_exit": base["layout_exit"],
            "blockers": list(base["blockers"]),
            "control_pool_kib": CONTROL_POOL_KIB,
            "kernel_metadata_row_kib": base["kernel_metadata_limit"] // KIB,
            "other_control_pool_rows_kib": CONTROL_POOL_KIB - base["kernel_metadata_limit"] // KIB,
        },
        "page_state_projection": page_rows,
        "table_node_projection": table_rows,
        "region_projection": region_rows,
        "object_projection": object_rows,
        "combined_projection": combined,
        "verdict": {
            "code": "REQUIRES_OWNER_BUDGET_DECISION",
            "summary": ("The measured content_shell lower bound alone requires >6x the current "
                        "aggregate kernel metadata limit; every structural ceiling raise also "
                        "exceeds the 13,211 B headroom. Option A cannot be admitted by constants."),
            "entry_span_page_states_over_by_bytes": entry_cost["over_by_bytes"],
            "structural_and_objects_over_by_bytes": structural["over_by_bytes"],
            "current_headroom_bytes": headroom,
            "entry_span_plus_structures_and_objects_over_by_bytes":
                entry_scenario["over_by_bytes"],
            "all_elf_plus_structures_and_objects_over_by_bytes":
                all_elf_scenario["over_by_bytes"],
            "control_pool_reallocation_needed_kib_at_least":
                ceil_div(entry_scenario["kernel_metadata_used"]
                         - base["kernel_metadata_limit"], KIB),
            "control_pool_reallocation_needed_kib_if_all_elf":
                ceil_div(all_elf_scenario["kernel_metadata_used"]
                         - base["kernel_metadata_limit"], KIB),
            "full_chrome_measurement_required_before_final_bounds": True,
        },
        "provisional_envelope": env,
        "owner_decisions_required": [
            "A vs B: owner confirmed option A (single signed closure, raised V4 capacity).",
            "Choose how the ~4.25-4.97 MB static page-state charge is carried: raise Row::KernelMetadata "
            "(and reallocate the 8 MiB control pool) or decouple/paginate sparse page state into a "
            "bounded commitment-based store; the u16->u32 widening alone does not free bytes.",
            "Approve structural ceilings: TABLE_PATH_SLOTS, page_table_pages, PAGE_TABLE_PAGES_PER_GROUP "
            "(signed SecurityProfile wire), region_slots, ACTIVE_OBJECTS/Leases/ACTIVE_FDS.",
            "Approve asset representation and delivery (embedded V4 Data record vs separately authorised "
            "read-only FILE path) and the new signed revision/label.",
            "Measure a real full `chrome` closure (owner-approved build) before fixing final bounds and "
            "headroom policy; do not ship the provisional envelope as limits.",
        ],
        "residual_blockers": list(base["blockers"]),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="V4 capacity revision arithmetic model (not admission)")
    parser.add_argument("--input", type=Path, default=LOWER_BOUND)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", action="store_true",
                        help="validate inputs and exit without printing a report")
    args = parser.parse_args(argv)
    doc = load(args.input)
    if args.check:
        return 0
    result = report(doc)
    text = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.write_text(text)
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
