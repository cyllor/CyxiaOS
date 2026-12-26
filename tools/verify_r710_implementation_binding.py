#!/usr/bin/env python3
"""R7.10 implementation-binding guard (offline, read-only, no runtime verdict).

Reads the four machine-readable R7.10 design indexes and the binding ledger
``docs/implementation/r710_implementation_binding.csv`` and enforces:

* ledger rows and ``interface_catalog.csv`` rows are the same interface set
  (same owner/candidate_interface, no duplicates, no extras);
* an UNBOUND ledger row cannot carry an implementation_symbol, source_path,
  source_sha256 or evidence, and its catalog implementation_symbol must remain
  UNBOUND;
* no design-index status/runtime column may make a positive implemented/PASS
  claim for an interface that is not BOUND in the ledger;
* a BOUND ledger row must carry implementation_symbol + source_path +
  source_sha256 + evidence; the source file must exist, its sha256 must match,
  and the symbol must literally occur in that file text;
* a BOUND ledger row must have a dependency list in
  ``docs/implementation/r710_binding_dependencies.json``; every listed path
  must exist and match its recorded sha256, and source_path must be listed;
* every repo-relative file-path token in a BOUND evidence cell must exist
  (semicolon-separated scope prose is not interpreted as a path);
* a verification_matrix positive status claim must reference at least one
  interface and every referenced interface must be BOUND.
* case-level ``r710_selection.selected_required_semantics`` entries must mirror
  the interface binding: a BOUND interface cannot leave its selected semantics
  at ``actual_symbol=null`` / ``binding=UNBOUND``.

It never edits the design indexes or the ledger and never promotes a gate:
exit 0 only means "the static binding statements are mutually consistent".
Runtime evidence stays NOT_RUN in this round.

Usage:
  python3 -B tools/verify_r710_implementation_binding.py
  python3 -B tools/verify_r710_implementation_binding.py --json
  python3 -B tools/verify_r710_implementation_binding.py --repo-root <root> \
      --design-dir <dir> --ledger <csv> --dependencies <json>
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DESIGN_REL = Path("docs/design/v0.4/r7.10")
LEDGER_REL = Path("docs/implementation/r710_implementation_binding.csv")
DEPENDENCIES_REL = Path("docs/implementation/r710_binding_dependencies.json")
DEPENDENCIES_SCHEMA = "r710_binding_dependencies_v1"

LEDGER_COLUMNS = (
    "interface_id",
    "owner",
    "candidate_interface",
    "binding_status",
    "implementation_symbol",
    "source_path",
    "source_sha256",
    "evidence",
    "verification_status",
    "notes",
)

CATALOG_REQUIRED = (
    "interface_id",
    "owner",
    "candidate_interface",
    "implementation_symbol",
    "status",
    "r6_work_packages",
)
MAP_REQUIRED = ("work_package", "interfaces", "design_status", "runtime")
MATRIX_REQUIRED = (
    "candidate_test_id",
    "execution_status",
    "r78_verification_status",
    "r77_original_status",
    "r75_interface_refs",
    "r76_interface_refs",
    "r77_interface_refs",
)
CASES_REQUIRED = ("case_id", "r710_selection")
MATRIX_STATUS_COLUMNS = (
    "execution_status",
    "r78_verification_status",
    "r77_original_status",
)

# Structured status/runtime columns only; free-text prose is deliberately not
# scanned (it contains legitimate "cannot claim PASS" wording).
CLAIM_TOKENS = (
    "PASS",
    "PASSED",
    "IMPLEMENTED",
    "VERIFIED",
    "COMPLETED",
    "DONE",
    "GREEN",
    "已实现",
    "已验证",
    "已通过",
)
NEGATION_TOKENS = (
    "UNBOUND",
    "NOT_RUN",
    "NOT_RAN",
    "未实现",
    "未绑定",
    "未运行",
    "未通过",
    "不通过",
    "不得",
    "不能",
)
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
EVIDENCE_PATH_TOKEN = re.compile(
    r"^[A-Za-z0-9_.+@-]+(?:/[A-Za-z0-9_.+@-]+)+\.[A-Za-z0-9]+$"
)
PLACEHOLDERS = {"TODO", "TBD", "N/A", "NA", "NONE", "-", "UNBOUND"}


class GuardError(Exception):
    """A table could not be read at all (the CLI turns this into a failure)."""


def read_table(path):
    """Return (header, rows) for a CSV file, tolerating a UTF-8 BOM."""
    try:
        with Path(path).open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                raise GuardError("%s: missing CSV header" % path)
            header = list(reader.fieldnames)
            rows = list(reader)
    except OSError as exc:
        raise GuardError("%s: cannot read: %s" % (path, exc)) from exc
    return header, rows


def positive_claim(value):
    """True only for an explicit implemented/PASS-style claim in a status cell."""
    text = (value or "").strip().upper()
    if not text:
        return False
    if any(token in text for token in NEGATION_TOKENS):
        return False
    return any(token in text for token in CLAIM_TOKENS)


def _split_names(value):
    return [name.strip() for name in (value or "").split(";") if name.strip()]


def evidence_path_tokens(evidence):
    """Return repo-relative file-path tokens from a semicolon-separated cell.

    Evidence cells mix path tokens with prose scope notes.  A segment is only
    interpreted when the whole semicolon-delimited text looks like a
    repo-relative file path (slash-separated, with a file extension).  Prose,
    URLs and absolute paths are deliberately not interpreted here; a ``..``
    token is still returned so the caller can reject it as a repo escape.
    """
    tokens = []
    for segment in (evidence or "").split(";"):
        token = segment.strip()
        if token and EVIDENCE_PATH_TOKEN.match(token):
            tokens.append(token)
    return tokens


def read_dependencies(path):
    """Load a dependency manifest, converting read/parse failures to GuardError."""
    try:
        with Path(path).open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except OSError as exc:
        raise GuardError("%s: cannot read: %s" % (path, exc)) from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GuardError("%s: invalid JSON: %s" % (path, exc)) from exc


def _require_columns(path, header, required, errors):
    missing = [name for name in required if name not in header]
    if missing:
        errors.append("%s: missing required columns: %s" % (path.name, ", ".join(missing)))
        return False
    return True


def _symbol_in_text(symbol, text):
    if symbol in text:
        return True
    # A qualified path such as ``crate::foo::Bar`` may not appear verbatim in
    # the source file while its final segment does; require at least that.
    tail = symbol.split("::")[-1].rstrip("()")
    return bool(tail) and tail != symbol and tail in text


def check(repo_root, design_dir=None, ledger_path=None, dependencies_path=None):
    """Run all static binding guards and return a JSON-serialisable report."""
    repo_root = Path(repo_root).resolve()
    design_dir = (
        Path(design_dir).resolve() if design_dir is not None else repo_root / DESIGN_REL
    )
    ledger_path = (
        Path(ledger_path).resolve() if ledger_path is not None else repo_root / LEDGER_REL
    )
    dependencies_path = (
        Path(dependencies_path).resolve()
        if dependencies_path is not None
        else repo_root / DEPENDENCIES_REL
    )

    errors = []
    counts = {
        "interface_catalog": 0,
        "implementation_map": 0,
        "verification_matrix": 0,
        "ledger": 0,
        "bound": 0,
        "unbound": 0,
        "dependency_entries": 0,
    }
    positive = {
        "catalog_status": 0,
        "catalog_implementation_symbol": 0,
        "implementation_map_design_status": 0,
        "implementation_map_runtime": 0,
        "verification_matrix_status": 0,
    }

    def report():
        return {
            "check": "r710_implementation_binding",
            "ok": not errors,
            "status": "STATIC_BINDING_GUARD_PASS"
            if not errors
            else "STATIC_BINDING_GUARD_FAIL",
            "runtime": "NOT_RUN",
            "formal_verdict": False,
            "counts": counts,
            "positive_design_claims": positive,
            "errors": errors,
        }

    try:
        catalog_header, catalog_rows = read_table(design_dir / "interface_catalog.csv")
        map_header, map_rows = read_table(design_dir / "implementation_map.csv")
        matrix_header, matrix_rows = read_table(design_dir / "verification_matrix.csv")
        cases_header, cases_rows = read_table(design_dir / "cross_module_cases.csv")
        ledger_header, ledger_rows = read_table(ledger_path)
    except GuardError as exc:
        errors.append(str(exc))
        return report()

    counts.update(
        interface_catalog=len(catalog_rows),
        implementation_map=len(map_rows),
        verification_matrix=len(matrix_rows),
        ledger=len(ledger_rows),
    )

    columns_ok = _require_columns(
        design_dir / "interface_catalog.csv", catalog_header, CATALOG_REQUIRED, errors
    )
    columns_ok &= _require_columns(
        design_dir / "implementation_map.csv", map_header, MAP_REQUIRED, errors
    )
    columns_ok &= _require_columns(
        design_dir / "verification_matrix.csv", matrix_header, MATRIX_REQUIRED, errors
    )
    columns_ok &= _require_columns(
        design_dir / "cross_module_cases.csv", cases_header, CASES_REQUIRED, errors
    )
    if list(ledger_header) != list(LEDGER_COLUMNS):
        errors.append(
            "%s: header must be exactly %s; got %s"
            % (ledger_path.name, ",".join(LEDGER_COLUMNS), ",".join(ledger_header))
        )
        columns_ok = False
    if not columns_ok:
        return report()

    # ---- indexes -----------------------------------------------------------
    catalog_by_id = {}
    for row in catalog_rows:
        iid = (row.get("interface_id") or "").strip()
        if not iid:
            errors.append("interface_catalog: row with empty interface_id")
            continue
        if iid in catalog_by_id:
            errors.append("interface_catalog: duplicate interface_id %s" % iid)
            continue
        catalog_by_id[iid] = row

    name_to_id = {}
    for iid, row in catalog_by_id.items():
        name = (row.get("candidate_interface") or "").strip()
        if name in name_to_id and name_to_id[name] != iid:
            errors.append(
                "interface_catalog: candidate_interface %r is used by both %s and %s"
                % (name, name_to_id[name], iid)
            )
            continue
        name_to_id[name] = iid

    ledger_by_id = {}
    for row in ledger_rows:
        iid = (row.get("interface_id") or "").strip()
        if not iid:
            errors.append("ledger: row with empty interface_id")
            continue
        if iid in ledger_by_id:
            errors.append("ledger: duplicate interface_id %s" % iid)
            continue
        ledger_by_id[iid] = row

    for iid in sorted(set(catalog_by_id) - set(ledger_by_id)):
        errors.append("ledger: missing interface_id %s present in interface_catalog" % iid)
    for iid in sorted(set(ledger_by_id) - set(catalog_by_id)):
        errors.append("ledger: interface_id %s is not in interface_catalog" % iid)

    map_wps = {}
    for row in map_rows:
        wp = (row.get("work_package") or "").strip()
        if not wp:
            errors.append("implementation_map: row with empty work_package")
            continue
        if wp in map_wps:
            errors.append("implementation_map: duplicate work_package %s" % wp)
            continue
        map_wps[wp] = row

    # Every work package named by the catalog must exist in implementation_map.
    for iid, row in catalog_by_id.items():
        for wp in _split_names(row.get("r6_work_packages")):
            if wp not in map_wps:
                errors.append(
                    "interface_catalog %s: r6_work_packages names %s, absent from implementation_map"
                    % (iid, wp)
                )

    # ---- case-level selection semantics mirror the interface binding ------
    seen_case_ids = set()
    for index, row in enumerate(cases_rows, 2):
        case_id = (row.get("case_id") or "").strip()
        if not case_id:
            errors.append("cross_module_cases: row %d has empty case_id" % index)
            continue
        if case_id in seen_case_ids:
            errors.append("cross_module_cases: duplicate case_id %s" % case_id)
            continue
        seen_case_ids.add(case_id)
        try:
            selection = json.loads(row.get("r710_selection") or "")
        except (TypeError, ValueError) as exc:
            errors.append(
                "cross_module_cases %s: r710_selection is not valid JSON: %s"
                % (case_id, exc)
            )
            continue
        semantics = (
            selection.get("selected_required_semantics")
            if isinstance(selection, dict)
            else None
        )
        if not isinstance(semantics, list):
            errors.append(
                "cross_module_cases %s: r710_selection.selected_required_semantics "
                "must be a list" % case_id
            )
            continue
        for entry in semantics:
            if not isinstance(entry, dict):
                errors.append(
                    "cross_module_cases %s: selected_required_semantics entry "
                    "must be an object" % case_id
                )
                continue
            name = entry.get("logical_interface_ref")
            iid = name_to_id.get(name)
            if iid is None:
                errors.append(
                    "cross_module_cases %s: selected_required_semantics names "
                    "unknown interface %r" % (case_id, name)
                )
                continue
            ledger_row = ledger_by_id.get(iid)
            if ledger_row is None:
                continue
            ledger_binding = (ledger_row.get("binding_status") or "").strip()
            ledger_symbol = (ledger_row.get("implementation_symbol") or "").strip()
            actual = entry.get("actual_symbol")
            binding = entry.get("binding") or ""
            if entry.get("required_when_case_selected") is not True:
                errors.append(
                    "cross_module_cases %s: selected_required_semantics %s must "
                    "have required_when_case_selected=true" % (case_id, name)
                )
            if ledger_binding == "BOUND":
                if actual != ledger_symbol:
                    errors.append(
                        "cross_module_cases %s: selected_required_semantics %s "
                        "actual_symbol=%r does not mirror the BOUND ledger symbol %r"
                        % (case_id, name, actual, ledger_symbol)
                    )
                if binding != "BOUND":
                    errors.append(
                        "cross_module_cases %s: selected_required_semantics %s "
                        "binding=%r does not mirror the BOUND interface"
                        % (case_id, name, binding)
                    )
            elif ledger_binding == "UNBOUND":
                if actual is not None:
                    errors.append(
                        "cross_module_cases %s: selected_required_semantics %s "
                        "actual_symbol must be null while ledger is UNBOUND; got %r"
                        % (case_id, name, actual)
                    )
                if not (binding == "UNBOUND" or binding.startswith("UNBOUND;")):
                    errors.append(
                        "cross_module_cases %s: selected_required_semantics %s "
                        "binding=%r must stay UNBOUND while ledger is UNBOUND"
                        % (case_id, name, binding)
                    )

    # ---- ledger rows -------------------------------------------------------
    def binding_of(iid):
        row = ledger_by_id.get(iid)
        return (row.get("binding_status") or "").strip() if row else ""

    for iid, row in ledger_by_id.items():
        binding = (row.get("binding_status") or "").strip()
        symbol = (row.get("implementation_symbol") or "").strip()
        source = (row.get("source_path") or "").strip()
        sha = (row.get("source_sha256") or "").strip()
        evidence = (row.get("evidence") or "").strip()
        verification = (row.get("verification_status") or "").strip()

        if binding not in ("UNBOUND", "BOUND"):
            errors.append(
                "ledger %s: binding_status must be UNBOUND or BOUND; got %r"
                % (iid, binding)
            )
            continue
        if binding == "UNBOUND":
            counts["unbound"] += 1
        else:
            counts["bound"] += 1

        catalog_row = catalog_by_id.get(iid)
        if catalog_row is not None:
            for field in ("owner", "candidate_interface"):
                if (row.get(field) or "").strip() != (catalog_row.get(field) or "").strip():
                    errors.append(
                        "ledger %s: %s=%r does not match interface_catalog %r"
                        % (iid, field, row.get(field), catalog_row.get(field))
                    )

        if verification != "NOT_RUN":
            errors.append(
                "ledger %s: verification_status must be NOT_RUN "
                "(runtime verdicts never live in this binding ledger); got %r"
                % (iid, verification)
            )

        if binding == "UNBOUND":
            if symbol != "UNBOUND":
                errors.append(
                    "ledger %s: UNBOUND row must carry implementation_symbol=UNBOUND; got %r"
                    % (iid, symbol)
                )
            for field, value in (
                ("source_path", source),
                ("source_sha256", sha),
                ("evidence", evidence),
            ):
                if value:
                    errors.append(
                        "ledger %s: UNBOUND row must not carry %s" % (iid, field)
                    )
            continue

        # BOUND requires real, re-checkable source evidence.
        if symbol in ("", "UNBOUND"):
            errors.append(
                "ledger %s: BOUND row needs a concrete implementation_symbol" % iid
            )
        if not source:
            errors.append("ledger %s: BOUND row needs source_path" % iid)
        if not sha:
            errors.append("ledger %s: BOUND row needs source_sha256" % iid)
        elif not HEX64.match(sha):
            errors.append("ledger %s: source_sha256 is not a 64-hex digest" % iid)
        if not evidence:
            errors.append("ledger %s: BOUND row needs evidence" % iid)
        elif evidence.upper() in PLACEHOLDERS:
            errors.append("ledger %s: evidence is a placeholder %r" % (iid, evidence))
        else:
            tokens = evidence_path_tokens(evidence)
            if not tokens:
                errors.append(
                    "ledger %s: BOUND evidence names no repo-relative file path token"
                    % iid
                )
            for token in tokens:
                token_abs = (repo_root / token).resolve()
                if not token_abs.is_relative_to(repo_root):
                    errors.append(
                        "ledger %s: evidence path escapes the repo root: %s"
                        % (iid, token)
                    )
                elif not token_abs.is_file():
                    errors.append(
                        "ledger %s: evidence path does not exist: %s" % (iid, token)
                    )

        if source:
            source_rel = Path(source)
            if source_rel.is_absolute():
                errors.append("ledger %s: source_path must be repo-relative" % iid)
            else:
                source_abs = (repo_root / source_rel).resolve()
                if not source_abs.is_relative_to(repo_root):
                    errors.append(
                        "ledger %s: source_path escapes the repo root: %s" % (iid, source)
                    )
                elif not source_abs.is_file():
                    errors.append(
                        "ledger %s: source_path does not exist: %s" % (iid, source)
                    )
                else:
                    actual = hashlib.sha256(source_abs.read_bytes()).hexdigest()
                    if HEX64.match(sha) and actual != sha.lower():
                        errors.append(
                            "ledger %s: source_sha256 does not match %s" % (iid, source)
                        )
                    try:
                        text = source_abs.read_text(encoding="utf-8")
                    except (OSError, UnicodeDecodeError) as exc:
                        errors.append(
                            "ledger %s: cannot read %s as utf-8: %s"
                            % (iid, source, exc)
                        )
                    else:
                        if symbol not in ("", "UNBOUND") and not _symbol_in_text(
                            symbol, text
                        ):
                            errors.append(
                                "ledger %s: implementation_symbol %r not found in %s"
                                % (iid, symbol, source)
                            )

    # ---- BOUND dependency manifest ----------------------------------------
    bound_ids = sorted(
        iid
        for iid, row in ledger_by_id.items()
        if (row.get("binding_status") or "").strip() == "BOUND"
    )

    dependency_data = None
    if dependencies_path.is_file():
        try:
            dependency_data = read_dependencies(dependencies_path)
        except GuardError as exc:
            errors.append(str(exc))
    elif bound_ids:
        errors.append(
            "BOUND ledger rows require %s; the dependency manifest is missing"
            % DEPENDENCIES_REL
        )

    if dependency_data is not None and not isinstance(dependency_data, dict):
        errors.append("dependency manifest: top level must be a JSON object")
        dependency_data = None

    if dependency_data is not None:
        if dependency_data.get("schema") != DEPENDENCIES_SCHEMA:
            errors.append(
                "dependency manifest: schema must be %r; got %r"
                % (DEPENDENCIES_SCHEMA, dependency_data.get("schema"))
            )
        interfaces = dependency_data.get("interfaces")
        if not isinstance(interfaces, dict):
            errors.append(
                "dependency manifest: 'interfaces' must be an object keyed by interface_id"
            )
            interfaces = {}

        for iid in bound_ids:
            if iid not in interfaces:
                errors.append(
                    "ledger %s: BOUND row has no dependency list in %s"
                    % (iid, DEPENDENCIES_REL.name)
                )
        for iid in sorted(set(interfaces) - set(bound_ids)):
            errors.append(
                "dependency manifest: interface %s is not BOUND in the ledger" % iid
            )

        for iid in sorted(interfaces):
            entry = interfaces[iid]
            if not isinstance(entry, dict):
                errors.append(
                    "dependency manifest %s: entry must be an object with a dependencies list"
                    % iid
                )
                continue
            deps = entry.get("dependencies")
            if not isinstance(deps, list) or not deps:
                errors.append(
                    "dependency manifest %s: dependencies must be a non-empty list" % iid
                )
                continue

            dependency_paths = {}
            for dep in deps:
                if not isinstance(dep, dict):
                    errors.append(
                        "dependency manifest %s: dependency entry must be an object" % iid
                    )
                    continue
                path = dep.get("path")
                digest = dep.get("sha256")
                if not isinstance(path, str) or not path.strip():
                    errors.append(
                        "dependency manifest %s: dependency entry needs a path" % iid
                    )
                    continue
                path = path.strip()
                if path in dependency_paths:
                    errors.append(
                        "dependency manifest %s: duplicate dependency path %s"
                        % (iid, path)
                    )
                    continue
                if not isinstance(digest, str) or not HEX64.match(digest):
                    errors.append(
                        "dependency manifest %s: %s sha256 is not a 64-hex digest"
                        % (iid, path)
                    )
                    continue
                dependency_paths[path] = digest.lower()
                counts["dependency_entries"] += 1
                path_rel = Path(path)
                if path_rel.is_absolute():
                    errors.append(
                        "dependency manifest %s: dependency path must be repo-relative: %s"
                        % (iid, path)
                    )
                    continue
                path_abs = (repo_root / path_rel).resolve()
                if not path_abs.is_relative_to(repo_root):
                    errors.append(
                        "dependency manifest %s: dependency path escapes the repo root: %s"
                        % (iid, path)
                    )
                elif not path_abs.is_file():
                    errors.append(
                        "dependency manifest %s: dependency file does not exist: %s"
                        % (iid, path)
                    )
                else:
                    actual = hashlib.sha256(path_abs.read_bytes()).hexdigest()
                    if actual != dependency_paths[path]:
                        errors.append(
                            "dependency manifest %s: sha256 does not match %s"
                            % (iid, path)
                        )

            ledger_row = ledger_by_id.get(iid)
            if ledger_row is not None:
                source = (ledger_row.get("source_path") or "").strip()
                source_sha = (ledger_row.get("source_sha256") or "").strip().lower()
                if source and source not in dependency_paths:
                    errors.append(
                        "ledger %s: dependency list does not include source_path %s"
                        % (iid, source)
                    )
                elif source in dependency_paths and dependency_paths[source] != source_sha:
                    errors.append(
                        "ledger %s: dependency sha256 for source_path differs from "
                        "ledger source_sha256" % iid
                    )

    # ---- interface_catalog claims -----------------------------------------
    for iid, row in catalog_by_id.items():
        symbol = (row.get("implementation_symbol") or "").strip()
        status = row.get("status") or ""
        ledger_row = ledger_by_id.get(iid)
        ledger_binding = binding_of(iid)
        ledger_symbol = (
            (ledger_row.get("implementation_symbol") or "").strip()
            if ledger_row
            else ""
        )

        if symbol not in ("UNBOUND", ""):
            positive["catalog_implementation_symbol"] += 1
            if ledger_binding != "BOUND":
                errors.append(
                    "interface_catalog %s: implementation_symbol=%r is a binding claim "
                    "but ledger binding_status is %r" % (iid, symbol, ledger_binding or "MISSING")
                )
            elif symbol != ledger_symbol:
                errors.append(
                    "interface_catalog %s: implementation_symbol=%r differs from ledger %r"
                    % (iid, symbol, ledger_symbol)
                )
        if positive_claim(status):
            positive["catalog_status"] += 1
            if ledger_binding != "BOUND":
                errors.append(
                    "interface_catalog %s: status=%r claims implemented/PASS "
                    "while ledger binding_status is %r"
                    % (iid, status, ledger_binding or "MISSING")
                )
        if ledger_binding == "BOUND":
            if symbol == "UNBOUND":
                errors.append(
                    "interface_catalog %s: ledger is BOUND but interface_catalog "
                    "implementation_symbol is still UNBOUND" % iid
                )
            elif ledger_symbol and symbol != ledger_symbol:
                errors.append(
                    "interface_catalog %s: ledger is BOUND with symbol %r but catalog has %r"
                    % (iid, ledger_symbol, symbol)
                )

    # ---- implementation_map claims ----------------------------------------
    for index, row in enumerate(map_rows, 2):
        names = _split_names(row.get("interfaces"))
        for column in ("design_status", "runtime"):
            value = row.get(column)
            if not positive_claim(value):
                continue
            positive["implementation_map_" + column] += 1
            label = "implementation_map row %d (%s)" % (
                index,
                (row.get("work_package") or "").strip() or "?",
            )
            if not names:
                errors.append(
                    "%s: %s=%r claims implemented/PASS but lists no interface"
                    % (label, column, value)
                )
            for name in names:
                iid = name_to_id.get(name)
                if iid is None:
                    errors.append(
                        "%s: interface %r is not in interface_catalog" % (label, name)
                    )
                elif binding_of(iid) != "BOUND":
                    errors.append(
                        "%s: %s=%r claims implemented/PASS, but ledger for %s is %r"
                        % (label, column, value, iid, binding_of(iid) or "MISSING")
                    )

    # ---- verification_matrix claims ---------------------------------------
    for index, row in enumerate(matrix_rows, 2):
        claimed = [
            column for column in MATRIX_STATUS_COLUMNS if positive_claim(row.get(column))
        ]
        if not claimed:
            continue
        positive["verification_matrix_status"] += 1
        label = "verification_matrix row %d (%s)" % (
            index,
            (row.get("candidate_test_id") or "").strip() or "?",
        )
        refs = []
        for column in ("r75_interface_refs", "r76_interface_refs", "r77_interface_refs"):
            refs.extend(_split_names(row.get(column)))
        if not refs:
            errors.append(
                "%s: %s claims implemented/PASS but references no interface; "
                "the claim cannot be attributed to a BOUND ledger row"
                % (label, "/".join(claimed))
            )
            continue
        for name in sorted(set(refs)):
            iid = name_to_id.get(name)
            if iid is None:
                errors.append(
                    "%s: interface %r is not in interface_catalog" % (label, name)
                )
            elif binding_of(iid) != "BOUND":
                errors.append(
                    "%s: %s claims implemented/PASS, but ledger for %s is %r"
                    % (label, "/".join(claimed), iid, binding_of(iid) or "MISSING")
                )

    return report()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="R7.10 implementation-binding guard (static, read-only; no runtime verdict)."
    )
    parser.add_argument("--repo-root", default=str(REPO_ROOT))
    parser.add_argument("--design-dir", default=None)
    parser.add_argument("--ledger", default=None)
    parser.add_argument("--dependencies", default=None)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    report = check(args.repo_root, args.design_dir, args.ledger, args.dependencies)

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(report["status"])
        print(
            "counts: interfaces=%d ledger=%d bound=%d unbound=%d dependency_entries=%d "
            "work_packages=%d verification_rows=%d"
            % (
                report["counts"]["interface_catalog"],
                report["counts"]["ledger"],
                report["counts"]["bound"],
                report["counts"]["unbound"],
                report["counts"]["dependency_entries"],
                report["counts"]["implementation_map"],
                report["counts"]["verification_matrix"],
            )
        )
        print("runtime=NOT_RUN formal_verdict=false")
        for error in report["errors"]:
            print("ERROR: " + error)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
