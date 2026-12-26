#!/usr/bin/env python3
"""R7.10 candidate-model coverage guard (offline, read-only, never a binding).

Reads ``docs/design/v0.4/r7.10/interface_catalog.csv`` (the 89 interface_id
authority) and the candidate coverage ledger
``docs/implementation/r710_candidate_coverage.csv`` and enforces:

* every catalog interface_id has exactly one coverage row: no missing, no
  duplicate and no unknown interface_id;
* owner and candidate_interface are copied from the catalog verbatim;
* candidate_status is only CANDIDATE_UNBOUND or NO_MODEL.  The ledger has
  exactly the eight coverage columns and therefore no implementation_symbol,
  binding_status, source_sha256 or verification column can smuggle a candidate
  model in as an implementation binding;
* a CANDIDATE_UNBOUND row names an existing repo-relative candidate_path, at
  least one candidate symbol actually declared in that file (comments and
  string literals do not count; ``Type::method`` needs a declared type and
  the ``fn`` must be inside an ``impl`` block that names that type), and
  (when tests are listed) existing repo-relative
  candidate_tests;
* a NO_MODEL row carries no path/symbol/test pointer and says why in notes.

Exit 0 means only COVERAGE_ONLY_PASS: the candidate inventory is complete and
its pointers are readable. It never means an interface is implemented/BOUND and
it never produces a runtime verdict. The design stays Proposed / NOT_RUN.

Usage:
  python3 -B tools/verify_r710_candidate_coverage.py
  python3 -B tools/verify_r710_candidate_coverage.py --json
  python3 -B tools/verify_r710_candidate_coverage.py --repo-root <root> \
      --design-dir <dir> --coverage <csv>
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DESIGN_REL = Path("docs/design/v0.4/r7.10")
COVERAGE_REL = Path("docs/implementation/r710_candidate_coverage.csv")

COVERAGE_COLUMNS = (
    "interface_id",
    "owner",
    "candidate_interface",
    "candidate_status",
    "candidate_path",
    "candidate_symbols",
    "candidate_tests",
    "notes",
)
CATALOG_REQUIRED = ("interface_id", "owner", "candidate_interface")
CANDIDATE_STATUSES = ("CANDIDATE_UNBOUND", "NO_MODEL")

# Columns that would turn this inventory into an implementation-binding
# ledger.  They are never accepted: candidate coverage is not a binding.
FORBIDDEN_COLUMN_HINTS = (
    "implementation_symbol",
    "binding_status",
    "source_sha256",
    "verification_status",
)

IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
TYPE_DEFINITION = re.compile(
    r"\b(?:struct|enum|trait|type|union)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
ANY_DEFINITION = re.compile(
    r"\b(?:fn|struct|enum|trait|type|const|static|mod|union)"
    r"\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
MACRO_DEFINITION = re.compile(
    r"\bmacro_rules!\s*([A-Za-z_][A-Za-z0-9_]*)\b"
)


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


def _split_names(value):
    return [name.strip() for name in (value or "").split(";") if name.strip()]


def _strip_rust_comments_and_strings(text):
    """Return only Rust code: comments and string/char literals are dropped.

    This only needs to keep item declarations from being satisfied by a
    comment or a literal that mentions the same name. It is not a Rust
    parser: nested block comments, raw strings and ordinary string/char
    literals are skipped so the remaining text is the code skeleton.
    """
    out = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth += 1
                    i += 2
                elif text.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
        elif c == '"':
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
        elif c == "r" and i + 1 < n and (text[i + 1] == '"' or text[i + 1] == "#"):
            j = i + 1
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                hashes = j - i - 1
                i = j + 1
                close = '"' + "#" * hashes
                end = text.find(close, i)
                i = n if end == -1 else end + len(close)
            else:
                out.append(c)
                i += 1
        elif c == "'":
            j = i + 1
            if j < n and text[j] == "\\":
                j += 2
                while j < n and text[j] != "'":
                    j += 1
                if j < n:
                    i = j + 1
                    continue
            elif j + 1 < n and text[j + 1] == "'":
                i = j + 2
                continue
            # A lifetime such as `'a` is code, not a char literal.
            out.append(c)
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def symbol_in_text(symbol, text):
    """True when every segment of ``symbol`` is declared as Rust code.

    For ``Type::method`` the type must be a declared struct/enum/trait/type/
    union and the final segment a declared ``fn``.
    An unqualified symbol may be any declared item. Mentions in comments,
    string literals or expressions do not count.
    """
    parts = [part for part in symbol.split("::") if part]
    if not parts or any(IDENTIFIER.fullmatch(part) is None for part in parts):
        return False
    code = _strip_rust_comments_and_strings(text)
    if len(parts) == 1:
        declared = set(ANY_DEFINITION.findall(code)) | set(
            MACRO_DEFINITION.findall(code)
        )
        return parts[0] in declared
    if len(parts) != 2:
        return False
    type_names = set(TYPE_DEFINITION.findall(code))
    if parts[0] not in type_names:
        return False
    return _method_impl_in_text(parts[0], parts[1], code)


def _method_impl_in_text(type_name, method_name, code):
    """True when a declared ``fn method_name`` is in an impl for ``type_name``.

    The input is already comment/string-stripped Rust code.  A free function
    with the same name, or a method on another type, is not the qualified
    candidate symbol.  The ``impl`` header must name the type as its target,
    not only as a trait generic argument, and the method must be a top-level
    item of that impl body.  ``impl Trait`` return types are skipped by only
    accepting an ``impl`` keyword at the start of a line, which is where the
    repository's item declarations (including generic and trait impls) live.
    """
    impl_start = re.compile(r"(?m)^[ \t]*(?:unsafe\s+)?impl\b")
    for match in impl_start.finditer(code):
        brace = code.find("{", match.end())
        if brace < 0:
            continue
        depth = 0
        end = None
        for index in range(brace, len(code)):
            char = code[index]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    end = index
                    break
        if end is None:
            continue
        if _impl_header_targets_type(code[match.end():brace], type_name) and (
            _top_level_fn_in_text(code[brace + 1 : end], method_name)
        ):
            return True
    return False


def _strip_angle_groups(text):
    """Drop every ``<...>`` group from an impl header (not a Rust parser)."""
    out = []
    depth = 0
    for char in text:
        if char == "<":
            depth += 1
        elif char == ">":
            if depth:
                depth -= 1
        elif depth == 0:
            out.append(char)
    return "".join(out)


def _impl_header_targets_type(header, type_name):
    """True only when ``header`` is an impl whose target type is ``type_name``.

    The trait side of ``impl Trait<Type> for Other`` is not the target.
    Generic argument lists are removed before deciding, so a plain
    ``impl Trait for Type<T>`` still targets ``Type``.
    """
    header = _strip_angle_groups(header)
    header = re.split(r"\bwhere\b", header, maxsplit=1)[0]
    target = re.split(r"\bfor\b", header)[-1]
    words = IDENTIFIER.findall(target)
    return bool(words) and words[-1] == type_name


def _top_level_fn_in_text(body, method_name):
    """True when ``fn method_name`` is an item of this impl body, not nested.

    Only text at brace depth zero is inspected, so an ``impl`` block or
    function defined inside a method cannot satisfy the outer type's symbol.
    """
    depth = 0
    top = []
    for char in body:
        if char == "{":
            depth += 1
        elif char == "}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0:
            top.append(char)
    return (
        re.search(r"\bfn\s+" + re.escape(method_name) + r"\b", "".join(top))
        is not None
    )


def _relative_file(repo_root, value):
    """Return (resolved path, error) for a repo-relative file pointer."""
    rel = Path(value)
    if rel.is_absolute():
        return None, "must be repo-relative: %s" % value
    resolved = (repo_root / rel).resolve()
    if not resolved.is_relative_to(repo_root):
        return None, "escapes the repo root: %s" % value
    if not resolved.is_file():
        return None, "does not exist: %s" % value
    return resolved, None


def check(repo_root, design_dir=None, coverage_path=None):
    """Run all candidate-coverage guards and return a JSON-serialisable report."""
    repo_root = Path(repo_root).resolve()
    design_dir = (
        Path(design_dir).resolve() if design_dir is not None else repo_root / DESIGN_REL
    )
    coverage_path = (
        Path(coverage_path).resolve()
        if coverage_path is not None
        else repo_root / COVERAGE_REL
    )

    errors = []
    counts = {
        "interface_catalog": 0,
        "coverage": 0,
        "covered": 0,
        "no_model": 0,
        "tests_files": 0,
    }

    def report():
        return {
            "check": "r710_candidate_coverage",
            "ok": not errors,
            "status": "COVERAGE_ONLY_PASS"
            if not errors
            else "COVERAGE_ONLY_FAIL",
            "coverage_only": True,
            "implementation_binding": "NOT_CLAIMED",
            "runtime": "NOT_RUN",
            "formal_verdict": False,
            "counts": counts,
            "errors": errors,
        }

    try:
        catalog_header, catalog_rows = read_table(design_dir / "interface_catalog.csv")
        coverage_header, coverage_rows = read_table(coverage_path)
    except GuardError as exc:
        errors.append(str(exc))
        return report()

    counts["interface_catalog"] = len(catalog_rows)
    counts["coverage"] = len(coverage_rows)

    missing_catalog = [
        name for name in CATALOG_REQUIRED if name not in (catalog_header or [])
    ]
    if missing_catalog:
        errors.append(
            "interface_catalog.csv: missing required columns: %s"
            % ", ".join(missing_catalog)
        )
    if list(coverage_header or []) != list(COVERAGE_COLUMNS):
        errors.append(
            "%s: header must be exactly %s; got %s"
            % (
                coverage_path.name,
                ",".join(COVERAGE_COLUMNS),
                ",".join(coverage_header or []),
            )
        )
        forbidden = [
            name
            for name in (coverage_header or [])
            if name.strip() in FORBIDDEN_COLUMN_HINTS
        ]
        if forbidden:
            errors.append(
                "%s: must not carry implementation-binding columns: %s"
                % (coverage_path.name, ", ".join(forbidden))
            )
    if errors:
        return report()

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

    coverage_by_id = {}
    for row in coverage_rows:
        iid = (row.get("interface_id") or "").strip()
        if not iid:
            errors.append("coverage: row with empty interface_id")
            continue
        if iid in coverage_by_id:
            errors.append("coverage: duplicate interface_id %s" % iid)
            continue
        coverage_by_id[iid] = row

    for iid in sorted(set(catalog_by_id) - set(coverage_by_id)):
        errors.append(
            "coverage: missing interface_id %s present in interface_catalog" % iid
        )
    for iid in sorted(set(coverage_by_id) - set(catalog_by_id)):
        errors.append(
            "coverage: interface_id %s is not in interface_catalog" % iid
        )

    tests_seen = set()
    for iid, row in coverage_by_id.items():
        catalog_row = catalog_by_id.get(iid)
        if catalog_row is not None:
            for field in ("owner", "candidate_interface"):
                if (row.get(field) or "").strip() != (
                    catalog_row.get(field) or ""
                ).strip():
                    errors.append(
                        "coverage %s: %s=%r does not match interface_catalog %r"
                        % (
                            iid,
                            field,
                            row.get(field),
                            catalog_row.get(field),
                        )
                    )

        status = (row.get("candidate_status") or "").strip()
        path = (row.get("candidate_path") or "").strip()
        symbols = _split_names(row.get("candidate_symbols"))
        tests = _split_names(row.get("candidate_tests"))
        notes = (row.get("notes") or "").strip()

        if status not in CANDIDATE_STATUSES:
            errors.append(
                "coverage %s: candidate_status must be CANDIDATE_UNBOUND or NO_MODEL "
                "(a candidate model is not an implementation binding); got %r"
                % (iid, status)
            )
            continue

        if status == "NO_MODEL":
            counts["no_model"] += 1
            for field, value in (
                ("candidate_path", path),
                ("candidate_symbols", row.get("candidate_symbols") or ""),
                ("candidate_tests", row.get("candidate_tests") or ""),
            ):
                if (value or "").strip():
                    errors.append(
                        "coverage %s: NO_MODEL row must not carry %s" % (iid, field)
                    )
            if not notes:
                errors.append(
                    "coverage %s: NO_MODEL row needs a notes reason" % iid
                )
            continue

        counts["covered"] += 1
        if not path:
            errors.append(
                "coverage %s: CANDIDATE_UNBOUND row needs candidate_path" % iid
            )
        elif ";" in path:
            errors.append(
                "coverage %s: candidate_path must be one repo-relative file; got %r"
                % (iid, path)
            )
        else:
            resolved, problem = _relative_file(repo_root, path)
            if problem:
                errors.append("coverage %s: candidate_path %s" % (iid, problem))
            else:
                try:
                    text = resolved.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError) as exc:
                    errors.append(
                        "coverage %s: cannot read candidate_path %s as utf-8: %s"
                        % (iid, path, exc)
                    )
                else:
                    if not symbols:
                        errors.append(
                            "coverage %s: CANDIDATE_UNBOUND row needs candidate_symbols"
                            % iid
                        )
                    for symbol in symbols:
                        if not symbol_in_text(symbol, text):
                            errors.append(
                                "coverage %s: candidate symbol %r not found in %s"
                                % (iid, symbol, path)
                            )

        for test in tests:
            _, problem = _relative_file(repo_root, test)
            if problem:
                errors.append("coverage %s: candidate_tests %s" % (iid, problem))
            else:
                tests_seen.add(test)

    counts["tests_files"] = len(tests_seen)
    return report()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "R7.10 candidate-model coverage guard (static, read-only; "
            "coverage only, never an implementation binding)."
        )
    )
    parser.add_argument("--repo-root", default=str(REPO_ROOT))
    parser.add_argument("--design-dir", default=None)
    parser.add_argument("--coverage", default=None)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    report = check(args.repo_root, args.design_dir, args.coverage)

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(report["status"])
        print(
            "counts: interfaces=%d coverage=%d covered=%d no_model=%d tests_files=%d"
            % (
                report["counts"]["interface_catalog"],
                report["counts"]["coverage"],
                report["counts"]["covered"],
                report["counts"]["no_model"],
                report["counts"]["tests_files"],
            )
        )
        print(
            "coverage_only=true implementation_binding=NOT_CLAIMED "
            "runtime=NOT_RUN formal_verdict=false"
        )
        for error in report["errors"]:
            print("ERROR: " + error)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
