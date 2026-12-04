#!/usr/bin/env python3
"""Review-only V0.30.2 source custody preflight, not a G0/G1 approval or Judge."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET
import zipfile

DESIGN_COMMIT = "9fa707058cbd93fa0489e48c983e081271c80da1"
MANIFEST_SHA256 = "87ba1ade0233a706d846f8130012d8e2ddbda95a90b3fd9d3d8f6f8d99a65c88"
DESIGN = Path("docs/design/v0.30.2")
ATTACH = Path("02_复核附件")
MANIFEST = ATTACH / "SHA256SUMS.txt"
NS = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def parse_manifest(raw):
    rows = {}
    for line in raw.decode("utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match, "malformed manifest line")
        value, name = match.groups()
        path = Path(name)
        require(not path.is_absolute() and ".." not in path.parts
                and name == path.as_posix() and path != MANIFEST,
                "unsafe or noncanonical manifest path")
        require(name not in rows, "duplicate manifest entry")
        rows[name] = value
    return rows


def docx_paragraphs(raw):
    import io
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        require(len(z.namelist()) == len(set(z.namelist())) and z.testzip() is None,
                "invalid or ambiguous DOCX archive")
        body = ET.fromstring(z.read("word/document.xml")).find("w:body", NS)
        require(body is not None, "missing DOCX body")
        paragraphs = ["".join(t.text or "" for t in p.findall(".//w:t", NS))
                      for p in body.findall(".//w:p", NS)]
        return paragraphs, len(body.findall(".//w:tbl", NS)), len(z.namelist())


def verify_mapping(root, package, mapping, manifest):
    modules = {}
    for d in mapping["documents"]:
        name = d["module"]
        require(name not in modules, "duplicate mapped module")
        for key in ("docx", "markdown"):
            require(manifest.get(d[key + "_path"]) == d[key + "_sha256"],
                    f"{name}: mapping payload digest mismatch")
        new, tables, members = docx_paragraphs((package / d["docx_path"]).read_bytes())
        require(len(new) == d["target_paragraph_count"] and tables == d["table_count"],
                f"{name}: target paragraph/table count mismatch")
        old_path = root / "docs/design/v0.30.1" / d["docx_path"]
        require(old_path.relative_to(root).as_posix() == d["source_path"],
                f"{name}: historical source path mismatch")
        old_raw = old_path.read_bytes()
        require(digest(old_raw) == d["source_sha256"],
                f"{name}: historical source digest mismatch")
        old, _, _ = docx_paragraphs(old_raw)
        require(len(old) == d["source_paragraph_count"] and len(new) >= len(old),
                f"{name}: historical paragraph count mismatch")
        expected = {i for i, (a, b) in enumerate(zip(old, new)) if a != b}
        changes = {c["source_paragraph_id"]: c for c in d["changes"]}
        require(len(changes) == len(d["changes"]) == d["changed_paragraph_count"]
                and set(changes) == expected
                and all(c["old"] == old[i] and c["new"] == new[i]
                        for i, c in changes.items())
                and new[len(old):] == d["appended_paragraphs"],
                f"{name}: paragraph mapping mismatch")
        modules[name] = (new, tables, members)
    require(set(modules) == {"SAD-00"} | {f"F{i:02d}" for i in range(1, 16)},
            "module set mismatch")
    return modules


def stable_test_cells(path, expected_ids):
    """Read each stable test's actual OOXML table cells, not nearby prose."""
    expected_ids = set(expected_ids)
    rows = {}
    with zipfile.ZipFile(path) as z:
        body = ET.fromstring(z.read("word/document.xml")).find("w:body", NS)
        require(body is not None, "missing stable test body")
        for tr in body.findall(".//w:tr", NS):
            cells = [" ".join("".join(t.text or "" for t in p.findall(".//w:t", NS))
                              for p in cell.findall(".//w:p", NS)).strip()
                     for cell in tr.findall("w:tc", NS)]
            if cells and cells[0] in expected_ids:
                require(cells[0] not in rows and len(cells) >= 3,
                        "duplicate or incomplete stable test definition")
                rows[cells[0]] = cells[1:]
    require(set(rows) == expected_ids, "missing stable test definition")
    return rows


def stable_matrix_rows(root, package, mapping):
    """Project verified current and historical table rows into review metadata.

    This is a design review check; it neither freezes semantic_revision nor
    assigns runtime verdicts. Call after verify_mapping has checked custody.
    """
    rows = {}
    for d in mapping["documents"]:
        ids = d["stable_test_ids"]
        if not ids:
            continue
        current = stable_test_cells(package / d["docx_path"], ids)
        previous = stable_test_cells(root / d["source_path"], ids)
        module = d["module"]
        for test_id, cells in current.items():
            require(test_id not in rows, "duplicate stable test owner")
            revision = "修订断言" if cells != previous[test_id] else "保留断言"
            link = f'[{module} 正文](../{d["markdown_path"]})'
            rows[test_id] = [module, revision, "NOT_RUN", "；".join(cells), link]
    require(set(rows) == set(mapping["original_stable_test_ids"]),
            "stable test projection mismatch")
    return rows


def verify_matrix(text, mapping, f15, expected_stable):
    stable, added = {}, {}
    proof_counts = Counter()
    conditional = []
    test_section = False
    headers = {
        ("测试ID", "主题", "状态", "断言与证据要求"),
        ("测试ID", "分册", "与底稿关系", "状态", "本版场景及判定", "规范入口"),
    }
    for line in text.splitlines():
        if line.startswith("## "):
            test_section = line in {"## 1. 新增32项", "## 2. 原有127个稳定ID"}
        if line.lstrip().startswith("|"):
            require(line.rstrip().endswith("|"), "unterminated matrix row")
        row = [x.strip() for x in line.split("|")[1:-1]]
        if not row:
            continue
        test_id = row[0]
        if re.fullmatch(r"(?:SEC-[PMFNDS]|[AEHJ])\d{2}", test_id):
            require(len(row) == 6 and row[3] == "NOT_RUN"
                    and row[2] in {"修订断言", "保留断言"}, "invalid stable test row")
            require(test_id not in stable, "duplicate stable test ID")
            require(row[1:] == expected_stable.get(test_id),
                    f"{test_id}: stable matrix row mismatch")
            stable[test_id] = row[2]
        elif re.fullmatch(r"V302-(?:UT|IT|CT|VM|SEC)\d{2}", test_id):
            require(len(row) == 4 and row[2] == "NOT_RUN", "invalid V302 row")
            require(test_id not in added, "duplicate V302 test ID")
            added[test_id] = (row[1], row[3])
            declaration = re.match(r"适用证明：([SQMA、]+)(（能力适用时）)?。", row[3])
            require(declaration is not None, "invalid proof declaration")
            classes = declaration[1].split("、")
            require(len(classes) == len(set(classes)), "duplicate proof class")
            proof_counts.update(classes)
            if declaration[2]:
                require(classes[-1] == "A", "ambiguous conditional proof")
                conditional.append(test_id)
        elif test_section or len(row) in (4, 6):
            require(tuple(row) in headers or all(cell == "---" for cell in row),
                    "unrecognized test matrix row")
    owners = [i for d in mapping["documents"] for i in d["stable_test_ids"]]
    require(len(owners) == len(set(owners)) == 127 and set(owners) == set(stable),
            "stable ID owner mapping mismatch")
    require(set(stable) == set(mapping["original_stable_test_ids"])
            and len(stable) == len(mapping["original_stable_test_ids"]) == 127,
            "stable ID set mismatch")
    require(set(added) == set(mapping["new_v302_test_ids"])
            and len(added) == len(mapping["new_v302_test_ids"]) == 32,
            "V302 ID set mismatch")
    actual = {}
    for i, paragraph in enumerate(f15):
        key = paragraph.split(maxsplit=1)[0] if paragraph else ""
        if key in added and paragraph != key:
            require(key not in actual and i + 1 < len(f15), "ambiguous F15 V302 definition")
            actual[key] = (paragraph.split(maxsplit=1)[1], f15[i + 1])
    require(actual == added, "F15 V302 assertion mismatch")
    return {"stable_test_ids": len(stable), "new_test_ids": len(added),
            "stable_revised_rows": sum(v == "修订断言" for v in stable.values()),
            "stable_retained_rows": sum(v == "保留断言" for v in stable.values()),
            "new_design_proof_mentions": dict(sorted(proof_counts.items())),
            "conditional_arch_rows": sorted(conditional)}


def review(root):
    package = root / DESIGN
    require(not package.is_symlink() and not any(p.is_symlink() for p in package.rglob("*")),
            "symlink in design package")
    raw = (package / MANIFEST).read_bytes()
    require(digest(raw) == MANIFEST_SHA256, "unapproved design manifest identity")
    manifest = parse_manifest(raw)
    paths = {p.relative_to(package).as_posix() for p in package.rglob("*") if p.is_file()}
    require(paths == set(manifest) | {MANIFEST.as_posix()}, "design package closure mismatch")
    for name, expected in manifest.items():
        p = package / name
        require(not p.is_symlink() and digest(p.read_bytes()) == expected,
                f"design payload digest mismatch: {name}")
    mapping = json.loads((package / ATTACH / "文档映射.json").read_bytes())
    require(mapping["status"] == "DRAFT", "unexpected document status")
    modules = verify_mapping(root, package, mapping, manifest)
    require(len(manifest) == 37, "design payload count mismatch")
    catalog = verify_matrix((package / ATTACH / "验收矩阵.md").read_text(encoding="utf-8"),
                            mapping, modules["F15"][0],
                            stable_matrix_rows(root, package, mapping))
    return {"design_commit": DESIGN_COMMIT, "manifest_sha256": MANIFEST_SHA256,
            "design_custody": "VERIFIED", "G0": "REVIEW_PENDING", "G1": "NOT_READY",
            "documents": len(modules), "files": len(manifest),
            "tables": sum(v[1] for v in modules.values()),
            "docx_members": sum(v[2] for v in modules.values()),
            "changed_paragraphs": sum(d["changed_paragraph_count"] for d in mapping["documents"]),
            "appended_paragraphs": sum(len(d["appended_paragraphs"]) for d in mapping["documents"]),
            "runtime_status": "NOT_RUN", **catalog}


if __name__ == "__main__":
    try:
        print(json.dumps(review(Path(__file__).resolve().parents[1]), indent=2, ensure_ascii=False))
    except (ValueError, OSError, KeyError, ET.ParseError, zipfile.BadZipFile) as exc:
        print(f"design custody rejected: {exc}", file=sys.stderr)
        sys.exit(1)
