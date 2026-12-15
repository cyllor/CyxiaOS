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

if __package__:
    from . import design_archive
else:
    import design_archive

INITIAL_DESIGN_COMMIT = "9fa707058cbd93fa0489e48c983e081271c80da1"
INITIAL_MANIFEST_SHA256 = "87ba1ade0233a706d846f8130012d8e2ddbda95a90b3fd9d3d8f6f8d99a65c88"
# Compatibility alias for the historical initial package, never the current revision.
DESIGN_COMMIT = INITIAL_DESIGN_COMMIT
SOURCE_COMMIT = "ef8557739f8b6f2175cbd10bf3c3b3bb701f9d90"
V0301_SOURCE_COMMIT = "ddb37bc69b2401e43a63dd67b8af830e11d5eb04"
DOCUMENT_REVISION = "attachment-r2"
MANIFEST_SHA256 = "a18c0151fa63c93e9b0418df5714d9e56f1bafe4aeb6fad8310985b16bb4b42e"
PREVIOUS_DOCUMENT_REVISION = "attachment-r1"
PREVIOUS_MANIFEST_SHA256 = "370384fcb374fc318c6ed68d57797e46e12d7695d9ff46003804d70a1033c667"
REVISION_SOURCE_COMMIT = "b17a54ba1c66794de447329d89177b3c691a5202"
PAYLOAD_FILES = 44
DESIGN = Path("docs/design/v0.30.2")
ATTACH = Path("02_复核附件")
MANIFEST = ATTACH / "SHA256SUMS.txt"
HISTORY = ATTACH / "history"
MODULES = {"SAD-00"} | {f"F{i:02d}" for i in range(1, 16)}
RETAINED_V302_IDS = {f"V302-{kind}{i:02d}"
                     for kind, count in (("UT", 8), ("IT", 12), ("CT", 4),
                                         ("VM", 4), ("SEC", 4))
                     for i in range(1, count + 1)}
ATTACHMENT_IDS = {f"V302-CP{i:02d}" for i in range(1, 13)}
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


def docx_body(raw):
    import io
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        require(len(z.namelist()) == len(set(z.namelist())) and z.testzip() is None,
                "invalid or ambiguous DOCX archive")
        body = ET.fromstring(z.read("word/document.xml")).find("w:body", NS)
        require(body is not None, "missing DOCX body")
        return body, len(z.namelist())


def body_paragraphs(body):
    return ["".join(t.text or "" for t in p.findall(".//w:t", NS))
            for p in body.findall(".//w:p", NS)]


def docx_paragraphs(raw):
    body, members = docx_body(raw)
    return body_paragraphs(body), len(body.findall(".//w:tbl", NS)), members


def same_ids(actual, expected):
    return len(actual) == len(set(actual)) == len(expected) and set(actual) == set(expected)


def initial_mapping(package):
    """Authenticate the unchanged initial V302 map and review using its fixed manifest."""
    raw = (package / HISTORY / "initial-v0302-SHA256SUMS.txt").read_bytes()
    require(digest(raw) == INITIAL_MANIFEST_SHA256,
            "unapproved initial design manifest identity")
    manifest = parse_manifest(raw)
    require(len(manifest) == 37, "initial design payload count mismatch")
    raw = (package / HISTORY / "initial-v0302-map.json").read_bytes()
    require(digest(raw) == manifest.get((ATTACH / "文档映射.json").as_posix()),
            "initial mapping digest mismatch")
    require(digest((package / HISTORY / "initial-v0302-review.md").read_bytes())
            == manifest.get((ATTACH / "复核报告.md").as_posix()),
            "initial review digest mismatch")
    mapping = json.loads(raw)
    require(mapping["status"] == "DRAFT"
            and mapping["source_commit"] == V0301_SOURCE_COMMIT
            and mapping["source_directory"] == "docs/design/v0.30.1",
            "initial source chain identity mismatch")
    documents = mapping["documents"]
    require(len(documents) == len(MODULES) and {d["module"] for d in documents} == MODULES,
            "initial module set mismatch")
    for d in documents:
        for key in ("docx", "markdown"):
            require(manifest.get(d[key + "_path"]) == d[key + "_sha256"],
                    f'{d["module"]}: initial payload digest mismatch')
    require(same_ids(mapping["new_v302_test_ids"], RETAINED_V302_IDS),
            "initial test ID lineage mismatch")
    return mapping


def verify_initial_lineage(mapping, initial, document_revision):
    """Verify the common cumulative initial-V302 mapping, including its ID lineage."""
    require(mapping["document_revision"] == document_revision
            and mapping["source_commit"] == SOURCE_COMMIT
            and mapping["source_directory"] == DESIGN.as_posix()
            and mapping["history"] == {
                "initial_v0302_commit": INITIAL_DESIGN_COMMIT,
                "initial_v0301_source_commit": V0301_SOURCE_COMMIT,
                "archived_mapping": "history/initial-v0302-map.json",
                "archived_review": "history/initial-v0302-review.md",
                "archived_manifest": "history/initial-v0302-SHA256SUMS.txt",
                "archived_manifest_sha256": INITIAL_MANIFEST_SHA256,
            }, "source chain identity mismatch")
    require(same_ids(mapping["original_stable_test_ids"], initial["original_stable_test_ids"])
            and same_ids(mapping["retained_v302_test_ids"], initial["new_v302_test_ids"])
            and same_ids(mapping["added_attachment_test_ids"], ATTACHMENT_IDS)
            and same_ids(mapping["new_v302_test_ids"], RETAINED_V302_IDS | ATTACHMENT_IDS),
            "test ID lineage mismatch")


def revision_source_identity():
    return {
        "schema": "CyxiaOS.DesignRevisionSource.v1",
        "commit": REVISION_SOURCE_COMMIT,
        "document_revision": PREVIOUS_DOCUMENT_REVISION,
        "manifest_sha256": PREVIOUS_MANIFEST_SHA256,
        "archived_mapping": "history/attachment-r1-map.json",
        "archived_review": "history/attachment-r1-review.md",
        "archived_manifest": "history/attachment-r1-SHA256SUMS.txt",
    }


def verify_source_chain(mapping, initial):
    verify_initial_lineage(mapping, initial, DOCUMENT_REVISION)
    require(mapping.get("revision_source") == revision_source_identity(),
            "revision input identity mismatch")


def previous_mapping(package, initial=None):
    """Authenticate the immutable r1 input without relabelling its old source fields."""
    source = revision_source_identity()
    raw = (package / ATTACH / source["archived_manifest"]).read_bytes()
    require(digest(raw) == PREVIOUS_MANIFEST_SHA256,
            "unapproved previous design manifest identity")
    manifest = parse_manifest(raw)
    require(len(manifest) == 41, "previous design payload count mismatch")
    raw = (package / ATTACH / source["archived_mapping"]).read_bytes()
    require(digest(raw) == manifest.get((ATTACH / "文档映射.json").as_posix()),
            "previous mapping digest mismatch")
    require(digest((package / ATTACH / source["archived_review"]).read_bytes())
            == manifest.get((ATTACH / "复核报告.md").as_posix()),
            "previous review digest mismatch")
    mapping = json.loads(raw)
    initial = initial if initial is not None else initial_mapping(package)
    require(mapping["status"] == "DRAFT", "unexpected previous document status")
    verify_initial_lineage(mapping, initial, PREVIOUS_DOCUMENT_REVISION)
    documents = mapping["documents"]
    require(len(documents) == len(MODULES) and {d["module"] for d in documents} == MODULES,
            "previous module set mismatch")
    for document in documents:
        initial_document(initial, document)
        for key in ("docx", "markdown"):
            require(manifest.get(document[key + "_path"]) == document[key + "_sha256"],
                    f'{document["module"]}: previous payload digest mismatch')
    return mapping


def previous_document(previous, document):
    matches = [d for d in previous["documents"] if d["module"] == document["module"]]
    require(len(matches) == 1, "previous module mapping mismatch")
    old = matches[0]
    require(document["docx_path"] == old["docx_path"]
            and document["markdown_path"] == old["markdown_path"]
            and document.get("revision_source_sha256") == old["docx_sha256"],
            f'{document["module"]}: revision input digest/path mismatch')
    return old


def initial_document(initial, document):
    matches = [d for d in initial["documents"] if d["module"] == document["module"]]
    require(len(matches) == 1, "initial module mapping mismatch")
    old = matches[0]
    require(document["docx_path"] == old["docx_path"]
            and document["markdown_path"] == old["markdown_path"]
            and document["source_path"] == (DESIGN / old["docx_path"]).as_posix(),
            f'{document["module"]}: direct source path mismatch')
    require(document["source_sha256"] == old["docx_sha256"],
            f'{document["module"]}: direct source digest mismatch')
    require(same_ids(document["stable_test_ids"], old["stable_test_ids"]),
            f'{document["module"]}: stable test ID lineage mismatch')
    return old


def historical_path(root, document):
    root = design_archive.archived_root(root)
    path = root / "docs/design/v0.30.1" / document["docx_path"]
    require(path.relative_to(root).as_posix() == document["source_path"],
            f'{document["module"]}: historical source path mismatch')
    require(not path.is_symlink() and digest(path.read_bytes()) == document["source_sha256"],
            f'{document["module"]}: historical source digest mismatch')
    return path


def historical_source_path(root, package, mapping, document):
    """Return the authenticated V301 source used for stable assertion relationships."""
    initial = initial_mapping(package)
    verify_source_chain(mapping, initial)
    return historical_path(root, initial_document(initial, document))


def reconstruct_initial_body(root, document):
    """Rebuild initial V302 paragraph/table text, not its original DOCX ZIP bytes."""
    body, _ = docx_body(historical_path(root, document).read_bytes())
    paragraphs = body.findall(".//w:p", NS)
    old = body_paragraphs(body)
    require(len(old) == document["source_paragraph_count"],
            f'{document["module"]}: historical paragraph count mismatch')
    changes = document["changes"]
    ids = [c["source_paragraph_id"] for c in changes]
    require(len(ids) == len(set(ids)) == document["changed_paragraph_count"]
            and all(type(i) is int and 0 <= i < len(old) for i in ids)
            and all(c["old"] == old[c["source_paragraph_id"]] and c["new"] != c["old"]
                    for c in changes), f'{document["module"]}: initial paragraph mapping mismatch')
    for change in changes:
        p = paragraphs[change["source_paragraph_id"]]
        nodes = p.findall(".//w:t", NS)
        if not nodes:
            nodes = [ET.SubElement(ET.SubElement(p, f'{{{NS["w"]}}}r'), f'{{{NS["w"]}}}t')]
        nodes[0].text = change["new"]
        for node in nodes[1:]:
            node.text = ""
    for text in document["appended_paragraphs"]:
        p = ET.Element(f'{{{NS["w"]}}}p')
        ET.SubElement(ET.SubElement(p, f'{{{NS["w"]}}}r'), f'{{{NS["w"]}}}t').text = text
        body.insert(len(body) - int(body[-1].tag == f'{{{NS["w"]}}}sectPr'), p)
    require(len(body_paragraphs(body)) == document["target_paragraph_count"]
            and len(body.findall(".//w:tbl", NS)) == document["table_count"],
            f'{document["module"]}: initial paragraph/table count mismatch')
    return body


def direct_source_body(root, package, mapping, document):
    """Return initial V302 semantic OOXML from the fixed V301 -> V302 map chain.

    The source_sha256 is anchored by the archived initial manifest. Reconstructed
    XML is a text/table projection only; its serialization is not that DOCX hash.
    """
    initial = initial_mapping(package)
    verify_source_chain(mapping, initial)
    return reconstruct_initial_body(root, initial_document(initial, document))


def verify_mapping(root, package, mapping, manifest):
    initial = initial_mapping(package)
    verify_source_chain(mapping, initial)
    previous = previous_mapping(package, initial)
    modules = {}
    for d in mapping["documents"]:
        name = d["module"]
        require(name not in modules, "duplicate mapped module")
        previous_document(previous, d)
        for key in ("docx", "markdown"):
            require(manifest.get(d[key + "_path"]) == d[key + "_sha256"],
                    f"{name}: mapping payload digest mismatch")
        new, tables, members = docx_paragraphs((package / d["docx_path"]).read_bytes())
        require(len(new) == d["target_paragraph_count"] and tables == d["table_count"],
                f"{name}: target paragraph/table count mismatch")
        old = body_paragraphs(reconstruct_initial_body(root, initial_document(initial, d)))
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
    require(set(modules) == MODULES, "module set mismatch")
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
    initial = initial_mapping(package)
    verify_source_chain(mapping, initial)
    rows = {}
    for d in mapping["documents"]:
        ids = d["stable_test_ids"]
        if not ids:
            continue
        current = stable_test_cells(package / d["docx_path"], ids)
        previous = stable_test_cells(historical_path(root, initial_document(initial, d)), ids)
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
            test_section = line in {"## 1. 新增32项", "## 2. 原有127个稳定ID",
                                   "## 1. V302 追加用例（原32项与本次12项，共44项）"}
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
        elif re.fullmatch(r"V302-(?:UT|IT|CT|VM|SEC|CP)\d{2}", test_id):
            require(len(row) == 4 and row[2] == "NOT_RUN", "invalid V302 row")
            require(test_id not in added, "duplicate V302 test ID")
            added[test_id] = (row[1], row[3])
            declaration = re.match(
                r"适用证明：([SQMA、]+)(（(?:能力适用时|相关硬件证明适用时)）)?。", row[3])
            require(declaration is not None, "invalid proof declaration")
            classes = declaration[1].split("、")
            require(all(c in {"S", "Q", "M", "A"} for c in classes),
                    "invalid proof declaration")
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
            and len(added) == len(mapping["new_v302_test_ids"]) == 44
            and set(added) == RETAINED_V302_IDS | ATTACHMENT_IDS,
            "V302 ID set mismatch")
    actual = {}
    for i, paragraph in enumerate(f15):
        key = paragraph.split(maxsplit=1)[0] if paragraph else ""
        if key in added and paragraph != key:
            require(key not in actual and i + 1 < len(f15), "ambiguous F15 V302 definition")
            actual[key] = (paragraph.split(maxsplit=1)[1], f15[i + 1])
    require(actual == added, "F15 V302 assertion mismatch")
    return {"stable_test_ids": len(stable), "new_test_ids": len(added),
            "retained_v302_test_ids": len(RETAINED_V302_IDS),
            "added_attachment_test_ids": len(ATTACHMENT_IDS),
            "stable_revised_rows": sum(v == "修订断言" for v in stable.values()),
            "stable_retained_rows": sum(v == "保留断言" for v in stable.values()),
            "new_design_proof_mentions": dict(sorted(proof_counts.items())),
            "conditional_arch_rows": sorted(conditional)}


def review(root):
    root = design_archive.archived_root(root)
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
    require(len(manifest) == PAYLOAD_FILES, "design payload count mismatch")
    catalog = verify_matrix((package / ATTACH / "验收矩阵.md").read_text(encoding="utf-8"),
                            mapping, modules["F15"][0],
                            stable_matrix_rows(root, package, mapping))
    return {"document_revision": DOCUMENT_REVISION, "source_commit": SOURCE_COMMIT,
            "initial_design_commit": INITIAL_DESIGN_COMMIT,
            "initial_manifest_sha256": INITIAL_MANIFEST_SHA256,
            "revision_source_commit": REVISION_SOURCE_COMMIT,
            "revision_source_document_revision": PREVIOUS_DOCUMENT_REVISION,
            "revision_source_manifest_sha256": PREVIOUS_MANIFEST_SHA256,
            "manifest_sha256": MANIFEST_SHA256,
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
