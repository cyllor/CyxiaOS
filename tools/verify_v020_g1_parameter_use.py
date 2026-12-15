#!/usr/bin/env python3
"""Verify checked G1 bindings and inventory remaining source candidates."""

import argparse
import ast
from collections import defaultdict
from hashlib import sha256
from io import StringIO
import json
import re
import subprocess
import tokenize

if __package__:
    from . import design_archive
    from .verify_v020_g0_freeze import (
        BASELINE, G1_PARAMETER_BINDINGS as REGISTRY, ROOT, registry_owners, require, strict_json,
    )
    from .verify_v0199_verdicts import safe_file, sha_path
else:
    import design_archive
    from verify_v020_g0_freeze import (
        BASELINE, G1_PARAMETER_BINDINGS as REGISTRY, ROOT, registry_owners, require, strict_json,
    )
    from verify_v0199_verdicts import safe_file, sha_path


DECLARATION = re.compile(
    r"(?m)^[ \t]*(?:pub(?:\([^\n]+\))?[ \t]+)?const[ \t]+([A-Z_][A-Z_0-9]*)[ \t]*:"
)
RUST_TEST = re.compile(r"#\s*\[test\]\s*(?:#\[[^\n]*\]\s*)*fn\s+(\w+)\s*\(")
RUST_NONCODE = re.compile(
    r'''//[^\n]*|/\*|(?<!\w)(?:br|cr|r)(?P<hashes>\#{0,255})"|'''
    r'''(?:b|c)?"(?:\\.|[^"\\])*"|(?:b)?'(?:\\(?:u\{[0-9A-Fa-f_]+\}|x[0-9A-Fa-f]{2}|.)|[^'\\\n])' ''',
    re.S | re.X,
)
BLOCK_MARKER = re.compile(r"/\*|\*/")
CFG = re.compile(r"#\!?\[\s*cfg(?:_attr)?\s*\(|\bcfg!\s*\(")
GENERATED = re.compile(r"\b(include(?:_bytes|_str)?)!\s*\(")
COMPILE_ENV = re.compile(r"\b(env|option_env)!\s*\(")
ENV_NAME = re.compile(r'\s*"([A-Za-z_][A-Za-z_0-9]*)"\s*[,)]')
LITERAL_INCLUDE = re.compile(r'\s*"([^"\\\n]+)"\s*\)')
CONFIGURED_INCLUDE = re.compile(
    r'\s*concat!\s*\(\s*env!\s*\(\s*"(\w+)"\s*\)\s*,\s*"(/[^"\\\n]+)"\s*,?\s*\)\s*\)'
)
ENV_INCLUDE = re.compile(r'\s*env!\s*\(\s*"([A-Za-z_][A-Za-z_0-9]*)"\s*,?\s*\)\s*\)')
NUMBER = re.compile(
    r"(?<![\w'])0(?:[xX][\da-fA-F_]+|[bB][01_]+|[oO][0-7_]+)(?:[iu](?:size|\d+))?\b|"
    r"(?<![\w'])\d[\d_]*(?:\.(?!\.)\d[\d_]*)?(?:[eE][+-]?\d[\d_]*)?(?:[fiu](?:size|\d+))?\b"
)
DELIMITER = re.compile(r"[()\[\]{}=;]")
NATIVE_SUFFIXES = (".S", ".s", ".asm", ".ld", ".lds", ".x")


def mask_rust(source):
    """Mask comments in the first view and comments and literals in the second."""
    uncommented = list(source)
    code = list(source)
    offset = 0
    while match := RUST_NONCODE.search(source, offset):
        first, end = match.span()
        comment = match[0].startswith(("//", "/*"))
        if match[0] == "/*":
            depth = 1
            for token in BLOCK_MARKER.finditer(source, end):
                depth += 1 if token[0] == "/*" else -1
                if depth == 0:
                    end = token.end()
                    break
            require(depth == 0, "unterminated Rust block comment")
        elif match["hashes"] is not None:
            terminator = '"' + match["hashes"]
            last = source.find(terminator, end)
            require(last >= 0, "unterminated Rust raw string")
            end = last + len(terminator)
        blank = [char if char == "\n" else " " for char in source[first:end]]
        code[first:end] = blank
        if comment:
            uncommented[first:end] = blank
        offset = end
    return "".join(uncommented), "".join(code)


def mask_python(source):
    """Keep Python anchors in code, including calls with literal arguments."""
    offsets = [0, *(match.end() for match in re.finditer("\n", source))]
    uncommented = list(source)
    code = list(source)
    for token in tokenize.generate_tokens(StringIO(source).readline):
        comment = token.type == tokenize.COMMENT
        kind = tokenize.tok_name[token.type]
        if not comment and token.type != tokenize.STRING and not kind.startswith(("FSTRING_", "TSTRING_")):
            continue
        first = offsets[token.start[0] - 1] + token.start[1]
        end = offsets[token.end[0] - 1] + token.end[1]
        blank = [char if char == "\n" else " " for char in source[first:end]]
        code[first:end] = blank
        if comment:
            uncommented[first:end] = blank
    return "".join(uncommented), "".join(code)


def definition_span(code, declaration):
    """Find the top-level initializer, skipping array types and nested blocks."""
    depth = 0
    initializer = None
    for token in DELIMITER.finditer(code, declaration.end()):
        value = token[0]
        if value in "([{":
            depth += 1
        elif value in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and value == "=" and initializer is None:
            initializer = token.end()
        elif depth == 0 and value == ";":
            return None if initializer is None else (initializer, token.start())
    return None


def locations(code, uncommented, anchor):
    require(anchor and anchor == anchor.strip(), "invalid empty or padded source anchor")
    pattern = re.escape(anchor)
    if re.match(r"\w", anchor[0]):
        pattern = r"(?<!\w)" + pattern
    if re.match(r"\w", anchor[-1]):
        pattern += r"(?!\w)"
    # A quoted copy of the expression is not a use. The anchor may itself
    # include literals after its first Rust token, as in digest.update(b"...").
    return [match for match in re.finditer(pattern, uncommented) if not code[match.start()].isspace()]


def workspace_sources(root):
    cargo = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--offline", "--locked", "--no-deps", "--format-version", "1"], cwd=root,
    ))
    members = set(cargo["workspace_members"])
    packages = [package for package in cargo["packages"] if package["id"] in members]
    manifests = {}
    targets = {}
    for package in packages:
        manifest = root.joinpath(package["manifest_path"]).relative_to(root)
        manifests[str(manifest)] = sorted(package["features"])
        for target in package["targets"]:
            path = str(root.joinpath(target["src_path"]).relative_to(root))
            targets[path] = sorted(target["kind"])
    roots = [manifest.removesuffix("Cargo.toml") for manifest in manifests]
    files = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root,
    ).decode().split("\0")
    paths = sorted({path for path in files if path and (root / path).is_file()})
    rust_paths = [path for path in paths if path.endswith(".rs") and not path.startswith("vendor/")]
    sources = {path: (root / path).read_text(encoding="utf-8") for path in rust_paths}
    inventory = {
        "cargo_packages": len(manifests),
        "cargo_targets": len(targets),
        "rust_outside_workspace_files": [
            path for path in rust_paths
            if path not in targets and not any(path.startswith(prefix) for prefix in roots)
        ],
        "non_rust_inventory": {
            "assembly_or_linker_files": [path for path in paths if path.endswith(NATIVE_SUFFIXES)
                                         and not path.startswith("vendor/")],
            "tool_sources": [path for path in paths if path.startswith(("tools/", "tests/", ".github/workflows/"))
                             and path.endswith((".py", ".sh", ".yml", ".yaml"))],
            "build_configuration": sorted(set(manifests) | {
                path for path in paths if not path.startswith("vendor/") and (
                    path in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml") or path.startswith(".cargo/")
                    or "/.cargo/" in path or path.endswith(("/Cargo.toml", "/Cargo.lock", "/rust-toolchain.toml"))
                )
            }),
        },
    }
    return sources, inventory, manifests


def source_location(path, text, start, **fields):
    return {"file": path, "line": text.count("\n", 0, start) + 1,
            "column": start - text.rfind("\n", 0, start), **fields}


def macro_end(path, code, start):
    depth = 1
    for token in DELIMITER.finditer(code, start):
        depth += (token[0] == "(") - (token[0] == ")")
        if depth == 0:
            return token.start()
    raise ValueError(f"unterminated macro or attribute at {path}")


def cfg_site(path, source, code, match):
    end = macro_end(path, code, match.end())
    return source_location(path, code, match.start(), condition=source[match.end():end].strip())


def include_site(root, path, source, code, match):
    site = source_location(path, code, match.start(), macro=match[1])
    literal = LITERAL_INCLUDE.match(source, match.end())
    configured = CONFIGURED_INCLUDE.match(source, match.end())
    if literal is not None:
        target = (root / path).parent / literal[1]
    elif configured is not None and configured[1] == "CARGO_MANIFEST_DIR":
        manifest = next((p for p in (root / path).parents if p.is_relative_to(root) and (p / "Cargo.toml").is_file()), None)
        require(manifest is not None, f"manifest-relative include has no manifest: {path}")
        target = manifest / configured[2].lstrip("/")
    else:
        if configured is not None:
            return {**site, "generated_or_configured": True, "base_env": configured[1], "output_suffix": configured[2]}
        direct = ENV_INCLUDE.match(source, match.end())
        if direct is not None:
            return {**site, "generated_or_configured": True, "base_env": direct[1]}
        return {**site, "generated_or_configured": True}
    resolved = target.resolve()
    if resolved.is_relative_to(root):
        return {**site, "input": resolved.relative_to(root).as_posix(), "present": resolved.is_file()}
    return {**site, "input": str(target), "outside_workspace": True}


def classify_candidates(root, candidates, reviews, bindings):
    """Apply explicit source-digest-bound reviews to current exact locations."""
    if not reviews:
        return candidates
    verified_hashes = {}

    def check_file(path, expected):
        if path not in verified_hashes:
            verified_hashes[path] = sha_path(safe_file(root, path))
        require(verified_hashes[path] == expected, f"changed reviewed source or input: {path}")

    remaining = {kind: {(site["file"], site["line"], site["column"]): site for site in sites}
                 for kind, sites in candidates.items()}
    for path, review in reviews.items():
        require(review["sites"], f"empty source review: {path}")
        check_file(path, review["sha256"])
        for reviewed in review["sites"]:
            kind = reviewed["kind"]
            coord = (path, reviewed["line"], reviewed["column"])
            site = remaining.get(kind, {}).get(coord)
            require(site is not None, f"missing or duplicate reviewed {kind}: {coord}")
            require(reviewed["reason"].strip(), f"missing review rationale: {coord}")
            resolutions = {"key", "standard", "nonparameter"} & reviewed.keys()
            require(len(resolutions) == 1, f"expected one review resolution: {coord}")
            if "key" in reviewed:
                key = reviewed["key"]
                require(key in bindings and key in site.get("possible_keys", (key,)),
                        f"unknown parameter or reference owner: {coord}")
            elif "standard" in reviewed:
                standard = reviewed["standard"]
                require(all(standard[field].strip() for field in ("field", "unit", "derivation")),
                        f"incomplete locked field review: {coord}")
                check_file(standard["file"], standard["sha256"])
            else:
                require(reviewed["nonparameter"] is True, f"invalid non-parameter review: {coord}")
            inputs = reviewed.get("inputs", {})
            if kind == "environment_locations":
                require(inputs, f"compile-time environment use needs a locked build input: {coord}")
            if kind == "include_locations":
                require(inputs, f"include needs at least one locked input: {coord}")
                if "input" in site:
                    require(site.get("present") is True and site["input"] in inputs,
                            f"include input is missing or unlocked: {coord}")
                else:
                    output = reviewed.get("generated_output", "")
                    require(output in inputs, f"include needs a locked generated output: {coord}")
                    if "output_suffix" in site:
                        require(("/" + output).endswith(site["output_suffix"]),
                                f"locked output does not match generated include: {coord}")
            for input_path, digest in inputs.items():
                check_file(input_path, digest)
            del remaining[kind][coord]
    return {kind: list(sites.values()) for kind, sites in remaining.items()}


def test_cases(root, path, rust_syntax):
    if path.endswith(".py"):
        tree = ast.parse((root / path).read_bytes(), filename=path)
        return {node.name: node.lineno for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    _, code = rust_syntax.get(path, ("", ""))
    return {case[1]: code.count("\n", 0, case.start(1)) + 1 for case in RUST_TEST.finditer(code)}


def source_revision(root):
    """Identify a checkout with every tracked source visible to Git's status check."""
    git = ["git", "--no-replace-objects"]
    tracked = subprocess.check_output([*git, "ls-files", "-v", "-z"], cwd=root).split(b"\0")
    require(all(entry.startswith(b"H ") for entry in tracked if entry),
            "frozen parameter audit must check every tracked source")
    status = subprocess.check_output(
        [*git, "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", "status",
         "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none"], cwd=root,
    )
    require(not status, "frozen parameter audit requires a clean source checkout")
    commit, tree = subprocess.check_output([*git, "rev-parse", "HEAD^{commit}", "HEAD^{tree}"],
                                           cwd=root, text=True).splitlines()
    return {"source_commit": commit, "source_tree": tree}


def verify(root=ROOT, *, include_candidates=False, frozen_source=False):
    root = root.resolve()
    revision = source_revision(root) if frozen_source else {}
    baseline = design_archive.legacy_file(root, BASELINE).read_bytes()
    registry_wire = design_archive.legacy_file(root, REGISTRY).read_bytes()
    registered = registry_owners(baseline)
    registry = strict_json(registry_wire)
    require(registry["schema"] == "cyxia-v020-g1-parameter-bindings/v1", "invalid parameter binding schema")
    bindings = registry["bindings"]
    require(bindings, "missing registered parameter bindings")
    sources, scope, manifests = workspace_sources(root)
    syntax = {path: mask_rust(source) for path, source in sources.items()}
    anchor_syntax = {**syntax, **{
        path: mask_rust((root / path).read_text(encoding="utf-8"))
        for path in scope["non_rust_inventory"]["assembly_or_linker_files"]
    }}
    tools = scope["non_rust_inventory"].get("tool_sources", ())
    anchor_paths = {path for binding in bindings.values() for group in ("definition_anchors", "uses")
                    for path, _ in binding.get(group, [])}
    for path in sorted(anchor_paths.intersection(tools)):
        if path.endswith(".py"):
            anchor_syntax[path] = mask_python(safe_file(root, path).read_text(encoding="utf-8"))
    declarations = {path: list(DECLARATION.finditer(code)) for path, (_, code) in syntax.items()}
    checked_spans = {path: [] for path in sources}
    anchored = set()
    symbol_keys = defaultdict(list)
    uses = []
    use_sites = set()
    definitions = []
    verified_tests = []
    known_cases = {}
    for key, binding in bindings.items():
        require(registered.get(key) == binding["owner"] and binding["unit"].strip()
                and binding["derivation"].strip(), f"unregistered or incomplete parameter binding {key}")
        explicit = binding.get("definition_anchors", [])
        require((binding.get("definitions") or explicit) and binding["uses"] and binding["tests"],
                f"missing evidence for {key}")
        for path, name, expression in binding.get("definitions", []):
            identity = (path, name)
            matching = [entry for entry in declarations.get(path, ()) if entry[1] == name]
            require(len(matching) == 1 and identity not in anchored, f"ambiguous or missing parameter {path}:{name}")
            uncommented, code = syntax[path]
            span = definition_span(code, matching[0])
            require(span is not None and uncommented[slice(*span)].strip() == expression,
                    f"changed definition for {key}: {path}:{name}")
            checked_spans[path].append((matching[0].start(), span[1]))
            anchored.add(identity)
            definitions.append(source_location(path, code, matching[0].start(), key=key, item=name))
            if key not in symbol_keys[name]:
                symbol_keys[name].append(key)
        for path, anchor in explicit:
            uncommented, code = anchor_syntax.get(path, ("", ""))
            matches = locations(code, uncommented, anchor)
            require(len(matches) == 1 and (path, anchor) not in anchored,
                    f"ambiguous or changed definition anchor for {key}: {path}")
            match = matches[0]
            anchored.add((path, anchor))
            if path in checked_spans:
                checked_spans[path].append(match.span())
            definitions.append(source_location(path, code, match.start(), key=key, item=anchor))
        for path, anchor in binding["uses"]:
            uncommented, code = anchor_syntax.get(path, ("", ""))
            matches = locations(code, uncommented, anchor)
            require(matches, f"missing use of {key} in {path}")
            if path in checked_spans:
                checked_spans[path].extend(match.span() for match in matches)
            positions = [source_location(path, code, match.start()) for match in matches]
            use_sites.update((path, position["line"], position["column"]) for position in positions)
            uses.append({"key": key, "file": path, "lines": [position["line"] for position in positions]})
        for path, case in binding["tests"]:
            if path not in known_cases:
                known_cases[path] = test_cases(root, path, syntax)
            require(case in known_cases[path], f"missing test entry for {key}: {path}:{case}")
            verified_tests.append({"key": key, "file": path, "line": known_cases[path][case], "case": case})

    unresolved = []
    references = []
    literals = []
    cfg = []
    includes = []
    environment = []
    symbols = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(symbol_keys))) + r")\b")
    for path, (uncommented, code) in syntax.items():
        unresolved.extend(source_location(path, code, match.start(), item=match[1])
                          for match in declarations[path] if (path, match[1]) not in anchored)
        confirmed = checked_spans[path]
        for match in symbols.finditer(code):
            if not any(first <= match.start() and match.end() <= end for first, end in confirmed):
                references.append(source_location(path, code, match.start(), item=match[0],
                                                   possible_keys=symbol_keys[match[0]]))
        for match in NUMBER.finditer(code):
            if not any(first <= match.start() and match.end() <= end for first, end in confirmed):
                literals.append(source_location(path, code, match.start(), literal=match[0]))
        cfg.extend(cfg_site(path, uncommented, code, match) for match in CFG.finditer(code))
        include_spans = []
        for match in GENERATED.finditer(code):
            includes.append(include_site(root, path, uncommented, code, match))
            include_spans.append((match.end(), macro_end(path, code, match.end())))
        for match in COMPILE_ENV.finditer(code):
            if any(start <= match.start() < end for start, end in include_spans):
                continue
            variable = ENV_NAME.match(uncommented, match.end())
            environment.append(source_location(path, code, match.start(), macro=match[1],
                                               variable=variable[1] if variable is not None else None))
    pending_scope = [dict(file=path, line=1, column=1, category=category)
                     for category, paths in {**scope["non_rust_inventory"],
                                              "rust_outside_workspace_files": scope["rust_outside_workspace_files"]}.items()
                     for path in paths]
    candidates = dict(declaration_candidates=unresolved, reference_candidates=references,
                      numeric_candidates=literals, cfg_locations=cfg, include_locations=includes,
                      environment_locations=environment,
                      source_file_candidates=pending_scope)
    remaining = classify_candidates(root, candidates, registry.get("source_reviews", {}), bindings)
    missing = sorted(set(registered) - set(bindings))
    gaps = registry.get("gaps", {})
    for key, gap in gaps.items():
        require(key in missing and gap["reason"].strip(), f"invalid parameter gap: {key}")
        require(gap["sources"], f"missing parameter gap source: {key}")
        for path in gap["sources"]:
            safe_file(root, path)
    blockers = {kind: len(sites) for kind, sites in remaining.items() if sites}
    if missing:
        blockers["unmapped_baseline_keys"] = len(missing)
    report = {"status": "OPEN" if blockers else "PASS",
              "scope": "Checked parameter anchors and reviewed workspace source inventory",
              "baseline_sha256": sha256(baseline).hexdigest(), "bindings_sha256": sha256(registry_wire).hexdigest(),
              "source_files": len(sources), "registered_baseline_keys": len(registered),
              "verified_registered_bindings": len(bindings), "verified_use_anchors": len(uses),
              "distinct_verified_use_sites": len(use_sites), "verified_uses": uses,
              "verified_definitions": definitions, "test_entry_points": verified_tests,
              "unmapped_baseline_keys": missing, "parameter_gaps": gaps, "closure_blockers": blockers,
              "reviewed_source_sites": {kind: len(sites) - len(remaining[kind]) for kind, sites in candidates.items()
                                        if len(sites) != len(remaining[kind])},
              "unclassified_named_declarations": len(remaining["declaration_candidates"]),
              "unclassified_named_references": len(remaining["reference_candidates"]),
              "unclassified_numeric_occurrences": len(remaining["numeric_candidates"]),
              "cfg_annotations": len(cfg), "include_calls": len(includes),
              "compile_time_environment_calls": len(environment), **scope}
    if include_candidates:
        report.update(remaining, cargo_manifest_features=manifests)
    if frozen_source:
        require(source_revision(root) == revision, "source revision changed during the parameter audit")
    return {**report, **revision}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list-candidates", action="store_true", help="include unresolved declarations, literals and conditional source locations")
    parser.add_argument("--require-complete", action="store_true", help="fail while any G1 source-use evidence remains open")
    parser.add_argument("--frozen-source", action="store_true", help="bind the report to the clean checked Git commit and tree")
    args = parser.parse_args()
    try:
        report = verify(include_candidates=args.list_candidates, frozen_source=args.frozen_source)
    except (KeyError, OSError, SyntaxError, TypeError, ValueError, subprocess.CalledProcessError,
            tokenize.TokenError) as error:
        parser.exit(1, f"G1 parameter binding check failed: {error}\n")
    print(json.dumps(report, indent=2))
    if args.require_complete and report["status"] != "PASS":
        parser.exit(1, "G1 parameter use is OPEN; the report lists unmapped keys and unclassified source.\n")


if __name__ == "__main__":
    main()
