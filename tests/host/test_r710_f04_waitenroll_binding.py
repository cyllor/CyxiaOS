"""F04.WaitEnroll source-level default-path evidence guard (static only).

This file does not build or run CyxiaOS.  It pins the source facts that make
the narrow ``Objects::receive`` WaitEnroll binding reachable from the default
kernel feature set:

* ``v040-ipc-wait-bridge-trial`` is in ``kernel/Cargo.toml`` ``default`` while
  the other V0.4 trial features remain default-off;
* every use of that feature name in ``kernel/src`` is a ``#[cfg(...)]`` gate
  and those gates live in ``signed_syscalls.rs``;
* ``Objects::receive`` exists and has a call site for each wait-bridge
  helper, each inside a block attached to that feature gate;
* ``signed_syscalls`` is declared only by the ``cyxia_startup_catalog`` module
  graph (``smp.rs`` -> ``production/authorized.rs``); the non-catalog default
  selection is ``production/resident.rs``, which never names it;
* the R2-ICD-015 ledger row's source sha256 equals the current file sha256
  (read from the ledger rather than hard-coded, so a coordinated update can
  re-pin).

No semantics, no compilation, no native/QEMU execution and no gate promotion
are claimed.  Design remains Proposed / NOT_RUN.

Run from the worktree root:
    python3 -B -m unittest tests.host.test_r710_f04_waitenroll_binding -v
"""

from __future__ import annotations

import csv
import hashlib
import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KERNEL = ROOT / "kernel"
CARGO = KERNEL / "Cargo.toml"
SIGNED_SYSCALLS = KERNEL / "src/arch/aarch64/production/signed_syscalls.rs"
AUTHORIZED = SIGNED_SYSCALLS.with_name("authorized.rs")
SIGNED_RESIDENT = SIGNED_SYSCALLS.with_name("signed_resident.rs")
RESIDENT = SIGNED_SYSCALLS.with_name("resident.rs")
SMP = KERNEL / "src/arch/aarch64/smp.rs"
STARTUP_CATALOG_BUILD = KERNEL / "build/startup_catalog.rs"
LEDGER = ROOT / "docs/implementation/r710_implementation_binding.csv"
EVIDENCE_DOC = ROOT / "docs/implementation/v040-f04-waitenroll-evidence-20261226.md"

FEATURE = "v040-ipc-wait-bridge-trial"
CATALOG_CFG = "cyxia_startup_catalog"
HELPERS = (
    "enroll_blocking_recv",
    "complete_recv",
    "acknowledge_and_retire",
    "timeout_blocking_recv",
)

# A #[cfg(...)] attribute, including multi-line all(...)/any(...) forms.
CFG_ATTRIBUTE = re.compile(r"#\s*\[\s*cfg\s*\(.*?\)\s*\]", re.S)


def _mask_rust(source: str, *, strings: bool) -> str:
    """Blank comments (and optionally string literals) while keeping offsets.

    Newlines are preserved so offsets still map to the same source lines.
    This is deliberately a small lexer only for the constructs in the files
    inspected here; it is not a Rust parser.
    """

    out = list(source)
    n = len(source)
    i = 0

    def blank(start: int, end: int) -> None:
        for index in range(start, min(end, n)):
            if out[index] != "\n":
                out[index] = " "

    while i < n:
        if source.startswith("//", i):
            end = source.find("\n", i)
            if end == -1:
                end = n
            blank(i, end)
            i = end
        elif source.startswith("/*", i):
            depth = 1
            end = i + 2
            while end < n and depth:
                if source.startswith("/*", end):
                    depth += 1
                    end += 2
                elif source.startswith("*/", end):
                    depth -= 1
                    end += 2
                else:
                    end += 1
            blank(i, end)
            i = end
        elif source[i] == '"':
            end = i + 1
            while end < n:
                if source[end] == "\\":
                    end += 2
                    continue
                if source[end] == '"':
                    end += 1
                    break
                end += 1
            if strings:
                blank(i, end)
            i = end
        else:
            raw = re.match(r"(?:b|c)?r(#*)\"", source[i:])
            if raw and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_")):
                closing = '"' + raw.group(1)
                end = source.find(closing, i + raw.end())
                end = n if end == -1 else end + len(closing)
                if strings:
                    blank(i, end)
                i = end
            else:
                i += 1
    return "".join(out)


def _block_end(masked: str, open_brace: int) -> int:
    """Return the matching close brace for ``masked[open_brace] == '{'``."""
    depth = 0
    for index in range(open_brace, len(masked)):
        char = masked[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
    raise AssertionError("unbalanced brace block at offset %d" % open_brace)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _item_boundary(masked: str, start: int) -> int | None:
    """Find the next item boundary after an attribute, ignoring call args."""
    depth = 0
    angle = 0
    for index in range(start, len(masked)):
        char = masked[index]
        if char in "([":
            depth += 1
        elif char in ")]":
            depth = max(depth - 1, 0)
        elif char == "<" and index > 0 and (
            masked[index - 1].isalnum() or masked[index - 1] in "_:"
        ):
            angle += 1
        elif char == ">" and angle:
            angle -= 1
        elif depth == 0 and angle == 0 and char in "{;,":
            return index
    return None


def _receive_body(masked: str) -> tuple[int, int]:
    """Return the ``Objects::receive`` body span in masked source offsets."""
    impl = re.search(r"\bimpl\s+Objects\s*\{", masked)
    if impl is None:
        raise AssertionError("impl Objects not found")
    impl_open = impl.end() - 1
    impl_end = _block_end(masked, impl_open)
    receive = re.search(r"\bfn\s+receive\s*\(", masked[impl_open:impl_end])
    if receive is None:
        raise AssertionError("Objects::receive not found")
    open_brace = masked.find("{", impl_open + receive.end())
    if open_brace == -1 or open_brace >= impl_end:
        raise AssertionError("Objects::receive body not found")
    return open_brace, _block_end(masked, open_brace)


def _nearest_cfg_scope(clean: str, masked: str, offset: int) -> str | None:
    """Return the nearest preceding #[cfg(...)] text when it scopes ``offset``.

    The check is intentionally shallow: walk from the attribute to the first
    item boundary (``{`` block, ``;`` statement or ``,`` field) and see
    whether the offset sits inside it.  It is not a full cfg evaluator.
    """
    attrs = [match for match in CFG_ATTRIBUTE.finditer(clean) if match.end() <= offset]
    if not attrs:
        return None
    attr = attrs[-1]
    boundary_offset = _item_boundary(masked, attr.end())
    if boundary_offset is None:
        return None
    if masked[boundary_offset] == "{":
        scope_end = _block_end(masked, boundary_offset)
    else:
        scope_end = boundary_offset
    if offset > scope_end:
        return None
    return attr.group(0)


def _feature_gated(clean: str, masked: str, offset: int) -> bool:
    attribute = _nearest_cfg_scope(clean, masked, offset)
    if attribute is None:
        return False
    feature = r'feature\s*=\s*"' + re.escape(FEATURE) + r'"'
    if re.search(feature, attribute) is None:
        return False
    # A negated feature clause does not enable the call site.
    return re.search(r"not\s*\(\s*" + feature + r"\s*\)", attribute) is None


def _catalog_gated(clean: str, masked: str, offset: int) -> bool:
    attribute = _nearest_cfg_scope(clean, masked, offset)
    if attribute is None:
        return False
    if re.search(r"\b" + re.escape(CATALOG_CFG) + r"\b", attribute) is None:
        return False
    return (
        re.search(r"not\s*\(\s*" + re.escape(CATALOG_CFG) + r"\s*\)", attribute)
        is None
    )


def _signed_syscalls_reference_offsets(clean: str, masked: str, path: Path) -> list[int]:
    """Count module graph edges, not the owner's exact child path literal."""
    positions = [match.start() for match in re.finditer(r"\bsigned_syscalls\b", clean)]
    if path != SIGNED_SYSCALLS:
        return positions
    child = re.compile(
        r'^#\[cfg\(all\(\s*feature\s*=\s*"v040-role-handoff"\s*,\s*'
        r'cyxia_business_package\s*,\s*cyxia_startup_catalog\s*\)\)\]\s*'
        r'#\[path\s*=\s*"(?P<owner>signed_syscalls)/endpoint_handoff\.rs"\]\s*'
        r'mod\s+endpoint_handoff\s*;',
        re.M,
    )
    matches = list(child.finditer(clean))
    # Exempt only one real canonical declaration (not text inside a string).
    if len(matches) == 1 and masked[matches[0].start()] == "#":
        positions.remove(matches[0].start("owner"))
    return positions


def _code_files() -> list[Path]:
    return sorted((KERNEL / "src").rglob("*.rs"))


class F04WaitEnrollDefaultPathEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.features = tomllib.loads(CARGO.read_text(encoding="utf-8"))["features"]
        cls.signed_text = SIGNED_SYSCALLS.read_text(encoding="utf-8")
        cls.signed_clean = _mask_rust(cls.signed_text, strings=False)
        cls.signed_masked = _mask_rust(cls.signed_text, strings=True)

    def test_default_features_enable_only_known_v040_trials(self):
        default = self.features["default"]
        self.assertIn(FEATURE, default)
        self.assertEqual(default.count(FEATURE), 1)
        self.assertEqual(self.features[FEATURE], [])

        # Only the default list (not a feature dependency) enables the trial.
        for name, values in self.features.items():
            if name in ("default", FEATURE):
                continue
            self.assertNotIn(
                FEATURE, values, "%s would also enable %s" % (name, FEATURE)
            )

        self.assertNotIn("v040-time-quality-candidate", default)
        self.assertNotIn("v040-f03-shared-ro-map-trial", default)
        allowed = {FEATURE, "v040-cap-validate-native-gate-trial", "v040-role-handoff"}
        for name in self.features:
            if name.startswith("v040-") and name not in allowed:
                self.assertNotIn(
                    name, default, "other V0.4 trial must remain default-off"
                )

    def test_feature_cfg_occurrences_are_confined_to_signed_syscalls(self):
        mentioning = []
        for path in _code_files():
            raw = path.read_text(encoding="utf-8")
            if FEATURE not in raw:
                continue
            clean = _mask_rust(raw, strings=False)
            if FEATURE in clean:
                mentioning.append(path.relative_to(ROOT).as_posix())
        self.assertEqual(
            mentioning,
            [SIGNED_SYSCALLS.relative_to(ROOT).as_posix()],
            "feature cfg must only appear in signed_syscalls.rs",
        )

        occurrences = [
            match.start()
            for match in re.finditer(re.escape(FEATURE), self.signed_clean)
        ]
        self.assertGreater(len(occurrences), 0)
        cfg_attributes = [
            match
            for match in CFG_ATTRIBUTE.finditer(self.signed_clean)
            if FEATURE in match.group(0)
        ]
        self.assertGreater(len(cfg_attributes), 0)
        for offset in occurrences:
            self.assertTrue(
                any(
                    match.start() <= offset < match.end()
                    for match in cfg_attributes
                ),
                "feature mention outside #[cfg(...)] at line %d"
                % _line_of(self.signed_clean, offset),
            )

    def test_objects_receive_has_feature_gated_wait_bridge_calls(self):
        start, end = _receive_body(self.signed_masked)
        self.assertRegex(self.signed_clean, r"\bfn\s+receive\s*\(")
        body = self.signed_masked[start : end + 1]
        compact = re.sub(r"\s+", "", body)

        for helper in HELPERS:
            pattern = re.compile(r"\.\s*" + re.escape(helper) + r"\s*\(")
            offsets = [start + match.start() for match in pattern.finditer(body)]
            self.assertTrue(
                offsets,
                "Objects::receive does not call %s" % helper,
            )
            receiver = "staged_wait." if helper == "acknowledge_and_retire" else ".wait."
            self.assertIn(
                receiver + helper + "(",
                compact,
                "call does not go through the route wait bridge: %s" % helper,
            )
            self.assertTrue(
                any(
                    _feature_gated(self.signed_clean, self.signed_masked, offset)
                    for offset in offsets
                ),
                "%s call is not in a #[cfg(feature = %r)] block"
                % (helper, FEATURE),
            )

    def test_signed_syscalls_child_path_is_not_a_module_graph_edge(self):
        child = ('#[cfg(all(feature = "v040-role-handoff", cyxia_business_package, '
                 'cyxia_startup_catalog))]\n'
                 '#[path = "signed_syscalls/endpoint_handoff.rs"]\n'
                 'mod endpoint_handoff;')

        def offsets(text, path=SIGNED_SYSCALLS):
            return _signed_syscalls_reference_offsets(
                _mask_rust(text, strings=False), _mask_rust(text, strings=True), path
            )

        self.assertEqual(offsets(child), [])
        self.assertEqual(len(offsets(child, SIGNED_RESIDENT)), 1)
        self.assertEqual(len(offsets(child + "\nuse super::signed_syscalls;")), 1)
        self.assertEqual(len(offsets(child.replace("endpoint_handoff.rs", "other.rs"))), 1)
        self.assertEqual(len(offsets(child.replace("cyxia_startup_catalog", "other_cfg"))), 1)
        self.assertEqual(len(offsets(child + "\n" + child)), 2)
        self.assertEqual(len(offsets('const X: &str = r#"\n' + child + '\n"#;')), 1)

    def test_signed_syscalls_is_only_in_the_startup_catalog_module_graph(self):
        smp = _mask_rust(SMP.read_text(encoding="utf-8"), strings=False)
        catalog_arm = re.search(
            r"#\s*\[\s*cfg\s*\(\s*" + CATALOG_CFG + r"\s*\)\s*\]\s*"
            r'#\s*\[\s*path\s*=\s*"production/authorized\.rs"\s*\]\s*'
            r"pub\(crate\)\s+mod\s+production\s*;",
            smp,
        )
        self.assertIsNotNone(
            catalog_arm,
            "smp.rs must select authorized.rs only under cfg(%s)" % CATALOG_CFG,
        )
        self.assertEqual(smp.count('"production/authorized.rs"'), 1)
        authorized_refs = []
        for path in _code_files():
            raw = path.read_text(encoding="utf-8")
            if "production/authorized.rs" not in raw:
                continue
            clean = _mask_rust(raw, strings=False)
            if 'path = "production/authorized.rs"' in clean:
                authorized_refs.append(path.relative_to(ROOT).as_posix())
        self.assertEqual(
            authorized_refs,
            [SMP.relative_to(ROOT).as_posix()],
            "authorized.rs must only be wired by smp.rs",
        )

        non_catalog_arm = re.search(
            r"#\s*\[\s*cfg\s*\(\s*all\s*\(\s*"
            r'feature\s*=\s*"v020-production"\s*,\s*'
            r'not\s*\(\s*feature\s*=\s*"v020-production-diagnostic"\s*\)\s*,\s*'
            r"not\s*\(\s*" + CATALOG_CFG + r"\s*\)\s*,?\s*"
            r"\)\s*\)\s*\]\s*"
            r'#\s*\[\s*path\s*=\s*"production/resident\.rs"\s*\]\s*'
            r"pub\(crate\)\s+mod\s+production\s*;",
            smp,
        )
        self.assertIsNotNone(
            non_catalog_arm,
            "default non-catalog build must keep selecting production/resident.rs",
        )

        # The module declaration exists only in authorized.rs; all other
        # references must be inside catalog-gated items of that same graph.
        declarations = []
        referencers = {}
        for path in _code_files():
            raw = path.read_text(encoding="utf-8")
            if "signed_syscalls" not in raw:
                continue
            clean = _mask_rust(raw, strings=False)
            masked = _mask_rust(raw, strings=True)
            relative = path.relative_to(ROOT).as_posix()
            if re.search(r"\bmod\s+signed_syscalls\s*;", clean):
                declarations.append(relative)
            # The explicit child path names the directory, not a use of
            # the parent module. Keep checking every other occurrence.
            if path == SIGNED_SYSCALLS:
                child = '#[path = "signed_syscalls/endpoint_handoff.rs"]'
                self.assertIn(child + "\nmod endpoint_handoff;", clean)
            positions = _signed_syscalls_reference_offsets(clean, masked, path)
            if positions:
                referencers[relative] = [
                    offset
                    if _catalog_gated(clean, masked, offset)
                    else -1
                    for offset in positions
                ]
        self.assertEqual(
            declarations,
            [AUTHORIZED.relative_to(ROOT).as_posix()],
            "signed_syscalls must only be declared by authorized.rs",
        )
        expected_referencers = {
            AUTHORIZED.relative_to(ROOT).as_posix(),
            SIGNED_RESIDENT.relative_to(ROOT).as_posix(),
        }
        self.assertEqual(set(referencers), expected_referencers)
        self.assertNotIn(
            -1,
            referencers[SIGNED_RESIDENT.relative_to(ROOT).as_posix()],
            "signed_resident must gate every signed_syscalls reference with %s"
            % CATALOG_CFG,
        )

        resident_clean = _mask_rust(
            RESIDENT.read_text(encoding="utf-8"), strings=False
        )
        self.assertNotIn(
            "signed_syscalls",
            resident_clean,
            "non-catalog default production/resident.rs must not name signed_syscalls",
        )

        # The cfg itself comes from the build script and the catalog env input.
        build_clean = _mask_rust(
            STARTUP_CATALOG_BUILD.read_text(encoding="utf-8"), strings=False
        )
        self.assertIn("CYXIA_STARTUP_CATALOG_DIR", build_clean)
        self.assertIn("env::var_os(DIR)", build_clean)
        self.assertIn('"cyxia_startup_catalog"', build_clean)

    def test_ledger_binding_sha_matches_current_signed_syscalls_source(self):
        with LEDGER.open(encoding="utf-8-sig", newline="") as handle:
            rows = list(csv.DictReader(handle))
        matches = [row for row in rows if row["interface_id"] == "R2-ICD-015"]
        self.assertEqual(len(matches), 1)
        row = matches[0]
        self.assertEqual(row["owner"], "F04")
        self.assertEqual(row["candidate_interface"], "F04.WaitEnroll")
        self.assertEqual(row["binding_status"], "BOUND")
        self.assertEqual(row["implementation_symbol"], "Objects::receive")
        self.assertEqual(row["verification_status"], "NOT_RUN")
        self.assertEqual(
            row["source_path"],
            "kernel/src/arch/aarch64/production/signed_syscalls.rs",
        )
        self.assertEqual(
            row["source_sha256"].strip(),
            hashlib.sha256(SIGNED_SYSCALLS.read_bytes()).hexdigest(),
            "ledger R2-ICD-015 sha256 must pin the current signed_syscalls.rs",
        )

    def test_evidence_document_states_the_static_boundary(self):
        text = EVIDENCE_DOC.read_text(encoding="utf-8")
        for token in (
            "F04.WaitEnroll",
            FEATURE,
            "signed_syscalls.rs",
            "NOT_RUN",
            "source-level",
        ):
            self.assertIn(token, text)
        self.assertIn("未运行", text)


if __name__ == "__main__":
    unittest.main()
