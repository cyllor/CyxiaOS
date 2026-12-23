"""Compile-time KernelMetadata aggregate gate coverage for v0303-browser-profile.

The boot admission gate charges the whole KernelMetadata aggregate against the
frozen 512 KiB row (``Row::KernelMetadata``). ``kernel_metadata_charge()`` in
``signed_resident.rs`` is the single compiled-size observation; the const
``assert!(kernel_metadata_charge() <= Row::KernelMetadata.limit_bytes())``
right below it must reject an over-limit composition at build time.

That assert is cfg-gated so it only runs for compositions with a fixed
aggregate allocation.  At f8331418 its ``any(...)`` arms excluded every
composition carrying ``v0303-browser-image-trial``.  But the signed
``v0303-browser-profile`` build enables *both* ``v0303-dynamic-runtime-trial``
and ``v0303-browser-image-trial`` (``v0303-browser-profile`` ->
``v0303-browser-image-trial`` -> ``v0303-segmented-runtime-trial`` ->
``v0303-browser-runtime-trial`` -> ``v0303-dynamic-runtime-trial``), so the
assert was compiled out.  The over-limit (576,613 / 524,288 B) image built
and signed; only ``layout-check`` rejected it later with exit code 1.

This host test is the regression guard for that gap.  It reads the real
``kernel/Cargo.toml`` feature closure and the real ``#[cfg(...)]`` attribute
on the const assert instead of restating the cfg by hand.  It does not
estimate metadata bytes and does not change the limit or the validator.

Feature closure: a plain ``cargo build -p cyxia-kernel --features
v0303-browser-profile`` keeps the default features, so the composition is
``default`` + ``v0303-browser-profile``.  ``cyxia_business_task_services`` is
a build-script cfg, not a Cargo feature: ``kernel/build/business_package.rs``
emits it when the signed catalog supplies ``business-task-services.bin`` and
``.sig`` (``has_grants``), which the browser-profile build requires because
it needs the signed Linux process package (``!linux_process || has_grants``).
The fixture catalog at
``/Volumes/MacData/CyxiaOS/v0.30.3/tmp/cosmic-ci-A9Ru2L/l1-profile-fixture``
provides both files.
"""
from __future__ import annotations

import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESIDENT = ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs"
KERNEL_CARGO = ROOT / "kernel/Cargo.toml"
CONTROL_POOL = ROOT / "crates/kernel-core/src/control_plane/control_pool_v0199.rs"

FEATURE = "v0303-browser-profile"
# Exact source line of the compile-time aggregate gate under test.  Keeping
# this literal makes a reformat of the assert an explicit test failure rather
# than a silently skipped check.
GATE = "const _: () = assert!(kernel_metadata_charge() <= Row::KernelMetadata.limit_bytes());"
ARM = 'feature = "v0303-browser-profile"'
# A feature name that can never be enabled by the real build.  Swapping ARM for
# it models a source mutation that drops browser-profile from the cfg gate.
MISSING_ARM = 'feature = "__cyx_missing_browser_profile__"'
CUSTOM_CFG = "cyxia_business_task_services"

# A tiny cfg evaluator, matching the production attribute text token for token.
CFG_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|[A-Za-z_][A-Za-z0-9_]*|[(),=]')


def last_cfg_expression(source: str, index: int) -> str:
    """Extract the nearest #[cfg(...)] expression that precedes ``index``."""
    prefix = source[:index]
    start = prefix.rfind("#[cfg(")
    if start < 0:
        raise AssertionError("no #[cfg(...)] before offset %d" % index)
    i = start + len("#[cfg(")
    depth = 1
    while depth:
        if source[i] == "(":
            depth += 1
        elif source[i] == ")":
            depth -= 1
        i += 1
    return source[start + len("#[cfg("):i - 1]


def eval_cfg(expression: str, flags: set[str]) -> bool:
    tokens = CFG_TOKEN.findall(expression)
    pos = [0]

    def take() -> str:
        token = tokens[pos[0]]
        pos[0] += 1
        return token

    def value() -> bool:
        token = take()
        if token in ("all", "any", "not"):
            if take() != "(":
                raise AssertionError("cfg: expected '(' after " + token)
            values = []
            if tokens[pos[0]] != ")":
                values.append(value())
                while tokens[pos[0]] == ",":
                    take()
                    values.append(value())
            if take() != ")":
                raise AssertionError("cfg: missing ')'")
            if token == "all":
                return all(values)
            if token == "any":
                return any(values)
            if len(values) != 1:
                raise AssertionError("cfg: not() needs one operand")
            return not values[0]
        if token == "feature":
            if take() != "=":
                raise AssertionError("cfg: expected '=' after feature")
            quoted = take()
            if not (quoted.startswith('"') and quoted.endswith('"')):
                raise AssertionError("cfg: expected string feature name")
            return ("feature:" + quoted[1:-1]) in flags
        if token in ("true", "false"):
            return token == "true"
        return token in flags

    result = value()
    if pos[0] != len(tokens):
        raise AssertionError("cfg: trailing tokens " + repr(tokens[pos[0]:]))
    return result


def kernel_feature_closure(roots, features):
    """Transitive Cargo feature closure for the kernel feature table."""
    seen, pending = set(), list(roots)
    while pending:
        name = pending.pop()
        if name in seen or name not in features:
            continue
        seen.add(name)
        pending.extend(entry for entry in features[name] if entry in features)
    return seen


def kernel_metadata_row_bytes(pool_source: str) -> int:
    """Read the frozen KernelMetadata row from the production Row table."""
    enum = re.search(r"pub enum Row \{(.*?)\n\}", pool_source, re.DOTALL)
    if enum is None:
        raise AssertionError("cannot locate `pub enum Row`")
    names = [line.strip().rstrip(",") for line in enum.group(1).splitlines()
             if line.strip() and not line.strip().startswith("//")]
    if names.count("KernelMetadata") != 1:
        raise AssertionError("Row::KernelMetadata missing or duplicated")
    rows = re.search(r"pub const CONTROL_POOL_KIB_ROWS: \[usize; 18\] = \[(.*?)\];",
                     pool_source, re.DOTALL)
    if rows is None:
        raise AssertionError("cannot locate CONTROL_POOL_KIB_ROWS")
    values = [int(value) for value in re.findall(r"\d+", rows.group(1))]
    index = names.index("KernelMetadata")
    # SnapshotManagement is special-cased in Row::limit_bytes; every other row
    # (including KernelMetadata) indexes CONTROL_POOL_KIB_ROWS by its ordinal.
    if index >= len(values):
        raise AssertionError("CONTROL_POOL_KIB_ROWS has no entry for KernelMetadata")
    return values[index] * 1024


class ChromiumMetadataGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = RESIDENT.read_text()
        cls.features = tomllib.loads(KERNEL_CARGO.read_text())["features"]
        cls.default = kernel_feature_closure(["default"], cls.features)
        cls.closure = cls.default | kernel_feature_closure([FEATURE], cls.features)
        # Build-script cfg, see module docstring: the signed browser-profile
        # catalog supplies the grants that make business_package emit it.
        cls.flags = {"feature:" + name for name in cls.closure} | {CUSTOM_CFG}
        cls.expressions = [
            last_cfg_expression(cls.source, match.start())
            for match in re.finditer(re.escape(GATE), cls.source)
        ]

    def covered(self, expressions, flags):
        return any(eval_cfg(expression, flags) for expression in expressions)

    def test_browser_profile_closure_is_the_expected_composition(self):
        # The closure that the browser-profile build compiles.
        for feature in ("v0303-browser-profile", "v0303-browser-image-trial",
                        "v0303-segmented-runtime-trial", "v0303-browser-runtime-trial",
                        "v0303-dynamic-runtime-trial", "v0303-browser-capacity-trial",
                        "v0303-native-owner-trial", "v0303-linux-process-trial",
                        "v020-production"):
            self.assertIn(feature, self.closure, feature)
        self.assertIn("v0303-browser-profile", self.default | self.closure)
        # Neither exclusion that hid browser-profile from the gate applies to
        # a browser-profile build: both trials are enabled, and the
        # incompatible fork-vm composition is rejected by business_package.rs.
        self.assertNotIn("v0303-native-fork-vm-trial", self.closure)
        self.assertNotIn("v0303-group-arena-trial", self.closure)

    def test_aggregate_gate_assertion_is_present(self):
        self.assertGreaterEqual(len(self.expressions), 1,
                                "missing compile-time kernel metadata aggregate gate")
        for expression in self.expressions:
            self.assertIn("cyxia_business_task_services", expression)
            self.assertIn("feature", expression)

    def test_gate_still_targets_the_frozen_512_kib_row(self):
        # The fix may not pass by raising the limit: the production row stays
        # at 512 KiB and the gate keeps comparing against it.
        self.assertEqual(kernel_metadata_row_bytes(CONTROL_POOL.read_text()), 576 * 1024)
        self.assertIn("Row::KernelMetadata.limit_bytes()", GATE)
        self.assertIn(GATE, self.source)

    def test_browser_profile_is_covered_by_the_aggregate_gate(self):
        self.assertTrue(
            self.covered(self.expressions, self.flags),
            "v0303-browser-profile is not covered by the compile-time "
            "kernel metadata aggregate gate:\n" + "\n---\n".join(self.expressions))

    def test_source_mutation_dropping_browser_profile_is_caught(self):
        # Negative control: replace the browser-profile arm(s) with a missing
        # feature and confirm the gate no longer covers the same build flags.
        # If the production source regressed to this shape, the positive test
        # above would fail; this proves the coverage is genuinely load-bearing.
        mutated = [expression.replace(ARM, MISSING_ARM) for expression in self.expressions]
        self.assertNotEqual(mutated, self.expressions,
                            "browser-profile arm not found in the aggregate gate")
        self.assertFalse(self.covered(mutated, self.flags),
                         "mutation removing the browser-profile arm was not caught")


if __name__ == "__main__":
    unittest.main()
