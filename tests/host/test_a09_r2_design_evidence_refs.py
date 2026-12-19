"""Formal design snapshot internal evidence-ref check (REV-20).

``docs/design/v0.30.3/SHA256SUMS.txt`` only proves the frozen design file
bytes match their manifest.  The design also claims which worktree source
bytes its bindings were derived from through ``evidence_refs``.  After the
ports digests were rebound during integration those internal references were
not: 16 ports references in
``verification/browser/profile_binding_candidates.json`` still carry the old
sha256 values.

This module is deliberately in its own EVIDENCE command group rather than the
default or feature group.  It must stay red until the design package owner
rebinds the frozen snapshot through the authorized design process.  This lane
does not edit ``docs/design`` and does not claim the design is digest-clean.
The ports-side live digest chain is checked separately as a positive control.
"""

from __future__ import annotations

import json
import unittest

from tests.host.test_a09_r2_post_integration_candidate import (
    DESIGN,
    ROOT,
    SANDBOX_PROFILES,
    UPSTREAM_LOCK,
    design_evidence_ref_mismatches,
    sha256_file,
)


PORTS_PROFILE_BINDINGS = ROOT / "ports/chromium/profile_binding_candidates.json"
PORTS_SOURCE_INVENTORY = ROOT / "ports/chromium/source_inventory.json"


class A09R2DesignEvidenceRefs(unittest.TestCase):
    def test_design_evidence_refs_match_current_worktree_bytes(self):
        mismatches = design_evidence_ref_mismatches(DESIGN, ROOT)
        ports = [item for item in mismatches if ": ports/" in item]
        archive = [item for item in mismatches if ": docs/archive/" in item]
        other = len(mismatches) - len(ports) - len(archive)
        self.assertFalse(
            mismatches,
            msg=(
                "DESIGN OWNER REBIND BLOCKED: the frozen design snapshot's "
                "internal evidence_refs are stale against the current "
                f"worktree bytes ({len(mismatches)} stale refs: "
                f"{len(ports)} ports, {len(archive)} archive, {other} other).  "
                "This lane must not edit docs/design; do not claim the design "
                "is digest-clean from a green SHA256SUMS check.  Owner action: "
                "rebind "
                "docs/design/v0.30.3/verification/browser/"
                "profile_binding_candidates.json evidence_refs through the "
                "authorized design process.\n" + "\n".join(mismatches)
            ),
        )

    def test_ports_profile_binding_digest_chain_is_fresh(self):
        # Positive control: the ports-side snapshot was rebound and its live
        # ports references do match current bytes.  The design snapshot is
        # the only stale layer.  This does not imply a design rebind.
        document = json.loads(PORTS_PROFILE_BINDINGS.read_text(encoding="utf-8"))
        stale = []
        checked = 0
        for name, binding in document["bindings"].items():
            for index, ref in enumerate(binding.get("evidence_refs", [])):
                if not isinstance(ref, dict):
                    continue
                relative = ref.get("path", "")
                if not relative.startswith("ports/"):
                    continue
                checked += 1
                target = ROOT / relative
                actual = sha256_file(target) if target.is_file() else "MISSING"
                if actual != ref.get("sha256"):
                    stale.append(
                        f"bindings.{name}.evidence_refs[{index}] {relative}: "
                        f"expected {ref.get('sha256')}, observed {actual}"
                    )
        self.assertGreaterEqual(checked, 17)
        self.assertEqual(stale, [])

    def test_lock_links_to_sandbox_profiles_and_source_inventory_bytes(self):
        lock = json.loads(UPSTREAM_LOCK.read_text(encoding="utf-8"))
        self.assertEqual(
            lock["sandbox_profiles"]["sha256"],
            sha256_file(SANDBOX_PROFILES),
        )
        self.assertEqual(
            lock["source_inventory"]["sha256"],
            sha256_file(PORTS_SOURCE_INVENTORY),
        )


if __name__ == "__main__":
    unittest.main()
