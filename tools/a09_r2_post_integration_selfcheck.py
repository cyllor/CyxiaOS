#!/usr/bin/env python3
"""A09 round-2 post-integration candidate self-check command manifest.

The default build and the default-off ``unified-cpu-pool`` candidate need
different host-test commands:

* DEFAULT: the Python acceptance/tripwire/static checks plus the legacy
  kernel-core CPU0-rejection test and the always-compiled contracts slot test.
  No ``unified-cpu-pool`` feature is enabled anywhere in this group.
* FEATURE: the eleven feature-gated kernel-core candidate test binaries and
  the two feature-gated prototype candidate test binaries run with an
  explicit ``--features unified-cpu-pool``.
* EVIDENCE: traverse the formal design snapshot's internal
  ``evidence_refs`` and compare every recorded sha256 with the worktree
  bytes (archive references use their ``archive_member`` content digest).
  The design owner must rebind the frozen snapshot when a referenced source
  changes; this lane does not edit ``docs/design``.  After the 2026-12-19
  design evidence rebind this group is expected to pass.  A green
  ``SHA256SUMS.txt`` check alone still only proves the frozen design files
  match their manifest, not that their internal references point at the
  current port bytes.

The REVIEW blocker negative cases (REV-01..05: epoch max, stale source
generation, busy target, NotEntered contradiction, owner identity collision)
are listed in a separate POST-FIX group that delegates to
``tools/a09_post_fix_blocker_selfcheck.py``.  That group is expected RED until
the F01 owner_stop fix is merged, so it is deliberately not part of the green
default/feature groups above.

A green default command proves the old fixed path still compiles and refuses
CPU0; it must not be asked to run the feature-only candidate tests.  A green
feature command runs candidate model tests; it is not native/QEMU acceptance
and must not promote G1 or the formal gates.

Usage from the worktree root:

    git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py
    git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run default
    git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run feature
    git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run evidence
    git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run all
    git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run post-fix

Without ``--run`` this is read-only and only prints the separated commands.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import shlex
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]

PYTHON_HOST_TESTS = (
    "tests.host.test_a09_impl_10_unified_acceptance_harness",
    "tests.host.test_a09_impl_10_default_boundary_tripwire",
    "tests.host.test_a09_r2_post_integration_candidate",
    "tests.host.test_chromium_binding_freshness",
)

CANDIDATE_TEST_TARGETS = (
    "a09_domain_budget",
    "a09_reference_profile",
    "domain_budget_wiring",
    "role_authority_candidate",
    "role_authority_wiring",
    "unified_cpu_pool",
    "v0303_unified_cpu_cap_publish",
    "v0303_unified_cpu_eligibility",
    "v0303_unified_cpu_legacy_contrast",
    "v0303_unified_cpu_observation",
    "v0303_unified_cpu_wake_route",
    "v0303_unified_cpu_wake_route_adapter",
)

PROTOTYPE_CANDIDATE_TEST_TARGETS = (
    "f02_domain_scheduler_integration",
    "unified_completion_supply",
    "unified_cpu_owner_scheduler",
)

# Directories whose first-line feature gate is the discovery oracle for the
# corresponding explicit target tuple.  A declared target that disappears, or
# a new feature-gated file that is not declared, fails the preflight below.
FEATURE_TEST_GROUPS = (
    ("crates/kernel-core/tests", CANDIDATE_TEST_TARGETS),
    ("crates/prototype/tests", PROTOTYPE_CANDIDATE_TEST_TARGETS),
)

# These commands do not pass the candidate feature.  The default kernel-core
# test is the existing fixed-CPU0 business rejection test; cpu_slots is in the
# always-compiled contracts crate.
DEFAULT_COMMANDS = (
    (
        "git",
        "cyx-run",
        "python3",
        "-B",
        "-m",
        "unittest",
        *PYTHON_HOST_TESTS,
        "-v",
    ),
    (
        "git",
        "cyx-run",
        "cargo",
        "test",
        "--locked",
        "--offline",
        "-p",
        "cyxia-contracts",
        "--test",
        "cpu_slots",
    ),
    (
        "git",
        "cyx-run",
        "cargo",
        "test",
        "--locked",
        "--offline",
        "-p",
        "cyxia-kernel-core",
        "--lib",
        "security::process::tests::v020_sec_p06_protected_cpu0_misclassification_fails_closed",
    ),
)

# Every rust test binary here starts with
# ``#![cfg(feature = "unified-cpu-pool")]``.
FEATURE_COMMANDS = (
    (
        "git",
        "cyx-run",
        "cargo",
        "test",
        "--locked",
        "--offline",
        "-p",
        "cyxia-kernel-core",
        "--features",
        "unified-cpu-pool",
        *(
            item
            for target in CANDIDATE_TEST_TARGETS
            for item in ("--test", target)
        ),
    ),
    (
        "git",
        "cyx-run",
        "cargo",
        "test",
        "--locked",
        "--offline",
        "-p",
        "cyxia-prototype",
        "--features",
        "unified-cpu-pool",
        *(
            item
            for target in PROTOTYPE_CANDIDATE_TEST_TARGETS
            for item in ("--test", target)
        ),
    ),
)

# Runs the separate five-case REVIEW blocker carrier.  It is expected to fail
# (RED) on this worktree until F01's owner_stop fix is merged: this script is
# the self-check *listing* of those gates, not a claim that they are green.
POST_FIX_COMMANDS = (
    (
        "git",
        "cyx-run",
        "python3",
        "-B",
        "tools/a09_post_fix_blocker_selfcheck.py",
        "--run",
        "all",
    ),
)

EVIDENCE_COMMANDS = (
    (
        "git",
        "cyx-run",
        "python3",
        "-B",
        "-m",
        "unittest",
        "tests.host.test_a09_r2_design_evidence_refs",
        "-v",
    ),
)


def _feature_target_errors(root=ROOT):
    """Return manifest drift errors for the explicit feature test targets."""
    errors = []
    for relative, declared in FEATURE_TEST_GROUPS:
        directory = root / relative
        if len(set(declared)) != len(declared):
            errors.append(f"{relative}: duplicate declared feature test targets")
        for target in declared:
            path = directory / f"{target}.rs"
            if not path.is_file():
                errors.append(
                    f"{path.relative_to(root)}: declared feature test target is missing"
                )
        discovered = set()
        if directory.is_dir():
            for path in sorted(directory.glob("*.rs")):
                lines = path.read_text(encoding="utf-8").splitlines()
                if lines and lines[0].strip() == (
                    '#![cfg(feature = "unified-cpu-pool")]'
                ):
                    discovered.add(path.stem)
        declared_set = set(declared)
        for target in sorted(declared_set - discovered):
            errors.append(
                f"{relative}/{target}.rs: declared target is not feature-gated on line 1"
            )
        for target in sorted(discovered - declared_set):
            errors.append(
                f"{relative}/{target}.rs: feature-gated test target is not declared"
            )
    return errors


def _print_group(title: str, note: str, commands) -> None:
    print(title)
    print(f"  ({note})")
    for command in commands:
        print("  " + shlex.join(command))


def _run_group(commands) -> int:
    for command in commands:
        print("$ " + shlex.join(command), flush=True)
        completed = subprocess.run(command, cwd=ROOT)
        print(f"exit {completed.returncode}", flush=True)
        if completed.returncode != 0:
            return completed.returncode
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--run",
        choices=("default", "feature", "evidence", "post-fix", "all"),
        help="execute one separated host-test command group (default: only print)",
    )
    args = parser.parse_args(argv)

    errors = _feature_target_errors()
    if errors:
        print(
            "FEATURE TEST MANIFEST DRIFT: refusing to print or run a stale "
            "command list",
            file=sys.stderr,
        )
        for error in errors:
            print("  " + error, file=sys.stderr)
        return 2

    _print_group(
        "DEFAULT (no unified-cpu-pool feature)",
        "fixed default path + static acceptance/tripwire + always-compiled contracts",
        DEFAULT_COMMANDS,
    )
    print()
    _print_group(
        "FEATURE (explicit --features unified-cpu-pool)",
        "candidate host models only; NOT native/QEMU acceptance and NOT a G1 pass",
        FEATURE_COMMANDS,
    )
    print()
    _print_group(
        "EVIDENCE (formal design snapshot internal evidence_refs)",
        "post-rebind: expected zero after the 2026-12-19 design evidence refresh; "
        "not a G1 pass",
        EVIDENCE_COMMANDS,
    )
    print()
    _print_group(
        "POST-FIX (REVIEW blocker negative cases; depends on F01 owner_stop fix)",
        "expected RED until F01 merges; default source pins and feature behavior separated",
        POST_FIX_COMMANDS,
    )

    if args.run is None:
        return 0
    if args.run in ("default", "all"):
        print("\n== DEFAULT group ==", flush=True)
        code = _run_group(DEFAULT_COMMANDS)
        if code != 0:
            return code
    if args.run in ("feature", "all"):
        print("\n== FEATURE group ==", flush=True)
        code = _run_group(FEATURE_COMMANDS)
        if code != 0:
            return code
    if args.run in ("evidence", "all"):
        print("\n== EVIDENCE group ==", flush=True)
        code = _run_group(EVIDENCE_COMMANDS)
        if code != 0:
            return code
    if args.run == "post-fix":
        print("\n== POST-FIX group ==", flush=True)
        code = _run_group(POST_FIX_COMMANDS)
        if code != 0:
            return code
    return 0


if __name__ == "__main__":
    sys.exit(main())
