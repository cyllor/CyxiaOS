#!/usr/bin/env python3
"""A09 round-2 post-integration candidate self-check command manifest.

The default build and the default-off ``unified-cpu-pool`` candidate need
two *different* host-test commands:

* DEFAULT: the Python acceptance/tripwire/static checks plus the legacy
  kernel-core CPU0-rejection test and the always-compiled contracts slot test.
  No ``unified-cpu-pool`` feature is enabled anywhere in this group.
* FEATURE: the feature-gated kernel-core candidate test binaries and the two
  prototype candidate test binaries run with an explicit
  ``--features unified-cpu-pool``.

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

# Feature-gated prototype candidate targets (REV-22): the owner-bound
# scheduler and the completion-supply adapter.  Both files start with
# ``#![cfg(feature = "unified-cpu-pool")]``.
PROTOTYPE_CANDIDATE_TEST_TARGETS = (
    "unified_cpu_owner_scheduler",
    "unified_completion_supply",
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
        choices=("default", "feature", "post-fix", "all"),
        help="execute one separated host-test command group (default: only print)",
    )
    args = parser.parse_args(argv)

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
    if args.run == "post-fix":
        print("\n== POST-FIX group ==", flush=True)
        code = _run_group(POST_FIX_COMMANDS)
        if code != 0:
            return code
    return 0


if __name__ == "__main__":
    sys.exit(main())
