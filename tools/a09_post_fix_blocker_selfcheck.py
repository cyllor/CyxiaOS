#!/usr/bin/env python3
"""A09 F10 post-fix blocker self-check (REVIEW REV-01..06 negative cases).

This carrier is intentionally separate from the default/feature candidate
self-check: the REVIEW blockers live in the default-off ``unified-cpu-pool``
candidate, and their fixes are owned by F01 in another worktree.  The checks
below are therefore written to be **RED before the F01 fix is merged and GREEN
after it**.  A red result is the expected baseline for this worktree and names
the dependency; it is not a default-build regression.

Two groups are kept separate:

* DEFAULT (no Cargo feature): read-only Python source pins for the five
  blocker fix shapes plus the REV-24 behavioral/carrier checks.  This group
  compiles no Rust and never enables ``unified-cpu-pool``.
* FEATURE (explicit ``--features unified-cpu-pool``): the prototype
  ``unified_cpu_owner_scheduler`` host tests whose names are listed in
  ``BLOCKER_CASES``.  A source preflight runs first, so a deleted negative test
  cannot turn into a false green ("0 tests passed") and the wrong feature
  state cannot be used.

``CYXIA_POST_FIX_SOURCE_ROOT`` may point the read-only source pins at another
worktree (for example the F01 fix worktree) without modifying it.  The
commands always run from this worktree.

Usage from the worktree root:

    git cyx-run python3 -B tools/a09_post_fix_blocker_selfcheck.py
    git cyx-run python3 -B tools/a09_post_fix_blocker_selfcheck.py --run default
    git cyx-run python3 -B tools/a09_post_fix_blocker_selfcheck.py --run feature
    git cyx-run python3 -B tools/a09_post_fix_blocker_selfcheck.py --run all
    git cyx-run python3 -B tools/a09_post_fix_blocker_selfcheck.py --list-cases

Without ``--run`` it only prints the two separated groups.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys


WORKTREE = Path(__file__).resolve().parents[1]
SOURCE_ROOT = Path(
    os.environ.get("CYXIA_POST_FIX_SOURCE_ROOT", str(WORKTREE))
).resolve()

OWNER_STOP = "crates/prototype/src/domains/tasks/scheduler/owner_stop.rs"
SCHEDULER = "crates/prototype/src/domains/tasks/scheduler.rs"
UNIFIED_POOL = "crates/kernel-core/src/unified_cpu_pool.rs"
OWNER_TESTS = "crates/prototype/tests/unified_cpu_owner_scheduler.rs"

# The five REVIEW blocker/should-fix negative cases this carrier enumerates.
# ``rust_tests`` are exact function names in the prototype feature-gated test
# target.  All must exist in the source before the FEATURE group is allowed to
# run, so removing one makes the preflight red instead of silently passing.
BLOCKER_CASES = (
    {
        "id": "epoch_max",
        "review": "REV-01",
        "summary": "owner_epoch == u64::MAX fails before settle/relocate and keeps the token",
        "rust_tests": (
            "settle_and_relocate_owned_epoch_exhaustion_is_a_noop_and_preserves_token",
        ),
    },
    {
        "id": "source_gen_stale",
        "review": "REV-02",
        "summary": "generation-7 dispatch with a generation-8 source/layout is StaleCpu and a no-op",
        "rust_tests": (
            "settle_and_relocate_owned_rejects_stale_source_generation_before_mutation",
        ),
    },
    {
        "id": "target_busy",
        "review": "REV-03",
        "summary": "busy target credit leaves source/accounting unchanged and the token retryable",
        "rust_tests": (
            "settle_and_relocate_owned_target_credit_busy_preserves_source_and_is_retryable",
        ),
    },
    {
        "id": "not_entered_contradiction",
        "review": "REV-05",
        "summary": "a NotEntered proof rejects actual_ns/ran_workload and retries at zero cost",
        "rust_tests": (
            "not_entered_proof_rejects_actual_consumption_and_retry_succeeds",
            "not_entered_migration_rejects_ran_workload_before_mutating_placement",
        ),
    },
    {
        "id": "owner_identity_collision",
        "review": "REV-04",
        "summary": "owner custody instance/sequence keeps distinct identities and refuses epoch rollback",
        "rust_tests": (
            "owner_custody_sequence_and_epoch_are_continuous_across_dispatches_and_migration",
        ),
    },
)

# No candidate feature anywhere in this group.
DEFAULT_COMMANDS = (
    (
        "git",
        "cyx-run",
        "python3",
        "-B",
        "-m",
        "unittest",
        "tests.host.test_a09_post_fix_blocker_gates",
        "-v",
    ),
)

# The prototype feature tests only.  The preflight in main() requires every
# BLOCKER_CASES rust test name before this command is executed.
FEATURE_COMMANDS = (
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
        "--test",
        "unified_cpu_owner_scheduler",
    ),
)


def _braced(source: str, signature: str):
    """Return the complete braced item starting at ``signature``, or None."""
    try:
        start = source.index(signature)
    except ValueError:
        return None
    opening = source.find("{", start)
    if opening < 0:
        return None
    depth = 1
    for at in range(opening + 1, len(source)):
        depth += (source[at] == "{") - (source[at] == "}")
        if depth == 0:
            return source[start : at + 1]
    return None


def _ordered(haystack: str, *needles: str) -> bool:
    position = -1
    for needle in needles:
        found = haystack.find(needle, position + 1)
        if found <= position:
            return False
        position = found
    return True


def source_contract_failures(source_root=SOURCE_ROOT):
    """Return the missing F01 fix shapes as readable failure strings."""
    root = Path(source_root)
    failures = []
    texts = {}
    for relative in (OWNER_STOP, SCHEDULER, UNIFIED_POOL, OWNER_TESTS):
        path = root / relative
        if not path.is_file():
            failures.append(f"{relative}: MISSING (F01 dependency worktree)")
            texts[relative] = ""
        else:
            texts[relative] = path.read_text(encoding="utf-8")

    owner_stop = texts[OWNER_STOP]
    body = _braced(owner_stop, "pub fn settle_and_relocate_owned(")
    if body is None:
        failures.append(
            "owner_stop.rs: settle_and_relocate_owned body not found "
            "(F01 blocker fix not merged)"
        )
    else:
        if "stopped: &mut StoppedDispatch," not in body:
            failures.append(
                "REV-01/03/05: settle_and_relocate_owned must borrow the token "
                "(&mut StoppedDispatch) so a rejection preserves it"
            )
        if "source_now: CpuRef," not in body:
            failures.append(
                "REV-02: settle_and_relocate_owned is missing the current source "
                "reference parameter"
            )
        if "checked_next()" not in body:
            failures.append(
                "REV-01: owner_epoch exhaustion is not preflighted before mutation"
            )
        elif not _ordered(
            body,
            "checked_next()",
            "accounting_snapshot()",
            "self.settle_dispatch(",
        ):
            failures.append(
                "REV-01: checked_next() must precede the accounting snapshot and "
                "the real settle_dispatch mutation"
            )
        if "validate_current_cpu(source, source_now)?" not in body:
            failures.append(
                "REV-02: the current source CPU generation is not revalidated "
                "against the dispatch binding"
            )
        if "source_now.cpu_generation().get() != layout.generation" not in body:
            failures.append(
                "REV-02: the current source reference and layout generation are "
                "not required to agree"
            )
        if "preflight.settle_dispatch(" not in body:
            failures.append(
                "REV-03: settle/relocate must run on an accounting preflight snapshot"
            )
        if "preflight.relocate(" not in body or not _ordered(
            body,
            "preflight.relocate(",
            "self.settle_dispatch(",
        ):
            failures.append(
                "REV-03: the target-busy relocation preflight must complete before "
                "the real settle_dispatch"
            )
        if "validate_receipt(outcome, &receipt)?" not in body or not _ordered(
            body,
            "validate_receipt(outcome, &receipt)?",
            "self.settle_dispatch(",
        ):
            failures.append(
                "REV-05: NotEntered/consumption contradiction is not rejected before "
                "any scheduler mutation"
            )
        if "if retained_epoch != owner_epoch {" not in owner_stop:
            failures.append(
                "REV-04: dispatch_owned must refuse an owner_epoch rollback/skip "
                "against the retained per-thread owner"
            )
        if "self.owners[slot]" not in owner_stop:
            failures.append(
                "REV-04: owner custody is not retained by the scheduler per thread slot"
            )

    receipt = _braced(owner_stop, "fn validate_receipt(")
    if receipt is None:
        failures.append(
            "REV-05: validate_receipt helper not found (NotEntered contradiction)"
        )
    else:
        for token, why in (
            ("StopOutcome::NotEntered", "must branch on the proved stop outcome"),
            ("receipt.actual_ns != 0", "must reject non-zero measured consumption"),
            ("receipt.ran_workload", "must reject ran_workload=true"),
            ("Conflict", "must fail with Scheduler(Conflict)"),
        ):
            if token not in receipt:
                failures.append(f"REV-05: validate_receipt {why} ({token!r})")

    scheduler = texts[SCHEDULER]
    if "owners: [Option<OwnerState>; MAX_THREADS]," not in scheduler:
        failures.append(
            "REV-04: Scheduler does not retain owners per thread slot"
        )
    if "fn accounting_snapshot(&self) -> Self {" not in scheduler:
        failures.append(
            "REV-01/03: Scheduler accounting_snapshot preflight carrier not found"
        )

    unified = texts[UNIFIED_POOL]
    for token, why in (
        ("instance: NonZeroU64,", "owner/dispatch identity has no instance tag"),
        (
            "fn next_owner_instance() -> Result<NonZeroU64, Error> {",
            "the process-unique instance allocator is missing",
        ),
        (
            "pub const fn instance(self) -> NonZeroU64 {",
            "the instance accessor/validation is missing",
        ),
        (
            "static NEXT_OWNER_INSTANCE: AtomicU64 = AtomicU64::new(1);",
            "the process-unique instance allocator static is missing",
        ),
    ):
        if token not in unified:
            failures.append(f"REV-04: {why} ({token!r})")

    return failures


def required_test_failures(source_root=SOURCE_ROOT):
    """Return missing/invalid feature-gated blocker negative test names."""
    root = Path(source_root)
    path = root / OWNER_TESTS
    if not path.is_file():
        return [f"{OWNER_TESTS}: MISSING (F01 dependency worktree)"]
    source = path.read_text(encoding="utf-8")
    failures = []
    first = source.splitlines()[0].strip() if source.splitlines() else ""
    if first != '#![cfg(feature = "unified-cpu-pool")]':
        failures.append(
            f"{OWNER_TESTS}: first line must gate the whole target with "
            '#![cfg(feature = "unified-cpu-pool")]'
        )
    for case in BLOCKER_CASES:
        for name in case["rust_tests"]:
            if not re.search(rf"(?m)^\s*fn\s+{re.escape(name)}\s*\(", source):
                failures.append(
                    f"{OWNER_TESTS}: missing {case['review']} negative test {name} "
                    f"({case['id']})"
                )
    return failures


def preflight(source_root=SOURCE_ROOT):
    return source_contract_failures(source_root) + required_test_failures(source_root)


def _print_group(title: str, note: str, commands) -> None:
    print(title)
    print(f"  ({note})")
    for command in commands:
        print("  " + shlex.join(command))


def _run_group(commands) -> int:
    for command in commands:
        print("$ " + shlex.join(command), flush=True)
        completed = subprocess.run(command, cwd=WORKTREE)
        print(f"exit {completed.returncode}", flush=True)
        if completed.returncode != 0:
            return completed.returncode
    return 0


def _run_feature(commands) -> int:
    required = [
        name for case in BLOCKER_CASES for name in case["rust_tests"]
    ]
    for command in commands:
        print("$ " + shlex.join(command), flush=True)
        completed = subprocess.run(
            command, cwd=WORKTREE, text=True, capture_output=True
        )
        sys.stdout.write(completed.stdout)
        sys.stderr.write(completed.stderr)
        print(f"exit {completed.returncode}", flush=True)
        if completed.returncode != 0:
            return completed.returncode
        missing = [
            name
            for name in required
            if f"test {name} ... ok" not in completed.stdout
        ]
        if missing:
            print(
                "BLOCKED: the feature test binary did not report every REVIEW "
                "blocker negative case as passed:\n  " + "\n  ".join(missing),
                flush=True,
            )
            return 1
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--run",
        choices=("default", "feature", "all"),
        help="execute one separated post-fix command group (default: only print)",
    )
    parser.add_argument(
        "--list-cases",
        action="store_true",
        help="print the five REVIEW blocker negative cases and exit",
    )
    args = parser.parse_args(argv)

    if args.list_cases:
        for case in BLOCKER_CASES:
            print(f"{case['id']} ({case['review']}): {case['summary']}")
            for name in case["rust_tests"]:
                print(f"  - {name}")
        return 0

    _print_group(
        "POST-FIX DEFAULT (no unified-cpu-pool feature)",
        "read-only F01 source-contract pins + REV-24 behavior/carrier checks",
        DEFAULT_COMMANDS,
    )
    print()
    _print_group(
        "POST-FIX FEATURE (explicit --features unified-cpu-pool)",
        "prototype host negative tests; preflight blocks a deleted-test false green",
        FEATURE_COMMANDS,
    )
    print()
    print(f"source contract root: {SOURCE_ROOT}")
    print("F01 dependency: owner_stop epoch/source/target/NotEntered/identity fix")

    if args.run is None:
        return 0
    if args.run in ("default", "all"):
        print("\n== POST-FIX DEFAULT group ==", flush=True)
        code = _run_group(DEFAULT_COMMANDS)
        if code != 0:
            return code
    if args.run in ("feature", "all"):
        print("\n== POST-FIX FEATURE group ==", flush=True)
        failures = preflight()
        if failures:
            print(
                "RED: F01 blocker fix dependency is not present; refusing to run "
                "the feature group and report a false green:",
                flush=True,
            )
            for failure in failures:
                print(f"  - {failure}", flush=True)
            return 1
        code = _run_feature(FEATURE_COMMANDS)
        if code != 0:
            return code
    return 0


if __name__ == "__main__":
    sys.exit(main())
