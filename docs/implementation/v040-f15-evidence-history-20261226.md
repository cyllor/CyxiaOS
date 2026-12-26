# V0.4.0 / R7.10 F15 evidence-history gap closure (2026-12-26)

- Worktree: `/Volumes/MacData/CyxiaOS/v0.4.0`; branch `work/v0.4.0-20261225`;
  HEAD `695dc371` (uncommitted worktree).
- Design status: Proposed / runtime `NOT_RUN`; no formal gate was promoted and
  `docs/design/**` was not changed in this slice.
- Scope: pure candidate model only (`f15_candidate_v040.rs`); no production
  caller, formal TestRegistry update, Judge, real probe, syscall or ABI.

## Gap found

F15-D2 says "checker 错误不能覆盖可靠历史结果" and a rerun uses a new
`run_id` while the original FAIL stays immutable. The first model kept only
the latest non-failing submission per slot, so a later `Undecided` record
could replace an earlier reliable PASS. Candidate cases
`R7-F15-D2-T02-CHECKER-CRASH`, `R7-F15-D2-T02-MISMATCH` and
`R7-F15-D4-T02-RUNNER-LOST` also had no explicit state.

## Change

- `crates/kernel-core/src/control_plane/f15_candidate_v040.rs`
  - `EvidenceResult` L956: adds `ContradictsIdentity`, `CheckerCrash` and
    `RunnerLost`; `is_reliable_failure` L979 only accepts `Violates`,
    `Malformed` and `ContradictsIdentity` from `EvidenceOrigin::Original`.
  - `SlotEntry` L1073 keeps bounded per-slot evidence history
    (`MAX_RUNS_PER_SLOT = 4`, L76). `submit` L1157 refuses same-run re-use
    with different result (`Conflict`), returns `Unchanged` for an exact
    duplicate, and enforces history `Capacity`. A later no-decision record
    (unknown, unsupported, undecided, checker crash, runner lost, tool
    summary) can no longer erase an earlier reliable PASS.
  - A reliable violation/malformed/known-belonging identity contradiction
    still seals FAIL; any later non-duplicate submission for that slot is
    refused as `FailureSealed`. A tool-summary contradiction is not reliable
    and remains NOT_RUN.
  - `verdict` L1215 and `aggregate` L1254 preserve the F15-D2 precedence:
    reliable FAIL wins; otherwise all applicable mandatory slots must be
    PASS; missing / probe-missing / unknown / not-run gives NOT_RUN (the
    per-slot NOT_MEASURABLE state is still distinguished).
- `crates/kernel-core/tests/f15_evidence_v040.rs`: 4 new tests
  (`checker_crash_and_runner_lost...` L631,
  `unknown_unsupported_and_undecided_cannot_erase_a_reliable_pass` L670,
  `known_belonging_identity_contradiction...` L710,
  `per_slot_evidence_history_capacity_is_bounded` L748); total 27 tests.

## Verification

| Command in `/Volumes/MacData/CyxiaOS/v0.4.0` | exit | result |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test f15_evidence_v040 --locked --offline` | 0 | 27 passed; 0 failed |
| `git cyx-run cargo test -p cyxia-kernel-core --lib --locked --offline` | 0 | 1026 passed; 0 failed |
| `rustfmt --edition 2024 --check crates/kernel-core/src/control_plane/f15_candidate_v040.rs crates/kernel-core/tests/f15_evidence_v040.rs` | 0 | formatted |

## Candidate-case mapping (not formal evidence)

| Candidate case | Model coverage |
|---|---|
| R7-F15-D1-T01-CANDIDATE-ID | candidate digest + explicit Pending→Accepted; formal TestRegistry not linked |
| R7-F15-D1-T02-MIXED-TREE | tree/candidate digest identity; foreign evidence is `Unbound` |
| R7-F15-D2-T01-ALL-PROOFS | all-applicable-PASS aggregate |
| R7-F15-D2-T02-CHECKER-CRASH | `CheckerCrash`→NOT_RUN; cannot erase an earlier PASS |
| R7-F15-D2-T02-FAIL-PLUS-MISSING | any reliable FAIL wins over missing slots |
| R7-F15-D2-T02-INVALID-PROOF | `Malformed` original artifact seals FAIL |
| R7-F15-D2-T02-MISMATCH | unbound identity refused; original identity contradiction FAIL |
| R7-F15-D2-T02-MISSING-ALL | empty/only-not-applicable → NOT_RUN |
| R7-F15-D2-T02-RETRY-HISTORY | sealed failure; new-run retry refused |
| R7-F15-D3-T01-CPU-BENCH | bound threshold `judge` PASS/FAIL path |
| R7-F15-D3-T02-BENCH-MISSING | no bound threshold → ObservationOnly, never PASS |
| R7-F15-D4-T01-CI-REQUIRED | not modelled (external CI required-check aggregation out of this pure model) |
| R7-F15-D4-T02-RUNNER-LOST | `RunnerLost`→NOT_RUN (not a product timeout) |

## Remaining gaps

- No real TestRegistry, Judge version, probe/sample source, benchmark
  execution, platform or symbol binding; candidate cases and all verification
  matrix rows remain `NOT_RUN`.
- F15 remains unbound (`r710_implementation_binding.csv` UNBOUND): this slice
  adds model semantics only and does not claim implementation binding.
