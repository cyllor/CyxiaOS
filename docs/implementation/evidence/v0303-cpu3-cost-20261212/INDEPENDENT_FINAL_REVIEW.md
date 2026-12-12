# Independent final review — CPU3 cost diagnosis v2

**Conclusion: no outstanding blocking finding remains after the two documentation corrections below.** This supplements the unchanged `host-writer/INDEPENDENT_V2_REVIEW.md` and JSON. It does not replace or modify the frozen writer evidence.

Reviewed base: `3927876e09ddbd9978d0c17d94048b9ce8157c73`. Review date: 2026-12-12. Exact document, binding and evidence digests are recorded in `INDEPENDENT_FINAL_REVIEW.json`.

## Documentation facts and limits

The new cost-diagnosis document correctly separates the standard 120-second and independent extended 360-second R10 boots, the local earlier CPU0 qualification failure, the confirmed CPU3 Budget/retirement mechanism, and the still-unmeasured cost component. The extended stop is base actor 259/1, actual 2,255,015 ns against 2,000,000 ns, inside its accounting window; v2 cannot reconstruct absent phase samples from that v1 result.

Two statements were narrowed during final review and are now resolved:

1. Late UART rows show CPU1 turns increasing from 4,893,030 to 4,943,997, while CPU2 remains 13 and CPU3 remains 508,355. The text now names CPU1 progress and CPU0 reporting and does not claim continued CPU2 business turns.
2. This independent review regenerated all ten harness **source strings** and compared them with saved compiled-run receipts. The text no longer implies that the independent reviewer also compiled and reran those ten binaries.

The Timer clarification is correct against `signed_exec_trap.rs` and `smp.rs`: `Context.kind == 9` maps to the existing `Return::Timer` classification without checking the IRQ ID. Handled VM-stop/TLB IRQs can also reach capture. Path 5 identifies this existing IRQ-return classification, not necessarily a private timer event or a late timer.

The wall envelope uses an earlier CPU sample than `setup`, so `setup + wall_budget + exit_margin` is not a required reservation equality. Exit margin is not a separate grant for the final phase. IRQ wall-counter ticks cannot be directly subtracted from CPU-time samples. These cautions prevent a phase split from becoming an unsupported IRQ, lock or EL0 root-cause claim.

The old first-stop document changes only by adding a forward reference and preserving its original checkpoint. The new document retains original budgets, deadlines, input/acceptance requirements and unresolved native qualification. No R6 exit-boundary patch is included.

## Source-binding audit

All 12 file hashes in the frozen independent writer/decoder review still match. All 102 live source pins in `sandbox_profiles.json` match actual files. Exactly two source pins change: `signed_business.rs` and `signed_business/file_worker_observation.rs`, with appended drift explanations.

A normalized comparison against the base confirms:

- `sandbox_profiles.json` has no other field change.
- `upstream.lock.json` changes only its sandbox-profile digest.
- `profile_binding_candidates.json` updates exactly 16 transitive evidence digests and appends one source-rebinding history entry.
- Earlier history, candidate values, gate fields and all other fields remain unchanged: 38 total, 9 candidate and 29 still unbound.

| File | SHA-256 |
|---|---|
| `sandbox_profiles.json` | `7f8a89ce560b9c54a111234b22c64d8b8b46a06d5cd2c2fe27434e2383ab2792` |
| `upstream.lock.json` | `e6e36b12a87ad769bc2ac2cfce045b6e83e1a09574fd88f9857def1d25c993fa` |
| `profile_binding_candidates.json` | `fc0b351ec72e838849d78892201a8c48307fd0e098dc2e6566dc218b18f5278b` |
| `source-rebinding.json` | `afbb48d6a227315e1568c8ca5fdb752715e914933b518e4bc95837b34d3941c8` |

These agree with the rebinding receipt and frozen handoff. The 40-byte static increase is charged through the existing size-derived metadata expression; permitted capacity is unchanged.

## Evidence and validation scope

All 48 entries in the `host-writer` manifest and all 80 entries in the `ci-r10` manifest match stored byte counts and SHA-256 values. Compressed entries decompress to their original count and digest, and gzip timestamps are zero. No frozen package was modified.

Saved receipts report 143 integrated Python tests and 74 binding/profile/layout tests passing. The binding CLI preserves candidate-only status, `gate_claims=NONE` and `runtime_validation=NOT_RUN`. Both layout checks preserve expected exit 2 and `BLOCKED_NATIVE_RUNTIME`; they are not native passes. The saved formatting check and final diff check also succeed.

This final review only read source/documents and compared digests; it did not repeat host suites or run a native guest. Host seams and observation perturbation remain material limits. The change is ready as diagnostic instrumentation with evidence, not as a demonstrated repair or successful native qualification.
