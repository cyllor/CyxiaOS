# Independent review: CPU3 first-stop observer v2

Review date: 2026-12-12. Base: `3927876e09ddbd9978d0c17d94048b9ce8157c73`.

## Conclusion

No blocking defect was found in the frozen production writer/call sites, the v1/v2 decoder, or the reviewed host control-flow evidence. This is approval of the diagnostic change within the scope below, **not a claim that the native CPU3 overrun has been fixed or its cost component identified**. No production source, budget, native run, or remote state was changed by this review.

The exact reviewed source hashes, regenerated harness identities, raw compatibility check, and result receipts are in `INDEPENDENT_V2_REVIEW.json`. Documentation and source-binding regeneration are a later parent-owned step and are not covered by this code checkpoint.

## Production data and publication

The writer grows from 32 to 37 `AtomicU64` cells (256 to 296 bytes) and publishes version 2 with the same magic. The original field indices 0–31 retain their meanings and order. New fields are:

| Index | Field | Meaning |
|---:|---|---|
| 32 | `setup_cpu_ns` | Existing cumulative CPU sample after dispatch/setup and before the turn body |
| 33 | `before_settlement_cpu_ns` | Existing cumulative sample after the turn body, before calling `settle_scheduler` |
| 34 | `turn_path` | Selected service/continuation branch or actual `returned.event` classification |
| 35 | `wall_budget_ns` | Already computed wall-time entry envelope; not measured elapsed wall time |
| 36 | `exit_margin_ns` | Already selected exit margin for this actor |

No new timer read, accounting sample boundary, scheduling budget, slice limit, retirement condition, or success criterion appears in the production diff. Existing samples are retained and supplied to the failure publication. `actual_ns` remains sampled after the settle gate has been acquired and before `Scheduler::settle_dispatch`; the new publication therefore cannot be charged in that same `actual_ns` value.

The first-writer mechanism remains one CPU3-identity-guarded CAS from state 0 to 1, scalar data stores, then state 2 with Release ordering. State 1 remains incomplete and is never decoded as a completed stop. The writer does not add allocation, retry, wait, or a new lock. Dispatch-rejection/cancel, epoch, and fallback paths keep unavailable timing fields at `u64::MAX`; no timing is fabricated for a turn that was not sampled.

The storage charge is the actual `size_of::<[AtomicU64; 37]>()`, exported through `signed_business::FILE_WORKER_OBSERVATION_BYTES` and consumed by the existing `kernel_metadata_charge`/admission path. This adds 40 bytes under the existing dynamic cfg; it does not expand the grant. The old CPU2 writer remains byte-for-byte equal to the base.

## Path meanings and cost boundaries

The codes are 1 not entered, 2 FILE owner, 3 group child, 4 Linux continuation, 5 timer, 6 yield, 7 emulated, 8 terminate task, 9 syscall, 10 entry refused, and 11 fail-stop. The event paths come from the actual typed `returned.event`, not from saved ESR bits. An IRQ can leave a syscall-shaped saved ESR, so this is a material distinction from v1.

FILE owner and group child identify the branch selected. The separate `entered` field still determines whether that drive actually entered execution. Continuation can do work while `entered` is false. Fail-stop retains its original fatal path and does not promise an ordinary first-stop record; the enum value alone is not a promise that every fatal event is captured.

The decoder derives phases only when all timing fields are present, the path is known, a dispatch and total CPU sample exist, and `setup <= before_settlement <= actual`:

- `setup = setup_cpu_ns`.
- `turn_body = before_settlement_cpu_ns - setup_cpu_ns`.
- `settlement_phase = actual_ns - before_settlement_cpu_ns`.

Their sum is the original sampled `actual_ns`. The turn body contains kernel entry/return handling and service work as well as any EL0 execution. The settlement phase includes gate acquisition and all work before the final sample; it cannot be labeled pure lock waiting. It excludes the scheduler settlement body, first-stop publication, and retirement. The computed wall envelope is not another cumulative CPU sample and is not an elapsed wall duration.

There remains observation cost: new path assignments, retained values, argument construction, possible spills/register-allocation changes, and five extra failure stores. Path tracking applies to dynamic workers generally even though only CPU3 publishes this record. Absence of extra timer reads does not establish zero cost or identical native timing/code generation.

## Decoder and optional capture authority

The decoder requires completed records to have an exact supported pair `(version 1, 32 words)` or `(version 2, 37 words)`. A version/extent mismatch is rejected. All-zero and state-1 records retain empty/incomplete semantics without exposing interpreted timing fields.

Missing, partially present, unknown-path, or reversed timing data leaves the underlying first-stop record visible, sets `timing_usable = false`, and produces no duration partition. Thus malformed optional timing cannot erase an observed Budget stop or create unsigned wrapped durations. Every optional observation remains non-authoritative.

The live fixture now requests the exact 296-byte v2 symbol; the six optional raw records total **12,128 bytes**. They remain failure-only and are skipped on the normal success path. Offline v1 decode compatibility does not silently permit a 256-byte old symbol in a new live capture. No optional record or missing diagnostic becomes a PASS oracle. The revised FILE WINDOWS wording correctly treats `invalid` as rejected tracker witnesses, not a scheduler Budget-failure count, and `last_finish_ns` as the last tracker-accepted settlement.

## Evidence verification

The writer developer's frozen log records 14 successful CPU3 Rust cases, the original 12 CPU2 Rust cases and historical Busy negative control, plus nine independently compiled CPU3 negative controls. This reviewer did not rerun those gates: instead, all ten current actual/mutated harness source strings were regenerated and hashed, and every one exactly matched its saved harness and receipt. The negative controls reached runtime assertions after successful compilation; none was counted solely because compilation failed.

| Additional v2 negative control | Observed assertion failure |
|---|---|
| Swap setup/before-settlement fields | Timing fields are reversed in the published output |
| Move setup sample after turn | Setup becomes 1,800,111 instead of 111,111 |
| Move before-settlement sample before turn | Before-settlement becomes 111,111 instead of 1,800,111 |
| Label a Timer event as Syscall | Published code is 9 instead of 5, despite the same SVC-shaped ESR |

The sampled-turn harness extracts the real production sample statements, turn branches and settlement closure. Native entry, service bodies, clocks, context, gate acquisition and retirement remain explicit host seams. Only this sampled body maps the service cfg to `host_turn_services` to execute its branches; FILE client syscall internals are not exercised. The original CPU2 and terminal-retirement seams remain unchanged. The five pre-existing mutants continue to test first-record retention, real actor identity, CPU guard, settlement publication and the owner-exit continue route. The owner-exit mutation proves the required host branch distinction; it does not establish identical target-machine symptoms after an invalid mutation.

The independent current decoder check of the actual writer's 296-byte Timer golden gives setup 111,111 ns, turn body 1,689,000 ns and settlement phase 454,904 ns, totaling 2,255,015 ns. The separate owner golden keeps actor 61,443 rather than substituting base 259. These are explicitly supplied host milestones, **not measured native costs**.

The real R10 extended-run v1 raw file is 256 bytes, SHA-256 `9fc4d4d0f3348d60406d97e55c3bb9995c7d76c853e180b34a80d109c0f00d71`. Decoding it with the base and new decoder preserved every previous decoded field, including the actual 2,255,015 ns Budget stop. The new result correctly reports `NOT_RECORDED_IN_V1` and no cost breakdown. It does not backfill new phase data into historical evidence.

## Remaining boundary

A subsequent v2 native record can distinguish whether the sampled overrun accumulated mainly before the turn, inside the turn, or between the pre-settlement sample and final CPU sample, and can distinguish an actual Timer return from saved SVC ESR. It cannot by itself isolate instruction, IRQ, PMU behavior, kernel entry, service body, or lock-wait subcosts inside those regions. An empty record still requires separate progress/retirement/PC evidence. This review makes no claim of a reproduced v2 native failure or performance improvement.
