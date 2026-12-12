# Protect first-turn phase boundary

## Change

Base: `9e0824d4fff38f6d9b1e9da6301a756901fb37e6`.

The only production change is in `protect_owned`: after `begin_protect_batch` has installed `pending_protect`, return `Err(Again)` instead of calling `advance_protect` immediately. The Linux adapter already translates this accepted request into `Outcome::Pending`. The original operation, receipt key, execution fence, transition tickets and data pins remain in custody, and the next scheduled continuation performs ACK, whole-batch validation and settlement.

If `begin_protect_batch` has no changed mapped page and does not install pending state, the request still completes immediately. No metadata field, table API, budget, timer, deadline, batch size or permission check was changed. The existing retirement and later-batch paths are unchanged.

The complete patch is `protect-phase-boundary.patch` (15,935 bytes), SHA-256:

`8696cbb51689e15eb5e187ad0827f62ddfaa8b050609cf1e98b670d4732cd5b4`

The three assigned files are already modified in the root working tree; the patch is an export for review/reproduction, not an additional unapplied change. No commit or push was made by this agent.

## Native evidence motivating the boundary

The prior extended run returned VM completion for mprotect request 8, covering `0x200319c000..0x20031ad000`, before CPU2 settlement failed. Its raw diagnostic is:

```text
stage=2 result=1 reserved=2000000 actual=2786089
finished=164438365216 settled=2 setup=7036
before_settle=2784414 continued=1
```

Result 1 means `Outcome::Complete`, not syscall return value 1. The process adapter restored the original context with x0=0, but worker settlement failed before EL0 re-entry. These observations therefore do not prove that ld.so received the success return.

The diagnostic does not contain the previous accepted flag or protect subphase timings. A resumed call could be completing an already accepted batch or retrying previously unaccepted preflight. The full call took approximately 2.777 ms after setup, but the share attributable to initial preflight, break or settlement is not measured.

Separately, real libc has size `0x1a3188` (page-rounded `0x1a4000`); its loader gap spans offsets `0x19c000..0x1ad000`. The production dynamic mapper skips pages wholly beyond EOF. That source/ELF reconstruction implies eight materialized pages and nine EOF holes in this 17-VA-page gap. It is not an observation of a captured protect offset array.

## Tests and evidence

The new native-VM harness fixture reproduces that **sparse shape using anonymous mappings**: a 17-page protected range has eight resident Read pages and nine holes, with an eighteenth permission-bearing neighbor outside the range. It does not execute file loading, libc, real PTE/TLBI instructions or a guest.

The first call must return Pending after the PTEs are broken, with all eight data pins, the original request/operation and the execution fence retained. It must not acknowledge the new batch, settle mapping metadata or publish a completion receipt in the same call. A different request and a changed call cannot take custody. The next same-key call completes; holes remain unallocated, backing handles stay unchanged, the neighbor keeps its permission, and exact replay performs no duplicate settlement.

Two additional cases prove that no-mapping changes and no-ops remain immediate, and that pre-acceptance metadata refusal leaves the original mapping/key untouched and permits a later accepted retry. Six existing cases gained explicit same-key resume calls; their original permission, denial, pin, migration ACK, replay and retirement assertions remain in place. No generic completion helper was weakened to swallow arbitrary Pending/errors.

| Validation | Result | Evidence |
| --- | --- | --- |
| Old production behavior, three new cases | Compile success; 2 expected failures, 1 pass | `native/red-before/run.log` |
| Phase split, three new cases | 3/3 pass | `native/green-new/run.log` |
| Full Rust harness after explicit old-test adaptation | 180/180 pass | `native/green-full-rust/run.log` |
| Complete Python module including old negative controls | 14/14 pass in 61.357 s | `validation-final.log` |
| Restore old inline advance in an executable mutant | Compile success; run exit 101 at first-turn Pending assertion | `native/negative-protect-inline-settle/run.log` |
| Whitespace/diff gate for the assigned three files | Pass | `diff-check.log` |

The initial old-behavior RED reports `Ok(Complete(0))` where the 17-page fixture requires `Ok(Pending)`. The restored-inline negative control reproduces the same observable failure after the fix. This is an executed behavioral counterexample, not a source-pattern test or a compilation failure.

`manifest.json` records the patch and source hashes, compiler/run results and evidence hashes. Twenty host artifacts retain their generated source, compile/run logs and executable SHA-256 records. Each owned test executable was deleted after its hash/logs were saved, before building the next one. The direct pinned-rustc harness uses no Cargo target, debug information or incremental compilation.

## Limits and handoff

This separates existing work across two paid dispatches. It does not reduce the amount of required validation or establish a new CPU-time bound inside either phase. `advance_protect` still has its existing fixed batch and deadline behavior; no new per-page yield or time check was introduced. Neither the initial phase nor the settlement phase has been timed by a new native run of this patch.

The table owner, canonical FrameMeta lifecycle and hardware ACK are explicit seams in this harness. Existing caller suites outside the assigned three files are being adapted and checked separately by runtime_contracts. Independent review by runtime_evidence found no blocker in the phase boundary; final native qualification remains pending. No claim is made that this change alone meets 2 ms, passes the 120 s standard gate or reaches main.
