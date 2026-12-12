# Native dynamic SDK 1d5e97d1: raw CI evidence review

## Exact execution identity

- PR: https://github.com/cyllor/CyxiaOS/pull/316
- Run: https://github.com/cyllor/CyxiaOS/actions/runs/48931539683
- Job: https://github.com/cyllor/CyxiaOS/actions/runs/48931539683/job/150494750703
- Source: `1d5e97d1e2c625406e27e8229cc8c7e872ceb14d`
- Tree: `34ce9dadaecce384b849e2e0e6a92c3d2e2451e6`
- Artifact: `16599060389`; ZIP SHA-256 `f7f118161ac0d987dc1792725e128ee0029414d00d81ad708ae6dd4b4017a0af`.
- Artifact `tools/source.txt` matches the exact source and tree above. The SDK, runtime authenticity, fixed QEMU build, cross-link, PUBLIC signing and guest launch succeeded. Guest verdict remains FAIL.

## First observed failure

The 120-second capture deadline expired before protected Linux retirement. The captured dynamic phase is 1, with first_pc/loader_entry/app_entry all zero. This run did not demonstrate interpreter entry or main. Its first CPU0 fence report, worker-retirement report and CPU terminal records are all empty. These empty observers do not establish success; they distinguish this captured failure from the previous PANIC_STOP/fence sample.

Raw decoder results match the stored run.json for the dynamic report (768 bytes), FILE custody (128 bytes), worker observer (128 bytes) and resident observer (80 bytes). Reported SHA-256 hashes for budget/startup/terminal captures also match the retained raw files.

| Dynamic field | Captured value |
|---|---:|
| phase | 1 |
| verified_mask / file_read_mask | 3 / 3 |
| mapped_mask | 0 |
| pending | 1 |
| live_fds / live_leases | 3 / 2 |
| first_pc / loader_entry / app_entry | 0 / 0 / 0 |
| failure_stage / errno | 0 / 0 |
| stdout bytes | 0 |

| FILE field | Captured value |
|---|---:|
| phase / command | queued / open |
| verified_bytes | 264176 |
| read_id / job_id | 1034 / 1034 |
| issued | 1034 |
| admitted / completed / client_acks | 1033 / 1033 / 1033 |
| fetching / work_credit / terminal_present | 0 / 0 / 0 |
| last_error | 0 |

The CPU2 Linux diagnostic last records a settled dispatch at 116.520770368 seconds. It is not a timestamp for the FILE snapshot, and cannot independently establish when the whole pipeline last progressed. CPU3 turn totals continue increasing through the UART epoch-1194 group and are unchanged only between the final epoch-1194 and epoch-1198 groups.

## Comparison with earlier 687dea3 runtime

Earlier sample: run 48922484601, job 150464836500, source `687dea3707cb4ab35b9cc7fff101c81ae0e48c38`, artifact 16593934092. Its original data is already at `/workspace/scratch/cac7e1d6ff40/evidence/ci-687dea3/artifact`.

| Observation | 687dea3 | 1d5e97d1 |
|---|---:|---:|
| Capture deadline | 120 s | 120 s |
| Media Recovery settlement batches | 431 | 1041 |
| Media accounted CPU | 1.915247566 s | 4.670846381 s |
| Logical media reads / writes / flushes | 8414 / 6 / 2 | 8414 / 6 / 2 |
| Queue published / completed | 16842 / 16842 | 16842 / 16842 |
| First resident progress epoch | 455 | 1069 |
| First resident progress time (100 ms epochs) | 45.5 s | 106.9 s |
| FILE Recovery settlement batches printed | 332 | 34 |
| FILE Recovery accounted CPU printed | 673448605 ns | 150364403 ns |
| Mean printed FILE CPU per settlement batch | 2028459.65 ns | 4422482.44 ns |
| Terminal FILE client ACK count | 10362 | 1033 |
| ACK count / printed FILE batches | 31.21 | 30.38 |
| Final phase | 2 | 1 |
| Final verified / read / mapped masks | 7 / 7 / 7 | 3 / 3 / 0 |

Do not divide 120 seconds by 1033 to infer individual READ latency. The new sample reaches the first resident progress frame about 61.4 seconds later. Using that frame as an approximate, late start marker, the remaining observation spans are 74.5 and 13.1 seconds; corresponding rough rates are 139 and 79 ACK/s, not a directly demonstrated tenfold per-READ slowdown. These are descriptive estimates, not controlled performance measurements or exact request latency.

The nearly equal ACKs per printed FILE batch are consistent with the existing two-page immutable cache, which serves up to 32 distinct 256-byte owner-lifecycle reads between page fetches. The compared durable.rs and client_read.rs source files have no changes between these two commits. Both samples retain identical bundle bytes, FILE owner ELF, seed identity, QEMU upstream identity and QEMU patch-list identity. The lower total ACK count alone does not isolate the new empty-mailbox polling guard as the cause; the later media completion and higher observed per-batch CPU are material confounders.

## Trace limits and last wait

Both CPU0 budget traces are saturated, unsealed 4096-row prefixes. Their last populated wall samples are 57.700116400 s (687) and 81.907368368 s (1d5). Neither covers the final stop.

The new wait observer is version 2, count 1418. Latest wait:

- start: 119.900598320 s
- deadline: 120.000000000 s
- finish: 120.000144832 s
- charged CPU: 71916 ns
- IRQ count: 380 to 381
- fault: 0

The captured FILE lifecycle is queued, but this is the CPU2/CPU3 request state, not the distinct CPU3-to-CPU0 durable mailbox inspected by file_runtime_pending(). No durable-mailbox state or enqueue timestamp is present. The final full-window wait therefore cannot establish a missed CPU0 mailbox wake. CPU2/CPU3 wake and dispatch logic, and the time of any subsequent durable fetch, need a separate source/observation check.

## Other CI gate

The exact-head push foundation job 150494737484, run 48931535300, fails at cargo fmt --all -- --check on scheduler.rs recovery_generation_floor formatting. That line is inherited unchanged from base 3d694279. Its cargo test command did not run. The PR foundation job 150494752064 has the same formatting failure on synthetic merge commit 10b54500. These are separate from the Native dynamic runtime timeout.

## Storage

The original verified 46784697-byte ZIP remains one directory above this report. All raw guest captures remain extracted. Only the duplicate 116726712-byte extracted tools/qemu-system-aarch64 was removed; its exact bytes remain in the verified ZIP. No source or workflow was modified during this read-only review.
