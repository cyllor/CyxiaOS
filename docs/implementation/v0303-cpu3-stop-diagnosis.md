# CPU3 first-stop diagnosis — 2026-12-12

Subsequent canonical CI evidence and the version-2 cost observation follow-up
are recorded in [CPU3 charged-span diagnosis](v0303-cpu3-cost-breakdown.md).
This document retains the original observer checkpoint and local native result.

## Scope and current conclusion

This change follows the fixed AArch64 `ld.so + libc` trial on
`1fef266a9c71ac65b18f6f807e50be5f29a09823` (tree
`f401f88b20abed26204de94f6f092db37f1d98e2`). It adds bounded observations to
distinguish whole-worker retirement from a local stall. It does not repair or
declare the cause of the earlier CPU3 stall.

R9 workflow [48947482699](https://github.com/cyllor/CyxiaOS/actions/runs/48947482699)
failed its standard 120-second trial and its separate extended diagnostic.
The standard trial still showed CPU3 progress at its deadline. In the extended
trial, CPU3's last complete timer-IRQ publication ended at 109,605,865,264 ns;
CPU0/1/2 continued to approximately 360 seconds. Dynamic phase stayed at 1,
before a recorded loader entry. The old first-worker observer only covered
CPU2, so its empty record could not exclude CPU3 retirement.

The R6 `main` stdout witness and later exit-group budget failure remain separate
evidence. The conditional exit-boundary change `c5790a52` is not included here:
R9 had not reached that path, and combining it with the new observer would
change two factors in the next diagnosis.

## New observation and ownership

`V0303_FILE_WORKER_OBSERVATION` contains exactly 32 u64 words (256 bytes), only
in `v0303-dynamic-runtime-trial`. `signed_resident::kernel_metadata_charge()`
charges the added storage; the existing CPU2 observer retains its original
128-byte storage and byte-identical source.

The CPU3 writer makes one CAS attempt: 0 is empty, 1 is interrupted publication,
and 2 publishes the complete payload. It does not allocate, wait, retry, acquire
another scheduler lock, or grant authority. Earlier records win over the
fallback at the entry to `retire()`.

The actual worker records epoch mismatches, non-Busy dispatch refusal,
unstarted-cancellation failure, settlement failure, and base-worker exit or
classified fault. A normal FILE owner exit retains its original `continue`
and cannot be reported as whole-worker retirement. Parallel/network branches
are unchanged. Origin 9 is reserved and has no producer in this dynamic
configuration; fallback 10 proves retirement entry only.

Both the base worker and the actual dispatch actor are retained. The payload
contains the raw Error, epoch, sequence, reservation, CPU cost, start/finish,
window and already-locked scheduler state. Missing values are `u64::MAX`;
Error 0 is Format, not success. Base ESR/FAR/PC are not falsely attributed to
a separate FILE actor.

The recorded CPU cost is the existing pre-observer settlement sample. It does
not include subsequent publication or retirement work. The small optional
grant retention in the ordinary dispatch closure is covered by its existing
CPU measurement; this is not a claim of zero runtime perturbation.

## Stopped evidence

Six additional captures total 12,088 bytes:

| Export | Bytes | Interpretation |
| --- | ---: | --- |
| `V0303_FILE_WORKER_OBSERVATION` | 256 | First CPU3 whole-worker termination branch |
| `V020_SIGNED_BUSINESS_RETIRED` | 8 | Successful scheduler removals; clear bits do not exclude retirement |
| `V020_SIGNED_FILE_OWNER_EVIDENCE` | 72 | Original owner identity and retirement observations |
| `V020_SIGNED_FILE_READ_CUSTODY` | 32 | Independent contexts, admissions, terminals and client ACKs |
| `V020_G1_FILE_OWNER_BUDGET` | 9,280 | First 128 scheduler settlements, plus omitted count |
| `V020_G1_FILE_OWNER_WINDOWS` | 2,440 | Closed prefix, current window and lifetime/invalid counters |

These new reads happen only on the already-failed `stop_snapshot` path, within
the existing shared five-second diagnostic allowance. A successful capture
skips all six and labels them `NOT_REQUESTED_ON_SUCCESS_PATH`; their absence,
malformation or transport errors do not modify the success oracle. The old
mandatory and optional captures keep their existing success-path order.

After all failure raw captures, the same allowance permits one `query-status`
and, only with `running is False`, one `info registers` for explicit CPU3.
The original bounded UTF-8 text and its digest are retained. The path never
resumes the guest, retries a read, or renews the diagnostic allowance.

The decoder preserves incomplete publication without interpreting its payload.
An odd FILE WINDOWS sequence cannot certify either the windows or the shared
budget prefix. Zero-initialized snapshots are distinguished from initialized
ones. Invalid settlements remain useful evidence. `last_finish_ns` is the last
valid settlement, not necessarily the fault time. Original FILE evidence
transport counters are explicitly labelled unbound; dynamic admissions and
terminals come from the separate custody record.

## Verification and unchanged criteria

The actual Rust writer and Python decoder agree on a generated 256-byte
record with distinct base and dispatch identities. Actual-source host tests
exercise the real scheduler, first-record preservation, wrong-CPU refusal,
epoch and cancellation paths, owner-exit separation, and the retire fallback.
Five independently compiled negative controls fail their intended assertions;
the old CPU2/Busy negative control remains effective.

The final integrated host invocation passes 133 Python gates; the separate
source-binding/profile/layout invocation passes 74. `cargo fmt --all -- --check`
and `git diff --check` pass. These counts describe host checks only, not formal
test-registry cases or native runs.

The collector tests retain the existing protected state, real output and full
retirement predicates. They test interrupted/invalid observations, raw error
zero, failed accounting, absent captures and bounded failure-only register
collection. An independent review identified and corrected the old FILE
counter naming and the initial success-path QMP perturbation.

Source bindings only refresh the observer, its call sites, and its metadata
charge. Candidate values, nine candidate classifications, 29 unbound entries,
runtime/blocking states and formal gates remain unchanged. Design input is
the repository's V0.30.3 `browser-lac-candidate-integration-r2` package, not the
older attachment snapshot.

Native results were pending when the observer source checkpoint was frozen.
The R10 result below was subsequently obtained from that exact checkpoint.
Keep the standard
120-second gate, CPU2's 2,000,000 ns grant and Recovery's 8,000,000 ns grant.
An independent 360-second diagnostic is allowed only after the original clean
standard timeout and cannot qualify standard CI. Preserve exact C/loader/libc
bytes, stdout `cyxiaos-sdk:7\n` (14 bytes), exit 0, full resource retirement,
the normal authority path and all original failed receipts.

For a new native failure, first correlate the CPU3 record, actual dispatch,
retired bits, independent FILE custody and stopped PC. `Budget` can mean CPU
cost above reservation or failed completion-window charging; inspect the
measured values before selecting a repair. An empty record alone proves
neither progress nor absence of retirement.

## R10 native result: an earlier qualification failure

The standard local AArch64 QEMU trial built and executed source
`8ea223ae9d74915aadf060a701a6c7b156a19afc`, tree
`6e903dc143ad0f72eafba391e81f6716cfa896ab`. The signed kernel SHA-256 is
`33d16d70f99604a2c13d7f2e6d9f3d35702034d063dfba4dcb9dde79ebc71872`.
The evidence in `evidence/v0303-cpu3-stop-20261212/native-r10/` retains the
original source manifest, build configuration, run receipts, UART/QMP records
and stopped observations. Later documentation-only commits are not the tested
source identity.

SDK/runtime validation, C cross-linking, fixture preparation and both unsigned
and signed native builds completed. The guest result is **FAIL**: a validated
`SECURE_DEGRADED` UART frame terminated the standard trial. The QEMU process
exit code 0 is only the orderly shutdown of the emulator, not a guest PASS.
No independent 360-second trial was run, because this was a terminal guest
failure rather than the clean standard timeout that permits that diagnostic.

The first published fence is CPU0 Recovery actor 0 with **10,471,031 ns of CPU
cost against an 8,000,000 ns grant**. The raw CPU0 trace is an unfinished startup
prefix: its sealed header is still zero. Under the actual signed-build cfg,
`qualify_startup_packages` followed by `signed_business::authorize` makes seven
separate signature prepayments after `media_start = 31`. Their completed
grant records map to the following source order:

| Raw trace row | Qualification batch | CPU cost (ns) |
| --- | --- | ---: |
| 35 | Lifecycle packages | 505,549 |
| 40 | Business package | 517,107 |
| 45 | Linux package | 684,482 |
| 50 | FILE owner | 2,889,405 |
| 55 | FILE client | 1,713,515 |
| 60 | Task services / native owner | 1,407,807 |
| 65 | Dynamic runtime bundle | 10,471,031 |

The seventh grant's wall interval is 1,348,900,624–1,377,583,984 ns
(28,683,360 ns), ending before its 1,398,900,624 ns deadline and without crossing
the 100 ms accounting window. Correlating this prefix, the immutable build cfg,
the fence and the source ordering localizes this run's failure to settlement of
the dynamic runtime qualification batch. This is an inference from those
independent records, not a new stage tag written by the guest. The unfinished
trace cannot certify a complete startup accounting history.

The charged span includes `Grant::qualify_dynamic` and its bounded caller
return work. It does not isolate the cost of `verify_strict`, manifest parsing,
hashing, copies or interrupts. The source checks the final Recovery settlement
before inspecting the qualification result, so this record does not establish
that qualification returned `Ok`. A follow-up measurement, if this early
failure recurs on the canonical runner, should first distinguish signature
verification from the remaining qualification work while preserving the
original grant and settlement.

These CPU measurements use the pinned QEMU backend's per-vCPU TCG execution
CPU-time accounting. They are not physical Cortex-A53 latency measurements.

CPU3's stopped PC is `0xffffffc0404e1240`, the resume instruction immediately
after `wfi` in the initial `signed_business::worker` startup sleep. It is not
the later retirement cleanup path. Because QEMU is paused, this saved PC alone
does not prove that `wfi` returned or that the epoch is still zero at the capture
instant. CPU3's new first-stop record, dynamic execution reports, FILE owner
runtime reports and custody records are all uninitialized. This describes the
execution observations; dynamic bundle qualification itself had already been
attempted on CPU0.

All six new raw captures succeeded and matched their ELF addresses and sizes.
The 764-byte CPU3 register capture followed QMP stop and a confirmed
`running = false`; its SHA-256 is
`4ee51f99c46ab92a9f0ecfa32d7aeff364baf56d5f61c41b1f6a74f2e6f944a0`.
There were no new observation/register capture errors. This validates the
stopped collection path on a real native failure, while the actual first-stop
writer's publication remains covered by host evidence until a native branch
that publishes it is reached.

This run neither reproduces nor resolves R9's late CPU3 stall. It also does not
reach R6's `exit_group` overrun or qualify `main` plus full retirement. The next
comparable run must use the frozen source and original budgets on the canonical
CI runner. If it reaches the late CPU3 failure, correlate first-stop reason,
actual dispatch identity, FILE custody and stopped PC before changing worker
or retirement behavior. If it repeats the early qualification overrun, retain
that first fault and measure its internal boundary before selecting a repair.
