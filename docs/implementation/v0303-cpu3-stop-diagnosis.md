# CPU3 first-stop diagnosis — 2026-12-12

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

Native results are pending at this source checkpoint. Keep the standard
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
