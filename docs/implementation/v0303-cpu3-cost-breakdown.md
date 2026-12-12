# CPU3 charged-span diagnosis — 2026-12-12

## Finding and scope

The canonical R10 dynamic SDK workflow
[48955209683](https://github.com/cyllor/CyxiaOS/actions/runs/48955209683)
provides the first complete CPU3 stop record. Its independent extended run
failed because base actor `259/1` used **2,255,015 ns against a 2,000,000 ns
dispatch reservation**. The scheduler returned `domains::Error::Budget`,
quarantined CPU3, and the whole-worker retirement path removed the resident
FILE owner before parking the CPU. This is a measured failure mechanism in
that run; it is not proof that every earlier CPU3 stall had the same cause.

The implementation in this follow-up preserves the existing CPU samples and
records the actual return path. It is diagnostic instrumentation, not a
budget adjustment or a claim that dynamic `main`, full retirement, or Chromium
now passes. The exact owner of the 255,015 ns overrun within the charged span
was not recorded by v1 and remains the next native measurement.

## Exact tested identity

R10 CI used commit `3927876e09ddbd9978d0c17d94048b9ce8157c73`, tree
`76589121e1a837550ac3ae2cbdefe7007d80ec27`. The signed kernel SHA-256 is
`66892f03d84b6078edfc165835ad417ac7f95f53f92fffb0344c4833e63f1072`.
The source commit is the API-published counterpart of local `1f53134e`;
the Git tree is identical, while commit metadata and IDs differ.

The original artifact is `16609471189`, 48,175,648 bytes, SHA-256
`523ae1dec3b442ea5243f59581b5ec9e2535653743c961b03f0b051113722869`.
Selected original observations, exact ELF, source/build receipts and independent
reviews are preserved under
[`evidence/v0303-cpu3-cost-20261212/ci-r10/`](evidence/v0303-cpu3-cost-20261212/ci-r10/README.md).
Its manifest binds original and stored bytes, including deterministic gzip.
No disk images or private transfer metadata are included.

The standard 120-second run and the extended 360-second run are **independent
boots of the same kernel**. The extended result cannot be treated as a later
snapshot of the standard process or as standard CI qualification.

| Observation | Standard 120 s | Independent extended 360 s |
| --- | --- | --- |
| Guest verdict | FAIL, clean timeout | FAIL, diagnostic timeout |
| Dynamic phase | 2, real loader entered | 2, real loader entered |
| Required stdout | Empty | Empty |
| CPU3 first stop | Empty | Published, settlement failure |
| Retired CPU mask | 0 | 8 |
| FILE owner retired | 0 | 1 |
| Independent contexts/admissions/terminals/ACKs | 9,951 each | 13,315 each |
| CPU3 stopped PC | Ordinary worker timer wait | Final retirement park |

The local R10 qualification failure recorded in the earlier document is a
different run, with a different kernel hash and an earlier CPU0 Recovery
overrun. It is not replaced by this canonical CI evidence.

## Confirmed extended-run chain

The first-stop record is complete (`state=2`), CPU3, origin 5
`settlement_failed`, expected and observed epoch 1. Both base identity and
actual dispatch identity are `259/1`; this was not a FILE owner `12/1` grant.
Its raw error 5 is the prototype's `Error::Budget`, not POSIX errno 5.

| Recorded quantity | Value |
| --- | ---: |
| Dispatch sequence | 1,829,937 |
| Reserved CPU | 2,000,000 ns |
| Measured CPU | 2,255,015 ns |
| CPU excess | 255,015 ns |
| Dispatch start | 151,674,659,920 ns |
| Finish | 151,676,981,184 ns |
| Wall interval | 2,321,264 ns |
| Current window | 1,516 |
| Time left before window end | 23,018,816 ns |
| Scheduler active/quarantine/healthy masks | 0 / 8 / 15 |
| Base turns | 508,355 |

The CPU cost exceeded its reservation while completion was still inside the
accounting window. This record supports CPU overrun, not failed cross-window
charging. After the failed settlement the worker enters retirement; the
retired mask and FILE owner evidence agree. The captured CPU3 kernel PC
`0xffffffc0404e0ed8` is the branch in the final `retire()` WFI park loop in the
exact preserved ELF. CPU1 business progress and CPU0 control reporting continue
while CPU3's base-turn count is frozen; this does not establish continued CPU2
business turns.

The final dynamic FILE snapshot contains a pending read after owner retirement,
without a new admission. Independent custody counters have matched completed
contexts, admissions, terminals and client ACKs at 13,315. These observations
explain why the dynamic program can remain waiting after the whole worker and
its FILE owner are gone. They do not constitute a separate FILE syscall error.

The saved user PC `0x1dca0184c` maps to the branch after the Yield SVC in the
embedded base business ELF's idle loop (`tools/fixtures/v020-task-vm.S`). CPU3
has no task-services Group in this configuration. However, v1 did not retain
`returned.event` or `Context.kind`: an IRQ can preserve an older SVC-shaped ESR
and the same continuation PC. The saved PC and ESR alone cannot identify the
last return as Yield, Timer or Syscall.

The actual CPU sample covers the whole charged dispatch: initial scheduler
acquisition, setup, entry/return and applicable service work, plus paid CPU
work obtaining the settlement gate up to the final sample. It precedes
`settle_dispatch`, the new observation writer and retirement. The 66,249 ns
wall-minus-CPU difference is not a measurement of lock wait time.

### FILE window witness correction

`FILE_WINDOWS.invalid` counts rejected tracker witnesses, including identity,
time-order and custody-consistency checks. It is not a count of Budget errors.
`last_finish_ns` is the last finish accepted by that tracker, not the last
successful scheduler settlement. The preserved first-128 budget prefix has
successful settlements later than the tracker timestamp. In the extended run,
the tracker last accepted roughly 49.937 s, while CPU3 continued until roughly
151.677 s. The decoder's diagnostic notes now state this distinction.

## v2 observation contract

`V0303_FILE_WORKER_OBSERVATION` is version 2, 37 `u64` words, 296 bytes. The
first 32 fields retain their positions; field 31 remains reserved zero. The
metadata charge derives from the actual Rust array size. Five fields follow:

| Index | Field | Source and meaning |
| --- | --- | --- |
| 32 | `setup_cpu_ns` | Existing cumulative `linux_setup_ns` sample |
| 33 | `before_settlement_cpu_ns` | Existing cumulative `linux_before_settle_ns` sample |
| 34 | `turn_path` | Actual selected branch or `returned.event` |
| 35 | `wall_budget_ns` | Already computed entry envelope `wall` |
| 36 | `exit_margin_ns` | Exit margin actually selected for this dispatch |

Paths are `NotEntered=1`, `FileOwner=2`, `GroupChild=3`,
`LinuxContinuation=4`, `Timer=5`, `Yield=6`, `Emulated=7`,
`TerminateTask=8`, `Syscall=9`, `EntryRefused=10`, and reserved `FailStop=11`.
FILE and child paths identify the selected branch; `entered` independently
states whether entry occurred. FailStop keeps the original fatal behavior and
does not promise an ordinary stop record.

`Timer` is the existing trap layer's `Return::Timer` classification for a
captured lower-EL IRQ. That mapping does not itself check the IRQ ID; handled
VM-stop/TLB interrupts can also reach that capture path. A Timer path therefore
does not by itself prove that the private timer fired or fired late. Correlate
the IRQ observation, compare value and event interval before attributing it
to a specific interrupt.

When all samples are valid and ordered, the decoder partitions the existing
total exactly:

- `setup = setup_cpu_ns`.
- `turn_body = before_settlement_cpu_ns - setup_cpu_ns`.
- `settlement_phase = actual_ns - before_settlement_cpu_ns`.

The middle interval includes kernel entry/return and service processing; it
is not pure user CPU time. The final interval includes obtaining the gate and
work before the final sample; it is not pure lock wait and excludes the
subsequent settlement operation itself.

The entry envelope was computed using an earlier CPU sample than `setup`.
Therefore `setup + wall_budget + exit_margin` need not equal the reservation.
The margin covers exit and pre-settlement work together; it is not an exclusive
budget for the final phase. Only total CPU cost versus the actual reservation
establishes this CPU overrun. IRQ observations use wall-counter ticks and
cannot be directly subtracted from the per-vCPU CPU-time samples.

Stops without these samples write `UNOBSERVED` in all five new fields. Partial
or nonmonotonic data, unknown paths, absent dispatch or absent total cost do
not produce invented phase values and do not discard the original stop. The
decoder still reads 256-byte version-1 evidence, explicitly reporting that
timing was not recorded. Version/extent mismatches are rejected.

All six optional failure captures now total 12,128 bytes. Collection remains
inside the existing failed-stop allowance; successful guest acceptance does
not request them. The first-record CAS, termination, scheduler, authority and
retirement rules are unchanged. The existing CPU2 writer is byte-identical.

There are no additional timer reads or moved accounting endpoints. Retaining
sample values and typed path markers can nevertheless change register
liveness, spilling, code generation and paid execution cost. The markers are
enabled in dynamic workers, not only on the final failing CPU3 turn. Native
measurements must account for this instrumentation difference; zero
perturbation is not claimed.

## Verification and next native decision

Actual-source host harnesses exercise 14 CPU3 Rust cases and 9 independently
compiled runtime-failing negative controls, including swapped samples, moved
sample boundaries and a Timer return incorrectly labelled Syscall. The
existing 12 CPU2 Rust cases and Busy-retirement negative control remain. Two
296-byte goldens produced by the actual writer decode correctly, including a
Timer event with a stale SVC-shaped ESR. Independent review regenerated all ten
actual/modified harness source strings and matched their source and receipt
hashes against the saved compiled-run evidence.

The final combined host invocation passes 143 Python gates. Source-binding,
profile and layout regression checks pass 74 gates. The binding CLI passes;
both layout checks retain `BLOCKED_NATIVE_RUNTIME` and `NOT_RUN` with exit 2,
as required while runtime evidence is absent. These are host checks and
preserved blockers, not additional native passes or formal registry cases.

The host entry, service, clock, scheduler-gate and retirement seams test
control flow and the wire contract. They do not measure native IRQ, EL0 or lock
cost. The new decoder has also decoded the original R10 v1 raw record without
changing any old field or backfilling phase data.

The next native run must use a frozen source identity. Keep the standard
120-second gate; only a clean standard timeout permits a separate 360-second
diagnostic. Keep base/CPU2 dispatch at 2,000,000 ns and Recovery at 8,000,000 ns,
the exact C/loader/libc inputs, required `cyxiaos-sdk:7\n` stdout (14 bytes),
exit 0, full resource retirement and the normal authority path. The conditional
R6 exit-boundary patch is not included in this diagnostic change.

If a comparable first stop publishes v2 timing, inspect the dominant phase and
typed return before selecting a repair. If the run fails earlier, preserve
that first fault without treating absent CPU3 timing as evidence of recovery.
If it times out with an empty stop record, correlate live progress, custody
and stopped PC; absence of a record alone proves neither health nor retirement.

## Other R10 CI outcomes

Both foundation workflows, target SDK and the Linux-process workflow passed.
Native owner executors completed 9 of 11 jobs. `runtime-thread` and
`jit-tombstone` retained their original 60-second FAIL verdicts and all-zero
owner report observations: both stopped during startup media work before
publishing native owner execution, at different media checkpoints. Their
recorded Recovery prefixes stayed below the unchanged 8 ms limit. Current
evidence does not establish a thread/JIT execution failure or a block-driver
deadlock. The independent reports and exact CI identities are preserved in the
evidence package; these two failures remain separate from CPU3's dynamic run.
