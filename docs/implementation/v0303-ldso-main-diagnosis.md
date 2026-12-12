# Real ld.so / libc startup diagnosis — 2026-12-12

## Goal and current evidence

The fixed AArch64 SDK C program must enter through the original
`ld-linux-aarch64.so.1`, load the authenticated real `libc.so.6`, execute
`main`, print exactly `cyxiaos-sdk:7\n`, exit with status zero and retire its
FD, execution-lease and VM obligations. The program, runtime package pins,
signed fixture, CPU envelopes and raw-report success predicates are unchanged.
This slice does not establish Chromium or production acceptance.

The standard native driver still has a 120-second capture deadline. At this
revision there is no new native PASS evidence. PR #316 initially published
source `1d5e97d1e2c625406e27e8229cc8c7e872ceb14d`, tree
`34ce9dadaecce384b849e2e0e6a92c3d2e2451e6`.

Its exact-source Actions run is:

- https://github.com/cyllor/CyxiaOS/actions/runs/48931539683
- Job `150494750703`; artifact `16599060389`.
- Artifact SHA-256: `f7f118161ac0d987dc1792725e128ee0029414d00d81ad708ae6dd4b4017a0af`.

The run authenticated the SDK and runtime, built the pinned patched QEMU and
signed kernels, and launched the guest. It timed out with dynamic phase 1,
verified/read masks 3, no mapped objects, no loader first PC and no stdout.
FILE had 1,033 admitted/completed/ACKed READs, one queued Open continuation and
264,176 verified bytes. No CPU0 fence, worker retirement or terminal panic was
recorded. These observations establish incomplete execution, not success.

## Time attribution

| Observed quantity | Earlier `687dea3707cb4ab35b9cc7fff101c81ae0e48c38` | `1d5e97d1` |
| --- | ---: | ---: |
| Media Recovery batches | 431 | 1,041 |
| Media charged CPU ns | 1,915,000,000 approximately | 4,670,846,381 |
| Logical media reads / writes / flushes | 8,414 / 6 / 2 | 8,414 / 6 / 2 |
| First resident progress window | 455 | 1,069 |
| Printed runtime FILE Recovery batches | 332 | 34 |
| FILE ACKs | 10,362 | 1,033 |
| ACKs per printed FILE batch | 31.21 | 30.38 |

The new run spent about 104 seconds in budgeted media startup. Its first
resident progress appeared at 106.9 seconds, leaving about 13.1 seconds before
capture stopped. Dividing the entire 120 seconds by the READ count would
incorrectly assign boot time to each runtime READ. The two-page execution cache
still provides roughly 32 lifecycle READs per cold FILE batch.

The CPU0 budget prefix filled at 81.907368368 seconds, before the final runtime
state. CPU2's last continuation settlement is not a timestamp for all CPU3
Open verification work. The FILE lifecycle `queued` state is also distinct
from the CPU3-to-CPU0 durable mailbox tested by `file_runtime_pending()`.
Neither observation alone proves a lost wake or a stopped FILE owner.

## Changes

### Preserve the first containment reason and avoid empty runtime polls

The initial PR records the first CPU0 fence before closing workers. Its fixed
80-byte observation never supplies admission or PASS authority. Optional
stopped-guest decoding distinguishes an empty, incomplete and frozen record.
The wait probe separately observes masked WFI return and first timer
deassertion. All measurement work remains charged.

Extra runtime FILE polling now requires actual durable-mailbox demand. An empty
mailbox cannot schedule repeated 2 ms foreground wakes that spend Coordination
credit without serving FILE work. The normal recovery election, role rotation,
8 ms Recovery limit, 2 ms kernel Coordination sublimit and 100 ms windows remain.
A request queued after the demand check can wait for the normal next window;
native throughput must therefore be assessed separately from the host
counterexample for unnecessary polling.

### Checkpoint complete capacity snapshots

In the local `ee00469e` sample, one Recovery grant used 10,301,584 ns:
3,509,276 ns before the last successful callback return, 6,665,772 ns between
callbacks, and 126,536 ns to settle the refusal. The long work interval was
the poll's capacity validation, before queue acquisition.

Both poll capacity checks now provide a checkpoint after status validation and
after each complete generation/low/high/generation snapshot. A callback never
splits a snapshot. The eight-attempt limit and established device-fault
precedence remain. A refusal keeps the original pending token, request start,
DMA buffers and queue completion custody; it cannot authorize a block ACK.
Observer v2 adds stages for these variable-count boundaries while retaining
the 256-byte extent and historical v1 decoding.

This fixes missing continuation boundaries. It does not prove a single
indivisible snapshot fits its remaining grant. A later local `1d5e97d1` sample
failed for a different reason: a post-wait Coordination gap of 3,747,533 ns,
ending at 56.306991824 seconds. Its wait itself settled successfully in
67,409 ns. The capacity change is not evidence that this second fault is fixed.

### Avoid unused ACK digests

`execution_lease::observe_ack` computes a chunk digest only when checking a saved
ACK or advancing a matching verifier. It shares that digest across matching
entries. Ordinary READs on already executable objects no longer hash bytes
whose digest would be discarded. Full object SHA verification, lifecycle ACKs,
duplicate-content conflict checks and execution-token identity are retained.
This reduces actual work; no native elapsed-time improvement is claimed yet.

### Keep extended diagnosis outside standard CI acceptance

The fixture adds an explicit `diagnose` command, bounded to at most 360 seconds,
with kind `NATIVE_DYNAMIC_SDK_EXTENDED_DIAGNOSTIC`, `diagnostic_only=true` and
`qualifies_for_standard_ci=false`. Only the dynamic SDK workload supports it.
The original `run` command remains capped at 120 seconds. The standard CI
verifier now explicitly requires a 120-second receipt and rejects a diagnostic
kind or flag, even if its raw execution reports satisfy the runtime oracle.

After a clean standard capture timeout, Actions may make a fresh diagnostic
run with the exact same signed kernel, fixture, verified QEMU and source. It
binds and preserves the failed standard summary and run hashes. A successful
diagnostic does not change the failed job, original receipt or browser gates.
Other failures, including terminal containment, do not trigger this replay.
The separate run is intended to expose any loader/libc fault hidden behind
long media startup and to establish whether the real program can complete.

## Verification before the next native run

- Capacity regression: the five new cases fail against the baseline production
  driver; the candidate driver library passes 173 tests. Maximum retry exercises
  29 checkpoints in one successful poll without changing the request deadline.
- Capacity observation and metered custody: 14 Python tests with 26 embedded
  Rust cases pass, including historical v1 decoding and refusal boundaries.
- ACK digest: seven Python tests pass, including 45 real Rust lease/Open/cache
  behavior cases and four negative controls. Sixteen ordinary executable READs
  require 16 unused chunk digests in the baseline and zero after the change.
- Combined fixture, diagnostic-scope, CI-identity, observer and metered tests:
  33 Python tests pass. An extended receipt, altered timeout, foreign workload,
  invalid bound, terminal failure or altered source/input identity is rejected
  by the applicable standard gate.
- The inherited scheduler formatting error is corrected. Source-binding hashes
  are refreshed without changing runtime quotas or acceptance classifications.

The next source-bound native result, including a separate diagnostic if the
standard run times out, must be recorded before claiming `main` completion.

## Driver provenance follow-up

Revision `db8b170900d6f90afffcdf01650f98c4e97c77f6` passed the foundation
source/host job, but its local and Actions AArch64 builds correctly rejected
the changed VirtIO sources against the old CDCF input digest. No guest ran in
the local attempt. The build refusal is preserved with this evidence.

The original `cdcf_dpt.packages()` and `digest()` logic was used to review the
exact dependency closure. Only `src/block/batched.rs`, `src/lib.rs` and
`src/queue.rs` changed among the 17 driver source files. Cargo manifests,
dependencies and all 15 contracts sources stayed unchanged. The single policy
field `packages.cyxia-driver-virtio.inputs_sha256` is refreshed from
`6a0af1f3e570affc6df259384597458551a4939cfcc55d6db0c81dc0b7d43a45` to
`3f41bc6c5fe75389303b3c396e3abbd16756778682c7ca6f0c0d25e9dd8ed961`.
No verifier, source-mode, license, firmware or protection-domain rule changed.

Twelve existing CDCF rejection tests and the full checkout's source-map
consistency test pass. The original AArch64 prelink command now succeeds for
the reviewed sources; it is also run before expensive SDK/QEMU preparation in
the native workflow. A new exact-source full native build is still required.

### Bind the extended replay and repair its workflow entry

The same `db8b1709` Actions run also exposed a separate diagnostic-entry error:
its inline Python imported the fixture as a package without placing `tools` on
the module path. The step now explicitly supplies `PYTHONPATH=tools:.`.
Executing the actual workflow body in an empty trial directory reproduces the
old `elf64` import refusal, while the corrected body reaches the intended
no-receipt skip. Neither invocation starts a guest.

Before any eligible replay, the current signed kernel and QEMU binary must
match the standard run's SHA-256 and byte counts. The completed diagnostic
receipt must also preserve the QEMU version, runtime/package, offline config,
seed, workload, resource supply, feature and judge identities. Binary paths and
execution progress may differ; the original failed summary and run bytes must
remain unchanged. The diagnostic scope is exactly the separately requested
360 seconds and cannot qualify for standard CI. Twenty-two fixture/CI tests
pass, including changed-binary, changed-input and invalid-scope rejection.

## Published aefd59a1: real loader entry, then an unmap admission overrun

Exact published source `aefd59a196103cf713d30512b4e0d46aad03754f` passed the
foundation source/host, native-build and native-window jobs. Native dynamic
run 48934837940 passed early CDCF, SDK/runtime authentication, both AArch64
builds and PUBLIC signing. Its standard 120-second guest reached phase 2 and
the original loader entry `0x200201b280`, with verified/read/mapped masks all
7, then timed out while mapping libc (2,782 read calls, 178 map calls,
10,307 FILE ACKs). It emitted no main output and had no terminal fault.

The separately scoped diagnostic kept the same kernel, QEMU, runtime, seed
and source. At guest wall 163.025326320 seconds it stopped with CPU2 worker
`settlement_failed / Budget`: 2,372,038 ns used against 2,000,000 ns reserved.
The original epoch was still live and the CPU0 fence record remained empty.
This is distinct from the earlier CPU0/Supervisor observations.

The loader had progressed to syscall 215, requesting removal of its 64 KiB
alignment slack at `0x20031bf000` with raw length `0xf010` (16 normalized
pages). Dynamic counters reached 7,408 reads / 468 maps / 14,933 FILE ACKs.
The protected Linux observation was `vm_stage=1, vm_result=-11`: the initial
VM call returned Again. Its unmap continuation record was still absent;
`last_result` retained the preceding mmap result and cannot prove unmap
completion. The dynamic report retained four FDs, six leases and three
reservations, with no stdout. The outer failure retirement (exit 125) is not
a successful dynamic retirement. Main remains unproven.

Current source shows a concrete cost problem before unmap admission:
`unmap_owned` validates all sparse/PTE correspondences before entering the
metadata gate. Its reverse pass invokes a linear sparse-owner lookup for
each present PTE, giving quadratic lookup work as libc pages accumulate.
The first VM syscall also performs that work in the same charged dispatch
as the preceding EL0 execution. The captured total does not separately
measure these subphases. The next change must reduce the redundant search
and give the authenticated VM continuation its own existing dispatch credit,
while retaining exact PTE checks, original request custody and all budgets.

Both failed guest receipts, raw captures and UART are retained in the
accompanying archive. Thirty-five source/input/integrity checks passed;
those checks confer no runtime PASS. The standard receipt stays failed and
the diagnostic is explicitly ineligible for standard CI acceptance.

### Keep VM work in its own dispatch and reduce exact PTE matching cost

The protected Linux syscall owner now retains each decoded VM call before
invoking VM work: one request ID, original binding/root/arguments, the full
stopped Context, and `accepted=false`. The existing resume path executes the
call under the next dispatch deadline and revalidates the saved identity.
Only actual native Pending marks acceptance. Existing accepted-error cleanup,
ABI errno and syscall/request counters remain. No VM-stage observation is
published for capture alone; the first real attempt now uses the existing
resume stage 2. The actual Process harness passes 16 cases and five negative
controls; the old implementation fails the no-effects-at-capture assertion.

PTE validation keeps the complete original forward check and parent-tree
validation. For each retained L3, a bounded descriptor image is filled from
sparse responsibilities and compared against every hardware word. A separate
occupancy bitmap also detects duplicate zero-descriptor responsibilities in
that table. The scratch page is isolated in a non-inlined function frame;
it is not new retained metadata. Actual AArch64 frame size still requires
inspection of the next native build.

In the 468-page/two-L3 host counterexample, reverse sparse-key comparisons
fall from 109,746 to zero, replaced by 936 image-fill visits. The forward
check separately visits all 468 pages; the result is not a claim that general
validation is globally linear or that native elapsed time is now proven.
The existing 177 VM behavior cases, image/zero-owner/cost cases and actual
Ledger-backed Tables tests pass. Removing forward validation, exact reverse
comparison or parent validation makes the corresponding negative controls
fail. Both patches passed independent source review. Relevant tests are
also added to the dynamic lane before expensive SDK/QEMU work.

## Published 9e0824d4: unmap completed, then mprotect settlement failed

Published source `9e0824d4fff38f6d9b1e9da6301a756901fb37e6` has tree
`cf18df0b43812c7c9558fe82c1561fa5a24efbe4`, exactly matching local source
`67e12acc6e904df999d948a480bafae4c2930f90`. Both local AArch64 builds and
PUBLIC signing succeeded. That local guest stopped during media startup with
Recovery at 13,715,712 ns against 8,000,000 ns, before the dynamic report or
protected Linux process initialized. It was ineligible for extended diagnosis.
Its stopped observations and source identity remain preserved separately.

The published Native dynamic run 48937834920 passed host rejection checks,
fixed SDK/runtime authentication, both native builds and signing. Its standard
120-second run reached the actual loader entry with masks 7/7/7 and then timed
out cleanly while mapping libc: 2,713 read calls, 173 map calls and 10,238 FILE
ACKs. The separately scoped diagnostic preserved all standard receipt bytes
and source, kernel, QEMU, fixture and judge identities. Thirty-five integrity
checks passed, and all 3,393 source-input records matched immutable Git blobs.

In that extended run, munmap request 7 completed. Its observer records two
returned turns, `last_phase=finalize`, `return_state=completed`, no remaining
pages and `data_retired_at_exit=1`. The selected second internal unmap interval
was 213,581 ns; this is not the complete worker dispatch cost. The record
explicitly does not describe the later request 8.

The next observed syscall was
`mprotect(0x200319c000, 0x11000, PROT_NONE)`. At wall 164.438365216 seconds,
CPU2 settled 2,786,089 ns against its existing 2,000,000 ns grant and failed
with `Budget`. The first resident-fence record remained empty. The diagnostic
has `vm_stage=2`, `vm_result=1`, `continued=1`: native VM returned
`Complete(0)` to `Process::resume`, which restored the stopped Context, but the
worker did not enter EL0 again before the rejected settlement. Thus ld.so had
not received this successful return through another execution turn.

The measured resume/VM interval was 2,777,378 ns (2,784,414 ns before settlement
minus 7,036 ns setup). No protect subphase timing or incoming accepted-state
was captured. The evidence does not identify how much of that interval was
initial preflight, BBM setup, acknowledgement, publication or wrapper work.
The cumulative pending-resume count is not a request-specific turn count.

### Reconstruct the sparse range from the fixed file and installation path

The 17-page virtual range contains eight initial file mappings and nine holes.
This is a code-and-input reconstruction, not a sampled list of pending offsets:
libc is `0x1a3188` bytes, ending in page `0x1a3000`. The initial linear mapping
installs `[base+0x19c000, base+0x1a4000)` through the real
`runtime_install_file_page`/`runtime_publish_page` path. For complete pages
beyond EOF, `Work::Map` advances its cursor without publishing a PTE. The
remaining range up to `base+0x1ad000` therefore stays inaccessible. The later
LOAD begins at `base+0x1ad080`, outside that gap. The preceding alignment-slack
unmap is disjoint from it.

`protect_owned` already limits each BBM batch to eight changed mappings. For
this sparse range, however, its first accepted call can perform global
preflight, break all eight mappings and immediately call `advance_protect`
inside the same paid turn. An existing pending request may also finish through
`advance_protect`; the raw record does not distinguish these entry paths.
The next correction separates that first accepted break from its completion:
retain the existing pending record and return Pending, then acknowledge,
verify and settle under the next dispatch. A range requiring no mapping
transition keeps its immediate completion behavior. The existing batch size,
full checks, table editor, authority revalidation and retirement drain remain.

### Linked frame and regression evidence

The actual local signed ELF binds the new descriptor-image frame to 4,304 B,
with one 4 KiB image and one 64 B occupancy bitmap. Its normal callee subtree
peaks at 4,992 B; the selected Linux unmap chain totals 28,544 B within the
configured 64 KiB secondary stack. The image subtree has no recursive or
checkpoint edge. This is a local linked-code check, not a whole-kernel stack
proof. A statically concatenated NativeOwner fallback chain reaches 65,024 B;
the fixed dynamic configuration excludes that chain through its actual
initialization and syscall routing invariants. It does not establish a stack
bound for every other feature configuration. The detailed disassembly and
limitations are preserved in `r4-linked-stack-code.zip`.

The exact published foundation run passed all three jobs. Linux process
native passed on merge `32df33a10d8e1919a0f48ba09f4e403228674f22`, whose tree
is the same cf18 tree. NativeOwner continuation, tombstone and provider passed.
The first provider-dynamic attempt failed at an HTTP 500 source download; its
single-job retry passed the native workload. Other NativeOwner failures remain
recorded. In particular, the runtime-fork failure occurred during media startup
before Process initialized (Recovery 10,411,017 ns / 8,000,000 ns).

The owner host lane also exposed a test whose setup still assumed immediate
VM acceptance at syscall capture. Its seven real Process/wrapper cases now
assert effect-free capture, then perform a fresh resume before the original
accepted-refusal checks. All seven cases and four Python gates pass; all three
negative controls still reach the original EACCES, delayed-cleanup and
accepted-partial-error assertions. Production refusal behavior was not changed.
This existing refusal suite is added to the dynamic lane's early host step.

The dynamic SDK still has no accepted main output, zero exit and complete
dynamic retirement. Outer failure retirement with exit 125 does not settle
the retained dynamic FDs, leases and image reservations. Both original failed
receipts remain failed; the extended run does not qualify for the standard
120-second gate.

## R5: yield after the initial accepted protect batch

The production correction changes the first nonempty `protect_owned` batch:
after `begin_protect_batch` establishes custody and breaks the affected PTEs,
return `Again` instead of calling `advance_protect` inline. The Linux adapter
already turns this retained obligation into `Pending`. The stopped Process
keeps its original binding, root, request, arguments and Context; the worker
settles the current dispatch before the existing continuation performs ACK,
whole-batch validation and final settlement. A metadata-only operation with
no mapping transition continues to return Complete immediately.

There is no new pending structure, page-table API, budget, deadline policy or
batch size. The execution fence, target generations, transition tickets,
retained pins, backing authority checks, failure receipts and retirement drain
keep their existing ownership. Subsequent batches already separate begin and
settlement. Independent source reviews found no caller treating this valid
first Pending as a permanent errno or repeating first-call effects. The source
binding for `protect.rs` is
`7ee48e04922e61f219929785994a7de0bcb992a3e6befdbe891391ce91d77300`;
only that binding and its derived manifest references were refreshed.

The actual host VM harness passes 180 Rust cases and 14 Python gates. A new
17-VA/8-resident-page case checks retained pins, broken leaves, unchanged
first-turn permission metadata, original fence and receipt, rejection of a
different request or altered call, next-turn completion, preserved backing,
neighbor permissions and effect-free exact replay. It uses anonymous sparse
host mappings to reproduce the shape; it does not execute file EOF loading.
The no-transition and preaccept-refusal cases also pass. Restoring the old
inline `advance_protect` compiles and fails the first-turn Pending assertion.
Existing migration, ACK, post-TLBI Busy, authority-refusal and cleanup checks
retain their original assertions after an explicit same-key resume.

The caller suites also pass: 12 file-backing cases, four browser-geometry
cases and seven expanded-VM cases under five Python gates. Their five changed
test setups add explicit same-key continuation calls. Both existing unmap
negative controls still compile and fail at their original safety assertions.
The 74 source-binding/profile/layout checks and `cargo fmt --all -- --check`
also pass. Exact host harnesses, logs, receipts, source hashes, negative
controls and review limitations are retained in `r5-protect-phase-host.tar.xz`
and its adjacent manifests. This proves the intended continuation boundary,
not native timing. R4's raw diagnostic did not identify whether its overrun
entered through initial begin or an already-pending advance. Each resulting
phase must still satisfy the original 2 ms grant in a new native run; the
120-second standard gate, real main output and complete retirement remain
unproved at this commit.

## R5 final native evidence and parallel test follow-up

The completed exact-source dynamic run is
https://github.com/cyllor/CyxiaOS/actions/runs/48941112870, artifact
`16603735288`, source `a643fe8e5a2fe5c3a9b8bfc0c6b66719bc801758`, tree
`5b6061c09a26a5a21f1484a0dc40f6265d970c28`. Its original ZIP SHA-256 is
`5801155e2793b41fef830b84a6e9fd3c46429b0565314a20daea270d15915896`.
The standard and independent extended runs both failed; neither establishes
the fixed program's main/exit/retirement acceptance.

The standard 120-second run timed out cleanly in runtime FILE authentication:
dynamic phase 1, verified/read masks 3, no recorded loader first PC, no VM
mapping calls and no Linux syscalls. The separate extended run authenticated
and mapped all three objects, recorded the original loader entry
`0x200201b280`, and reached 468 mapping calls. Its first recorded worker
failure was CPU2 settlement during request 7, latest syscall 215 (`munmap`):

| Observation | Exact value |
| --- | ---: |
| Reserved CPU time | 2,000,000 ns |
| Charged CPU time | 2,355,737 ns |
| Dispatch setup | 7,301 ns |
| Before-settlement cumulative CPU time | 2,353,665 ns |
| VM stage / result | 2 / -11 (`Err(Again)`, not `Outcome::Pending`) |
| Guest accounting time | 281,005,790,800 ns |
| First worker observation | `settlement_failed` / `Budget` |

The original 320-byte unmap observation is all zero. It starts only after
`advance_unmap_inner` passes its initial deadline check, so this sample does
not identify a returned advance subphase. The nonparallel Linux wrapper
would translate an accepted unmap continuation's `Again` to Pending (encoded
as 2); the observed -11 keeps the preaccept refusal path under investigation.
The complete sparse/PTE preflight runs before the metadata deadline gate,
but the raw sample does not apportion its CPU time among validation, batch
preparation and admission. A simple yield after acceptance would not remove
work already spent before that gate.

The subsequent root report is state 4 / exit 125 and UART contains a valid
`PANIC_STOP` frame. The dynamic report remains phase 2. Zero stdout alone is
not proof that main never executed, and zero VM count in this failed cleanup
does not prove successful dynamic retirement. This sample does not establish
whether R5's later mprotect change meets its grant. The guest accounting time
above is not an independently measured host elapsed duration.

Independent audit checked all 3,393 source inputs against immutable Git blobs,
all 130 ZIP entries, retained kernel and streamed QEMU identities, original
512-MiB seed identity, failed-standard receipt preservation, signed inputs,
raw report decoders, and QMP/UART byte consistency. The 337 successful checks
are identity/integrity checks, not additional native test cases. Both original
protected report oracles still reject these samples. Audit receipts and the
small original captures are retained in `r5-final-native.zip` in the evidence directory.

The R5 foundation, Linux process and target SDK workflows completed
successfully. Native owner executors run `48941112904` completed nine native
cases successfully; `runtime-parallel` timed out at its existing 60-second
deadline, with no terminal fault in its job-log summary. At that point its internal timeout position had not yet been classified;
the later R8 follow-up below records the artifact-based classification.

The same owner workflow's host-contracts suite ran 325 Python tests and found
two genuine failures, both stale first-turn assumptions in
`test_parallel_vm_stop.py`. The follow-up adds one same-key continuation at
each setup: first verify uncommitted protect custody or both pending ACK bits,
then reach the existing later-batch failure or remote-ACK assertions. No
original safety assertion is removed. Both original failures reproduce RED;
the adapted tests pass nine actual Rust stop/partial-protect cases. Four
neighboring refusal gates, their three negative controls, and the original
inline-protect negative control also pass (seven Python gates in total).

## R6 preaccept observation baseline

R5's first definite failure occurs before the original unmap trace becomes
active. This revision adds a separate optional 320-byte
`V0303_LINUX_UNMAP_PREFLIGHT` snapshot at `unmap_owned` entry, before and
after full leaf validation, before and after batch admission, and at return.
The original unmap observation and the original operation body remain
unchanged after stripping only observation hooks. The snapshot records the
original owner/receipt/range, native errno, custody presence, PMU intervals
and wall-clock samples. Native `Again` is -13 in this report, separately from
the Linux wrapper's -11. Bits 8 and 9 are reserved: internal execution fence
keys are not VM receipt identifiers. No same-request ownership is inferred
from accidental numeric equality.

The record uses one-attempt atomic publication, fixed storage charged to
existing metadata, and the existing grant. It has no allocation or wait.
The fixture reads it only after QMP stop. Partial or uncertain samples
cannot produce a valid interval; the decoder and optional record do not
participate in the existing acceptance predicate. Final publication occurs
after the exit CPU sample, so the interval is not the entire worker charge.

Independent source review found and rejected an initial namespace-label
error; the corrected producer and decoder reserve those bits. RED/GREEN
records exercise unequal and accidentally equal fence/request numbers.
The final combined fixture/CI/probe/source-binding/profile/layout suite
passes 104 Python tests, including six extracted production writer cases.
The isolated writer additionally covers contention, fixed first identity,
slowest valid returned selection, uncertain clocks and stale partial
publication. The two R5 parallel test adaptations and their original
negative controls are retained in the same archive. `r6-preflight-host.zip`
contains original failure and success logs; the final combined result is
`unmap-preflight-probe/final-corrected-combined-tests.log`.

A separate startup attribution, also retained there, finds 1,069 standard
R5 media Recovery batches before service startup. The measured charged CPU
time is 4.798 seconds, while the configured one-full-reservation-per-window
path spreads these grants across roughly 107 seconds of guest accounting
time. R4/R5 emulator binaries differ, so the comparison is not a controlled
performance experiment. The proposed final Journal zero-tail batching and
leaf coverage optimization are not part of this observation-only baseline.
The existing 120-second gate, 2 ms CPU2 grant, 8 ms Recovery grant, frozen
probe output, real loader/libc and complete retirement requirements remain
unchanged. Native timing and main entry require a new exact-source run.

## R6 local first fault and R7 Journal zero-tail batching

The exact published R6 source `501425a2e1f9393c93ddbf557b9a5c6ec02d68e8`
built and started locally, but fenced in startup before reaching the Linux
process. The first recorded fault is CPU0 Recovery wall deadline, not CPU
budget: PMU delta 596,221 ns against an 8,000,000 ns reservation; wall interval
57,194,768 ns against a 50,000,000 ns deadline. The raw settlement is late
by 7,194,768 ns. The preceding FrameMeta line reports 28,445,360 ns across
five successful batches, not one over-budget turn. All five individual CPU
charges remain below 8 ms. Dynamic SDK, worker and both unmap records remain
zero. This sample supplies no munmap phase measurement and does not qualify
for an extended replay. `r6-local-first-fault.zip` retains the original
failed receipt, small raw captures, source manifest and exact first-fault
analysis. The wall/CPU difference has no established host or device cause.

R7 addresses a separate observed startup cost: the final resident
`Journal::inspect` suffix scan was still reading one block at a time. Its
private helper now uses the existing `EpochBlockIo::check_zero_blocks`
contract in groups of at most four. All four suffix starts, record/header
authentication, authored-extent checks, COMMIT checks and error propagation
remain unchanged. A successful group checks every byte before advancing.
The observed 4,089-block suffix is covered by 1,023 calls without skipping
any block or reusing a proof from before BootEpoch mutation.

The default backend keeps serial first-error behavior. The unchanged native
backend may encounter later I/O uncertainty or meter refusal within an
already submitted group; it must report that uncertainty and retain the
original token/ACK obligations rather than downgrade it to content-only
Conflict. Existing tests cover that distinction. No DMA pool, admission,
Recovery checkpoint, budget, runtime limit, or success oracle changes.

Six new tests run the actual Journal inspector and cover exact logical
ranges, empty/full log, final short groups, first/middle/last corruption,
pre-batch/partial-read errors, no fallback or writes, and original committed
image authentication. The whole recovery module passes 18 tests on both
the original host configuration and the integrated dynamic-runtime CI
feature configuration. The existing backend seam/default regressions pass
12 and seven Rust cases. Independent review found no blocker. The native
dynamic CI workflow now runs the recovery module with its existing feature
set; original gates remain. `r7-journal-zero-host.zip` retains RED/GREEN
logs, exact source hashes, patch, review limitations and integrated results.

This routing reduction does not establish a measured native speedup or fix
R6's earlier startup deadline. The forthcoming combined native experiment
will also include the separately reviewed VM leaf-coverage optimization;
its timing cannot apportion a speedup between those two changes. Standard
120-second completion and the fixed real main/retirement oracle remain open.

## R8 VM leaf validation and startup follow-up

The original sparse forward check re-walked the table hierarchy separately
for each nonzero mapping, followed by the already complete authenticated
L3-image check. R8 retains the complete-image check and the existing scalar
read for every zero descriptor. It counts nonzero sparse responsibilities
and nonzero entries in the authenticated images, and requires exact
coverage. Unique authenticated L3 ranges prevent one table from covering
a missing responsibility in another. Every physical PTE word is still
compared, including zeros and entries outside the aperture. Missing whole
subtrees, extra physical words and descriptor mismatches still refuse.

A constant-time entry check additionally binds the VM region to the table
owner's saved Space aperture. The unchanged table context authenticates that
Space aperture against the table header, owner, root and ASID. Independent
review found that the initial candidate had relied implicitly on equality
of those headers. A shifted-base counterexample reproduced wrong acceptance;
the explicit equality check now rejects it, and removing only that guard
reproduces the failure. Direct region/offset/overflow/aperture tests and a
same-base/different-geometry case also pass. Error categories on corrupted
metadata can change to Conflict; exact errno identity is not claimed. The
existing handling of zero responsibilities below entirely absent L3 tables
is unchanged. Duplicate ownership checks remain scoped to retained images.

The 468-page/two-L3 host scenario reduces facade leaf reads from 1,492 to
1,024, while retaining comparison of all 1,024 physical words and 936
sparse-state visits. This is a deterministic method-count result, not a
native timing measurement. No cached authority, changed quota or changed
success predicate is introduced. Both actual native source hashes and only
their derived Chromium evidence references were refreshed; candidate values
and prior history remain intact.

The integrated VM, real Tables, parallel stop/refusal, expanded VM, optional
probe and binding/profile/layout suites pass 128 Python gates. Three further
actual backing/consumer/browser-geometry gates pass. Existing negative
controls retain their intended failures. The separate focused review covers
geometry and complete-image controls; two independent source reviews found
no remaining blocker. `r8-leaf-coverage-host.tar.xz` preserves initial
candidates, discovered counterexample, corrected frozen source/harness
identities, negative controls, final integrated logs and limitations.

The previously unclassified R5 runtime-parallel artifact is now audited in
`r5-parallel-timeout-audit.tar.xz`. All 1,159 live and final stopped process
reports are zero; startup is in the first cold-reopen tail read at block
3,948 when the unchanged 60-second limit expires. No parallel entry or
terminal fault is recorded. That first scan already uses four-block reads
and occurs before R7's final Journal inspection, so R7 alone is not shown
to restore that gate. Its 2,479 identity/consistency checks are not runtime
tests. R6's subsequent host-contracts and runtime-parallel CI jobs pass;
the different runs do not provide a controlled performance comparison.

## R6 CI main-output witness and R9 owner CI dependencies

The completed R6 dynamic run `48945164585` uses published source
`501425a2e1f9393c93ddbf557b9a5c6ec02d68e8`. The standard run remains a
clean 120-second timeout, now in phase 2 with real loader first PC
`0x200201b280`, 2,592 read calls and 166 map calls. It has no stdout at
capture. The permitted independent 360-second diagnostic reaches the fixed
program's expected stdout, exactly 14 bytes `cyxiaos-sdk:7\n`
(hex `63797869616f732d73646b3a370a`), then fails during an exit-group turn.
The signed real SDK/runtime input check, fixed-program identity, raw
reports, ELF capture locations, QMP and unchanged rejection oracles were
checked against immutable R6 tools. The 377 integrity/identity checks are
not runtime test cases. The kernel SHA-256 is
`f2d59fe42cee7619fa278d717ec9fe6f9200c93f5cd1211bffd22580084df40e`;
QEMU SHA-256 is
`205dce03ce751b541b3b12f33ff4d5f190cd7eaf644052ea72f7fd3ae7ba710f`.

Request 7's first preaccept sample spends 1,359,361 ns in leaf validation
and 39,908 ns in batch admission; its exit CPU interval is 1,471,703 ns.
It enters with only 1,207,684 ns wall slack and reaches admission after
the deadline, returning native Again (-13) without pending custody. The
existing unmap observation later records completed turn 2, 229,805 ns,
with no remaining pages. This unmap is no longer the terminal boundary.

The latest settlement is stage `0x100` (native runtime), value 94
(`exit_group`, a syscall number), with 2,391,796 ns charged against the
unchanged 2,000,000 ns grant. Setup is 36,389 ns; before-settlement
cumulative CPU is 2,390,447 ns. Those figures cover the whole turn,
including setup, EL0 and syscall cleanup; they are not a dedicated
retirement-phase clock. Exit reaches `dynamic_exit_step` and then
`try_retire_step`, whose initial bounded row performs `validate_leaves`.
R8 directly reduces work on that reachable path, but there is no measured
proof that it supplies enough timing margin.

The protected report is state 4 with forced exit 125. The dynamic report
remains phase 3 with last-published counts of three FDs, six leases and
three reservations. These counters may be stale: FD clearing precedes
the VM step, while the counters republish later. They do not certify
zero-custody retirement. Its requested zero exit is not the observed
clean outcome. Terminal-stop
capture is in progress, without a complete PANIC_STOP UART frame. Both
standard acceptance and complete runtime retirement remain FAIL. The
main-output witness is therefore a precise intermediate milestone, not
permission to accept this run or claim Chromium execution. Original
receipts and small raw captures are in `r6-ci-main-output-audit.tar.xz`.

R6's separate JIT owner job `150539136901` fails earlier in CI setup:
Microsoft's optional Ubuntu package source returns HTTP 403 at apt-get
update. QEMU build and guest execution never start; the prior 181 host
tests pass. R9 replaces only that step's APT source/options with the same
Ubuntu archive/security signed-source setup already used by the dynamic
SDK workflow. The eight packages, keyring enforcement, pinned QEMU
revision/patches, tests and gates are unchanged. Existing owner CI tests
pass 88 cases; YAML parsing, shell syntax and structured workflow comparison
pass. `r9-owner-ci-dependencies.tar.xz` retains the original failed log and
exact verification. This fixes a dependency-fetch cause; it is not native
JIT acceptance evidence.
