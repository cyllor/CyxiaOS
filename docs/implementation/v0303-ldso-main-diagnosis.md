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
