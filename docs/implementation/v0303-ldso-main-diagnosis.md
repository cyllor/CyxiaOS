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
