# V0.30.3 scheduler indexes and per-CPU reservations

The native D01 scheduler used a high-water mark for the thread table and
another for CPUs that had ever executed a dispatch. After a full table drained
to slot 63, a dispatch still walked 64 slots twice. A single service grant on
CPU 63 likewise extended future broker searches even after settlement.

This change keeps the existing scheduler and owner gate. Each CPU holds one
optional reservation, either a business dispatch (including broker service)
or a control credit. This makes their existing mutual exclusion explicit.
The measured 64-bit host size of `Scheduler` falls from 41,680 to 37,608 bytes
including the new indexes. The public grants, physical spending, policy
selection, CPU eligibility checks and window limits stay unchanged.

## State and cost

All writes happen under the existing exclusive scheduler borrow. Thread
records and physical CPU credits remain authoritative. A global priority
queue would need reordering at minimum exhaustion, fairness crossings and
weight expiry. Ascending set-bit iteration keeps the existing comparison
and tie order without maintaining a second ordering policy.

| Index | State transitions |
| --- | --- |
| `occupied` | Insert after successful admission. Use the lowest free bit and reject a full table before shifting. Clear only on removal. |
| `Cpu::home_slots` | Partition occupied slots by home CPU. Move the bit after relocation checks. Blocking, exit and service on a broker retain home membership until removal or relocation. |
| `dispatch_cpus` | Index outstanding business credits by executing CPU. Resize keeps the bit. Exact cancellation and settlement clear it, including a charged overrun. A narrower layout cannot hide a broker. |
| `carry_slots` | Mark a late receipt before any budget failure. Apply or expire the tag on window roll. Removal clears the thread bit and retains physical charges. A broker can owe a home thread carry even when the home CPU has no physical carry. |

Let H count home slots, P the pending carries among them, A active business
credits and T occupied slots. Same-window carry processing visits P threads,
ordinary selection visits at most H, and a new window visits at most A + H.
Group resets retain their fixed 16-entry bound. Global key lookup visits at
most T. Exact settlement, cancellation and resize locate the thread in O(1)
by private slot after validating the grant, thread incarnation and home CPU.
Resize still inspects peer promises and late settlement can still roll windows.
The current build bounds T and A at 64. Expanding the thread table beyond
one word requires revisiting the compile-time bound and iterator.

## Host measurements

Base `90981489e99b849447cd7c916066ccfb93aa9350`. Apple M3, macOS 26.5.2,
Rust 1.95.0, aarch64-apple-darwin, release profile. Each turn selects and
settles one grant with a synthetic one-nanosecond charge. There is no timed
setup, lock contention or guest execution. CPU frequency and affinity were
uncontrolled. Values are the median across ten process medians, in ns/turn.

| Workload | Base | Indexed | Reduction |
| --- | ---: | ---: | ---: |
| Single, only slot 0 | 19.36 | 18.36 | 5.2% |
| Sparse, only slot 63 | 72.98 | 18.95 | 74.0% |
| Distributed, one thread per CPU, dispatch CPU 0 | 69.21 | 18.32 | 73.5% |
| Dense, 64 threads on CPU 0 | 273.88 | 214.74 | 21.6% |
| Rollover, sparse with a fresh window per turn | 72.98 | 19.01 | 74.0% |
| Service, slot 63 at home on CPU 0, broker CPU 63 | 149.84 | 18.67 | 87.5% |

To repeat, copy [the same example](../../crates/prototype/examples/scheduler_bench.rs)
into a clean base checkout. In both trees run
`cargo build --locked --offline --release -p cyxia-prototype --example scheduler_bench`.
Run each binary once to warm up. Run ten pairs alternating which binary runs
first, starting with the base. Each process warms up each case for 1,000 turns
and measures 15 batches of 20,000. Divide each row's median batch time by
20,000 before taking the median for its build and workload.
[Raw batch durations](evidence/v0303-scheduler-20261212/scheduler-batches.csv)
are in nanoseconds. These measurements do not establish guest latency or a
worst-case execution time.

## Validation and boundaries

The internal tests reconstruct the indexes from the tables after admissions,
holes, claims, rejected moves, migration, late charges and retirement. The
same-window helper case injects a carry directly. Public API tests exercise
slot reuse, control handoff, stale receipts and two brokers across a window.
The active publication harness uses the current plan view, replay time input
and production hold function, retaining its rejection checks.

The integration base advanced to `6c6cb3f584e2ef6621cfb71a1e664b7c8a502afc`.
Its prototype and contracts crates match the host measurement base byte for
byte. The native image was rebuilt on this integration base. Two four-vCPU
Cortex-A53 QEMU 10.2.2 boots sharing a scratch disk passed
`tools/verify_v0199_epoch_disk.py --d01-paired-receipts` with the
`v0199-d01-scheduler-selftest` kernel. Each boot verified 48 CPU1 dispatches
and both policy receipts. The paired receipts compare policies within a boot.
The host table above is the separate before/after implementation comparison.
This fixture provides no production startup, browser or physical timing claim.

| Measured input or output | SHA-256 |
| --- | --- |
| Scheduler source | `e6c6263590583fb24925614142b3fd3612a4595fc7c3249a16c9fb9b07c27cd2` |
| Kernel ELF | `39bc83cbc916c18da597dab5043345b05966ab8c6642829078bb854ffc8618fc` |
| Local QEMU with per-vCPU PMU patch | `e5be7d6a2383d7ba75553e22579f1717675ed37f82be259ac8a42235bf0877b7` |
| First D01 record | `27fe42a4e7eca854533bd327f98fd4494731a137be74050c576d07d0ec8d741f` |
| Second D01 record | `3cf059da5da3ab7a227c601c6c1bba1e699b78c65574d35e14ee20599bd362d0` |

The design reference is the V0.30.3 r2 package at the base commit,
SAD-00 §4 and F02 on CPU scheduling and budget continuity (SHA-256
`01796b1d80b0285c33aae745f438357d25a1d292a326285b95d14f6b56ba9027`
for F02). The Chromium source bindings track the changed scheduler bytes.
Profile values and qualification states are unchanged. Reverting the code
and its bindings together restores the previous in-memory representation on
rebuild. There is no on-disk migration.
