# V0.30.3 native VM capacity and bounded continuation candidate

Status: experimental implementation, 2026-12-10. This change removes the
eight-page aggregate sparse-state limit from an opt-in native build. It does
not establish ordinary Chromium execution, sufficient browser memory, a
production BrowserProfile, or a hardware timing qualification.

## Capacity is separate from one operation's batch

`v0303-browser-capacity-trial` selects
`DeploymentProfile::browser_capacity_trial_v2()`. The existing default profile
is retained. A selected build ceiling does not increase a signed grant.

| Dimension | Existing bounded profile | Expanded candidate |
|---|---:|---:|
| Sparse page-state slots | 8 | 2,048 |
| Bytes represented by sparse data slots | 32 KiB | 8 MiB |
| Separate owned-page slots | 8 | 8 |
| Maximum profile commitment, including owned pages | 16 pages | 2,056 pages |
| One data/BBM batch | 8 pages | 8 pages |
| One table-frame reclamation batch | At most 8 | At most 8 |
| Region descriptors | 16 | 64 |
| Receipt slots | 64 | 128 |
| Receipt slots unavailable to ordinary admission | 16 | 32 |
| Dynamic table-node storage | 16 | 118 |
| Group table-page ceiling, including both fixed roots | 128 | 128 |
| VM metadata sub-limit | 64 KiB | 448 KiB |
| Aggregate frozen KernelMetadata ceiling | 512 KiB | 512 KiB |

The original `MAX_PAGES` remains eight. `SPARSE_PAGE_SLOTS` describes aggregate
state storage. The 256 GiB anonymous reservation geometry is virtual space;
it is neither a physical-memory allocation nor a commitment of that size.
The profile represents 8 MiB of sparse pages, not 8 MiB of metadata.

Admission intersects the profile with the authenticated `vm_pages` and
`owned_pages` grants, the observed canonical physical pool, live commitments,
and the single `TableBudget`. A catalog granting eight VM pages still grants
eight pages when linked with the expanded feature. Data, table, shared-backing
and fork-copy obligations continue to consume their original owners' ledgers.
No second FrameMeta allocator or hidden refund account was introduced.

Five fixed table pages belong to each of the owner and child roots. Their ten
pages leave at most 118 dynamic pages in the unchanged 128-page group budget.
The number of reachable sparse mappings also depends on their VA distribution:
widely separated pages can exhaust table capacity before the data-slot ceiling.

## Storage and initialization

The sparse array is kept in registered static arena storage and the VM owns a
unique mutable reference to it. It is claimed once, including across a failed
bootstrap attempt. Neither `prepare()` nor a continuation constructs or copies
a 2,048-element array on an EL1 stack.

The arena contains `MaybeUninit<PageStates>`. The kernel initializes one actual
Rust `None` row at a time before creating a reference to the complete object.
This is necessary because `Option` tags for this representation are not
guaranteed to be zero; direct `SparsePages::new()` in `.bss.sec_n` failed the
real AArch64 build. `SparsePages` supplies a transparent array layout and an
opaque public row type. Unsafe initialization remains in the architecture
layer; `security` retains its `forbid(unsafe_code)` boundary.

All preallocated slots, including unused rows and the optional fork snapshot,
are included in `vm::METADATA_BYTES`. The boot includes this charge in the
aggregate KernelMetadata row. The per-VM 448 KiB check is a sub-limit and is
insufficient by itself to prove the 512 KiB aggregate is within budget.

An initial 4,096-slot proposal was rejected after measuring the representation:
its sparse array alone occupied 491,520 bytes. The 2,048-slot array occupies
245,760 bytes. Enlarging a constant to 4,096 while retaining the current record
layout would violate the frozen aggregate budget once the VM and runtime are
included.

## Continuation behavior

Unmap, permission changes and final VM retirement select at most eight data
rows per architectural batch. Pending records retain the original request,
range, frame pins, transition keys and cleanup progress. Each additional batch
uses a new internal fence generation through `ExecutionSet::next_phase` while
root entry remains closed. An earlier CPU ACK cannot settle a later batch.

Linux unmap preserves its existing one-data-page-per-dispatch cleanup boundary.
The final free VA extent and completed syscall receipt are not published until
all data and table obligations settle. Table pruning returns Busy after at
most eight actual table-frame releases; unmap and retirement retain their
continuations and retry without repeating completed reference releases.

Permission batches are selected in VA order even if sparse rows were inserted
out of order. If revalidation refuses a later batch, already completed prefix
permissions remain truthful, that batch stays inaccessible, and the untouched
suffix keeps its original permissions. The original request records one
definite refusal; it does not report a full-range success.

Under `v0303-group-parallel-trial`, `linux_vm()` first retains the exact
`(request_id, Call)` and collects real stop receipts from the execution set.
Metadata and PTE mutation begin only after those receipts settle. Stop evidence
and TLB evidence remain separate. Busy, a failed notification, a missing CPU,
or a stale CPU generation keeps the original request in custody. Completion
or a definite refusal releases that request's completed stop. Existing JIT or
fault stops cannot be taken over by a new VM operation. The ordinary Linux and
native endpoint context containers remain the owners of the saved context.

## Native object metadata selection

`cyxia-posix/native-owner-metadata-v1` is a separate metadata profile selected
by the expanded browser-capacity feature. Its limits are 16 FDs per process,
32 open descriptions, eight global epoll instances (two per owner) and two
inotify instances. The 32-description storage bound matches the native
runtime's existing maximum boot grant; actual grants may be lower. Default,
full-OS and COSMIC selections retain
their previous profiles. Selecting `native-owner-trial` alone retains its
previous metadata profile too.

This reduction addresses real unused preallocation: the previous native build's
`OpenDescriptions` object occupied 113,664 bytes despite the native runtime's
32-description boot quota. The corrected representation occupies 34,112 bytes,
saving 79,552 bytes in the linked target. The initial 64-OFD/two-epoll selection
failed five cross-owner epoll graph tests. Reducing unused OFD storage funded
the eight global epolls without changing the per-owner quota or memory ceiling.
Both complete POSIX library suites now pass: 348 tests with the selected profile
and 346 with the unchanged native-owner profile. The native runtime does not presently
expose the general epoll and inotify syscall backend. Reducing the selected
physical arrays preserves the unchanged aggregate memory ceiling; lowering a
quota without lowering those arrays would save no metadata.

## Historical initial linked metadata charge

The combined release build enables browser capacity, parallel Group custody,
JIT tombstones and independent-root fork. Its parent has 2,048 sparse slots;
the child snapshot has 256 sparse slots. The child's 1 MiB sparse-copy bound
does not increase the shared commitment limit or grant another 1 MiB of RAM.
The fixed image and stack backing remain separately bounded by their existing
native layout.

The following values were read from the linked AArch64 ELF, including
`V0303_VM_CAPACITY_REPORT` and `V0303_KERNEL_METADATA_REPORT`. The latter uses
the same `kernel_metadata_charge()` constant function as startup admission.

| Actual storage / charge | Bytes |
|---|---:|
| VM object | 76,160 |
| Parent sparse page-state array | 245,760 |
| Linux continuation and unmap observation | 1,408 |
| Child snapshot and its fixed custody | 73,673 |
| Total VM metadata | 397,001 |
| Native runtime State | 69,488 |
| Native OpenDescriptions | 34,720 |
| Native runtime diagnostic storage | 264 |
| Other charged owner, mailbox, native endpoint, JIT, IRQ, denial and decision metadata | 21,682 |
| Aggregate KernelMetadata charge | **523,155** |
| Unchanged frozen ceiling | **524,288** |
| Remaining aggregate headroom | **1,133** |

ELF SHA-256:
`d3dac059f3add843ab846622cb721308e686b1fdfb891b9849339d490fe6aff7`.
This was a release build for `aarch64-unknown-none-softfloat` using Rust 1.95.0,
the signed native fixture catalog and the four features named above. The values
identify that exact configuration; later field or feature changes require a
new measurement. The remaining 1,133 bytes provide little expansion room.

The intermediate 512-slot child snapshot did not fit: its extra 30,720 bytes
would make this aggregate 553,875 bytes. Reducing child storage to 256 slots
keeps the parent envelope while respecting the existing contract. Ordinary
POSIX pipe storage remains charged as before; no payload was moved into the
frozen control IPC/completion row to obtain spare budget.

## Verification and its limits

Source-executed checks use the actual VM methods and explicit hardware seams:

| Check | Result and scope |
|---|---|
| Existing VM suite | 162 Rust tests passed; seven intentional regressions were detected by their negative controls |
| Expanded VM suite | Seven tests passed: all 2,048 metadata slots initialize and respect the slot bound; 24 resident pages cross three data batches; large unmap, mprotect and retirement; fresh exact ACKs; truthful later-batch refusal |
| Parallel VM stop suite | Seven tests passed: real-request retention, peer-return and generation checks, Busy, stop/TLB separation, cancellation before PTE effects and retained-request retirement |
| Existing actual table owner suite | 69 tests passed using the canonical Ledger with hardware access seams |
| Expanded actual table owner | 118 dynamic frames charged to the real group budget; the next path refused without effects; all reclaimed in batches of at most eight |
| Actual frozen storage and owner suite | Five host-driver tests passed, including actual VM/table/backing layout charges, the unchanged 512 KiB aggregate ceiling and rejection of an intentionally enlarged 8 KiB BBM layout |
| Native object metadata | Both new storage/capacity tests passed; the `native_` unit-test selection passed four tests in total |
| POSIX native process lifecycle | Six integration tests passed under the new metadata profile and six under unchanged `native-owner-trial`, including in-flight OFD retention, close/reuse, fork whitelist and exec cleanup |
| AArch64 release | Expanded VM + parallel Group + JIT-tombstone + native-fork combination compiled and linked; actual aggregate charge was 523,155 bytes |

The original expanded behavioral tests failed on the ninth sparse page.
After separating capacity, the tests exposed array-bound failures in unmap,
mprotect and retirement; bounded continuations removed these failures. The
table cleanup negative case reclaimed all 118 frames in one call before the
batch limit was added. The parallel stop negative cases accepted no retained
stop or incorrectly reused an existing stop before the dispatch wrapper was
added. These are behavioral negative results, not source-pattern checks.

`V0303_VM_CAPACITY_REPORT` is a linked, read-only observation of the exact
build's profile revision, batch/slot capacities and type sizes. It grants no
resources and is not a timing or guest verdict. A successful target build also
does not prove that the signed startup completed, that a workload entered EL0,
or that Chromium ran. Actual Group, fork and JIT guest results must be reported
separately by their native acceptance runs.

## Actions correction: allocation and startup stack

The first published source `062611dd383a933006eb44dd4257f306aba9d2dc` reached
real QEMU in Actions. Its expanded fork and JIT-retirement cases stopped during
startup. The exact JIT artifact's linked call frames were 59,984 bytes for
`signed_resident::run`, 2,896 for `prepare_business`, and 233,888 for
`task_services::prepare`: already 296,768 bytes before calling `Vm::prepare`,
against the unchanged 262,144-byte CPU0 startup stack. The large by-value
Group/VM temporaries therefore exceeded the stack; a larger timeout cannot
correct that bound.

Expanded initialization now projects the existing, charged `GROUP.vm`
uninitialized field and fills Vm fields and Option array elements in place.
No reference to an incompletely initialized Group is created. The final
release publication follows initialization of every Group field; import or
runtime preparation failure retires the already initialized VM before return.
The default profile retains its value-returning wrapper.

The new combined linked snapshot measured `task_services::prepare` at 5,664
bytes. The selected direct path including `Vm::prepare_in_place` totals
132,928 bytes. This is a measurement of those call frames, not a complete
interrupt/callback stack or WCET proof. The same ELF reports 522,547 bytes of
KernelMetadata and 1,741 bytes remaining under the original 524,288-byte limit.
See the [source-identified failure and correction records](evidence/v0303-group-capacity-20261210/actions-062611dd/index.json).

## Remaining structural limits

The representation remains deliberately finite. The runtime still has a
bounded process/context catalog; each region's extent and permission maps,
receipts, backings and table nodes have separate limits. Fork-copy storage is
also independently bounded and consumes the same aggregate commitment budget.
This work supplies no general COW or full dynamic runtime closure.

The eight-page bound limits physical and architectural effects. It does not
establish an eight-item CPU-time bound for every admission step. Sparse lookup,
usage accounting, region searches and full table validation still scan fixed
arrays. No whole-capacity worst-case execution-time acceptance has passed for
this candidate. Completing that part requires indexed or sharded metadata,
retained scan cursors for whole-owner validation, and measured dispatch budgets;
increasing existing budget gates is not a substitute.

The 8 MiB envelope is not a measured Chromium working set. Further growth needs
a reviewed metadata representation and resource allocation policy, larger
actual signed grants and physical supply, process/context scaling, and target
evidence for the intended browser workload. It cannot be established by a
small source fixture, host tests or a successful link.

## 2026-12-22 T13 addendum: sparse_pages representation widened to u32

`DeploymentProfile::sparse_pages` and `ImplementationLimits::sparse_pages` are
now `u32` (the Python mirror in `tools/chromium_va_layout.py` matches). This is
a representation prerequisite for the V4 capacity revision: the measured
`content_shell` V4 entry span is 86,987 pages and the startup span sum 93,803,
both above `u16::MAX` (65,535). The widening changes no selected profile: the
compiled browser-image profile still declares 3,584 slots, `PageStates` is
still 157,696 B, the V4 manifest budget is still 3,584 pages and the aggregate
kernel metadata report is still 576,613 / 589,824 B. Raising the actual slot
count remains blocked on the metadata budget decision documented in
[v0303-browser-v4-capacity-revision.md](v0303-browser-v4-capacity-revision.md).
