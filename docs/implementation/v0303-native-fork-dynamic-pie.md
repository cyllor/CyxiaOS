# Native dynamic PIE and independent anonymous fork candidate

## Scope and qualification

This change advances two native dependencies of a Chromium runtime: loading a
bounded self-contained PIE from its actual dynamic program header, and copying
inherited anonymous VM state into an independently owned child root. It does
not qualify a normal Chromium build, a general ELF dynamic linker, a larger
process pool, or copy-on-write fork.

Both paths retain the existing signed catalog, protected process/session
registration, D01/D02 admission, real OFD objects, canonical FrameMeta ledger,
and actual CPU stop/TLB completion. An ELF field, Linux PID, role string, user
request number, or successful host test cannot replace any of those checks.

The runtime still has one child slot shared by a process or thread. Existing
thread-lifetime reuse does not create another simultaneously live process.

## Signed execution model 3: dynamic relative PIE

`DYNAMIC_RELATIVE` is execution model 3 in the signed native-owner manifest.
Model 1 retains its original static closure and model 2 retains the bounded
static-TLS/section-RELA closure. Rewriting an execution-model field without
re-signing the manifest is rejected.

The native path is `PieImage::parse_verified_native_owner`, used by catalog
qualification, boot staging, and restoration for the existing same-image exec
operation. Model 3 reads `PT_DYNAMIC`, `DT_RELA`, `DT_RELASZ`, and `DT_RELAENT`
from verified program-header/file translations. It therefore works when ELF
section headers have been stripped. It does not treat section names as a
runtime source of authority.

The parser admits one bounded dynamic table, no more than 64 entries, with an
unambiguous null terminator. It checks duplicate tags, table extent/alignment,
checked VA-to-file translation, RELA count/entry size, and supported flags.
Optional symbol/string/hash metadata is validated as inert bounded metadata;
it is not an external symbol resolver. Only `R_AARCH64_RELATIVE` with the
existing native relocation restrictions is applied. A relocation cannot turn
an executable page into a writable destination or escape the staged image.
The existing bounded static-TLS initialization is reused for model 3.

The following still fail closed:

- `PT_INTERP`, `DT_NEEDED`, external symbol resolution, PLT/lazy binding;
- constructors/destructors and initialization/finalization arrays;
- unsupported dynamic flags, implicit/packed relocations, ambiguous tables;
- executable relocation destinations, unmapped targets, arithmetic overflow.

`tools/native_owner_dynamic_image.py` checks the same input closure before
signing a public test catalog. `provider-dynamic` builds a real C++ provider
with program-header dynamic metadata and strong provider symbols. This tests
the new native input path; it is not a libc/loader/V8 dependency bundle.

## Native anonymous fork

The candidate is selected by `v0303-native-fork-vm-trial`, which includes the
bounded VM-capacity and short Group custody candidates. It uses an independent
child root/ASID and a bootstrap-issued child `OwnerBinding`. The child receives
a separate canonical FrameMeta owner from the bounded kernel registry. This
identifier conveys provenance and supplies no extra physical allowance.

The new `task_vm/fork.rs` is consumed by the actual `native_runtime::runtime_launch`
path. The signed Zygote-to-Renderer edge, exact request digest, argument bounds,
and descriptor whitelist are checked by the existing native endpoint. Real
open-file-description references remain shared with their original identities
and status flags. The parent control endpoint and unlisted descriptors remain
outside the child table as prescribed by the existing launch contract.

### Snapshot protocol

1. Preflight the complete child commitment against the parent's existing
   `VmBudget`. The child's virtual pages and copied/reserved data pages are
   additional charges, including while construction is incomplete.
2. Retain a real stop of every parent CPU incarnation before copying either
   fixed writable image/stack pages or dynamic VM contents. A pending stop
   keeps the original syscall/request in native custody.
3. Preserve the same virtual addresses, reservation holes, and protection
   intervals. Copy populated private pages into new FrameMeta frames, through
   pinned checked copy windows. At most two dynamic pages are copied per
   returned owner turn. No child is runnable during partial construction.
4. Copy reserved anonymous commitments and preserve untouched anonymous
   reservations. A child first-touch fault allocates its own zero page under
   the same aggregate budget and installs the inherited protection.
5. Finish all memory work before releasing the parent stop. The existing
   sandbox, D02 admission, child reply installation, and release ordering then
   govern the first real child entry.

The retained request now yields after constructing its private descriptors and
Context, and again when `fork_start` first establishes `Copying`. The next turn
recognizes that exact request and does not repeat construction or the completed
stop. Fixed image/stack copying inspects at most two pages per turn, including
read-only or unmapped slots. Registration errors retain the same cursor instead
of being classified as skippable pages. The restricted same-image exec uses the
same scan bound and registration-error separation. These are custody and work
bounds; actual D01 timing remains subject to a fresh exact-source native run.

Populated private writable pages are eagerly copied. The implementation does
not install a read-only parent/child shared-frame COW arrangement and does not
claim write-fault COW, deferred COW commitment, or shared physical accounting.

File-backed mappings, shared-memory mappings, and executable/JIT VM state are
rejected by this initial snapshot contract. They require inherited mapping
leases/object identities and, for executable state, the corresponding live
reference protocol. An OFD surviving fork does not by itself implement those
VM semantics. The child can read/write inherited anonymous ranges; this
candidate does not grant it a separate general mmap/mprotect authority.

### One resource account

Parent and child share the existing non-copyable `TableBudget<2>`. The two
permanent fixed roots stay charged to their original subjects. The new
`transfer_available` operation moves only unused delegated table allowance
between those subjects; it cannot remove an outstanding fixed/dynamic charge
or increase the group aggregate. Child table allocation still uses the actual
canonical FrameMeta ledger and retains the logical charge until reclamation.

The aggregate sparse page capacity is distinct from the eight-page BBM work
batch. This candidate retains 2,048 parent sparse-page slots and admits at
most 256 populated/reserved child-page entries. The child snapshot is
preallocated in protected storage. Its whole metadata footprint is charged
even before a fork begins. The child does not receive another copy of the
signed VM-page grant. A full-size parent virtual reservation can consequently
leave no virtual commitment for a copied child; that refusal is intentional.

Large sparse arrays are initialized at their final arena addresses. The code
does not assume Rust `Option::None` has an all-zero representation and does
not construct the aggregate snapshot on an EL1 stack.

The selected `native-owner-metadata-v1` POSIX profile retains 16 descriptor
slots per table and uses 32 shared OFD records, eight global epoll objects
(two per owner), and two
inotify objects. Other POSIX profiles retain their existing limits. Ordinary
POSIX pipe buffers remain charged to kernel metadata; they are not moved into
the frozen control/recovery IPC row. The initial implementation's historical
AArch64 layout reports, before the OFD/epoll correction, gave:

| Selected candidate | VM metadata | Global kernel metadata | Remaining global allowance |
| --- | ---: | ---: | ---: |
| Fork VM (including parallel/capacity prerequisites) | 393,209 B | 519,363 B | 4,925 B |
| Combined fork VM and JIT page retirement | 397,001 B | 523,155 B | 1,133 B |

Both include the entire 73,673-byte child snapshot and use the unchanged
524,288-byte global limit. The narrow remaining margin is a measured admission
bound, not an unqualified capacity target for Chromium.

The first Actions run exposed five epoll graph failures and a startup stack
overflow caused by by-value Group/VM construction. The OFD/epoll correction
reduces actual OpenDescriptions storage by 608 bytes, and expanded startup
now initializes the existing Group/VM storage in place. A new combined
AArch64 linked snapshot measures 522,547 / 524,288 bytes (1,741 bytes remaining).
The earlier table remains attached to its original configurations; it is not
rewritten as a new fork-only measurement. Raw failures and separate local
correction checks are retained in the
[Actions triage index](evidence/v0303-group-capacity-20261210/actions-062611dd/index.json).

### Custody, execution, and retirement

`owner_context::with_registration` temporarily selects a native-issued child
registration during a short Group operation. It restores the original owner
on error and forbids a second cross-owner nesting level. Selecting the same
owner again adds no new activation. No Group mutable borrow or registration
switch scope encloses EL0 execution.

Actual child entry has its own activation, tracked entry mailboxes, execution
CPU incarnation, and stop-return capture. The registered independent child is
dispatched on CPU3 while the parent uses CPU2. It cannot use the legacy untracked
entry fallback merely because its fixed table seal was created on CPU2.

Retirement closes entry, freezes the exact child execution set, breaks child
PTEs in bounded batches, and waits for target-written child-ASID invalidation
receipts. Only then are mapping/pin references released and private frames
reclaimed. Dynamic table reclamation precedes returning delegated allowance.
The fixed child root is cleared only after these obligations have ended,
including abort and shutdown paths. Missing ACKs or retained canonical
references retain the original custody; they do not produce a successful
reclamation receipt.

Ordinary independent-child exit and child fault, invalid-signal-frame,
invalid-signal-return, or authentication failure retain an `exit_pending`
continuation. Each charged D01 turn performs one retirement step; the worker
receives an exit only after those child obligations finish. Under the capacity
candidate, an ordinary parent exit with no live child similarly drains the VM
before the protected Linux exit is published. The continuation after the last
shared thread exits uses this same parent exit path. The Linux exit counter is
not incremented for intermediate retirement turns.

Parent shutdown with a live controlled child now retains the original parent
exit context and code. The parent records termination intent and makes the
child's existing exit continuation runnable; it does not edit a context that
may still be executing on another CPU. The child converts its own actually
returned or suspended context to exit and completes its retirement in charged
turns. A child exit return alone is insufficient: the parent waits for the
native terminal receipt after root disconnection, scheduler removal, and D02
completion. Only then may it drain the parent VM and publish Linux exit once.

Parent syscall 93 with a live shared thread retains its existing thread-only
exit behavior. Parent syscall 94, and syscall 93 with an independent controlled
child, preserve this finite executor's existing paired lifetime while moving
the cleanup before settlement. This is not general process reparenting or
Linux orphan-process semantics.

The existing forced epoch shutdown and recovery finalizers still include
synchronous drain loops. Their complete work/credit bound remains outside
this candidate's normal exit proof. This change does not claim a WCET proof
for every retirement or recovery path.

## Verification and current limits

Host tests exercise the real dynamic parser and static-TLS/relocation code,
manifest signature binding, allowance transfer without double delegation, and
actual registration-scope restoration/refusal. The dynamic parser includes
an arithmetic-overflow regression for a table near `u64::MAX`. The parser suite
passes 30 tests, signed native-owner manifest tests pass seven, and the table
budget suite passes all 12 tests. Source-executed runtime continuation tests
link actual POSIX signal/lease objects and verify both child failure exits and
parent exits across retained retirement steps. Their VM completion adapter is
an explicit host seam; these tests do not execute the native fork page-table
backend or establish target CPU/TLB effects.

The paired-exit regression first observed an immediate parent `Exited` with a
live child. After the fix, actual production continuation methods retain the
original parent request/code and report no Linux exit while child batches or
the native terminal receipt remain outstanding. Cases cover child preparation
and actual-return dispatch, parent 94 with a process or thread, parent 93 with
an independent process, and the negative control where parent 93 leaves a
shared thread alive. The real POSIX-backed harness passes five default cases
and nine cases with the fork/capacity candidates selected.

`provider-dynamic` has been compiled with the existing pinned AArch64 C++ SDK.
Its actual ELF contains 17 relative relocations and a bounded TLS image. This
is compilation/input evidence until a matching signed native guest passes.

`runtime-fork-vm` is a separate native fixture and oracle. It checks a real
Zygote-to-Renderer launch, preserved OFD status/descriptor filtering, copied
anonymous contents, a child's private first-touch zero page, preserved
read-only data, and parent/child write isolation. Its contract contains three
inherited virtual pages, two initially populated pages, and independent
parent/child first touches. It cannot reuse a static-fork success receipt.
The fork oracle additionally requires the actual entered and returned CPU masks
to equal `0xC` and all context custody to be returned after retirement. It does
not require an overlap measurement for this fork workload; the separate
`runtime-parallel` case has that stronger oracle. The runner, parallel, and JIT
tombstone oracle suite passes 51 host tests, including rejection of missing or
truncated fork execution reports. Together with the dynamic/static image and
signed runtime-input tests, the selected Python suites pass 69 tests.

The combined AArch64 kernel has compiled and linked. The first signed fork
guest reached the real startup path but was conservatively fenced before
Linux publication with `Exhausted`; no runtime execution success is asserted
from that attempt. The later combined layout now fits the frozen 512 KiB
aggregate kernel-metadata budget as measured above. Native execution still
requires a passing signed guest tied to the final source and input hashes;
compilation, layout admission, host seams, and a failed startup attempt cannot
replace that evidence. All retry/build/guest results must retain their exact
source and signed-input identities.

Remaining Chromium work includes a general dynamically linked runtime closure,
multiple simultaneously live process/address-space slots, shared/file fork
semantics, actual COW commitments/faults, complete child VM mutation authority,
and a V8 reference-termination protocol for live executable objects. Neither
model 3 nor eager anonymous fork alone resolves those requirements.
