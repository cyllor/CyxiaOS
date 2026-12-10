# Frozen VM pool implementation checkpoint

Status: **unfinished, not buildable, not execution evidence**. Source edits were
stopped on the user's request to save state and continue in a new conversation.
No implementation, test, Cargo, seed, commit or publication followed that stop.
Only read-only inspection and these checkpoint artifacts followed it.

Worktree: `/workspace/scratch/a1c55827eee0/CyxiaOS-arena`.
Base commit: `2b39c6583ceab8e964fc971fc4b8b45f56bb2ccb`.
The main `CyxiaOS` checkout was not edited by this VM-pool implementation.
Other agents have independent WIP in the same arena worktree; this patch only
captures ci_binding_fix's 13 files, including its two untracked files.

## Saved artifacts

- `arena-vm-pool-wip.patch`: exact current 13-file diff against the base,
  including `task_vm/pool.rs` and `test_native_vm_pool.py`. SHA256
  `9a5287fafa7fdfad212dc2eea82bead82d65fac865a332c996dd97fc5a276270`.
- `arena-vm-pool-checkpoint.json`: all 13 current source SHA256 values, byte
  sizes, base identity and validation limits. SHA256
  `03b0ef5a8959ad35d99a9c3bfcaf8d57b70eac21b73250516be7e0d6dfe4027b`.
- Earlier `0001-scoped-sparse-view.patch` and
  `0002-live-receipt-consumers.patch` were scratch proposals. Only 0001 was
  directly applied; 0002 was superseded by actual consumer edits. Their prior
  `git apply --check` results prove text applicability only.
- `fork_job_consumer.rs` is an **unapplied** ordinary-fork sketch. Its Pool
  facade methods are not all implemented. Do not overwrite production fork.rs
  with it and assume the migration is complete.
- `old-vm-prepare.rs` preserves the old constructor source for auditing.
  `refactor_native.py`, `refactor_vm.py`, and `connect_consumers.py` are
  one-shot development scripts, **not safe resume commands**. In particular,
  refactor_native.py has the brace-parser defect documented below.

## Actual changes in this agent's scope

| Files | Current change |
|---|---|
| `virtual_ranges.rs`, its tests | `SparsePageScope`, one exclusive `ScopedSparsePages` projection, physical slot windows, iterator first-fit; later unverified reserved-capacity support |
| `table_budget.rs`, its tests | Fixed unbound root slots, bind/unbind, per-account serial, Group free delegation, 15 fixed + 113 dynamic tests; later unverified limit cap |
| `vm_capacity.rs` | Separate revision-3 Group profile and later unverified per-root hardware / aggregate virtual admission API |
| `task_vm.rs` | Persistent `VmState`/`VmHeader`, short `Vm<'a>`, shared field consumers, Group usage; removed special fork routing from ordinary fault/fragment/entry/retirement |
| `task_vm/pool.rs` | Sole page/region/receipt/node ownership, AS keys, in-place constructor, prepared/live installation hooks, usage and short views, root-data charge tokens |
| `task_vm/tables.rs` | Small header + shared tagged node view, intended RootProvenance path; currently has a known syntax break |
| `task_vm/{backing,linux,protect,jit}.rs` | Real field accesses changed to scoped header/regions; shared JIT completion/replay/delivery paths; Linux stop reservation partially wired |
| `tests/host/test_native_vm_pool.py` | Actual core method/unit-test harness, temporary binary removed by TemporaryDirectory |

Native consumers are changed, rather than adding only an unused pool library.
Nevertheless, several required ownership and call paths are still absent.

## Verified scope

One historical invocation completed **1 Python test / 38 actual Rust core tests
PASS**, zero ignored or filtered:

```sh
RUSTC=/workspace/scratch/9091a09814a8/toolchain/bin/rustc \
  python -m unittest tests.host.test_native_vm_pool -v
```

It compiled the actual `virtual_ranges.rs`, `table_budget.rs`, and their actual
unit tests with actual extracted Identity/Error definitions and the actual
catalog table-limit constant. Only module paths were adapted. It included
namespace separation, shared capacity, physical metadata windows, unbound fixed
root accounting, stale account after same-PID rebind, and exact 15+113=128 limits.

That PASS predates `scoped_reserving/reserved_elsewhere`, `cap_group_limit`, and
`browser_group_capacity_trial_v3/bind_for_spaces`. These later edits are **not
covered by a subsequent test**. No native Pool/Table/JIT/Fork consumer compiled
or ran. No Cargo or Guest was run for arena. The original test output exists
only in the conversation/tool result; this checkpoint is a result record,
not a preserved raw log. Earlier harness setup failures were missing RUSTC,
external module paths and the catalog constant path; the final historical run
used the command above.

## Interface agreement already coordinated

- Group owns an in-place `VmPool`; no permanent `Vm` view or aliased static
  mutable page arrays. `with_space(key, closure)` creates disjoint short borrows.
- `AddressSpaceKey { slot:u16, generation:u64 }` is defined in pool.rs, has
  private fields, and is reexported as `vm::AddressSpaceKey`. Pool alone mints it.
- AS slot generation, runtime-registry incarnation, and boot epoch are distinct.
  Identity generation remains boot epoch. OwnerBinding ASID generation is the
  registry incarnation. A full RootLease binds ASKey and full OwnerBinding;
  these generation counters must not be required to be numerically equal.
- `reserve_key()` only occupies a private slot. `install_space(key, Space,
  Option<Registration>, &mut Option<RootLease>, owned_pages)` runs inside a
  genuine Prepared registration scope. It takes the lease only after successful
  initialization. `set_registration` follows true D02/endpoint/FD publication.
- `reserve_root_data` returns non-Copy `RootDataCharge` and immediately charges
  aggregate committed pages. Drop never refunds it. `matches(key,pages)` checks
  liveness. The root owner must actually reclaim canonical data before calling
  `release_root_data`.
- Three ASs and managed runtime roots are only for new
  `v0303-group-arena-trial`; old profiles must retain their actual restrictions.
  Ordinary Pool consumers may be shared, but the new signature is mandatory.
- Signed quota type is
  `startup_catalog_v0199::native_owner::group_policy::VerifiedGroupVmQuota`.
  Runtime obtains it via `grant.owner_runtime.group_policy().map(|p|p.vm_quota())`.
  The planned Pool `bind_group_policy(quota)` is **not implemented**.

## P0: corrected managed-root retirement ordering

The earlier proposal to reuse the already-completed dynamic retirement key was
insufficient. Parent/root explicitly accepted this correction before freeze.

The last dynamic-page ACK happens **before** image/stack root unlink. It cannot
prove the later root unlink reached target CPUs. Preserve the same closed
ExecutionSet custody, but finish the old mailbox phase and use checked
`ExecutionSet.next_phase(old,new)` for a new root-unlink key. Only after root
unlink is complete may that new phase publish invalidation and collect fresh
target-owned ACKs. `RootLease::reclaim_step` must verify this **new** exact key,
OwnerBinding and generation array. No old completed mask, CPU affinity, online
mask, timeout, or software report can stand in for this evidence.

The agreed root API is:

```rust
unlink_root(&mut self, ledger: &mut Ledger, binding: OwnerBinding)
    -> Result<(), SvcError>;
reclaim_step(&mut self, ledger: &mut Ledger, binding: OwnerBinding,
             key: u64, generations: [u64; 4])
    -> Result<Option<(RootRetired, RootDataCharge)>, SvcError>;
```

Each reclaim turn is bounded to at most two pages and internally rereads the
exact current TLB completion. `None` retains custody. After actual canonical
reclamation, finish the new VM fence, release the root-data charge, retain
RootRetired for `runtime_registry::finish_retirement`, and preserve the AS
header until registry reader pins/context loans also drain. Only then unbind
the table account, clear raw metadata namespaces and permit a new slot key.

**None of that final managed-root retirement is connected yet.** Current
`Vm::try_retire` still finishes its old fence and marks retired at the dynamic
tail; it must be split before any arena execution. Pool has no retire_step or
release-after-registration-drain implementation.

Root-owned WIP observed on disk includes RootToken validation/read methods,
RootLease::begin/matches/token/data_pages, RootRetired, and runtime_registry's
root_available/root_gone marker and finish_retirement checks. RootToken consults
that marker before reads. These are source edits, not completed allocation or
reclaim. `unlink_root` and `reclaim_step` are absent from the frozen root file.
Their marker/pin ordering and actual Group consumers still require review and
tests. Do not assume the root agent completed them.

## First resume steps and known incomplete code

1. **Repair the known syntax break before compiling.** In tables.rs, the
   one-shot script mistook `{ pool::TABLE_ACCOUNTS }` inside a generic argument
   for the prepare function body. It inserted an `impl Tables<'_>` boundary
   inside Header::prepare's parameter list. Close Header::prepare after its
   actual body, then start the Tables implementation. That constructor also
   still calls removed `result.root_slots/root_entry`; use its validated
   provenance and bounded region indices for immutable root reads. This defect
   was found by read-only inspection after freeze and deliberately not edited.
   Do not rerun refactor_native.py.
2. Complete `fork.rs`. It is **unchanged old Snapshot code**, including its
   duplicated arrays. Pool refers to a nonexistent `fork::ForkJob` and calls
   nonexistent `job.reservation()`. Replace it with the sole bounded job owner:
   source/destination ASKeys, immutable request + full 32-byte digest, original
   retained stop, metadata-slot cursors, planned copy/virtual responsibility,
   phase. Reuse the real existing install_copy frame/PTE/Pin logic through the
   ordinary destination Vm view. Source borrow ends before child borrow.
   Preserve original cursor on any authorization/install failure. Make the
   per-page install retry idempotent before advancing the job cursor.
3. Before accepting fork, reserve aggregate child region rows, page-row capacity,
   committed data debt, table allowance and completion liability. Region rows
   must retain source descriptor correspondence; do not memcpy parent arrays.
   Scan bounded **physical** page slots, including foreign/empty slots. The
   scratch fork sketch is a starting reference, not a complete implementation.
4. Connect `scoped_reserving` to Pool views. Current with_space still calls
   `scoped` with no withheld capacity. Other ASs must not consume slots promised
   to an accepted fork. Include both signed-capacity remainder and other active
   jobs' unmaterialized row promises. Exclude a job's own destination promise
   during its actual copy. Avoid double-counting a reserved child frame plus
   the same planned commitment after a partial copy failure.
5. Implement `bind_group_policy` before any child reserve/install. Intersect
   actual task-grant data supply with verified shared quota; 2048 metadata rows
   are never physical page supply. Enforce signed limits in RegionView,
   ReceiptView, JitReceiptView, sparse capacity and TableBudget, not just maxima
   of the backing arrays. Pool currently stores implementation maxima only.
   Its constructor still calls the single-space bind API; the new aggregate
   `bind_for_spaces` exists but is not consumed. Keep per-AS hardware VA checks
   distinct from aggregate 3-AS virtual accounting.
6. Complete memory receipt reservations before unmap/protect can retain a stop,
   fence, pin or PTE effect. Only Linux parallel pending_vm_stop currently
   reserves a row; begin_unmap_batch and begin_protect still do not. A completed
   synchronous operation may use capacity proven under the same exclusive
   view, but asynchronous completion must never allocate a new row. Cancel a
   Prepared row only after proving no accepted/unknown effect or stop/fence
   custody; typed Refused delivery after the actual stop release is such a
   path. Preserve all original request/operation equality and stale frontiers.
7. Review JIT reservation cancellation against every actual effect path. The
   new wrapper cancels only an error with no jit_request_retained or stop key.
   Prove those checks cover all partial JIT effects; do not infer no-effect
   merely from errno. Successful protected reply copyout remains the only
   delivery reclamation path. Full ASKey + session + request isolate rows.
8. Make raw namespace drain checks independent of the new generation. Current
   Nodes::empty_for(new_key) would miss an orphan carrying an older generation
   in the same slot. Check raw owner slot for nodes and regions before reuse,
   in addition to the raw sparse namespace. Add per-AS/account serial reuse,
   late IRQ/ACK, receipt, root lease and remaining node negative cases.
9. Integrate root and registry finalizers using the P0 ordering above. Current
   with_space always activates a stored Registration; it must also work under
   the exact protected Prepared/Closing finalizer scope without reopening a
   Closing process. Do not bypass owner_context::binding. RootLease is currently
   named unconditionally in VmHeader/install_space; give old non-arena builds
   a valid representation or gate the field/API, without inventing a lease.
10. Coordinate actual Group consumers with ci_runtime. They must select
    ProcessRecord -> AddressSpaceKey, not singleton owner/child fields. Legacy
    fixed child construction can reserve a key and install an ordinary child
    under its real existing registration. New children use root.with_prepared,
    then set_registration only at real publication. No Snapshot fallback.
11. Table allowance is currently delegated mostly to the initial account.
    Ordinary derived-child fault/mmap needs a checked transfer of **unused**
    Group allowance while fixed/dynamic charges stay with their real account.
    Never copy total free capacity into each AS or revoke a live charge.
12. Then adapt actual native harnesses, compile/test old and arena feature
    combinations, run negative controls, and perform one final AArch64 layout
    and frame-size check. Root owns that build/publication. Current source
    hashes do not imply those checks have passed.

## Layout arithmetic: proposal only, no new measurement

Historical v9 ELF measured total metadata 522,547 / 524,288 bytes. Its Vm object
was 76,160, shared PageStates 245,760, and private Snapshot+claim 73,673 bytes.
The earlier conditional design envelope was:

```
522547 - 73673 + 2*16384 + 12288 + 2*1088 + 832 + 512 = 497450
497450 + proposed additional runtime cap 20480 = 517930
524288 - 517930 = 6358
```

The 16-KiB extra AS-header cap assumes shared memory **and JIT** receipts. The
12-KiB term is a proposed cap for new directory/tags/account serial/receipt
phases; 20 KiB is a proposed runtime/root/registry/control increment cap, not
the size of ci_runtime's new records. Its large seccomp/signal/pipe/endpoint
buffers must share actual bounded storage rather than duplicate singleton
State. New wait diagnostic storage is 256 bytes and must be included in that
cap or explicitly added; the historical v9 baseline did not contain it.

No actual new size_of/ELF confirms these caps. Pool's current metadata report
still uses old fork metadata constants, and continuation charging still needs
the final three-Process/Context representation. Recompute all terms once;
avoid charging a record twice or omitting a new static/protected registry.
The Group table total remains 15 fixed + 113 dynamic = 128 for arena.
Old profiles remain 10 fixed + up to 118 dynamic. Real RootLease image/stack
data is separately charged to the same signed committed-page allowance.

2048 aggregate sparse rows and three ASs are a finite structural target. They
do not demonstrate ordinary Chromium capacity, a browser runtime success,
timing qualification, or a change to historical NOT_RUN/UNBOUND evidence.
