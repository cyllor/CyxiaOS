# Paid Linux exit retirement: bounded physical cleanup

## Observed failure and limit of the inference

PR #312 native run [48899850758](https://github.com/cyllor/CyxiaOS/actions/runs/48899850758),
source `5fbbda76b57c9f1d8fb591e31d3278e963966213`, tree
`df6be1c4e5350f3d4a250fe7697c0a2bd71badc1`, has a real `runtime-fork-vm`
Guest failure in [job 150387772798](https://github.com/cyllor/CyxiaOS/actions/runs/48899850758/job/150387772798).
The first-child observation records CPU 3 / actor 288 / generation 1,
`d01_settlement_rejected`, actual CPU cost 3,256,832 ns against the unchanged
2,000,000 ns grant, D01 `Error::Budget` (discriminant 5). The returned child
context has `x8=93` (exit), `x19=14`, and was captured before child retirement.
The later child exit 125 and parent assertion 8 are consequences, not the
first observed fault. The business-ready marker precedes this failure.

The original artifact is `16583341448`, 42,963,037 bytes, SHA-256
`1fe76685bb419085284d1a7cde4f8dd6a8306e79c71ca914429d7a4014fc5721`.
Its signed kernel is
`3e27ac22c22eab35a20eb6131e862394dd303a19f650bf9060b6e161e2a10503`;
QEMU is
`560fa823feb65e200fd816189c6287d7f1225370777eeb9182bece0bb04d52f3`.
Raw logs, original receipt JSON and the extracted guest evidence are retained
under `native-stability-evidence/pr312/` in the task workspace.

Source inspection found a concrete work-bound gap: `runtime_finish_exit`
called `Vm::try_retire`, whose one call could release a batch of sparse data
rows, all backing sources, all owned frames and a batch of canonical tables.
The earlier live-munmap change did not apply to this retirement entry point.
Actual-source host tests reproduced this excessive work per call. They do
not establish how much of the measured 3,256,832 ns came from each phase,
and this observation does not establish a QEMU cause.

The subsequent, independently triggered `c028d18a2e5db91d74faa7225af0adc99d460183`
native run [48900291919](https://github.com/cyllor/CyxiaOS/actions/runs/48900291919)
has a passing fork-VM receipt in job 150392196188 before the change in this
document. That pass is retained as counterevidence to a deterministic timing
claim. It is not validation of the following fix.

## Change and invariants

`runtime_finish_exit` now uses `runtime_vm_retire_step` for its paid parent
and fork-child exit continuations. That selects `Vm::try_retire_step`.
The existing `try_retire` and post-settlement recovery entry keep their
original bounded-batch behavior.

The new entry returns `Again` after one completed sparse row, backing-frame
obligation, owned-frame reclaim or canonical-table reclaim. All progress
uses existing state: the retirement batch and fence, sparse cleanup stage,
source `retiring` and `share_held` fields, and occupied frame/table slots.
No metadata field or permanent buffer is added.

Pending unmap work is drained through its existing bounded data/table
continuation while retaining the original request, transition tickets,
owner, fence and backing identity. Retirement still disregards the expired
original user-dispatch deadline; the caller must supply the current paid
exit turn. It does not renew or enlarge a grant.

Table retirement retains the existing exact root/tree checks and performs
parent unlink, completed ASID invalidation, Mapping release, canonical
physical reclaim, TableBudget release and node removal before yielding.
Final retirement publication occurs only in a later no-work pass. Backing
retirement retains a released Share bit and its frame when an external Pin
keeps reclamation Busy, so retries neither release twice nor lose custody.

D01 2 ms, Recovery 8 ms, 512 KiB metadata, signed task supply, native fixture
and Guest verdicts are unchanged. No local Guest was run for this change.

### Scope of the per-turn work bound

The physical-reclaim bound relies on the legal `PageState` constructors,
not merely on counting the two `reclaim` call sites in `drop_page`:

- `reserve` creates a reserved frame with no mapping. Both `fault` and
  `install_fork_page` publish a private mapping and clear its reservation in
  adjacent assignments with no fallible operation or scheduling boundary
  between them. A failed earlier operation retains only the reservation.
- `map` can retain an independent reservation beside an owned mapping, but
  `owned=true` excludes that mapping from `drop_page`'s private-frame reclaim.
  Its owned frame remains in the header until a separate paid exit turn.
- Protection and JIT permission changes preserve the mapping's frame,
  `owned` and `shared` attributes. They do not create another reservation.

Thus the private-mapping and reservation reclaim branches are mutually
exclusive in reachable states. Shared mappings also defer their physical
frame to the backing-source retirement step.

With `v0303-jit-tombstone-trial`, the preceding JIT drain already yields:
every successful page reclaim returns `Outcome::Pending`, which
`jit_drain_retirement` immediately converts to `Again`. Ordinary VM cleanup
cannot follow that reclaim in the same call. JIT `Outcome::Complete` is a
later tombstone/fence/receipt publication pass with no physical reclaim.

This is a resource-work count, not a bound on all work or elapsed time.
`validate_leaves` still performs its existing full validation on each new
retirement batch; ownership checks, ledger operations, target acknowledgments
and table validation also retain their existing costs. These checks were
not weakened or made incremental. The change does not prove that every
exit turn fits the unchanged D01 grant.

## Validation

The initial actual-source RED ran the old `try_retire` body with three new
behavioral tests. All three failed on execution: multiple sparse rows in one
turn, multiple physical resources in one turn, and full pending-unmap drain
within the exit call. The initial compile-only test-authoring error was
retained separately and is not counted as RED.

GREEN and regression evidence:

- 175 actual VM-method tests passed, including the three new paid-exit tests.
- 74 actual native table-owner / canonical Ledger tests passed.
- The existing expanded-table test still proves the original Recovery batch
  bound and exact inventory return.
- The new canonical-table test passes with at most one frame reclaimed per
  exit turn; switching its entry back to the old batch fails the same test.
- Negative controls replacing the VM step or backing step with the old batch
  fail their respective real-method tests.
- 14 Python VM/pipe regression entry points passed, including actual native
  exit/continuation methods and the real POSIX signal/lease backend.
- AArch64 `aarch64-unknown-none-softfloat` release `cargo check` for
  `v0303-native-fork-vm-trial` passed using a freshly prepared native fixture.
- `cargo fmt --all -- --check` and `git diff --check` passed.

The VM test's table/FrameMeta seams are explicit. The separate canonical
table test executes the real table owner, Ledger and TableBudget with bounded
hardware seams. These results establish state preservation and work counts;
they are not Guest timing or browser acceptance evidence.

Evidence directories are `pr312/exit-red/old-native-exit`,
`pr312/exit-green`, `pr312/exit-green-tables`; aggregate logs are
`exit-green-regression.log`, `exit-green-tables-bounded.log`,
`exit-compile-check.log` and `exit-format-check.log`.
