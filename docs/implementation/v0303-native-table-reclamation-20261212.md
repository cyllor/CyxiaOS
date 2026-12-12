# v0.3.3 native table reclamation diagnosis — 2026-12-12

## Status and source identity

The live unmap/table changes have actual-source host RED/GREEN evidence and
compile in the signed AArch64 arena kernel. The patched unmap path has **not
completed a qualifying Guest run**: all three executions of the patched kernel
stopped in startup before business execution. Those failures remain failures.
No Chromium browser execution or production acceptance is claimed.

The companion [JSON capture index](v0303-native-table-reclamation-20261212.json)
contains all six local attempts, full kernel/source/QEMU identities, first
observed faults, business-entry state, unchanged limits, raw directories and
hashes of the retained receipts/observations. The compact raw archive is
`native-stability-evidence-20261212.zip` (3,136,592 bytes, 538 files), SHA-256
`475ba31742b9deedabf17e3113c5b054065c4aeaab094640324dd8a01b3b6452`.
Large executables, raw disks and the original CI ZIPs remain separate.

- Base: `528f537a1755703708734a7b108d0bd4a7314be3`.
- Table/pin fix: `3c86e3eabb0e871ec9a739d29b513bc1785c66b1`.
- Parallel first-child capture: `704e6758b719388d134a4ada63e4848325a3210e`.
- Original CI: [native run 48723283182](https://github.com/cyllor/CyxiaOS/actions/runs/48723283182),
  exact source `51044e9900639f468391d3b2e6165e0839c02bc9`.
  There is no native VM/runtime source change between that revision and the base.
- Failing original jobs:
  [arena 149774635932](https://github.com/cyllor/CyxiaOS/actions/runs/48723283182/job/149774635932),
  [parallel 149774635974](https://github.com/cyllor/CyxiaOS/actions/runs/48723283182/job/149774635974).

The D01 2 ms limit, Recovery 8 ms CPU / 50 ms wall limits, 512 KiB metadata
limit, Guest timeout and protected acceptance predicates are unchanged.

## Observed failure and bounded correction

The original arena artifact reached `BUSINESS_READY`. Its rejected dispatch
recorded 2,183,958 ns against 2,000,000 ns. The retained first-munmap observation
is for Renderer actor 289 / root 1168252928 / ASID 193, not the Browser actor in
the final process report. Its selected third turn measured 1,262,256 ns total;
the interval from the data checkpoint to the pruned checkpoint was 1,016,503 ns.
That interval includes retained-path selection and table pruning. The
observation is diagnostic, not an authoritative scheduler receipt.

The actual source showed two avoidable amounts of work in that interval:

1. `Tables::validate_tree` read 256 anonymous root slots individually. Each
   managed `read_entry` validated the current owner and called `root_available`
   before acquiring another `root_access` pin for the word. A 256-slot scan
   therefore performed 512 root-access acquisitions, in addition to exact
   registered-node checks.
2. Live Linux unmap used the retirement-sized table batch, then continued
   through backing processing and receipt publication in the same turn. The
   live data cleanup already yielded after each page, but the subsequent
   table phase did not have the same bound.

The correction keeps one real `RootReadPin` across a range of at most 512
entries. Every word still goes through the unchanged `read_table` RO alias
check. Exact owner binding, current owner authorization, registry incarnation,
and revocation checks precede the scan. If reclamation closes admission during
the scan, the existing pin prevents physical root release until the last read
returns. No physical pointer or pin escapes the operation.

Registered-node checks still validate each exact parent/descriptor/alias and
reject duplicate, orphan, foreign or malformed links. The whole root range is
counted, including its last slot; missing and unregistered nonzero links remain
errors. The fixed-root path retains its existing sealed-token reads.

`prune_empty_step` now completes at most one canonical table reclaim per live
Linux turn. The complete parent unlink, ASID invalidation, Mapping release,
physical reclaim/zero, budget-charge release and scoped-row removal happen
before that step yields. Eager commitments elsewhere retain their actual
paths. The original request, owner, target generations and closed fence remain
in custody across turns. A no-work prune scan sets the existing `data_retired`
stage; a separate turn performs backing/finalization for requests that had
physical cleanup offsets. A reservation with no data keeps immediate
completion. Native RPC and prepaid retirement retain their original eight-table
batch. There are no added production metadata fields or static buffers.

These facts establish the smaller work unit and its custody invariants. They
do not establish a native worst-case execution time or that every arena or
parallel failure had this cause.

## Actual-source regression evidence

Evidence names below are relative to the local `native-stability-evidence`
capture directory. Hardware boundaries are explicitly recorded as host seams;
none of these rows is Guest execution evidence.

| Evidence | Executed source / assertion | Result |
| --- | --- | --- |
| `host-scan-red/actual-managed-root-scan` | Actual managed read methods and runtime registry; compatibility scan reproduces the old per-word choreography | 18 passed, 3 failed: 512 accesses instead of 1, mid-scan revocation loses custody continuity, 36 accesses on an 18-word error prefix |
| `host-scan-green/actual-managed-root-scan` | Actual new scan + actual registry; every word observes one live root reader; revocation and table-read-error paths | 21 passed |
| `host-scan-green/negative-managed-root-per-entry-pins` | Restored old read choreography, same tests | 18 passed, 3 failed as required |
| `host-prune-red2/live-prune` | Actual Tables/Ledger/TableBudget; compatibility step delegates to the previous batch | Failed because a single call completed several physical reclaims |
| `host-table-green2/live-prune` | Actual single-reclaim step; exact frame/charge progress, eager retention and eventual inventory restoration | 1 passed |
| `host-table-green2/live-prune-legacy-control` | Disable the per-reclaim yield | Failed as required |
| `host-table-green/actual` | Full actual fixed/dynamic table owner harness with canonical Ledger and TableBudget | 74 passed |
| `host-table-green/tree-validation` | Exact legacy/current refusals for corrupt trees; sparse lookup bounds and last-root-slot coverage | 3 passed; old tree-walk negative control fails the two work bounds |
| `host-unmap-phase-red/phase-red` | Actual old `advance_unmap` with explicit table seam | Failed because table cleanup completed directly into receipt publication |
| `host-vm-green/actual` | Actual native VM methods, including original request replay, expired deadlines, cleanup retries, no-data unmap, retirement and new phase custody | 172 passed |
| `host-vm-green` | Python suite including data-batch, double-release, expired continuation, no-progress and same-turn-prune/finalize negative controls | 10 tests passed, including required negative failures |
| `parallel-diagnostic-red` | Parallel workload must request the already-exported first-child diagnostic | Failed before the collector change |
| `parallel-diagnostic-green` | Native CI/oracle suites and actual first-child observation tests | 95 tests passed |

One earlier prune harness attempt failed to compile because of test-only type
assumptions; `host-prune-red` is retained separately. It is not counted as a
behavioral RED result. A negative-control source-extraction error is retained
in `host-table-green/live-prune-legacy-control`; the corrected negative control
is `host-table-green2/live-prune-legacy-control`.

## Local Guest attempts — all retained

The first local arena baseline reached business execution and reproduced a
D01 overrun. Later startup failures prevented a qualifying patched-path
comparison. The controlled attempts were serialized with other Guest and
heavy-build lanes. Host-load observations and source manifests are retained.

| Capture | Source / binary | Observed result |
| --- | --- | --- |
| `local-baseline-arena` | Base 528f537a; kernel `a455a90a…` | Business reached. Zygote munmap dispatch 2,112,761 ns / 2 ms; later CPU0 resident role turn 1,098,167 ns / 1 ms fenced the system. FAIL. |
| `local-baseline-parallel` | Base 528f537a | Explicitly interrupted during signed build to avoid overlap with another Guest; no Guest started. Exit 130 retained. |
| `local-baseline-parallel-serial` | Base 528f537a; kernel `acab19a2…` | First startup Recovery turn 8,248,715 ns / 8 ms. Business and VM report never started. FAIL. |
| `local-fixed-arena` | Fix 3c86e3ea; kernel `e33adc2a…` | Frame metadata reached; boot reconcile refused, block handoff/recovery then 28,239,217 ns / 8 ms. No business VM execution. FAIL. |
| `local-fixed-arena-replay` | Exactly the same fixed kernel, fixture and original judge | First startup Recovery turn 8,591,895 ns / 8 ms. No business VM execution. FAIL. |
| `local-fixed-arena-ci-qemu` | Same fixed kernel, fixture and judge; only QEMU replaced by the original latest-CI artifact binary | Boot reconcile refused, block handoff/recovery then 9,898,326 ns / 8 ms. No business VM execution. FAIL. |

All three patched-kernel attempts have zero process/VM dispatch fields and no
recorded munmap diagnostic. They cannot be used to accept or reject the new
unmap continuation behavior. Startup failure is a separate unresolved blocker.
The QEMU comparison also does not support attributing the startup failure
solely to the recovered binary.

Exact identities for the fixed-kernel comparison:

```text
kernel:
e33adc2a64d11a1abcbb6d8babd72bc146529a9c92b1060a70b932e2271959a9
original judge (all three fixed-kernel attempts):
35104c650e9b310a1ddf8bc1335e9793b432e31aa827534dd6d55bb627fb94bb
recovered QEMU:
346f881c2fedb7874662f74bce8ab27206575d2706fc7f74dc95c853386b4bc8
original CI arena QEMU:
baa8a0c391d65b76fc3c05675cf589966911853836a977fceb0ddc159d1793e1
fixed-source manifest:
79e9171cc14bf932a7a5d384482ff808463f137b967321be15348e61af4b5dbe
```

The three fixed-kernel Guest attempts start from fresh copies of the same
verified genesis seed. The
original CI arena ZIP is artifact 16492170609, SHA-256
`f2a19dd5f988ba0cd10e31e9b8be1589e081635d21735b1d17656dd48e4a57cc`.
The original parallel ZIP is artifact 16491062537, SHA-256
`67954d5e04640cc4b055ea61e4e0b95f532fc071982d056775383b021be2dd5f`.
Both raw ZIPs and extracted logs/observations are retained.

## Parallel first-cause capture

The original parallel CI evidence records a child terminal close before its
later JIT `metadata_gate` error. The latter cannot be promoted to the first
cause. The kernel already charges and exports a 256-byte first-child snapshot,
but the collector previously requested it only for `runtime-fork-vm`.

The collector now also requests that existing snapshot for `runtime-parallel`.
It remains optional and nonauthoritative. Missing, torn, corrupt or recorded
child diagnostics cannot make invalid runtime/JIT/parallel receipts pass, and
cannot make otherwise valid protected receipts fail. The kernel's existing
first-writer selection and first matching D01 settlement are unchanged.

The next acceptance step is an exact-source native CI run of the integrated
branch that reaches business execution, retains all failed attempts, and
passes the unchanged arena and parallel acceptance checks. Full content_shell
execution remains a separate acceptance requirement.
