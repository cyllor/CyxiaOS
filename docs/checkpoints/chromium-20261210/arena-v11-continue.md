# Chromium arena v11 continuation

## Scope and authoritative status

Continue existing Draft PR #298, head branch `work/v0303-group-concurrency-capacity-20261210`, base `work/v0303-unified-integration`. The previous public head was `da3b105135e4e34f6185ecdd418ad46e2d694055`; resolve the live head before publication or CI polling. Do not reuse previous-head green checks for this implementation.

The opt-in three-process Browser -> Zygote -> Renderer arena, shared VmPool, exact Process/Context/AS keys, canonical root leases, fresh unlink fence and retained constructor/finalizer custody are implemented. Legacy profiles, 9 CANDIDATE / 29 UNBOUND, default revision 1 and normal Chromium NOT_RUN remain unchanged.

## Verified locally

- Final workflow host suite: 41 modules, 215 Python tests PASS in one execution.
- Binding/profile/VA/VM/SDK suite: 127 Python tests PASS.
- Combined arena + JIT tombstone AArch64 release/link: PASS; KernelMetadata 523547/524288 bytes (741 free); VM 373800/458752.
- Combined ELF SHA-256: `c535b3a99e33641b063e1a33c6e08bf0d57abcb38edb791bcb9d62c384d3e626`.
- Final local arena native v5 signed ELF: `814424e9433bcdb37feda97237250eb5a32b03ff8d488747e2a94586fec6a39e`.
- v5 Guest FAIL before EL0: coordinator crossed its window, gap 6217375ns, all root/runtime/arena reports uninitialized. No v5 retry or budget/oracle relaxation. Source-built QEMU CI is the next authoritative gate.

Full provenance, failure logs, exact inputs, kernels and media are in `docs/implementation/evidence/v0303-group-capacity-20261210/arena-v11/`. Review `index.json` and the implementation document before interpreting a report. Each local run is a frozen working snapshot, not an exact committed native CI run. The final profile-checker change only adapts the strict three-branch selector and retains the default v1 rejection tests.

## Publication and CI

Publish the completed tree to the same authorized branch with compare-and-swap against the live head. Preserve the Draft state. Native owner executors now has 10 cases plus host; track push and PR runs separately, including `runtime-arena`. Also track development, target SDK, native Linux and foundation. Do not merge on missing/failed mandatory checks. User authorization for implementation, pushing and Actions already exists; no repeated permission request is needed.

First native criterion still pending: three actual PIDs/roots, Browser/Zygote/Renderer entry, live peak 3, two successful waits, three retirements, no outstanding VM/registry/FD/Context debt. Host predicates and compile/link evidence do not close this criterion.

## Remaining broader work

General runtime loader/libc/libc++ closure, fork/COW and full FD/IPC inheritance, live-process V8 opaque-reference termination, browser-scale capacity and normal Chromium/content_shell remain unqualified. Keep those states separate from this finite structural fixture.
