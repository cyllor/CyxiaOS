# First Actions result for f2e14256 — FAILED, not qualification

This directory preserves the first completed Actions runs for PR #298 head
`f2e14256dc26d1779502cd2ebaa0d770ace7816c`, source tree
`b1e824356a22c1c0609a1f2d76280640e5cfe69f`. It records failures and partial
execution evidence. It does not qualify the arena, ordinary Chromium, or production.

## Completed runs

| Event | Run | Outcome |
|---|---|---|
| push | [Native owner executors 48578325016](https://github.com/cyllor/CyxiaOS/actions/runs/48578325016) | Host passed; all 10 native cases failed |
| PR | [Native owner executors 48578343969](https://github.com/cyllor/CyxiaOS/actions/runs/48578343969) | Host passed; all 10 native cases failed |
| push | [Foundation 48578324993](https://github.com/cyllor/CyxiaOS/actions/runs/48578324993) | Source/host failed; native build and native window passed |
| PR | [Foundation 48578343975](https://github.com/cyllor/CyxiaOS/actions/runs/48578343975) | Source/host failed; native build and native window passed |
| PR | [Development 48578344010](https://github.com/cyllor/CyxiaOS/actions/runs/48578344010) | All four jobs passed |
| PR | [Target SDK 48578344016](https://github.com/cyllor/CyxiaOS/actions/runs/48578344016) | Passed |
| PR | [Linux process native 48578343984](https://github.com/cyllor/CyxiaOS/actions/runs/48578343984) | Passed |

The Native and SDK workflows explicitly tested the PR head. Development,
Linux process native, and PR Foundation artifacts identify the PR merge commit
`6b192564ed9171493263674bb8735a8a837ec501`; these identities are kept distinct.

## Failure classification

1. Both Foundation source/host jobs failed in WP-05 page-table tests. Eighteen
   variants could not compile the harness because the newly referenced
   `vm::AddressSpaceKey` module was absent from its seam. The logs preserve
   the E0433 diagnostic at `root_provenance.rs:40`.
2. Eight Native cases in each event failed in unsigned build. The retained
   continuation archive establishes E0599 at `native_runtime.rs:2317`:
   `VmPool::legacy_child_key` is unavailable in that feature combination.
   Every case's individual job log and receipt is retained. The other seven
   case archives were not downloaded, so their common code error remains an
   inference from identical unsigned-build stage failures and feature coverage.
3. Arena push and PR passed both builds and PUBLIC lifecycle signing, then
   timed out without retirement. Their 128-byte arena reports are byte-identical:
   two published processes, peak two, entered-role mask 3 (Browser + Zygote),
   PIDs 258 and 288, two distinct roots, no Renderer publication/entry,
   no successful wait, and no retired process. The mask is recorded on an
   authenticated return from actual EL0 execution. Linux's generic zero syscall
   count does not erase this independent evidence.
4. Fork-VM push timed out in state 2 with two Linux syscalls, two faults, three
   pending resumes, request 2, no child entry, and no recorded wait/admission
   diagnostic. Its last returned CPU charge was 240449 / 2000000 ns.
   Fork-VM PR conservatively closed with code 125 after a returned turn charged
   668056 ns against a 511615 ns reservation (156441 ns over). This evidence
   does not establish a wait4 regression and does not justify a budget increase.

## Reading the evidence

- `ci-results.json`: all seven final run results, 34 jobs and their steps,
  plus the 34 published artifact identities.
- `job-logs/` and `job-steps/`: all 22 failed jobs, without overwriting or rerunning them.
- `runs/{push,pull_request}/{runtime-arena,runtime-fork-vm}/guest/`: original
  reports, diagnostics, serial captures, QMP trace and run.json for each run.
- `runs/push/runtime-continuation/unsigned-build.log`: raw legacy compile error.
- Each case retains original summary/source inputs, build logs and JSON messages,
  plus a selected `build-identity.json`.
- `field-mappings.json` and each case's `decoded-evidence.json`: exact binary
  field mapping and decoded views. `comparison.json` summarizes the independent runs.
- `archive-receipts.json`: five verified downloaded archive digests and signed ELF
  identities. QEMU, host executables, kernels and disk images are not copied here.
- `manifest.json`: provenance and SHA-256 of every original and stored file.
  Large text uses deterministic lossless gzip; `SHA256SUMS` checks stored bytes.

No production authority is added, no result is promoted to PASS, and no retry
replaces the first attempt. Temporary signed download URLs are excluded.
