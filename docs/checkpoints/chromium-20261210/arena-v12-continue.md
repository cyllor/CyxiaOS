# Chromium arena v12 continuation

## Branch and first published arena identity

Continue Draft PR #298, head `work/v0303-group-concurrency-capacity-20261210`, base `work/v0303-unified-integration`. First published arena head: `f2e14256dc26d1779502cd2ebaa0d770ace7816c`, tree `b1e824356a22c1c0609a1f2d76280640e5cfe69f`; local same-tree commit `49521518d1da8d052a5e5d7f70f06ea6f7bb143d`. Read the live remote head before any update. Existing implementation/push/Actions authorization persists; no new approval is required. Keep the PR Draft and do not merge with missing or failed gates.

## First Actions result: FAIL, preserved independently

Evidence is in `docs/implementation/evidence/v0303-group-capacity-20261210/arena-v12/actions-f2e14256/`. Start with `README.md`, `manifest.json`, `comparison.json` and `ci-results.json`. It contains seven completed runs / 34 jobs, 22 failed-job logs and four separate raw Guest captures. Large text is losslessly compressed with both raw and stored hashes; archives were verified before extraction. Do not overwrite these failures with later successful runs.

- Push and PR Native host-contracts passed; all ten native cases failed. Eight failed in unsigned compilation because a helper used a fork-VM-only method without the matching feature gate. Arena and fork-vm built and actually ran QEMU, with different failures.
- Push/PR Foundation host checks failed at WP-05 because its extracted-source harness lacked the `vm` alias for the actual AddressSpaceKey. Both native-build and native-window jobs passed.
- Development, target SDK and Linux-process native workflows passed. Preserve exact-head versus PR merge-commit provenance as recorded in the evidence.
- Push/PR arena binary observations are identical: two published processes, live peak two, entered roles `0b011`, PID258 and PID288 with distinct roots. Both Browser and Zygote actually returned from EL0. Renderer was not published, no successful wait was observed and no process retired. The parent Linux report's zero syscall counter does not prove that child EL0 never ran.
- Arena's last VM observation is initial `Pending` with a successfully settled dispatch. Confirmed source cause: `runtime_arena_wake` omitted the selected process's Linux pending request, leaving Zygote blocked after its VM syscall. Old `Group::wake` is bypassed by the arena and only knows the parent Linux Process anyway.
- Push fork-vm timed out while launch count was one and child entries were zero. Its last settled turn was 240449/2000000 ns. PR fork-vm instead reached terminal125 after 668056 ns exceeded the shortened 511615 ns reservation. Neither capture reached wait4 diagnostics. These remain independent observations; neither is evidence for a wait4 regression.

## Corrections completed before the next native run

- The legacy helper now has the same `v0303-native-fork-vm-trial` gate as its sole caller and underlying pool method. Its regression executes actual source slices under four feature combinations; the old ungated mutation fails with E0599 in the two profiles where the method does not exist.
- WP-05 uses `use self::pool as vm` for the already extracted actual AddressSpaceKey. No fake type or altered production oracle is introduced. The full 19-test Python module, including its actual table/FrameMeta tests and negative controls, passed after this harness repair.
- Arena wake now includes `self.runtime_linux().pending()` after exact live Context/Process selection. It leaves request/context custody with the original resume path and uses the unchanged retained scheduler wake. The actual whole wake body, process selector, Process::pending and wake_retained execute in the lifecycle harness. The pending payload and scheduler hardware are explicit host seams.
- The expanded lifecycle harness first reproduced three lost-wake failures. With the production correction, all 14 Rust cases passed, including child-only wake, Busy retry, separate parent/child requests and rejection of a stale process link. Removing the new wake condition makes the targeted test fail again. This host evidence is not a new native acceptance result.
- Legacy non-fork-VM fixed children have no ordinary pool key. Their memory preparation now validates the exact canonical fixed backing, actor, epoch, ASID, layout and original sealed root before using fixed memory. Peer CPUs retain the operation before touching the fixed ledger. Registered fork/arena processes never fall back after a missing or stale pool key.
- Endpoint custody now represents the exact fixed child as `None` and every registered address space as `Some(full_key)`. Identity is checked before accepting the replay frontier or allocating a VM request. Resume validates the same representation again; Busy restores the complete original Pending, while a changed kind or generation is refused. Completed operations are not executed again during reply/release retry. The real endpoint and resume bodies execute in the new harness with declared hardware/policy seams.
- The fork-vm construction stall remains unresolved. Existing diagnostic storage now identifies bounded legacy launch phases: `0x120` snapshot start, `0x121` fixed copy, `0x122` anonymous copy (including its Regions/Pages/Resume subphases), `0x123` child installation, and `0x124` admission. The second diagnostic word is syscall 29, not an errno or a completion flag. No added static report or budget change was required.

## Frozen-source local validation

The final Native host command contains 43 modules: all 220 Python tests passed. The five binding/profile/VA/VM/SDK modules passed all 127 tests. The repaired WP-05 module passed 19 tests, including actual-source Rust cases and its existing rejecting controls. Counts refer to separate invocations; repeated nested Rust harnesses are not added together. Original red tests and failed harness extraction/compile attempts remain in `arena-v12/host/` with lossless archives and per-file hashes.

Four separate AArch64 configurations completed unsigned build, PUBLIC test lifecycle/runtime signing, signed rebuild, strict embedded-input verification and a source-freeze check. They are compile/link evidence, not Guest execution:

| Configuration | Runtime input | KernelMetadata | VM metadata |
|---|---:|---:|---:|
| runtime-fork | 128 B | Not exported for this configuration | 38,720 / 65,536 B |
| runtime-parallel | 128 B | 244,202 / 524,288 B | 38,768 / 65,536 B |
| runtime-fork-vm | 128 B | 468,850 / 524,288 B | 342,952 / 458,752 B |
| runtime-arena | 256 B | 512,171 / 524,288 B | 362,424 / 458,752 B |

The arena configuration has 12,117 B of measured KernelMetadata headroom. This is the arena-only feature selection, not a new measurement of the earlier arena + tombstone combination. Its final ELF SHA-256 is `371e13e3f59bd607a3331e668f99b00f3818af4757d9f49c443b97b77652d2f6`. Complete inputs, source manifests, signatures, previous interrupted/failed rounds and other ELF identities are in `arena-v12/local-builds/`.

The 93-file binding receipt is `arena-v12/source-rebinding.json`. Default revision1, nine CANDIDATE / 29 UNBOUND, existing native fixtures/oracles, time and capacity limits, and normal Chromium NOT_RUN remain unchanged. The final read-only custody review found no additional blocker in the endpoint/fixed-child correction. A fresh exact-head Actions result is still required.

## Requirements for the next publication

Source is frozen and the local validation above is complete. Preserve unsigned build, signing, signed rebuild, strict embedded-input verification and native execution as separate claims. Do not treat the source-rebinding receipts from before the peer guard or endpoint correction as the final binding.

Publish the final local tree to the same remote branch using compare-and-swap and verify the complete remote tree. Track both push and PR Native runs separately; retain their first failures. Three-process acceptance still requires three actual PIDs/roots, all three role entries while three processes are live, two successful waits, three real retirements and zero remaining VM/registry/FD/Context responsibility.

Normal Chromium/content_shell, general dynamic runtime closure, general fork/COW and FD/IPC inheritance, V8 opaque-reference termination and browser-scale capacity remain unqualified.
