# V0.30.1 R01: candidate native refactor

Baseline: e4f85f053354b06838bd9c147e468b0ca30d17b3 plus CI bootstrap 3701e4678b57960186ea23d8797f7291f5592ce6. The design is still DRAFT; this commit does not freeze ResourceSchema or change any ABI, default feature, role, physical budget, or formal acceptance verdict.

- F12 §3.2/3.5, V30-05: candidate fixed-context ticket page, 80 x 32B, 4 KiB aligned, four logical queue heads/tails, constant-bounded admission/retirement, context sequence retained after retirement. The original concentrated queue remains the default reference. Opt-in kernel feature v0301-sharded-tickets selects the new page on the existing signed CPU2 task VM path only. The trusted CPU2 owner identity is checked. No physical concurrent queue lock, general context registration, cross-queue wakeup, or root transfer integration is claimed.
- F13 §13.12.1, V30-07/V301-10: reuse existing denial rows for four-CPU observations; version/boot/subject checks, saturating aggregation and explicit missing increments. Native producer migration, group generation custody and role11 consumer remain open.
- Tests: five queue tests and three observation tests. Written before submission; local RED/GREEN blocked by missing Rust. CI is the first compiler and behavioral check. A signed task-services native fixture explicitly using the new feature remains required. Default CI native fixtures do not imply that feature was exercised.
- All 127 original IDs and 23 new trace IDs remain open as applicable; no G0/G1/G4/G5 closure. No source design attachment or private content committed.
- Future integration: root/dual-dimension custody with exact physical IDs; family gate; policy publication; protected writer synchronization; native FS/COW/restore; control budgets and independent hardware evidence. No dual writers or forced lock release.

## R01 continuation: previous iteration integration

Six distinct Rust components from the earlier iteration are imported under the existing opt-in v0301-candidate feature: pages, quota, locks, versions, batch and budget. Duplicate FIFO and denial implementations are not imported; their roles are now represented in the canonical ticket and audit modules above. The earlier resource, publication and batching tests are retained. No new production allocator, transfer, file commit or publisher is selected by this feature. Original design attachments and the full local trace are kept outside the public repository; no original acceptance verdict has changed.

## Physical FrameMeta transition refactor

F03/F12 §7.5.6: reuse the original physical row reservation transition for both reference first-fit and the opt-in exact-ID primitive. A delegated-index root-gate adapter can now inspect actual canonical FREE FrameMeta rows, rather than only an abstract callback. Three tests use the existing dense 1 GiB ledger, check permanent/allocated/quarantined rows, generation exhaustion, reference cursor preservation and atomic failure of the whole delegation-index batch. These are not native shard concurrency, root escrow, dual-dimensional admission, or allocator cutover. Native first-fit remains default and must never run against a live delegated allocator on the same resource.
