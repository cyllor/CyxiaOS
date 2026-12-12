# R4 / 9e0824d4 native evidence

Exact head: `9e0824d4fff38f6d9b1e9da6301a756901fb37e6`.
Exact tree: `cf18df0b43812c7c9558fe82c1561fa5a24efbe4`.
PR: https://github.com/cyllor/CyxiaOS/pull/316

## Main dynamic result: both receipts FAIL

Native dynamic run https://github.com/cyllor/CyxiaOS/actions/runs/48937834920 , job150515357496, completed FAIL. All authority/rejection/prelink, SDK/runtime authentication, pinned QEMU, unsigned build, lifecycle signing and signed build steps completed. The standard120-second guest timed out cleanly. An eligible fresh360-second diagnostic stopped on PANIC_STOP, before its cap. It never qualifies for standard CI success.

| Observation | Standard trial | Fresh extended diagnostic |
|---|---|---|
| Receipt | artifact/trial/guest/run.json | artifact/extended-diagnostic/run.json |
| Kind | NATIVE_QEMU_DYNAMIC_SDK_EXECUTION | NATIVE_DYNAMIC_SDK_EXTENDED_DIAGNOSTIC |
| Status / scope | FAIL; standard120s | FAIL; diagnostic_only=true; qualifies_for_standard_ci=false; cap360s |
| Error | protected Linux process did not retire before the capture deadline | guest reported PANIC_STOP during before_linux_retirement |
| Guest execution | true | true |
| Last worker diagnostic wall |119.944694192s |164.438365216s |
| Dynamic phase |2 |2 |
| Actual first PC / loader entry |137472619136 /137472619136 |same |
| Verified/read/mapped masks |7 /7 /7 |7 /7 /7 |
| Dynamic read/map calls |2713 /173 |7408 /468 |
| stdout/stderr bytes |0 /0 |0 /0 |
| Last syscall |222 mmap |226 mprotect |
| Latest VM request |6 |8 |
| FILE issued/admitted/completed/ACK |10239 /10238 /10238 /10238 |14933 /14933 /14933 /14933 |
| FILE phase |queued/read; fetching0 |ready/read; fetching0 |
| Worker fault |unrecorded |settlement_failed /Budget |
| Resident fence |unrecorded |unrecorded |
| Protected report |state2; pending_resumes1; exit sentinel |state4; syscalls3; faults2; pending_resumes9; exit125 |
| Dynamic FD/lease/reservation |4 /6 /3 |4 /6 /3 |

Neither receipt establishes successful main execution. The outer failed retirement's VM-page count0 does not discharge the dynamic observer's4FD/6leases/3reservations. The standard CI FAIL is preserved.

## Progress and next specific failure

Unlike aefd59a1, R4's extended run recorded completion of the first munmap, request7. The raw unmap diagnostic records observed_turns2, selected_turn2, phase finalize, return_state completed, remaining_pages0, data_retired_at_exit1, exit_ns213581. This213.581us is the selected inner unmap observation interval, not the whole worker-dispatch cost. It matches the process owner but not the latest request8; do not attribute it to the next call.

The next dynamic call is syscall226 with arguments `[137490972672, 69632, 0, 137491111952, 137491177488, 0]` (mprotect over69632bytes/17pages, protection0). At guest wall164.438365216s, CPU2's worker records settlement_failed/Budget. Diagnostic reserved_ns=2000000, actual_ns=2786089, settled=2, vm_stage=2, vm_result=1, continued=1; setup_ns7036 and before_settle_ns2784414. The total worker dispatch exceeded its reservation by786089ns (39.30%). Stage2/result1 describes the latest VM continuation's Complete result; it does not turn rejected D01 settlement into a successful guest return. The dynamic last_result still retains the earlier137489285120 value.

Worker identity is thread258/generation1, dispatch1552204, expected/observed epoch1, quarantine mask6, active mask8. UART ends `PANIC_STOP g=1 o=2 a=f u=0`. These are location/evidence facts; identifying the exact expensive function needs source-path analysis.

The independent diagnostic step began05:54:50.895 UTC and emitted its completed context05:57:37.030 UTC, approximately166.14 seconds of host step time. Its164.438s worker wall timestamp is separately reported above; neither value is the360s deadline.

| UART timing | Standard | Extended |
|---|---:|---:|
| Media Recovery batches |453 |456 |
| Accounted media CPU ns |2014199926 |2026712057 |
| First resident progress epoch |478 |480 |
| Approximate first progress wall |47.8s |48.0s |
| Last resident progress epoch |1198 |1644 |
| Printed FILE batches |328 |475 |
| Printed FILE CPU ns |658959768 |946387109 |

## Identity and original bytes

GitHub artifact16602350569,47,999,887bytes, ZIP SHA-256 `ee47cd407e62bf3c5ca906a7b8eb5e3445bbf6d0158e201c32d4c6701ade7592`, downloaded once as native-dynamic-sdk-9e0824d4.zip.129 files /27,882,021bytes were extracted. QEMU's116,723,160bytes remain in the verified ZIP, streamed SHA-256 `3d18d3befd20732ff62b6d9f8512acf010d28de4cd81edf58c9060632ff9a296`; no large raw disk expanded.

identity-audit.json records35 successful identity/integrity checks: source/tree, source-manifest digest, kernel and streamed QEMU, unchanged standard summary/run hashes in the extended context, official check_extended_run scope and fixture/oracle identity, UART/capture hashes. This audit grants no runtime acceptance. artifact/git-source-audit.json separately verifies all3393 source-input entries against immutable9e Git blobs, with0mismatches. Subsequent uncommitted worktree test/workflow edits are deliberately irrelevant to this audit.

Context SHA-256 values:

- Original summary:1a7eecfafe51026b229eaf94a8263a2c90b946b224daf2e8fe8fb044eaf7622f
- Original run:be763e3a52d2b4836c85d1b09864208690fbe4d8c7a17c1b11b0241e281351af
- Extended run:ab2c5dcc4cd17a85e72bcb1e48799a919b50ec3a8322b46d932ef70b7e65bd03

## Common Process and supporting CI

Exact-head push foundation https://github.com/cyllor/CyxiaOS/actions/runs/48937831039 : source-and-host150515345146, native-build150515345372, native-window150515345420 all SUCCESS.

Linux process native https://github.com/cyllor/CyxiaOS/actions/runs/48937834905 , job150515357471, SUCCESS. Its actual checkout is PR merge32df33a10d8e1919a0f48ba09f4e403228674f22, whose GitHub commit API confirms the same cf18 tree and parents3d694279 +9e0824d4. This is a same-tree merge success, not an exact-head checkout claim.

Native owner https://github.com/cyllor/CyxiaOS/actions/runs/48937834969 attempt1 completed with8FAIL/3SUCCESS. Original identities and steps are retained in owner-attempt1-jobs.json. Console JSON summaries retain their exact integer text; they are labeled summary-from-job-log rather than raw artifact receipts.

| Case / job | Attempt1 result | Specific evidence |
|---|---|---|
| host-contracts150515357805 |FAIL |325Python tests;2failed in test_parallel_vm_refusal; stale immediate-accepted assumptions prevented reaching original negative-control checks |
| runtime-continuation150515358027 |PASS |Actual native receipt source9e/treecf18 |
| jit-tombstone150515358006 |PASS |Actual native receipt source9e/treecf18 |
| provider150515358201 |SUCCESS |Workflow native case completed |
| runtime-fork150515358025 |FAIL |SECURE_DEGRADED during media startup; Process report/diagnostic still entirely zero; details below |
| runtime-parallel150515358078 |FAIL |Timeout after CPU3 child D01 Budget at43.152061264s;2511654ns /2000000ns; child exit125 |
| runtime-fork-vm150515358035 |FAIL |Protected Linux process capture deadline |
| runtime-thread150515358099 |FAIL |Protected Linux process capture deadline |
| jit150515358050 |FAIL |Protected Linux process capture deadline |
| runtime-arena150515358133 |FAIL |arena EL0 assertion or conservative close:125 |
| provider-dynamic150515358238 |FAIL |Before guest/QEMU build: chromium_cxx.fetch HTTP500 |

Parent aefd owner run48934837948 already failed thread/fork-vm/jit/parallel/arena; this is context, not proof of identical causes and not an exemption. Parent fork passed while R4 fork failed, but R4's raw capture establishes that its failure occurred before Process initialization.

The root authorized and requested only provider-dynamic's HTTP500 rerun after attempt1 reached terminal state. Attempt2 provider-dynamic job150518345058 completed PASS, confirmed by06:04:18UTC. Its console summary binds exact source9e/treecf18, guest_execution=true and inputs_unchanged=true. Protected report is state4/exit0/VM-pages0/reservations0; runtime and JIT reports are PASS. The exact console JSON is retained in provider-dynamic-attempt2-summary-from-job-log.json, preserving integer text.

The overall owner run attempt2 remains completed/FAIL because other original failures remain. Attempt2 API includes inherited completed records with new IDs; these are not evidence that the other jobs reran. The original HTTP500 failure and complete attempt1 matrix remain intact in separate files.

## Runtime-fork: startup failure, not executed Process regression

Original artifact16600498934 is under runtime-fork/. ZIP42,880,737bytes, SHA-256 `92ca73a62045200e1c045b71ec7bd2dff6588276a299b15590c366e5c2333516`.76files /9,324,535bytes extracted; QEMU remains in ZIP.

The raw60-second-cap receipt reports SECURE_DEGRADED, and all12 protected report fields plus all9 worker diagnostic fields are zero. UART first shows BOOT_RECONCILE_REFUSED b=6, recovery chain records, then `V020_SIGNED_RESIDENT_OVERRUN a=0 b=10411017 c=8000000` and `SECURE_DEGRADED reason=signed_roles_fenced`. Thus CPU0 Recovery spent10.411017ms against8ms before the owner initialized. Block observerv2 is frozen at sector21376/part3, with7.945645ms CPU between the preceding checkpoint return and callback entry. This does not identify the instruction responsible for that interval.

Runtime-fork's3393 manifest files match immutable9e Git blobs, and18 identity/raw-integrity checks passed. Both original failure and later same-case outcomes must remain distinct.

This monitoring/review task did not modify main source or trigger any workflow rerun.
