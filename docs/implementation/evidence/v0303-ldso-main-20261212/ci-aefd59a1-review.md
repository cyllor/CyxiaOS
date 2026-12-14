# aefd59a1: standard timeout and extended CPU2 budget failure

Source commit: `aefd59a196103cf713d30512b4e0d46aad03754f`.
Exact source tree, confirmed by source.txt and native receipt: `871e878b8665514dc0a8c84535ee4774277c127a`.
PR: https://github.com/cyllor/CyxiaOS/pull/316

## Final CI observation, 2026-12-12 05:23 UTC

- Native dynamic run: https://github.com/cyllor/CyxiaOS/actions/runs/48934837940 ; job `150505535971`.
- API head SHA matches the exact source commit above.
- Step 4, `Verify dynamic authority, raw-report and CI rejection paths`, succeeded. The early CDCF prelink is at the end of this step, so step 3 alone would not have proved it.
- Step 6, pinned QEMU build, succeeded.
- Step 7 failed on the standard 120-second clean capture timeout. Unsigned build, lifecycle signing, and signed build all completed successfully before actual guest execution.
- Step 8 ran a fresh independent extended diagnostic. It failed with a guest PANIC_STOP at approximately 163.025 seconds, before its 360-second cap. The outer step completed after recording returncode 1; the original job remains FAIL.
- Exact-head push foundation run: https://github.com/cyllor/CyxiaOS/actions/runs/48934833757 . Jobs `150505522455` (`native-window`), `150505522660` (`source-and-host`), and `150505522699` (`native-build`) all succeeded.

## Verdict rules

The standard run has a 120 second capture deadline. A fresh, separate 360 second extended diagnostic is permitted only following a clean standard timeout. It never qualifies for standard CI success, and the original failing job must remain failed. A panic/terminal failure must skip extended execution. Host gates and native compilation are supporting evidence; they do not establish `ld.so + libc -> main`.

## Separate native receipts

| Evidence | Standard trial | Fresh extended diagnostic |
|---|---|---|
| Receipt | artifact/trial/guest/run.json | artifact/extended-diagnostic/run.json |
| Kind | NATIVE_QEMU_DYNAMIC_SDK_EXECUTION | NATIVE_DYNAMIC_SDK_EXTENDED_DIAGNOSTIC |
| Status | FAIL | FAIL |
| Capture deadline | 120 s | 360 s |
| Error | protected Linux process did not retire before the capture deadline | guest reported PANIC_STOP during before_linux_retirement |
| Guest/QEMU started | true | true |
| QEMU exit | 0 after host capture | 0 after host capture |
| Last worker diagnostic wall | 120.020747568 s | 163.025326320 s |
| Dynamic phase | 2 | 2 |
| First PC / loader entry | 137472619136 / 137472619136 | same |
| Expected app entry | 137455798272 | same |
| Verified / FILE-read / mapped masks | 7 / 7 / 7 | 7 / 7 / 7 |
| Dynamic read / map calls | 2782 / 178 | 7408 / 468 |
| Last syscall | 222 (mmap) | 215 (munmap) |
| stdout / stderr bytes | 0 / 0 | 0 / 0 |
| Live FD / lease / reservation | 4 / 6 / 3 | 4 / 6 / 3 |
| Dynamic pending | 1 | 0 |
| FILE issued / admitted / completed / ACK | 10307 / 10307 / 10307 / 10307 | 14933 / 14933 / 14933 / 14933 |
| FILE state | queued/read; fetching=1 | ready/read; fetching=0 |
| Resident fence observation | empty | empty |
| CPU2 worker fault observation | empty | frozen settlement_failed / Budget |
| Protected report | state2, exit sentinel, pending_resumes1 | state4, exit125, pending_resumes1 |
| UART lost / corrupt / pending bytes | 0 / 0 / 0 | 0 / 0 / 0 |

Neither receipt establishes main or successful process retirement. The extended state4 report with exit125 is a failed retirement. The outer VM-page count 0 must not hide the dynamic report's 4 FD, 6 leases, and 3 reservations. Both failure receipts retain control_plane=UNVERIFIED and production_acceptance=false.

In the extended capture, report-latest.bin is an earlier state3 sample; report.bin is the state4 sample equal to run.json.last_report. Do not substitute the earlier sample.

## Specific extended failure

At guest wall 163.025326320 s, CPU2's worker observation records settlement_failed/Budget for thread258, generation1, dispatch1924777. Expected and observed epoch are both1; quarantine mask6, active mask8. The simultaneous diagnostic records reserved_ns=2,000,000, actual_ns=2,372,038, settled=2, vm_stage=1, vm_result=-11, continued=0. This is 372,038 ns (18.60%) above the 2 ms worker reservation. It is a CPU2 worker settlement failure, not a CPU0 idle/fence failure.

The last syscall is215 with arguments [137491116032, 61456, 137489285120, 137491111952, 137491177488, 0]. The last result still equals137489285120 from the preceding operation, and unmap_diagnostic.recorded=false. This locates the failure around entry to munmap but does not prove which instruction consumed the CPU or that munmap completed.

UART ends with `PANIC_STOP g=1 o=2 a=f u=0`. CPU2 terminal record is sealed, kind16, reason1396834305, ELR=0xffffffc04048d4e8, ESR=0x56000000, FAR=0x2000000028. Other CPUs have stop-follower kind133. The retained 128-byte CPU2 stack sample is raw bytes, not a backtrace.

## Timing and throughput

The standard cross-link/sign/run step spans 05:17:20.227628 to 05:20:12.843090 UTC, about172.615 s including builds and signing; it is not guest elapsed time. The fresh diagnostic step spans 05:20:12.846927 to context output at05:22:57.599 UTC, about164.752 s host step time. The last worker diagnostic is163.025 s and last resident progress epoch1630; the diagnostic did not reach its360 s cap.

| UART observation | Standard | Extended |
|---|---:|---:|
| Media Recovery batches | 442 | 446 |
| Accounted media CPU ns | 1,964,211,874 | 1,981,918,159 |
| Logical media read/write/flush | 8414 / 6 / 2 | same |
| Media published/completed | 16842 / 16842 | same |
| First resident progress epoch | 466 | 470 |
| Approximate first progress wall | 46.6 s | 47.0 s |
| Last resident progress epoch | 1198 | 1630 |
| Printed FILE batches | 330 | 475 |
| Printed FILE CPU ns | 636,171,884 | 944,784,703 |

This standard sample's media startup and ACK throughput are near the older687dea3 sample (431 media batches, first progress45.5 s, 10362 ACK at120 s), rather than the1d5e97d1 slow-start sample (1041 media batches, first progress106.9 s, 1033 ACK at120 s). Different workload stages and host execution costs prevent attributing the whole timing change to one source change. The extended run shows continued loader progress and then a distinct CPU2 budget failure.

## Original artifact and integrity

GitHub artifact16600576030 was downloaded once. ZIP bytes48,001,609; SHA-256 `d949811838053ca4e09f8e281b9935e805e53fc8ca3793ed0884e411faa2e6a3`. The original ZIP is native-dynamic-sdk-aefd59a1.zip;129 files /27,859,578 bytes were selectively extracted under artifact/.

The116,722,936-byte QEMU binary stays in the verified ZIP. Its streamed SHA-256 is `768bdb75f8a8f5f8a382ba0267310f56b963a2e60ff82ed5aeb278e794cef372`, equal to both receipts. No large raw disk was expanded; compressed original seed and disposable disks remain available.

audit_identity.py and identity-audit.json record35 identity/integrity checks: exact source/tree, source-manifest digest, immutable original summary/run context hashes, extended receipt hash/scope, the published-source check_extended_run, actual kernel and ZIP QEMU identities, UART and terminal/stack/startup/trace hashes. These checks do not grant runtime acceptance.

- Original summary SHA-256: c6299f9ad4ab6db97c6a471a89cc4ea95c58679f3d26cde7c5ddbbd85bd0f69c
- Original run SHA-256: 93de07b9e300cda9622c87e996dda934d53324a75ea6da9683d61cec6f6f0e64
- Diagnostic run SHA-256: 0f88ebf988e480ba087aa50cb10ac554a3806823686376f2d30ee38f9933c3c1

Main-repository sources and workflows were not modified by this monitoring task.
