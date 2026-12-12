# Fixed-input native VM preflight r4 — startup terminal failure

This is one independent local standard native run of commit `67e12acc6e904df999d948a480bafae4c2930f90`, tree `cf18df0b43812c7c9558fe82c1561fa5a24efbe4`. It does not establish loader/main success and does not test the two merged VM fixes: startup stopped before the protected Linux process or dynamic report initialized.

## Execution and identity

The complete `native_dynamic_sdk_ci.py run` driver used the original 120-second guest deadline, fixed Rust 1.95.0, materialized Chromium target SDK, separately verified Debian runtime loader/libc, and the same patched QEMU as earlier runs. Both unsigned and signed release builds, lifecycle signing, SDK/runtime verification, cross-link probe and fixture preparation completed successfully. The guest step completed with return code 1; QEMU exited 0 after controlled stopped capture.

At post-run verification, HEAD/tree matched the recorded identity, the worktree was clean, and all 3,393 source input digests matched `source-inputs.json`. No budgets, permissions, workload oracle, ABI errno or timeout were changed for this run.

| Artifact | SHA-256 |
|---|---|
| Signed `kernel.elf` | `fcbb8617e55dfe7264a54e371ed758fec7002f7001b754d08c917af05cec4f07` |
| QEMU binary | `346f881c2fedb7874662f74bce8ab27206575d2706fc7f74dc95c853386b4bc8` |
| `summary.json` | `68fdc901aa6d168783206f56c53b1b6199c028cb57e1daa3a17d321532b032de` |
| `guest/run.json` | `a6eaa458f3ff994312749b3ff5400740de250d06978575f1cf34a7603b51a1e1` |
| Raw CPU0 budget trace | `fdc20f60c1fc191205c9c08053609068f6e137b98897c5268b22c3be03c89614` |

The original per-command stdout JSONL and stderr logs, combined driver output, signed kernel, source manifest, fixture signatures/bundle, sparse seed/runtime disks and raw stopped guest observations are retained. `source-context/` contains the four exact source files used to interpret this failure; their hashes were checked against the recorded manifest before copying.

## First fault and bounded inference

Validated UART terminated with `SECURE_DEGRADED`, reason `signed_roles_fenced`, during startup. The first CPU0 resident fence observation is frozen and complete: actor 0 / Recovery consumed **13,715,712 ns against 8,000,000 ns prepaid**. Its last accounted wall timestamp is **8.214427584 s**. This is a terminal budget failure, so the independent 360-second diagnostic was **not** run.

The CPU0 trace is an **unsealed raw prefix**, not a sealed acceptance witness. It contains 411 nonzero rows. Row 409 ends at CPU 352,768,997 ns; Recovery row 410 ends at CPU 366,484,709 ns, giving the same 13,715,712 ns as the first fence. The final grant deadline was 8.250346288 s, so its CPU limit failed before its wall deadline. Existing `Budget::settle_observing` checks actual CPU against the prepaid grant and retains the existing fail-closed result.

The block observer is v2, frozen after the checkpoint refusal: read operation, first sector 5536, completion part 5, outer phase `copy_after`, checkpoint ordinal 162, poll ordinal 0, driver stage 0. Those ordinals are diagnostic counters, not request identities. Part 5 and this phase correspond to `scratch_blk::read_zero_batch`: the bounded scan completed, `Work::Copy` was recorded, and the final checkpoint refused before completed-token acknowledgement. The ordinary two-chain `complete` path cannot have part 5.

| Recorded CPU interval | Duration |
|---|---:|
| Entire last `Work::Copy` bracket | 35,871 ns |
| Previous successful checkpoint return → refusal entry | 10,030,012 ns |
| Previous successful checkpoint return → Copy end | 2,333 ns |
| Copy end → refusal entry | 10,027,679 ns |
| Refusal callback bracket | 25,817 ns |

The 10.03 ms interval therefore cannot be attributed to the 256-byte scan merely because the observer says `copy_after`. The Copy-end sample precedes observer publication and the next callback-entry sample. There are no instruction/PC sub-samples within that interval. These observations locate the interval; they do not identify a specific costly instruction, establish an MMIO cause, or justify enlarging a budget.

The latest quiescent wait cost was 29,366 ns; the maximum recorded wait cost was 381,028 ns, with no wait fault. This sample does not reproduce the earlier Coordination idle failure, the earlier capacity retry interval, the earlier Supervisor failure, or the earlier Linux VM worker overrun. Those are separate runs and cannot be combined into one causal trace.

On refusal, `drive_metered` follows its existing budget-fault path: it fences and retains pending device custody for recovery. UART reports pending recovery chains. The diagnostic does not assert successful recovery or erase outstanding DMA ownership.

## Dynamic-runtime acceptance remains open

`native-dynamic-sdk.bin` and the protected process `report.bin` are all zero. The dynamic worker observer is empty. Thus this run has no observed actual loader first PC, no `cyxiaos-sdk:7\n` main witness, no actual successful exit and no proof of complete resource retirement. Zero-valued uninitialized fields must not be interpreted as a zero exit code or completed cleanup.

The VM capture/defer and reverse-leaf validation changes compiled in the signed kernel. Their host behavioral evidence is separate. This early startup failure neither proves nor disproves whether those changes resolve the previously observed loader munmap worker budget failure. The unchanged target acceptance criteria still require the actual loader entry, real loader/libc execution, exact main output, exit 0 and all final resource counters drained.

`analysis-first-fault.json` contains decoded/raw relationships and `analyze.py` documents the checks. The script intentionally requires the exact source commit and clean source input manifest; it is not a decoder for a later modified tree. `SHA256SUMS` and `artifact-sha256.json` bind the retained files, including sparse disk logical contents.
