# Local native build evidence — v12 fixes

**Final v5: four compile/sign/input profiles PASS. No Guest was run.**

These are local dirty-worktree builds with a reused Cargo target and PUBLIC test signatures. They are not an exact committed `native_ci.run`, production admission or a Guest success claim. The earlier Actions Guest failures remain separate evidence.

| Case | Runtime wire | KernelMetadata bytes | VM metadata bytes | Signed ELF SHA-256 |
| --- | ---: | ---: | ---: | --- |
| runtime-fork | 128 | Not declared by this profile | 38720 / 65536 | `76bc0b9202c87b52b3bb6973900255e4ab1d7afd913125945304718a30908f57` |
| runtime-parallel | 128 | 244202 / 524288 | 38768 / 65536 | `93e2a253f71a057f5348596b443d1346b65409c075b564ccbb5f4d69e4cae9b5` |
| runtime-fork-vm | 128 | 468850 / 524288 | 342952 / 458752 | `8c3a9bdea6955d64e88ce7928406d0531db0f50164c1234dcb671540225ddbad` |
| runtime-arena | 256 | 512171 / 524288 | 362424 / 458752 | `371e13e3f59bd607a3331e668f99b00f3818af4757d9f49c443b97b77652d2f6` |

The base native-owner profile does not declare `V0303_KERNEL_METADATA_REPORT`: the production declaration in `signed_resident.rs` is enabled only for parallel or browser-capacity profiles. The other three profiles are measured from their actual linked symbol and retain the 524288-byte limit. Arena leaves 12117 bytes of headroom.

Each `v5/<case>/summary.json` and `linked-layout.json` is directly reviewable. `index.json` records the exact ELF identities, raw-file manifests and archive hashes. All four final configurations used the same 2784 frozen code inputs. Complete before/after repository manifests and permitted metadata/document differences are retained in the archives.

## Earlier rounds

- **v1-unsigned-input-check:** Unsigned compilation passed; strict embedded-input validation rejected the lifecycle-unsigned ELF. Original failure logs remain unchanged.
- **v2-signed-layout-check:** Signed build and signature/input checks passed; the initial measurement script incorrectly expected a KernelMetadata symbol in the base profile. Its original FAIL is retained, followed by read-only post-validation of the same saved ELF. The initial host extraction failure and corrected regression are also retained.
- **v3-source-freeze-change:** Compile, signing and inputs passed, but a concurrent CPU-guard source change correctly invalidated the round. The overall FAIL and exact before/after differences are retained.
- **v4-before-endpoint-fix:** Three configurations passed against the pre-endpoint-fix source. The parent requested a source revision; arena was cancelled before preparation with exit 75, not a compiler failure.

## Archive integrity and omitted outputs

The `.tar.xz` files contain unmodified original command logs, receipts, source patches/manifests, PUBLIC signed catalog inputs and lifecycle messages/signatures. The v1 archive also contains the original Actions E0599 compiler log; v2 retains the initial host extraction failure and its corrected regression.

Each archive uses sorted paths, mtime/uid/gid zero and fixed modes. Its raw-file manifest gives each member's original byte count and SHA-256. Every archived member was read back and checked against that manifest. Large kernel binaries are represented by their exact hashes; generated raw disks and compilation caches are excluded. Small ELF catalog inputs are retained because their exact signed bytes are part of the input evidence. No download credentials or signed download URLs are part of these local build records.
