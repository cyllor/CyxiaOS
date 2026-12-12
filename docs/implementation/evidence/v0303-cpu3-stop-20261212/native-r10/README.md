# Native R10 failed capture

This archive preserves the original standard native dynamic SDK failure. It is
raw diagnostic evidence, not a runtime PASS or production acceptance.

- Immutable source commit: `8ea223ae9d74915aadf060a701a6c7b156a19afc`.
- Immutable source tree: `6e903dc143ad0f72eafba391e81f6716cfa896ab`.
- Standard guest deadline: 120 seconds; observed result: **FAIL**.
- Terminal marker: `SECURE_DEGRADED`, phase `before_linux_retirement`.
- The 360-second extended diagnostic was **NOT_RUN**. This terminal failure is
  not the clean standard timeout required for extension.
- Source manifest SHA-256:
  `32ae96b845713df379134f55f79c21da13b25778da4802b36e0982f35f04c7ea`.
- Excluded kernel ELF: 3,065,696 bytes, SHA-256
  `33d16d70f99604a2c13d7f2e6d9f3d35702034d063dfba4dcb9dde79ebc71872`.

`native-manifest.json` maps each original trial-relative path to its stored
path, original byte count and hash, stored byte count and hash, and verified
reversible encoding. Binary captures remain unchanged. Text, JSON, JSONL,
source and patch files use deterministic gzip with no filename and mtime zero.
The register text is also compressed because its original CRLF/trailing
whitespace must be preserved exactly. Decompression returns the original bytes;
no JSON rewriting, newline normalization or log filtering was performed.

The kernel ELF, seed/disposable disks, toolchain and any private keys are not
included. Source identities and reversible archive checks establish which
bytes were retained; they do not independently establish a root cause or
successful execution. Later first-fault analysis is a separate artifact.

`INDEPENDENT_R10_FAILURE_REVIEW.md` and its JSON companion record the subsequent
read-only source/ELF/QMP analysis. `analysis-manifest.json` identifies those
unaltered analysis files and binds them to the raw evidence manifest. Their
stage inference does not turn the unfinished trace into a sealed success
receipt. The raw payload manifest remains unchanged.
