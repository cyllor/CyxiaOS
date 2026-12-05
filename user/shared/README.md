# Native user boundary

The six runtime images share algorithm and protocol code. `calls.rs` selects
actual instructions for the compiled target; it does not translate ARM code or
expose a kernel exception frame.

| Value | AArch64 | x86-64 |
| --- | --- | --- |
| Entry | `extern "C" _start`, SP aligned to 16 | SysV `extern "C" _start`, RSP modulo 16 = 8 |
| Entry arguments | x0, x1, x2, ... | rdi, rsi, rdx, ... |
| Call instruction | `svc #NUMBER` | `int 0x80` |
| Logical call number | SVC immediate | rax, retained on return |
| Five argument slots | x0, x1, x2, x3, x4 | rdi, rsi, rdx, r10, r8 |
| Operation selector | x8 | r9 |
| Four result slots | x0, x1, x2, x3 | rdi, rsi, rdx, r10 |

This x86 boundary is a Cyxia native ABI, not Linux syscall compatibility. The
kernel must initialize all enabled register state and provide private guarded
stacks. An x86 entry stack can reserve an eight-byte zero return sentinel below
the aligned stack top. Entries never return normally.

The adapter conservatively declares the C volatile-register clobbers, accesses
memory, and makes no claim that flags survive a call. `release_shared` publishes
volatile shared data before its completed sequence. `fault` emits a real target
synchronous fault for service retirement probes.

`python3 -B user/build_runtime.py --arch x86_64 --output NEW_DIR` builds the
five single-device images and inspects the emitted ELF machine, entry, segment
bounds and permissions. The private output directory contains `user-images.json`
version 2, which binds the source, toolchain and images. The command uses the
shared native lease and reports `BUILT_NOT_RUN`. Run it with the controller's
compiler grant and a stable source checkout.

Select `--arch aarch64` for the AArch64 build. Protocol tests that specify the
ARM ISA continue to describe ARM fixtures. Live placement requests and quotes
use the emitted ELF machine number. Reproduce the historical six-image profile
at its original source revision.
