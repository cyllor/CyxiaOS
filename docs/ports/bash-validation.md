# Bash port: validation evidence

Evidence recorded: 2026-12-08 (Asia/Shanghai).

The final x86 candidate kernel in `artifacts/bash/native-build-04` passed all six
independent C prerequisite probes and all twenty fixed Bash behavior cases in
real QEMU guests. The six probes are `RUNTIME_QEMU` evidence; the Bash suite is
`NATIVE_QEMU_X86_LINUX_PERSONALITY` evidence. Both exercise the bounded static-musl
Linux personality, with GNU Bash 5.3.20 as a real source-rebuilt executable.
The C probe is a libc client; it does not implement, emulate, or replace fork,
exec, FD operations, or signal delivery.

The independent AArch64 CPU0 legacy fixture also passed six C prerequisites
and all twenty fixed Bash cases, recorded as `NATIVE_QEMU_AARCH64_LEGACY`.
Its source map matches the x86 build; its kernel, catalog, profile and native
captures are separate. The ARM results are detailed at the end of this document.

The mechanism contract is [bash-process-v1.md](bash-process-v1.md). The table
below separates the evidence sets. The completed bounded cases do not establish
interactive Bash, general Linux compatibility, or unified-production acceptance.

| Evidence set | Recorded status | Evidence / remaining entry |
| --- | --- | --- |
| Final x86 C prerequisites | **PASS, 6/6**, six fresh VMs | [Summary](../../artifacts/bash/native-probe-04/summary.json), using `native-build-04` |
| Final x86 Bash behavior suite | **PASS, 20/20**, twenty fresh VMs, no skipped cases | [Report](../../artifacts/bash/native-bash-suite-04/report.json), using the same `native-build-04` |
| Final AArch64 C prerequisites | **PASS, 6/6**, six fresh VMs | [Summary](../../artifacts/bash/native-arm-probe-02/summary.json), isolated CPU0 legacy fixture |
| Final AArch64 Bash behavior suite | **PASS, 20/20**, twenty fresh VMs, no skipped cases | [Summary](../../artifacts/bash/native-arm-bash-suite-02/summary.json), same independent ARM kernel |
| Interactive Bash and production integration | **NOT_RUN** | Outside the accepted scope of the bounded C and Bash cases |

## Frozen x86 inputs and build

The build used `os-runtime,ported,large-memory,v0302-candidate`, with
`CYXIA_CONTROL_PLANE=off`, four CPUs and 1024 MiB RAM. The complete catalog was
`artifacts/bash/guest-catalog-full-01`: static Bash, the semantic C probe, the
SDK probe, and the fixed Bash suite scripts. Its
[guest-suite-inputs.json](../../artifacts/bash/guest-catalog-full-01/guest-suite-inputs.json)
records 24 embedded input files. The final suite report separately records the
actual execution of every fixed script.

The existing `large-memory` feature initializes the native memfd owner used by
the sealed here-document fallback. It selects a 4096-page (16 MiB) private
anonymous window at `0x04000000` and a 16 MiB shared backing pool; it does not
raise the 8 MiB per-object memfd limit or bypass admission. The ELF profile
remains `legacy`: image window `0x01000000..0x02000000`, stack base `0x03000000`,
64 stack pages, and a 4096-page image pool per slot. The
[final large here-document capture](../../artifacts/bash/native-bash-suite-04/large_heredoc/serial.raw)
records the boot profile and initialized shared owner. A `ported`-only kernel
has a different resource profile and cannot inherit this twenty-case verdict.

The strict build producer and the probe verifier checked source, producer and
catalog identities before and after their work. The final probe includes the
process-group/session inheritance assertions and the final kernel retirement
fixes. The Bash verifier also binds its transitive producer sources and rejects
source/catalog/producer drift. Earlier build01/build02/build03 results are preserved as
history and are not substituted for this build.

| Identity | SHA256 |
| --- | --- |
| Compiled-source map | `b32fc4e0242cc4c772c6ff2385ce3cc809be7f64f898b683c0eb2aac3ae8a9b2` |
| `native-build-04/build-manifest.json` | `46bf24a86f186bf3d0493769802d126cb706ddfed8c6a5bb60c78a99fe8bed18` |
| `native-build-04/kernel.elf` | `a958b6a0c1becafcb84398deee652392eda386cb1f8e90a18d8f5551e5ed4860` |
| `native-build-04/boot.bin` | `d2b245dc264b50cb292120cd3b48e3fd78b546de45da087fb69e5cd61f371eab` |
| Embedded Bash ELF | `34de9eea02247bf29179804ec9d59096518cc41f706b729f7a56acd7fbd229c5` |
| Embedded `bash-probe.elf` | `334121dedee0c375abac01748d3471cc0d8b9f99638bcdeb2b1606b882695a8a` |
| `user/ported/bash_probe.c` | `192ee69c36f3634ae8192c5a7257878c730798d33af55cc81b6add5bb50f833a` |
| `native-probe-04/summary.json` | `be839d87fdd1a8d10338c1453513d2aedea141c48c47ef0b0241d8dca573cdf0` |
| `native-bash-suite-04/report.json` | `c9a93b1448071f5c2e9a37a581d55bfc7a313d5499159d1c6487d16b9f6af4f3` |

The authoritative full mappings, compiler identities and input hashes remain in
the [build manifest](../../artifacts/bash/native-build-04/build-manifest.json),
[build log](../../artifacts/bash/native-build-04/build.log), and
[probe summary](../../artifacts/bash/native-probe-04/summary.json). The exact C
source is [user/ported/bash_probe.c](../../user/ported/bash_probe.c).

## Six x86 native prerequisite cases

Every case starts a new VM and executes the same embedded probe with a distinct
`--case` argument. Self-exec cases receive `--self /bin/bash-probe`. Native
launches do not pass the optional host-only alarm argument; the host runner
bounds guest observation independently.

| Case / shell alias | Actual assertions | Raw guest evidence |
| --- | --- | --- |
| `fork-wait` / `bash-probe-fork` | Child sees the inherited stack value, global, TLS and 8192-byte malloc contents. Child changes each; parent observes its original values after a real wait and child exit code 37. Child pgrp/sid queries match the parent's inherited identity. | [serial.raw](../../artifacts/bash/native-probe-04/fork-wait/serial.raw) |
| `exec` / `bash-probe-exec` | ENOENT and ENOEXEC leave the old image running. The failed exec preserves PID and local state; the existing invalid executable test also preserves its CLOEXEC FD and readable data. Successful self-exec checks PID, pgrp, sid, literal argv and replacement environment. | [serial.raw](../../artifacts/bash/native-probe-04/exec/serial.raw) |
| `cloexec` / `bash-probe-cloexec` | Successful self-exec closes the CLOEXEC pipe writer, preserves the reader and already-written data, and observes EOF after the last writer is gone. | [serial.raw](../../artifacts/bash/native-probe-04/cloexec/serial.raw) |
| `ofd` / `bash-probe-ofd` | Child reads `A`, changes its private FD_CLOEXEC bit and closes its descriptor. Parent descriptor/flags remain valid; its next read is `B` and shared OFD offset is 2. Child exit code is 39. | [serial.raw](../../artifacts/bash/native-probe-04/ofd/serial.raw) |
| `pipe` / `bash-probe-pipe` | Closing one writer alias does not cause early EOF; nonblocking read returns EAGAIN while another writer exists. Closing the last writer yields EOF. With SIGPIPE ignored and no reader, write returns EPIPE. | [serial.raw](../../artifacts/bash/native-probe-04/pipe/serial.raw) |
| `signal` / `bash-probe-signal` | Blocked SIGUSR1 does not run the installed handler. Unblocking delivers exactly once; the original mask and action are restored. | [serial.raw](../../artifacts/bash/native-probe-04/signal/serial.raw) |

The validator requires one genuine ELF launch, exactly one correct case PASS
line, and a subsequent zero exit for the same PID. A marker by itself cannot
pass. All six parent processes were PID 1 and reported `Exited code=0`.

After each exit, the validator checked the parent and every process row still
visible at the `posix list` boundary, including children. Each row showed
`state=Exited`, `image_pages=0`, `image_free=4096`, `heap_pages=0`,
`heap_free=4096`, `heap_allocations=0`, `heap_largest_free=4096`,
`thread_count=0`, `esr=0`, `far=0`, and native `free_pages=64`.
The global OFD snapshot had `live=0` and `references=0`. The parent must exit
zero; intentionally nonzero child results such as 37 and 39 are preserved.
These are observations of the visible bounded runner records, not a claim
that a reclaimed/reused historical PID remains individually inspectable.
These checks cover the exercised successful lifecycle and ENOENT/ENOEXEC
failure paths. They do not claim native fault-injection coverage of every page
allocation, page-table publication or postcommit invariant failure.

Each case directory also preserves `result.json`, `commands.json`,
`qemu-command.json` and `qemu-stderr.log`. The aggregate summary includes
per-process reclamation records, raw serial hashes and QEMU identity. The
per-case directories are siblings of the raw links in the table above.

## x86 CPU execution and control-plane boundary

The actual launch used four vCPUs, 1024 MiB RAM and multithreaded TCG. The QEMU
version reported `10.2.2 (v10.2.2-dirty)`; its actual executable and firmware
hashes are recorded in each result. This evidence does not describe an
unmodified upstream QEMU binary.

The following counters are the captured `USER_BSP` / `USER_AP` receipts, not a
prediction from the configured CPU count. Each cell is `enters / syscalls`.

| Case | BSP / CPU 0 | AP / CPU 1 | CPUs 2 and 3 | Faults on all CPUs |
| --- | --- | --- | --- | --- |
| `fork-wait` | 31 / 31 | 3 / 3 | 0 / 0 each | 0 |
| `exec` | 40 / 40 | 0 / 0 | 0 / 0 each | 0 |
| `cloexec` | 21 / 19 | 0 / 0 | 0 / 0 each | 0 |
| `ofd` | 26 / 25 | 3 / 3 | 0 / 0 each | 0 |
| `pipe` | 22 / 22 | 0 / 0 | 0 / 0 each | 0 |
| `signal` | 14 / 14 | 0 / 0 | 0 / 0 each | 0 |

The probe observer verified control-plane state `off` and nonzero BSP user
execution. The selected `v0302-candidate` feature admits CPU 0 in the existing
parallel user phase. An `os-runtime,ported` build without that feature is a
different composition and cannot inherit this observation.

This is not G0/G1 or unified-production architecture acceptance. In the
current composition,
[`process_dispatch_policy`](../../kernel/src/desktop/user.rs) and
[`Runner::prepare_job`](../../kernel/src/desktop/user/parallel.rs) still call
existing local `cyxia_ai_runtime` policies. `CYXIA_CONTROL_PLANE=off` does not
prove that every LAC responsibility has moved to the unified native owner or
that every model dependency is disabled. The accepted architecture remains
unified CPU scheduling with an optional control plane; this experiment does
not establish a fixed control CPU as a design requirement. The prerequisite
summary keeps
`architecture_gate_passed=false`, `production_verified=false`,
`formal_verdict=false`, and `full_bash_verified=false`. Passing the separately
defined twenty-case noninteractive suite does not turn those broader gates
into acceptance claims.

## Reproduce without overwriting evidence

Run from the repository root with the same provisioned Rust 1.95.0, Clang,
static-musl SDK and QEMU environment. In this workspace that environment is
provided by `../analysis/toolchain/env.sh`; it is a session provisioning file,
not a repository dependency to assume on another machine. The existing
catalog must be preserved with its input hashes.

Use fresh output directories. The commands below are a replay recipe, not a
claim that these example replay directories have already been produced:

```sh
source ../analysis/toolchain/env.sh

CYX_BASH_REPLAY_BUILD=artifacts/bash/native-build-replay-01
CYX_BASH_REPLAY_PROBE=artifacts/bash/native-probe-replay-01
CYX_BASH_REPLAY_SUITE=artifacts/bash/native-bash-suite-replay-01
CYX_BASH_REPLAY_CC=/tmp/cyxia-bash-toolchain-1049/bin/clang

CYXIA_CONTROL_PLANE=off python3 tools/os_x86.py build \
  --output "$CYX_BASH_REPLAY_BUILD" \
  --ported \
  --feature large-memory \
  --feature v0302-candidate \
  --sysroot artifacts/bash/guest-catalog-full-01 \
  --cc "$CYX_BASH_REPLAY_CC"

python3 tools/verify_bash_probe_guest.py \
  --build "$CYX_BASH_REPLAY_BUILD" \
  --output "$CYX_BASH_REPLAY_PROBE" \
  --cc "$CYX_BASH_REPLAY_CC"

python3 tools/verify_bash_guest.py run \
  --build "$CYX_BASH_REPLAY_BUILD" \
  --output "$CYX_BASH_REPLAY_SUITE"
```

If any output directory exists, choose a new suffix. Do not delete or
rewrite an earlier verdict to reuse its path. Do not edit compiled source,
catalog or producer files while building or capturing. A changed source tree
requires its own newly bound build; current-source validation must not be
bypassed to make an old image appear current. Native execution and compilation
share the existing exclusive native-session lease, and the producer rejects a
busy QEMU/compiler host.

The [probe verifier](../../tools/verify_bash_probe_guest.py) uses the actual
UART stdin/stdout pipe transport in
[native_pipe_probe.py](../../tools/native_pipe_probe.py), preserving the
existing console parser and session owner. Normal capture bounds are 60 seconds
for boot, 20 seconds for a C case marker, 10 seconds for the same-PID exit, and 5
seconds for host VM termination. The native Bash suite uses a 60-second case
observation bound; the independent HOST_REFERENCE runner uses 10 seconds per
case. Neither timeout removes a case from its denominator. The host stops the persistent VM after the
guest process exits. `guest_process`, `qemu_exit_before_host_stop`, `qemu_stop`
and `qemu_exit_code` remain separate fields; a QEMU exit code alone cannot
establish guest success.

## Failure history and evidence classes

The original
[`native-probe-01/summary.json`](../../artifacts/bash/native-probe-01/summary.json)
records six **FAIL** results caused by host `AF_UNIX` socket creation returning
`EPERM` (`Operation not permitted`). There was no serial capture or guest case
execution. Those entries are host transport failures, not six failing guest
semantic assertions, and remain failures in their original evidence record.
The supported replacement uses QEMU's real UART pipes with no Unix socket or
QMP, without changing sandbox permissions.

Historical stdio debug runs on `native-build-01` are preserved under
`artifacts/bash/native-stdio-debug-01` and
`artifacts/bash/native-stdio-debug-other-01`. They established that the transport
could boot and observe guest execution. The final result above comes entirely
from `native-build-04`, `native-probe-04` and `native-bash-suite-04`.
The earlier [native-probe-02 summary](../../artifacts/bash/native-probe-02/summary.json)
passed its six prerequisites, but its `ported`-only resource profile did not
initialize the memfd owner. The historical single Bash language result under
`artifacts/bash/native-language-debug-01` also does not complete the final
twenty-case suite.

The complete previous Bash attempt remains recorded as **FAIL, 19/20** in
[native-bash-suite-02/report.json](../../artifacts/bash/native-bash-suite-02/report.json).
Its [large_heredoc capture](../../artifacts/bash/native-bash-suite-02/large_heredoc/serial.raw)
reports `No such device` (`ENODEV`) and `SHARED_OBJECTS available=false`.
That is a real guest configuration failure, unlike the earlier host socket
transport error. The resolution selected the existing `large-memory` boot
profile, preserved the sealed-memfd implementation and all twenty cases, and
rebuilt before rerunning the six prerequisites and the complete Bash suite.
The old report remains unchanged; the new result does not overwrite its failure.

The subsequent [build03 Bash suite](../../artifacts/bash/native-bash-suite-03/report.json)
and [build03 C prerequisites](../../artifacts/bash/native-probe-03/summary.json)
already passed 20/20 and 6/6 after selecting `large-memory`. GitHub preparation
then normalized POSIX module ordering and shell-test formatting and refreshed
the runtime-profile source hash. This changed the source map. The current
`native-build-04` has byte-identical kernel and boot images, but a new manifest;
its six C probes and all twenty Bash cases were run again. No build03
observation was relabeled as a build04 run.

Host tests in [test_bash_probe.py](../../tests/host/test_bash_probe.py),
[test_native_pipe_probe.py](../../tests/host/test_native_pipe_probe.py) and
[test_verify_bash_probe_guest.py](../../tests/host/test_verify_bash_probe_guest.py)
check reference libc behavior, actual host pipes and strict transcript
rejection respectively. Synthetic transcript tests are verifier tests, not
guest evidence. Target compile/link/ELF-layout success is `CROSS_BUILD` or
`TARGET_BUILD` evidence only. Neither category substitutes for a guest result.

The final recorded host batch passed **55/55 tests** in 2.509 seconds; the
[final-host-tests.log](../../../analysis/bash-process-lifecycle/final-host-tests.log)
is a workspace evidence file outside the repository, with SHA256
`04bcdd38c8aa404eb59519ab59c7ddcd06c7f9ad8ecd6f2e118bed0441a9134b`.
This batch includes the ARM incomplete-tail-frame rejection test.
Its test count is kept separate from the native 6/6 and 20/20 denominators.

## GitHub preparation format gates

The final local formatting checks returned exit code 0 for both
`cargo fmt --all -- --check` and the full change from base
`a3d6c639cb2181c21a8cefc6c6ab1c60f5c9d140`, checked with
`git diff --check a3d6c639cb2181c21a8cefc6c6ab1c60f5c9d140` before the
publication commit. There were no path exclusions. The scoped
`.gitattributes` rule preserves the canonical single-space context lines in
`ports/bash/patches/*.patch`; it does not rewrite the hash-bound patch bytes.
The POSIX module order and shell-test layout were normalized, and the
runtime-profile binding was updated before the new source-bound native runs.

The exact commands and zero return codes are recorded in
[github-format-check-green.log](../../../analysis/bash-process-lifecycle/github-format-check-green.log),
with SHA256 `40342e3279b543f87733547f18347552e5e6af08603dff100108337c7740fa11`.
The earlier `github-format-check.log` preserves the initial formatting failure
and is not the passing record. These are local prepublication checks; they do
not assert a completed remote GitHub Actions run.

## Implementation paths relevant to this evidence

These references locate mechanisms and limits. A listed source file does not
imply that every feature in it was covered by the six native cases.

| Path | Role |
| --- | --- |
| [linux_abi.rs](../../crates/posix/src/linux_abi.rs), [user/linux.rs](../../kernel/src/desktop/user/linux.rs) | Standard Linux fork/clone/exec decoding and dispatch after the trusted ABI selection; native syscall numbering is unchanged |
| [process_lifecycle.rs](../../kernel/src/desktop/user/process_lifecycle.rs), [user/spawn.rs](../../kernel/src/desktop/user/spawn.rs) | Bounded owned exec arguments, waiting-TID validation, fork preparation, child receipts and deferred requests at the serialized supervisor boundary |
| [exec_staging.rs](../../kernel/src/desktop/user/exec_staging.rs) | Stable candidate slot, preservation of the original image until commit, same-PID resource transfer and retirement |
| [exec_memory.rs](../../kernel/src/desktop/memory/exec_memory.rs), [user_heap.rs](../../kernel/src/desktop/memory/user_heap.rs), [process_arch.rs](../../kernel/src/desktop/process_arch.rs) | Fresh physical backing with retained virtual layout, grants, permissions, register/TLS/FPU context and architecture roots |
| [posix/spawn.rs](../../crates/posix/src/spawn.rs), [open_description.rs](../../crates/posix/src/open_description.rs) | Private FD tables and CLOEXEC bits, atomic reference admission, shared OFD offsets and flags |
| [signal.rs](../../crates/posix/src/signal.rs), [process_identity.rs](../../crates/posix/src/process_identity.rs) | Fork/exec signal-state transformations and bounded process-group/session identity inheritance |
| [devfd.rs](../../crates/posix/src/devfd.rs), [user/files.rs](../../kernel/src/desktop/user/files.rs) | Bounded `/dev/fd` stream aliases required by the separate Bash process-substitution suite |
| [kernel/build/os.rs](../../kernel/build/os.rs), [kernel/build/aarch64.rs](../../kernel/build/aarch64.rs), [user.rs](../../kernel/src/desktop/user.rs), [shell/lib.rs](../../crates/shell/src/lib.rs) | Catalog embedding, explicit `CYXIA_SYSROOT`, launch arguments and accepted console aliases |
| [build_bash.py](../../tools/build_bash.py), [runtime-profile.json](../../ports/bash/runtime-profile.json), [patches.lock.json](../../ports/bash/patches.lock.json) | Source build and explicit target descriptor/here-document contracts; build bindings are not native verdicts |

## Remaining scope limits

- Fork/exec accept one live calling thread and no nonempty shared-memory
  mappings. Exec additionally requires the leader TID to equal the PID;
  multithread de-threading is not implemented by this slice.
- Fork is eager copy. Exec requires a spare pinned runner slot and concurrent
  capacity for the old and candidate images. Resource admission can fail;
  these probes do not waive those limits or establish performance bounds.
- Exec admits validated static ELF entries from the immutable catalog. The
  initial profile requires nonempty `argv[0]` and bounded path/argv/env storage.
  Dynamic linking, arbitrary ELF files outside the catalog, `execveat` and
  `vfork` are outside this implementation slice.
- The inherited pgrp/sid identity checks do not validate interactive job
  control. General group operations, session creation, group-directed signal
  handling, stopped/continued wait states and controlling-terminal/foreground
  transitions need separate implementation and native acceptance.
- The current wait slice accepts a positive child PID or -1, normal exit/signal
  status and WNOHANG. Process-group waits and full `rusage` are not covered.
  The signal probe covers one blocked/unblocked signal, not every signal,
  nested handler, restart, trap or stop/continue case.
- `/dev/fd` is the explicit stream-dup profile. Regular-file/memfd reopening,
  directory enumeration and general procfs semantics are not claimed.
- Production boot/service ownership and AArch64 execution are independent
  gates. The x86 desktop candidate and a legacy AArch64 test fixture cannot
  certify the unified production composition.

## Final x86 Bash twenty-case suite

**Status: PASS, 20/20, zero failures and zero skipped cases.** The authoritative
[suite report](../../artifacts/bash/native-bash-suite-04/report.json) binds the
same source map, kernel and build manifest as the six C prerequisites above.
The producer is [verify_bash_guest.py](../../tools/verify_bash_guest.py), using
the fixed script bytes and expected outcomes in
[verify_bash.py](../../tools/verify_bash.py).

Each row ran in a fresh VM. The guest wrapper invokes the embedded `/bin/bash`
with `--noprofile --norc`, captures exact stdout/stderr bytes and the script exit
status, and emits the bounded protocol that the host compares with the fixed
oracle. The case's stdout/stderr/result records must be complete, unique and
consistent. The launched wrapper PID must subsequently report a clean zero
exit, independently of the script's expected exit code. In particular,
`exit_status` really returns 23 from the tested script; its outer wrapper exits
zero after reporting that value. A PASS-shaped marker or QEMU exit alone is
insufficient.

The ARM raw-evidence column records an independent run of the same fixed case;
its scope and validation receipts are described in the following section.

| Fixed case | Observed behavior checked against the oracle | Script exit | x86 raw evidence | ARM raw evidence |
| --- | --- | ---: | --- | --- |
| `language` | Indexed/associative arrays, `[[ ]]`, patterns/regex, parameter expansion, arithmetic and functions | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/language/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/language/serial.raw) |
| `arguments` | Quoted positional/empty arguments, function forwarding and shift | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/arguments/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/arguments/serial.raw) |
| `exit_status` | `before-exit` is emitted and the script's nonzero status is preserved | 23 | [PASS](../../artifacts/bash/native-bash-suite-04/exit_status/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/exit_status/serial.raw) |
| `external_bash` | A real child Bash receives a spaced argument and returns status 7 | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/external_bash/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/external_bash/serial.raw) |
| `environment` | Exported value reaches the child; startup-injection variables/options are absent | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/environment/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/environment/serial.raw) |
| `subshell` | Child variable/cwd changes leave the parent unchanged | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/subshell/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/subshell/serial.raw) |
| `command_substitution` | Captured output, trailing-newline removal and parent-variable isolation | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/command_substitution/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/command_substitution/serial.raw) |
| `pipeline` | Three stages produce `last:middle:item`; PIPESTATUS is `0,7,0` and pipefail result is 7 | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/pipeline/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/pipeline/serial.raw) |
| `pipefail` | Status changes from 0 to 6 with pipefail while individual stage statuses remain available | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/pipefail/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/pipefail/serial.raw) |
| `redirection_order` | Left-to-right `2>&1` behavior, separate/combined output and FD 3 lifetime | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/redirection_order/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/redirection_order/serial.raw) |
| `append_truncate` | Create, overwrite, append and empty truncation | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/append_truncate/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/append_truncate/serial.raw) |
| `heredoc` | Quoted/expanded here-documents and a here-string | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/heredoc/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/heredoc/serial.raw) |
| `glob_cwd` | Sorted glob results, nullglob and restoration of cwd | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/glob_cwd/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/glob_cwd/serial.raw) |
| `trap_wait` | USR1/CHLD/EXIT traps and a waited child's status 7 | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/trap_wait/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/trap_wait/serial.raw) |
| `command_failure` | Missing command returns 127; `false` returns 1; the shell continues | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/command_failure/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/command_failure/serial.raw) |
| `wait_next` | `wait -n -p` identifies either completed child and preserves both statuses 17/19 | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/wait_next/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/wait_next/serial.raw) |
| `process_substitution` | Input/output process substitution, EOF, descriptor closure and child waits | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/process_substitution/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/process_substitution/serial.raw) |
| `coprocess` | Bidirectional coproc request/reply, closure and status 7 | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/coprocess/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/coprocess/serial.raw) |
| `large_pipeline` | Every block of 262144 bytes crosses three concurrent stages; statuses are `0,0,0` | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/large_pipeline/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/large_pipeline/serial.raw) |
| `large_heredoc` | 131072 payload bytes reach a real child and EOF follows, using the sealed-memfd fallback | 0 | [PASS](../../artifacts/bash/native-bash-suite-04/large_heredoc/serial.raw) | [PASS](../../artifacts/bash/native-arm-bash-suite-02/large_heredoc/serial.raw) |

All twenty captures include the parent and all visible child rows passing the
same image/heap/thread reclamation checks described above, and the global OFD
snapshot returns to `live=0`, `references=0`. Intentionally nonzero child
statuses remain observable; the validator does not require every child to exit
zero. The three-stage
[pipeline result](../../artifacts/bash/native-bash-suite-04/pipeline/result.json)
also records real user entry/syscalls on all four CPUs, with zero faults.

The Bash suite adds an independent shared-memory ownership check at the final
`ai system` boundary. In **every one of the twenty result files** it records
`available=true`, `objects=0`, `pages=0`, `mappings=0`,
`description_refs=0`, `mapping_refs=0`, `grant_reserved=0`, `grant_used=0`,
`free_pages=page_capacity=4096`, and `metadata_capacity=16`. The
[large_heredoc result](../../artifacts/bash/native-bash-suite-04/large_heredoc/result.json)
contains these exact receipts. This checks the initialized native owner and
complete reclamation, beyond matching the here-document output. It does not
claim that every possible memfd failure or capacity boundary was injected in
the guest.

Every case directory preserves `serial.raw`, `result.json`, `commands.json`,
`qemu-command.json` and `qemu-stderr.log`. The aggregate report retains actual
and expected stdout/stderr as hex plus the script return code. Script/catalog
hashes are checked before execution; source, catalog and producer identities
are checked again before the final verdict is accepted.

## Final AArch64 native validation

**Status: PASS, 6/6 C prerequisites and 20/20 Bash behavior cases.** Every case
ran in its own fresh QEMU guest. The authoritative
[C summary](../../artifacts/bash/native-arm-probe-02/summary.json) and
[Bash summary](../../artifacts/bash/native-arm-bash-suite-02/summary.json)
bind the ARM build manifest and kernel below. Both use evidence class
`NATIVE_QEMU_AARCH64_LEGACY`, with `production_verified=false` and
`unified_cpu_verified=false`.

The producer is [verify_bash_aarch64.py](../../tools/verify_bash_aarch64.py).
The actual target is `aarch64-unknown-none-softfloat`, built with
`--no-default-features --features ported,large-memory`. The isolated
`legacy-desktop` fixture ran on one CPU (CPU 0), with 512 MiB RAM,
4096 heap pages per process, a 4096-page image pool per slot and the 16 MiB
shared backing pool. Its control-plane stamp is `off`. It does not enter the
unified production composition or provide multicore ARM acceptance.

| ARM identity | SHA256 |
| --- | --- |
| Source map, same as final x86 | `b32fc4e0242cc4c772c6ff2385ce3cc809be7f64f898b683c0eb2aac3ae8a9b2` |
| `native-arm-build-02/build-manifest.json` | `7709636ddb60b493de5a1a5eaa158e131c193539f27df73779413360217b8b68` |
| `native-arm-build-02/kernel.elf` | `83b88587fdf5cf3fb2c63e01bdd97bd461a2acfc6a8b7de89edf96b873685ed1` |
| Embedded ARM Bash ELF | `1d7d37737e3ce52b75eb7b7c5f4efa15edf637d62cb2a5899c27720b6e20c407` |
| Embedded ARM `bash-probe.elf` | `04448883c87a86a6748597e29281435675e40637b9d9eb0e1cfbdebfe815279b` |
| `native-arm-probe-02/summary.json` | `9f87c8abe2233261a0aa2a0a17633ba86c97cc4fcbe417cc62c6ad25f33c366d` |
| `native-arm-bash-suite-02/summary.json` | `bfe62cad679f25436b635a8aa4aa3f8de20194748b12d333fa05e250628380cb` |

The [build manifest](../../artifacts/bash/native-arm-build-02/build-manifest.json),
[kernel](../../artifacts/bash/native-arm-build-02/kernel.elf) and
[build log](../../artifacts/bash/native-arm-build-02/build.log) are retained
as byte-identical copies of the original build artifacts. The
[delivery record](../../artifacts/bash/native-arm-build-02/delivery-copy.json)
records a successful read-only validation of the copy. The unchanged manifest
still identifies the original catalog and toolchain/cache paths under
`/tmp/cyxia-bash-toolchain-1049`; this is not a path-independent rebuild package.
Its build-only `BUILT_NOT_RUN` stamp remains unchanged. The separate native
summaries above establish execution and are not inferred from that stamp.

| C case | ARM raw frames | Decoded console |
| --- | --- | --- |
| `fork-wait` | [serial.raw](../../artifacts/bash/native-arm-probe-02/fork-wait/serial.raw) | [console.txt](../../artifacts/bash/native-arm-probe-02/fork-wait/console.txt) |
| `exec` | [serial.raw](../../artifacts/bash/native-arm-probe-02/exec/serial.raw) | [console.txt](../../artifacts/bash/native-arm-probe-02/exec/console.txt) |
| `cloexec` | [serial.raw](../../artifacts/bash/native-arm-probe-02/cloexec/serial.raw) | [console.txt](../../artifacts/bash/native-arm-probe-02/cloexec/console.txt) |
| `ofd` | [serial.raw](../../artifacts/bash/native-arm-probe-02/ofd/serial.raw) | [console.txt](../../artifacts/bash/native-arm-probe-02/ofd/console.txt) |
| `pipe` | [serial.raw](../../artifacts/bash/native-arm-probe-02/pipe/serial.raw) | [console.txt](../../artifacts/bash/native-arm-probe-02/pipe/console.txt) |
| `signal` | [serial.raw](../../artifacts/bash/native-arm-probe-02/signal/serial.raw) | [console.txt](../../artifacts/bash/native-arm-probe-02/signal/console.txt) |

These six cases assert the same C semantics described earlier, including real
fork isolation and inherited pgrp/sid, failed-exec preservation, successful
same-PID exec, descriptor inheritance, EOF/EPIPE and signal delivery. The
twenty-case table above links all independent ARM Bash captures, including
the 256 KiB concurrent pipeline and 128 KiB here-document. The
[ARM here-document result](../../artifacts/bash/native-arm-bash-suite-02/large_heredoc/result.json)
preserves the exact oracle comparison and ownership receipts.

Every one of the 26 ARM results records a same-PID `Exited code=0` for the
launched probe or wrapper. Script exit codes are checked independently, just
as in the x86 suite. Every process row still visible at the final boundary
passes the image, heap, thread and native-grant reclamation checks; global OFD
`live` and `references` both return to zero. Each run records shared-memory
state before launch and after exit: `available=true`, zero objects/pages/
mappings/description references/mapping references/reserved and used grants,
`free_pages=page_capacity=4096`, and `metadata_capacity=16` at both boundaries.
Intentional nonzero child exits remain visible and do not invalidate their
parent's expected result.

The actual transport is `real-framed-uart-stdio`. All 26 captures have a
positive frame count, totaling 7587 frames, with `corrupt=0`, `loss=0` and
`pending_bytes=0` in each capture; incomplete
trailing frames fail capture validation. Each case preserves raw framed
`serial.raw`, decoded `console.txt`, `result.json` and `qemu-stderr.log`.
Their hashes, command arguments and stop results remain in the receipts.
This framing check is separate from the guest's semantic assertions.

The recorded QEMU is `10.2.2 (v10.2.2-dirty)`, using `virt-10.2`, Cortex-A53,
one CPU and TCG. Its executable SHA256 is
`298a901fc48ae3034c45e8620a56c48285c8c4d32a6f69c17b3e6d615e88f77d`;
the receipts also record its upstream commit and local patch hashes. These
are real independent ARM guest runs with `guest_evidence_reuse=NONE`, within
the explicitly bounded legacy fixture. Interactive job control, general Linux
compatibility and unified production ownership remain unverified.
