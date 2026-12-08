# Bash process prerequisites: bounded implementation slice

Status: bounded implementation present; native execution evidence is recorded
separately in [bash-validation.md](bash-validation.md). No G0/G1, unified-production,
desktop, or general Linux compatibility
acceptance is asserted by this document.

## Scope and authority

This slice supports a source rebuild of GNU Bash 5.3.20 with the existing static
musl toolchain (`LINUX_REBUILD`). It extends the protected Linux personality in
the current `ported` runtime. It does not add or renumber native ABI v3 calls.
The syscall entry selects the protected process ABI before decoding a number;
the native/Linux 0x40 and 0x50 overlap remains separated.

The desktop compatibility runner is an explicit bounded integration profile.
Its x86 execution loop can dispatch user contexts on APs, but its current
foreground service composition is not evidence that LAC has been integrated
into the V0.30.3 unified production task and control-plane owners. The accepted
unified-CPU/optional-control-plane architecture remains the target. This work
does not restore a fixed control CPU as an architectural requirement, replace
the native scheduler, add a host-OS agent, or grant a Linux UID native authority.

## Direct dependencies and finite prototype contract

The direct contracts are the checked-in F02 process, F03 VM, F04 syscall/IPC,
F05 files, F13 security, and LAC 0.3 documents. This is the isolated mechanism
slice allowed by the LAC admission rules; a successful isolated probe is not a
formal architecture gate. All metadata mutation takes place after the user/AP
phase drains, under the existing supervisor's sole ownership.

| Operation | Bounded behavior |
| --- | --- |
| `fork` | x86 Linux syscall 57; AArch64 Linux `clone` 220 with flags exactly `SIGCHLD` and null child stack. Unused clone argument registers are ignored. |
| Private memory | Eager copy of image, stack, TLS storage and anonymous mappings into independently owned physical pages. No COW and no parent/child writable alias. |
| Address layout | Preserve virtual addresses, holes, access permissions, and irreversible write seals. Exact-range reservations reject overlapping mappings. |
| Process shape | One live calling thread; no shared-memory mappings. Unsupported shapes fail explicitly before publication. |
| Resources | Existing process-slot, per-image page, anonymous-page, allocation-record, descriptor and child-receipt bounds apply. Fork has its own admitted page grants. |
| `execve` | x86 59 / AArch64 221. Load only validated static ELF entries from the immutable executable catalog. No dynamic linker or arbitrary host binary execution. |
| Exec inputs | Owned copies of the existing bounded argv/env vectors and 4096-byte combined string pool; 96-byte path buffer. A nonempty argv[0] is required by this initial loader profile. |
| Exec shape | Single live leader thread; multi-thread de-threading is explicitly unsupported. |
| Exec staging | Requires one spare pinned runner slot and sufficient backing for old and new images concurrently. Exhaustion fails before the old image changes. |
| Identity | Fresh launch establishes PID/PGRP/SID; fork and spawn inherit PGRP/SID; exec retains them. Self queries and bounded self-group changes use actual state. Cross-process group operations remain unsupported. |
| Wait | Existing child receipts, positive PID or -1 selection, normal exit/signal result and WNOHANG. Stop/continue and process-group waits remain separate work. |

## Fork publication and rollback

1. Validate the still-live Linux caller and the waiting TID, shape, and bounded
   child-receipt admission.
2. Admit a fresh child process identity and its private resources.
3. Copy the complete FD table and its private CLOEXEC bits. Acquire shared OFD
   references with a full preflight of all generations and repeated aliases.
   A late stale handle or reference overflow changes no reference count.
4. Eager-copy the live image, stack and anonymous ranges. Each heap allocation
   retains its exact VA and permissions but receives new backing and receipts.
   A failed page reservation or PTE stage returns every unpublished prefix.
5. Clone registers, TLS pointer and FPU state. Set the child return register to
   zero; return the child PID to the parent only after publication.
6. Publish the prepared address space and child receipt. Reclaim a failed
   candidate without changing the parent's memory or descriptor table.

The child inherits signal dispositions and the caller's mask/active signal
frame chain, but not pending signals. Inheriting an active frame chain is
necessary when fork occurs inside a signal handler. Child clear-tid and syscall
retry ownership are reset. Fork does not change foreground focus.

## Exec transaction and identity

The runner owns self-referential hardware roots and slot-specific physical
storage, so swapping entire runner structs would be invalid. Instead, a spare
runner stays pinned throughout preparation and becomes the new location of the
same process at commit.

Preparation leaves the original process, context, memory and FD table intact.
The candidate acquires references only for descriptors without CLOEXEC. New
ELF/stack backing has its own grant. The existing process lease and one live
thread remain charged to the original process until the commit transfers their
custody; staging does not manufacture a second live process or thread.

All recoverable failures precede commit. The candidate roots are prepared and
validated while every user CPU is stopped. Commit retires the old root before
clearing old private backing, closes old FDs one at a time and immediately
consumes each backend release, transfers the existing process lease, and changes
the occupied runner slot. The PID, parent identity, child receipts, focus,
terminal actor and native IPC ownership do not undergo process exit/recreation.
The retired slot's PID becomes zero, preventing a stale slot from masquerading
as an exited instance of the still-running PID.

Exec restores caught signal handlers to default, retains ignored signals,
preserves pending signals and the mask, clears old signal-frame/alternate-stack
state, and initializes a new CRT context/TLS state. `ENOENT`, `EACCES`, `ENOEXEC`,
input bounds, resource exhaustion and loader failures preserve the old image.
An unexpected cleanup invariant failure after commit is fail-stop; it cannot be
reported as a successful rollback to the old executable.

## Bash build and validation contract

The complete script profile requires the existing `ported,large-memory` kernel
features. The memfd owner is not initialized by `ported` alone, which returns
`ENODEV` for large here-documents. The x86 candidate uses
`os-runtime,ported,large-memory,v0302-candidate`, 4 CPUs and 1024 MiB RAM. The
independent AArch64 legacy fixture uses `ported,large-memory`, 1 CPU and 512 MiB.
These select existing boot profiles; they do not enlarge per-object limits or
remove admission checks. Both reserve a 16 MiB shared backing pool with an
8 MiB per-object maximum. The legacy ELF window stays unchanged; the anonymous
heap uses the existing 16 MiB window starting at `0x04000000`. Native validation
must observe the initialized owner and complete page/object/reference/grant
reclamation, in addition to exact script output and exit status.

The upstream archive and all twenty official patches are byte-pinned in
`ports/bash/sources.lock.json`. Their detached signatures are preserved; a
trusted-key signature check must be reported separately from hash matching.
The recipe uses the repository's actual static-musl SDK drivers and existing
target ELF checks. It does not invent a `cyxiaos` compiler triple.

Keep Bash job tracking compiled even in the noninteractive profile. The tested
`--disable-job-control` build loses required `PIPESTATUS`, `pipefail` and
`wait -n` behavior. Readline, NLS and network redirections may be disabled for
this first profile. Interactive job control still requires real process groups,
sessions, terminal foreground ownership and stopped/continued wait states.

Autoconf's `/dev/fd` and `/dev/stdin` checks inspect the build host even during
cross configuration. The recipe must bind explicit target capabilities instead
of accepting those observations. The bounded descriptor-stream profile, when
implemented and selected, supports live pipe/console/null/PTY aliases; it must
not claim Linux regular-file reopen semantics from a shared-OFD dup.

Evidence has separate classes:

- Rust/Python mechanism tests and host C/Bash runs are host evidence.
- A target ELF that passes compile/link/layout checks is `CROSS_BUILD` only.
- Native tests require the exact kernel, catalog, compiler, QEMU, command line,
  raw transcript, per-case exit results and resource reclamation observations.
- The fixed Bash suite keeps all twenty cases in the denominator, including
  wait-n, process substitution, coproc, long pipelines and large here-documents.
  Unsupported cases cannot be omitted or converted to PASS.
- AArch64 and x86 evidence are independent. The explicit legacy AArch64 fixture
  cannot certify the unified production boot path.

Primary implementation references: `kernel/src/desktop/user/process_lifecycle.rs`,
`exec_staging.rs`, `kernel/src/desktop/memory/{exec_memory,user_heap}.rs`,
`crates/posix/src/{spawn,open_description,signal,vm,linux_abi}.rs`.
