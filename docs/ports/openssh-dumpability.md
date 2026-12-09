# OpenSSH strict tracing restriction on the bounded Linux personality

The OpenSSH 10.6p2 `internal-sftp` entry calls
`platform_disable_tracing(1)` before processing the SFTP protocol. The actual
x86 build defines `HAVE_PRCTL` and `HAVE_SYS_PRCTL_H`; its ELF calls
`prctl(PR_SET_DUMPABLE, 0)` and exits with status 255 if this strict call fails.
The `service-x86-02` run reached SFTP subsystem dispatch and exited with 255
before reporting a protocol version. Source and compiled-ELF inspection show
that this call is mandatory and that the previous kernel returned `ENOSYS`
for it. The default internal SFTP logger uses syslog, so an
unavailable syslog sink explains the absence of a visible fatal message.

This port preserves the upstream strict check. Its bounded Linux personality
has the fixed `cyxia-linux-permanent-no-dump-v1` restriction:

| Operation | Result | Meaning |
|---|---|---|
| `PR_GET_DUMPABLE` | `0` | Process-memory dumping and tracing are permanently unavailable. |
| `PR_SET_DUMPABLE, 0` | `0` | Idempotent confirmation of that existing restriction. |
| `PR_SET_DUMPABLE, 1` | `EPERM` | This personality cannot enable dumping or tracing. |
| `PR_SET_DUMPABLE, 2` or another value | `EINVAL` | Unsupported Linux input; the restriction stays in force. |
| `ptrace`, `process_vm_readv`, `process_vm_writev` | `EPERM` after an allowing seccomp result | No target, pointer or user buffer is inspected or changed. |

Linux 6.18 `kernel/sys.c` uses only `arg2` for `PR_SET_DUMPABLE` and ignores
unused arguments for `PR_GET_DUMPABLE`. This implementation does the same:
musl's variadic `prctl` wrapper can place unrelated register contents in unused
arguments when OpenSSH supplies only the option and value. Other `prctl`
operations retain their own validation and implementation.

## Enforcement boundaries

`crates/posix/src/dumpability.rs` defines the pure policy and the exact syscall
numbers for each selected Linux ABI. The kernel calls it in
`kernel/src/desktop/user/seccomp.rs`. Installed seccomp filters first evaluate
the original syscall number and all six raw arguments. Their KILL or ERRNO
results keep their normal priority. If they allow execution, the permanent
restriction blocks the three memory interfaces before ordinary ABI dispatch.
This does not add a native syscall or grant a native capability.

The fixed zero result describes existing restrictions rather than a newly
enabled memory-export facility:

- `resource_limits.rs` fixes both soft and hard `RLIMIT_CORE` to zero and
  rejects any increase, including requests from a privileged process.
- `Runner::finish` retires mappings, clears executable/shared/heap state,
  closes descriptors, releases ownership and clears the arena. It contains no
  core-file writer. Fatal signals request this ordinary termination path.
- The descriptor namespace implements only `/dev/fd` and standard stream
  aliases. Its admitted objects are pipes, null, output and PTYs. It does not
  implement procfs or expose other processes' address spaces.
- RAMFS opens refer to ordinary file or directory inodes, apart from the
  explicit null device. There is no proc-memory, `/dev/mem`, `/dev/kmem` or
  `/proc/kcore` exporter. A regular RAMFS file with one of these names would
  contain ordinary stored bytes, not process or physical memory.
- Memory mappings refer to the caller's validated address space, catalog file
  contents, or explicitly owned shared objects. They do not provide an
  arbitrary process-memory access API.

The restriction is independent of UID, fork and exec because the personality
has no transition to an enabled state. A future procfs, memory device, debug
interface or core writer must enforce this same policy before it is admitted.
Adding such an exporter without its policy check would invalidate this
contract and the successful strict SFTP check. Trusted host debugging and the
operator console are outside the guest Linux syscall interface.

## Evidence and limits

Pure host tests cover unused argument registers, idempotence, rejection of
enabling and invalid values, unrelated controls, both ISA number sets, and the
existing permanent `RLIMIT_CORE` ceiling. Target probe builds explicitly bind
`CYXIA_NATIVE_NO_DUMP=1` to test the stronger target-only denials, including
valid self-address buffers remaining unchanged after rejected memory calls.
Host Linux reference builds omit that macro; they cannot establish the target
restriction because normal Linux permits enabling dumpability.

Host policy tests and a compiled probe do not establish a native result.
Native execution and the SFTP round trip are reported separately by their
manifest-bound guest runs. This document does not claim Linux's full mutable
dumpability, ptrace, procfs or debugger compatibility.
