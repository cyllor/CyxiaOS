# OpenSSH PTY: process groups and bounded job state

This increment extends the existing Linux user-process compatibility slice for
the pinned OpenSSH service and Bash interactive terminal. It does not change the
native ABI or scheduler policy. Linux UID 0 still grants no native authority.

## Registry and identity

`kernel/src/desktop/user/process_groups.rs` services identity and foreground-group
requests through the existing serialized CPU0 lifecycle boundary, after all user
contexts have returned. A user PID is a query key, never proof of membership.

- `getpgid` and `getsid` resolve self/zero, active processes and retained child
  exit receipts. A missing PID returns `ESRCH`.
- `setpgid` permits self or a direct child that has not executed a replacement
  image. Parent changes after child exec return `EACCES`; unrelated targets
  return `ESRCH`. A session leader cannot change groups, and existing groups
  must belong to the target's session. All checks precede mutation.
- Fork retains session/group and resets the child's exec marker. Exec retains
  PID/session/group and sets that marker only at publication. Explicit spawn
  publishes an already executed child.
- PIDs are monotonically allocated and never reused. A new group uses its
  leader's PID. A leader's exit does not dissolve a group with remaining
  members or retained waitable exit receipts.
- `TIOCSPGRP` captures the descriptor's OFD generation before deferral. CPU0
  revalidates that generation, the controlling-terminal session, and an existing
  same-session group before changing the terminal's foreground group.

Terminal-generated signals carry the terminal's protected session and foreground
group at generation time. CPU0 delivers them to every active Linux process in
that session/group. A later foreground change cannot retarget an earlier signal.
Explicit `kill` remains subject to per-target Linux credential checks; a group
does not widen those permissions.

## Stop, continue and waiting

The bounded `JobControl` record resides in the already reserved shared process
context page. It does not allocate a second scheduler or release process grants.
A stopped process remains an active resource owner and is displayed as
`Waiting` by the existing status interface, while the job-state flag excludes
every one of its threads from runnable candidates.

Default `SIGSTOP`, `SIGTSTP`, `SIGTTIN` and `SIGTTOU` cause a real process-wide
stop. The signal mechanism retains masks, contexts, descriptor generations,
temporary `ppoll` masks and unfinished waits. A default stop noticed before an
I/O wake does not turn that I/O into a fabricated `EINTR`. `SIGSTOP` cannot be
blocked or caught. Caught and blocked catchable stop signals use normal signal
delivery rules.

Generation of `SIGCONT` resumes a stopped process even if that signal is ignored
or blocked. It also clears pending stop signals across all per-thread and shared
queues. Conversely, generating a stop signal clears pending `SIGCONT`. An
ignored/default `SIGCONT` does not require a fake handler to resume execution.
`SIGKILL` makes a stopped process eligible for fatal delivery without producing
a false continued notification. Administrative process kill also retains the
existing terminal cleanup path.

`wait4` accepts a positive child PID, `-1`, `0` for the caller's current group, or
a negative process-group ID, with `WNOHANG`, `WUNTRACED` and `WCONTINUED`.
The existing charged child receipt retains the latest unconsumed job-state
change and the terminal outcome. Stop status uses `(signal << 8) | 0x7f`;
continued status uses `0xffff`. Reporting either state change leaves the child
receipt and all live process resources intact. Reporting a terminal exit removes
the receipt exactly once. Usercopy failure consumes neither state nor exit.
`SA_NOCLDSTOP` suppresses stop/continue `SIGCHLD` notifications; the corresponding
waitable state is still retained.

## Verification and boundaries

The pure-policy tests cover session/group invariants, self/parent/exec rejection,
same-session joins, failure non-mutation, Linux wait-status encoding,
one-shot/coalesced job changes, and signal mask/disposition interaction.
These tests alone are not native execution evidence.

The full `cyxia-posix` host suite was run with Rust 1.95.0 using
`cargo test -p cyxia-posix --locked --offline -j1`. The updated run at
`artifacts/openssh/pty-posix-host-04/` passed **423 tests, with zero failures and
zero ignored tests**, and exited 0. This includes 16 process-identity tests,
20 signal tests, 11 PTY session/descriptor tests, two PTY SCM_RIGHTS lifetime
tests and three PTY echo-bound tests.
The metadata regression checks that changing a master descriptor does not
change the slave's owner or mode, and that metadata remains addressable through
a held slave descriptor after the pathname disappears, with its link count
becoming zero while its inode identity remains valid. The kernel handlers
separately apply the existing credential checks before invoking these setters.

The run's `receipt.json` records the exact command, compiler version, per-suite
counts, elapsed time and log hash. Its `sources-before.json` and
`sources-after.json` cover 673 host crate/config inputs, including all crate
sources, manifests and tests, and were identical after re-enumeration.
`posix-sources.json` is the complete 70-file POSIX source and integration-test
SHA-256 inventory. The host map deliberately excludes kernel code, user C
programs, Python drivers and native images; it is not a native source identity.
The earlier
`pty-posix-host-01` result remains a 419-test historical checkpoint before the
descriptor-metadata increment; `pty-posix-host-02` remains the 420-test checkpoint
before the final unlinked-slave link-count correction, and host-03 remains the
420-test checkpoint before PTY SCM_RIGHTS and input-speed negotiation. These host results do
not establish native execution.

The PTY guest workflow additionally checks a real Bash foreground child and
terminal foreground restoration. Its isolated child tests `SIGSTOP`, an ignored
`SIGCONT`, positive-PID and process-group waits, a progress barrier proving that
the stopped child did not execute, normal exit and final `ECHILD`. Actual results
belong to each run's manifest, transcript and summary; no PASS is implied by
this contract document.

Full job control is not claimed. In particular, automatic orphaned-group
`SIGHUP`/`SIGCONT` rules, orphaned-group default-stop suppression, and background
TTY read/write `SIGTTIN`/`SIGTTOU` enforcement still need separate implementation
and acceptance coverage. General `siglongjmp` signal-frame unwinding remains a
separate limitation. A foreground probe handling `SIGINT` does not establish
all Bash prompt-level interrupt or background-job workflows.
