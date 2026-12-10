//! CANDIDATE negative controls (LA-T10/T11/T12, gap3 L10). These exercise the
//! *attack* side of the permission / seccomp / resource contracts and assert the
//! bounded closure fails closed. They combine the real `Credentials` and
//! `seccomp::State` with the capability / exhaustion / cold-OFF candidates.
//!
//! Families (proposal §12.2 threat table):
//! * privilege escalation via fork — a child cannot restore a dropped UID,
//!   weaken an inherited filter, or clear no_new_privs;
//! * seccomp bypass — a forked child inherits the pinned filter and cannot escape
//!   via a forged arch, the x32 bit, or a negative syscall number;
//! * capset forgery — forged headers and gain attempts fail, and a stale root
//!   snapshot grants nothing after a concurrent UID revocation;
//! * exhaustion — ordinary quota exhaustion rejects new business but never drains
//!   the reserved supply owed to an already-accepted obligation, in every plane
//!   state.
//!
//! Mounted `#[cfg(test)]`; the default build closure is unchanged.

use crate::Errno;
use crate::credentials::Credentials;
use crate::seccomp::{
    AUDIT_ARCH_X86_64, Data, Decision, Error, Instruction, RET_ALLOW, RET_ERRNO, RET_KILL_PROCESS,
    State, openssh_fixture,
};

use super::capability_view::{CAP_MASK, CAPABILITY_VERSION_3, CapabilityState};
use super::cold_off::{ALL_STATES, ControlPlane};
use super::exhaustion::{Reject, Resource, ResourceLedger};

const LD_ABS: u16 = 0x20;
const JEQ: u16 = 0x15;
const RET: u16 = 0x06;

fn data(nr: i32, arch: u32) -> Data {
    Data {
        nr,
        arch,
        instruction_pointer: 0,
        args: [0; 6],
    }
}

/// Arch-guarded denial of syscall 165: a forged arch is killed, the target call
/// is denied with EPERM(1), everything else is allowed. Forward-only, no scratch.
fn deny_arch_filter() -> [Instruction; 7] {
    [
        Instruction::new(LD_ABS, 0, 0, 4), // load arch
        Instruction::new(JEQ, 1, 0, AUDIT_ARCH_X86_64),
        Instruction::new(RET, 0, 0, RET_KILL_PROCESS),
        Instruction::new(LD_ABS, 0, 0, 0), // load nr
        Instruction::new(JEQ, 0, 1, 165),
        Instruction::new(RET, 0, 0, RET_ERRNO | 1),
        Instruction::new(RET, 0, 0, RET_ALLOW),
    ]
}

/// fork copies credentials and seccomp state (see spawn.rs); it grants nothing new.
fn fork(creds: &Credentials, seccomp: &State) -> (Credentials, State) {
    (*creds, seccomp.clone())
}

#[test]
fn fork_cannot_restore_a_dropped_uid_or_weaken_the_inherited_filter() {
    let mut parent_creds = Credentials::root();
    let mut parent_sec = State::new();
    parent_sec.set_no_new_privs(1).unwrap();
    parent_sec.install(&deny_arch_filter()).unwrap();
    parent_creds.setuid(1000).unwrap(); // permanent drop before fork

    let (mut child_creds, mut child_sec) = fork(&parent_creds, &parent_sec);

    // The child cannot regain UID 0 by any identity call.
    assert_eq!(child_creds.setuid(0), Err(Errno::Perm));
    assert_eq!(child_creds.setresuid(0, 0, 0), Err(Errno::Perm));
    assert_eq!(child_creds.setreuid(0, 0), Err(Errno::Perm));
    assert_eq!(child_creds.effective_uid(), 1000);

    // no_new_privs is inherited and irreversible.
    assert!(child_sec.no_new_privs());
    assert_eq!(child_sec.set_no_new_privs(0), Err(Error::InvalidProgram));

    // A later ALLOW cannot override the inherited denial.
    child_sec
        .install(&[Instruction::new(RET, 0, 0, RET_ALLOW)])
        .unwrap();
    assert_eq!(
        child_sec.evaluate(&data(165, AUDIT_ARCH_X86_64)),
        Decision::Errno(1)
    );
    // The parent is untouched by the child's stacking.
    assert_eq!(parent_creds.effective_uid(), 1000);
    assert_eq!(parent_sec.filter_count(), 1);
}

#[test]
fn forked_child_inherits_the_pinned_filter_and_cannot_bypass_arch_x32_or_negative_nr() {
    let mut parent = State::new();
    parent.set_no_new_privs(1).unwrap();
    parent.install(openssh_fixture::X86_64).unwrap();
    let child = parent.clone();

    // x32 syscall bit is not a way around the filter.
    assert_eq!(
        child.evaluate(&data(0x4000_0000, AUDIT_ARCH_X86_64)),
        Decision::KillThread
    );
    // A forged architecture is killed.
    let mut forged = data(0, AUDIT_ARCH_X86_64);
    forged.arch ^= 1;
    assert_eq!(child.evaluate(&forged), Decision::KillThread);
    // A negative syscall number is killed.
    assert_eq!(
        child.evaluate(&data(-1, AUDIT_ARCH_X86_64)),
        Decision::KillThread
    );
    // The genuine allowed call still works in the child (inheritance is exact).
    assert_eq!(child.evaluate(&data(0, AUDIT_ARCH_X86_64)), Decision::Allow);
}

#[test]
fn a_forged_arch_against_the_inherited_guard_is_killed_not_allowed() {
    let mut parent = State::new();
    parent.set_no_new_privs(1).unwrap();
    parent.install(&deny_arch_filter()).unwrap();
    let (_, child) = fork(&Credentials::root(), &parent);
    let mut forged = data(165, AUDIT_ARCH_X86_64);
    forged.arch ^= 1;
    assert_eq!(child.evaluate(&forged), Decision::KillProcess);
    assert_eq!(
        child.evaluate(&data(165, AUDIT_ARCH_X86_64)),
        Decision::Errno(1)
    );
}

#[test]
fn capset_forgery_and_a_stale_root_snapshot_grant_nothing_after_revocation() {
    let mut creds = Credentials::root();
    let mut caps = CapabilityState::from_credentials(&creds);
    let stale = caps.capget(&creds); // full root snapshot, informational only
    assert_eq!(stale.permitted, CAP_MASK);

    // Forged header version is rejected before any commit.
    let before = caps;
    assert_eq!(caps.capset(&creds, 0, stale), Err(Errno::Inval));
    assert_eq!(caps, before);

    // Concurrent revocation: drop UID and refresh; the view collapses.
    creds.setuid(1000).unwrap();
    caps.refresh(&creds);
    // Replaying the stale root snapshot is a gain -> EPERM, no mutation.
    assert_eq!(
        caps.capset(&creds, CAPABILITY_VERSION_3, stale),
        Err(Errno::Perm)
    );
    // Authorization recomputes from live credentials; the snapshot re-grants nothing.
    assert!(!caps.authorize(&creds, 0));
    assert!(!caps.authorize(&creds, 21));
}

#[test]
fn exhaustion_rejects_new_business_but_never_drains_the_accepted_obligation_supply() {
    for state in ALL_STATES {
        let mut ledger = ResourceLedger::new();
        ledger.configure(Resource::Process, 3, 1).unwrap(); // 2 ordinary + 1 reserved
        let mut plane = ControlPlane::new(state, ledger);

        // New business fills the ordinary headroom, then is rejected with EAGAIN.
        plane.start_process().unwrap();
        plane.start_process().unwrap();
        assert_eq!(plane.start_process(), Err(Reject::Again));

        // An already-accepted process obligation still completes via the reserved
        // supply, regardless of the control-plane state (cold OFF included).
        plane.complete_process().unwrap();
        assert_eq!(plane.ledger().used(Resource::Process), 3);
        // The supply is bounded: a further completion cannot exceed capacity.
        assert_eq!(plane.complete_process(), Err(Reject::Again));
    }
}

#[test]
fn no_new_privs_survives_fork_and_exec_style_credential_refresh() {
    let mut parent = State::new();
    parent.set_no_new_privs(1).unwrap();
    parent.install(&deny_arch_filter()).unwrap();
    let (mut child_creds, child_sec) = fork(&Credentials::root(), &parent);
    // exec refreshes saved IDs but cannot clear NNP or drop the filter.
    child_creds.after_exec();
    assert!(child_sec.no_new_privs());
    assert_eq!(child_sec.filter_count(), 1);
    assert_eq!(
        child_sec.evaluate(&data(165, AUDIT_ARCH_X86_64)),
        Decision::Errno(1)
    );
}

#[test]
fn out_of_view_objects_are_not_leaked_and_revocation_does_not_widen_the_view() {
    use crate::{FileSystem, O_RDONLY, OpenDescriptions, Path, Process};
    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut p = Process::new(&objects, 7).unwrap();
    p.enable_linux_credentials();
    p.mkdir(&mut fs, "/jail", 0o755).unwrap();
    p.mkdir(&mut fs, "/outside", 0o755).unwrap();
    let secret = Path::resolve(Path::ROOT, "/outside/secret").unwrap();
    fs.write(secret, b"secret", false).unwrap();
    // Hold a descriptor to the out-of-view directory, then clamp the root.
    let outside = p.open(&mut fs, "/outside", O_RDONLY, 0).unwrap();
    p.chroot(&fs, "/jail").unwrap();
    let jail = Path::resolve(Path::ROOT, "/jail").unwrap();
    // In-view root resolves; out-of-view objects return EACCES, not an existence
    // oracle (no ENOENT-vs-EACCES distinction leaks whether the object exists).
    assert_eq!(p.resolved_path(&fs, "/"), Ok(jail));
    assert_eq!(p.resolved_path(&fs, "relative"), Err(Errno::Access));
    assert_eq!(p.path_at(&fs, outside, "secret"), Err(Errno::Access));
    // A concurrent credential revocation cannot widen the filesystem view.
    p.credentials_mut().setuid(1000).unwrap();
    assert_eq!(p.path_at(&fs, outside, "secret"), Err(Errno::Access));
    assert_eq!(p.resolved_path(&fs, "/"), Ok(jail));
}
