use cyxia_posix::{Errno, process_identity::Identity};

#[test]
fn boot_identity_is_a_session_and_group_leader() {
    let identity = Identity::session_leader(41).unwrap();
    assert_eq!(identity.pid(), 41);
    for target in [0, 41] {
        assert_eq!(identity.getpgid(target), Ok(41));
        assert_eq!(identity.getsid(target), Ok(41));
    }
    for pid in [0, i32::MAX as u32 + 1, u32::MAX] {
        assert_eq!(Identity::session_leader(pid), Err(Errno::Inval));
    }
}

#[test]
fn fork_and_spawn_inherit_group_and_session_without_changing_the_parent() {
    let parent = Identity::session_leader(41).unwrap();
    let child = parent.child(42).unwrap();
    let sibling = parent.child(43).unwrap();
    for identity in [child, sibling] {
        assert_eq!(identity.getpgid(0), Ok(41));
        assert_eq!(identity.getsid(0), Ok(41));
    }
    assert_eq!(parent.pid(), 41);
    assert_eq!(parent.getpgid(0), Ok(41));
    assert_eq!(parent.getsid(0), Ok(41));
}

#[test]
fn a_child_can_create_its_own_group_without_creating_a_session() {
    let parent = Identity::session_leader(41).unwrap();
    let mut child = parent.child(42).unwrap();
    assert_eq!(child.setpgid(0, 0), Ok(()));
    assert_eq!(child.getpgid(0), Ok(42));
    assert_eq!(child.getsid(0), Ok(41));
    assert_eq!(child.setpgid(42, 42), Ok(()));
    let grandchild = child.child(44).unwrap();
    assert_eq!(grandchild.getpgid(0), Ok(42));
    assert_eq!(grandchild.getsid(0), Ok(41));
    assert_eq!(parent.getpgid(0), Ok(41));
}

#[test]
fn remaining_in_the_current_group_is_a_real_noop_for_nonleaders() {
    let mut child = Identity::session_leader(41).unwrap().child(42).unwrap();
    let before = child;
    assert_eq!(child.setpgid(0, 41), Ok(()));
    assert_eq!(child, before);
    assert_eq!(child.setpgid(42, 41), Ok(()));
    assert_eq!(child, before);
}

#[test]
fn session_leaders_cannot_change_group_even_to_the_existing_group() {
    let mut leader = Identity::session_leader(41).unwrap();
    let before = leader;
    for (pid, group) in [(0, 0), (41, 41), (0, 42)] {
        assert_eq!(leader.setpgid(pid, group), Err(Errno::Perm));
        assert_eq!(leader, before);
    }
}

#[test]
fn local_identity_requires_the_registry_for_cross_process_operations() {
    let mut child = Identity::session_leader(41).unwrap().child(42).unwrap();
    let before = child;
    for target in [41, 43] {
        assert_eq!(child.getpgid(target), Err(Errno::Opnotsupp));
        assert_eq!(child.getsid(target), Err(Errno::Opnotsupp));
        assert_eq!(child.setpgid(target, 0), Err(Errno::Opnotsupp));
        assert_eq!(child, before);
    }
    assert_eq!(child.setpgid(0, 43), Err(Errno::Opnotsupp));
    assert_eq!(child, before);
    child.setpgid(0, 0).unwrap();
    let after = child;
    // A previous group may have disappeared; membership needs a registry.
    assert_eq!(child.setpgid(0, 41), Err(Errno::Opnotsupp));
    assert_eq!(child, after);
}

#[test]
fn invalid_targets_and_reused_known_identities_never_mutate_state() {
    let mut child = Identity::session_leader(41).unwrap().child(42).unwrap();
    let before = child;
    assert_eq!(child.getpgid(-1), Err(Errno::Srch));
    assert_eq!(child.getsid(-1), Err(Errno::Srch));
    assert_eq!(child.setpgid(0, -1), Err(Errno::Inval));
    assert_eq!(child.setpgid(-1, 42), Err(Errno::Srch));
    assert_eq!(child.setpgid(-1, 0), Err(Errno::Inval));
    for pid in [0, 41, 42, i32::MAX as u32 + 1] {
        assert_eq!(child.child(pid), Err(Errno::Inval));
    }
    assert_eq!(child, before);
}

#[test]
fn exec_preserves_pid_group_and_session_after_group_change() {
    let mut child = Identity::session_leader(41).unwrap().child(42).unwrap();
    child.setpgid(0, 0).unwrap();
    let replacement = child.for_exec();
    assert_eq!(replacement.pid(), 42);
    assert_eq!(replacement.getpgid(0), Ok(42));
    assert_eq!(replacement.getsid(0), Ok(41));
    assert!(!child.has_executed());
    assert!(replacement.has_executed());
    assert!(!replacement.child(45).unwrap().has_executed());
    let leader = Identity::session_leader(41).unwrap();
    assert_eq!(leader.for_exec(), leader);
}

#[test]
fn setsid_creates_an_isolated_session_and_cannot_be_repeated_by_its_leader() {
    let parent = Identity::session_leader(41).unwrap();
    let mut child = parent.child(42).unwrap();
    assert_eq!(child.setsid(), Ok(42));
    assert_eq!(child.getsid(0), Ok(42));
    assert_eq!(child.getpgid(0), Ok(42));
    let before = child;
    assert_eq!(child.setsid(), Err(Errno::Perm));
    assert_eq!(child, before);
    let grandchild = child.child(43).unwrap();
    assert_eq!(grandchild.getpgid(0), Ok(42));
    assert_eq!(grandchild.getsid(0), Ok(42));
    assert_eq!(parent.getsid(0), Ok(41));
    assert_eq!(child.for_exec().session(), child.session());
    assert_eq!(child.for_exec().group(), child.group());
    let mut group_leader = parent.child(44).unwrap();
    group_leader.setpgid(0, 0).unwrap();
    let old = group_leader;
    assert_eq!(group_leader.setsid(), Err(Errno::Perm));
    assert_eq!(group_leader, old);
}

#[test]
fn parent_can_group_unexecuted_children_and_siblings_join_one_job() {
    let parent = Identity::session_leader(41).unwrap();
    let mut first = parent.child(42).unwrap();
    first.setpgid_registered(parent, 41, 0, None).unwrap();
    assert_eq!(first.group(), 42);
    let mut second = parent.child(43).unwrap();
    second
        .setpgid_registered(parent, 41, 42, Some(first))
        .unwrap();
    assert_eq!(second.group(), 42);
    assert_eq!(second.session(), 41);
    // The child side of the parent/child race is idempotent and permitted.
    second
        .setpgid_registered(second, 41, 42, Some(first))
        .unwrap();
    first
        .setpgid_registered(first, 41, 42, Some(second))
        .unwrap();
}

#[test]
fn parent_cannot_change_an_executed_child_or_a_foreign_process() {
    let parent = Identity::session_leader(41).unwrap();
    let child = parent.child(42).unwrap();
    let mut executed = child.for_exec();
    let before = executed;
    assert_eq!(
        executed.setpgid_registered(parent, 41, 42, None),
        Err(Errno::Access)
    );
    assert_eq!(executed, before);
    // Execution does not remove the process's right to move itself.
    executed.setpgid_registered(executed, 41, 42, None).unwrap();
    let mut sibling = parent.child(43).unwrap();
    let before = sibling;
    assert_eq!(
        sibling.setpgid_registered(child, 41, 43, None),
        Err(Errno::Srch)
    );
    assert_eq!(sibling, before);
}

#[test]
fn group_membership_requires_an_existing_member_in_the_same_session() {
    let parent = Identity::session_leader(41).unwrap();
    let mut child = parent.child(42).unwrap();
    let foreign = Identity::session_leader(81).unwrap().child(82).unwrap();
    let before = child;
    for member in [None, Some(foreign), Some(parent)] {
        assert_eq!(
            child.setpgid_registered(child, 41, 81, member),
            Err(Errno::Perm)
        );
        assert_eq!(child, before);
    }
    child.setpgid_registered(child, 41, 42, None).unwrap();
    child
        .setpgid_registered(child, 41, 41, Some(parent))
        .unwrap();
    assert_eq!(child.group(), 41);
}

#[test]
fn registered_changes_preserve_session_leader_and_session_boundaries() {
    let parent = Identity::session_leader(41).unwrap();
    let mut leader = parent.child(42).unwrap();
    leader.setsid().unwrap();
    let before = leader;
    assert_eq!(
        leader.setpgid_registered(leader, 41, 42, None),
        Err(Errno::Perm)
    );
    assert_eq!(
        leader.setpgid_registered(parent, 41, 42, None),
        Err(Errno::Perm)
    );
    assert_eq!(leader, before);
    let mut child = parent.child(43).unwrap();
    let before = child;
    assert_eq!(
        child.setpgid_registered(parent, 41, -1, None),
        Err(Errno::Inval)
    );
    assert_eq!(child, before);
}

#[test]
fn stop_continue_and_kill_preserve_distinct_wait_events() {
    use cyxia_posix::process_identity::{ChildChange, JobControl};
    let mut job = JobControl::new();
    assert!(!job.stopped());
    job.resume();
    assert_eq!(job.take_change(), None);
    job.stop(20).unwrap();
    assert!(job.stopped());
    assert_eq!(job.take_change(), Some(ChildChange::Stopped(20)));
    job.stop(19).unwrap();
    assert_eq!(job.take_change(), None);
    job.resume();
    assert!(!job.stopped());
    assert_eq!(job.take_change(), Some(ChildChange::Continued));
    assert_eq!(job.take_change(), None);
    job.stop(19).unwrap();
    job.take_change();
    job.resume_for_kill();
    assert!(!job.stopped());
    assert_eq!(job.take_change(), None);
    assert_eq!(job.stop(18), Err(Errno::Inval));
    assert!(!job.stopped());
}

#[test]
fn wait_job_options_select_only_requested_changes_and_linux_status_bytes() {
    use cyxia_posix::process_identity::ChildChange;
    let stopped = ChildChange::Stopped(19);
    let continued = ChildChange::Continued;
    assert_eq!(stopped.wait_status(), 0x137f);
    assert_eq!(continued.wait_status(), 0xffff);
    for options in [0, 1] {
        assert!(!stopped.selected(options));
        assert!(!continued.selected(options));
    }
    assert!(stopped.selected(2));
    assert!(!stopped.selected(8));
    assert!(continued.selected(8));
    assert!(!continued.selected(2));
    assert!(stopped.selected(1 | 2 | 8));
    assert!(continued.selected(1 | 2 | 8));
}

#[test]
fn waitpid_zero_snapshots_group_one_without_becoming_any_child() {
    use cyxia_posix::process_identity::WaitTarget;
    let same_group = WaitTarget::decode(0, 1).unwrap();
    assert_eq!(same_group, WaitTarget::Group(1));
    assert!(same_group.matches(2, 1));
    assert!(!same_group.matches(3, 3));
    let any = WaitTarget::decode(-1, 1).unwrap();
    assert!(any.matches(2, 1));
    assert!(any.matches(3, 3));
    assert_eq!(WaitTarget::decode(-42, 1), Ok(WaitTarget::Group(42)));
    assert_eq!(WaitTarget::decode(42, 1), Ok(WaitTarget::Process(42)));
    assert_eq!(WaitTarget::decode(i32::MIN, 1), Err(Errno::Inval));
    assert_eq!(WaitTarget::decode(0, 0), Err(Errno::Inval));
}

// --- LA-T03 fork/clone/exec/wait semantics contract (CANDIDATE / NOT_RUN) ---

#[test]
fn aarch64_fork_class_is_a_clone_composition_not_a_dedicated_number() {
    use cyxia_posix::process_identity::{
        CLONE_CHILD_CLEARTID, CLONE_PARENT_SETTID, CLONE_SETTLS, CLONE_SIGHAND, CLONE_THREAD,
        CLONE_VFORK, CLONE_VM, CloneClass, SIGCHLD, classify_clone,
    };
    // fork-class = clone(SIGCHLD, 0): private VM, calling thread only.
    assert_eq!(classify_clone(SIGCHLD), Ok(CloneClass::Fork));
    // vfork-class = CLONE_VM | CLONE_VFORK | SIGCHLD (real sharing, gated).
    assert_eq!(
        classify_clone(CLONE_VM | CLONE_VFORK | SIGCHLD),
        Ok(CloneClass::Vfork)
    );
    // thread clone = CLONE_VM | CLONE_THREAD | CLONE_SIGHAND, no exit signal.
    let thread = CLONE_VM | CLONE_THREAD | CLONE_SIGHAND;
    assert_eq!(classify_clone(thread), Ok(CloneClass::Thread));
    // The frozen runtime's TLS/TID bits do not change the thread class.
    assert_eq!(
        classify_clone(thread | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID),
        Ok(CloneClass::Thread)
    );
}

#[test]
fn unknown_bits_and_malformed_clone_combinations_fail_closed() {
    use cyxia_posix::process_identity::{
        CLONE_FILES, CLONE_SIGHAND, CLONE_THREAD, CLONE_VFORK, CLONE_VM, SIGCHLD, classify_clone,
    };
    // Unknown sharing bit: EINVAL, never silently ignored.
    assert_eq!(classify_clone((1 << 32) | SIGCHLD), Err(Errno::Inval));
    // CLONE_THREAD requires CLONE_SIGHAND; CLONE_SIGHAND requires CLONE_VM.
    assert_eq!(classify_clone(CLONE_THREAD | SIGCHLD), Err(Errno::Inval));
    assert_eq!(classify_clone(CLONE_SIGHAND | SIGCHLD), Err(Errno::Inval));
    // A thread sends no exit signal and is never vfork.
    assert_eq!(
        classify_clone(CLONE_VM | CLONE_THREAD | CLONE_SIGHAND | SIGCHLD),
        Err(Errno::Inval)
    );
    assert_eq!(
        classify_clone(CLONE_VM | CLONE_THREAD | CLONE_SIGHAND | CLONE_VFORK),
        Err(Errno::Inval)
    );
    // CLONE_VFORK without CLONE_VM is malformed.
    assert_eq!(classify_clone(CLONE_VFORK | SIGCHLD), Err(Errno::Inval));
    // A vfork child receives a separate descriptor table. Sharing other
    // tables or requesting a TID write cannot be silently downgraded.
    for extra in [
        CLONE_FILES,
        CLONE_SIGHAND,
        cyxia_posix::process_identity::CLONE_CHILD_SETTID,
    ] {
        assert_eq!(
            classify_clone(CLONE_VM | CLONE_VFORK | SIGCHLD | extra),
            Err(Errno::Opnotsupp)
        );
    }
    // Invalid termination signal number.
    assert_eq!(classify_clone(65), Err(Errno::Inval));
    // Known-but-unadmitted relations report honest missing capability, never
    // faking success or falling back to a different relation.
    assert_eq!(classify_clone(CLONE_VM | SIGCHLD), Err(Errno::Opnotsupp));
    assert_eq!(classify_clone(CLONE_FILES | SIGCHLD), Err(Errno::Opnotsupp));
    assert_eq!(classify_clone(0), Err(Errno::Opnotsupp));
    // Namespace creation (CLONE_NEWPID = 0x2000_0000) is not admitted.
    assert_eq!(classify_clone(0x2000_0000 | SIGCHLD), Err(Errno::Opnotsupp));
}

#[test]
fn exit_status_encodes_the_linux_wait_word_exactly() {
    use cyxia_posix::process_identity::ExitStatus;
    let exited = ExitStatus::exited(3);
    assert_eq!(exited.raw(), 0x0300);
    assert_eq!(exited.if_exited(), Some(3));
    assert_eq!(exited.if_signaled(), None);
    let killed = ExitStatus::signaled(9, false).unwrap();
    assert_eq!(killed.raw(), 9);
    assert_eq!(killed.if_signaled(), Some(9));
    assert_eq!(killed.if_exited(), None);
    let core = ExitStatus::signaled(11, true).unwrap();
    assert_eq!(core.raw(), 0x8b);
    assert_eq!(core.if_signaled(), Some(11));
    assert_eq!(ExitStatus::signaled(0, false), Err(Errno::Inval));
    assert_eq!(ExitStatus::signaled(65, true), Err(Errno::Inval));
}

#[test]
fn exit_receipt_records_once_and_reaps_once_then_reports_echild() {
    use cyxia_posix::process_identity::{ExitReceipt, ExitStatus, WNOHANG, WNOWAIT};
    let mut receipt = ExitReceipt::new();
    assert!(!receipt.is_zombie());
    assert!(!receipt.is_reaped());
    // WNOHANG with no zombie yields waitpid 0.
    assert_eq!(receipt.reap(WNOHANG), Ok(None));
    let status = ExitStatus::exited(0);
    receipt.record_exit(status).unwrap();
    assert!(receipt.is_zombie());
    // A racing second exit notification never overwrites the first.
    assert_eq!(receipt.record_exit(ExitStatus::exited(1)), Err(Errno::Busy));
    // WNOWAIT peeks without consuming the zombie.
    assert_eq!(receipt.reap(WNOWAIT), Ok(Some(status)));
    assert!(receipt.is_zombie());
    // A consuming reap retires the receipt exactly once.
    assert_eq!(receipt.reap(0), Ok(Some(status)));
    assert!(receipt.is_reaped());
    assert!(!receipt.is_zombie());
    assert_eq!(receipt.reap(0), Err(Errno::Child));
    assert_eq!(receipt.reap(WNOHANG), Err(Errno::Child));
    // Unknown option bits fail closed.
    let mut fresh = ExitReceipt::new();
    fresh.record_exit(status).unwrap();
    assert_eq!(fresh.reap(0x100), Err(Errno::Inval));
}

#[test]
fn orphan_adoption_reparents_living_children_to_the_supervisor() {
    use cyxia_posix::process_identity::{Membership, adopt_orphans};
    let leader = Identity::session_leader(41).unwrap();
    let mut members = [
        Some(Membership {
            identity: leader,
            parent_pid: 1,
        }),
        Some(Membership {
            identity: leader.child(42).unwrap(),
            parent_pid: 41,
        }),
        Some(Membership {
            identity: leader.child(43).unwrap(),
            parent_pid: 41,
        }),
        Some(Membership {
            identity: leader.child(42).unwrap().child(44).unwrap(),
            parent_pid: 42,
        }),
        None,
    ];
    // The exited parent (41) reparents its two living children to supervisor 1.
    assert_eq!(adopt_orphans(&mut members, 41, 1), 2);
    assert_eq!(members[1].unwrap().parent_pid, 1);
    assert_eq!(members[2].unwrap().parent_pid, 1);
    // The grandchild's living parent (42) is untouched; identities unchanged.
    assert_eq!(members[3].unwrap().parent_pid, 42);
    assert_eq!(members[1].unwrap().identity.pid(), 42);
    // Adopting an already-exited pid again is a no-op (no living children).
    assert_eq!(adopt_orphans(&mut members, 41, 1), 0);
}

#[test]
fn aarch64_process_calls_decode_without_claiming_vm_or_native_operations() {
    use cyxia_posix::process_identity::{
        CLONE_SIGHAND, CLONE_THREAD, CLONE_VFORK, CLONE_VM, ProcessCall, SIGCHLD,
        decode_process_call,
    };
    for (nr, first, operation) in [
        (
            220,
            CLONE_VM | CLONE_SIGHAND | CLONE_THREAD,
            ProcessCall::Clone,
        ),
        (220, SIGCHLD, ProcessCall::Fork),
        (220, CLONE_VM | CLONE_VFORK | SIGCHLD, ProcessCall::Vfork),
        (221, u64::MAX, ProcessCall::Execve),
        (260, u64::MAX, ProcessCall::Wait4),
        (129, 100, ProcessCall::Kill),
        (130, 101, ProcessCall::Kill),
        (131, 100, ProcessCall::Kill),
        (134, 9, ProcessCall::RtSigaction),
        (98, 0x2000, ProcessCall::Futex),
        (63, 0, ProcessCall::Read),
        (64, 1, ProcessCall::Write),
    ] {
        assert_eq!(decode_process_call(nr, first), Ok(Some(operation)));
    }
    for nr in [
        56,
        57,
        58,
        93,
        96,
        172,
        215,
        222,
        226,
        233,
        435,
        (1 << 32) | 220,
    ] {
        assert_eq!(decode_process_call(nr, u64::MAX), Ok(None));
    }
    assert_eq!(decode_process_call(220, CLONE_THREAD), Err(Errno::Inval));
    assert_eq!(
        decode_process_call(220, CLONE_VM | SIGCHLD),
        Err(Errno::Opnotsupp)
    );
}
