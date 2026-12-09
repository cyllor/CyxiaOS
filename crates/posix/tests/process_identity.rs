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
