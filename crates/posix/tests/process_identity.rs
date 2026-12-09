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
fn cross_process_queries_and_changes_are_explicitly_unsupported() {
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
    assert_eq!(child, replacement);
    let leader = Identity::session_leader(41).unwrap();
    assert_eq!(leader.for_exec(), leader);
}
