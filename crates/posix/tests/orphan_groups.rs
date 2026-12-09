use cyxia_posix::{
    process_identity::{Identity, JobControl, Membership, newly_orphaned_group, orphaned_group},
    signal::{Action, Actions, Delivery, Info, SA_RESTORER, Signals},
};

fn member(identity: Identity, parent_pid: u32) -> Option<Membership> {
    Some(Membership {
        identity,
        parent_pid,
    })
}

fn family() -> (Identity, Identity, Identity) {
    let parent = Identity::session_leader(41).unwrap();
    let mut child = parent.child(42).unwrap();
    child.setpgid(0, 0).unwrap();
    let grandchild = child.child(43).unwrap();
    (parent, child, grandchild)
}

#[test]
fn a_living_parent_in_another_group_of_the_same_session_prevents_orphaning() {
    let (parent, child, grandchild) = family();
    let links = [member(parent, 0), member(child, 41), member(grandchild, 42)];
    assert!(!orphaned_group(&links, 41, 42));
    assert!(orphaned_group(&links, 41, 41));
}

#[test]
fn a_parent_inside_the_same_group_does_not_prevent_orphaning() {
    let (parent, _, _) = family();
    let child = parent.child(42).unwrap();
    assert!(orphaned_group(
        &[member(parent, 0), member(child, 41)],
        41,
        41
    ));
}

#[test]
fn a_missing_or_exited_parent_cannot_keep_a_group_nonorphaned() {
    let (_, child, grandchild) = family();
    let links = [None, member(child, 41), member(grandchild, 42)];
    assert!(orphaned_group(&links, 41, 42));
}

#[test]
fn a_parent_in_a_different_session_does_not_prevent_orphaning() {
    let (parent, child, _) = family();
    let other = Identity::session_leader(91).unwrap();
    assert!(orphaned_group(
        &[member(parent, 0), member(other, 0), member(child, 91)],
        41,
        42
    ));
}

#[test]
fn one_remaining_external_parent_is_enough_for_the_whole_group() {
    let (parent, child, grandchild) = family();
    let sibling = child.child(44).unwrap();
    let links = [
        member(parent, 0),
        member(child, 0),
        member(grandchild, 42),
        member(sibling, 41),
    ];
    assert!(!orphaned_group(&links, 41, 42));
}

#[test]
fn the_transition_is_reported_once_after_the_last_external_parent_exits() {
    let (parent, child, grandchild) = family();
    let before = [member(parent, 0), member(child, 41), member(grandchild, 42)];
    let after = [None, member(child, 0), member(grandchild, 42)];
    assert!(newly_orphaned_group(&before, &after, 41, 42));
    assert!(!newly_orphaned_group(&after, &after, 41, 42));
    assert!(!newly_orphaned_group(&[], &after, 41, 42));
    assert!(!newly_orphaned_group(&before, &[], 41, 42));
}

#[test]
fn group_keys_do_not_confuse_a_new_group_with_its_old_membership() {
    let (parent, child, _) = family();
    let before = [member(parent, 0), member(child, 41)];
    let mut moved = parent.child(43).unwrap();
    moved.setsid().unwrap();
    let after = [member(moved, 0), None];
    assert!(!newly_orphaned_group(&before, &after, 43, 43));
    assert!(orphaned_group(&after, 43, 43));
}

#[test]
fn the_supervisor_publishes_membership_without_changing_job_state() {
    let (_, child, _) = family();
    let mut job = JobControl::new();
    assert!(job.orphaned());
    assert_eq!(job.membership(), None);
    job.stop(19).unwrap();
    job.publish_membership(member(child, 41), false);
    assert!(!job.orphaned());
    assert!(job.stopped());
    assert_eq!(job.membership(), member(child, 41));
    job.publish_membership(member(child, 0), true);
    assert!(job.orphaned());
    assert!(job.stopped());
}

#[test]
fn orphaned_groups_ignore_only_default_catchable_job_control_stops() {
    let actions = Actions::new();
    for number in 20..=22 {
        let mut signals = Signals::new();
        signals.raise(&actions, number, Info::EMPTY, false).unwrap();
        assert_eq!(
            signals.next_for_group(&actions, true),
            Some(Delivery::Ignore(number))
        );
        assert_eq!(
            signals.next_for_group(&actions, false),
            Some(Delivery::Stop(number))
        );
    }
    let mut signals = Signals::new();
    signals.raise(&actions, 19, Info::EMPTY, false).unwrap();
    assert_eq!(
        signals.next_for_group(&actions, true),
        Some(Delivery::Stop(19))
    );
    signals.raise(&actions, 9, Info::EMPTY, false).unwrap();
    assert_eq!(
        signals.next_for_group(&actions, true),
        Some(Delivery::Terminate(9))
    );
}

#[test]
fn orphaning_does_not_discard_a_caught_or_blocked_job_control_signal() {
    for number in 20..=22 {
        let mut actions = Actions::new();
        let action = Action {
            handler: 0x0100_1000,
            restorer: 0x0100_2000,
            flags: SA_RESTORER,
            mask: 0,
        };
        actions.set_action(number, action).unwrap();
        let mut signals = Signals::new();
        signals.set_mask(1 << (number - 1));
        signals.raise(&actions, number, Info::EMPTY, false).unwrap();
        assert_eq!(signals.next_for_group(&actions, true), None);
        assert_ne!(signals.pending(), 0);
        signals.set_mask(0);
        assert!(
            matches!(signals.next_for_group(&actions, true), Some(Delivery::Handler { signal, .. }) if signal == number)
        );
        actions.set_action(number, Action::DEFAULT).unwrap();
        assert_eq!(
            signals.next_for_group(&actions, true),
            Some(Delivery::Ignore(number))
        );
    }
}

#[test]
fn terminal_detach_is_per_process_and_is_inherited_by_fork_and_exec() {
    let leader = Identity::session_leader(41).unwrap();
    let mut child = leader.child(42).unwrap();
    child.detach_terminal();
    assert!(child.terminal_detached());
    assert!(!leader.terminal_detached());
    assert!(child.child(43).unwrap().terminal_detached());
    assert!(child.for_exec().terminal_detached());
    child.attach_terminal();
    assert!(!child.terminal_detached());
}

#[test]
fn a_new_session_does_not_retain_the_previous_session_detach_marker() {
    let mut child = Identity::session_leader(41).unwrap().child(42).unwrap();
    child.detach_terminal();
    assert_eq!(child.setsid(), Ok(42));
    assert!(!child.terminal_detached());
    assert_eq!(child.group(), 42);
    assert_eq!(child.session(), 42);
}
