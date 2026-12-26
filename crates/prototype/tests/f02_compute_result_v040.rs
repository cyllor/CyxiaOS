//! Host tests for the candidate-only F02 park/wake, ComputePlacement and
//! ComputeResultCommit pure model.
//!
//! These tests exercise `domains::tasks::compute_result_v040` directly. They
//! are not native/QEMU evidence, not an F02 integration result, and not a
//! gate: no default `Scheduler` path, dispatcher, syscall, F12 budget, F13
//! grant or F04 wait path calls this model. R7.10 remains Proposed and the
//! design runtime NOT_RUN. Every bound and generation below belongs to this
//! host model only.

use cyxia_prototype::domains::tasks::compute_result_v040::*;

const CALLER: Caller = Caller {
    principal: 7,
    auth_generation: 1,
};
const OTHER: Caller = Caller {
    principal: 8,
    auth_generation: 1,
};
const TASK: TaskRef = TaskRef {
    id: 1,
    generation: 1,
};
const NODE: NodeRef = NodeRef { graph: 3, node: 9 };
const OTHER_NODE: NodeRef = NodeRef { graph: 3, node: 10 };

fn terminal(wait: WaitRef, terminal_generation: u64) -> TerminalRef {
    TerminalRef {
        wait,
        terminal_generation,
    }
}

fn candidate(
    path: u64,
    eligible: bool,
    capacity: u64,
    required: u64,
    locality_ns: u64,
    ready_ns: Option<u64>,
) -> PlacementCandidate {
    PlacementCandidate {
        path,
        eligible,
        capacity,
        required,
        locality_ns,
        ready_ns,
    }
}

// ---------------------------------------------------------------------------
// Park / wake
// ---------------------------------------------------------------------------

#[test]
fn parking_and_waking_enqueues_exactly_once() {
    let mut model = ParkModel::new();
    model.register_task(CALLER, TASK).unwrap();
    let initial = model.task_view(CALLER, TASK).unwrap();
    assert_eq!(initial.state, ParkState::Running);
    assert_eq!(initial.eligibility, Eligibility::Runnable);
    assert_eq!(initial.enqueue_count, 0);

    let token = model.request_wait(CALLER, TASK, 11).unwrap();
    assert_eq!(token.task, TASK);
    assert_eq!(token.wait.wait_ref, 11);
    assert_eq!(token.wait.wait_generation, 1);
    assert_ne!(token.park_epoch, 0);
    let waiting = model.task_view(CALLER, TASK).unwrap();
    assert_eq!(waiting.state, ParkState::ParkIntent);
    assert_eq!(waiting.eligibility, Eligibility::Runnable);
    assert_eq!(waiting.enqueue_count, 0);

    let parked = model.park_commit(CALLER, token, TASK.generation).unwrap();
    assert_eq!(parked.eligibility, Eligibility::Parked);
    assert_eq!(parked.notification_ack, None);
    assert!(parked.first_commit);
    let parked_view = model.task_view(CALLER, TASK).unwrap();
    assert_eq!(parked_view.state, ParkState::Parked);
    assert_eq!(parked_view.enqueue_count, 0);
    assert_eq!(parked_view.park_commit_count, 1);

    // Repeating the committed park gate while parked reports the same state,
    // does not count as a second commit and cannot enqueue.
    let again = model.park_commit(CALLER, token, TASK.generation).unwrap();
    assert_eq!(again.eligibility, Eligibility::Parked);
    assert!(!again.first_commit);
    assert_eq!(model.task_view(CALLER, TASK).unwrap().park_commit_count, 1);

    let wake = terminal(token.wait, 1);
    let first = model.make_runnable(CALLER, token, wake).unwrap();
    assert_eq!(first.outcome, WakeOutcome::Enqueued);
    assert_eq!(first.eligibility, Eligibility::Runnable);
    assert_eq!(first.notification_ack, Some(wake));
    assert!(first.enqueued);
    let woken = model.task_view(CALLER, TASK).unwrap();
    assert_eq!(woken.state, ParkState::Runnable);
    assert_eq!(woken.enqueue_count, 1);
    assert_eq!(woken.wake_terminal, Some(wake));

    // Duplicate notification for the same wait/terminal never enqueues twice.
    let duplicate = model.make_runnable(CALLER, token, wake).unwrap();
    assert_eq!(duplicate.outcome, WakeOutcome::Duplicate);
    assert_eq!(duplicate.eligibility, Eligibility::Runnable);
    assert_eq!(duplicate.notification_ack, Some(wake));
    assert!(!duplicate.enqueued);
    assert_eq!(model.task_view(CALLER, TASK).unwrap().enqueue_count, 1);

    // The consumed token is no longer a live park intent.
    assert_eq!(
        model
            .park_commit(CALLER, token, TASK.generation)
            .unwrap_err(),
        ParkError::Stale
    );
}

#[test]
fn notification_before_the_park_gate_is_latched_then_consumed() {
    let mut model = ParkModel::new();
    model.register_task(CALLER, TASK).unwrap();
    let token = model.request_wait(CALLER, TASK, 11).unwrap();
    let wake = terminal(token.wait, 1);

    let latched = model.make_runnable(CALLER, token, wake).unwrap();
    assert_eq!(latched.outcome, WakeOutcome::Latched);
    assert_eq!(latched.eligibility, Eligibility::Runnable);
    assert_eq!(latched.notification_ack, Some(wake));
    assert!(!latched.enqueued);
    let before_gate = model.task_view(CALLER, TASK).unwrap();
    assert_eq!(before_gate.state, ParkState::ParkIntent);
    assert_eq!(before_gate.pending_terminal, Some(wake));
    assert_eq!(before_gate.enqueue_count, 0);

    let repeated = model.make_runnable(CALLER, token, wake).unwrap();
    assert_eq!(repeated.outcome, WakeOutcome::Duplicate);
    assert_eq!(repeated.notification_ack, Some(wake));
    assert!(!repeated.enqueued);
    assert_eq!(model.task_view(CALLER, TASK).unwrap().enqueue_count, 0);

    // The ordered park gate consumes the latched terminal instead of parking.
    let gate = model.park_commit(CALLER, token, TASK.generation).unwrap();
    assert_eq!(gate.eligibility, Eligibility::Runnable);
    assert_eq!(gate.notification_ack, Some(wake));
    assert!(gate.first_commit);
    let after_gate = model.task_view(CALLER, TASK).unwrap();
    assert_eq!(after_gate.state, ParkState::Runnable);
    assert_eq!(after_gate.pending_terminal, None);
    assert_eq!(after_gate.wake_terminal, Some(wake));
    // No queue entry was created by the notification that revoked the park.
    assert_eq!(after_gate.enqueue_count, 0);

    let after = model.make_runnable(CALLER, token, wake).unwrap();
    assert_eq!(after.outcome, WakeOutcome::Duplicate);
    assert!(!after.enqueued);
    assert_eq!(model.task_view(CALLER, TASK).unwrap().enqueue_count, 0);
    assert_eq!(
        model
            .park_commit(CALLER, token, TASK.generation)
            .unwrap_err(),
        ParkError::Stale
    );
}

#[test]
fn wait_generation_advances_and_old_tokens_are_rejected() {
    let mut model = ParkModel::new();
    model.register_task(CALLER, TASK).unwrap();
    let first = model.request_wait(CALLER, TASK, 11).unwrap();

    // The caller-supplied expected task generation must match the token.
    assert_eq!(
        model
            .park_commit(CALLER, first, TASK.generation + 1)
            .unwrap_err(),
        ParkError::Stale
    );
    // A second wait cannot be enrolled while one is in progress.
    assert_eq!(
        model.request_wait(CALLER, TASK, 12).unwrap_err(),
        ParkError::InvalidState
    );

    model.park_commit(CALLER, first, TASK.generation).unwrap();
    let first_wake = terminal(first.wait, 1);
    model.make_runnable(CALLER, first, first_wake).unwrap();

    let second = model.request_wait(CALLER, TASK, 12).unwrap();
    assert_eq!(second.wait.wait_ref, 12);
    assert_eq!(second.wait.wait_generation, 2);
    assert_ne!(second.park_epoch, first.park_epoch);

    // Both a park commit and a notification naming the old wait generation
    // are stale once a newer wait exists.
    assert_eq!(
        model
            .park_commit(CALLER, first, TASK.generation)
            .unwrap_err(),
        ParkError::Stale
    );
    assert_eq!(
        model.make_runnable(CALLER, first, first_wake).unwrap_err(),
        ParkError::Stale
    );
    // A terminal witness must name this token's wait generation.
    assert_eq!(
        model.make_runnable(CALLER, second, first_wake).unwrap_err(),
        ParkError::Invalid
    );

    model.park_commit(CALLER, second, TASK.generation).unwrap();
    let second_wake = terminal(second.wait, 1);
    let woken = model.make_runnable(CALLER, second, second_wake).unwrap();
    assert_eq!(woken.outcome, WakeOutcome::Enqueued);
    assert_eq!(model.task_view(CALLER, TASK).unwrap().enqueue_count, 2);
}

#[test]
fn quiescing_never_reopens_normal_admission() {
    let mut model = ParkModel::new();
    model.register_task(CALLER, TASK).unwrap();
    let token = model.request_wait(CALLER, TASK, 11).unwrap();
    model.park_commit(CALLER, token, TASK.generation).unwrap();
    model.begin_quiesce(CALLER, TASK).unwrap();
    let quiescing = model.task_view(CALLER, TASK).unwrap();
    assert_eq!(quiescing.state, ParkState::Quiescing);
    assert_eq!(quiescing.eligibility, Eligibility::Quiescing);
    assert_eq!(quiescing.enqueue_count, 0);

    let wake = terminal(token.wait, 1);
    let refused = model.make_runnable(CALLER, token, wake).unwrap();
    assert_eq!(refused.outcome, WakeOutcome::Quiescing);
    assert_eq!(refused.eligibility, Eligibility::Quiescing);
    assert_eq!(refused.notification_ack, None);
    assert!(!refused.enqueued);
    let still = model.task_view(CALLER, TASK).unwrap();
    assert_eq!(still.state, ParkState::Quiescing);
    assert_eq!(still.enqueue_count, 0);
    assert_eq!(still.pending_terminal, None);

    let gate = model.park_commit(CALLER, token, TASK.generation).unwrap();
    assert_eq!(gate.eligibility, Eligibility::Quiescing);
    assert_eq!(
        model.request_wait(CALLER, TASK, 12).unwrap_err(),
        ParkError::Quiescing
    );
    model.begin_quiesce(CALLER, TASK).unwrap();
    assert_eq!(
        model.task_view(CALLER, TASK).unwrap().state,
        ParkState::Quiescing
    );
}

#[test]
fn park_operations_require_the_registered_authority() {
    let mut model = ParkModel::new();
    model.register_task(CALLER, TASK).unwrap();
    assert_eq!(
        model.request_wait(OTHER, TASK, 11).unwrap_err(),
        ParkError::Denied
    );
    let wrong_generation = Caller {
        principal: CALLER.principal,
        auth_generation: CALLER.auth_generation + 1,
    };
    assert_eq!(
        model.request_wait(wrong_generation, TASK, 11).unwrap_err(),
        ParkError::Denied
    );

    let token = model.request_wait(CALLER, TASK, 11).unwrap();
    assert_eq!(
        model
            .park_commit(OTHER, token, TASK.generation)
            .unwrap_err(),
        ParkError::Denied
    );
    let wake = terminal(token.wait, 1);
    assert_eq!(
        model.make_runnable(OTHER, token, wake).unwrap_err(),
        ParkError::Denied
    );
    assert_eq!(
        model.begin_quiesce(OTHER, TASK).unwrap_err(),
        ParkError::Denied
    );
    assert_eq!(model.task_view(OTHER, TASK).unwrap_err(), ParkError::Denied);

    let unchanged = model.task_view(CALLER, TASK).unwrap();
    assert_eq!(unchanged.state, ParkState::ParkIntent);
    assert_eq!(unchanged.enqueue_count, 0);
    assert_eq!(
        model.register_task(OTHER, TASK).unwrap_err(),
        ParkError::Denied
    );
    model.register_task(CALLER, TASK).unwrap();
    assert_eq!(
        model
            .register_task(
                CALLER,
                TaskRef {
                    id: TASK.id,
                    generation: TASK.generation + 1,
                }
            )
            .unwrap_err(),
        ParkError::Stale
    );
}

// ---------------------------------------------------------------------------
// ComputePlacement
// ---------------------------------------------------------------------------

#[test]
fn placement_hard_filters_eligibility_capacity_and_locality() {
    let candidates = [
        candidate(1, false, 8, 4, 0, Some(1)),
        candidate(2, true, 3, 4, 0, Some(1)),
        candidate(3, true, 8, 4, 10, Some(100)),
        candidate(4, true, 8, 4, 30, Some(90)),
    ];
    let request = PlacementRequest {
        job: 1,
        class: PlacementClass::General,
        threshold_ns: None,
        hint_path: None,
        candidates: &candidates,
    };
    let before = request;
    let result = compute_placement(&request);
    assert_eq!(result.candidate, Some(3));
    assert_eq!(result.reason, PlacementReason::Selected);
    assert_eq!(result.total_ns, Some(110));
    assert_eq!(result.examined, 4);

    // The read-only request snapshot is unchanged by both calls and the
    // pure result is deterministic. No eligibility, capacity or grant was
    // produced or mutated by this routine.
    assert_eq!(request, before);
    assert_eq!(compute_placement(&request), result);

    let none = PlacementRequest {
        job: 1,
        class: PlacementClass::General,
        threshold_ns: None,
        hint_path: None,
        candidates: &candidates[..2],
    };
    assert_eq!(compute_placement(&none).candidate, None);
    assert_eq!(
        compute_placement(&none).reason,
        PlacementReason::NoEligibleCandidate
    );
}

#[test]
fn placement_hint_breaks_ties_and_threshold_only_rejects_known_cost() {
    let candidates = [
        candidate(1, true, 8, 4, 0, Some(50)),
        candidate(2, true, 8, 4, 0, Some(50)),
    ];
    let base = PlacementRequest {
        job: 1,
        class: PlacementClass::General,
        threshold_ns: None,
        hint_path: None,
        candidates: &candidates,
    };
    assert_eq!(compute_placement(&base).candidate, Some(1));
    let hinted = PlacementRequest {
        hint_path: Some(2),
        ..base
    };
    assert_eq!(compute_placement(&hinted).candidate, Some(2));
    let rejected = PlacementRequest {
        threshold_ns: Some(49),
        ..base
    };
    assert_eq!(compute_placement(&rejected).candidate, None);
    assert_eq!(
        compute_placement(&rejected).reason,
        PlacementReason::ThresholdExceeded
    );
    // A hint cannot bypass a threshold rejection.
    let hinted_rejected = PlacementRequest {
        hint_path: Some(2),
        threshold_ns: Some(49),
        ..base
    };
    assert_eq!(compute_placement(&hinted_rejected).candidate, None);
    assert_eq!(
        compute_placement(&hinted_rejected).reason,
        PlacementReason::ThresholdExceeded
    );
}

#[test]
fn placement_unknown_cost_falls_back_to_static_legal_order() {
    let unknown = [
        candidate(1, false, 8, 4, 0, None),
        candidate(2, true, 3, 4, 0, None),
        candidate(5, true, 8, 4, 0, None),
        candidate(3, true, 8, 4, 0, None),
    ];
    let base = PlacementRequest {
        job: 1,
        class: PlacementClass::General,
        threshold_ns: None,
        hint_path: None,
        candidates: &unknown,
    };
    let fallback = compute_placement(&base);
    assert_eq!(fallback.candidate, Some(3));
    assert_eq!(fallback.reason, PlacementReason::UnknownCostFallback);
    assert_eq!(fallback.total_ns, None);

    // Unknown is not zero: neither a zero threshold nor a hint invents a
    // cost for the fallback; the static legal path id order is retained.
    let pushed = PlacementRequest {
        threshold_ns: Some(0),
        hint_path: Some(5),
        ..base
    };
    assert_eq!(compute_placement(&pushed), fallback);

    // If a trusted estimate exists, an unknown candidate does not beat it.
    let mixed = [
        candidate(1, true, 8, 4, 0, None),
        candidate(2, true, 8, 4, 0, Some(900)),
    ];
    let mixed_request = PlacementRequest {
        job: 1,
        class: PlacementClass::General,
        threshold_ns: None,
        hint_path: None,
        candidates: &mixed,
    };
    let chosen = compute_placement(&mixed_request);
    assert_eq!(chosen.candidate, Some(2));
    assert_eq!(chosen.reason, PlacementReason::Selected);
    assert_eq!(chosen.total_ns, Some(900));
}

#[test]
fn placement_never_lets_threshold_or_hint_rewrite_rt_strict() {
    let candidates = [
        candidate(1, true, 8, 4, 0, Some(50)),
        candidate(2, true, 8, 4, 0, Some(50)),
    ];
    let general = PlacementRequest {
        job: 1,
        class: PlacementClass::General,
        threshold_ns: None,
        hint_path: None,
        candidates: &candidates,
    };
    assert_eq!(compute_placement(&general).candidate, Some(1));
    let general_hinted = PlacementRequest {
        hint_path: Some(2),
        threshold_ns: Some(50),
        ..general
    };
    assert_eq!(compute_placement(&general_hinted).candidate, Some(2));

    let rt = PlacementRequest {
        class: PlacementClass::RtStrict,
        ..general
    };
    let rt_with_policy = PlacementRequest {
        class: PlacementClass::RtStrict,
        threshold_ns: Some(1),
        hint_path: Some(2),
        ..general
    };
    let rt_result = compute_placement(&rt);
    assert_eq!(rt_result.candidate, None);
    assert_eq!(rt_result.reason, PlacementReason::RtStrictFixed);
    assert_eq!(compute_placement(&rt_with_policy), rt_result);
}

// ---------------------------------------------------------------------------
// ComputeResultCommit
// ---------------------------------------------------------------------------

#[test]
fn result_commit_cas_wins_once_and_late_losers_cannot_change_the_winner() {
    let mut model = ComputeResultModel::new();
    let ticket = model.admit_node(CALLER, NODE, 1).unwrap();
    let open = model.node_view(CALLER, ticket).unwrap();
    assert_eq!(open.terminal, None);
    assert_eq!(open.result_version, 0);
    assert_eq!(open.dependency_notifications, 0);

    let won = model
        .commit_result(CALLER, ticket, 0, CommitValue::Success)
        .unwrap();
    assert_eq!(
        won,
        CommitOutcome::Committed {
            terminal: TerminalKind::Success,
            result_version: 1,
        }
    );
    assert!(won.committed());
    let winner = model.node_view(CALLER, ticket).unwrap();
    assert_eq!(winner.terminal, Some(TerminalKind::Success));
    assert_eq!(winner.result_version, 1);
    assert_eq!(winner.dependency_notifications, 1);

    // Duplicate CAS at the old result version and at a later version both
    // lose; the winner, version and dependency-notification count stand.
    let loser = model
        .commit_result(CALLER, ticket, 0, CommitValue::Error)
        .unwrap();
    assert_eq!(
        loser,
        CommitOutcome::AlreadyTerminal {
            terminal: TerminalKind::Success,
            result_version: 1,
        }
    );
    assert!(!loser.committed());
    let loser_again = model
        .commit_result(CALLER, ticket, 1, CommitValue::Success)
        .unwrap();
    assert_eq!(loser_again, loser);
    assert_eq!(model.node_view(CALLER, ticket).unwrap(), winner);
}

#[test]
fn error_terminal_also_has_one_winner_and_blocks_a_late_success() {
    let mut model = ComputeResultModel::new();
    let ticket = model.admit_node(CALLER, NODE, 1).unwrap();
    let failed = model
        .commit_result(CALLER, ticket, 0, CommitValue::Error)
        .unwrap();
    assert_eq!(
        failed,
        CommitOutcome::Committed {
            terminal: TerminalKind::Error,
            result_version: 1,
        }
    );
    let failed_view = model.node_view(CALLER, ticket).unwrap();
    assert_eq!(failed_view.terminal, Some(TerminalKind::Error));
    assert_eq!(failed_view.dependency_notifications, 1);

    let late_success = model
        .commit_result(CALLER, ticket, 0, CommitValue::Success)
        .unwrap();
    assert_eq!(
        late_success,
        CommitOutcome::AlreadyTerminal {
            terminal: TerminalKind::Error,
            result_version: 1,
        }
    );
    assert_eq!(model.node_view(CALLER, ticket).unwrap(), failed_view);
}

#[test]
fn cancel_and_commit_race_with_exactly_one_winner() {
    // Cancel reaches the gate first: the later result commit is rejected.
    let mut cancel_first = ComputeResultModel::new();
    let ticket = cancel_first.admit_node(CALLER, NODE, 1).unwrap();
    let cancelled = cancel_first.cancel_result(CALLER, ticket, 0).unwrap();
    assert_eq!(
        cancelled,
        CommitOutcome::Committed {
            terminal: TerminalKind::Cancelled,
            result_version: 1,
        }
    );
    let cancelled_view = cancel_first.node_view(CALLER, ticket).unwrap();
    assert_eq!(cancelled_view.terminal, Some(TerminalKind::Cancelled));
    assert_eq!(cancelled_view.dependency_notifications, 1);
    let rejected = cancel_first
        .commit_result(CALLER, ticket, 0, CommitValue::Success)
        .unwrap();
    assert_eq!(
        rejected,
        CommitOutcome::AlreadyTerminal {
            terminal: TerminalKind::Cancelled,
            result_version: 1,
        }
    );
    assert!(!rejected.committed());
    assert_eq!(
        cancel_first.node_view(CALLER, ticket).unwrap(),
        cancelled_view
    );

    // Commit reaches the gate first: a late cancel cannot overwrite it.
    let mut commit_first = ComputeResultModel::new();
    let ticket = commit_first.admit_node(CALLER, NODE, 1).unwrap();
    commit_first
        .commit_result(CALLER, ticket, 0, CommitValue::Success)
        .unwrap();
    let won_view = commit_first.node_view(CALLER, ticket).unwrap();
    let late_cancel = commit_first.cancel_result(CALLER, ticket, 0).unwrap();
    assert_eq!(
        late_cancel,
        CommitOutcome::AlreadyTerminal {
            terminal: TerminalKind::Success,
            result_version: 1,
        }
    );
    assert_eq!(commit_first.node_view(CALLER, ticket).unwrap(), won_view);
}

#[test]
fn old_node_generation_ticket_is_stale_after_re_admission() {
    let mut model = ComputeResultModel::new();
    let old = model.admit_node(CALLER, NODE, 1).unwrap();
    let current = model.admit_node(CALLER, NODE, 2).unwrap();
    assert_eq!(current.node_generation, 2);

    assert_eq!(
        model
            .commit_result(CALLER, old, 0, CommitValue::Success)
            .unwrap_err(),
        ComputeResultError::Stale
    );
    assert_eq!(
        model.cancel_result(CALLER, old, 0).unwrap_err(),
        ComputeResultError::Stale
    );
    assert_eq!(
        model.node_view(CALLER, old).unwrap_err(),
        ComputeResultError::Stale
    );
    assert_eq!(
        model.record_physical_stop(CALLER, old).unwrap_err(),
        ComputeResultError::Stale
    );

    let fresh = model.node_view(CALLER, current).unwrap();
    assert_eq!(fresh.terminal, None);
    assert_eq!(fresh.result_version, 0);
    let won = model
        .commit_result(CALLER, current, 0, CommitValue::Success)
        .unwrap();
    assert!(won.committed());
}

#[test]
fn newer_generation_cannot_erase_a_winner_or_double_notify_its_dependency() {
    let mut model = ComputeResultModel::new();
    let ticket = model.admit_node(CALLER, NODE, 1).unwrap();
    model
        .commit_result(CALLER, ticket, 0, CommitValue::Success)
        .unwrap();
    model.record_physical_stop(CALLER, ticket).unwrap();
    model.record_delivery(CALLER, ticket).unwrap();
    let winner = model.node_view(CALLER, ticket).unwrap();
    assert_eq!(winner.terminal, Some(TerminalKind::Success));
    assert_eq!(winner.result_version, 1);
    assert_eq!(winner.dependency_notifications, 1);

    // Re-admitting the same (graph, node) at a higher generation must not
    // reset the committed terminal, the dependency-notification count or the
    // separate stop/delivery facts: that would let one logical node publish a
    // Success winner and then a second terminal (a double dependency release).
    assert_eq!(
        model.admit_node(CALLER, NODE, 2),
        Err(ComputeResultError::Conflict)
    );
    assert_eq!(model.admit_node(CALLER, NODE, 1).unwrap(), ticket);
    assert_eq!(model.node_view(CALLER, ticket).unwrap(), winner);
    assert_eq!(
        model
            .commit_result(CALLER, ticket, 1, CommitValue::Error)
            .unwrap(),
        CommitOutcome::AlreadyTerminal {
            terminal: TerminalKind::Success,
            result_version: 1,
        }
    );
    assert_eq!(model.node_view(CALLER, ticket).unwrap(), winner);

    // Cancel is a terminal too: it cannot be erased by a newer generation.
    let cancelled = model.admit_node(CALLER, OTHER_NODE, 1).unwrap();
    model.cancel_result(CALLER, cancelled, 0).unwrap();
    let cancelled_view = model.node_view(CALLER, cancelled).unwrap();
    assert_eq!(
        model.admit_node(CALLER, OTHER_NODE, 2),
        Err(ComputeResultError::Conflict)
    );
    assert_eq!(model.node_view(CALLER, cancelled).unwrap(), cancelled_view);

    // A stop fact without a terminal is also an old-generation fact and is
    // not silently cleared by replacement admission.
    let third = NodeRef { graph: 3, node: 12 };
    let stopped = model.admit_node(CALLER, third, 1).unwrap();
    model.record_physical_stop(CALLER, stopped).unwrap();
    assert_eq!(
        model.admit_node(CALLER, third, 2),
        Err(ComputeResultError::Conflict)
    );
    assert!(model.node_view(CALLER, stopped).unwrap().physical_stop);
}

#[test]
fn stale_result_version_is_rejected_and_cannot_reopen_the_winner() {
    let mut model = ComputeResultModel::new();
    let ticket = model.admit_node(CALLER, NODE, 1).unwrap();
    // The empty slot is version 0; a guessed future version cannot commit.
    assert_eq!(
        model
            .commit_result(CALLER, ticket, 1, CommitValue::Success)
            .unwrap_err(),
        ComputeResultError::ResultVersionStale
    );
    let open = model.node_view(CALLER, ticket).unwrap();
    assert_eq!(open.terminal, None);
    assert_eq!(open.result_version, 0);

    model
        .commit_result(CALLER, ticket, 0, CommitValue::Success)
        .unwrap();
    // An old expected version after a winner is an AlreadyTerminal loss.
    let old = model
        .commit_result(CALLER, ticket, 0, CommitValue::Error)
        .unwrap();
    assert_eq!(old.terminal(), TerminalKind::Success);
    assert!(!old.committed());
    assert_eq!(old.result_version(), 1);
    assert_eq!(
        model
            .node_view(CALLER, ticket)
            .unwrap()
            .dependency_notifications,
        1
    );
}

#[test]
fn result_commit_requires_the_current_authority() {
    let mut model = ComputeResultModel::new();
    let ticket = model.admit_node(CALLER, NODE, 1).unwrap();
    let future = Caller {
        principal: CALLER.principal,
        auth_generation: CALLER.auth_generation + 1,
    };

    assert_eq!(
        model
            .commit_result(OTHER, ticket, 0, CommitValue::Success)
            .unwrap_err(),
        ComputeResultError::Denied
    );
    assert_eq!(
        model
            .commit_result(future, ticket, 0, CommitValue::Success)
            .unwrap_err(),
        ComputeResultError::Denied
    );
    assert_eq!(
        model.cancel_result(OTHER, ticket, 0).unwrap_err(),
        ComputeResultError::Denied
    );
    assert_eq!(
        model.record_physical_stop(OTHER, ticket).unwrap_err(),
        ComputeResultError::Denied
    );
    assert_eq!(
        model.node_view(OTHER, ticket).unwrap_err(),
        ComputeResultError::Denied
    );
    let view = model.node_view(CALLER, ticket).unwrap();
    assert_eq!(view.terminal, None);
    assert_eq!(view.result_version, 0);
    assert_eq!(view.dependency_notifications, 0);
}

#[test]
fn unknown_is_not_a_success_terminal_and_does_not_consume_the_cas_slot() {
    let mut model = ComputeResultModel::new();
    let ticket = model.admit_node(CALLER, NODE, 1).unwrap();
    assert_eq!(
        model
            .commit_result(CALLER, ticket, 0, CommitValue::Unknown)
            .unwrap_err(),
        ComputeResultError::UnknownNotTerminal
    );
    let view = model.node_view(CALLER, ticket).unwrap();
    assert_eq!(view.terminal, None);
    assert_eq!(view.result_version, 0);
    assert_eq!(view.dependency_notifications, 0);

    // The unknown attempt did not install a terminal or consume the slot.
    let won = model
        .commit_result(CALLER, ticket, 0, CommitValue::Success)
        .unwrap();
    assert_eq!(
        won,
        CommitOutcome::Committed {
            terminal: TerminalKind::Success,
            result_version: 1,
        }
    );

    // Unknown stays refused even after a winner exists; it never becomes or
    // returns a Success commit outcome.
    assert_eq!(
        model
            .commit_result(CALLER, ticket, 1, CommitValue::Unknown)
            .unwrap_err(),
        ComputeResultError::UnknownNotTerminal
    );
}

#[test]
fn commit_is_not_a_physical_stop_or_a_delivery() {
    let mut model = ComputeResultModel::new();
    let ticket = model.admit_node(CALLER, NODE, 1).unwrap();
    assert_eq!(
        model.record_delivery(CALLER, ticket).unwrap_err(),
        ComputeResultError::DeliveryBeforeTerminal
    );
    model
        .commit_result(CALLER, ticket, 0, CommitValue::Success)
        .unwrap();
    let committed = model.node_view(CALLER, ticket).unwrap();
    assert_eq!(committed.terminal, Some(TerminalKind::Success));
    assert!(!committed.physical_stop);
    assert!(!committed.delivered);

    model.record_physical_stop(CALLER, ticket).unwrap();
    let stopped = model.node_view(CALLER, ticket).unwrap();
    assert!(stopped.physical_stop);
    assert_eq!(stopped.terminal, committed.terminal);
    assert_eq!(stopped.result_version, committed.result_version);
    assert_eq!(
        stopped.dependency_notifications,
        committed.dependency_notifications
    );
    assert!(!stopped.delivered);

    model.record_delivery(CALLER, ticket).unwrap();
    let delivered = model.node_view(CALLER, ticket).unwrap();
    assert!(delivered.delivered);
    assert_eq!(delivered.terminal, committed.terminal);
    assert_eq!(delivered.result_version, committed.result_version);

    // A physical stop may also be recorded before a terminal; it stays a
    // separate fact and does not install one.
    let other = model.admit_node(CALLER, OTHER_NODE, 1).unwrap();
    model.record_physical_stop(CALLER, other).unwrap();
    assert_eq!(model.node_view(CALLER, other).unwrap().terminal, None);
    let failed = model
        .commit_result(CALLER, other, 0, CommitValue::Error)
        .unwrap();
    assert_eq!(
        failed,
        CommitOutcome::Committed {
            terminal: TerminalKind::Error,
            result_version: 1,
        }
    );
    // Delivery is not success-only: a committed error terminal can also be
    // delivered, and doing so does not change that terminal.
    model.record_delivery(CALLER, other).unwrap();
    let delivered_error = model.node_view(CALLER, other).unwrap();
    assert_eq!(delivered_error.terminal, Some(TerminalKind::Error));
    assert!(delivered_error.delivered);
}
