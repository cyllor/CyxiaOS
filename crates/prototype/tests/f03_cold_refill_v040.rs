//! Host checks for the cold anonymous refill state machine and opt-in
//! Memory private-page installation. No F05 backing, F08 real I/O/stop, F12 protection or
//! F14 fault result is connected, and this suite is not a runtime or formal
//! gate result.
use cyxia_prototype::domains::{
    Error,
    tasks::memory_cold::{
        ColdCancelOutcome, ColdEvictProof, ColdKey, ColdReadCompletion, ColdReadOutcome,
        ColdReadTicket, ColdRefill, ColdResources, ColdState, ColdWaiterKey, ColdWaiterState,
        MAX_COLD_WAITERS,
    },
};

const K: ColdKey = ColdKey {
    backing_id: 7,
    backing_gen: 2,
    slot_id: 9,
    slot_gen: 3,
    version: 5,
};
const W1: ColdWaiterKey = ColdWaiterKey {
    map_id: 101,
    map_gen: 7,
    request_key: 301,
};
const W2: ColdWaiterKey = ColdWaiterKey {
    map_id: 102,
    map_gen: 7,
    request_key: 302,
};
const W3: ColdWaiterKey = ColdWaiterKey {
    map_id: 103,
    map_gen: 7,
    request_key: 303,
};
const PROOF: ColdEvictProof = ColdEvictProof {
    backing_complete: true,
    refill_and_stop_guaranteed: true,
};

fn key(id: u64) -> ColdKey {
    ColdKey {
        backing_id: 1000 + id,
        backing_gen: 2,
        slot_id: 2000 + id,
        slot_gen: 3,
        version: 5,
    }
}

fn waiter(id: u64) -> ColdWaiterKey {
    ColdWaiterKey {
        map_id: 5000 + id,
        map_gen: 1,
        request_key: 7000 + id,
    }
}

fn room() -> ColdResources {
    ColdResources {
        target_pages: 4,
        metadata: 4,
        io: 4,
        notifications: 4,
    }
}

fn model() -> ColdRefill {
    ColdRefill::new(room())
}

fn to_nonresident(cold: &mut ColdRefill, k: ColdKey) {
    cold.insert_resident(k, 0x11).unwrap();
    cold.prepare_evict(k, PROOF).unwrap();
    let write = cold.begin_writeback(k).unwrap();
    cold.commit_writeback(write).unwrap();
    cold.publish_nonresident(write).unwrap();
}

fn nonresident() -> ColdRefill {
    let mut cold = model();
    to_nonresident(&mut cold, K);
    cold
}

#[test]
fn lifecycle_reaches_resident_through_each_named_state() {
    let mut cold = ColdRefill::new(room());
    cold.insert_resident(K, 0x11).unwrap();
    assert_eq!(cold.state(K), Some(ColdState::Resident));
    assert_eq!(cold.content(K), Some(0x11));

    let refused = ColdEvictProof {
        backing_complete: false,
        ..PROOF
    };
    assert_eq!(cold.prepare_evict(K, refused), Err(Error::Budget));
    assert_eq!(cold.state(K), Some(ColdState::Resident));

    assert_eq!(cold.prepare_evict(K, PROOF), Ok(()));
    assert_eq!(cold.state(K), Some(ColdState::EvictPrepared));
    assert_eq!(
        cold.content(K),
        Some(0x11),
        "prepared eviction keeps the source page"
    );
    let write = cold.begin_writeback(K).unwrap();
    assert_eq!(cold.state(K), Some(ColdState::Writeback));
    assert_eq!(cold.usage().io, 1);
    assert_eq!(cold.commit_writeback(write), Ok(()));
    assert_eq!(cold.state(K), Some(ColdState::EvictCommitted));
    assert_eq!(cold.usage().io, 0);
    assert_eq!(cold.publish_nonresident(write), Ok(()));
    assert_eq!(cold.state(K), Some(ColdState::Nonresident));
    assert_eq!(cold.content(K), None);
    assert_eq!(cold.usage(), ColdResources::default());

    assert_eq!(cold.request_refill(K, W1), Ok(()));
    assert_eq!(cold.state(K), Some(ColdState::FaultWait));
    assert_eq!(cold.waiter_state(W1), Some(ColdWaiterState::FaultWait));
    assert_eq!(
        cold.usage(),
        ColdResources {
            target_pages: 1,
            metadata: 1,
            io: 1,
            notifications: 1,
        }
    );
    let ticket = cold.start_read(K).unwrap();
    assert_eq!(cold.state(K), Some(ColdState::Refilling));
    assert_eq!(cold.waiter_state(W1), Some(ColdWaiterState::Refilling));
    assert_eq!(cold.reads_started(), 1);
    assert_eq!(
        cold.complete_read(ticket, ColdReadOutcome::Ready(0x22)),
        Ok(ColdReadCompletion::Ready)
    );
    assert_eq!(cold.state(K), Some(ColdState::Resident));
    assert_eq!(cold.content(K), Some(0x22));
    assert_eq!(
        cold.usage(),
        ColdResources {
            target_pages: 1,
            metadata: 0,
            io: 0,
            notifications: 1,
        }
    );
    assert_eq!(cold.finish_waiter(W1, W1.map_gen, true), Ok(0x22));
    assert_eq!(cold.waiter_state(W1), Some(ColdWaiterState::Installed));
    assert_eq!(
        cold.usage(),
        ColdResources {
            target_pages: 1,
            metadata: 0,
            io: 0,
            notifications: 0,
        }
    );

    // The target page is real resident occupancy after a refill. It stays
    // charged until that resident page is itself retired by a later eviction.
    assert_eq!(cold.prepare_evict(K, PROOF), Ok(()));
    let write = cold.begin_writeback(K).unwrap();
    assert_eq!(cold.usage().io, 1);
    assert_eq!(cold.commit_writeback(write), Ok(()));
    assert_eq!(cold.usage().io, 0);
    assert_eq!(cold.publish_nonresident(write), Ok(()));
    assert_eq!(cold.usage(), ColdResources::default());
}

#[test]
fn full_waiter_queue_is_capacity_without_new_reservation_or_overwrite() {
    let mut cold = model();
    let keys = [key(1), key(2), key(3), key(4)];
    for k in keys {
        to_nonresident(&mut cold, k);
    }
    for (i, k) in keys.iter().enumerate() {
        cold.request_refill(*k, waiter(i as u64 + 1)).unwrap();
    }
    let before_usage = cold.usage();
    let before_states: Vec<_> = keys.iter().map(|k| cold.state(*k)).collect();
    let before_waiters: Vec<_> = (0..MAX_COLD_WAITERS)
        .map(|i| cold.waiter_state(waiter(i as u64 + 1)))
        .collect();
    assert_eq!(before_usage.notifications, MAX_COLD_WAITERS);

    let extra = waiter(99);
    assert_eq!(cold.request_refill(keys[0], extra), Err(Error::Capacity));
    assert_eq!(cold.waiter_state(extra), None);
    assert_eq!(cold.usage(), before_usage);
    assert_eq!(
        keys.iter().map(|k| cold.state(*k)).collect::<Vec<_>>(),
        before_states
    );
    assert_eq!(
        (0..MAX_COLD_WAITERS)
            .map(|i| cold.waiter_state(waiter(i as u64 + 1)))
            .collect::<Vec<_>>(),
        before_waiters
    );
    assert_eq!(cold.reads_started(), 0);
}

#[test]
fn sequential_withdrawals_do_not_exhaust_waiter_slots() {
    let mut cold = nonresident();
    for id in 0..MAX_COLD_WAITERS as u64 {
        let w = waiter(id);
        cold.request_refill(K, w).unwrap();
        assert_eq!(cold.cancel_waiter(w), Ok(ColdCancelOutcome::Withdrawn));
        assert_eq!(cold.usage(), ColdResources::default());
    }
    assert_eq!(cold.request_refill(K, waiter(100)), Ok(()));
    assert_eq!(cold.usage().notifications, 1);
    assert_eq!(cold.reads_started(), 0);
}

#[test]
fn only_terminal_waiters_can_be_recycled_and_keys_have_no_global_order() {
    let mut cold = nonresident();
    for id in 0..MAX_COLD_WAITERS as u64 {
        cold.request_refill(K, waiter(id)).unwrap();
    }
    let ticket = cold.start_read(K).unwrap();
    let old = waiter(2);
    assert_eq!(
        cold.cancel_waiter(old),
        Ok(ColdCancelOutcome::OthersWaiting)
    );
    // A smaller request key, even for the same mapping, is a distinct W.
    let fresh = ColdWaiterKey {
        request_key: 1,
        ..old
    };
    cold.request_refill(K, fresh).unwrap();
    let usage = cold.usage();
    assert_eq!(cold.request_refill(K, old), Err(Error::Stale));
    assert_eq!(cold.cancel_waiter(old), Err(Error::Stale));
    assert_eq!(cold.usage(), usage);
    assert_eq!(cold.reads_started(), 1);
    cold.complete_read(ticket, ColdReadOutcome::Ready(0x33))
        .unwrap();
    assert_eq!(
        cold.finish_waiter(old, old.map_gen, true),
        Err(Error::Stale)
    );
    for w in [waiter(0), waiter(1), fresh, waiter(3)] {
        assert_eq!(cold.finish_waiter(w, w.map_gen, true), Ok(0x33));
    }
    assert_eq!(cold.usage().notifications, 0);
}

#[test]
fn full_retirement_history_keeps_terminals_until_callbacks_are_drained() {
    let mut cold = nonresident();
    let count = 2 * MAX_COLD_WAITERS as u64;
    for id in 0..count {
        let w = waiter(id);
        cold.request_refill(K, w).unwrap();
        cold.cancel_waiter(w).unwrap();
    }
    assert_eq!(cold.request_refill(K, waiter(count)), Err(Error::Capacity));
    assert_eq!(cold.usage(), ColdResources::default());
    for id in 0..count {
        assert_eq!(
            cold.waiter_state(waiter(id)),
            Some(ColdWaiterState::Cancelled)
        );
    }
    for id in 0..100 {
        cold.confirm_waiter_drained(waiter(id)).unwrap();
        assert_eq!(cold.waiter_state(waiter(id)), None);
        let next = waiter(count + id);
        cold.request_refill(K, next).unwrap();
        assert_eq!(cold.confirm_waiter_drained(next), Err(Error::Busy));
        assert_eq!(cold.cancel_waiter(next), Ok(ColdCancelOutcome::Withdrawn));
        assert_eq!(cold.usage(), ColdResources::default());
    }
}

#[test]
fn draining_a_cancelled_waiter_does_not_release_the_backing_stop_obligation() {
    let mut cold = nonresident();
    cold.request_refill(K, W1).unwrap();
    let ticket = cold.start_read(K).unwrap();
    assert_eq!(cold.cancel_waiter(W1), Ok(ColdCancelOutcome::StopRequired));
    let before = cold.usage();
    cold.confirm_waiter_drained(W1).unwrap();
    assert_eq!(cold.usage(), before);
    assert_eq!(cold.request_refill(K, W1), Err(Error::Busy));
    cold.confirm_stop(ticket).unwrap();
    cold.request_refill(K, W1).unwrap();
    let current = cold.start_read(K).unwrap();
    assert_eq!(
        cold.complete_read(ticket, ColdReadOutcome::Ready(1)),
        Err(Error::Stale)
    );
    cold.complete_read(current, ColdReadOutcome::Ready(2))
        .unwrap();
    assert_eq!(cold.finish_waiter(W1, W1.map_gen, true), Ok(2));
}

#[test]
fn completed_mapping_and_read_failures_free_slots_without_losing_their_results() {
    let mut cold = nonresident();
    let other = key(5);
    to_nonresident(&mut cold, other);
    for w in [W1, W2, W3] {
        cold.request_refill(K, w).unwrap();
    }
    let read = cold.start_read(K).unwrap();
    cold.complete_read(read, ColdReadOutcome::Ready(1)).unwrap();
    assert_eq!(cold.finish_waiter(W1, W1.map_gen, true), Ok(1));
    assert_eq!(cold.finish_waiter(W2, W2.map_gen, false), Err(Error::Auth));
    assert_eq!(
        cold.finish_waiter(W3, W3.map_gen + 1, true),
        Err(Error::Stale)
    );
    cold.request_refill(other, waiter(9)).unwrap();
    let read = cold.start_read(other).unwrap();
    assert_eq!(
        cold.complete_read(read, ColdReadOutcome::Failed),
        Err(Error::Io)
    );

    cold.prepare_evict(K, PROOF).unwrap();
    let write = cold.begin_writeback(K).unwrap();
    cold.commit_writeback(write).unwrap();
    cold.publish_nonresident(write).unwrap();
    for id in 0..MAX_COLD_WAITERS as u64 {
        cold.request_refill(K, waiter(id)).unwrap();
    }
    for (w, result) in [
        (W1, ColdWaiterState::Installed),
        (W2, ColdWaiterState::Unauthorized),
        (W3, ColdWaiterState::Stale),
        (waiter(9), ColdWaiterState::Failed),
    ] {
        assert_eq!(cold.waiter_state(w), Some(result));
        assert_eq!(cold.cancel_waiter(w), Err(Error::Stale));
    }
    assert_eq!(cold.usage().notifications, MAX_COLD_WAITERS);
    assert_eq!(cold.state(other), Some(ColdState::FaultTerminal));
}

#[test]
fn a_second_eviction_must_wait_for_each_refilled_mapping() {
    let mut cold = nonresident();
    cold.request_refill(K, W1).unwrap();
    cold.request_refill(K, W2).unwrap();
    let ticket = cold.start_read(K).unwrap();
    cold.complete_read(ticket, ColdReadOutcome::Ready(0x11))
        .unwrap();
    assert_eq!(cold.cancel_waiter(W2), Ok(ColdCancelOutcome::OthersWaiting));
    let usage = cold.usage();
    assert_eq!(cold.prepare_evict(K, PROOF), Err(Error::Busy));
    assert_eq!(cold.state(K), Some(ColdState::Resident));
    assert_eq!(cold.content(K), Some(0x11));
    assert_eq!(cold.waiter_state(W1), Some(ColdWaiterState::Refilling));
    assert_eq!(cold.usage(), usage);
    assert_eq!(cold.finish_waiter(W1, W1.map_gen, true), Ok(0x11));
    assert_eq!(cold.usage().notifications, 0);
    cold.prepare_evict(K, PROOF).unwrap();
    let write = cold.begin_writeback(K).unwrap();
    cold.commit_writeback(write).unwrap();
    cold.publish_nonresident(write).unwrap();
    assert_eq!(cold.usage(), ColdResources::default());
}

#[test]
fn same_key_waiters_join_one_real_read_but_get_independent_terminal_states() {
    let mut cold = nonresident();
    cold.request_refill(K, W1).unwrap();
    assert_eq!(cold.request_refill(K, W2), Ok(()));
    assert_eq!(cold.waiter_state(W2), Some(ColdWaiterState::FaultWait));
    let ticket = cold.start_read(K).unwrap();
    assert_eq!(cold.request_refill(K, W3), Ok(()));
    assert_eq!(cold.waiter_state(W3), Some(ColdWaiterState::Refilling));
    assert_eq!(cold.state(K), Some(ColdState::Refilling));
    assert_eq!(cold.reads_started(), 1);
    assert_eq!(cold.start_read(K), Err(Error::Busy));
    assert_eq!(cold.reads_started(), 1);
    assert_eq!(cold.usage().notifications, 3);

    assert_eq!(
        cold.complete_read(ticket, ColdReadOutcome::Ready(0xabc)),
        Ok(ColdReadCompletion::Ready)
    );
    assert_eq!(cold.waiter_state(W1), Some(ColdWaiterState::Refilling));
    assert_eq!(cold.finish_waiter(W1, W1.map_gen, true), Ok(0xabc));
    assert_eq!(cold.waiter_state(W1), Some(ColdWaiterState::Installed));
    assert_eq!(
        cold.waiter_state(W2),
        Some(ColdWaiterState::Refilling),
        "finishing W1 did not finalize W2"
    );
    assert_eq!(cold.finish_waiter(W2, W2.map_gen, true), Ok(0xabc));
    assert_eq!(cold.finish_waiter(W3, W3.map_gen, true), Ok(0xabc));
    assert_eq!(cold.waiter_state(W3), Some(ColdWaiterState::Installed));
    assert_eq!(cold.usage().notifications, 0);
    assert_eq!(cold.content(K), Some(0xabc));
    assert_eq!(cold.reads_started(), 1);
}

#[test]
fn cancelling_one_waiter_does_not_cancel_the_shared_read_or_the_other_waiter() {
    let mut cold = nonresident();
    cold.request_refill(K, W1).unwrap();
    cold.request_refill(K, W2).unwrap();
    let ticket = cold.start_read(K).unwrap();

    assert_eq!(cold.cancel_waiter(W1), Ok(ColdCancelOutcome::OthersWaiting));
    assert_eq!(cold.waiter_state(W1), Some(ColdWaiterState::Cancelled));
    assert_eq!(cold.waiter_state(W2), Some(ColdWaiterState::Refilling));
    assert_eq!(cold.state(K), Some(ColdState::Refilling));
    assert_eq!(cold.usage().notifications, 1);
    assert_eq!(cold.reads_started(), 1);

    assert_eq!(
        cold.complete_read(ticket, ColdReadOutcome::Ready(0x77)),
        Ok(ColdReadCompletion::Ready)
    );
    assert_eq!(cold.finish_waiter(W2, W2.map_gen, true), Ok(0x77));
    assert_eq!(cold.waiter_state(W1), Some(ColdWaiterState::Cancelled));
    assert_eq!(cold.content(K), Some(0x77));
    assert_eq!(cold.usage().notifications, 0);
    assert_eq!(cold.reads_started(), 1);
}

#[test]
fn last_waiter_cancel_requires_a_real_stop_or_a_held_result() {
    let mut cold = nonresident();
    cold.request_refill(K, W1).unwrap();
    let ticket = cold.start_read(K).unwrap();

    assert_eq!(cold.cancel_waiter(W1), Ok(ColdCancelOutcome::StopRequired));
    assert_eq!(cold.state(K), Some(ColdState::Refilling));
    assert_eq!(cold.stop_required(K), Some(true));
    assert_eq!(cold.waiter_state(W1), Some(ColdWaiterState::Cancelled));
    assert_eq!(
        cold.usage(),
        ColdResources {
            target_pages: 1,
            metadata: 1,
            io: 1,
            notifications: 0,
        }
    );
    // A new fault cannot silently adopt a read that is being stopped.
    assert_eq!(cold.request_refill(K, W2), Err(Error::Busy));
    assert_eq!(cold.waiter_state(W2), None);

    assert_eq!(
        cold.complete_read(ticket, ColdReadOutcome::Ready(0x55)),
        Ok(ColdReadCompletion::Held)
    );
    assert_eq!(cold.state(K), Some(ColdState::Refilling));
    assert_eq!(cold.content(K), None, "held content was not installed");
    assert_eq!(cold.held_content(K), Some(0x55));
    assert_eq!(
        cold.usage(),
        ColdResources {
            target_pages: 1,
            metadata: 1,
            io: 0,
            notifications: 0,
        }
    );
    assert_eq!(
        cold.finish_waiter(W1, W1.map_gen, true),
        Err(Error::Conflict)
    );

    assert_eq!(cold.confirm_stop(ticket), Ok(()));
    assert_eq!(cold.state(K), Some(ColdState::Nonresident));
    assert_eq!(cold.held_content(K), None);
    assert_eq!(cold.content(K), None);
    assert_eq!(cold.usage(), ColdResources::default());
    assert_eq!(
        cold.complete_read(ticket, ColdReadOutcome::Ready(0x55)),
        Err(Error::Stale)
    );
}

#[test]
fn last_waiter_cancel_before_the_read_withdraws_the_unused_reservation() {
    let mut cold = nonresident();
    cold.request_refill(K, W1).unwrap();
    assert_eq!(cold.cancel_waiter(W1), Ok(ColdCancelOutcome::Withdrawn));
    assert_eq!(cold.waiter_state(W1), Some(ColdWaiterState::Cancelled));
    assert_eq!(cold.state(K), Some(ColdState::Nonresident));
    assert_eq!(cold.usage(), ColdResources::default());
    assert_eq!(cold.reads_started(), 0);
    assert_eq!(cold.start_read(K), Err(Error::Conflict));

    assert_eq!(cold.request_refill(K, W2), Ok(()));
    assert_eq!(cold.state(K), Some(ColdState::FaultWait));
    assert_eq!(
        cold.usage(),
        ColdResources {
            target_pages: 1,
            metadata: 1,
            io: 1,
            notifications: 1,
        }
    );
}

#[test]
fn late_stop_cannot_retire_another_read_or_its_held_result_for_the_same_key() {
    let mut cold = nonresident();
    cold.request_refill(K, W1).unwrap();
    let old = cold.start_read(K).unwrap();
    assert_eq!(cold.cancel_waiter(W1), Ok(ColdCancelOutcome::StopRequired));
    cold.confirm_stop(old).unwrap();

    cold.request_refill(K, W2).unwrap();
    let current = cold.start_read(K).unwrap();
    assert_eq!(cold.confirm_stop(current), Err(Error::Conflict));
    assert_eq!(cold.cancel_waiter(W2), Ok(ColdCancelOutcome::StopRequired));
    let in_flight = cold.usage();
    for stale in [
        old,
        ColdReadTicket {
            epoch: old.epoch,
            ..current
        },
        ColdReadTicket {
            read: old.read,
            ..current
        },
        ColdReadTicket {
            key: key(1),
            ..current
        },
    ] {
        assert_eq!(cold.confirm_stop(stale), Err(Error::Stale));
        assert_eq!(cold.usage(), in_flight);
    }
    assert_eq!(cold.request_refill(K, W3), Err(Error::Busy));

    assert_eq!(
        cold.complete_read(current, ColdReadOutcome::Ready(0x55)),
        Ok(ColdReadCompletion::Held)
    );
    let held = cold.usage();
    assert_eq!(cold.confirm_stop(old), Err(Error::Stale));
    assert_eq!(
        cold.complete_read(current, ColdReadOutcome::Failed),
        Err(Error::Stale)
    );
    assert_eq!(cold.held_content(K), Some(0x55));
    assert_eq!(cold.usage(), held);
    assert_eq!(cold.confirm_stop(current), Ok(()));
    assert_eq!(cold.confirm_stop(current), Err(Error::Stale));
    assert_eq!(cold.usage(), ColdResources::default());
    assert_eq!(cold.request_refill(K, W3), Ok(()));
}

#[test]
fn completion_from_a_superseded_generation_is_stale() {
    let mut cold = nonresident();
    cold.request_refill(K, W1).unwrap();
    let old = cold.start_read(K).unwrap();
    assert_eq!(cold.cancel_waiter(W1), Ok(ColdCancelOutcome::StopRequired));
    assert_eq!(cold.confirm_stop(old), Ok(()));
    assert_eq!(cold.state(K), Some(ColdState::Nonresident));
    assert_eq!(cold.usage(), ColdResources::default());

    cold.request_refill(K, W2).unwrap();
    let current = cold.start_read(K).unwrap();
    assert_ne!(old.epoch, current.epoch);
    assert_eq!(
        cold.complete_read(old, ColdReadOutcome::Ready(0xbad)),
        Err(Error::Stale)
    );
    assert_eq!(cold.state(K), Some(ColdState::Refilling));
    assert_eq!(cold.content(K), None);
    assert_eq!(cold.usage().io, 1);

    assert_eq!(
        cold.complete_read(current, ColdReadOutcome::Ready(0x66)),
        Ok(ColdReadCompletion::Ready)
    );
    assert_eq!(cold.content(K), Some(0x66));
    assert_eq!(cold.finish_waiter(W2, W2.map_gen, true), Ok(0x66));
}

#[test]
fn each_waiter_rechecks_its_own_map_generation_and_permission() {
    let mut cold = nonresident();
    cold.request_refill(K, W1).unwrap();
    cold.request_refill(K, W2).unwrap();
    cold.request_refill(K, W3).unwrap();
    let ticket = cold.start_read(K).unwrap();
    assert_eq!(
        cold.complete_read(ticket, ColdReadOutcome::Ready(0x44)),
        Ok(ColdReadCompletion::Ready)
    );

    assert_eq!(
        cold.finish_waiter(W1, W1.map_gen + 1, true),
        Err(Error::Stale)
    );
    assert_eq!(cold.waiter_state(W1), Some(ColdWaiterState::Stale));
    assert_eq!(cold.finish_waiter(W2, W2.map_gen, false), Err(Error::Auth));
    assert_eq!(cold.waiter_state(W2), Some(ColdWaiterState::Unauthorized));
    assert_eq!(cold.state(K), Some(ColdState::Resident));
    assert_eq!(cold.content(K), Some(0x44));
    assert_eq!(cold.usage().notifications, 1);

    assert_eq!(cold.finish_waiter(W3, W3.map_gen, true), Ok(0x44));
    assert_eq!(cold.waiter_state(W3), Some(ColdWaiterState::Installed));
    assert_eq!(cold.usage().notifications, 0);
    assert_eq!(cold.reads_started(), 1);
}

#[test]
fn read_error_is_fault_terminal_without_a_zero_page() {
    let mut cold = nonresident();
    cold.request_refill(K, W1).unwrap();
    cold.request_refill(K, W2).unwrap();
    let ticket = cold.start_read(K).unwrap();

    assert_eq!(
        cold.complete_read(ticket, ColdReadOutcome::Failed),
        Err(Error::Io)
    );
    assert_eq!(cold.state(K), Some(ColdState::FaultTerminal));
    assert_eq!(cold.content(K), None);
    assert_eq!(cold.held_content(K), None);
    assert_eq!(cold.waiter_state(W1), Some(ColdWaiterState::Failed));
    assert_eq!(cold.waiter_state(W2), Some(ColdWaiterState::Failed));
    assert_eq!(cold.usage(), ColdResources::default());
    assert_eq!(cold.reads_started(), 1);
    assert_eq!(
        cold.complete_read(ticket, ColdReadOutcome::Ready(0)),
        Err(Error::Stale)
    );
    assert_eq!(cold.content(K), None);
    assert_eq!(
        cold.finish_waiter(W1, W1.map_gen, true),
        Err(Error::Conflict)
    );
    assert_eq!(cold.request_refill(K, W3), Err(Error::Conflict));
    assert_eq!(cold.state(K), Some(ColdState::FaultTerminal));
}

#[test]
fn target_metadata_io_and_notifications_are_independent_charges() {
    let mut cold = ColdRefill::new(ColdResources {
        target_pages: 1,
        metadata: 1,
        io: 1,
        notifications: 2,
    });
    to_nonresident(&mut cold, K);
    assert_eq!(cold.request_refill(K, W1), Ok(()));
    assert_eq!(
        cold.usage(),
        ColdResources {
            target_pages: 1,
            metadata: 1,
            io: 1,
            notifications: 1,
        }
    );
    assert_eq!(cold.request_refill(K, W2), Ok(()));
    assert_eq!(
        cold.usage(),
        ColdResources {
            target_pages: 1,
            metadata: 1,
            io: 1,
            notifications: 2,
        }
    );
    // Only the notification charge is exhausted for a join; no new target
    // page, metadata or I/O reservation is created.
    assert_eq!(cold.request_refill(K, W3), Err(Error::Budget));
    assert_eq!(cold.waiter_state(W3), None);
    assert_eq!(
        cold.usage(),
        ColdResources {
            target_pages: 1,
            metadata: 1,
            io: 1,
            notifications: 2,
        }
    );

    let ticket = cold.start_read(K).unwrap();
    assert_eq!(
        cold.complete_read(ticket, ColdReadOutcome::Ready(0x99)),
        Ok(ColdReadCompletion::Ready)
    );
    assert_eq!(
        cold.usage(),
        ColdResources {
            target_pages: 1,
            metadata: 0,
            io: 0,
            notifications: 2,
        }
    );
    assert_eq!(cold.finish_waiter(W1, W1.map_gen, true), Ok(0x99));
    assert_eq!(cold.usage().notifications, 1);
    assert_eq!(cold.finish_waiter(W2, W2.map_gen, true), Ok(0x99));
    assert_eq!(cold.usage().notifications, 0);

    assert_eq!(cold.prepare_evict(K, PROOF), Ok(()));
    let write = cold.begin_writeback(K).unwrap();
    assert_eq!(cold.usage().io, 1);
    assert_eq!(cold.commit_writeback(write), Ok(()));
    assert_eq!(cold.usage().io, 0);
    assert_eq!(cold.publish_nonresident(write), Ok(()));
    assert_eq!(cold.usage(), ColdResources::default());
}

fn budget_refusal(limits: ColdResources) {
    let mut cold = ColdRefill::new(limits);
    to_nonresident(&mut cold, K);
    assert_eq!(cold.request_refill(K, W1), Err(Error::Budget));
    assert_eq!(cold.state(K), Some(ColdState::Nonresident));
    assert_eq!(cold.waiter_state(W1), None);
    assert_eq!(cold.usage(), ColdResources::default());
    assert_eq!(cold.reads_started(), 0);
}

#[test]
fn a_missing_single_charge_refuses_fault_admission_without_a_reservation() {
    budget_refusal(ColdResources {
        target_pages: 0,
        metadata: 4,
        io: 4,
        notifications: 4,
    });
    budget_refusal(ColdResources {
        target_pages: 4,
        metadata: 0,
        io: 4,
        notifications: 4,
    });
    budget_refusal(ColdResources {
        target_pages: 4,
        metadata: 4,
        io: 4,
        notifications: 0,
    });

    // I/O is also independent when another writeback already holds the one
    // available unit. The refused K remains NONRESIDENT with no waiter, and
    // the existing writeback is untouched.
    let mut cold = ColdRefill::new(ColdResources {
        target_pages: 4,
        metadata: 4,
        io: 1,
        notifications: 4,
    });
    to_nonresident(&mut cold, K);
    let other = key(77);
    cold.insert_resident(other, 0x23).unwrap();
    cold.prepare_evict(other, PROOF).unwrap();
    let write = cold.begin_writeback(other).unwrap();
    assert_eq!(cold.usage().io, 1);
    assert_eq!(cold.request_refill(K, W1), Err(Error::Budget));
    assert_eq!(cold.state(K), Some(ColdState::Nonresident));
    assert_eq!(cold.waiter_state(W1), None);
    assert_eq!(
        cold.usage(),
        ColdResources {
            target_pages: 0,
            metadata: 0,
            io: 1,
            notifications: 0,
        }
    );
    assert_eq!(cold.commit_writeback(write), Ok(()));
    assert_eq!(cold.request_refill(K, W1), Ok(()));
}

#[test]
fn writeback_failure_or_uncertainty_retains_io_and_original_page_until_exact_stop() {
    use cyxia_prototype::domains::tasks::memory_cold::ColdWriteFailure;
    for (reason, expected) in [
        (ColdWriteFailure::Failed, ColdState::WriteFailed),
        (ColdWriteFailure::Unknown, ColdState::WriteUnknown),
    ] {
        let mut cold = nonresident();
        cold.request_refill(K, W1).unwrap();
        let read = cold.start_read(K).unwrap();
        cold.complete_read(read, ColdReadOutcome::Ready(0xcafe))
            .unwrap();
        cold.finish_waiter(W1, W1.map_gen, true).unwrap();
        let resident = cold.usage();
        assert_eq!(resident.target_pages, 1);
        cold.prepare_evict(K, PROOF).unwrap();
        let old = cold.begin_writeback(K).unwrap();
        assert_eq!(cold.confirm_write_stop(old), Err(Error::Conflict));
        cold.fail_writeback(old, reason).unwrap();
        assert_eq!(cold.state(K), Some(expected));
        assert_eq!(cold.stop_required(K), Some(true));
        assert_eq!(cold.usage().io, 1);
        assert_eq!(cold.usage().target_pages, 1);
        assert_eq!(cold.content(K), Some(0xcafe));
        assert_eq!(cold.commit_writeback(old), Err(Error::Conflict));
        assert_eq!(cold.publish_nonresident(old), Err(Error::Conflict));
        assert_eq!(cold.request_refill(K, W2), Err(Error::Conflict));
        assert_eq!(cold.prepare_evict(K, PROOF), Err(Error::Conflict));
        cold.confirm_write_stop(old).unwrap();
        assert_eq!(cold.state(K), Some(ColdState::Resident));
        assert_eq!(cold.stop_required(K), Some(false));
        assert_eq!(cold.content(K), Some(0xcafe));
        assert_eq!(cold.usage(), resident);

        cold.prepare_evict(K, PROOF).unwrap();
        let next = cold.begin_writeback(K).unwrap();
        assert_ne!(next, old);
        assert_eq!(cold.fail_writeback(old, reason), Err(Error::Stale));
        assert_eq!(cold.commit_writeback(old), Err(Error::Stale));
        assert_eq!(cold.usage().io, 1);
        cold.fail_writeback(next, reason).unwrap();
        assert_eq!(cold.confirm_write_stop(old), Err(Error::Stale));
        assert_eq!(cold.usage().io, 1);
        cold.confirm_write_stop(next).unwrap();
        cold.prepare_evict(K, PROOF).unwrap();
        let final_attempt = cold.begin_writeback(K).unwrap();
        cold.commit_writeback(final_attempt).unwrap();
        assert_eq!(cold.publish_nonresident(old), Err(Error::Stale));
        assert_eq!(cold.content(K), Some(0xcafe));
        cold.publish_nonresident(final_attempt).unwrap();
        assert_eq!(cold.usage(), ColdResources::default());
    }
}

#[test]
fn refused_writeback_can_abandon_preparation_without_touching_another_io() {
    let mut cold = ColdRefill::new(ColdResources { io: 1, ..room() });
    let other = key(7);
    for key in [K, other] {
        cold.insert_resident(key, 42).unwrap();
        cold.prepare_evict(key, PROOF).unwrap();
    }
    let pending = cold.begin_writeback(K).unwrap();
    assert_eq!(cold.begin_writeback(other), Err(Error::Budget));
    assert_eq!(cold.cancel_prepared_evict(K), Err(Error::Conflict));
    cold.cancel_prepared_evict(other).unwrap();
    assert_eq!(cold.content(other), Some(42));
    assert_eq!(cold.state(other), Some(ColdState::Resident));
    assert_eq!(cold.usage().io, 1);
    cold.commit_writeback(pending).unwrap();
    assert_eq!(cold.usage().io, 0);
}

mod memory_path {
    use super::*;
    use cyxia_prototype::domains::{
        ObjectKey,
        tasks::{CacheHandle, ColdPageBackend, Memory, MemoryBackend},
    };

    const OWNER: ObjectKey = ObjectKey {
        id: 5,
        generation: 2,
    };
    const VA: u64 = 0x10000;
    struct Pages {
        bytes: [u8; 4096],
        staging: [u8; 4096],
        ticket: Option<ColdReadTicket>,
        fail_map: bool,
        fail_revoke: bool,
        mapped: bool,
    }
    impl MemoryBackend for Pages {
        fn zero(&mut self, _: usize) -> Result<(), Error> {
            self.bytes.fill(0);
            Ok(())
        }
        fn map(&mut self, _: ObjectKey, _: u64, _: usize, _: bool) -> Result<(), Error> {
            self.mapped = true;
            if self.fail_map {
                Err(Error::Busy)
            } else {
                Ok(())
            }
        }
        fn revoke(&mut self, _: ObjectKey, _: u64, _: usize) -> Result<(), Error> {
            if self.fail_revoke {
                return Err(Error::Busy);
            }
            self.mapped = false;
            Ok(())
        }
        fn load_cache(&mut self, _: ObjectKey, _: u64, _: usize) -> Result<(), Error> {
            unreachable!()
        }
        fn drop_cache(&mut self, _: CacheHandle) -> Result<(), Error> {
            unreachable!()
        }
    }
    impl ColdPageBackend for Pages {
        fn copy_refill(
            &mut self,
            ticket: ColdReadTicket,
            content: u64,
            frame: usize,
        ) -> Result<(), Error> {
            assert_eq!(frame, 0);
            assert_eq!(content, 0x71);
            assert_eq!(Some(ticket), self.ticket);
            self.bytes.copy_from_slice(&self.staging);
            Ok(())
        }
    }
    fn setup() -> (Memory<1>, ColdRefill, Pages) {
        let mut memory = Memory::new();
        memory.register_owner(OWNER, 1).unwrap();
        (
            memory,
            nonresident(),
            Pages {
                bytes: [0xaa; 4096],
                staging: std::array::from_fn(|index| (index % 251) as u8),
                ticket: None,
                fail_map: false,
                fail_revoke: false,
                mapped: false,
            },
        )
    }
    #[test]
    fn cold_fault_requires_live_ticket_and_preserves_private_bytes() {
        let (mut m, mut cold, mut b) = setup();
        let map = m.reserve_cold(OWNER, VA, false, K, 11, &mut cold).unwrap();
        assert_eq!(m.fault(OWNER, VA, false, &mut b), Err(Error::NotReady));
        let ticket = cold.start_read(K).unwrap();
        assert_eq!(
            m.restore_cold(map, ticket, &mut cold, &mut b),
            Err(Error::NotReady)
        );
        b.ticket = Some(ticket);
        cold.complete_read(ticket, ColdReadOutcome::Ready(0x71))
            .unwrap();
        let stale = ColdReadTicket {
            read: ticket.read + 1,
            ..ticket
        };
        assert_eq!(
            m.restore_cold(map, stale, &mut cold, &mut b),
            Err(Error::Stale)
        );
        assert_eq!(m.stats().free_pages, 1);
        assert_eq!(m.restore_cold(map, ticket, &mut cold, &mut b), Ok(0));
        assert_eq!(m.fault(OWNER, VA, false, &mut b), Ok(0));
        assert_eq!(m.fault(OWNER, VA, true, &mut b), Err(Error::Auth));
        assert_eq!(b.bytes, b.staging);
        assert_eq!(b.bytes[4095], (4095 % 251) as u8);
        assert_eq!(m.stats().zeroed_pages, 0);
        assert_eq!(m.owner_pages(OWNER), Ok(1));
        assert_eq!(cold.usage().notifications, 0);
        assert!(m.reserve_cold(OWNER, VA, true, K, 12, &mut cold).is_err());
        m.unmap_step(OWNER, VA, 1, &mut b).unwrap();
        assert_eq!(b.bytes, [0; 4096]);
        assert_eq!(b.staging[4095], (4095 % 251) as u8);
    }
    #[test]
    fn refused_refill_rolls_back_the_region_and_never_replaces_an_existing_page() {
        let (mut m, _, mut b) = setup();
        let mut cold = ColdRefill::new(ColdResources {
            target_pages: 0,
            ..room()
        });
        to_nonresident(&mut cold, K);
        assert_eq!(
            m.reserve_cold(OWNER, VA, true, K, 11, &mut cold),
            Err(Error::Budget)
        );
        m.reserve(OWNER, VA, 1, true).unwrap();
        m.fault(OWNER, VA, true, &mut b).unwrap();
        b.bytes[17] = 42;
        assert_eq!(
            m.reserve_cold(OWNER, VA, true, K, 12, &mut cold),
            Err(Error::Conflict)
        );
        assert_eq!(b.bytes[17], 42);
        assert_eq!(cold.usage(), ColdResources::default());
        assert_eq!(m.owner_pages(OWNER), Ok(1));
    }

    #[test]
    fn joined_mapping_can_withdraw_and_failed_peer_never_installs_zeroes() {
        let (mut m, mut cold, mut b) = setup();
        let a = m.reserve_cold(OWNER, VA, false, K, 11, &mut cold).unwrap();
        let ticket = cold.start_read(K).unwrap();
        let other = VA + 4096;
        let b_map = m
            .reserve_cold(OWNER, other, true, K, 12, &mut cold)
            .unwrap();
        assert_eq!(cold.reads_started(), 1);
        assert_eq!(
            m.cancel_cold(a, &mut cold),
            Ok(Some(ColdCancelOutcome::OthersWaiting))
        );
        m.unmap_step(OWNER, VA, 1, &mut b).unwrap();
        assert_eq!(
            cold.complete_read(ticket, ColdReadOutcome::Failed),
            Err(Error::Io)
        );
        assert_eq!(
            m.restore_cold(b_map, ticket, &mut cold, &mut b),
            Err(Error::Io)
        );
        assert_eq!(m.fault(OWNER, other, false, &mut b), Err(Error::NotReady));
        assert_eq!(m.cancel_cold(b_map, &mut cold), Ok(None));
        m.unmap_step(OWNER, other, 1, &mut b).unwrap();
        cold.confirm_waiter_drained(a.waiter()).unwrap();
        cold.confirm_waiter_drained(b_map.waiter()).unwrap();
        assert_eq!(b.bytes, [0xaa; 4096]);
        assert_eq!(m.stats().free_pages, 1);
        assert_eq!(cold.usage(), ColdResources::default());
    }

    #[test]
    fn cold_cancel_blocks_late_install_into_reused_address() {
        let (mut m, mut cold, mut b) = setup();
        let map = m.reserve_cold(OWNER, VA, true, K, 11, &mut cold).unwrap();
        let ticket = cold.start_read(K).unwrap();
        assert_eq!(m.unmap_step(OWNER, VA, 1, &mut b), Err(Error::Busy));
        assert_eq!(
            m.cancel_cold(map, &mut cold),
            Ok(Some(ColdCancelOutcome::StopRequired))
        );
        m.unmap_step(OWNER, VA, 1, &mut b).unwrap();
        m.reserve(OWNER, VA, 1, true).unwrap();
        assert_eq!(m.fault(OWNER, VA, true, &mut b), Ok(0));
        b.bytes[0] = 0x55;
        assert_eq!(
            cold.complete_read(ticket, ColdReadOutcome::Ready(0x71)),
            Ok(ColdReadCompletion::Held)
        );
        assert_eq!(
            m.restore_cold(map, ticket, &mut cold, &mut b),
            Err(Error::Stale)
        );
        assert_eq!(b.bytes[0], 0x55);
        cold.confirm_stop(ticket).unwrap();
    }
    #[test]
    fn cold_map_failure_keeps_custody_until_revoke() {
        let (mut m, mut cold, mut b) = setup();
        let map = m.reserve_cold(OWNER, VA, true, K, 11, &mut cold).unwrap();
        let ticket = cold.start_read(K).unwrap();
        cold.complete_read(ticket, ColdReadOutcome::Ready(0x71))
            .unwrap();
        b.ticket = Some(ticket);
        b.fail_map = true;
        assert_eq!(
            m.restore_cold(map, ticket, &mut cold, &mut b),
            Err(Error::Busy)
        );
        assert_eq!(
            m.restore_cold(map, ticket, &mut cold, &mut b),
            Err(Error::Conflict)
        );
        assert_eq!(cold.usage().notifications, 1);
        m.cancel_cold(map, &mut cold).unwrap();
        b.fail_revoke = true;
        assert_eq!(m.unmap_step(OWNER, VA, 1, &mut b), Err(Error::Busy));
        assert_eq!(m.stats().free_pages, 0);
        b.fail_revoke = false;
        m.unmap_step(OWNER, VA, 1, &mut b).unwrap();
        assert_eq!(m.stats().free_pages, 1);
        assert_eq!(b.bytes, [0; 4096]);
    }
}
