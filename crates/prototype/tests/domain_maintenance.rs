use cyxia_prototype::{
    domains::{maintenance::*, *},
    policy::ExecutionState,
};
fn key() -> ObjectKey {
    ObjectKey {
        id: 1,
        generation: 1,
    }
}
fn apply(seq: u64) -> ApplyId {
    ApplyId {
        boot_epoch: 1,
        controller_epoch: 1,
        plan_seq: seq,
        action_index: 0,
        target: key(),
    }
}
#[test]
fn optional_budget_is_shared_across_cpu_reservations() {
    let mut b = BackgroundBudgets::new();
    b.register(key(), 100, 50, 0).unwrap();
    let a = b.reserve(key(), 7_000_000, 0).unwrap();
    assert_eq!(b.reserve(key(), 4_000_000, 0), Err(Error::Budget));
    b.complete(a, 6_000_000, 7_000_000).unwrap();
    assert_eq!(b.status(key()).unwrap().spent_ns, 6_000_000);
    assert!(b.reserve(key(), 4_000_000, 7_000_000).is_ok());
    assert_eq!(b.complete(a, 0, 7_000_000), Err(Error::Stale));
}
#[test]
fn unresolved_old_window_cannot_gain_new_budget() {
    let mut b = BackgroundBudgets::new();
    b.register(key(), 100, 0, 0).unwrap();
    let a = b.reserve(key(), 9_000_000, 0).unwrap();
    assert_eq!(b.reserve(key(), 1, 100_000_000), Err(Error::Busy));
    b.complete(a, 9_000_000, 101_000_000).unwrap();
    assert_eq!(
        b.current_status(key(), 101_000_000).unwrap().spent_ns,
        9_000_000
    );
    assert_eq!(b.reserve(key(), 1_000_001, 101_000_000), Err(Error::Budget));
}
#[test]
fn actual_overrun_stays_isolated_until_explicit_stopped_recovery() {
    let mut b = BackgroundBudgets::new();
    b.register(key(), 100, 0, 0).unwrap();
    let a = b.reserve(key(), 10_000_000, 0).unwrap();
    assert_eq!(b.complete(a, 12_000_000, 12_000_000), Err(Error::Budget));
    assert!(b.current_status(key(), 100_000_000).unwrap().overrun);
    assert_eq!(b.reserve(key(), 1, 100_000_000), Err(Error::Budget));
    b.recover_stopped(key(), 100_000_000).unwrap();
    assert!(b.reserve(key(), 1, 100_000_000).is_ok());
}
#[test]
fn expiration_never_reduces_existing_promises() {
    let mut b = BackgroundBudgets::new();
    b.register(key(), 400, 200, 0).unwrap();
    b.install(key(), 400, PolicyStamp::new(1, 0, 0).unwrap(), 0)
        .unwrap();
    let s = b.current_status(key(), POLICY_NS).unwrap();
    assert_eq!(s.budget_milli, 400);
    assert!(s.freeze_admission);
    assert_eq!(b.set_commitment(key(), 250, POLICY_NS), Err(Error::Busy));
    assert!(b.reserve(key(), 1_000_000, POLICY_NS).is_ok());
}
#[test]
fn read_only_optional_projection_keeps_owner_state_and_existing_promises() {
    for committed in [50, 200] {
        let mut b = BackgroundBudgets::new();
        b.register(key(), 400, committed, 0).unwrap();
        b.install(key(), 400, PolicyStamp::new(1, 0, 0).unwrap(), 0)
            .unwrap();
        let old = b.status(key()).unwrap();
        let projected = b.peek_status(key(), POLICY_NS).unwrap();
        assert_eq!(
            projected.budget_milli,
            if committed <= 100 { 100 } else { 400 }
        );
        assert_eq!(projected.freeze_admission, committed > 100);
        assert_eq!(b.status(key()).unwrap(), old);
        assert_eq!(b.peek_status(key(), POLICY_NS).unwrap(), projected);
        assert_eq!(b.current_status(key(), POLICY_NS).unwrap(), projected);
    }
}
#[test]
fn read_only_optional_projection_cannot_settle_debits_or_clear_overruns() {
    let mut b = BackgroundBudgets::new();
    b.register(key(), 100, 0, 0).unwrap();
    let credit = b.reserve(key(), 10, WINDOW_NS - 5).unwrap();
    let held = b.status(key()).unwrap();
    assert_eq!(b.peek_status(key(), WINDOW_NS), Err(Error::Busy));
    assert_eq!(b.status(key()).unwrap(), held);
    assert_eq!(b.complete(credit, 11, WINDOW_NS + 6), Err(Error::Budget));
    let settled = b.status(key()).unwrap();
    let projected = b.peek_status(key(), WINDOW_NS + 7).unwrap();
    assert_eq!(projected.spent_ns, 11);
    assert!(projected.overrun && projected.freeze_admission);
    assert_eq!(b.status(key()).unwrap(), settled);
    assert_eq!(b.current_status(key(), WINDOW_NS + 7).unwrap(), projected);
}

#[test]
fn optional_completion_settles_independent_cpu_counter_and_rejects_wall_reversal() {
    let mut b = BackgroundBudgets::new();
    b.register(key(), 100, 0, 100).unwrap();
    let debit = b.reserve(key(), 10, 100).unwrap();
    assert_eq!(b.complete(debit, 9, 99), Err(Error::Range));
    assert_eq!(b.status(key()).unwrap().reserved_ns, 10);
    b.complete(debit, 9, 101).unwrap();
    assert_eq!(b.status(key()).unwrap().spent_ns, 9);
    assert_eq!(b.status(key()).unwrap().reserved_ns, 0);
    assert_eq!(b.reserve(key(), 1, 100), Err(Error::Range));
    assert_eq!(b.peek_status(key(), 100), Err(Error::Range));
    let over = b.reserve(key(), 5, 102).unwrap();
    assert_eq!(b.complete(over, 6, 103), Err(Error::Budget));
    assert_eq!(b.status(key()).unwrap().reserved_ns, 0);
    assert!(b.status(key()).unwrap().overrun);
}
#[test]
fn optional_late_receipt_carry_is_window_bound_and_order_independent() {
    let mut b = BackgroundBudgets::new();
    b.register(key(), 100, 0, 0).unwrap();
    let early = b.reserve(key(), 1_000_000, 0).unwrap();
    let later = b.reserve(key(), 2_000_000, 1).unwrap();
    b.complete(later, 2_000_000, 2 * WINDOW_NS + 1).unwrap();
    b.complete(early, 1_000_000, WINDOW_NS + 1).unwrap();
    assert_eq!(
        b.peek_status(key(), 2 * WINDOW_NS + 1).unwrap().spent_ns,
        2_000_000
    );
    assert_eq!(b.peek_status(key(), 3 * WINDOW_NS).unwrap().spent_ns, 0);
    assert_eq!(b.current_status(key(), 3 * WINDOW_NS).unwrap().spent_ns, 0);
    assert_eq!(b.reserve(key(), 1, 2 * WINDOW_NS + 1), Err(Error::Range));
}

#[derive(Default)]
struct Service {
    starts: usize,
    stops: usize,
    start_unknown: bool,
    fail: bool,
    running_error: Option<Error>,
}
impl RecoveryBackend for Service {
    fn close_admission(&mut self, _: ObjectKey) -> Result<(), Error> {
        if self.fail {
            Err(Error::Unsupported)
        } else {
            Ok(())
        }
    }
    fn readonly_drained(&mut self, _: ObjectKey) -> Result<bool, Error> {
        Ok(true)
    }
    fn request_stop(&mut self, _: ObjectKey) -> Result<(), Error> {
        self.stops += 1;
        Ok(())
    }
    fn stopped(&mut self, _: ObjectKey) -> Result<bool, Error> {
        Ok(true)
    }
    fn start_generation(&mut self, _: ObjectKey, _: u64) -> Result<(), Error> {
        self.starts += 1;
        if self.start_unknown {
            Err(Error::Io)
        } else {
            Ok(())
        }
    }
    fn running(&mut self, _: ObjectKey, _: u64) -> Result<bool, Error> {
        self.running_error.map_or(Ok(true), Err)
    }
}
#[test]
fn recovery_unknown_start_is_queried_not_repeated() {
    let mut supervisor = RecoverySupervisor::new();
    supervisor.register(key(), 1).unwrap();
    let mut backend = Service {
        start_unknown: true,
        ..Service::default()
    };
    supervisor.begin(apply(1), 1, 0).unwrap();
    for now in 1..=6 {
        supervisor.poll(apply(1), now, &mut backend).unwrap();
    }
    assert_eq!(
        supervisor.query(apply(1)).unwrap().state,
        ExecutionState::Applied
    );
    assert_eq!(backend.starts, 1);
    assert_eq!(backend.stops, 1);
    let again = supervisor.begin(apply(1), 1, 2_000_000_000).unwrap();
    assert_eq!(again.generation, 2);
    assert_eq!(backend.starts, 1);
}

#[test]
fn d14_cooldown_spans_new_generation_and_preserves_same_apply_retry() {
    let mut supervisor = RecoverySupervisor::new();
    supervisor.register(key(), 1).unwrap();
    let mut backend = Service::default();
    let accepted_ns = 100;
    let cooldown_end_ns = accepted_ns + 1_000_000_000;

    supervisor.begin(apply(1), 1, accepted_ns).unwrap();
    for now in accepted_ns + 1..=accepted_ns + 6 {
        supervisor.poll(apply(1), now, &mut backend).unwrap();
    }
    let applied = supervisor.query(apply(1)).unwrap();
    assert_eq!(applied.state, ExecutionState::Applied);
    assert_eq!(applied.generation, key().generation + 1);
    let next = ApplyId {
        target: ObjectKey {
            generation: applied.generation,
            ..key()
        },
        ..apply(2)
    };

    assert_eq!(
        supervisor.begin(apply(1), 1, cooldown_end_ns - 1),
        Ok(applied)
    );
    assert_eq!(
        supervisor.begin(next, 1, cooldown_end_ns - 1),
        Err(Error::Again)
    );
    assert_eq!(supervisor.query(next), Err(Error::Stale));
    assert_eq!(
        supervisor.begin(apply(2), 1, cooldown_end_ns),
        Err(Error::Stale)
    );
    let pending = supervisor.begin(next, 1, cooldown_end_ns).unwrap();
    assert_eq!(pending.state, ExecutionState::Pending);
    assert_eq!(pending.generation, applied.generation + 1);
    assert_eq!(supervisor.begin(next, 1, cooldown_end_ns), Ok(pending));
    assert_eq!((backend.stops, backend.starts), (1, 1));
}

#[test]
fn recovery_failed_observation_keeps_issued_start_owned_and_rejects_clock_rewind() {
    let mut supervisor = RecoverySupervisor::new();
    supervisor.register(key(), 1).unwrap();
    let mut backend = Service {
        running_error: Some(Error::Auth),
        ..Service::default()
    };
    supervisor.begin(apply(1), 1, 0).unwrap();
    for now in 1..=6 {
        supervisor.poll(apply(1), now, &mut backend).unwrap();
    }
    assert_eq!(
        supervisor.query(apply(1)).unwrap().state,
        ExecutionState::Unknown
    );
    assert_eq!(backend.starts, 1);
    assert_eq!(
        supervisor.poll(apply(1), 5, &mut backend),
        Err(Error::Range)
    );
    assert_eq!(
        supervisor.begin(apply(2), 1, 1_000_000_001),
        Err(Error::Busy)
    );
    assert_eq!(supervisor.recover_stopped(key()), Err(Error::Busy));
    backend.running_error = None;
    assert_eq!(
        supervisor.poll(apply(1), 7, &mut backend).unwrap().state,
        ExecutionState::Applied
    );
    assert_eq!(backend.starts, 1);
}

#[test]
fn recovery_whitelist_failures_and_evicted_identity_fail_closed() {
    let mut s = RecoverySupervisor::new();
    s.register(key(), 1).unwrap();
    let mut b = Service {
        fail: true,
        ..Service::default()
    };
    assert_eq!(s.begin(apply(1), 2, 0), Err(Error::Auth));
    s.begin(apply(1), 1, 0).unwrap();
    s.poll(apply(1), 1, &mut b).unwrap();
    s.begin(apply(2), 1, 1_000_000_001).unwrap();
    s.poll(apply(2), 1_000_000_002, &mut b).unwrap();
    assert!(s.isolated(key()).unwrap());
    assert_eq!(s.begin(apply(3), 1, 2_000_000_002), Err(Error::Busy));
    for seq in 3..=280 {
        s.begin(apply(seq), 0, 2_000_000_003).unwrap();
    }
    assert_eq!(s.begin(apply(1), 1, 3_000_000_000), Err(Error::Stale));
}
struct Serial {
    bytes: Vec<u8>,
    capacity: usize,
    now: u64,
    fail: bool,
}
impl ConsoleHardware for Serial {
    fn try_write(&mut self, byte: u8) -> Result<bool, Error> {
        if self.fail {
            return Err(Error::Io);
        }
        if self.bytes.len() >= self.capacity {
            Ok(false)
        } else {
            self.bytes.push(byte);
            Ok(true)
        }
    }
    fn now_ns(&mut self) -> u64 {
        let now = self.now;
        self.now += 10;
        now
    }
}
#[test]
fn serial_partial_fifo_preserves_order_and_actual_version() {
    let mut p = ConsolePump::new();
    p.install(PolicyStamp::new(1, 0, 0).unwrap(), 32, 0)
        .unwrap();
    p.enqueue(b"abcdef", 0).unwrap();
    let mut hw = Serial {
        bytes: vec![],
        capacity: 2,
        now: 0,
        fail: false,
    };
    let first = p.pump(0, &mut hw).unwrap();
    assert_eq!((first.chars, first.policy_version), (2, 1));
    assert!(first.tx_full);
    assert_eq!(p.pump(99_999, &mut hw).unwrap().chars, 0);
    hw.capacity = 10;
    hw.now = 100_000;
    p.pump(100_000, &mut hw).unwrap();
    assert_eq!(hw.bytes, b"abcdef");
    assert_eq!(p.queued(), 0);
}
#[test]
fn audit_storage_is_independent_and_uncertain_serial_is_not_retried() {
    let mut p = ConsolePump::new();
    p.enqueue(&[1; 4096], 0).unwrap();
    assert_eq!(p.enqueue(&[2], 0), Err(Error::Again));
    p.audit_enqueue(b"critical").unwrap();
    let mut hw = Serial {
        bytes: vec![],
        capacity: 10,
        now: 0,
        fail: true,
    };
    assert_eq!(p.pump(0, &mut hw), Err(Error::Io));
    assert!(p.cpu_ns > 0);
    hw.fail = false;
    hw.now = 1_000_000;
    assert_eq!(p.pump(1_000_000, &mut hw), Err(Error::Io));
    assert!(hw.bytes.is_empty());
    let mut bytes = [0; 8];
    assert_eq!(p.audit_read(&mut bytes), 8);
    assert_eq!(&bytes, b"critical");
    p.audit_ack(8).unwrap();
    assert_eq!(p.audit_read(&mut bytes), 0);
}

#[test]
fn console_accepted_prefix_remains_accounted_when_clock_or_retry_fails() {
    struct Script {
        start: u64,
        end: u64,
        reads: usize,
        accepted: Vec<u8>,
    }
    impl ConsoleHardware for Script {
        fn try_write(&mut self, byte: u8) -> Result<bool, Error> {
            if self.accepted.is_empty() {
                self.accepted.push(byte);
                Ok(true)
            } else {
                Ok(false)
            }
        }
        fn now_ns(&mut self) -> u64 {
            self.reads += 1;
            if self.reads == 1 {
                self.start
            } else {
                self.end
            }
        }
    }
    for (start, end, expected) in [
        (10, 9, Error::Range),
        (u64::MAX - 10, u64::MAX, Error::Overflow),
    ] {
        let mut p = ConsolePump::new();
        p.enqueue(b"ab", 0).unwrap();
        let mut hw = Script {
            start,
            end,
            reads: 0,
            accepted: vec![],
        };
        assert_eq!(p.pump(0, &mut hw), Err(expected));
        assert_eq!(hw.accepted, b"a");
        assert_eq!(p.written, 1);
        assert_eq!(p.queued(), 1);
        assert!(p.poisoned());
        assert_eq!(p.pump(0, &mut hw), Err(Error::Io));
        assert_eq!(hw.accepted, b"a");
        p.audit_enqueue(b"fault").unwrap();
        let mut audit = [0; 5];
        assert_eq!(p.audit_read(&mut audit), 5);
        assert_eq!(&audit, b"fault");
    }
}

#[test]
fn wave6_optional_budget_keeps_partial_and_cross_group_debits() {
    let mut b = BackgroundBudgets::new();
    let other = ObjectKey {
        id: 2,
        generation: 1,
    };
    b.register(key(), 100, 0, 0).unwrap();
    b.register(other, 100, 0, 0).unwrap();
    let a = b.reserve(key(), 3_000_000, 0).unwrap();
    let held = b.reserve(key(), 4_000_000, 1).unwrap();
    let independent = b.reserve(other, 2_000_000, 1).unwrap();
    b.complete(a, 0, 2).unwrap();
    assert_eq!(b.status(key()).unwrap().reserved_ns, 4_000_000);
    assert_eq!(b.peek_status(key(), WINDOW_NS), Err(Error::Busy));
    assert_eq!(b.recover_stopped(key(), WINDOW_NS), Err(Error::Busy));
    assert_eq!(b.reserve(key(), 1, WINDOW_NS), Err(Error::Busy));
    b.complete(held, 1_000_000, WINDOW_NS + 1).unwrap();
    assert_eq!(b.peek_status(key(), WINDOW_NS + 1).unwrap().reserved_ns, 0);
    assert_eq!(
        b.peek_status(key(), WINDOW_NS + 1).unwrap().spent_ns,
        1_000_000
    );
    assert_eq!(b.peek_status(other, WINDOW_NS + 1), Err(Error::Busy));
    assert_eq!(b.complete(held, 0, WINDOW_NS + 1), Err(Error::Stale));
    b.complete(independent, 0, WINDOW_NS + 2).unwrap();
    assert_eq!(b.current_status(other, WINDOW_NS + 2).unwrap().spent_ns, 0);
}

#[test]
fn wave6_recovery_full_history_evicts_only_oldest_terminal_receipt() {
    let mut s = RecoverySupervisor::new();
    s.register(key(), 1).unwrap();
    let pending = s.begin(apply(1), 1, 0).unwrap();
    for seq in 2..=272 {
        s.begin(apply(seq), 0, seq).unwrap();
    }
    assert_eq!(s.query(apply(1)), Ok(pending));
    assert!(s.query(apply(2)).is_ok());
    assert_eq!(s.begin(apply(273), 1, 2_000_000_000), Err(Error::Busy));
    s.begin(apply(273), 0, 273).unwrap();
    assert_eq!(s.query(apply(2)), Err(Error::Stale));
    assert!(s.query(apply(3)).is_ok());
    assert_eq!(s.query(apply(1)), Ok(pending));
    assert_eq!(s.begin(apply(1), 1, 2_000_000_001), Ok(pending));
    assert_eq!(s.recover_stopped(key()), Err(Error::Busy));
}

#[test]
fn expiry_preserves_charged_window_until_baseline_fits() {
    let mut b = BackgroundBudgets::new();
    let snapshot = WINDOW_NS / 2;
    let expiry = snapshot + POLICY_NS;
    b.register(key(), 400, 50, 0).unwrap();
    b.install(
        key(),
        400,
        PolicyStamp::new(1, snapshot, snapshot).unwrap(),
        snapshot,
    )
    .unwrap();
    let d = b.reserve(key(), 20_000_000, expiry - 40_000_000).unwrap();
    b.complete(d, 20_000_000, expiry - 10_000_000).unwrap();
    let before = b.status(key()).unwrap();
    let projected = b.peek_status(key(), expiry).unwrap();
    assert_eq!(b.status(key()).unwrap(), before);
    assert_eq!(projected.budget_milli, 400);
    assert!(projected.freeze_admission);
    assert_eq!(projected.spent_ns, 20_000_000);
    assert_eq!(b.current_status(key(), expiry).unwrap(), projected);
    let next = b
        .current_status(key(), (expiry / WINDOW_NS + 1) * WINDOW_NS)
        .unwrap();
    assert_eq!(next.budget_milli, 100);
    assert!(!next.freeze_admission);
    assert_eq!(next.spent_ns, 0);
}

#[test]
fn expiry_preserves_live_reservations_then_rechecks_baseline_after_receipt() {
    let mut b = BackgroundBudgets::new();
    let snapshot = WINDOW_NS / 2;
    let expiry = snapshot + POLICY_NS;
    b.register(key(), 400, 50, 0).unwrap();
    b.install(
        key(),
        400,
        PolicyStamp::new(1, snapshot, snapshot).unwrap(),
        snapshot,
    )
    .unwrap();
    let d = b.reserve(key(), 20_000_000, expiry - 40_000_000).unwrap();
    let projected = b.peek_status(key(), expiry).unwrap();
    assert_eq!(projected.budget_milli, 400);
    assert_eq!(projected.reserved_ns, 20_000_000);
    assert!(projected.freeze_admission);
    assert_eq!(b.current_status(key(), expiry).unwrap(), projected);
    assert_eq!(b.set_commitment(key(), 60, expiry), Err(Error::Busy));
    b.complete(d, 5_000_000, expiry + 1).unwrap();
    let settled = b.current_status(key(), expiry + 1).unwrap();
    assert_eq!(settled.budget_milli, 100);
    assert_eq!(settled.reserved_ns, 0);
    assert_eq!(settled.spent_ns, 5_000_000);
    assert!(!settled.freeze_admission);
}

#[test]
fn expiry_stopped_recovery_does_not_erase_charged_window() {
    let mut b = BackgroundBudgets::new();
    let snapshot = WINDOW_NS / 2;
    let expiry = snapshot + POLICY_NS;
    b.register(key(), 400, 50, 0).unwrap();
    b.install(
        key(),
        400,
        PolicyStamp::new(1, snapshot, snapshot).unwrap(),
        snapshot,
    )
    .unwrap();
    let d = b.reserve(key(), 15_000_000, expiry - 40_000_000).unwrap();
    assert_eq!(
        b.complete(d, 20_000_000, expiry - 10_000_000),
        Err(Error::Budget)
    );
    b.recover_stopped(key(), expiry).unwrap();
    let status = b.status(key()).unwrap();
    assert!(!status.overrun);
    assert!(status.freeze_admission);
    assert_eq!(status.budget_milli, 400);
    assert_eq!(status.spent_ns, 20_000_000);
}

fn r404_frozen_zero_commitment() -> (BackgroundBudgets, OptionalStatus, u64) {
    let mut b = BackgroundBudgets::new();
    let snapshot = WINDOW_NS / 2;
    let expiry = snapshot + POLICY_NS;
    b.register(key(), 400, 0, 0).unwrap();
    b.install(
        key(),
        400,
        PolicyStamp::new(1, snapshot, snapshot).unwrap(),
        snapshot,
    )
    .unwrap();
    let d = b.reserve(key(), 20_000_000, expiry - 40_000_000).unwrap();
    b.complete(d, 20_000_000, expiry - 10_000_000).unwrap();
    let before = b.current_status(key(), expiry).unwrap();
    assert!(before.freeze_admission);
    assert_eq!(before.committed_milli, 0);
    assert_eq!(before.spent_ns, 20_000_000);
    assert_eq!(before.reserved_ns, 0);
    (b, before, expiry)
}

#[test]
fn r404_frozen_zero_commitment_rejects_fresh_optional_debit() {
    let (mut b, before, expiry) = r404_frozen_zero_commitment();
    let result = b.reserve(key(), 1, expiry);
    println!(
        "before={before:?}; reserve={result:?}; after={:?}",
        b.status(key())
    );
    assert!(
        result.is_err(),
        "fresh OPTIONAL debit must be denied during frozen admission with zero commitment"
    );
}

#[test]
fn r404_frozen_zero_commitment_preserves_accounting() {
    let (mut b, before, expiry) = r404_frozen_zero_commitment();
    let result = b.reserve(key(), 1, expiry);
    println!(
        "before={before:?}; reserve={result:?}; after={:?}",
        b.status(key())
    );
    assert_eq!(
        b.status(key()).unwrap(),
        before,
        "denial must preserve spent/reserved/commitment"
    );
}

#[test]
fn r405_unfrozen_zero_commitment_can_reserve_unused_supply() {
    let mut b = BackgroundBudgets::new();
    b.register(key(), 100, 0, 0).unwrap();
    let debit = b.reserve(key(), 1, 0).unwrap();
    b.complete(debit, 1, 1).unwrap();
    assert_eq!(b.status(key()).unwrap().spent_ns, 1);
}

#[test]
fn r405_frozen_zero_commitment_keeps_old_debit_and_reopens_on_legal_fallback() {
    let mut b = BackgroundBudgets::new();
    let snapshot = WINDOW_NS / 2;
    let expiry = snapshot + POLICY_NS;
    b.register(key(), 400, 0, 0).unwrap();
    b.install(
        key(),
        400,
        PolicyStamp::new(1, snapshot, snapshot).unwrap(),
        snapshot,
    )
    .unwrap();
    let old = b.reserve(key(), 20_000_000, expiry - 40_000_000).unwrap();
    let before = b.current_status(key(), expiry).unwrap();
    assert!(before.freeze_admission);
    assert_eq!(before.reserved_ns, 20_000_000);
    assert_eq!(b.reserve(key(), 1, expiry), Err(Error::Busy));
    assert_eq!(b.status(key()).unwrap(), before);
    b.complete(old, 5_000_000, expiry + 1).unwrap();
    let after = b.current_status(key(), expiry + 1).unwrap();
    assert!(!after.freeze_admission);
    assert_eq!(after.budget_milli, 100);
    assert_eq!(after.spent_ns, 5_000_000);
    assert_eq!(after.reserved_ns, 0);
    assert_eq!(b.complete(old, 0, expiry + 1), Err(Error::Stale));
    assert!(b.reserve(key(), 1, expiry + 1).is_ok());
}
