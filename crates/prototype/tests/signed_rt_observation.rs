//! Feed actual signed-path observation logic with the scheduler's live jobs.
use cyxia_contracts::realtime::PeriodicContract;
use cyxia_prototype::domains::{
    ObjectKey,
    tasks::{CpuLayout, RealtimeStatus, RunState, Scheduler, ThreadSpec},
};
#[path = "../../../kernel/src/arch/aarch64/production/signed_business/realtime/observation.rs"]
mod observation;
use observation::ReleaseCursor;

const MS: u64 = 1_000_000;
const ROOT: ObjectKey = ObjectKey {
    id: 2,
    generation: 1,
};
const LAYOUT: CpuLayout = CpuLayout {
    business_mask: 1,
    healthy_mask: 1,
    generation: 1,
};

fn setup() -> (Scheduler, ReleaseCursor) {
    let mut scheduler = Scheduler::new();
    let group = ObjectKey {
        id: 100,
        generation: 1,
    };
    scheduler.register_group(group).unwrap();
    let spec = ThreadSpec {
        key: ROOT,
        group,
        cpu: 0,
        allowed_mask: 1,
        minimum_ns: 0,
        budget_ns: 30 * MS,
    };
    let contract = PeriodicContract {
        anchor_ns: 0,
        period_ns: 50 * MS,
        deadline_ns: 20 * MS,
        budget_ns: 10 * MS,
        priority: 1,
    };
    scheduler.admit_realtime(spec, contract, LAYOUT, 0).unwrap();
    let cursor = ReleaseCursor::new();
    cursor.admit(contract.anchor_ns);
    (scheduler, cursor)
}

fn missed(cursor: &ReleaseCursor, status: RealtimeStatus) -> Option<(u64, u64)> {
    cursor.missed(
        status.missed_releases,
        status.contract.period_ns,
        status.next_release_ns,
        status.nominal_ns,
        status.completed,
    )
}

#[test]
fn entirely_missed_without_dispatch_then_skipped_before_a_later_dispatch() {
    let (mut scheduler, cursor) = setup();
    assert_eq!(scheduler.dispatch(0, LAYOUT, 20 * MS, MS).unwrap(), None);
    let idle = scheduler.realtime_status(ROOT).unwrap().unwrap();
    assert_eq!(missed(&cursor, idle), Some((0, 1)));
    assert_eq!(missed(&cursor, idle), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));
    let dispatch = scheduler
        .dispatch(0, LAYOUT, 155 * MS, MS)
        .unwrap()
        .unwrap();
    let active = scheduler.realtime_status(ROOT).unwrap().unwrap();
    assert_eq!(missed(&cursor, active), Some((50 * MS, 2)));
    assert_eq!(missed(&cursor, active), None);
    assert!(cursor.released(150 * MS, active.next_release_ns));
    assert!(!cursor.released(150 * MS, active.next_release_ns));
    assert_eq!(missed(&cursor, active), None);
    assert_eq!(scheduler.active(0), Some(dispatch));
}

#[test]
fn completed_previous_job_is_not_a_new_release_or_a_miss() {
    let (mut scheduler, cursor) = setup();
    let dispatch = scheduler.dispatch(0, LAYOUT, 0, MS).unwrap().unwrap();
    assert!(cursor.released(0, 50 * MS));
    scheduler
        .complete(dispatch, MS, RunState::Blocked, MS)
        .unwrap();
    scheduler.finish_realtime_job(ROOT, 50 * MS, MS).unwrap();
    scheduler.set_runnable(ROOT, true, 70 * MS).unwrap();
    assert_eq!(scheduler.dispatch(0, LAYOUT, 70 * MS, MS).unwrap(), None);
    let idle = scheduler.realtime_status(ROOT).unwrap().unwrap();
    assert!(idle.completed);
    assert_eq!(idle.nominal_ns, Some(0));
    assert_eq!(missed(&cursor, idle), Some((50 * MS, 1)));
    assert_eq!(missed(&cursor, idle), None);
    assert_eq!(scheduler.realtime_status(ROOT).unwrap().unwrap(), idle);
}
