//! L5 (S5) migration / relocation host evidence on the production Scheduler:
//! the paired completion supply fences relocation until *both* receipts settle,
//! and a relocation carries cumulative consumption and generation without
//! clearing debt or re-issuing credit. Host owner/accounting evidence only; the
//! native source-stop capture and native migration run are NOT_RUN (L1).
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{
        BusinessReceipt, CompletionReceipt, CompletionSupply, CpuLayout, ExecutionStop, RunState,
        Scheduler, ThreadSpec,
    },
};

const MS: u64 = 1_000_000;
const JOB_NS: u64 = 2 * MS;
const COMPLETION_NS: u64 = 100_000;
fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 7 }
}
fn layout() -> CpuLayout {
    CpuLayout {
        business_mask: 15,
        healthy_mask: 15,
        generation: 7,
    }
}
fn scheduler() -> Scheduler {
    let mut s = Scheduler::new();
    s.register_group(key(900)).unwrap();
    s.admit(
        ThreadSpec {
            key: key(256),
            group: key(900),
            cpu: 0,
            allowed_mask: 15,
            minimum_ns: 0,
            budget_ns: 50 * MS,
        },
        layout(),
        1,
    )
    .unwrap();
    s
}

#[test]
fn paired_supply_fences_relocation_until_both_receipts_settle() {
    let mut s = scheduler();
    let supply = CompletionSupply::reserve(&mut s, 0, layout(), 1, JOB_NS, 5 * MS, COMPLETION_NS)
        .unwrap()
        .unwrap();
    let dispatch = supply.dispatch();
    // Active business grant fences relocation.
    assert_eq!(
        s.relocate(dispatch.thread, 1, layout(), 2),
        Err(Error::Busy)
    );
    supply
        .confirm_stop(&mut s, |_| Ok(ExecutionStop::Returned))
        .unwrap();
    let turn = supply.begin_completion(&mut s, 0, layout(), 12).unwrap();
    // Stopped but unsettled: still fenced.
    assert_eq!(
        s.relocate(dispatch.thread, 1, layout(), 13),
        Err(Error::Busy)
    );
    supply
        .settle_business(
            &mut s,
            BusinessReceipt {
                actual_ns: 10_000,
                state: RunState::Runnable,
                finished_ns: 12,
                ran_workload: true,
            },
        )
        .unwrap();
    // Business settled but completion debt retained: still fenced.
    assert_eq!(
        s.relocate(dispatch.thread, 1, layout(), 14),
        Err(Error::Busy)
    );
    supply
        .settle_completion(
            &mut s,
            0,
            turn,
            CompletionReceipt {
                actual_ns: 20_000,
                finished_ns: 32,
            },
        )
        .unwrap();
    // Both receipts settled: relocation may proceed and carries the debt.
    s.relocate(dispatch.thread, 1, layout(), 33).unwrap();
    assert_eq!(s.cpu_spent_ns(1), Ok(10_000));
    // Source debits are retained until its aligned window ends; a move cannot
    // manufacture free credit.
    assert_eq!(s.cpu_spent_ns(0), Ok(30_000));
    assert_eq!(s.thread_cpu_ns(dispatch.thread), Ok(10_000));
}

#[test]
fn relocation_preserves_cumulative_consumption_and_generation() {
    let mut s = scheduler();
    let d = s.dispatch(0, layout(), 1, 4 * MS).unwrap().unwrap();
    s.complete(d, 3 * MS, RunState::Runnable, 4 * MS).unwrap();
    assert_eq!(s.thread_cpu_ns(key(256)), Ok(3 * MS));
    // Relocate must observe a monotonic clock at/after the settled receipt.
    s.relocate(key(256), 1, layout(), 5 * MS).unwrap();
    // Destination accounts carried consumption; source retains its debit.
    assert_eq!(s.cpu_spent_ns(1), Ok(3 * MS));
    assert_eq!(s.cpu_spent_ns(0), Ok(3 * MS));
    assert_eq!(s.thread_cpu_ns(key(256)), Ok(3 * MS));
    // The next dispatch sees the prior consumption: budget is not reset and the
    // generation/identity anchor is unchanged.
    let next = s.dispatch(1, layout(), 6 * MS, 50 * MS).unwrap().unwrap();
    assert_eq!(next.thread, key(256));
    assert_eq!(next.core_generation, layout().generation);
    assert_eq!(next.reserved_ns, 50 * MS - 3 * MS);
    assert_eq!(s.committed_ns(1), 50 * MS);
    assert_eq!(s.committed_ns(0), 0);
}

#[test]
fn relocation_refuses_an_unhealthy_or_unadmitted_target_without_moving_debt() {
    let mut s = scheduler();
    let d = s.dispatch(0, layout(), 1, 4 * MS).unwrap().unwrap();
    s.complete(d, 3 * MS, RunState::Runnable, 4 * MS).unwrap();
    let unhealthy = CpuLayout {
        healthy_mask: 15 & !(1 << 1),
        ..layout()
    };
    assert_eq!(s.relocate(key(256), 1, unhealthy, 5 * MS), Err(Error::Auth));
    // Debt and placement are untouched by the refused move.
    assert_eq!(s.cpu_spent_ns(0), Ok(3 * MS));
    assert_eq!(s.cpu_spent_ns(1), Ok(0));
    assert_eq!(s.committed_ns(0), 50 * MS);
    assert_eq!(s.thread_cpu_ns(key(256)), Ok(3 * MS));
}
