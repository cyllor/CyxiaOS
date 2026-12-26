//! Exercise the exact signed worker's spawn gate with the real scheduler.
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{CpuLayout, ExecutionStop, Scheduler, ThreadSpec},
};
#[path = "../../../kernel/src/arch/aarch64/production/signed_business/task_services/child_admission.rs"]
mod child_admission;
const LAYOUT: CpuLayout = CpuLayout {
    business_mask: 0b1111,
    healthy_mask: 0b1111,
    generation: 7,
};
fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 7 }
}
fn spec(id: u64) -> ThreadSpec {
    ThreadSpec {
        key: key(id),
        group: key(10),
        cpu: 2,
        allowed_mask: 1 << 2,
        minimum_ns: 0,
        budget_ns: 10_000_000,
    }
}
fn fixture() -> Scheduler {
    let mut s = Scheduler::new();
    s.register_group(key(10)).unwrap();
    s.register_group(key(11)).unwrap();
    s.admit(spec(1), LAYOUT, 0).unwrap();
    s
}
#[test]
fn a_registered_parent_is_insufficient_without_its_live_grant() {
    let mut s = fixture();
    assert_eq!(
        child_admission::admit(&mut s, key(1), spec(2), LAYOUT, 0, || Ok(LAYOUT)),
        Err(Error::Stale)
    );
    let pair = s
        .dispatch_with_completion_reserve(2, LAYOUT, 0, 40, 0, 2)
        .unwrap()
        .unwrap();
    s.confirm_dispatch_stopped(pair.completion(), |_| Ok(ExecutionStop::Returned))
        .unwrap();
    assert_eq!(
        child_admission::admit(&mut s, key(1), spec(2), LAYOUT, 1, || Ok(LAYOUT)),
        Err(Error::Stale)
    );
    assert_eq!(s.thread_count(), 1);
}
#[test]
fn parent_group_identity_and_affinity_are_checked_inside_the_gate() {
    let mut s = fixture();
    s.dispatch(2, LAYOUT, 0, 100).unwrap().unwrap();
    for (parent, child) in [
        (key(9), spec(2)),
        (
            ObjectKey {
                generation: 8,
                ..key(1)
            },
            spec(2),
        ),
        (
            key(1),
            ThreadSpec {
                group: key(11),
                ..spec(2)
            },
        ),
        (
            key(1),
            ThreadSpec {
                allowed_mask: 0b1100,
                ..spec(2)
            },
        ),
        (
            key(1),
            ThreadSpec {
                key: ObjectKey {
                    generation: 6,
                    ..key(2)
                },
                ..spec(2)
            },
        ),
    ] {
        assert!(child_admission::admit(&mut s, parent, child, LAYOUT, 1, || Ok(LAYOUT)).is_err());
        assert_eq!(s.thread_count(), 1);
    }
}
#[test]
fn loss_at_publication_unwinds_only_the_unentered_child() {
    let mut s = fixture();
    let d = s.dispatch(2, LAYOUT, 0, 100).unwrap().unwrap();
    let issued = s.cpu_spent_ns(2).unwrap();
    for result in [
        Err(Error::Auth),
        Ok(CpuLayout {
            generation: 8,
            ..LAYOUT
        }),
        Ok(CpuLayout {
            healthy_mask: 3,
            ..LAYOUT
        }),
        Ok(CpuLayout {
            business_mask: 3,
            ..LAYOUT
        }),
    ] {
        let mut checked = false;
        let res = child_admission::admit(&mut s, key(1), spec(2), LAYOUT, 1, || {
            checked = true;
            result
        });
        assert!(res.is_err());
        assert!(checked);
        assert_eq!(s.active(2), Some(d));
        assert_eq!(s.thread_affinity(key(2)), Err(Error::Stale));
        assert_eq!(s.cpu_spent_ns(2), Ok(issued));
        assert_eq!(s.thread_count(), 1);
    }
    child_admission::admit(&mut s, key(1), spec(2), LAYOUT, 1, || Ok(LAYOUT)).unwrap();
    assert_eq!(s.thread_count(), 2);
    assert_eq!(s.thread_affinity(key(2)), Ok(1 << 2));
    assert!(child_admission::admit(&mut s, key(1), spec(2), LAYOUT, 1, || Ok(LAYOUT)).is_err());
    assert_eq!(s.thread_count(), 2);
}

#[test]
fn entry_requires_the_dispatched_child_and_live_parent_in_the_same_group() {
    let mut s = Scheduler::new();
    s.register_group(key(10)).unwrap();
    s.register_group(key(11)).unwrap();
    s.admit(spec(2), LAYOUT, 0).unwrap();
    assert!(child_admission::check_entry(&s, key(1), spec(2), LAYOUT).is_err());
    s.dispatch(2, LAYOUT, 0, 100).unwrap().unwrap();
    assert!(child_admission::check_entry(&s, key(1), spec(2), LAYOUT).is_err());
    s.admit(spec(1), LAYOUT, 1).unwrap();
    s.admit(
        ThreadSpec {
            group: key(11),
            ..spec(3)
        },
        LAYOUT,
        1,
    )
    .unwrap();
    child_admission::check_entry(&s, key(1), spec(2), LAYOUT).unwrap();
    for parent in [key(2), key(3), key(4)] {
        assert!(child_admission::check_entry(&s, parent, spec(2), LAYOUT).is_err());
    }
    for child in [
        spec(1),
        ThreadSpec {
            budget_ns: 1,
            ..spec(2)
        },
        ThreadSpec {
            allowed_mask: 0b1100,
            ..spec(2)
        },
        ThreadSpec {
            group: key(11),
            ..spec(2)
        },
    ] {
        assert!(child_admission::check_entry(&s, key(1), child, LAYOUT).is_err());
    }
    for changed in [
        CpuLayout {
            generation: 8,
            ..LAYOUT
        },
        CpuLayout {
            healthy_mask: 3,
            ..LAYOUT
        },
        CpuLayout {
            business_mask: 3,
            ..LAYOUT
        },
    ] {
        assert!(child_admission::check_entry(&s, key(1), spec(2), changed).is_err());
    }
}
