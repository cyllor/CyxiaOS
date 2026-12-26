//! D02 ordinary owner bounds; all callbacks are host test doubles.
//! These do not establish global authority or native completion evidence.
use cyxia_kernel_core::control_plane::{
    Error, Identity,
    d02_owner_v0199::{Completion, Outcome, Owner, Request, State},
};

const A: Identity = Identity {
    id: 1,
    generation: 1,
};
const B: Identity = Identity {
    id: 2,
    generation: 1,
};
const CALLER: Identity = Identity {
    id: 100,
    generation: 1,
};
const WINDOW: u64 = 100_000_000;

fn req(id: u64, group: Identity) -> Request {
    Request {
        caller: CALLER,
        request_id: id,
        package: Identity {
            id: 3,
            generation: 1,
        },
        group,
        digest: [7; 32],
    }
}
fn task(id: u64) -> Identity {
    Identity {
        id: 1000 + id,
        generation: 1,
    }
}
fn owner() -> Owner {
    let mut o = Owner::empty();
    o.bind(1, 1, || Ok(())).unwrap();
    o
}

#[test]
fn ordinary_group_registry_is_bounded_and_failed_registration_is_atomic() {
    let mut o = owner();
    assert_eq!(
        o.register_group(A, || Err(Error::Denied)),
        Err(Error::Denied)
    );
    for id in 1..=16 {
        o.register_group(Identity { id, generation: 1 }, || Ok(()))
            .unwrap();
    }
    assert_eq!(
        o.register_group(Identity { generation: 2, ..A }, || panic!(
            "duplicate verified"
        )),
        Err(Error::Busy)
    );
    let mut verified = false;
    assert_eq!(
        o.register_group(
            Identity {
                id: 17,
                generation: 1
            },
            || {
                verified = true;
                Ok(())
            }
        ),
        Err(Error::Exhausted)
    );
    assert!(!verified);
    assert_eq!(
        o.version(Identity {
            id: 17,
            generation: 1
        }),
        Err(Error::Stale)
    );
    assert_eq!(o.version(A), Ok(0));
}

#[test]
fn saturated_group_retains_unknown_and_other_group_advances() {
    let mut o = owner();
    o.register_group(A, || Ok(())).unwrap();
    o.register_group(B, || Ok(())).unwrap();
    let mut unknown_start = None;
    for id in 1..=8 {
        let now = 1 + ((id - 1) / 2) * WINDOW + id;
        o.submit(req(id, A), now, |_| Ok(())).unwrap();
        let t = o.start_one(now, 0, |_| Ok(())).unwrap().unwrap();
        assert_eq!(t.request, req(id, A));
        if id == 8 {
            unknown_start = Some(t);
        } else {
            assert_eq!(
                o.complete_started(
                    t,
                    Completion {
                        outcome: Outcome::Created(task(id)),
                        completed_ns: now
                    },
                    now,
                    |_, _| Ok(())
                ),
                Ok(State::Created(task(id)))
            );
        }
    }
    let now = 4 * WINDOW + 1;
    assert_eq!(o.counts(), (0, 7, 1));
    o.submit(req(9, A), now, |_| Ok(())).unwrap();
    o.submit(req(10, B), now, |_| Ok(())).unwrap();
    let t = o.start_one(now, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(t.request, req(10, B));
    o.complete_started(
        t,
        Completion {
            outcome: Outcome::Created(task(10)),
            completed_ns: now,
        },
        now,
        |_, _| Ok(()),
    )
    .unwrap();
    assert_eq!(
        o.start_one(now + 1, 0, |_| panic!("full group invoked authorization")),
        Ok(None)
    );
    let unknown = unknown_start.unwrap();
    let done = Completion {
        outcome: Outcome::NoEffect,
        completed_ns: now + 1,
    };
    assert_eq!(
        o.complete_started(unknown, done, now + 1, |_, _| Err(Error::NotReady)),
        Err(Error::NotReady)
    );
    assert_eq!(o.counts(), (1, 8, 1));
    assert_eq!(o.start_one(now + 1, 0, |_| panic!()), Ok(None));
    assert_eq!(
        o.complete_started(unknown, done, now + 2, |_, _| Ok(())),
        Ok(State::Rejected)
    );
    let t = o.start_one(now + 2, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(t.request, req(9, A));
    assert_eq!(o.counts(), (0, 8, 1));
    assert_eq!(
        o.complete_started(unknown, done, now + 2, |_, _| panic!()),
        Err(Error::Stale)
    );
}

#[test]
fn verified_exit_releases_local_group_slot_but_not_window_token() {
    let mut o = owner();
    o.register_group(A, || Ok(())).unwrap();
    for id in 1..=8 {
        let now = 1 + ((id - 1) / 2) * WINDOW + id;
        o.submit(req(id, A), now, |_| Ok(())).unwrap();
        assert_eq!(
            o.service_one(
                now,
                0,
                |_| Ok(()),
                |_| Completion {
                    outcome: Outcome::Created(task(id)),
                    completed_ns: now
                }
            ),
            Ok(Some(State::Created(task(id))))
        );
    }
    let now = 4 * WINDOW + 1;
    o.submit(req(9, A), now, |_| Ok(())).unwrap();
    assert_eq!(
        o.exited(task(1), now, || Err(Error::NotReady)),
        Err(Error::NotReady)
    );
    assert_eq!(o.start_one(now, 0, |_| panic!()), Ok(None));
    o.exited(task(1), now, || Ok(())).unwrap();
    let t = o.start_one(now, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(t.request, req(9, A));
    o.complete_started(
        t,
        Completion {
            outcome: Outcome::NoEffect,
            completed_ns: now,
        },
        now,
        |_, _| Ok(()),
    )
    .unwrap();
    o.submit(req(10, A), now, |_| Ok(())).unwrap();
    let t = o.start_one(now, 0, |_| Ok(())).unwrap().unwrap();
    o.complete_started(
        t,
        Completion {
            outcome: Outcome::NoEffect,
            completed_ns: now,
        },
        now,
        |_, _| Ok(()),
    )
    .unwrap();
    o.submit(req(11, A), now, |_| Ok(())).unwrap();
    assert_eq!(o.start_one(now + 1, 0, |_| panic!()), Ok(None));
    assert_eq!(
        o.start_one(5 * WINDOW, 0, |_| Ok(()))
            .unwrap()
            .unwrap()
            .request,
        req(11, A)
    );
}

#[test]
fn only_an_occupied_exact_creation_authorizes_entry() {
    let mut o = owner();
    o.register_group(A, || Ok(())).unwrap();
    let r = req(1, A);
    let child = task(1);
    o.submit(r, 1, |_| Ok(())).unwrap();
    assert_eq!(o.verify_live_creation(1, &r, child), Err(Error::Stale));
    let t = o.start_one(2, 0, |_| Ok(())).unwrap().unwrap();
    assert_eq!(o.verify_live_creation(1, &r, child), Err(Error::Stale));
    o.complete_started(
        t,
        Completion {
            outcome: Outcome::Created(child),
            completed_ns: 3,
        },
        3,
        |_, _| Ok(()),
    )
    .unwrap();
    assert_eq!(o.verify_live_creation(1, &r, child), Ok(()));
    for wrong in [
        Request { caller: B, ..r },
        Request { group: B, ..r },
        Request { request_id: 2, ..r },
        Request { package: B, ..r },
        Request {
            digest: [0; 32],
            ..r
        },
    ] {
        assert_eq!(o.verify_live_creation(1, &wrong, child), Err(Error::Stale));
    }
    assert_eq!(o.verify_live_creation(2, &r, child), Err(Error::Stale));
    assert_eq!(o.verify_live_creation(1, &r, task(2)), Err(Error::Stale));
    o.exited(child, 4, || Ok(())).unwrap();
    assert_eq!(o.query(r.caller, 1), Ok(State::Created(child)));
    assert_eq!(o.verify_live_creation(1, &r, child), Err(Error::Stale));
}
