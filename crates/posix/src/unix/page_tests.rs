use super::*;

#[test]
fn pair_loans_are_atomic_and_last_close_releases_the_rings() {
    let mut p = UnixSockets::new();
    assert_eq!(p.pages_for(1), 0);
    p.set_page_quota(5).unwrap();
    let [a, b] = p.socketpair(1).unwrap();
    assert_eq!(p.pages_for(1), 5);
    assert_eq!(p.socket(1), Err(Errno::Again));
    let other = p.socket(2).unwrap();
    p.write(1, a, b"tail").unwrap();
    p.close(1, a).unwrap();
    assert_eq!(p.pages_for(1), 4);
    let mut buf = [0; 4];
    assert_eq!(p.read(1, b, &mut buf), Ok(4));
    assert_eq!(&buf, b"tail");
    p.close(1, b).unwrap();
    assert_eq!(p.pages_for(1), 0);
    assert_eq!(p.pages_for(2), 1);
    let next = p.socket(1).unwrap();
    assert_ne!(next, a);
    assert_eq!(p.poll(1, a), Err(Errno::Badf));
    p.close(1, next).unwrap();
    p.close(2, other).unwrap();
    assert_eq!(p.committed_pages(), 0);
}

#[test]
fn churn_preserves_owner_isolation_and_high_water_reclaims() {
    let mut p = UnixSockets::new();
    let baseline = p.capacity();
    for _ in 0..16 {
        for owner in 1..=8 {
            for _ in 0..12 {
                p.socketpair(owner).unwrap();
            }
        }
        assert_eq!(p.committed_pages(), 480);
        for owner in 1..=8 {
            p.close_owner(owner);
        }
        assert_eq!(p.committed_pages(), 0);
        assert_eq!(p.capacity(), baseline);
    }
}

extern crate std;
std::thread_local! {
    static LEFT:core::cell::Cell<usize>=const {core::cell::Cell::new(usize::MAX)};
}
struct Failing;
impl Provider for Failing {
    fn allocate<T: 'static>(payer: u32, value: T) -> Result<Page<T>, Errno> {
        LEFT.with(|n| {
            n.set(n.get().checked_sub(1).ok_or(Errno::Nomem)?);
            DefaultStorage::allocate(payer, value)
        })
    }
}

#[test]
fn every_partial_pair_failure_is_reversible() {
    let mut s = UnixSockets::with_provider::<Failing>();
    let cap = s.capacity();
    for step in 0..5 {
        LEFT.set(step);
        assert_eq!(s.socketpair(1), Err(Errno::Nomem));
        assert_eq!(s.capacity(), cap);
        assert_eq!(s.committed_pages(), 0);
    }
    LEFT.set(5);
    let [a, b] = s.socketpair(1).unwrap();
    assert_eq!((a.generation(), b.generation()), (1, 1));
    assert_eq!(s.set_page_quota(1), Err(Errno::Busy));
    assert_eq!(s.close(2, a), Err(Errno::Badf));
    s.close_owner(1);
    assert_eq!(s.committed_pages(), 0);
    LEFT.set(usize::MAX);
}

#[test]
fn failed_connect_never_publishes_a_peer_or_consumes_the_backlog() {
    LEFT.set(2);
    let mut s = UnixSockets::with_provider::<Failing>();
    let server = s.socket(1).unwrap();
    let client = s.socket(2).unwrap();
    s.bind(1, server, b"\0svc").unwrap();
    s.listen(1, server, 1).unwrap();
    let cap = s.capacity();
    for step in 0..4 {
        LEFT.set(step);
        assert_eq!(s.connect(2, client, b"\0svc"), Err(Errno::Nomem));
        assert_eq!(s.accept(1, server), Err(Errno::Again));
        assert_eq!(s.capacity(), cap);
        assert_eq!(s.committed_pages(), 2);
    }
    LEFT.set(4);
    s.connect(2, client, b"\0svc").unwrap();
    assert_eq!((s.pages_for(1), s.pages_for(2)), (1, 5));
    s.close(1, server).unwrap();
    assert_eq!(s.pages_for(2), 4);
    s.close(2, client).unwrap();
    assert_eq!(s.committed_pages(), 0);
    LEFT.set(usize::MAX);
}

#[test]
fn one_payer_cannot_exhaust_unconnected_slots() {
    let mut s = UnixSockets::new();
    for _ in 0..ENDPOINTS * 3 / 4 {
        s.socket(1).unwrap();
    }
    assert_eq!(s.socket(1), Err(Errno::Again));
    s.socketpair(2).unwrap();
    s.close_owner(1);
    assert_eq!(s.committed_pages(), 5);
    s.close_owner(2);
    assert_eq!(s.committed_pages(), 0);
}
