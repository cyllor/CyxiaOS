use super::{Message, ROOT, owner, put};
use publication::Publication;

fn query() -> (owner::Registration, Message) {
    let mut r = owner::Registration::install(ROOT, [0x84; 32], 42, owner::PID).unwrap();
    let mut m = [0; 4096];
    for (i, word) in [0x4359584f574e5231, 1, 1, 1].into_iter().enumerate() {
        put(&mut m, i, word);
    }
    r.handle(ROOT, &mut m).unwrap();
    (r, m)
}
fn entered() -> (owner::Registration, Message) {
    let (mut r, mut m) = query();
    put(&mut m, 2, 2);
    put(&mut m, 3, 2);
    r.handle(ROOT, &mut m).unwrap();
    put(&mut m, 2, 4);
    put(&mut m, 3, 3);
    (r, m)
}

#[test]
fn require_current_entered_identity_and_fresh_request() {
    let (mut r, mut m) = query();
    put(&mut m, 2, 4);
    put(&mut m, 3, 2);
    assert!(r.memory(ROOT, &m).is_err());
    let (mut r, m) = entered();
    assert!(r.memory(2 * ROOT, &m).is_err());
    for i in [
        0, 8, 32, 40, 48, 56, 64, 72, 103, 104, 120, 152, 160, 168, 176, 232, 4095,
    ] {
        let mut bad = m;
        bad[i] ^= 1;
        assert!(r.memory(ROOT, &bad).is_err(), "byte {i}");
    }
    let q = r.memory(ROOT, &m).unwrap();
    assert_eq!((q.session, q.seq, q.op), (42, 3, 4));
    assert!(r.memory(ROOT, &m).is_err());
}

#[test]
fn decode_v8_memory_without_accepting_unbound_shared_files() {
    let (mut r, mut m) = entered();
    for (i, v) in [(2, 10), (20, 256u64 << 30), (25, 1 << 32), (26, u64::MAX)] {
        put(&mut m, i, v);
    }
    for (i, v) in [
        (20, 0),
        (20, 1025),
        (22, 7),
        (23, 6),
        (24, 4096),
        (25, 3 * 4096),
        (26, 8),
        (27, 1),
        (28, 1),
        (28, 2),
        (19, u64::MAX),
    ] {
        let mut bad = m;
        put(&mut bad, i, v);
        assert!(r.memory(ROOT, &bad).is_err(), "word {i} value {v}");
    }
    let q = r.memory(ROOT, &m).unwrap();
    assert_eq!((q.length, q.alignment, q.flags), (256u64 << 30, 1 << 32, 0));
}

#[test]
fn one_writer_one_session_and_published_lifetime() {
    let (mut r, m) = entered();
    let mut q = r.memory(ROOT, &m).unwrap();
    let mut ledger = Publication::empty();
    let ticket = ledger.begin(19, q).unwrap();
    assert!(!ledger.allows(19, q));
    q.ticket = ticket;
    assert!(ledger.allows(19, q));
    assert!(!ledger.allows(20, q));
    assert!(ledger.begin(19, q).is_err());
    ledger.register(4096, 4234).unwrap();
    assert!(ledger.register(4233, 4296).is_err());
    ledger.register(4234, 4296).unwrap();
    assert!(ledger.retire(4234, 4295, true).is_err());
    assert!(ledger.retire(4096, 4237, false).is_err());
    ledger.retire(4234, 4296, true).unwrap();
    assert!(!ledger.overlaps(4234, 4296));
    ledger.end();
    assert!(ledger.writer.is_none());
    assert!(!ledger.allows(19, q));
    assert_eq!(ledger.retire(4096, 4234, true), Err(-16));
    assert_eq!(ledger.retire(0, 8192, false), Err(-16));
    q.ticket = [0; 3];
    q.seq += 1;
    let fresh = ledger.begin(19, q).unwrap();
    assert_ne!(ticket[1], fresh[1]);
    q.ticket = ticket;
    assert!(!ledger.allows(19, q));
}
