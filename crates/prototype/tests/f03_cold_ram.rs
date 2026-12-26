//! Tests for the synchronous backend shared by the signed native VM.
use cyxia_prototype::domains::{
    Error,
    tasks::memory_cold::{ColdKey, ColdRam, ColdWaiterKey},
};

fn binding(fence: u64) -> (ColdKey, ColdWaiterKey) {
    let key = ColdKey {
        backing_id: 7,
        backing_gen: 3,
        slot_id: 5,
        slot_gen: 23,
        version: fence,
    };
    let waiter = ColdWaiterKey {
        map_id: 0x50000,
        map_gen: fence,
        request_key: 41,
    };
    (key, waiter)
}

#[test]
fn all_bytes_survive_source_reuse_and_one_checked_read() {
    let mut slot = ColdRam::EMPTY;
    let (k, w) = binding(1);
    let original: [u8; 4096] = std::array::from_fn(|i| (i % 251) as u8);
    let mut frame = original;
    slot.writeback(k, w, |dst| {
        dst.copy_from_slice(&frame);
        true
    })
    .unwrap();
    assert!(
        slot.read(k, w, |_| panic!("source is not retired"))
            .is_err()
    );
    assert_eq!(slot.writeback(k, w, |_| panic!()), Err(Error::Capacity));
    slot.publish_after_retirement(k).unwrap();
    frame.fill(0xcc);
    assert!(slot.finish(k, w, true).is_err());
    slot.read(k, w, |src| {
        frame.copy_from_slice(src);
        frame == original
    })
    .unwrap();
    assert_eq!(frame, original);
    assert!(slot.read(k, w, |_| panic!("duplicate read")).is_err());
    slot.finish(k, w, true).unwrap();
    assert_eq!(slot.binding(), None);
    assert_eq!(slot.finish(k, w, true), Err(Error::Stale));
}

#[test]
fn cancellation_before_or_after_copy_preserves_exact_generation_and_drains_capacity() {
    let mut slot = ColdRam::EMPTY;
    for fence in 1..=24 {
        let (k, w) = binding(fence);
        slot.writeback(k, w, |dst| {
            assert_eq!(dst, &[0; 4096]);
            dst.fill(fence as u8);
            true
        })
        .unwrap();
        slot.publish_after_retirement(k).unwrap();
        let stale = ColdKey {
            slot_gen: k.slot_gen - 1,
            ..k
        };
        let foreign = ColdWaiterKey {
            map_id: w.map_id + 4096,
            ..w
        };
        assert_eq!(slot.read(stale, w, |_| panic!()), Err(Error::Stale));
        assert_eq!(slot.read(k, foreign, |_| panic!()), Err(Error::Stale));
        assert_eq!(slot.finish(stale, w, false), Err(Error::Stale));
        if fence % 2 == 0 {
            slot.read(k, w, |src| src == &[fence as u8; 4096]).unwrap();
        }
        slot.finish(k, w, false).unwrap();
        assert_eq!(slot.read(k, w, |_| panic!()), Err(Error::Stale));
        assert_eq!(slot.writeback(k, w, |_| panic!()), Err(Error::Stale));
    }
}

#[test]
fn failed_snapshot_or_read_cannot_install_or_replay_an_incomplete_copy() {
    let mut slot = ColdRam::EMPTY;
    let (k, w) = binding(1);
    assert_eq!(
        slot.writeback(k, w, |dst| {
            dst[0] = 9;
            false
        }),
        Err(Error::Io)
    );
    assert_eq!(slot.binding(), None);
    let (k, w) = binding(2);
    slot.writeback(k, w, |dst| {
        assert_eq!(dst[0], 0);
        dst.fill(19);
        true
    })
    .unwrap();
    slot.publish_after_retirement(k).unwrap();
    assert_eq!(slot.read(k, w, |_| false), Err(Error::Io));
    assert!(slot.read(k, w, |_| panic!()).is_err());
    assert!(slot.finish(k, w, true).is_err());
    assert_eq!(slot.binding(), Some((k, w)));
    slot.finish(k, w, false).unwrap();
    assert_eq!(slot.binding(), None);
}
