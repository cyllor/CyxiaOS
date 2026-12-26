use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{
        CacheHandle, Memory, MemoryBackend, StagedPageBackend,
        memory_cold::{ColdEvictProof, ColdKey, ColdRefill, ColdResources},
    },
};
const OWNER: ObjectKey = ObjectKey {
    id: 11,
    generation: 2,
};
const KEY: ColdKey = ColdKey {
    backing_id: 1,
    backing_gen: 1,
    slot_id: 5,
    slot_gen: 8,
    version: 3,
};
#[derive(Default)]
struct Pages {
    bytes: Vec<[u8; 4096]>,
    writes: usize,
    drops: usize,
    stop_blocked: bool,
    fail_copy: bool,
}
impl MemoryBackend for Pages {
    fn zero(&mut self, f: usize) -> Result<(), Error> {
        self.bytes[f].fill(0);
        Ok(())
    }
    fn map(&mut self, k: ObjectKey, _: u64, _: usize, _: bool) -> Result<(), Error> {
        assert_eq!(k, OWNER);
        Ok(())
    }
    fn revoke(&mut self, k: ObjectKey, _: u64, _: usize) -> Result<(), Error> {
        assert_eq!(k, OWNER);
        Ok(())
    }
    fn load_cache(&mut self, _: ObjectKey, _: u64, _: usize) -> Result<(), Error> {
        panic!("staged load must not repeat I/O")
    }
    fn drop_cache(&mut self, _: CacheHandle) -> Result<(), Error> {
        if self.stop_blocked {
            return Err(Error::Busy);
        }
        self.drops += 1;
        Ok(())
    }
}
impl StagedPageBackend for Pages {
    fn copy_staged(&mut self, frame: usize, bytes: &[u8; 4096]) -> Result<(), Error> {
        self.writes += 1;
        if self.fail_copy {
            return Err(Error::Io);
        }
        self.bytes[frame].copy_from_slice(bytes);
        Ok(())
    }
}
fn pages(n: usize) -> Pages {
    Pages {
        bytes: vec![[0; 4096]; n],
        ..Pages::default()
    }
}
#[test]
fn full_cache_replaces_one_ordinary_page_without_touching_held_or_dirty_frames() {
    let mut m = Memory::<4>::new();
    let mut p = pages(4);
    let mut first = None;
    for n in 0..4 {
        let h = m
            .cache_staged_page(OWNER, n, 0, &[n as u8; 4096], &mut p)
            .unwrap();
        match n {
            0 => m.hold_cache(h).unwrap(),
            1 => m.dirty_cache(h, true).unwrap(),
            2 => m.pin_cache(h, true).unwrap(),
            _ => first = Some(h),
        }
    }
    let last = m
        .cache_staged_page(OWNER, 4, 0, &[9; 4096], &mut p)
        .unwrap();
    assert_eq!(last.frame, first.unwrap().frame);
    assert_ne!(last.generation, first.unwrap().generation);
    assert_eq!(p.drops, 1);
    assert_eq!(p.writes, 5);
    assert_eq!(p.bytes[last.frame], [9; 4096]);
    assert_eq!(
        m.cache_staged_page(OWNER, 4, 0, &[8; 4096], &mut p),
        Ok(last)
    );
    assert_eq!(p.writes, 5);
    assert_eq!(p.bytes[last.frame], [9; 4096]);
    m.hold_cache(last).unwrap();
    assert_eq!(
        m.cache_staged_page(OWNER, 5, 0, &[7; 4096], &mut p),
        Err(Error::Again)
    );
    assert_eq!(p.drops, 1);
}
#[test]
fn failed_copy_stays_in_custody_and_cannot_trigger_load_replay() {
    let mut m = Memory::<1>::new();
    let mut p = pages(1);
    p.fail_copy = true;
    assert_eq!(
        m.cache_staged_page(OWNER, 0, 0, &[1; 4096], &mut p),
        Err(Error::Io)
    );
    assert_eq!(
        m.cache_staged_page(OWNER, 0, 0, &[1; 4096], &mut p),
        Err(Error::NotReady)
    );
    p.stop_blocked = true;
    assert_eq!(
        m.cache_staged_page(OWNER, 1, 0, &[3; 4096], &mut p),
        Err(Error::Busy)
    );
    assert_eq!((p.writes, m.stats().free_pages), (1, 0));
    p.stop_blocked = false;
    p.fail_copy = false;
    m.cache_staged_page(OWNER, 1, 0, &[3; 4096], &mut p)
        .unwrap();
    assert_eq!((p.writes, p.drops), (2, 1));
}
#[test]
fn staged_cold_bytes_follow_the_exact_read_and_one_copy_per_authorized_mapping() {
    let mut m = Memory::<2>::new();
    let mut p = pages(2);
    m.register_owner(OWNER, 2).unwrap();
    let mut cold = ColdRefill::new(ColdResources {
        io: 1,
        target_pages: 1,
        metadata: 1,
        notifications: 2,
    });
    cold.insert_resident(KEY, 71).unwrap();
    cold.prepare_evict(
        KEY,
        ColdEvictProof {
            backing_complete: true,
            refill_and_stop_guaranteed: true,
        },
    )
    .unwrap();
    let w = cold.begin_writeback(KEY).unwrap();
    cold.commit_writeback(w).unwrap();
    cold.publish_nonresident(w).unwrap();
    let a = m
        .reserve_cold(OWNER, 0x10000, true, KEY, 1, &mut cold)
        .unwrap();
    let b = m
        .reserve_cold(OWNER, 0x11000, false, KEY, 2, &mut cold)
        .unwrap();
    let ticket = cold.start_read(KEY).unwrap();
    let bytes = std::array::from_fn(|i| (i % 239) as u8);
    let stage = cold.complete_staged_read(ticket, 71, &bytes).unwrap();
    let fa = m.restore_staged_cold(a, &stage, &mut cold, &mut p).unwrap();
    p.bytes[fa][71] = 4;
    let fb = m.restore_staged_cold(b, &stage, &mut cold, &mut p).unwrap();
    assert_ne!(fa, fb);
    assert_eq!(p.bytes[fb], bytes);
    assert_eq!(bytes[71], 71);
    assert_eq!(
        (p.writes, cold.reads_started(), cold.usage().notifications),
        (2, 1, 0)
    );
    assert_eq!(
        m.restore_staged_cold(a, &stage, &mut cold, &mut p),
        Err(Error::Stale)
    );
    assert_eq!(m.fault(OWNER, 0x11000, true, &mut p), Err(Error::Auth));
    m.unmap_step(OWNER, 0x10000, 1, &mut p).unwrap();
    m.unmap_step(OWNER, 0x11000, 1, &mut p).unwrap();
    assert_eq!(m.stats().free_pages, 2);
}
