//! Explicit private CPU growth through the ordinary owner, frame and revoke path.
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{CacheHandle, Memory, MemoryBackend, residency_v040::*},
};
use std::collections::BTreeMap;
const OWNER: ObjectKey = ObjectKey {
    id: 8,
    generation: 21,
};
const VERSION: KVVersion = KVVersion {
    principal: OWNER.id,
    key: 4,
    version: 12,
    generation: 1,
    length: 4 * PAGE_BYTES,
    mode: AccessMode::ReadWrite,
};
const GRANT: PrivateCpuGrant = PrivateCpuGrant {
    owner: OWNER,
    version: VERSION,
    target: 1,
    base: 0x60_000,
    layout_generation: 7,
    authority_generation: 2,
};
struct Pages {
    data: [[u8; 4096]; 4],
    mapped: BTreeMap<u64, usize>,
    fail_at: Option<u64>,
    block: Option<u64>,
    zeroed: usize,
}
impl MemoryBackend for Pages {
    fn zero(&mut self, f: usize) -> Result<(), Error> {
        self.data[f].fill(0);
        self.zeroed += 1;
        Ok(())
    }
    fn map(&mut self, k: ObjectKey, at: u64, f: usize, w: bool) -> Result<(), Error> {
        assert_eq!(k, OWNER);
        assert!(w);
        assert!(self.mapped.insert(at, f).is_none());
        if self.fail_at == Some(at) {
            Err(Error::Io)
        } else {
            Ok(())
        }
    }
    fn revoke(&mut self, k: ObjectKey, at: u64, f: usize) -> Result<(), Error> {
        assert_eq!(k, OWNER);
        if self.block == Some(at) {
            return Err(Error::Busy);
        }
        if let Some(previous) = self.mapped.remove(&at) {
            assert_eq!(previous, f);
        }
        Ok(())
    }
    fn load_cache(&mut self, _: ObjectKey, _: u64, _: usize) -> Result<(), Error> {
        Ok(())
    }
    fn drop_cache(&mut self, _: CacheHandle) -> Result<(), Error> {
        Ok(())
    }
}
fn setup(quota: usize, capacity: usize) -> (ResidencyModel, Memory<4, 8>, Pages) {
    let mut r = ResidencyModel::new();
    r.register_cpu_domain(1, capacity).unwrap();
    r.register_version(VERSION).unwrap();
    let mut m = Memory::new();
    m.register_owner(OWNER, quota).unwrap();
    (
        r,
        m,
        Pages {
            data: [[0xa5; 4096]; 4],
            mapped: BTreeMap::new(),
            fail_at: None,
            block: None,
            zeroed: 0,
        },
    )
}
#[test]
fn incremental_private_growth_uses_only_new_frames_and_reclaims_after_stop() {
    let (mut r, mut m, mut b) = setup(4, 4);
    let mut allow = |_: &PrivateCpuGrant, _: usize| Ok(());
    let first = r
        .grow_private_cpu(GRANT, 0, 1, &mut m, &mut b, &mut allow)
        .unwrap();
    assert_eq!((first.map_generation, first.added_pages), (1, 1));
    let head = m.fault(OWNER, GRANT.base, true, &mut b).unwrap();
    b.data[head][22] = 7;
    let second = r
        .grow_private_cpu(GRANT, 1, 4096, &mut m, &mut b, &mut allow)
        .unwrap();
    assert_eq!((second.map_generation, second.added_pages), (2, 0));
    assert_eq!(b.zeroed, 1);
    assert_eq!(
        r.grow_private_cpu(GRANT, 1, 4097, &mut m, &mut b, &mut allow),
        Err(Error::Stale)
    );
    let tail = r
        .grow_private_cpu(GRANT, 2, 4097, &mut m, &mut b, &mut allow)
        .unwrap();
    assert_eq!((tail.map_generation, tail.added_pages), (3, 1));
    assert_eq!(b.zeroed, 2);
    assert_eq!(b.data[head][22], 7);
    assert_eq!(r.domain_usage(1).unwrap().residency_pages, 2);
    assert_eq!(
        r.memory_describe(OWNER.id, VERSION).unwrap().resident_pages,
        2
    );
    assert_eq!(m.owner_pages(OWNER), Ok(2));
    assert_eq!(m.unmap_step(OWNER, GRANT.base, 1, &mut b), Err(Error::Busy));
    assert_eq!(m.reclaim_step(4, 0, &mut b).unwrap().released, 0);
    b.block = Some(GRANT.base);
    assert_eq!(
        r.close_private_cpu(GRANT, 3, &mut m, &mut b),
        Err(Error::Busy)
    );
    assert_eq!(m.owner_pages(OWNER), Ok(1));
    assert_eq!(r.domain_usage(1).unwrap().residency_pages, 1);
    assert_eq!(m.unregister_owner(OWNER), Err(Error::Busy));
    assert!(
        r.grow_private_cpu(GRANT, 3, 9000, &mut m, &mut b, &mut allow)
            .is_err()
    );
    b.block = None;
    r.close_private_cpu(GRANT, 3, &mut m, &mut b).unwrap();
    assert_eq!(r.domain_usage(1).unwrap().residency_pages, 0);
    assert_eq!(m.stats().free_pages, 4);
    assert_eq!(b.data[head], [0; 4096]);
    m.unregister_owner(OWNER).unwrap();
    assert!(r.close_private_cpu(GRANT, 3, &mut m, &mut b).is_err());
}
#[test]
fn denied_growth_and_revoked_publication_preserve_prefix_and_generation() {
    let (mut r, mut m, mut b) = setup(3, 3);
    let mut allow = |_: &PrivateCpuGrant, _: usize| Ok(());
    r.grow_private_cpu(GRANT, 0, PAGE_BYTES, &mut m, &mut b, &mut allow)
        .unwrap();
    let frame = b.mapped[&GRANT.base];
    b.data[frame][9] = 0xab;
    let mut seen = 0;
    let result = r.grow_private_cpu(GRANT, 1, 3 * PAGE_BYTES, &mut m, &mut b, &mut |_, delta| {
        assert_eq!(delta, 2);
        seen += 1;
        if seen == 2 { Err(Error::Auth) } else { Ok(()) }
    });
    assert_eq!(result, Err(Error::Auth));
    assert_eq!(b.mapped.len(), 1);
    assert_eq!(
        r.memory_describe(OWNER.id, VERSION).unwrap().map_generation,
        1
    );
    assert_eq!(r.domain_usage(1).unwrap().residency_pages, 1);
    assert_eq!(m.owner_pages(OWNER), Ok(1));
    assert_eq!(
        r.grow_private_cpu(GRANT, 1, 4 * PAGE_BYTES, &mut m, &mut b, &mut allow),
        Err(Error::Capacity)
    );
    m.reserve(OWNER, GRANT.base + PAGE_BYTES, 1, true).unwrap();
    assert_eq!(
        r.grow_private_cpu(GRANT, 1, 2 * PAGE_BYTES, &mut m, &mut b, &mut allow),
        Err(Error::Conflict)
    );
    assert_eq!(b.data[frame][9], 0xab);
    assert_eq!(m.owner_pages(OWNER), Ok(1));
}
#[test]
fn partial_map_failure_retains_actual_charge_and_denies_reuse_until_rollback() {
    let (mut r, mut m, mut b) = setup(4, 4);
    let mut allow = |_: &PrivateCpuGrant, _: usize| Ok(());
    r.grow_private_cpu(GRANT, 0, PAGE_BYTES, &mut m, &mut b, &mut allow)
        .unwrap();
    b.fail_at = Some(GRANT.base + PAGE_BYTES);
    b.block = b.fail_at;
    assert_eq!(
        r.grow_private_cpu(GRANT, 1, 3 * PAGE_BYTES, &mut m, &mut b, &mut allow),
        Err(Error::Busy)
    );
    assert_eq!(m.owner_pages(OWNER), Ok(2));
    assert_eq!(r.domain_usage(1).unwrap().residency_pages, 2);
    assert_eq!(
        r.memory_describe(OWNER.id, VERSION).unwrap().map_generation,
        1
    );
    assert_eq!(
        m.fault(OWNER, GRANT.base + PAGE_BYTES, true, &mut b),
        Err(Error::Busy)
    );
    b.fail_at = None;
    b.block = None;
    r.rollback_private_cpu(GRANT, 1, &mut m, &mut b).unwrap();
    assert_eq!(m.owner_pages(OWNER), Ok(1));
    r.grow_private_cpu(GRANT, 1, PAGE_BYTES + 1, &mut m, &mut b, &mut allow)
        .unwrap();
    r.close_private_cpu(GRANT, 2, &mut m, &mut b).unwrap();
    assert!(b.mapped.is_empty());
    assert_eq!(m.stats().free_pages, 4);
}

#[test]
fn domain_owner_and_version_substitution_cannot_expand_or_close_a_live_grant() {
    let (mut r, mut m, mut b) = setup(4, 4);
    let mut allow = |_: &PrivateCpuGrant, _: usize| Ok(());
    r.register_device_domain(2, DeviceCapability::Supported, 4)
        .unwrap();
    let remote = PrivateCpuGrant { target: 2, ..GRANT };
    assert_eq!(
        r.grow_private_cpu(remote, 0, 1, &mut m, &mut b, &mut allow),
        Err(Error::Unsupported)
    );
    let foreign = PrivateCpuGrant {
        owner: ObjectKey { id: 9, ..OWNER },
        ..GRANT
    };
    assert_eq!(
        r.grow_private_cpu(foreign, 0, 1, &mut m, &mut b, &mut allow),
        Err(Error::Auth)
    );
    r.grow_private_cpu(GRANT, 0, 1, &mut m, &mut b, &mut allow)
        .unwrap();
    let no_change = r
        .grow_private_cpu(GRANT, 1, 1, &mut m, &mut b, &mut allow)
        .unwrap();
    assert_eq!((no_change.added_pages, no_change.map_generation), (0, 1));
    for substitute in [
        PrivateCpuGrant {
            base: GRANT.base + PAGE_BYTES,
            ..GRANT
        },
        PrivateCpuGrant {
            owner: ObjectKey {
                generation: OWNER.generation + 1,
                ..OWNER
            },
            ..GRANT
        },
        PrivateCpuGrant {
            authority_generation: 3,
            ..GRANT
        },
        PrivateCpuGrant {
            layout_generation: 8,
            ..GRANT
        },
        remote,
    ] {
        assert!(
            r.grow_private_cpu(substitute, 1, 2, &mut m, &mut b, &mut allow)
                .is_err()
        );
        assert!(r.close_private_cpu(substitute, 1, &mut m, &mut b).is_err());
    }
    let alternate = ResidencyRequest {
        request: 44,
        principal: OWNER.id,
        expected_generation: 1,
        version: VERSION,
        target: 1,
        bytes: VERSION.length,
        mode: AccessMode::ReadOnly,
    };
    assert_eq!(r.residency_request(alternate), Err(ResidencyError::Busy));
    assert_eq!(b.zeroed, 1);
    let successor = KVVersion {
        generation: 2,
        version: 13,
        ..VERSION
    };
    r.publish_version(successor, 1).unwrap();
    assert_eq!(r.version_state(&VERSION), Some(VersionState::Retiring));
    assert_eq!(
        r.grow_private_cpu(GRANT, 1, 4097, &mut m, &mut b, &mut allow),
        Err(Error::Stale)
    );
    assert_eq!(r.domain_usage(1).unwrap().residency_pages, 1);
    r.close_private_cpu(GRANT, 1, &mut m, &mut b).unwrap();
    assert_eq!(r.version_state(&VERSION), Some(VersionState::Retired));
    assert_eq!(r.domain_usage(1).unwrap().residency_pages, 0);
}

#[test]
fn progress_frames_and_task_quota_are_not_available_to_growth() {
    let (mut r, mut m, mut b) = setup(2, 4);
    let mut allow = |_: &PrivateCpuGrant, _: usize| Ok(());
    assert_eq!(
        r.grow_private_cpu(GRANT, 0, 3 * PAGE_BYTES, &mut m, &mut b, &mut allow),
        Err(Error::Budget)
    );
    m.reserve_progress_frames(1, 3).unwrap();
    assert_eq!(
        r.grow_private_cpu(GRANT, 0, 2 * PAGE_BYTES, &mut m, &mut b, &mut allow),
        Err(Error::Capacity)
    );
    assert_eq!(m.progress_free_pages(), 3);
    assert_eq!(m.owner_pages(OWNER), Ok(0));
    assert_eq!(b.zeroed, 0);
    let mut protected = Memory::<4, 8>::new();
    protected.reserve_progress_frames(0, 4).unwrap();
    protected.register_progress_owner(OWNER, 4).unwrap();
    assert_eq!(
        r.grow_private_cpu(GRANT, 0, 1, &mut protected, &mut b, &mut allow),
        Err(Error::Auth)
    );
    assert_eq!(r.domain_usage(1).unwrap().residency_pages, 0);
}
