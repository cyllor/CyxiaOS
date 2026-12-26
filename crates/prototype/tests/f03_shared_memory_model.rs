//! Host-only F03-D1 model slice: two read-only aliases of one immutable
//! physical page, one charge, and generation-checked lease tokens.
//!
//! UNBOUND: this does not execute the native `MapOwned` entry, page tables,
//! TLB/cache invalidation, the capability/ACL gate, KV provenance or the
//! `ResidencyRequest` state machine. It is a negative-testable host model and
//! must not be reported as a default entry or a runtime gate result.
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{Memory, MemoryBackend, SharedReadOnlyMapping},
};
use std::collections::BTreeMap;

const OWNER: ObjectKey = ObjectKey {
    id: 51,
    generation: 7,
};
const VERSION: u64 = 3;
const DIGEST: u64 = 0xd16e_57;
const FIRST: u64 = 0x1_0000;
const SECOND: u64 = 0x2_0000;

#[derive(Default)]
struct Pages {
    bytes: Vec<[u8; 4096]>,
    maps: BTreeMap<(u64, u64, u64), (usize, bool)>,
}
impl Pages {
    fn new() -> Self {
        Self {
            bytes: vec![[0; 4096]; 16],
            maps: BTreeMap::new(),
        }
    }
}
impl MemoryBackend for Pages {
    fn zero(&mut self, frame: usize) -> Result<(), Error> {
        self.bytes[frame].fill(0);
        Ok(())
    }
    fn map(
        &mut self,
        owner: ObjectKey,
        address: u64,
        frame: usize,
        writable: bool,
    ) -> Result<(), Error> {
        let previous = self
            .maps
            .insert((owner.id, owner.generation, address), (frame, writable));
        assert!(
            previous.is_none_or(|(old, old_writable)| old == frame && old_writable == writable),
            "one VA was remapped without revoke"
        );
        Ok(())
    }
    fn revoke(&mut self, owner: ObjectKey, address: u64, frame: usize) -> Result<(), Error> {
        assert_eq!(
            self.maps
                .remove(&(owner.id, owner.generation, address))
                .map(|(old, _)| old),
            Some(frame),
            "revoke must remove the exact installed alias"
        );
        Ok(())
    }
    fn load_cache(&mut self, _: ObjectKey, _: u64, _: usize) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn drop_cache(&mut self, _: cyxia_prototype::domains::tasks::CacheHandle) -> Result<(), Error> {
        Ok(())
    }
}

fn setup() -> (Memory<16, 8>, Pages) {
    let mut memory = Memory::<16, 8>::new();
    let mut pages = Pages::new();
    memory.register_owner(OWNER, 4).unwrap();
    memory
        .publish_shared_read_only(OWNER, VERSION, DIGEST, &mut pages)
        .unwrap();
    memory.reserve(OWNER, FIRST, 1, false).unwrap();
    memory.reserve(OWNER, SECOND, 1, false).unwrap();
    (memory, pages)
}

#[test]
fn two_read_only_aliases_share_one_immutable_charged_page() {
    let (mut memory, mut pages) = setup();
    let first = memory
        .map_shared_read_only(OWNER, FIRST, 0, VERSION, DIGEST, &mut pages)
        .unwrap();
    let second = memory
        .map_shared_read_only(OWNER, SECOND, 0, VERSION, DIGEST, &mut pages)
        .unwrap();

    assert_eq!(first.frame, second.frame, "aliases lost the shared page");
    assert_eq!(first.map_generation, 1);
    assert_eq!(second.map_generation, 1);
    assert_ne!(
        first.lease_generation, second.lease_generation,
        "each alias needs its own lease generation"
    );

    // One physical backing page is charged once; the two aliases are separate
    // mapping references in the backend and in the statistics.
    assert_eq!(memory.owner_pages(OWNER).unwrap(), 1);
    assert_eq!(memory.stats().shared_pages, 1);
    assert_eq!(memory.stats().anonymous_pages, 0);
    assert_eq!(memory.resident(OWNER, FIRST).unwrap(), first.frame);
    assert_eq!(memory.resident(OWNER, SECOND).unwrap(), second.frame);
    assert_eq!(pages.maps.len(), 2);
    assert!(
        pages
            .maps
            .values()
            .all(|(frame, writable)| { *frame == first.frame && !*writable })
    );

    pages.bytes[first.frame][0] = 0x5a;
    assert_eq!(memory.check_shared_read_only(first, false), Ok(()));
    assert_eq!(memory.check_shared_read_only(first, true), Err(Error::Auth));
    assert_eq!(
        memory.fault(OWNER, FIRST, true, &mut pages),
        Err(Error::Auth)
    );
    assert_eq!(
        pages.bytes[first.frame][0], 0x5a,
        "write reached a read-only alias"
    );

    memory.release_shared_read_only(first, &mut pages).unwrap();
    assert_eq!(
        memory.check_shared_read_only(first, false),
        Err(Error::Stale)
    );
    assert_eq!(memory.owner_pages(OWNER).unwrap(), 1);
    assert_eq!(
        memory.stats().shared_pages,
        1,
        "remaining alias lost its page"
    );

    // The released generation is not reusable: the old expected value fails,
    // then the current generation mints a fresh lease distinct from the old.
    assert_eq!(
        memory.map_shared_read_only(OWNER, FIRST, 0, VERSION, DIGEST, &mut pages),
        Err(Error::Stale)
    );
    let remapped = memory
        .map_shared_read_only(OWNER, FIRST, 2, VERSION, DIGEST, &mut pages)
        .unwrap();
    assert_eq!(remapped.frame, first.frame);
    assert_eq!(remapped.map_generation, 3);
    assert_ne!(remapped.lease_generation, first.lease_generation);
    assert_eq!(
        memory.check_shared_read_only(first, false),
        Err(Error::Stale)
    );
    assert_eq!(memory.check_shared_read_only(remapped, false), Ok(()));

    memory
        .release_shared_read_only(remapped, &mut pages)
        .unwrap();
    memory.release_shared_read_only(second, &mut pages).unwrap();
    assert_eq!(memory.owner_pages(OWNER).unwrap(), 0);
    assert_eq!(memory.stats().shared_pages, 0);
    assert!(pages.maps.is_empty());
    assert!(pages.bytes[first.frame].iter().all(|byte| *byte == 0));
    assert_eq!(
        memory.check_shared_read_only(second, false),
        Err(Error::Stale)
    );
}

#[test]
fn shared_read_only_rejects_write_regions_and_version_or_digest_mismatch() {
    let (mut memory, mut pages) = setup();
    assert_eq!(
        memory.map_shared_read_only(OWNER, FIRST, 0, VERSION, DIGEST + 1, &mut pages),
        Err(Error::Stale)
    );
    assert_eq!(
        memory.map_shared_read_only(OWNER, FIRST, 0, VERSION + 1, DIGEST, &mut pages),
        Err(Error::Stale)
    );
    assert!(
        pages.maps.is_empty(),
        "a refused version installed a mapping"
    );

    memory.reserve(OWNER, 0x3_0000, 1, true).unwrap();
    assert_eq!(
        memory.map_shared_read_only(OWNER, 0x3_0000, 0, VERSION, DIGEST, &mut pages),
        Err(Error::Auth),
        "an immutable shared page must not enter a writable region"
    );
    assert_eq!(memory.owner_pages(OWNER).unwrap(), 1);

    assert_eq!(
        memory.publish_shared_read_only(OWNER, VERSION, DIGEST + 1, &mut pages),
        Err(Error::Conflict)
    );
    assert_eq!(
        memory.publish_shared_read_only(OWNER, VERSION, DIGEST, &mut pages),
        Ok(())
    );
    assert_eq!(
        memory.publish_shared_read_only(OWNER, 0, DIGEST, &mut pages),
        Err(Error::Format)
    );
    assert_eq!(memory.owner_pages(OWNER).unwrap(), 1);

    let alias: SharedReadOnlyMapping = memory
        .map_shared_read_only(OWNER, FIRST, 0, VERSION, DIGEST, &mut pages)
        .unwrap();
    assert_eq!(memory.check_shared_read_only(alias, true), Err(Error::Auth));
    assert_eq!(
        memory.fault(OWNER, FIRST, true, &mut pages),
        Err(Error::Auth)
    );
    assert_eq!(
        memory.fault(OWNER, FIRST, false, &mut pages),
        Ok(alias.frame)
    );
    assert_eq!(memory.owner_pages(OWNER).unwrap(), 1);
}

#[test]
fn anonymous_unmap_door_cannot_drop_a_live_shared_alias() {
    let (mut memory, mut pages) = setup();
    let alias = memory
        .map_shared_read_only(OWNER, FIRST, 0, VERSION, DIGEST, &mut pages)
        .unwrap();
    assert_eq!(
        memory.unmap_step(OWNER, FIRST, 8, &mut pages),
        Err(Error::Busy)
    );
    assert_eq!(memory.check_shared_read_only(alias, false), Ok(()));
    assert_eq!(memory.owner_pages(OWNER).unwrap(), 1);
    assert_eq!(pages.maps.len(), 1);
}
