//! Host-only F03-D1 candidate: a validated shared read-only page set maps to
//! the existing native `Mapping` shape.
//!
//! This exercises the pure helper only. It does not compile or execute the
//! kernel wiring, an AArch64 page table, TLB/cache invalidation, the ACL gate
//! or a version store. Design remains Proposed / NOT_RUN.
use cyxia_kernel_core::{
    control_plane::Identity,
    security::{
        linux_vm::{Error, Protection},
        memory::{
            mapped_backing::{MappingLease, ObjectBinding, Registry},
            shared_readonly_v040::{
                MAP_OWNED_READ_ONLY, MAP_OWNED_READ_WRITE, SharedReadOnlyShape,
                shared_read_only_alias,
            },
        },
    },
};

const OWNER: Identity = Identity {
    id: 99,
    generation: 12,
};
const HOLDER: Identity = Identity {
    id: 47,
    generation: 8,
};
const OBJECT: Identity = Identity {
    id: 100,
    generation: 3,
};
const AUTHORITY: u64 = 17;
const FRAMES: [u64; 2] = [0x10_0000, 0x10_1000];

fn shared_registry() -> (Registry<2, 4>, MappingLease) {
    let mut registry = Registry::<2, 4>::new();
    registry
        .import(
            7,
            ObjectBinding::shared_memory(OBJECT, OWNER, HOLDER, AUTHORITY, 8192, true).unwrap(),
        )
        .unwrap();
    let lease = registry
        .acquire(HOLDER, 7, 0, 8192, Protection::Read, true, AUTHORITY)
        .unwrap();
    (registry, lease)
}

#[test]
fn shared_read_only_page_set_maps_to_the_existing_ro_shared_shape() {
    let (_registry, lease) = shared_registry();
    assert!(lease.shared());
    assert!(lease.lease_generation() > 0);

    let shape = shared_read_only_alias(lease, MAP_OWNED_READ_ONLY, &FRAMES).unwrap();
    assert_eq!(shape, SharedReadOnlyShape::ALIAS);
    assert_eq!(
        (
            shape.owned,
            shape.shared,
            shape.write,
            shape.execute,
            shape.present
        ),
        (false, true, false, false, true)
    );
    assert_eq!(shape.stored_bits(), 0b1_0010);
}

#[test]
fn shared_read_only_rejects_rw_owned_sets_and_bad_page_sets() {
    let (_shared, lease) = shared_registry();
    assert_eq!(
        shared_read_only_alias(lease, MAP_OWNED_READ_WRITE, &FRAMES),
        Err(Error::Permission)
    );
    for flags in [0, 3, u64::MAX] {
        assert_eq!(
            shared_read_only_alias(lease, flags, &FRAMES),
            Err(Error::Invalid)
        );
    }
    // The page count must be exactly the lease span.
    assert_eq!(
        shared_read_only_alias(lease, MAP_OWNED_READ_ONLY, &FRAMES[..1]),
        Err(Error::Invalid)
    );
    assert_eq!(
        shared_read_only_alias(lease, MAP_OWNED_READ_ONLY, &[]),
        Err(Error::Invalid)
    );
    // One frame may not be listed twice in the same page set.
    assert_eq!(
        shared_read_only_alias(lease, MAP_OWNED_READ_ONLY, &[FRAMES[0], FRAMES[0]]),
        Err(Error::Exists)
    );
    // Frame addresses come from the protected ledger, not the syscall.
    assert_eq!(
        shared_read_only_alias(lease, MAP_OWNED_READ_ONLY, &[FRAMES[0] + 1, FRAMES[1]]),
        Err(Error::Invalid)
    );

    // A private (owned) lease cannot become a shared alias.
    let mut private = Registry::<2, 4>::new();
    private
        .import(
            7,
            ObjectBinding::file_snapshot(OBJECT, OWNER, HOLDER, AUTHORITY, 8192, true).unwrap(),
        )
        .unwrap();
    let lease = private
        .acquire(HOLDER, 7, 0, 8192, Protection::Read, false, AUTHORITY)
        .unwrap();
    assert!(!lease.shared());
    assert_eq!(
        shared_read_only_alias(lease, MAP_OWNED_READ_ONLY, &FRAMES),
        Err(Error::Permission)
    );
}

#[test]
fn released_mapping_lease_is_stale_and_a_new_lease_has_a_new_generation() {
    let (mut registry, first) = shared_registry();
    let first_generation = first.lease_generation();
    registry.release(first).unwrap();
    assert_eq!(
        registry.page(first, HOLDER, AUTHORITY, 0),
        Err(Error::Stale)
    );

    let second = registry
        .acquire(HOLDER, 7, 0, 8192, Protection::Read, true, AUTHORITY)
        .unwrap();
    assert!(second.lease_generation() > first_generation);
    assert_eq!(
        shared_read_only_alias(second, MAP_OWNED_READ_ONLY, &FRAMES).unwrap(),
        SharedReadOnlyShape::ALIAS
    );
}
