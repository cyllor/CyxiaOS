#![cfg(feature = "v0301-candidate")]
use cyxia_kernel_core::{
    control_plane::Identity,
    security::{
        Error, cap_record_v3::CapRecordV3, startup_catalog_v0199::file_owner::CreationRights,
    },
    v0301_candidate::capability::{
        FamilyRecord, check_ancestry, check_file_creation, check_same_object,
    },
};

const READ: u64 = 1 << 8;
const WRITE: u64 = 1 << 9;
const CREATE: u64 = 1 << 10;
const TRAVERSE: u64 = 1 << 14;
fn record(id: u64, kind: u16, rights: u64, target: u64) -> FamilyRecord {
    FamilyRecord {
        family_id: 1,
        record: CapRecordV3 {
            cap_id: id,
            holder: Identity {
                id: 10,
                generation: 1,
            },
            target: Identity {
                id: target,
                generation: 1,
            },
            parent_cap_id: 0,
            parent_generation: 0,
            deny_generation: 0,
            rights,
            object_kind: kind,
            state: 1,
            depth: 0,
            source_role: 12,
            owner_group: 0,
            record_generation: 2,
        },
    }
}
fn child(parent: FamilyRecord, id: u64, kind: u16, rights: u64, target: u64) -> FamilyRecord {
    let mut c = record(id, kind, rights, target);
    c.record.parent_cap_id = parent.record.cap_id;
    c.record.parent_generation = parent.record.record_generation;
    c.record.depth = parent.record.depth + 1;
    c
}
#[test]
fn attenuation_is_same_type_same_object_and_bounded_by_acl() {
    let p = record(1, 2, READ | WRITE, 7);
    let mut c = child(p, 2, 2, READ, 7);
    assert_eq!(check_same_object(p, c, READ), Ok(()));
    assert_eq!(check_same_object(p, c, 0), Err(Error::Unauthorized));
    c.record.target.generation += 1;
    assert_eq!(check_same_object(p, c, READ), Err(Error::Unauthorized));
    let c = child(record(1, 2, READ, 7), 2, 2, WRITE, 7);
    assert_eq!(
        check_same_object(record(1, 2, READ, 7), c, WRITE),
        Err(Error::Unauthorized)
    );
}
#[test]
fn new_file_grant_uses_creation_policy_not_directory_rights_intersection() {
    let p = record(1, 3, CREATE | TRAVERSE, 7);
    let c = child(p, 2, 2, READ, 8);
    let policy = CreationRights {
        object_types: 1,
        file_rights: READ as u32,
        dir_rights: 0,
    };
    assert_eq!(check_same_object(p, c, READ), Err(Error::Unauthorized));
    assert_eq!(check_file_creation(p, c, policy, READ as u32), Ok(()));
    assert_eq!(
        check_file_creation(p, c, policy, 0),
        Err(Error::Unauthorized)
    );
    let denied = record(1, 3, TRAVERSE, 7);
    assert_eq!(
        check_file_creation(denied, c, policy, READ as u32),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        check_file_creation(p, child(p, 2, 2, WRITE, 8), policy, WRITE as u32),
        Err(Error::Unauthorized)
    );
}
#[test]
fn ancestor_revocation_precedes_descendant_traversal() {
    let mut p = record(1, 2, READ | WRITE, 7);
    let c = child(p, 2, 2, READ, 7);
    let g = child(c, 3, 2, READ, 7);
    assert_eq!(check_ancestry(&[p, c, g]), Ok(()));
    p.record.state = 2;
    assert_eq!(check_ancestry(&[p, c, g]), Err(Error::Stale));
}
#[test]
fn wrong_family_parent_generation_and_reparenting_fail() {
    let p = record(1, 2, READ, 7);
    let mut c = child(p, 2, 2, READ, 7);
    c.family_id = 2;
    assert_eq!(check_ancestry(&[p, c]), Err(Error::Stale));
    c.family_id = 1;
    c.record.parent_generation += 1;
    assert_eq!(check_ancestry(&[p, c]), Err(Error::Stale));
    c.record.parent_generation -= 1;
    c.record.parent_cap_id = 3;
    assert_eq!(check_ancestry(&[p, c]), Err(Error::Stale));
}
#[test]
fn ancestry_requires_complete_unique_root_to_leaf_chain() {
    let p = record(1, 2, READ, 7);
    let c = child(p, 2, 2, READ, 7);
    assert_eq!(check_ancestry(&[c]), Err(Error::Stale));
    assert_eq!(check_ancestry(&[]), Err(Error::Invalid));
    let g = child(c, 1, 2, READ, 7);
    assert_eq!(check_ancestry(&[p, c, g]), Err(Error::Stale));
    let mut zero = p;
    zero.family_id = 0;
    assert_eq!(check_ancestry(&[zero]), Err(Error::Invalid));
}
