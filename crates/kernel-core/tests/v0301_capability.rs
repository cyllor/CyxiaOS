#![cfg(feature = "v0301-candidate")]
use cyxia_kernel_core::{
    control_plane::Identity,
    security::{
        Error, cap_record_v3::CapRecordV3, startup_catalog_v0199::file_owner::CreationRights,
    },
    v0301_candidate::capability::{
        AdmissionScope, FamilyRecord, ObjectAuthority, check_admission, check_ancestry,
        check_file_creation, check_same_object, check_task_creation,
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

fn admission_scope(row: FamilyRecord) -> (AdmissionScope, ObjectAuthority) {
    let cap = row.record;
    (
        AdmissionScope {
            holder: cap.holder,
            family_id: row.family_id,
            cap_id: cap.cap_id,
            record_generation: cap.record_generation,
            target: cap.target,
            object_kind: cap.object_kind,
            owner_group: cap.owner_group,
            acl_generation: 3,
            rights: cap.rights,
        },
        ObjectAuthority {
            target: cap.target,
            object_kind: cap.object_kind,
            acl_generation: 3,
            rights: cap.rights,
            open: true,
            owner: None,
        },
    )
}

#[test]
fn admission_revalidates_holder_cap_object_and_acl_under_one_borrow() {
    let root = record(1, 2, READ | WRITE, 7);
    let leaf = child(root, 2, 2, READ, 7);
    let chain = [root, leaf];
    let (scope, object) = admission_scope(leaf);
    let admission = check_admission(&chain, scope, &object).unwrap();
    assert_eq!(admission.holder(), leaf.record.holder);
    assert_eq!(admission.target(), leaf.record.target);
    assert_eq!(admission.owner_group(), leaf.record.owner_group);
    assert_eq!(admission.family_id(), leaf.family_id);
    assert_eq!(admission.cap_id(), leaf.record.cap_id);
    assert_eq!(admission.scope(), scope);

    for different in [
        AdmissionScope {
            family_id: 9,
            ..scope
        },
        AdmissionScope { cap_id: 9, ..scope },
        AdmissionScope {
            object_kind: 3,
            ..scope
        },
        AdmissionScope {
            owner_group: 1,
            ..scope
        },
        AdmissionScope {
            rights: WRITE,
            ..scope
        },
        AdmissionScope {
            holder: Identity {
                id: 99,
                ..scope.holder
            },
            ..scope
        },
    ] {
        assert_eq!(
            check_admission(&chain, different, &object).err(),
            Some(Error::Unauthorized)
        );
    }
    for stale in [
        AdmissionScope {
            record_generation: 1,
            ..scope
        },
        AdmissionScope {
            acl_generation: 2,
            ..scope
        },
        AdmissionScope {
            holder: Identity {
                generation: 2,
                ..scope.holder
            },
            ..scope
        },
    ] {
        assert_eq!(
            check_admission(&chain, stale, &object).err(),
            Some(Error::Stale)
        );
    }
    let replaced = ObjectAuthority {
        target: Identity {
            generation: 2,
            ..object.target
        },
        ..object
    };
    assert_eq!(
        check_admission(&chain, scope, &replaced).err(),
        Some(Error::Stale)
    );
    let denied = ObjectAuthority {
        rights: 0,
        ..object
    };
    assert_eq!(
        check_admission(&chain, scope, &denied).err(),
        Some(Error::Unauthorized)
    );
}

#[test]
fn admission_denies_closed_object_and_revoking_ancestor_without_walking_descendants() {
    let root = record(1, 2, READ | WRITE, 7);
    let leaf = child(root, 2, 2, READ, 7);
    let mut chain = [root, leaf];
    let (scope, object) = admission_scope(leaf);
    let closed = ObjectAuthority {
        open: false,
        ..object
    };
    assert_eq!(
        check_admission(&chain, scope, &closed).err(),
        Some(Error::Stale)
    );

    chain[0].begin_revoke(root.record.holder).unwrap();
    chain[0].begin_revoke(root.record.holder).unwrap();
    assert_eq!(chain[0].record.deny_generation, 1);
    assert_eq!(chain[1], leaf);
    assert_eq!(
        check_admission(&chain, scope, &object).err(),
        Some(Error::Stale)
    );
}

#[test]
fn family_lookup_rejects_rights_amplification_on_the_same_object() {
    let root = record(1, 2, READ, 7);
    let leaf = child(root, 2, 2, WRITE, 7);
    let chain = [root, leaf];
    let (scope, object) = admission_scope(leaf);
    assert_eq!(
        check_admission(&chain, scope, &object).err(),
        Some(Error::Unauthorized)
    );
}

#[test]
fn owned_resource_requires_the_actual_owner_and_accepts_sparse_family_refs() {
    let root = record(1, 9, 0, 7);
    let leaf = child(root, 2, 9, 0, 7);
    let chain = [&root, &leaf];
    let (scope, object) = admission_scope(leaf);
    assert_eq!(
        check_admission(&chain, scope, &object).err(),
        Some(Error::Unauthorized)
    );
    let replaced_owner = ObjectAuthority {
        owner: Some(Identity {
            generation: 2,
            ..scope.holder
        }),
        ..object
    };
    assert_eq!(
        check_admission(&chain, scope, &replaced_owner).err(),
        Some(Error::Stale)
    );
    let owned = ObjectAuthority {
        owner: Some(scope.holder),
        ..object
    };
    assert!(check_admission(&chain, scope, &owned).is_ok());
}

#[test]
fn task_creation_binds_spawn_family_and_never_inherits_management_rights() {
    const QUERY_JOIN: u64 = (1 << 1) | (1 << 2);
    const REVOKE: u64 = 1 << 3;
    // SPAWN_GROUP uses a real group slot, which may be zero.
    let root = record(1, 11, 1, 0);
    let task = child(root, 2, 1, QUERY_JOIN, 7);
    assert_eq!(
        check_same_object(root, task, QUERY_JOIN),
        Err(Error::Unauthorized)
    );
    assert_eq!(check_task_creation(root, task, QUERY_JOIN), Ok(()));
    assert_eq!(
        check_task_creation(root, task, 1 << 1),
        Err(Error::Unauthorized)
    );
    let management = child(root, 2, 1, REVOKE, 7);
    assert_eq!(
        check_task_creation(root, management, REVOKE),
        Err(Error::Unauthorized)
    );
    let mut revoked = root;
    revoked.record.state = 2;
    assert_eq!(
        check_task_creation(revoked, task, QUERY_JOIN),
        Err(Error::Stale)
    );
}

#[test]
fn file_creation_requires_a_real_distinct_inode() {
    let parent = record(1, 3, CREATE | TRAVERSE, 7);
    let policy = CreationRights {
        object_types: 1,
        file_rights: READ as u32,
        dir_rights: 0,
    };
    let invalid = child(parent, 2, 2, READ, 0);
    assert!(check_file_creation(parent, invalid, policy, READ as u32).is_err());
}
