#![cfg(feature = "unified-cpu-pool")]

//! Host tests for the default-off A09-03/S3 role-authority candidate.
//! These are host-only evidence: they do not prove G1, A02, any native/QEMU
//! behavior. They also assert the legacy CPU0-only path is still unchanged.

use cyxia_kernel_core::control_plane::{
    Error, Identity,
    role_authority_candidate::{
        CapabilityState, Placement, RoleAuthorityGrant, RoleAuthoritySnapshot, authorize_role,
        placement_permits,
    },
    role_manifest_v0199::{
        CONTROL_MASK, NativeRole, NativeRoleManifest, PAGE_SIZE, PUBLISH_PLAN, PrivateRegion,
        READ_DECISIONS, REQUIRED_ONLINE_MASK, ROLES, Role,
    },
};

const BOOT_EPOCH: u64 = 3;
const AUTHORITY_EPOCH: u64 = 5;
const CAP_ID: u64 = 100;
const CAP_GENERATION: u64 = 7;
const OBJECT_ID: u64 = 200;
const OBJECT_GENERATION: u64 = 9;

fn manifest() -> NativeRoleManifest {
    let members = core::array::from_fn(|i| NativeRole {
        role: ROLES[i],
        actor: Identity {
            id: i as u64 + 1,
            generation: 1,
        },
        ttbr0_root: 0x100000 + i as u64 * PAGE_SIZE,
        private_rw: PrivateRegion {
            base: 0x200000 + i as u64 * PAGE_SIZE * 16,
            bytes: PAGE_SIZE * 16,
        },
        caps: ROLES[i].allowed_caps(),
        control_ns_per_100ms: 2_000_000,
        cpu_mask: CONTROL_MASK,
        thread_count: 1,
        endpoint_id: i as u64 + 10,
    });
    NativeRoleManifest {
        online_mask: REQUIRED_ONLINE_MASK,
        members,
        other_protected_pool_bytes: 5 * 1024 * 1024,
        other_control_ns_per_100ms: 45_000_000,
    }
}

fn entry(m: &NativeRoleManifest, role: Role) -> NativeRole {
    *m.members.iter().find(|e| e.role == role).unwrap()
}

fn grant(publisher: NativeRole, right: u64) -> RoleAuthorityGrant {
    RoleAuthorityGrant {
        role: Role::Publisher,
        holder: publisher.actor,
        endpoint_id: publisher.endpoint_id,
        capability: Identity {
            id: CAP_ID,
            generation: CAP_GENERATION,
        },
        object: Identity {
            id: OBJECT_ID,
            generation: OBJECT_GENERATION,
        },
        right,
        authority_epoch: AUTHORITY_EPOCH,
        boot_epoch: BOOT_EPOCH,
    }
}

fn snapshot(grant: &RoleAuthorityGrant) -> RoleAuthoritySnapshot {
    RoleAuthoritySnapshot {
        authority_epoch: grant.authority_epoch,
        boot_epoch: grant.boot_epoch,
        capability: grant.capability,
        object: grant.object,
        capability_state: CapabilityState::Live,
        holder_fence: None,
    }
}

#[test]
fn authority_is_cpu_independent_while_legacy_cpu0_gate_stays() {
    let m = manifest();
    let v = m.validated().unwrap();
    let publisher = entry(&m, Role::Publisher);
    let g = grant(publisher, PUBLISH_PLAN);
    let s = snapshot(&g);

    assert_eq!(authorize_role(&v, g, s), Ok(Role::Publisher));
    assert_eq!(v.authorize_role(g, s), Ok(Role::Publisher));
    assert_eq!(m.authorize_role(g, s), Ok(Role::Publisher));

    // Placement is a separate condition; CPU0 is not privileged and a
    // non-zero CPU id is equally valid once the eligibility layer says so.
    for cpu in [0u64, 1, 3, 7, u64::MAX] {
        assert_eq!(
            placement_permits(Placement {
                cpu,
                eligible: true
            }),
            Ok(())
        );
        // The authority input has no CPU field; the same grant/snapshot
        // remains Ok independent of which CPU placement was accepted.
        assert_eq!(authorize_role(&v, g, s), Ok(Role::Publisher));
    }
    assert_eq!(
        placement_permits(Placement {
            cpu: 0,
            eligible: false
        }),
        Err(Error::Denied)
    );

    // Legacy default path remains CPU0-only.
    assert_eq!(
        m.can_act(Role::Publisher, publisher.actor, PUBLISH_PLAN, 0),
        Ok(())
    );
    assert_eq!(
        m.can_act(Role::Publisher, publisher.actor, PUBLISH_PLAN, 1),
        Err(Error::Denied)
    );
    assert_eq!(
        m.can_act(Role::Publisher, publisher.actor, PUBLISH_PLAN, 7),
        Err(Error::Denied)
    );
}

#[test]
fn holder_identity_generation_and_endpoint_are_never_weakened() {
    let m = manifest();
    let v = m.validated().unwrap();
    let publisher = entry(&m, Role::Publisher);
    let g = grant(publisher, PUBLISH_PLAN);
    let s = snapshot(&g);

    let mut wrong_id = g;
    wrong_id.holder.id += 1;
    assert_eq!(authorize_role(&v, wrong_id, s), Err(Error::Denied));

    let mut wrong_generation = g;
    wrong_generation.holder.generation += 1;
    assert_eq!(authorize_role(&v, wrong_generation, s), Err(Error::Denied));

    let mut zero_holder = g;
    zero_holder.holder.generation = 0;
    assert_eq!(authorize_role(&v, zero_holder, s), Err(Error::Denied));

    let mut wrong_endpoint = g;
    wrong_endpoint.endpoint_id = entry(&m, Role::Operations).endpoint_id;
    assert_eq!(authorize_role(&v, wrong_endpoint, s), Err(Error::Denied));

    let mut zero_endpoint = g;
    zero_endpoint.endpoint_id = 0;
    assert_eq!(authorize_role(&v, zero_endpoint, s), Err(Error::Denied));

    let mut other_role_holder = g;
    other_role_holder.holder = entry(&m, Role::Operations).actor;
    assert_eq!(authorize_role(&v, other_role_holder, s), Err(Error::Denied));
}

#[test]
fn role_and_capability_bits_stay_exact() {
    let m = manifest();
    let v = m.validated().unwrap();
    let publisher = entry(&m, Role::Publisher);
    let operations = entry(&m, Role::Operations);

    let g = grant(publisher, PUBLISH_PLAN);
    let s = snapshot(&g);
    // Publisher's second allowed capability is also valid on its own.
    let mut read_decisions = g;
    read_decisions.right = READ_DECISIONS;
    assert_eq!(authorize_role(&v, read_decisions, s), Ok(Role::Publisher));

    let mut wrong_cap_for_role = g;
    wrong_cap_for_role.right = PUBLISH_PLAN | READ_DECISIONS;
    assert_eq!(
        authorize_role(&v, wrong_cap_for_role, s),
        Err(Error::Denied)
    );

    let mut zero_cap = g;
    zero_cap.right = 0;
    assert_eq!(authorize_role(&v, zero_cap, s), Err(Error::Denied));

    let mut wrong_role = g;
    wrong_role.role = Role::Operations;
    assert_eq!(authorize_role(&v, wrong_role, s), Err(Error::Denied));

    let operations_grant = RoleAuthorityGrant {
        role: Role::Operations,
        holder: operations.actor,
        endpoint_id: operations.endpoint_id,
        ..g
    };
    let mut operations_publish = operations_grant;
    operations_publish.right = PUBLISH_PLAN;
    assert_eq!(
        authorize_role(&v, operations_publish, snapshot(&operations_grant)),
        Err(Error::Denied)
    );
}

#[test]
fn stale_generations_and_authority_epoch_are_denied() {
    let m = manifest();
    let v = m.validated().unwrap();
    let publisher = entry(&m, Role::Publisher);
    let g = grant(publisher, PUBLISH_PLAN);
    let s = snapshot(&g);

    let mut old_cap_generation = g;
    old_cap_generation.capability.generation -= 1;
    assert_eq!(authorize_role(&v, old_cap_generation, s), Err(Error::Stale));

    let mut old_object_generation = g;
    old_object_generation.object.generation -= 1;
    assert_eq!(
        authorize_role(&v, old_object_generation, s),
        Err(Error::Stale)
    );

    let mut wrong_cap_id = g;
    wrong_cap_id.capability.id += 1;
    assert_eq!(authorize_role(&v, wrong_cap_id, s), Err(Error::Stale));

    let mut wrong_object_id = g;
    wrong_object_id.object.id += 1;
    assert_eq!(authorize_role(&v, wrong_object_id, s), Err(Error::Stale));

    let mut stale_authority = g;
    stale_authority.authority_epoch -= 1;
    assert_eq!(authorize_role(&v, stale_authority, s), Err(Error::Stale));

    let mut stale_boot = g;
    stale_boot.boot_epoch -= 1;
    assert_eq!(authorize_role(&v, stale_boot, s), Err(Error::Stale));

    let mut zero_authority = g;
    zero_authority.authority_epoch = 0;
    assert_eq!(authorize_role(&v, zero_authority, s), Err(Error::Denied));

    let mut zero_snapshot_authority = s;
    zero_snapshot_authority.authority_epoch = 0;
    assert_eq!(
        authorize_role(&v, g, zero_snapshot_authority),
        Err(Error::Stale)
    );

    let mut zero_capability = g;
    zero_capability.capability.generation = 0;
    assert_eq!(authorize_role(&v, zero_capability, s), Err(Error::Denied));

    let mut zero_object = g;
    zero_object.object.generation = 0;
    assert_eq!(authorize_role(&v, zero_object, s), Err(Error::Denied));
}

#[test]
fn revocation_fence_and_capability_state_are_not_weakened() {
    let m = manifest();
    let v = m.validated().unwrap();
    let mut publisher = entry(&m, Role::Publisher);
    publisher.actor.generation = 5;
    let mut m = m;
    m.members[3] = publisher;
    let v2 = m.validated().unwrap();
    let g = grant(publisher, PUBLISH_PLAN);
    let s = snapshot(&g);

    assert_eq!(authorize_role(&v2, g, s), Ok(Role::Publisher));

    // Fenced/retired capability state denies even on CPU0 placement.
    let mut fenced = s;
    fenced.capability_state = CapabilityState::Fenced;
    assert_eq!(authorize_role(&v2, g, fenced), Err(Error::Stale));
    let mut retired = s;
    retired.capability_state = CapabilityState::Retired;
    assert_eq!(authorize_role(&v2, g, retired), Err(Error::Stale));

    // A fence at the current or a newer generation denies; an older fence
    // does not erase the new manifest generation, mirroring existing
    // fence semantics. A fence for a different holder id does not apply.
    let mut same_generation = s;
    same_generation.holder_fence = Some(g.holder);
    assert_eq!(authorize_role(&v2, g, same_generation), Err(Error::Stale));
    let mut newer_fence = s;
    newer_fence.holder_fence = Some(Identity {
        id: g.holder.id,
        generation: g.holder.generation + 1,
    });
    assert_eq!(authorize_role(&v2, g, newer_fence), Err(Error::Stale));
    let mut older_fence = s;
    older_fence.holder_fence = Some(Identity {
        id: g.holder.id,
        generation: g.holder.generation - 1,
    });
    assert_eq!(authorize_role(&v2, g, older_fence), Ok(Role::Publisher));
    let mut other_holder_fence = s;
    other_holder_fence.holder_fence = Some(Identity {
        id: g.holder.id + 1,
        generation: g.holder.generation,
    });
    assert_eq!(
        authorize_role(&v2, g, other_holder_fence),
        Ok(Role::Publisher)
    );
    let mut invalid_fence = s;
    invalid_fence.holder_fence = Some(Identity {
        id: g.holder.id,
        generation: 0,
    });
    assert_eq!(authorize_role(&v2, g, invalid_fence), Err(Error::Denied));

    // The original manifest generation 1 remains valid for the candidate, but
    // the 5-generation manifest rejects the old generation 1 holder.
    let old = entry(&manifest(), Role::Publisher);
    let old_grant = grant(old, PUBLISH_PLAN);
    assert_eq!(
        authorize_role(&v, old_grant, snapshot(&old_grant)),
        Ok(Role::Publisher)
    );
    assert_eq!(
        authorize_role(&v2, old_grant, snapshot(&old_grant)),
        Err(Error::Denied)
    );
}

#[test]
fn default_inventory_uses_online_membership_while_cpu0_masks_still_work() {
    let m = manifest();
    assert_eq!(m.validate(), Ok(()));
    for role in ROLES {
        let e = entry(&m, role);
        let single = e.caps & (!e.caps + 1);
        assert_eq!(m.can_act(role, e.actor, single, 0), Ok(()));
        assert_eq!(m.can_act(role, e.actor, single, 1), Err(Error::Denied));
    }

    let mut bad = m;
    bad.members[1].cpu_mask = 0b10;
    // D5: an online non-CPU0 mask is legal through the default entry now.
    assert_eq!(bad.validate(), Ok(()));
    assert!(bad.validated().is_ok());
    bad = m;
    bad.members[1].cpu_mask = 0;
    assert_eq!(bad.validate(), Err(Error::Denied));
    bad = m;
    bad.members[1].cpu_mask = 1 << 4;
    assert_eq!(bad.validate(), Err(Error::Denied));
    bad = m;
    bad.online_mask = 0b0111;
    assert_eq!(bad.validate(), Err(Error::Denied));
    bad = m;
    bad.members[1].caps |= PUBLISH_PLAN;
    assert_eq!(bad.validate(), Err(Error::Denied));
}

#[test]
fn negative_control_a_weakened_generation_check_would_miss_the_stale_holder() {
    let m = manifest();
    let v = m.validated().unwrap();
    let publisher = entry(&m, Role::Publisher);
    let g = grant(publisher, PUBLISH_PLAN);
    let stale = RoleAuthorityGrant {
        holder: Identity {
            id: publisher.actor.id,
            generation: publisher.actor.generation + 1,
        },
        ..g
    };
    let weak_holder_id_only = |holder: Identity, entry: Identity| holder.id == entry.id;
    assert!(weak_holder_id_only(stale.holder, publisher.actor));
    assert_eq!(
        authorize_role(&v, stale, snapshot(&stale)),
        Err(Error::Denied)
    );
}

#[test]
fn cpu0_revoked_capability_is_still_denied_and_cpu_numeric_id_grants_nothing() {
    let m = manifest();
    let v = m.validated().unwrap();
    let publisher = entry(&m, Role::Publisher);
    let g = grant(publisher, PUBLISH_PLAN);
    let mut revoked = snapshot(&g);
    revoked.capability_state = CapabilityState::Fenced;
    for cpu in [0u64, 1, 3, 7] {
        // A CPU placement verdict never reaches authorize_role.
        assert_eq!(
            placement_permits(Placement {
                cpu,
                eligible: true
            }),
            Ok(())
        );
        assert_eq!(authorize_role(&v, g, revoked), Err(Error::Stale));
    }
    // A forged CPU id is only a placement value; it is not authority.
    let forged = Placement {
        cpu: 1,
        eligible: false,
    };
    assert_eq!(placement_permits(forged), Err(Error::Denied));
}

#[test]
fn current_snapshot_side_changes_are_independently_stale() {
    let m = manifest();
    let v = m.validated().unwrap();
    let publisher = entry(&m, Role::Publisher);
    let g = grant(publisher, PUBLISH_PLAN);
    let base = snapshot(&g);
    assert_eq!(authorize_role(&v, g, base), Ok(Role::Publisher));

    // The snapshot is the current protected side. Changing only it must fail;
    // copying the grant fields into the snapshot would hide these regressions.
    let mut current = base;
    current.capability.generation += 1;
    assert_eq!(authorize_role(&v, g, current), Err(Error::Stale));

    let mut current = base;
    current.capability.id += 1;
    assert_eq!(authorize_role(&v, g, current), Err(Error::Stale));

    let mut current = base;
    current.object.generation += 1;
    assert_eq!(authorize_role(&v, g, current), Err(Error::Stale));

    let mut current = base;
    current.object.id += 1;
    assert_eq!(authorize_role(&v, g, current), Err(Error::Stale));

    // A boot-internal authority transfer advances only the current epoch.
    let mut current = base;
    current.authority_epoch += 1;
    assert_eq!(authorize_role(&v, g, current), Err(Error::Stale));
}
