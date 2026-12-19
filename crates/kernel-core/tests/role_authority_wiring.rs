#![cfg(feature = "unified-cpu-pool")]

//! Host tests for the default-off W03 call-site wiring of the CPU-independent
//! role authority candidate at the capability lookup boundary.
//!
//! These are host-only candidate evidence. They do not prove G1, A02,
//! SEC-P06, any native/QEMU behavior or any production readiness. The legacy
//! CPU0 `lookup_current` / manifest checks remain the default path.
//!
//! REV-07/REV-08 regressions: the current authority epoch and the current
//! capability/object identity+state are independent protected inputs. A
//! missing authority epoch observation fails closed and boot_epoch is never
//! substituted for it.

use cyxia_kernel_core::{
    control_plane::{
        Identity,
        role_authority_candidate::{CapabilityState, Placement},
        role_manifest_v0199::{
            CONTROL_MASK, NativeRole, NativeRoleManifest, PAGE_SIZE, PUBLISH_PLAN, PrivateRegion,
            REQUIRED_ONLINE_MASK, ROLES, Role,
        },
    },
    security::{
        Error,
        cap_record_v3::{
            CapRecordV3, CurrentCapabilityUse, Label, PLAN_PUBLISH, authorize_cap_use,
        },
        unified_cap_publish::{AuthorityEpoch, CurrentAuthorityEpoch},
    },
};

const BOOT_EPOCH: u64 = 3;
const AUTHORITY_EPOCH: u64 = 5;
const CAP_ID: u64 = 100;
const CAP_GENERATION: u64 = 7;
const OBJECT_ID: u64 = 200;
const OBJECT_GENERATION: u64 = 9;
const HOLDER_GENERATION: u64 = 5;

fn manifest() -> NativeRoleManifest {
    let members = core::array::from_fn(|i| NativeRole {
        role: ROLES[i],
        actor: Identity {
            id: i as u64 + 1,
            generation: HOLDER_GENERATION,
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

fn publisher_record() -> CapRecordV3 {
    let m = manifest();
    CapRecordV3 {
        cap_id: CAP_ID,
        holder: m.members[3].actor,
        target: Identity {
            id: OBJECT_ID,
            generation: OBJECT_GENERATION,
        },
        parent_cap_id: 0,
        parent_generation: 0,
        deny_generation: 1,
        rights: PLAN_PUBLISH,
        object_kind: 7,
        state: 1,
        depth: 0,
        source_role: u32::from(Role::Publisher.id()),
        owner_group: u32::MAX,
        record_generation: CAP_GENERATION,
    }
}

fn observed(epoch: u64) -> CurrentAuthorityEpoch {
    CurrentAuthorityEpoch::Observed(AuthorityEpoch::new(epoch))
}

fn live_current(record: &CapRecordV3) -> CurrentCapabilityUse {
    CurrentCapabilityUse {
        authority_epoch: observed(AUTHORITY_EPOCH),
        capability: Identity {
            id: record.cap_id,
            generation: record.record_generation,
        },
        object: record.target,
        capability_state: CapabilityState::Live,
        holder_fence: None,
    }
}

fn check_with(
    m: &NativeRoleManifest,
    record: &CapRecordV3,
    holder: Identity,
    grant_authority_epoch: u64,
    current: CurrentCapabilityUse,
    placement: Placement,
) -> Result<Role, Error> {
    let v = m.validated().unwrap();
    authorize_cap_use(
        &v,
        Label::Publish,
        record,
        holder,
        AuthorityEpoch::new(grant_authority_epoch),
        AuthorityEpoch::new(BOOT_EPOCH),
        current,
        placement,
    )
}

#[allow(clippy::too_many_arguments)]
fn check(
    m: &NativeRoleManifest,
    record: &CapRecordV3,
    holder: Identity,
    grant_authority_epoch: u64,
    current_authority_epoch: CurrentAuthorityEpoch,
    capability_state: CapabilityState,
    fence: Option<Identity>,
    placement: Placement,
) -> Result<Role, Error> {
    let mut current = live_current(record);
    current.authority_epoch = current_authority_epoch;
    current.capability_state = capability_state;
    current.holder_fence = fence;
    check_with(m, record, holder, grant_authority_epoch, current, placement)
}

#[test]
fn eligible_nonzero_cpu_is_authorized_and_ineligible_cpu0_is_denied() {
    let m = manifest();
    let r = publisher_record();
    let holder = r.holder;

    for cpu in [0u64, 1, 3, 7, u64::MAX] {
        assert_eq!(
            check(
                &m,
                &r,
                holder,
                AUTHORITY_EPOCH,
                observed(AUTHORITY_EPOCH),
                CapabilityState::Live,
                None,
                Placement {
                    cpu,
                    eligible: true
                },
            ),
            Ok(Role::Publisher)
        );
    }
    // CPU0 has no special authority: an ineligible CPU0 is denied while an
    // eligible nonzero CPU is accepted.
    assert_eq!(
        check(
            &m,
            &r,
            holder,
            AUTHORITY_EPOCH,
            observed(AUTHORITY_EPOCH),
            CapabilityState::Live,
            None,
            Placement {
                cpu: 0,
                eligible: false
            },
        ),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        check(
            &m,
            &r,
            holder,
            AUTHORITY_EPOCH,
            observed(AUTHORITY_EPOCH),
            CapabilityState::Live,
            None,
            Placement {
                cpu: 1,
                eligible: false
            },
        ),
        Err(Error::Unauthorized)
    );
}

#[test]
fn holder_generation_authority_epoch_and_capability_state_are_rechecked() {
    let m = manifest();
    let r = publisher_record();
    let holder = r.holder;

    // Presented holder generation differs from the protected record.
    let stale_holder = Identity {
        generation: holder.generation - 1,
        ..holder
    };
    assert_eq!(
        check(
            &m,
            &r,
            stale_holder,
            AUTHORITY_EPOCH,
            observed(AUTHORITY_EPOCH),
            CapabilityState::Live,
            None,
            Placement {
                cpu: 1,
                eligible: true
            },
        ),
        Err(Error::Stale)
    );

    // Same holder id but a different generation in the manifest entry.
    let mut other_manifest = manifest();
    other_manifest.members[3].actor.generation += 1;
    assert_eq!(
        check(
            &other_manifest,
            &r,
            holder,
            AUTHORITY_EPOCH,
            observed(AUTHORITY_EPOCH),
            CapabilityState::Live,
            None,
            Placement {
                cpu: 1,
                eligible: true
            },
        ),
        Err(Error::Unauthorized)
    );

    // Stale authority epoch: the grant epoch and current scope epoch differ.
    assert_eq!(
        check(
            &m,
            &r,
            holder,
            AUTHORITY_EPOCH - 1,
            observed(AUTHORITY_EPOCH),
            CapabilityState::Live,
            None,
            Placement {
                cpu: 1,
                eligible: true
            },
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        check(
            &m,
            &r,
            holder,
            0,
            observed(AUTHORITY_EPOCH),
            CapabilityState::Live,
            None,
            Placement {
                cpu: 1,
                eligible: true
            },
        ),
        Err(Error::Unauthorized)
    );

    // Fenced and retired record states never authorize on any CPU.
    for state in [2u16, 3] {
        let mut fenced = r;
        fenced.state = state;
        assert_eq!(
            check(
                &m,
                &fenced,
                holder,
                AUTHORITY_EPOCH,
                observed(AUTHORITY_EPOCH),
                CapabilityState::Live,
                None,
                Placement {
                    cpu: 1,
                    eligible: true
                },
            ),
            Err(Error::Stale)
        );
    }

    // Holder fence: same/new generation is refused, an older generation fence
    // does not erase the newer manifest generation.
    let fence = Identity {
        id: holder.id,
        generation: holder.generation,
    };
    assert_eq!(
        check(
            &m,
            &r,
            holder,
            AUTHORITY_EPOCH,
            observed(AUTHORITY_EPOCH),
            CapabilityState::Live,
            Some(fence),
            Placement {
                cpu: 1,
                eligible: true
            },
        ),
        Err(Error::Stale)
    );
    let older_fence = Identity {
        generation: holder.generation - 1,
        ..fence
    };
    assert_eq!(
        check(
            &m,
            &r,
            holder,
            AUTHORITY_EPOCH,
            observed(AUTHORITY_EPOCH),
            CapabilityState::Live,
            Some(older_fence),
            Placement {
                cpu: 1,
                eligible: true
            },
        ),
        Ok(Role::Publisher)
    );
}

#[test]
fn role_capability_bits_stay_exact_and_legacy_cpu0_gate_is_unchanged() {
    let m = manifest();
    let r = publisher_record();
    let holder = r.holder;

    // The label/role/capability-bit binding is still exact: a publisher
    // holder cannot satisfy a different role's label.
    let v = m.validated().unwrap();
    assert_eq!(
        authorize_cap_use(
            &v,
            Label::DecisionSend,
            &r,
            holder,
            AuthorityEpoch::new(AUTHORITY_EPOCH),
            AuthorityEpoch::new(BOOT_EPOCH),
            live_current(&r),
            Placement {
                cpu: 1,
                eligible: true
            },
        ),
        Err(Error::Unauthorized)
    );

    // Legacy default manifest check still requires CPU0.
    assert_eq!(v.can_act(Role::Publisher, holder, PUBLISH_PLAN, 0), Ok(()));
    assert_eq!(
        v.can_act(Role::Publisher, holder, PUBLISH_PLAN, 1),
        Err(cyxia_kernel_core::control_plane::Error::Denied)
    );
}

// RED-FIRST regressions for REV-07/REV-08 (the same vectors failed before
// the fix with Ok(Publisher)). Host-only candidate evidence.
#[test]
fn rev07_boot_epoch_cannot_replace_current_authority_epoch() {
    let m = manifest();
    let r = publisher_record();
    let holder = r.holder;

    // No independent protected current-epoch source: fail closed.
    let mut unavailable = live_current(&r);
    unavailable.authority_epoch = CurrentAuthorityEpoch::Unavailable;
    assert_eq!(
        check_with(
            &m,
            &r,
            holder,
            AUTHORITY_EPOCH,
            unavailable,
            Placement {
                cpu: 1,
                eligible: true
            },
        ),
        Err(Error::Unknown)
    );

    // Positive control: an explicit observed epoch distinct from boot works.
    assert_eq!(
        check_with(
            &m,
            &r,
            holder,
            AUTHORITY_EPOCH,
            live_current(&r),
            Placement {
                cpu: 1,
                eligible: true
            },
        ),
        Ok(Role::Publisher)
    );

    // A boot-internal authority transfer changes only the current epoch.
    let mut transferred = live_current(&r);
    transferred.authority_epoch = observed(AUTHORITY_EPOCH + 1);
    assert_eq!(
        check_with(
            &m,
            &r,
            holder,
            AUTHORITY_EPOCH,
            transferred,
            Placement {
                cpu: 1,
                eligible: true
            },
        ),
        Err(Error::Stale)
    );

    // The old adapter hard-coded boot_epoch into the current slot. Even when
    // the grant epoch used boot, a different current observation is Stale.
    assert_eq!(
        check_with(
            &m,
            &r,
            holder,
            BOOT_EPOCH,
            live_current(&r),
            Placement {
                cpu: 1,
                eligible: true
            },
        ),
        Err(Error::Stale)
    );
}

#[test]
fn rev08_authorize_cap_use_rejects_stale_record_generation() {
    let m = manifest();
    let r = publisher_record();
    let holder = r.holder;
    let stale = CapRecordV3 {
        record_generation: CAP_GENERATION - 1,
        ..r
    };
    // The grant record is stale while the independent current snapshot is
    // live at CAP_GENERATION. The old adapter copied both sides from the
    // record, so this comparison was tautological and returned Ok.
    assert_eq!(
        check_with(
            &m,
            &stale,
            holder,
            AUTHORITY_EPOCH,
            live_current(&r),
            Placement {
                cpu: 1,
                eligible: true
            },
        ),
        Err(Error::Stale)
    );
}

#[test]
fn current_capability_object_identity_and_state_are_independent() {
    let m = manifest();
    let r = publisher_record();
    let holder = r.holder;
    let placement = Placement {
        cpu: 1,
        eligible: true,
    };
    assert_eq!(
        check_with(&m, &r, holder, AUTHORITY_EPOCH, live_current(&r), placement),
        Ok(Role::Publisher)
    );

    let mut current = live_current(&r);
    current.capability.generation += 1;
    assert_eq!(
        check_with(&m, &r, holder, AUTHORITY_EPOCH, current, placement),
        Err(Error::Stale)
    );

    let mut current = live_current(&r);
    current.capability.id += 1;
    assert_eq!(
        check_with(&m, &r, holder, AUTHORITY_EPOCH, current, placement),
        Err(Error::Stale)
    );

    let mut current = live_current(&r);
    current.object.generation += 1;
    assert_eq!(
        check_with(&m, &r, holder, AUTHORITY_EPOCH, current, placement),
        Err(Error::Stale)
    );

    let mut current = live_current(&r);
    current.object.id += 1;
    assert_eq!(
        check_with(&m, &r, holder, AUTHORITY_EPOCH, current, placement),
        Err(Error::Stale)
    );

    for state in [CapabilityState::Fenced, CapabilityState::Retired] {
        let mut current = live_current(&r);
        current.capability_state = state;
        assert_eq!(
            check_with(&m, &r, holder, AUTHORITY_EPOCH, current, placement),
            Err(Error::Stale)
        );
    }
}
