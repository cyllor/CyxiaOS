//! Exercise the protected store without a snapshot sample or a read grant.
use cyxia_kernel_core::control_plane::{
    Error, Identity,
    role_manifest_v0199::SnapshotView,
    snapshot_store_v3::{SnapshotStore, Target, ViewGrant},
};

const BOOT: u64 = 11;
const TARGET: Target = Target {
    domain: 1,
    object: Identity {
        id: 256,
        generation: 5,
    },
    owner: Identity {
        id: 7,
        generation: 2,
    },
};
const GRANT: ViewGrant = ViewGrant {
    cap: 703,
    holder: Identity {
        id: 4,
        generation: 6,
    },
    endpoint: 703,
    view: SnapshotView::RedactedSecurity,
    selector: TARGET.object.id,
    domain: TARGET.domain,
    target: TARGET.object,
    allowed_fields: 0x40,
};

fn installed() -> SnapshotStore {
    let mut store = SnapshotStore::new(BOOT).unwrap();
    store.register_target(TARGET, |_| Ok(())).unwrap();
    store.register_protected_view(GRANT, |_| Ok(())).unwrap();
    store
}

#[test]
fn restore_rechecks_exact_boot_owner_and_issued_grant_without_reauthorizing() {
    let store = installed();
    assert_eq!(store.confirm_protected_view(BOOT, TARGET, GRANT), Ok(()));
    assert_eq!(
        store.confirm_protected_view(BOOT + 1, TARGET, GRANT),
        Err(Error::Stale)
    );
    let mut replaced = TARGET;
    replaced.owner.generation += 1;
    assert_eq!(
        store.confirm_protected_view(BOOT, replaced, GRANT),
        Err(Error::Stale)
    );
    for mismatch in [
        ViewGrant {
            holder: Identity {
                generation: 7,
                ..GRANT.holder
            },
            ..GRANT
        },
        ViewGrant {
            cap: GRANT.cap + 1,
            ..GRANT
        },
        ViewGrant {
            endpoint: GRANT.endpoint + 1,
            ..GRANT
        },
        ViewGrant {
            selector: GRANT.selector + 1,
            ..GRANT
        },
        ViewGrant { domain: 2, ..GRANT },
        ViewGrant {
            target: Identity {
                generation: 6,
                ..GRANT.target
            },
            ..GRANT
        },
        ViewGrant {
            view: SnapshotView::Operations,
            ..GRANT
        },
        ViewGrant {
            allowed_fields: 0x0f7f,
            ..GRANT
        },
    ] {
        assert_eq!(
            store.confirm_protected_view(BOOT, TARGET, mismatch),
            Err(Error::Denied)
        );
    }
    assert_eq!(store.confirm_protected_view(BOOT, TARGET, GRANT), Ok(()));
}

#[test]
fn a_reclaimed_view_or_replaced_target_cannot_confirm_an_earlier_restore() {
    let mut store = installed();
    store.revoke_view(GRANT.holder, GRANT.cap).unwrap();
    assert_eq!(
        store.confirm_protected_view(BOOT, TARGET, GRANT),
        Err(Error::Denied)
    );
    let next = ViewGrant {
        holder: Identity {
            generation: 7,
            ..GRANT.holder
        },
        ..GRANT
    };
    store.register_protected_view(next, |_| Ok(())).unwrap();
    assert_eq!(
        store.confirm_protected_view(BOOT, TARGET, GRANT),
        Err(Error::Denied)
    );
    assert_eq!(store.confirm_protected_view(BOOT, TARGET, next), Ok(()));
    store.retire_target(TARGET, |_| Ok(())).unwrap();
    let mut target = TARGET;
    target.object.generation += 1;
    store.register_target(target, |_| Ok(())).unwrap();
    assert_eq!(
        store.confirm_protected_view(BOOT, TARGET, next),
        Err(Error::Stale)
    );
    assert_eq!(
        store.confirm_protected_view(BOOT, target, next),
        Err(Error::Denied)
    );
}
