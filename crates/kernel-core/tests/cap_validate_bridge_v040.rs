//! Host tests for the F13 `CapabilityValidate` candidate bridge.
//!
//! These are pure source-level model tests, not native/G1/TestRegistry
//! evidence and not an F13 gate. The bridge sits behind the
//! `v040-cap-validate-bridge-trial` feature, which the kernel default enables
//! (catalog signed builds only) via `v040-cap-validate-native-gate-trial`.
//! The adaptation is deliberately limited to a live static root with a
//! snapshot-view label (`object_kind == 12`, `rights == SNAPSHOT_READ`).

use cyxia_kernel_core::control_plane::Identity;
use cyxia_kernel_core::security::cap_family_v1::{
    FamilyDenial, RootRevocation, admit_use, validate_use,
};
use cyxia_kernel_core::security::cap_record_v3::{CapRecordV3, IPC_SEND, Label, SNAPSHOT_READ};
use cyxia_kernel_core::security::cap_validate_bridge_v040::{
    BridgeDenial, StaticRootCandidateGate, StaticRootObservation, bridge_static_root,
};

const CAP_ID: u64 = 0x500;
const RECORD_GENERATION: u64 = 1;
const SLOT: u64 = 7;
const WATERMARK: u64 = 9;

fn holder() -> Identity {
    Identity {
        id: 11,
        generation: 3,
    }
}

fn target() -> Identity {
    Identity {
        id: 44,
        generation: 5,
    }
}

fn snapshot_record() -> CapRecordV3 {
    CapRecordV3 {
        cap_id: CAP_ID,
        holder: holder(),
        target: target(),
        parent_cap_id: 0,
        parent_generation: 0,
        deny_generation: 1,
        rights: SNAPSHOT_READ,
        object_kind: 12,
        state: 1,
        depth: 0,
        source_role: 1,
        owner_group: u32::MAX,
        record_generation: RECORD_GENERATION,
    }
}

fn observation() -> StaticRootObservation {
    StaticRootObservation::new(
        (RECORD_GENERATION << 32) | SLOT,
        snapshot_record(),
        Label::OperationsView,
    )
}

fn gate() -> StaticRootCandidateGate {
    StaticRootCandidateGate::new(&observation(), WATERMARK).unwrap()
}

#[test]
fn bridges_live_snapshot_view_static_root_and_round_trips_a_use() {
    let obs = observation();
    assert!(obs.record.is_valid());

    let family = bridge_static_root(&obs, WATERMARK).unwrap();
    assert_eq!(family.cap_id, CAP_ID);
    assert_eq!(family.record_generation, RECORD_GENERATION);
    assert_eq!(family.holder, holder());
    assert_eq!(family.target, target());
    assert_eq!(family.object_kind, 12);
    assert_eq!(family.rights, SNAPSHOT_READ);
    assert_eq!(family.depth, 0);
    assert_eq!(family.parent_cap_id, 0);
    assert_eq!(family.parent_record_generation, 0);
    assert_eq!(family.root_cap_id, CAP_ID);
    assert_eq!(family.root_revocation_generation, WATERMARK);
    assert!(family.is_well_formed());

    // All three snapshot-view labels are in the bridged set.
    for label in [
        Label::OperationsView,
        Label::SecurityView,
        Label::ControllerView,
    ] {
        let mut obs = observation();
        obs.label = label;
        assert!(bridge_static_root(&obs, WATERMARK).is_ok());
    }

    let gate = gate();
    assert_eq!(gate.root_cap_id(), CAP_ID);
    assert_eq!(gate.watermark(), WATERMARK);
    assert_eq!(gate.root_record(), family);

    let permit = gate
        .validate(&obs, holder(), target(), SNAPSHOT_READ)
        .unwrap();
    assert_eq!(permit.cap_id(), CAP_ID);
    assert_eq!(permit.record_generation(), RECORD_GENERATION);
    assert_eq!(permit.rights(), SNAPSHOT_READ);
    assert_eq!(permit.root_revocation_generation(), WATERMARK);
    assert_eq!(gate.admit(&permit, &obs), Ok(()));
}

#[test]
fn validate_and_admit_reread_the_current_root_watermark() {
    let obs = observation();
    let mut gate = gate();

    let cached_allow = gate
        .validate(&obs, holder(), target(), SNAPSHOT_READ)
        .unwrap();
    assert_eq!(gate.admit(&cached_allow, &obs), Ok(()));

    // Explicit root revocation moves the one live watermark the gate owns.
    assert_eq!(gate.revoke(), Ok(WATERMARK + 1));
    assert_eq!(gate.watermark(), WATERMARK + 1);

    // The permit from before the revocation is not a cached ALLOW. admit
    // calls cap_family_v1::admit_use, which rechecks the current watermark.
    assert_eq!(
        gate.admit(&cached_allow, &obs),
        Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
    );
    // Re-running validation reads the now-current watermark again and fails.
    assert_eq!(
        gate.validate(&obs, holder(), target(), SNAPSHOT_READ),
        Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
    );
    assert_eq!(gate.revoke(), Ok(WATERMARK + 2));
    assert_eq!(
        gate.validate(&obs, holder(), target(), SNAPSHOT_READ),
        Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
    );

    // The direct cap_family_v1 path has the same no-cached-ALLOW rule.
    let family = bridge_static_root(&obs, WATERMARK).unwrap();
    let mut root = RootRevocation::new(CAP_ID, WATERMARK);
    let family_allow = validate_use(&family, &root, holder(), target(), SNAPSHOT_READ).unwrap();
    assert_eq!(admit_use(&family_allow, &family, &root), Ok(()));
    assert_eq!(root.revoke(), Ok(WATERMARK + 1));
    assert_eq!(
        admit_use(&family_allow, &family, &root),
        Err(FamilyDenial::StaleGeneration)
    );
}

#[test]
fn rejects_old_generation_wrong_holder_wrong_object_and_missing_rights() {
    let obs = observation();
    let gate = gate();

    // A handle generation that disagrees with the current record is stale.
    let mut mismatched = obs;
    mismatched.handle = ((RECORD_GENERATION + 1) << 32) | SLOT;
    assert_eq!(
        bridge_static_root(&mismatched, WATERMARK),
        Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
    );
    assert_eq!(
        gate.validate(&mismatched, holder(), target(), SNAPSHOT_READ),
        Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
    );

    // A different current record generation belongs to a different root;
    // the gate created for generation 1 is not widened to it.
    let mut newer = obs;
    newer.record.record_generation = RECORD_GENERATION + 1;
    newer.handle = ((RECORD_GENERATION + 1) << 32) | SLOT;
    assert!(bridge_static_root(&newer, WATERMARK).is_ok());
    assert_eq!(
        gate.validate(&newer, holder(), target(), SNAPSHOT_READ),
        Err(BridgeDenial::StaleObservation)
    );

    // A gate built for the current generation 2 still refuses an old
    // generation-1 handle for the same root.
    let current_gate = StaticRootCandidateGate::new(&newer, WATERMARK).unwrap();
    assert!(
        current_gate
            .validate(&newer, holder(), target(), SNAPSHOT_READ)
            .is_ok()
    );
    let mut old_handle = newer;
    old_handle.handle = (RECORD_GENERATION << 32) | SLOT;
    assert_eq!(
        current_gate.validate(&old_handle, holder(), target(), SNAPSHOT_READ),
        Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
    );

    // A fenced record (state != 1) is not a live static root.
    let mut fenced = obs;
    fenced.record.state = 2;
    assert_eq!(
        bridge_static_root(&fenced, WATERMARK),
        Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
    );

    // Wrong holder: both the identity id and its generation are exact.
    assert_eq!(
        gate.validate(
            &obs,
            Identity { id: 12, ..holder() },
            target(),
            SNAPSHOT_READ
        ),
        Err(BridgeDenial::Family(FamilyDenial::HolderMismatch))
    );
    assert_eq!(
        gate.validate(
            &obs,
            Identity {
                generation: 4,
                ..holder()
            },
            target(),
            SNAPSHOT_READ
        ),
        Err(BridgeDenial::Family(FamilyDenial::HolderMismatch))
    );

    // Wrong object: the exact target identity, including generation, matters.
    assert_eq!(
        gate.validate(
            &obs,
            holder(),
            Identity {
                generation: 6,
                ..target()
            },
            SNAPSHOT_READ
        ),
        Err(BridgeDenial::Family(FamilyDenial::StaleObject))
    );

    // Missing rights: zero, another right, and a superset all fail closed.
    assert_eq!(
        gate.validate(&obs, holder(), target(), 0),
        Err(BridgeDenial::Family(FamilyDenial::RightsNotHeld))
    );
    assert_eq!(
        gate.validate(&obs, holder(), target(), IPC_SEND),
        Err(BridgeDenial::Family(FamilyDenial::RightsNotHeld))
    );
    assert_eq!(
        gate.validate(&obs, holder(), target(), SNAPSHOT_READ | IPC_SEND),
        Err(BridgeDenial::Family(FamilyDenial::RightsNotHeld))
    );

    // Control: the exact live root, holder, object and held right succeed.
    assert!(
        gate.validate(&obs, holder(), target(), SNAPSHOT_READ)
            .is_ok()
    );
}

#[test]
fn unsupported_capability_shapes_are_never_authorized() {
    // A valid static IPC-send root is outside the snapshot-read-only bridge.
    let mut ipc = observation();
    ipc.record.object_kind = 4;
    ipc.record.rights = IPC_SEND;
    ipc.label = Label::AdviceSend;
    assert!(ipc.record.is_valid());
    assert_eq!(
        bridge_static_root(&ipc, WATERMARK),
        Err(BridgeDenial::Unsupported)
    );
    assert_eq!(
        StaticRootCandidateGate::new(&ipc, WATERMARK).err(),
        Some(BridgeDenial::Unsupported)
    );

    // A delegated record (depth > 0) is not a static root.
    let mut delegated = observation();
    delegated.record.depth = 1;
    delegated.record.parent_cap_id = 0x400;
    delegated.record.parent_generation = 1;
    assert!(delegated.record.is_valid());
    assert_eq!(
        bridge_static_root(&delegated, WATERMARK),
        Err(BridgeDenial::Unsupported)
    );

    // The rights-free kinds 9/10 are structurally valid records but cannot
    // be a FamilyRecord (its rights must be non-zero).
    for kind in [9u16, 10] {
        let mut no_rights = observation();
        no_rights.record.object_kind = kind;
        no_rights.record.rights = 0;
        assert!(no_rights.record.is_valid());
        assert_eq!(
            bridge_static_root(&no_rights, WATERMARK),
            Err(BridgeDenial::Unsupported)
        );
    }

    // A snapshot-read record with a non-snapshot label is not mapped either.
    for label in [Label::Publish, Label::AdviceSend, Label::FindingReceive] {
        let mut wrong_label = observation();
        wrong_label.label = label;
        assert_eq!(
            bridge_static_root(&wrong_label, WATERMARK),
            Err(BridgeDenial::Unsupported)
        );
    }

    // A non-snapshot-owner group never becomes a static root.
    let mut grouped = observation();
    grouped.record.owner_group = 3;
    assert!(grouped.record.is_valid());
    assert_eq!(
        bridge_static_root(&grouped, WATERMARK),
        Err(BridgeDenial::Unsupported)
    );

    // A snapshot kind with an extra right is not even a valid record.
    let mut wider = observation();
    wider.record.rights = SNAPSHOT_READ | IPC_SEND;
    assert!(!wider.record.is_valid());
    assert_eq!(
        bridge_static_root(&wider, WATERMARK),
        Err(BridgeDenial::Family(FamilyDenial::InvalidRecord))
    );

    // A zero candidate watermark can never create a gate.
    assert_eq!(
        StaticRootCandidateGate::new(&observation(), 0).err(),
        Some(BridgeDenial::Family(FamilyDenial::InvalidRecord))
    );
}

#[cfg(feature = "v040-cap-validate-bridge-trial")]
mod native_view_gate {
    use super::*;
    use cyxia_kernel_core::security::cap_validate_bridge_v040::{
        NativeViewCandidateGate, bridge_native_snapshot_view,
    };

    // Values shaped like the native NativeControl.views row: the record
    // generation is the boot epoch and cap_id is the boot-scoped selector.
    const NATIVE_BOOT_EPOCH: u64 = 7;
    const NATIVE_SELECTOR: u64 = (NATIVE_BOOT_EPOCH << 16) | 0xc000;

    fn native_view_record() -> CapRecordV3 {
        CapRecordV3 {
            cap_id: NATIVE_SELECTOR,
            holder: holder(),
            target: target(),
            parent_cap_id: 0,
            parent_generation: 0,
            deny_generation: 0,
            rights: SNAPSHOT_READ,
            object_kind: 12,
            state: 1,
            depth: 0,
            source_role: 6,
            owner_group: u32::MAX,
            record_generation: NATIVE_BOOT_EPOCH,
        }
    }

    #[test]
    fn native_view_gate_round_trips_and_rechecks_the_current_watermark() {
        let record = native_view_record();
        assert!(record.is_valid());

        let family = bridge_native_snapshot_view(&record, Label::OperationsView, 1).unwrap();
        assert_eq!(family.cap_id, NATIVE_SELECTOR);
        assert_eq!(family.record_generation, NATIVE_BOOT_EPOCH);
        assert_eq!(family.root_cap_id, NATIVE_SELECTOR);
        assert_eq!(family.root_revocation_generation, 1);
        assert!(family.is_well_formed());

        let mut gate = NativeViewCandidateGate::new(&record, Label::OperationsView, 1).unwrap();
        assert_eq!(gate.root_cap_id(), NATIVE_SELECTOR);
        assert_eq!(gate.watermark(), 1);
        assert_eq!(gate.root_record(), family);
        let permit = gate
            .validate(
                &record,
                Label::OperationsView,
                holder(),
                target(),
                SNAPSHOT_READ,
            )
            .unwrap();
        assert_eq!(permit.root_revocation_generation(), 1);
        assert_eq!(gate.admit(&permit, &record, Label::OperationsView), Ok(()));

        // The view-owned watermark bump invalidates both the old permit and
        // any new validation of the same record generation.
        assert_eq!(gate.revoke(), Ok(2));
        assert_eq!(gate.watermark(), 2);
        assert_eq!(
            gate.admit(&permit, &record, Label::OperationsView),
            Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
        );
        assert_eq!(
            gate.validate(
                &record,
                Label::OperationsView,
                holder(),
                target(),
                SNAPSHOT_READ
            ),
            Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
        );

        // Even a test fixture rebuilt with the exact old row must reject
        // the old permit at the new watermark. Native recovery uses rebind.
        let gate =
            NativeViewCandidateGate::new(&record, Label::OperationsView, gate.watermark()).unwrap();
        assert_eq!(
            gate.admit(&permit, &record, Label::OperationsView),
            Err(BridgeDenial::Family(FamilyDenial::InvalidRequest))
        );
        let permit = gate
            .validate(
                &record,
                Label::OperationsView,
                holder(),
                target(),
                SNAPSHOT_READ,
            )
            .unwrap();
        assert_eq!(permit.root_revocation_generation(), 2);
        assert_eq!(gate.admit(&permit, &record, Label::OperationsView), Ok(()));
    }

    #[test]
    fn native_retirement_matches_the_issued_row_and_advances_only_once() {
        let old = native_view_record();
        let label = Label::OperationsView;
        let mut gate = NativeViewCandidateGate::new(&old, label, 4).unwrap();
        let mut changed = old;
        changed.target.generation += 1;
        assert_eq!(
            gate.needs_revocation(&changed, label),
            Err(BridgeDenial::StaleObservation)
        );
        assert_eq!(gate.needs_revocation(&old, label), Ok(true));
        assert_eq!(gate.revoke(), Ok(5));
        assert_eq!(gate.needs_revocation(&old, label), Ok(false));
        let mut next = old;
        next.cap_id += 1;
        next.holder.generation += 1;
        let rebound = gate.rebind(&next, label).unwrap();
        assert_eq!(
            rebound.needs_revocation(&old, label),
            Err(BridgeDenial::StaleObservation)
        );
        assert_eq!(rebound.needs_revocation(&next, label), Ok(true));

        let mut last = NativeViewCandidateGate::new(&old, label, u64::MAX).unwrap();
        assert_eq!(last.needs_revocation(&old, label), Ok(true));
        assert!(last.revoke().is_err());
        assert!(last.is_closed());
        assert_eq!(last.needs_revocation(&old, label), Ok(false));
    }

    #[test]
    fn native_rebind_requires_retirement_and_the_next_signed_role_generation() {
        let old = native_view_record();
        let mut next = old;
        next.holder.generation += 1;
        next.cap_id += 8;
        let label = Label::OperationsView;
        let mut gate = NativeViewCandidateGate::new(&old, label, 1).unwrap();
        let permit = gate
            .validate(&old, label, old.holder, old.target, SNAPSHOT_READ)
            .unwrap();
        assert_eq!(
            gate.rebind(&next, label),
            Err(BridgeDenial::StaleObservation)
        );
        assert_eq!(gate.admit(&permit, &old, label), Ok(()));
        gate.revoke().unwrap();

        for rejected in [
            CapRecordV3 {
                holder: old.holder,
                ..next
            },
            CapRecordV3 {
                holder: Identity {
                    id: 58,
                    ..next.holder
                },
                ..next
            },
            CapRecordV3 {
                holder: Identity {
                    generation: next.holder.generation + 1,
                    ..next.holder
                },
                ..next
            },
            CapRecordV3 {
                cap_id: old.cap_id,
                ..next
            },
            CapRecordV3 {
                cap_id: old.cap_id - 1,
                ..next
            },
            CapRecordV3 {
                cap_id: next.cap_id + (1 << 16),
                ..next
            },
            CapRecordV3 {
                record_generation: next.record_generation + 1,
                ..next
            },
            CapRecordV3 {
                target: Identity {
                    generation: 77,
                    ..next.target
                },
                ..next
            },
        ] {
            assert_eq!(
                gate.rebind(&rejected, label),
                Err(BridgeDenial::StaleObservation)
            );
        }
        let changed_role = CapRecordV3 {
            source_role: 7,
            ..next
        };
        assert_eq!(
            gate.rebind(&changed_role, Label::SecurityView),
            Err(BridgeDenial::StaleObservation)
        );
        let rebound = gate.rebind(&next, label).unwrap();
        assert_eq!(rebound.watermark(), 2);
        assert!(rebound.admit(&permit, &next, label).is_err());
        assert!(
            rebound
                .validate(&old, label, old.holder, old.target, SNAPSHOT_READ)
                .is_err()
        );
        let current = rebound
            .validate(&next, label, next.holder, next.target, SNAPSHOT_READ)
            .unwrap();
        assert_eq!(rebound.admit(&current, &next, label), Ok(()));
    }

    #[test]
    fn native_view_permit_preserves_the_exact_role_and_deny_state() {
        let record = native_view_record();
        let label = Label::OperationsView;
        let gate = NativeViewCandidateGate::new(&record, label, 1).unwrap();
        let permit = gate
            .validate(&record, label, holder(), target(), SNAPSHOT_READ)
            .unwrap();
        let security = CapRecordV3 {
            source_role: 7,
            ..record
        };
        let denied = CapRecordV3 {
            deny_generation: 1,
            ..record
        };
        for (row, current_label) in [
            (record, Label::SecurityView),
            (security, label),
            (security, Label::SecurityView),
            (denied, label),
        ] {
            assert!(gate.admit(&permit, &row, current_label).is_err());
            assert!(
                gate.validate(&row, current_label, holder(), target(), SNAPSHOT_READ)
                    .is_err()
            );
        }
        assert!(NativeViewCandidateGate::new(&security, label, 1).is_err());
        assert!(NativeViewCandidateGate::new(&denied, label, 1).is_err());
        assert_eq!(gate.admit(&permit, &record, label), Ok(()));
    }

    #[test]
    fn native_view_gate_rejects_changed_rows_wrong_use_and_bad_shapes() {
        let record = native_view_record();
        let gate = NativeViewCandidateGate::new(&record, Label::OperationsView, 1).unwrap();

        // A changed record generation, cap id or holder is not the gate's row.
        let mut newer_epoch = record;
        newer_epoch.record_generation = NATIVE_BOOT_EPOCH + 1;
        assert_eq!(
            gate.validate(
                &newer_epoch,
                Label::OperationsView,
                holder(),
                target(),
                SNAPSHOT_READ
            ),
            Err(BridgeDenial::StaleObservation)
        );
        let mut other_cap = record;
        other_cap.cap_id += 1;
        assert_eq!(
            gate.validate(
                &other_cap,
                Label::OperationsView,
                holder(),
                target(),
                SNAPSHOT_READ
            ),
            Err(BridgeDenial::StaleObservation)
        );
        let mut other_holder_generation = record;
        other_holder_generation.holder.generation += 1;
        assert_eq!(
            gate.validate(
                &other_holder_generation,
                Label::OperationsView,
                holder(),
                target(),
                SNAPSHOT_READ
            ),
            Err(BridgeDenial::StaleObservation)
        );

        // The same row still checks the caller, object and required right.
        assert_eq!(
            gate.validate(
                &record,
                Label::OperationsView,
                Identity { id: 12, ..holder() },
                target(),
                SNAPSHOT_READ
            ),
            Err(BridgeDenial::Family(FamilyDenial::HolderMismatch))
        );
        assert_eq!(
            gate.validate(
                &record,
                Label::OperationsView,
                holder(),
                Identity {
                    generation: 6,
                    ..target()
                },
                SNAPSHOT_READ
            ),
            Err(BridgeDenial::Family(FamilyDenial::StaleObject))
        );
        assert_eq!(
            gate.validate(&record, Label::OperationsView, holder(), target(), IPC_SEND),
            Err(BridgeDenial::Family(FamilyDenial::RightsNotHeld))
        );
        assert_eq!(
            gate.validate(&record, Label::OperationsView, holder(), target(), 0),
            Err(BridgeDenial::Family(FamilyDenial::RightsNotHeld))
        );

        // Unsupported shapes never bridge; a non-live row and zero watermark
        // fail closed with the family denial.
        let mut other_kind = record;
        other_kind.object_kind = 4;
        other_kind.rights = IPC_SEND;
        assert_eq!(
            gate.validate(
                &other_kind,
                Label::AdviceSend,
                holder(),
                target(),
                SNAPSHOT_READ
            ),
            Err(BridgeDenial::Unsupported)
        );
        let mut grouped = record;
        grouped.owner_group = 3;
        assert_eq!(
            gate.validate(
                &grouped,
                Label::OperationsView,
                holder(),
                target(),
                SNAPSHOT_READ
            ),
            Err(BridgeDenial::Unsupported)
        );
        let mut fenced = record;
        fenced.state = 2;
        assert_eq!(
            gate.validate(
                &fenced,
                Label::OperationsView,
                holder(),
                target(),
                SNAPSHOT_READ
            ),
            Err(BridgeDenial::Family(FamilyDenial::StaleGeneration))
        );
        assert_eq!(
            NativeViewCandidateGate::new(&record, Label::OperationsView, 0).err(),
            Some(BridgeDenial::Family(FamilyDenial::InvalidRecord))
        );
        assert_eq!(
            bridge_native_snapshot_view(&record, Label::OperationsView, 0),
            Err(BridgeDenial::Family(FamilyDenial::InvalidRecord))
        );
    }

    #[test]
    fn native_view_gate_closes_at_watermark_exhaustion() {
        let record = native_view_record();
        let mut gate =
            NativeViewCandidateGate::new(&record, Label::OperationsView, u64::MAX).unwrap();
        let permit = gate
            .validate(
                &record,
                Label::OperationsView,
                holder(),
                target(),
                SNAPSHOT_READ,
            )
            .unwrap();
        assert_eq!(gate.admit(&permit, &record, Label::OperationsView), Ok(()));
        assert_eq!(gate.revoke(), Err(FamilyDenial::Exhausted));
        assert!(gate.is_closed());
        assert_eq!(
            gate.rebind(&record, Label::OperationsView),
            Err(BridgeDenial::Family(FamilyDenial::RootClosed))
        );
        assert_eq!(gate.watermark(), u64::MAX);
        assert_eq!(
            gate.validate(
                &record,
                Label::OperationsView,
                holder(),
                target(),
                SNAPSHOT_READ
            ),
            Err(BridgeDenial::Family(FamilyDenial::RootClosed))
        );
        assert_eq!(
            gate.admit(&permit, &record, Label::OperationsView),
            Err(BridgeDenial::Family(FamilyDenial::RootClosed))
        );
    }
}
