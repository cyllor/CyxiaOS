//! Host tests for the candidate F13 capability-family model.
//!
//! These are pure host-model tests, not native/G1/TestRegistry evidence and
//! not an F13 gate. The kernel default (catalog signed builds only) reaches
//! the model through the feature-gated snapshot-view bridge/native rechecks.

use cyxia_kernel_core::control_plane::Identity;
use cyxia_kernel_core::security::cap_family_v1::{
    CAP_FAMILY_MAX_DEPTH, DelegateRequest, FamilyDenial, FamilyRecord, RootRevocation, admit_use,
    delegate, revoke_root, validate_use,
};

const ROOT_CAP_ID: u64 = 0x100;
const ROOT_RECORD_GENERATION: u64 = 7;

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

fn root_record(root: &RootRevocation) -> FamilyRecord {
    FamilyRecord {
        cap_id: ROOT_CAP_ID,
        record_generation: ROOT_RECORD_GENERATION,
        holder: holder(),
        target: target(),
        object_kind: 21,
        rights: 0b1111_1111,
        depth: 0,
        parent_cap_id: 0,
        parent_record_generation: 0,
        root_cap_id: ROOT_CAP_ID,
        root_revocation_generation: root.generation(),
    }
}

fn request(cap_id: u64, parent: &FamilyRecord, rights: u64) -> DelegateRequest {
    DelegateRequest {
        cap_id,
        record_generation: 1,
        holder: Identity {
            id: 100 + cap_id,
            generation: 2,
        },
        target: parent.target,
        object_kind: parent.object_kind,
        rights,
        depth: parent.depth + 1,
        parent_cap_id: parent.cap_id,
        parent_record_generation: parent.record_generation,
        root_cap_id: parent.root_cap_id,
    }
}

#[test]
fn delegate_attenuates_rights_and_preserves_parent_chain() {
    let root = RootRevocation::new(ROOT_CAP_ID, ROOT_RECORD_GENERATION);
    let parent = root_record(&root);
    assert!(parent.is_well_formed());

    let req = request(0x101, &parent, 0b0011_0011);
    let child = delegate(&parent, &root, &req).unwrap();
    assert_eq!(child.cap_id, 0x101);
    assert_eq!(child.record_generation, 1);
    assert_eq!(child.holder, req.holder);
    assert_eq!(child.target, target());
    assert_eq!(child.rights, 0b0011_0011);
    assert_eq!(child.depth, 1);
    assert_eq!(child.parent_cap_id, parent.cap_id);
    assert_eq!(child.parent_record_generation, parent.record_generation);
    assert_eq!(child.root_cap_id, ROOT_CAP_ID);
    assert_eq!(child.root_revocation_generation, ROOT_RECORD_GENERATION);
    assert!(child.is_well_formed());

    let grandchild = delegate(&child, &root, &request(0x102, &child, 0b0000_0001)).unwrap();
    assert_eq!(grandchild.depth, 2);
    assert_eq!(grandchild.parent_cap_id, child.cap_id);
    assert_eq!(grandchild.parent_record_generation, child.record_generation);
    assert_eq!(grandchild.root_cap_id, ROOT_CAP_ID);
    assert_eq!(
        grandchild.root_revocation_generation,
        ROOT_RECORD_GENERATION
    );
}

#[test]
fn delegate_rejects_rights_and_scope_escalation() {
    let root = RootRevocation::new(ROOT_CAP_ID, ROOT_RECORD_GENERATION);
    let parent = root_record(&root);

    let mut req = request(0x101, &parent, 0b1_0000_0000);
    assert_eq!(
        delegate(&parent, &root, &req),
        Err(FamilyDenial::RightsEscalation)
    );
    req.rights = 0;
    assert_eq!(
        delegate(&parent, &root, &req),
        Err(FamilyDenial::RightsEscalation)
    );

    let mut req = request(0x101, &parent, 0b1);
    req.object_kind += 1;
    assert_eq!(
        delegate(&parent, &root, &req),
        Err(FamilyDenial::ScopeEscalation)
    );

    let mut req = request(0x101, &parent, 0b1);
    req.target.generation += 1;
    assert_eq!(
        delegate(&parent, &root, &req),
        Err(FamilyDenial::ScopeEscalation)
    );

    let mut req = request(0x101, &parent, 0b1);
    req.target.id += 1;
    assert_eq!(
        delegate(&parent, &root, &req),
        Err(FamilyDenial::ScopeEscalation)
    );
}

#[test]
fn delegate_rejects_parent_relink_and_stale_parent_generation() {
    let root = RootRevocation::new(ROOT_CAP_ID, ROOT_RECORD_GENERATION);
    let parent = root_record(&root);
    let good = request(0x101, &parent, 0b1);

    let mut relink = good;
    relink.parent_cap_id = 0x999;
    assert_eq!(
        delegate(&parent, &root, &relink),
        Err(FamilyDenial::ParentRelink)
    );

    let mut relink = good;
    relink.root_cap_id = 0x999;
    assert_eq!(
        delegate(&parent, &root, &relink),
        Err(FamilyDenial::ParentRelink)
    );

    let mut stale = good;
    stale.parent_record_generation = ROOT_RECORD_GENERATION - 1;
    assert_eq!(
        delegate(&parent, &root, &stale),
        Err(FamilyDenial::StaleGeneration)
    );
    stale.parent_record_generation = ROOT_RECORD_GENERATION + 1;
    assert_eq!(
        delegate(&parent, &root, &stale),
        Err(FamilyDenial::StaleGeneration)
    );

    let other_root = RootRevocation::new(0x999, ROOT_RECORD_GENERATION);
    assert_eq!(
        delegate(&parent, &other_root, &good),
        Err(FamilyDenial::RootMismatch)
    );
}

#[test]
fn delegate_enforces_monotonic_depth_up_to_bound() {
    let root = RootRevocation::new(ROOT_CAP_ID, ROOT_RECORD_GENERATION);
    let mut parent = root_record(&root);
    for depth in 1..=CAP_FAMILY_MAX_DEPTH {
        let child = delegate(
            &parent,
            &root,
            &request(0x100 + u64::from(depth), &parent, 0b1111_1111),
        )
        .unwrap();
        assert_eq!(child.depth, depth);
        parent = child;
    }

    let too_deep = request(0x900, &parent, 0b1);
    assert_eq!(too_deep.depth, CAP_FAMILY_MAX_DEPTH + 1);
    assert_eq!(
        delegate(&parent, &root, &too_deep),
        Err(FamilyDenial::DepthExceeded)
    );

    let shallow = root_record(&root);
    let mut skipped = request(0x901, &shallow, 0b1);
    skipped.depth = 2;
    assert_eq!(
        delegate(&shallow, &root, &skipped),
        Err(FamilyDenial::DepthMismatch)
    );
    let mut reset = request(0x902, &shallow, 0b1);
    reset.depth = 0;
    assert_eq!(
        delegate(&shallow, &root, &reset),
        Err(FamilyDenial::DepthMismatch)
    );
}

#[test]
fn root_revocation_invalidates_all_descendants_without_walking() {
    let mut root = RootRevocation::new(ROOT_CAP_ID, ROOT_RECORD_GENERATION);
    let parent = root_record(&root);
    let child = delegate(&parent, &root, &request(0x101, &parent, 0b111)).unwrap();
    let grandchild = delegate(&child, &root, &request(0x102, &child, 0b1)).unwrap();

    assert_eq!(
        validate_use(&parent, &root, holder(), target(), 0b1)
            .unwrap()
            .cap_id(),
        ROOT_CAP_ID
    );
    assert_eq!(
        validate_use(&child, &root, child.holder, target(), 0b1)
            .unwrap()
            .cap_id(),
        0x101
    );
    assert_eq!(
        validate_use(&grandchild, &root, grandchild.holder, target(), 0b1)
            .unwrap()
            .cap_id(),
        0x102
    );

    assert_eq!(revoke_root(&mut root), Ok(ROOT_RECORD_GENERATION + 1));
    assert_eq!(root.generation(), ROOT_RECORD_GENERATION + 1);

    // No per-descendant walk: every older watermark fails the root check.
    assert_eq!(
        validate_use(&child, &root, child.holder, target(), 0b1),
        Err(FamilyDenial::StaleGeneration)
    );
    assert_eq!(
        validate_use(&grandchild, &root, grandchild.holder, target(), 0b1),
        Err(FamilyDenial::StaleGeneration)
    );
    assert_eq!(
        validate_use(&parent, &root, holder(), target(), 0b1),
        Err(FamilyDenial::StaleGeneration)
    );
    assert_eq!(
        delegate(&grandchild, &root, &request(0x103, &grandchild, 0b1)),
        Err(FamilyDenial::StaleGeneration)
    );
}

#[test]
fn admit_rechecks_after_parent_revocation_toctou() {
    let mut root = RootRevocation::new(ROOT_CAP_ID, ROOT_RECORD_GENERATION);
    let parent = root_record(&root);
    let child = delegate(&parent, &root, &request(0x101, &parent, 0b11)).unwrap();

    let parent_permit = validate_use(&parent, &root, holder(), target(), 0b1).unwrap();
    let child_permit = validate_use(&child, &root, child.holder, target(), 0b1).unwrap();
    assert_eq!(
        child_permit.root_revocation_generation(),
        ROOT_RECORD_GENERATION
    );
    assert_eq!(admit_use(&child_permit, &child, &root), Ok(()));

    assert_eq!(root.revoke(), Ok(ROOT_RECORD_GENERATION + 1));

    // The checks succeeded before the revocation, but no cached ALLOW may be
    // reused after it: the second current-watermark check refuses both.
    assert_eq!(
        admit_use(&child_permit, &child, &root),
        Err(FamilyDenial::StaleGeneration)
    );
    assert_eq!(
        admit_use(&parent_permit, &parent, &root),
        Err(FamilyDenial::StaleGeneration)
    );
    assert_eq!(
        validate_use(&child, &root, child.holder, target(), 0b1),
        Err(FamilyDenial::StaleGeneration)
    );
    assert_eq!(
        delegate(&child, &root, &request(0x102, &child, 0b1)),
        Err(FamilyDenial::StaleGeneration)
    );
}

#[test]
fn admit_rejects_a_swapped_or_altered_record() {
    let root = RootRevocation::new(ROOT_CAP_ID, ROOT_RECORD_GENERATION);
    let parent = root_record(&root);
    let child = delegate(&parent, &root, &request(0x101, &parent, 0b11)).unwrap();
    let sibling = delegate(&parent, &root, &request(0x102, &parent, 0b11)).unwrap();
    let permit = validate_use(&child, &root, child.holder, target(), 0b1).unwrap();

    assert_eq!(
        admit_use(&permit, &sibling, &root),
        Err(FamilyDenial::InvalidRequest)
    );

    let mut wider = child;
    wider.rights |= 0b100;
    assert_eq!(
        admit_use(&permit, &wider, &root),
        Err(FamilyDenial::InvalidRequest)
    );

    let mut newer = child;
    newer.record_generation += 1;
    assert_eq!(
        admit_use(&permit, &newer, &root),
        Err(FamilyDenial::InvalidRequest)
    );

    let mut moved = child;
    moved.root_revocation_generation -= 1;
    assert_eq!(
        admit_use(&permit, &moved, &root),
        Err(FamilyDenial::InvalidRequest)
    );
}

#[test]
fn validated_use_retains_and_admits_the_same_validated_record() {
    let root = RootRevocation::new(ROOT_CAP_ID, ROOT_RECORD_GENERATION);
    let parent = root_record(&root);
    let child = delegate(&parent, &root, &request(0x101, &parent, 0b0011_0011)).unwrap();
    let permit = validate_use(&child, &root, child.holder, target(), 0b1).unwrap();

    assert_eq!(permit.cap_id(), child.cap_id);
    assert_eq!(permit.record_generation(), child.record_generation);
    assert_eq!(permit.object_kind(), child.object_kind);
    assert_eq!(permit.rights(), child.rights);
    assert_eq!(permit.depth(), child.depth);
    assert_eq!(permit.parent_cap_id(), child.parent_cap_id);
    assert_eq!(
        permit.parent_record_generation(),
        child.parent_record_generation
    );
    assert_eq!(
        permit.root_revocation_generation(),
        child.root_revocation_generation
    );

    // Positive control: validation twice over the identical record yields the
    // same snapshot and admission still succeeds.
    let again = validate_use(&child, &root, child.holder, target(), 0b1).unwrap();
    assert_eq!(permit, again);
    assert_eq!(admit_use(&permit, &child, &root), Ok(()));
}

#[test]
fn admit_rejects_well_formed_reparent_depth_kind_target_and_holder_changes() {
    let root = RootRevocation::new(ROOT_CAP_ID, ROOT_RECORD_GENERATION);
    let parent = root_record(&root);
    let child = delegate(&parent, &root, &request(0x101, &parent, 0b0011_0011)).unwrap();
    let permit = validate_use(&child, &root, child.holder, target(), 0b1).unwrap();

    let mut reparent = child;
    reparent.parent_cap_id = 0x999;
    let mut reparent_generation = child;
    reparent_generation.parent_record_generation += 1;
    let mut deeper = child;
    deeper.depth = 2;
    let mut rekind = child;
    rekind.object_kind += 1;
    let mut retarget = child;
    retarget.target.generation += 1;
    let mut reholder = child;
    reholder.holder.generation += 1;
    let mut wider = child;
    wider.rights |= 0b1000;
    let mut newer = child;
    newer.record_generation += 1;
    let mut renamed = child;
    renamed.cap_id = 0x999;
    let mut rerooted = child;
    rerooted.root_cap_id = 0x999;
    let mut older_watermark = child;
    older_watermark.root_revocation_generation -= 1;

    let candidates = [
        ("reparent", reparent),
        ("parent record generation", reparent_generation),
        ("depth", deeper),
        ("object kind", rekind),
        ("target", retarget),
        ("holder", reholder),
        ("rights", wider),
        ("record generation", newer),
        ("cap id", renamed),
        ("root cap id", rerooted),
        ("root revocation generation", older_watermark),
    ];
    for (name, candidate) in candidates {
        // Each replacement record is still structurally valid; only the
        // validated snapshot binds these fields, so admission must refuse.
        assert!(
            candidate.is_well_formed(),
            "{name} candidate must still be well formed"
        );
        assert_eq!(
            admit_use(&permit, &candidate, &root),
            Err(FamilyDenial::InvalidRequest),
            "{name} change must be refused after validation"
        );
    }
    assert_eq!(admit_use(&permit, &child, &root), Ok(()));
}

#[test]
fn revocation_generation_overflow_closes_the_root_without_wrapping() {
    let mut root = RootRevocation::new(ROOT_CAP_ID, u64::MAX);
    let parent = root_record(&root);
    let child = delegate(&parent, &root, &request(0x101, &parent, 0b1)).unwrap();
    let permit = validate_use(&child, &root, child.holder, target(), 0b1).unwrap();

    assert_eq!(root.revoke(), Err(FamilyDenial::Exhausted));
    assert!(root.is_closed());
    assert_eq!(root.generation(), u64::MAX);
    assert_eq!(root.revoke(), Err(FamilyDenial::RootClosed));

    // No wrap to zero or any older watermark can revalidate old records.
    assert_eq!(
        validate_use(&child, &root, child.holder, target(), 0b1),
        Err(FamilyDenial::RootClosed)
    );
    assert_eq!(
        admit_use(&permit, &child, &root),
        Err(FamilyDenial::RootClosed)
    );
    assert_eq!(
        delegate(&child, &root, &request(0x102, &child, 0b1)),
        Err(FamilyDenial::RootClosed)
    );
}

#[test]
fn validate_use_checks_holder_object_and_rights() {
    let root = RootRevocation::new(ROOT_CAP_ID, ROOT_RECORD_GENERATION);
    let parent = root_record(&root);
    let child = delegate(&parent, &root, &request(0x101, &parent, 0b0110)).unwrap();

    let wrong_holder = Identity {
        id: child.holder.id,
        generation: child.holder.generation + 1,
    };
    assert_eq!(
        validate_use(&child, &root, wrong_holder, target(), 0b1),
        Err(FamilyDenial::HolderMismatch)
    );

    let wrong_target = Identity {
        generation: target().generation + 1,
        ..target()
    };
    assert_eq!(
        validate_use(&child, &root, child.holder, wrong_target, 0b1),
        Err(FamilyDenial::StaleObject)
    );

    assert_eq!(
        validate_use(&child, &root, child.holder, target(), 0),
        Err(FamilyDenial::RightsNotHeld)
    );
    assert_eq!(
        validate_use(&child, &root, child.holder, target(), 0b1000),
        Err(FamilyDenial::RightsNotHeld)
    );
    assert!(validate_use(&child, &root, child.holder, target(), 0b0010).is_ok());
}

#[test]
fn structurally_invalid_records_fail_closed() {
    let root = RootRevocation::new(ROOT_CAP_ID, ROOT_RECORD_GENERATION);
    let good = root_record(&root);

    let mut bad = good;
    bad.parent_cap_id = 1;
    assert!(!bad.is_well_formed());
    assert_eq!(
        validate_use(&bad, &root, holder(), target(), 0b1),
        Err(FamilyDenial::InvalidRecord)
    );

    let mut bad = good;
    bad.depth = CAP_FAMILY_MAX_DEPTH + 1;
    assert!(!bad.is_well_formed());
    assert_eq!(
        validate_use(&bad, &root, holder(), target(), 0b1),
        Err(FamilyDenial::InvalidRecord)
    );

    let mut bad = good;
    bad.root_cap_id = 0;
    assert!(!bad.is_well_formed());
    assert_eq!(
        validate_use(&bad, &root, holder(), target(), 0b1),
        Err(FamilyDenial::InvalidRecord)
    );

    assert_eq!(
        FamilyDenial::DepthExceeded.as_error(),
        cyxia_kernel_core::security::Error::Invalid
    );
    assert_eq!(
        FamilyDenial::RootClosed.as_error(),
        cyxia_kernel_core::security::Error::Stale
    );
    assert_eq!(
        FamilyDenial::Exhausted.as_error(),
        cyxia_kernel_core::security::Error::Exhausted
    );
}
