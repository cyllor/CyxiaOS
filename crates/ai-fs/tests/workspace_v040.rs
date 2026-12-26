//! Candidate F05-D1 WorkspaceFork / WorkspaceCommit model checks.
//!
//! These are bounded model tests only. They do not exercise a native F05
//! owner, F12 ledger, F13 decision, file/OFD mapping, journal or persistence;
//! the design remains Proposed / UNBOUND / NOT_RUN.

use cyxia_ai_fs::workspace::*;

const P: PrincipalId = PrincipalId(7);
const OTHER: PrincipalId = PrincipalId(8);
const W1: WorkspaceId = WorkspaceId(1);
const W2: WorkspaceId = WorkspaceId(2);

fn seeded(store: &mut WorkspaceStore) -> RootRef {
    store.create_root(W1, P, 1).unwrap()
}

fn set<'a>(key: u64, value: &'a [u8]) -> DeltaOp<'a> {
    DeltaOp::Set { key, value }
}

fn assert_value(store: &WorkspaceStore, lease: &RootLease, key: u64, expected: &[u8]) {
    let mut out = [0u8; MAX_VALUE_BYTES];
    let length = store
        .read(lease, key, &mut out)
        .expect("read must be allowed")
        .expect("key must be present");
    assert_eq!(&out[..length], expected);
}

fn assert_absent(store: &WorkspaceStore, lease: &RootLease, key: u64) {
    let mut out = [0u8; MAX_VALUE_BYTES];
    assert_eq!(store.read(lease, key, &mut out), Ok(None));
}

#[test]
fn candidate_fork_shares_snapshot_and_parent_child_writes_stay_isolated() {
    let mut store = WorkspaceStore::new();
    let genesis = seeded(&mut store);
    let base = store
        .commit(
            W1,
            P,
            1,
            &genesis,
            100,
            &[set(1, b"base"), set(2, b"shared")],
        )
        .unwrap()
        .root;

    let before_fork = store.counts();
    let fork = store.fork(W1, &base, P, 1, W2, 1).unwrap();
    let after_fork = store.counts();

    assert_eq!(fork.parent, base);
    assert_eq!(fork.root.workspace, W2);
    assert_eq!(fork.root.epoch, 1);
    assert_ne!(fork.root.root_id, base.root_id);
    assert_eq!(fork.copied_entries, 0);
    // Fork adds workspace + root + shared snapshot ref, not a copied volume.
    assert_eq!(after_fork.workspaces, before_fork.workspaces + 1);
    assert_eq!(after_fork.roots, before_fork.roots + 1);
    assert_eq!(after_fork.snapshots, before_fork.snapshots);
    assert_eq!(after_fork.receipts, before_fork.receipts);

    let base_facts = store.root_facts(&base).unwrap();
    let child_facts = store.root_facts(&fork.root).unwrap();
    assert_eq!(base_facts.snapshot_id, child_facts.snapshot_id);
    assert_eq!(child_facts.snapshot_refs, 2);
    assert_eq!(child_facts.parent, Some(base));
    assert_eq!(child_facts.entries, 2);
    assert_eq!(store.workspace_facts(W2).unwrap().current_root, fork.root);

    let child_lease = store.retain(&fork.root, P, 1).unwrap();
    assert_value(&store, &child_lease, 1, b"base");
    assert_value(&store, &child_lease, 2, b"shared");

    // Parent private write becomes a new parent root only.
    let parent_next = store
        .commit(
            W1,
            P,
            1,
            &base,
            101,
            &[set(1, b"parent"), set(3, b"parent-only")],
        )
        .unwrap();
    assert_eq!(parent_next.previous_root, base);
    assert_eq!(parent_next.root.epoch, base.epoch + 1);
    assert_value(&store, &child_lease, 1, b"base");
    assert_value(&store, &child_lease, 2, b"shared");
    assert_absent(&store, &child_lease, 3);
    let parent_lease = store.retain(&parent_next.root, P, 1).unwrap();
    assert_value(&store, &parent_lease, 1, b"parent");
    assert_value(&store, &parent_lease, 2, b"shared");
    assert_value(&store, &parent_lease, 3, b"parent-only");

    // Child private write stays out of the parent and out of the old snapshot.
    let child_next = store
        .commit(
            W2,
            P,
            1,
            &fork.root,
            102,
            &[set(1, b"child"), DeltaOp::Delete { key: 2 }],
        )
        .unwrap();
    assert_eq!(child_next.root.epoch, 2);
    let child_new_lease = store.retain(&child_next.root, P, 1).unwrap();
    assert_value(&store, &child_new_lease, 1, b"child");
    assert_absent(&store, &child_new_lease, 2);
    assert_value(&store, &parent_lease, 1, b"parent");
    assert_value(&store, &parent_lease, 2, b"shared");
    // The old child root still reads its fork-time snapshot.
    assert_value(&store, &child_lease, 1, b"base");
}

#[test]
fn candidate_commit_cas_rejects_old_epoch_with_conflict_and_keeps_old_root() {
    let mut store = WorkspaceStore::new();
    let genesis = seeded(&mut store);
    let r1 = store
        .commit(W1, P, 1, &genesis, 1, &[set(1, b"one")])
        .unwrap()
        .root;
    let r2 = store
        .commit(W1, P, 1, &r1, 2, &[set(2, b"two")])
        .unwrap()
        .root;
    assert_eq!(r2.epoch, r1.epoch + 1);

    let before = store.counts();
    assert_eq!(
        store
            .commit(W1, P, 1, &r1, 3, &[set(3, b"loser")])
            .unwrap_err(),
        WorkspaceError::Conflict
    );
    assert_eq!(
        store.counts(),
        before,
        "a conflict must not store a receipt or a root"
    );
    assert_eq!(store.workspace_facts(W1).unwrap().current_root, r2);

    // The old root is still readable with its old contents.
    let old_lease = store.retain(&r1, P, 1).unwrap();
    assert_value(&store, &old_lease, 1, b"one");
    assert_absent(&store, &old_lease, 2);
    let lease = store.retain(&r2, P, 1).unwrap();
    assert_value(&store, &lease, 1, b"one");
    assert_value(&store, &lease, 2, b"two");

    // A forged epoch or workspace with the right root id also loses CAS.
    let mut forged = r2;
    forged.epoch += 1;
    assert_eq!(
        store
            .commit(W1, P, 1, &forged, 4, &[set(4, b"x")])
            .unwrap_err(),
        WorkspaceError::Conflict
    );
    let mut forged = r2;
    forged.workspace = WorkspaceId(9);
    assert_eq!(
        store
            .commit(W1, P, 1, &forged, 4, &[set(4, b"x")])
            .unwrap_err(),
        WorkspaceError::Conflict
    );

    // A conflict did not burn effect key 3: retry against the current root wins.
    let r3 = store
        .commit(W1, P, 1, &r2, 3, &[set(3, b"winner")])
        .unwrap()
        .root;
    assert_eq!(r3.epoch, r2.epoch + 1);
    assert_eq!(store.workspace_facts(W1).unwrap().current_root, r3);
    // An old epoch still conflicts with a fresh key.
    assert_eq!(
        store
            .commit(W1, P, 1, &r1, 5, &[set(3, b"late")])
            .unwrap_err(),
        WorkspaceError::Conflict
    );
}

#[test]
fn candidate_effect_key_replay_is_idempotent_and_changed_digest_conflicts() {
    let mut store = WorkspaceStore::new();
    let genesis = seeded(&mut store);
    let delta = [set(1, b"one"), set(2, b"two")];
    let first = store.commit(W1, P, 1, &genesis, 77, &delta).unwrap();
    assert!(!first.reused);
    assert_eq!(first.root.epoch, 2);

    let after_first = store.counts();
    let replay = store.commit(W1, P, 1, &genesis, 77, &delta).unwrap();
    assert!(replay.reused);
    assert_eq!(replay.previous_root, first.previous_root);
    assert_eq!(replay.root, first.root);
    assert_eq!(store.counts(), after_first);
    assert_eq!(store.workspace_facts(W1).unwrap().current_root, first.root);

    // Same key, changed delta or expected root: reject, change nothing.
    assert_eq!(
        store
            .commit(W1, P, 1, &genesis, 77, &[set(1, b"other")])
            .unwrap_err(),
        WorkspaceError::IdempotencyConflict
    );
    assert_eq!(
        store.commit(W1, P, 1, &first.root, 77, &delta).unwrap_err(),
        WorkspaceError::IdempotencyConflict
    );
    assert_eq!(store.counts(), after_first);

    // A new key cannot bypass the expected-root CAS.
    assert_eq!(
        store.commit(W1, P, 1, &genesis, 78, &delta).unwrap_err(),
        WorkspaceError::Conflict
    );
    let next = store.commit(W1, P, 1, &first.root, 78, &delta).unwrap();
    assert!(!next.reused);
    assert_eq!(next.root.epoch, first.root.epoch + 1);
    // Replaying the original key still returns its original, immutable root.
    let replay = store.commit(W1, P, 1, &genesis, 77, &delta).unwrap();
    assert!(replay.reused);
    assert_eq!(replay.root, first.root);
    assert_eq!(store.workspace_facts(W1).unwrap().current_root, next.root);
}

#[test]
fn candidate_delete_and_reader_refcounts_guard_retirement() {
    let mut store = WorkspaceStore::new();
    let genesis = seeded(&mut store);
    let r1 = store
        .commit(W1, P, 1, &genesis, 10, &[set(1, b"one"), set(2, b"two")])
        .unwrap()
        .root;
    let old_lease = store.retain(&r1, P, 1).unwrap();
    let r2 = store
        .commit(W1, P, 1, &r1, 11, &[DeltaOp::Delete { key: 1 }])
        .unwrap()
        .root;

    let new_lease = store.retain(&r2, P, 1).unwrap();
    assert_absent(&store, &new_lease, 1);
    assert_value(&store, &new_lease, 2, b"two");
    assert_value(&store, &old_lease, 1, b"one");
    assert_value(&store, &old_lease, 2, b"two");
    assert_eq!(store.root_facts(&r1).unwrap().retained_refs, 1);
    assert_eq!(store.root_facts(&r1).unwrap().entries, 2);
    assert_eq!(store.root_facts(&r2).unwrap().entries, 1);

    assert_eq!(
        store.retire_root(W1, P, 1, &r1).unwrap_err(),
        WorkspaceError::StillReferenced
    );
    assert_eq!(
        store.retire_root(W1, P, 1, &r2).unwrap_err(),
        WorkspaceError::IsCurrent
    );
    assert_eq!(
        store.retire_root(W1, OTHER, 1, &r1).unwrap_err(),
        WorkspaceError::Denied
    );

    store.release(old_lease).unwrap();
    assert_eq!(store.root_facts(&r1).unwrap().retained_refs, 0);
    store.retire_root(W1, P, 1, &r1).unwrap();
    assert_eq!(store.retain(&r1, P, 1).unwrap_err(), WorkspaceError::Stale);
    assert_eq!(store.root_facts(&r1).unwrap_err(), WorkspaceError::Stale);

    // Committing after the delete starts from the surviving snapshot.
    let r3 = store
        .commit(W1, P, 1, &r2, 12, &[set(1, b"again")])
        .unwrap()
        .root;
    let lease = store.retain(&r3, P, 1).unwrap();
    assert_value(&store, &lease, 1, b"again");
    assert_value(&store, &lease, 2, b"two");
    assert_eq!(store.root_facts(&r3).unwrap().snapshot_refs, 1);

    store.release(new_lease).unwrap();
    store.release(lease).unwrap();
}

#[test]
fn candidate_fork_snapshot_survives_parent_root_retirement() {
    let mut store = WorkspaceStore::new();
    let genesis = seeded(&mut store);
    let base = store
        .commit(W1, P, 1, &genesis, 20, &[set(1, b"base")])
        .unwrap()
        .root;
    let child = store.fork(W1, &base, P, 1, W2, 5).unwrap();
    assert_eq!(store.root_facts(&base).unwrap().snapshot_refs, 2);

    let parent_next = store
        .commit(W1, P, 1, &base, 21, &[set(1, b"parent")])
        .unwrap()
        .root;
    assert_eq!(store.root_facts(&base).unwrap().snapshot_refs, 2);
    assert_eq!(store.root_facts(&parent_next).unwrap().snapshot_refs, 1);

    // The parent may retire its own root record; the child's shared snapshot
    // stays live and readable.
    store.retire_root(W1, P, 1, &base).unwrap();
    assert_eq!(
        store.retain(&base, P, 1).unwrap_err(),
        WorkspaceError::Stale
    );
    assert_eq!(store.root_facts(&child.root).unwrap().snapshot_refs, 1);
    let child_lease = store.retain(&child.root, P, 5).unwrap();
    assert_value(&store, &child_lease, 1, b"base");

    let child_next = store
        .commit(W2, P, 5, &child.root, 22, &[set(2, b"child")])
        .unwrap()
        .root;
    store.release(child_lease).unwrap();
    store.retire_root(W2, P, 5, &child.root).unwrap();
    assert_eq!(store.root_facts(&child_next).unwrap().snapshot_refs, 1);

    let lease = store.retain(&child_next, P, 5).unwrap();
    assert_value(&store, &lease, 1, b"base");
    assert_value(&store, &lease, 2, b"child");
    let parent_lease = store.retain(&parent_next, P, 1).unwrap();
    assert_value(&store, &parent_lease, 1, b"parent");
    assert_absent(&store, &parent_lease, 2);
}

#[test]
fn candidate_cross_principal_is_denied_and_generation_mismatch_is_stale() {
    let mut store = WorkspaceStore::new();
    let genesis = seeded(&mut store);
    let base = store
        .commit(W1, P, 1, &genesis, 100, &[set(1, b"secret")])
        .unwrap()
        .root;
    let child = store.fork(W1, &base, P, 1, W2, 5).unwrap();
    let child_lease = store.retain(&child.root, P, 5).unwrap();

    assert_eq!(
        store.retain(&base, OTHER, 1).unwrap_err(),
        WorkspaceError::Denied
    );
    assert_eq!(
        store
            .commit(W1, OTHER, 1, &base, 1, &[set(2, b"x")])
            .unwrap_err(),
        WorkspaceError::Denied
    );
    assert_eq!(
        store
            .fork(W1, &base, OTHER, 1, WorkspaceId(9), 1)
            .unwrap_err(),
        WorkspaceError::Denied
    );
    assert_eq!(
        store.revoke_authorization(W1, OTHER, 2).unwrap_err(),
        WorkspaceError::Denied
    );
    assert_eq!(
        store.retire_root(W1, OTHER, 1, &genesis).unwrap_err(),
        WorkspaceError::Denied
    );

    assert_eq!(
        store.retain(&base, P, 0).unwrap_err(),
        WorkspaceError::Stale
    );
    assert_eq!(
        store
            .commit(W1, P, 0, &base, 1, &[set(2, b"x")])
            .unwrap_err(),
        WorkspaceError::Stale
    );
    assert_eq!(
        store.fork(W1, &base, P, 0, WorkspaceId(9), 1).unwrap_err(),
        WorkspaceError::Stale
    );
    assert_eq!(
        store.retire_root(W1, P, 0, &genesis).unwrap_err(),
        WorkspaceError::Stale
    );

    let old_lease = store.retain(&base, P, 1).unwrap();
    assert_eq!(
        store.revoke_authorization(W1, P, 1).unwrap_err(),
        WorkspaceError::InvalidGeneration
    );
    store.revoke_authorization(W1, P, 2).unwrap();

    let mut buf = [0u8; MAX_VALUE_BYTES];
    assert_eq!(
        store.read(&old_lease, 1, &mut buf),
        Err(WorkspaceError::Stale)
    );
    assert_eq!(
        store.retain(&base, P, 1).unwrap_err(),
        WorkspaceError::Stale
    );
    assert_eq!(
        store
            .commit(W1, P, 1, &base, 1, &[set(2, b"x")])
            .unwrap_err(),
        WorkspaceError::Stale
    );
    store.release(old_lease).unwrap();

    // A fresh authorization generation can retain the old root again.
    let fresh = store.retain(&base, P, 2).unwrap();
    assert_value(&store, &fresh, 1, b"secret");
    let next = store
        .commit(W1, P, 2, &base, 1, &[set(2, b"ok")])
        .unwrap()
        .root;
    assert_eq!(next.epoch, base.epoch + 1);

    // The child's own generation 5 is independent of the parent's revocation.
    assert_value(&store, &child_lease, 1, b"secret");
    let child_next = store
        .commit(W2, P, 5, &child.root, 2, &[set(3, b"child")])
        .unwrap()
        .root;
    assert_eq!(child_next.epoch, child.root.epoch + 1);
    // But the child's own old generation is stale.
    assert_eq!(
        store
            .commit(W2, P, 1, &child.root, 3, &[set(3, b"no")])
            .unwrap_err(),
        WorkspaceError::Stale
    );
    assert_eq!(
        store.retain(&child.root, P, 1).unwrap_err(),
        WorkspaceError::Stale
    );
}

#[test]
fn candidate_fork_requires_a_live_base_root_of_the_authorized_parent() {
    let mut store = WorkspaceStore::new();
    let genesis = seeded(&mut store);
    let base = store
        .commit(W1, P, 1, &genesis, 30, &[set(1, b"base")])
        .unwrap()
        .root;

    let fork = store.fork(W1, &base, P, 1, W2, 1).unwrap();
    assert_eq!(
        store.fork(W1, &base, P, 1, W2, 1).unwrap_err(),
        WorkspaceError::WorkspaceExists
    );
    // Another workspace's root can never be this parent's fork base.
    assert_eq!(
        store
            .fork(W1, &fork.root, P, 1, WorkspaceId(3), 1)
            .unwrap_err(),
        WorkspaceError::Stale
    );
    assert_eq!(
        store.fork(W2, &base, P, 1, WorkspaceId(3), 1).unwrap_err(),
        WorkspaceError::Stale
    );
    let mut forged = base;
    forged.epoch += 1;
    assert_eq!(
        store
            .fork(W1, &forged, P, 1, WorkspaceId(3), 1)
            .unwrap_err(),
        WorkspaceError::Stale
    );

    // Once the parent has advanced, a still-live old root remains a legal
    // generational fork base.
    let parent_next = store
        .commit(W1, P, 1, &base, 31, &[set(1, b"parent")])
        .unwrap()
        .root;
    let old_base_fork = store.fork(W1, &base, P, 1, WorkspaceId(3), 1).unwrap();
    assert_eq!(old_base_fork.parent, base);
    let old_lease = store.retain(&old_base_fork.root, P, 1).unwrap();
    assert_value(&store, &old_lease, 1, b"base");

    // Retiring the old base removes that fork base; a current root still forks.
    store.retire_root(W1, P, 1, &base).unwrap();
    assert_eq!(
        store.fork(W1, &base, P, 1, WorkspaceId(4), 1).unwrap_err(),
        WorkspaceError::Stale
    );
    assert_eq!(
        store
            .fork(W1, &parent_next, P, 1, WorkspaceId(4), 1)
            .unwrap()
            .parent,
        parent_next
    );
}

#[test]
fn candidate_delta_bounds_and_entry_capacity_reject_before_state_change() {
    let mut store = WorkspaceStore::new();
    let genesis = seeded(&mut store);
    let before = store.counts();

    assert_eq!(
        store.commit(W1, P, 1, &genesis, 1, &[]).unwrap_err(),
        WorkspaceError::InvalidDelta
    );
    assert_eq!(
        store
            .commit(W1, P, 1, &genesis, 1, &[set(1, b"a"), set(1, b"b")])
            .unwrap_err(),
        WorkspaceError::InvalidDelta
    );
    let too_many = [DeltaOp::Delete { key: 1 }; MAX_DELTA_OPS + 1];
    assert_eq!(
        store.commit(W1, P, 1, &genesis, 1, &too_many).unwrap_err(),
        WorkspaceError::TooLarge
    );
    let big = [0u8; MAX_VALUE_BYTES + 1];
    assert_eq!(
        store
            .commit(W1, P, 1, &genesis, 1, &[set(1, &big)])
            .unwrap_err(),
        WorkspaceError::TooLarge
    );
    assert_eq!(store.counts(), before);
    assert_eq!(store.workspace_facts(W1).unwrap().current_root, genesis);

    // Fill all snapshot entries with the largest allowed delta/value.
    let value = [9u8; MAX_VALUE_BYTES];
    let ops = [
        set(1, &value),
        set(2, &value),
        set(3, &value),
        set(4, &value),
    ];
    assert_eq!(MAX_DELTA_OPS, 4);
    assert_eq!(MAX_ENTRIES, ops.len());
    let full = store.commit(W1, P, 1, &genesis, 2, &ops).unwrap().root;
    assert_eq!(
        store.root_facts(&full).unwrap().entries as usize,
        MAX_ENTRIES
    );
    let before_full = store.counts();
    assert_eq!(
        store
            .commit(W1, P, 1, &full, 3, &[set(99, b"overflow")])
            .unwrap_err(),
        WorkspaceError::Capacity
    );
    assert_eq!(store.counts(), before_full);
    assert_eq!(store.workspace_facts(W1).unwrap().current_root, full);

    // Overwrite is allowed; delete frees an entry for a later set.
    let overwrite = store
        .commit(W1, P, 1, &full, 4, &[set(1, b"new")])
        .unwrap()
        .root;
    assert_eq!(
        store.root_facts(&overwrite).unwrap().entries as usize,
        MAX_ENTRIES
    );
    let deleted = store
        .commit(W1, P, 1, &overwrite, 5, &[DeltaOp::Delete { key: 2 }])
        .unwrap()
        .root;
    assert_eq!(
        store.root_facts(&deleted).unwrap().entries as usize,
        MAX_ENTRIES - 1
    );
    let restored = store
        .commit(W1, P, 1, &deleted, 6, &[set(2, b"back")])
        .unwrap()
        .root;
    assert_eq!(
        store.root_facts(&restored).unwrap().entries as usize,
        MAX_ENTRIES
    );
}

#[test]
fn candidate_workspace_and_root_tables_enforce_bounds_and_retirement_reclaims() {
    // Workspace table capacity.
    let mut store = WorkspaceStore::new();
    let genesis = store.create_root(W1, P, 1).unwrap();
    for id in 2..=(MAX_WORKSPACES as u64) {
        store.fork(W1, &genesis, P, 1, WorkspaceId(id), 1).unwrap();
    }
    let before = store.counts();
    assert_eq!(before.workspaces, MAX_WORKSPACES);
    assert_eq!(
        store
            .fork(W1, &genesis, P, 1, WorkspaceId(99), 1)
            .unwrap_err(),
        WorkspaceError::Capacity
    );
    assert_eq!(store.counts(), before);

    // Root table capacity via repeated commits.
    let mut store = WorkspaceStore::new();
    let genesis = seeded(&mut store);
    let mut root = genesis;
    for index in 0..(MAX_ROOTS - 1) {
        root = store
            .commit(W1, P, 1, &root, index as u64 + 1, &[set(1, &[index as u8])])
            .unwrap()
            .root;
    }
    assert_eq!(store.counts().roots, MAX_ROOTS);
    assert_eq!(store.counts().receipts, MAX_ROOTS - 1);
    let before = store.counts();
    assert_eq!(
        store
            .commit(W1, P, 1, &root, 100, &[set(1, b"full")])
            .unwrap_err(),
        WorkspaceError::Capacity
    );
    assert_eq!(store.counts(), before);
    assert_eq!(store.workspace_facts(W1).unwrap().current_root, root);

    // Retiring an old root frees root + snapshot slots; commit can proceed.
    store.retire_root(W1, P, 1, &genesis).unwrap();
    assert!(store.counts().roots < MAX_ROOTS);
    let next = store
        .commit(W1, P, 1, &root, 100, &[set(1, b"freed")])
        .unwrap()
        .root;
    assert_eq!(next.epoch, root.epoch + 1);
    assert_eq!(store.counts().roots, MAX_ROOTS);
}

#[test]
fn candidate_reader_retention_bound_is_enforced_and_releasable() {
    let mut store = WorkspaceStore::new();
    let genesis = seeded(&mut store);
    let mut leases = Vec::new();
    for _ in 0..MAX_RETAINED_REFS {
        leases.push(store.retain(&genesis, P, 1).unwrap());
    }
    assert_eq!(
        store.root_facts(&genesis).unwrap().retained_refs,
        MAX_RETAINED_REFS
    );
    assert_eq!(
        store.retain(&genesis, P, 1).unwrap_err(),
        WorkspaceError::Capacity
    );
    let released = leases.pop().unwrap();
    store.release(released).unwrap();
    let again = store.retain(&genesis, P, 1).unwrap();
    for lease in leases {
        store.release(lease).unwrap();
    }
    store.release(again).unwrap();
    assert_eq!(store.root_facts(&genesis).unwrap().retained_refs, 0);
}

#[test]
fn candidate_read_is_bounded_and_leaves_the_buffer_untouched_on_error() {
    let mut store = WorkspaceStore::new();
    let genesis = seeded(&mut store);
    let value = [b'x'; MAX_VALUE_BYTES];
    let root = store
        .commit(W1, P, 1, &genesis, 40, &[set(1, &value)])
        .unwrap()
        .root;
    let lease = store.retain(&root, P, 1).unwrap();

    let mut small = [0xAAu8; 1];
    assert_eq!(
        store.read(&lease, 1, &mut small),
        Err(WorkspaceError::BufferTooSmall)
    );
    assert_eq!(small, [0xAA]);

    let mut full = [0u8; MAX_VALUE_BYTES];
    assert_eq!(store.read(&lease, 1, &mut full), Ok(Some(MAX_VALUE_BYTES)));
    assert_eq!(full, value);
    assert_eq!(store.read(&lease, 2, &mut full), Ok(None));
}
