//! Candidate F05-D1 WorkspaceFork / WorkspaceCommit version-root model.
//!
//! This is a pure, no-heap, fixed-capacity state machine for the root
//! versioning part of F05-D1. It models:
//!
//! * `fork`: a new workspace gets a fresh root and root id, sharing the live
//!   base root's immutable snapshot by reference. No entry bytes are copied
//!   for the branch;
//! * private writes: a `commit` delta becomes visible only in the new root of
//!   the committing workspace, so parent/child and sibling branches stay
//!   isolated and old roots keep their old contents;
//! * `commit` compare-and-swap on `expected_root` (workspace, root id and
//!   epoch). An old epoch returns [`WorkspaceError::Conflict`] and changes
//!   nothing; a success advances the epoch by exactly one;
//! * effect-key idempotence: the same key and request digest replay the
//!   previous outcome, while the same key with a different digest is
//!   rejected (`IdempotencyConflict`);
//! * reader retention (`retain`/`release`) and snapshot reference counts: a
//!   non-current root can be retired only after its readers are gone, and
//!   shared snapshot data stays live while a fork still uses it;
//! * deletion (`DeltaOp::Delete`) plus bounded entries, values, roots,
//!   workspaces and receipts, with checked id/epoch arithmetic;
//! * a workspace-local authorization generation and an opaque principal:
//!   cross-principal use is [`WorkspaceError::Denied`], mismatched or revoked
//!   generations are [`WorkspaceError::Stale`].
//!
//! It is **not** wired to the default F05 owner and adds no syscall, file,
//! OFD, mapping, page cache, F12 ledger, F13 decision, journal, durability or
//! recovery path. `WorkspaceId`, `PrincipalId` and the authorization
//! generation are opaque values supplied by the caller; F13 owns who may
//! create, revoke or delegate them. Ancestor/descendant capability revocation
//! propagation is not modelled here: each workspace has its own local stamp.
//! The snapshot is a small fixed map standing in for shared file-tree data; a
//! real implementation would share file/block references lazily and build
//! per-directory/OFD state separately. The bound constants are model sizes,
//! not frozen P-F05-01 profile values and not measured storage limits.
//!
//! Design status remains Proposed / UNBOUND / NOT_RUN. These model checks are
//! not a formal gate result, native evidence or persistence proof.

/// Maximum simultaneous workspaces in this bounded model.
pub const MAX_WORKSPACES: usize = 4;
/// Maximum live root records, including retained old roots.
pub const MAX_ROOTS: usize = 8;
/// Maximum live immutable snapshots. Roots that fork share one snapshot.
pub const MAX_SNAPSHOTS: usize = 8;
/// Maximum entries in one snapshot.
pub const MAX_ENTRIES: usize = 4;
/// Maximum value bytes in one entry.
pub const MAX_VALUE_BYTES: usize = 16;
/// Maximum operations in one prepared commit delta.
pub const MAX_DELTA_OPS: usize = 4;
/// Maximum retained effect keys (commit receipts).
pub const MAX_RECEIPTS: usize = 8;
/// Maximum live reader handles retaining one root.
pub const MAX_RETAINED_REFS: u16 = 4;

/// Opaque logical workspace identity (child identity at fork).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkspaceId(pub u64);

/// Opaque subject identity supplied by the F02/F13 owners.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrincipalId(pub u64);

/// Reference to one immutable root version.
///
/// `epoch` is the per-workspace root version. It starts at 1 for a new
/// workspace and advances by exactly one per successful commit. A root id is
/// allocated once and never reused, so a reference whose root was retired is
/// rejected as stale. A whole `RootRef` is the `expected_root` input to
/// [`WorkspaceStore::commit`]; a mismatch is a CAS [`WorkspaceError::Conflict`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootRef {
    pub workspace: WorkspaceId,
    pub root_id: u64,
    pub epoch: u64,
}

/// One prepared private write. Values are model bytes, not a file format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeltaOp<'a> {
    Set { key: u64, value: &'a [u8] },
    Delete { key: u64 },
}

impl DeltaOp<'_> {
    pub fn key(&self) -> u64 {
        match self {
            DeltaOp::Set { key, .. } | DeltaOp::Delete { key } => *key,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspaceError {
    /// No workspace with this id exists in the model.
    UnknownWorkspace,
    /// The fork child id is already a live workspace.
    WorkspaceExists,
    /// Caller principal is not the workspace's principal.
    Denied,
    /// Authorization generation mismatch, or a missing/retired root reference.
    Stale,
    /// `expected_root` is not the workspace's current root (CAS loss).
    Conflict,
    /// No free slot, snapshot entry or reference slot.
    Capacity,
    /// A delta has too many operations or a value over the model bound.
    TooLarge,
    /// Empty delta, duplicate keys or another malformed prepared delta.
    InvalidDelta,
    /// The effect key was already used for a different request digest.
    IdempotencyConflict,
    /// A new authorization generation must be strictly greater.
    InvalidGeneration,
    /// The root still owns reader references.
    StillReferenced,
    /// The workspace's current root cannot be retired.
    IsCurrent,
    /// The output buffer is smaller than the stored value.
    BufferTooSmall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForkOutcome {
    pub workspace: WorkspaceId,
    pub root: RootRef,
    pub parent: RootRef,
    /// Always 0 in this model: fork shares the parent's immutable snapshot.
    pub copied_entries: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitOutcome {
    pub previous_root: RootRef,
    pub root: RootRef,
    /// True only when an identical effect-key request replayed a prior result.
    pub reused: bool,
}

/// Read-only observation facts for tests and diagnostics. Contains no values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootFacts {
    pub root: RootRef,
    /// Lineage metadata only; the parent root record may already be retired.
    pub parent: Option<RootRef>,
    pub retained_refs: u16,
    /// Number of live root records that point at the same snapshot.
    pub snapshot_refs: u16,
    pub entries: u16,
    /// Opaque model-local snapshot token; equal tokens mean shared data.
    pub snapshot_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkspaceFacts {
    pub workspace: WorkspaceId,
    pub principal: PrincipalId,
    pub auth_generation: u64,
    pub current_root: RootRef,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreCounts {
    pub workspaces: usize,
    pub roots: usize,
    pub snapshots: usize,
    pub receipts: usize,
}

/// Reader handle retaining one root. Not `Copy`/`Clone`: ending retention
/// requires [`WorkspaceStore::release`].
#[derive(Debug, PartialEq, Eq)]
pub struct RootLease {
    root: RootRef,
    auth_generation: u64,
}

impl RootLease {
    pub fn root(&self) -> RootRef {
        self.root
    }

    pub fn auth_generation(&self) -> u64 {
        self.auth_generation
    }
}

#[derive(Clone, Copy)]
struct Entry {
    key: u64,
    value_len: u16,
    value: [u8; MAX_VALUE_BYTES],
}

/// Immutable shared snapshot. `refs` counts live root records that point at
/// it; a root retired while a fork still shares the snapshot only decrements
/// this count.
#[derive(Clone, Copy)]
struct Snapshot {
    snapshot_id: u64,
    entries: [Option<Entry>; MAX_ENTRIES],
    count: usize,
    refs: u16,
}

#[derive(Clone, Copy)]
struct RootRecord {
    root: RootRef,
    parent: Option<RootRef>,
    snapshot_id: u64,
    retained_refs: u16,
}

#[derive(Clone, Copy)]
struct Workspace {
    id: WorkspaceId,
    principal: PrincipalId,
    auth_generation: u64,
    current: RootRef,
}

#[derive(Clone, Copy)]
struct CommitReceipt {
    workspace: WorkspaceId,
    effect_key: u64,
    request_digest: u64,
    previous_root: RootRef,
    root: RootRef,
}

/// Bounded workspace version-root store. Every operation validates before its
/// single state transition; rejected calls leave all tables unchanged.
pub struct WorkspaceStore {
    workspaces: [Option<Workspace>; MAX_WORKSPACES],
    roots: [Option<RootRecord>; MAX_ROOTS],
    snapshots: [Option<Snapshot>; MAX_SNAPSHOTS],
    receipts: [Option<CommitReceipt>; MAX_RECEIPTS],
    next_root_id: u64,
    next_snapshot_id: u64,
}

impl Default for WorkspaceStore {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkspaceStore {
    pub fn new() -> Self {
        Self {
            workspaces: [None; MAX_WORKSPACES],
            roots: [None; MAX_ROOTS],
            snapshots: [None; MAX_SNAPSHOTS],
            receipts: [None; MAX_RECEIPTS],
            next_root_id: 1,
            next_snapshot_id: 1,
        }
    }

    fn workspace_index(&self, id: WorkspaceId) -> Option<usize> {
        self.workspaces
            .iter()
            .position(|slot| slot.is_some_and(|workspace| workspace.id == id))
    }

    fn root_index(&self, root_id: u64) -> Option<usize> {
        self.roots
            .iter()
            .position(|slot| slot.is_some_and(|record| record.root.root_id == root_id))
    }

    fn snapshot_index(&self, snapshot_id: u64) -> Option<usize> {
        self.snapshots
            .iter()
            .position(|slot| slot.is_some_and(|snapshot| snapshot.snapshot_id == snapshot_id))
    }

    fn receipt_index(&self, workspace: WorkspaceId, effect_key: u64) -> Option<usize> {
        self.receipts.iter().position(|slot| {
            slot.is_some_and(|receipt| {
                receipt.workspace == workspace && receipt.effect_key == effect_key
            })
        })
    }

    /// Bootstrap helper for a fresh workspace and its empty epoch-1 root.
    ///
    /// This is not a public F05 interface: a real initial root would come
    /// from the F05 publication gate and an approved base image. It exists so
    /// forks and commits can be exercised without inventing that gate.
    pub fn create_root(
        &mut self,
        workspace: WorkspaceId,
        principal: PrincipalId,
        auth_generation: u64,
    ) -> Result<RootRef, WorkspaceError> {
        if self.workspace_index(workspace).is_some() {
            return Err(WorkspaceError::WorkspaceExists);
        }
        let workspace_slot = self
            .workspaces
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(WorkspaceError::Capacity)?;
        let root_slot = self
            .roots
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(WorkspaceError::Capacity)?;
        let snapshot_slot = self
            .snapshots
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(WorkspaceError::Capacity)?;
        let root_id = self.next_root_id;
        let next_root_id = root_id.checked_add(1).ok_or(WorkspaceError::Capacity)?;
        let snapshot_id = self.next_snapshot_id;
        let next_snapshot_id = snapshot_id.checked_add(1).ok_or(WorkspaceError::Capacity)?;

        let root = RootRef {
            workspace,
            root_id,
            epoch: 1,
        };
        self.snapshots[snapshot_slot] = Some(Snapshot {
            snapshot_id,
            entries: [None; MAX_ENTRIES],
            count: 0,
            refs: 1,
        });
        self.roots[root_slot] = Some(RootRecord {
            root,
            parent: None,
            snapshot_id,
            retained_refs: 0,
        });
        self.workspaces[workspace_slot] = Some(Workspace {
            id: workspace,
            principal,
            auth_generation,
            current: root,
        });
        self.next_root_id = next_root_id;
        self.next_snapshot_id = next_snapshot_id;
        Ok(root)
    }

    /// F05.WorkspaceFork: fork a new private workspace from a live root of
    /// `parent` and return the new epoch-1 root.
    ///
    /// The base root may be the parent's current root or any live retained
    /// old root; it must belong to `parent`. The child gets its own workspace
    /// id, its own authorization generation and a root that shares the base
    /// snapshot. The fork copies no entries: `copied_entries` is always 0 and
    /// the snapshot reference count increases by one.
    pub fn fork(
        &mut self,
        parent: WorkspaceId,
        base: &RootRef,
        principal: PrincipalId,
        auth_generation: u64,
        child: WorkspaceId,
        child_auth_generation: u64,
    ) -> Result<ForkOutcome, WorkspaceError> {
        let parent_slot = self
            .workspace_index(parent)
            .ok_or(WorkspaceError::UnknownWorkspace)?;
        let parent_workspace =
            self.workspaces[parent_slot].ok_or(WorkspaceError::UnknownWorkspace)?;
        if parent_workspace.principal != principal {
            return Err(WorkspaceError::Denied);
        }
        if parent_workspace.auth_generation != auth_generation {
            return Err(WorkspaceError::Stale);
        }

        let base_slot = self.root_index(base.root_id).ok_or(WorkspaceError::Stale)?;
        let base_record = self.roots[base_slot].ok_or(WorkspaceError::Stale)?;
        if base_record.root != *base || base_record.root.workspace != parent {
            return Err(WorkspaceError::Stale);
        }
        if self.workspace_index(child).is_some() {
            return Err(WorkspaceError::WorkspaceExists);
        }

        let snapshot_slot = self
            .snapshot_index(base_record.snapshot_id)
            .ok_or(WorkspaceError::Stale)?;
        let snapshot = self.snapshots[snapshot_slot].ok_or(WorkspaceError::Stale)?;
        let snapshot_refs = snapshot
            .refs
            .checked_add(1)
            .ok_or(WorkspaceError::Capacity)?;
        let workspace_slot = self
            .workspaces
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(WorkspaceError::Capacity)?;
        let root_slot = self
            .roots
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(WorkspaceError::Capacity)?;
        let root_id = self.next_root_id;
        let next_root_id = root_id.checked_add(1).ok_or(WorkspaceError::Capacity)?;

        let root = RootRef {
            workspace: child,
            root_id,
            epoch: 1,
        };
        self.snapshots[snapshot_slot] = Some(Snapshot {
            refs: snapshot_refs,
            ..snapshot
        });
        self.roots[root_slot] = Some(RootRecord {
            root,
            parent: Some(*base),
            snapshot_id: snapshot.snapshot_id,
            retained_refs: 0,
        });
        self.workspaces[workspace_slot] = Some(Workspace {
            id: child,
            principal: parent_workspace.principal,
            auth_generation: child_auth_generation,
            current: root,
        });
        self.next_root_id = next_root_id;
        Ok(ForkOutcome {
            workspace: child,
            root,
            parent: *base,
            copied_entries: 0,
        })
    }

    /// F05.WorkspaceCommit: apply one prepared delta against `expected_root`.
    ///
    /// Validation order: workspace existence, principal (`Denied`),
    /// authorization generation (`Stale`), delta shape, effect-key
    /// idempotence, then the expected-root CAS (`Conflict`). On success a new
    /// snapshot is built from the current root's snapshot plus the delta and
    /// a new root records `epoch + 1`; the old root stays in the table and
    /// remains readable until retired. The previous root is `previous_root`.
    ///
    /// `effect_key` is scoped to `workspace`. A replay with the same key and
    /// the same digest of `(workspace, expected_root, delta)` returns the
    /// previous outcome with `reused = true` without allocating anything;
    /// the same key with a different digest returns `IdempotencyConflict`.
    /// A failed CAS or capacity check stores no receipt.
    pub fn commit(
        &mut self,
        workspace: WorkspaceId,
        principal: PrincipalId,
        auth_generation: u64,
        expected_root: &RootRef,
        effect_key: u64,
        delta: &[DeltaOp<'_>],
    ) -> Result<CommitOutcome, WorkspaceError> {
        let workspace_slot = self
            .workspace_index(workspace)
            .ok_or(WorkspaceError::UnknownWorkspace)?;
        let state = self.workspaces[workspace_slot].ok_or(WorkspaceError::UnknownWorkspace)?;
        if state.principal != principal {
            return Err(WorkspaceError::Denied);
        }
        if state.auth_generation != auth_generation {
            return Err(WorkspaceError::Stale);
        }
        validate_delta(delta)?;

        let request_digest = request_digest(workspace, expected_root, delta);
        if let Some(receipt_slot) = self.receipt_index(workspace, effect_key) {
            let receipt = self.receipts[receipt_slot].ok_or(WorkspaceError::Stale)?;
            if receipt.request_digest == request_digest {
                return Ok(CommitOutcome {
                    previous_root: receipt.previous_root,
                    root: receipt.root,
                    reused: true,
                });
            }
            return Err(WorkspaceError::IdempotencyConflict);
        }

        if state.current != *expected_root {
            return Err(WorkspaceError::Conflict);
        }
        let root_slot = self
            .roots
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(WorkspaceError::Capacity)?;
        let snapshot_slot = self
            .snapshots
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(WorkspaceError::Capacity)?;
        let receipt_slot = self
            .receipts
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(WorkspaceError::Capacity)?;
        let new_epoch = state
            .current
            .epoch
            .checked_add(1)
            .ok_or(WorkspaceError::Capacity)?;
        let root_id = self.next_root_id;
        let next_root_id = root_id.checked_add(1).ok_or(WorkspaceError::Capacity)?;
        let snapshot_id = self.next_snapshot_id;
        let next_snapshot_id = snapshot_id.checked_add(1).ok_or(WorkspaceError::Capacity)?;

        let current_record_slot = self
            .root_index(state.current.root_id)
            .ok_or(WorkspaceError::Stale)?;
        let current_record = self.roots[current_record_slot].ok_or(WorkspaceError::Stale)?;
        if current_record.root != state.current {
            return Err(WorkspaceError::Stale);
        }
        let current_snapshot_slot = self
            .snapshot_index(current_record.snapshot_id)
            .ok_or(WorkspaceError::Stale)?;
        let mut next_snapshot =
            self.snapshots[current_snapshot_slot].ok_or(WorkspaceError::Stale)?;
        next_snapshot.snapshot_id = snapshot_id;
        next_snapshot.refs = 1;
        apply_delta(&mut next_snapshot, delta)?;

        let new_root = RootRef {
            workspace,
            root_id,
            epoch: new_epoch,
        };
        self.snapshots[snapshot_slot] = Some(next_snapshot);
        self.roots[root_slot] = Some(RootRecord {
            root: new_root,
            parent: Some(state.current),
            snapshot_id,
            retained_refs: 0,
        });
        self.workspaces[workspace_slot]
            .as_mut()
            .expect("workspace_slot was just read")
            .current = new_root;
        self.receipts[receipt_slot] = Some(CommitReceipt {
            workspace,
            effect_key,
            request_digest,
            previous_root: state.current,
            root: new_root,
        });
        self.next_root_id = next_root_id;
        self.next_snapshot_id = next_snapshot_id;
        Ok(CommitOutcome {
            previous_root: state.current,
            root: new_root,
            reused: false,
        })
    }

    /// Retain one live root version and return the only reader handle.
    ///
    /// Rechecks the workspace principal and authorization generation. Old or
    /// retained roots are allowed while their record is live; a retired or
    /// unknown reference is `Stale`. The root's `retained_refs` must have a
    /// free slot (bounded by [`MAX_RETAINED_REFS`]).
    pub fn retain(
        &mut self,
        root: &RootRef,
        principal: PrincipalId,
        auth_generation: u64,
    ) -> Result<RootLease, WorkspaceError> {
        let root_slot = self.root_index(root.root_id).ok_or(WorkspaceError::Stale)?;
        let record = self.roots[root_slot].ok_or(WorkspaceError::Stale)?;
        if record.root != *root {
            return Err(WorkspaceError::Stale);
        }
        let workspace_slot = self
            .workspace_index(root.workspace)
            .ok_or(WorkspaceError::Stale)?;
        let state = self.workspaces[workspace_slot].ok_or(WorkspaceError::Stale)?;
        if state.principal != principal {
            return Err(WorkspaceError::Denied);
        }
        if state.auth_generation != auth_generation {
            return Err(WorkspaceError::Stale);
        }
        if record.retained_refs >= MAX_RETAINED_REFS {
            return Err(WorkspaceError::Capacity);
        }
        let retained_refs = record
            .retained_refs
            .checked_add(1)
            .ok_or(WorkspaceError::Capacity)?;
        self.roots[root_slot]
            .as_mut()
            .expect("root_slot was just read")
            .retained_refs = retained_refs;
        Ok(RootLease {
            root: *root,
            auth_generation,
        })
    }

    /// End one reader retention. Release works even after the workspace's
    /// authorization generation changed, because it only drops a reference
    /// and asserts nothing about permission.
    pub fn release(&mut self, lease: RootLease) -> Result<(), WorkspaceError> {
        let root_slot = self
            .root_index(lease.root.root_id)
            .ok_or(WorkspaceError::Stale)?;
        let record = self.roots[root_slot]
            .as_mut()
            .ok_or(WorkspaceError::Stale)?;
        if record.root != lease.root || record.retained_refs == 0 {
            return Err(WorkspaceError::Stale);
        }
        record.retained_refs -= 1;
        Ok(())
    }

    /// Read one key from the snapshot of a retained root.
    ///
    /// The current workspace authorization generation must still match the
    /// generation recorded in the lease, otherwise the read is `Stale` and
    /// writes nothing. Returns `Ok(None)` for an absent or deleted key. A
    /// short caller buffer is `BufferTooSmall` and leaves the buffer intact.
    pub fn read(
        &self,
        lease: &RootLease,
        key: u64,
        out: &mut [u8],
    ) -> Result<Option<usize>, WorkspaceError> {
        let root_slot = self
            .root_index(lease.root.root_id)
            .ok_or(WorkspaceError::Stale)?;
        let record = self.roots[root_slot].ok_or(WorkspaceError::Stale)?;
        if record.root != lease.root || record.retained_refs == 0 {
            return Err(WorkspaceError::Stale);
        }
        let workspace_slot = self
            .workspace_index(lease.root.workspace)
            .ok_or(WorkspaceError::Stale)?;
        let state = self.workspaces[workspace_slot].ok_or(WorkspaceError::Stale)?;
        if state.auth_generation != lease.auth_generation {
            return Err(WorkspaceError::Stale);
        }
        let snapshot_slot = self
            .snapshot_index(record.snapshot_id)
            .ok_or(WorkspaceError::Stale)?;
        let snapshot = self.snapshots[snapshot_slot].ok_or(WorkspaceError::Stale)?;
        let Some(entry) = snapshot
            .entries
            .iter()
            .flatten()
            .find(|entry| entry.key == key)
        else {
            return Ok(None);
        };
        let length = entry.value_len as usize;
        if out.len() < length {
            return Err(WorkspaceError::BufferTooSmall);
        }
        out[..length].copy_from_slice(&entry.value[..length]);
        Ok(Some(length))
    }

    /// Retire one non-current root after its readers are gone.
    ///
    /// The root record is removed and one snapshot reference is released; the
    /// snapshot slot is freed only when no other live root shares it. A used
    /// root (reader refs remain) is `StillReferenced`; the current root is
    /// `IsCurrent`. Retired references are `Stale` for later retain/fork.
    pub fn retire_root(
        &mut self,
        workspace: WorkspaceId,
        principal: PrincipalId,
        auth_generation: u64,
        root: &RootRef,
    ) -> Result<(), WorkspaceError> {
        let workspace_slot = self
            .workspace_index(workspace)
            .ok_or(WorkspaceError::UnknownWorkspace)?;
        let state = self.workspaces[workspace_slot].ok_or(WorkspaceError::UnknownWorkspace)?;
        if state.principal != principal {
            return Err(WorkspaceError::Denied);
        }
        if state.auth_generation != auth_generation {
            return Err(WorkspaceError::Stale);
        }
        let root_slot = self.root_index(root.root_id).ok_or(WorkspaceError::Stale)?;
        let record = self.roots[root_slot].ok_or(WorkspaceError::Stale)?;
        if record.root != *root || record.root.workspace != workspace {
            return Err(WorkspaceError::Stale);
        }
        if state.current == *root {
            return Err(WorkspaceError::IsCurrent);
        }
        if record.retained_refs != 0 {
            return Err(WorkspaceError::StillReferenced);
        }
        let snapshot_slot = self
            .snapshot_index(record.snapshot_id)
            .ok_or(WorkspaceError::Stale)?;
        let snapshot = self.snapshots[snapshot_slot].ok_or(WorkspaceError::Stale)?;
        if snapshot.refs == 0 {
            return Err(WorkspaceError::Stale);
        }

        self.roots[root_slot] = None;
        if snapshot.refs == 1 {
            self.snapshots[snapshot_slot] = None;
        } else {
            self.snapshots[snapshot_slot] = Some(Snapshot {
                refs: snapshot.refs - 1,
                ..snapshot
            });
        }
        Ok(())
    }

    /// Advance the workspace-local authorization generation after revocation.
    ///
    /// F13 owns whether revocation is allowed; this model only records the
    /// comparison. Old reader leases become `Stale` on read, and old
    /// generation retain/fork/commit calls fail `Stale`; a new generation can
    /// retain and read the same old roots again. The generation must move
    /// strictly forward (`InvalidGeneration` otherwise). Revoking a parent
    /// workspace does not silently rewrite a forked child's independent
    /// generation in this model.
    pub fn revoke_authorization(
        &mut self,
        workspace: WorkspaceId,
        principal: PrincipalId,
        next_auth_generation: u64,
    ) -> Result<(), WorkspaceError> {
        let workspace_slot = self
            .workspace_index(workspace)
            .ok_or(WorkspaceError::UnknownWorkspace)?;
        let state = self.workspaces[workspace_slot].ok_or(WorkspaceError::UnknownWorkspace)?;
        if state.principal != principal {
            return Err(WorkspaceError::Denied);
        }
        if next_auth_generation <= state.auth_generation {
            return Err(WorkspaceError::InvalidGeneration);
        }
        self.workspaces[workspace_slot]
            .as_mut()
            .expect("workspace_slot was just read")
            .auth_generation = next_auth_generation;
        Ok(())
    }

    pub fn workspace_facts(
        &self,
        workspace: WorkspaceId,
    ) -> Result<WorkspaceFacts, WorkspaceError> {
        let workspace_slot = self
            .workspace_index(workspace)
            .ok_or(WorkspaceError::UnknownWorkspace)?;
        let state = self.workspaces[workspace_slot].ok_or(WorkspaceError::UnknownWorkspace)?;
        Ok(WorkspaceFacts {
            workspace: state.id,
            principal: state.principal,
            auth_generation: state.auth_generation,
            current_root: state.current,
        })
    }

    pub fn root_facts(&self, root: &RootRef) -> Result<RootFacts, WorkspaceError> {
        let root_slot = self.root_index(root.root_id).ok_or(WorkspaceError::Stale)?;
        let record = self.roots[root_slot].ok_or(WorkspaceError::Stale)?;
        if record.root != *root {
            return Err(WorkspaceError::Stale);
        }
        let snapshot_slot = self
            .snapshot_index(record.snapshot_id)
            .ok_or(WorkspaceError::Stale)?;
        let snapshot = self.snapshots[snapshot_slot].ok_or(WorkspaceError::Stale)?;
        Ok(RootFacts {
            root: record.root,
            parent: record.parent,
            retained_refs: record.retained_refs,
            snapshot_refs: snapshot.refs,
            entries: snapshot.count as u16,
            snapshot_id: snapshot.snapshot_id,
        })
    }

    /// Occupied table slots, for asserting fail-closed capacity behavior.
    pub fn counts(&self) -> StoreCounts {
        StoreCounts {
            workspaces: self.workspaces.iter().flatten().count(),
            roots: self.roots.iter().flatten().count(),
            snapshots: self.snapshots.iter().flatten().count(),
            receipts: self.receipts.iter().flatten().count(),
        }
    }
}

fn validate_delta(delta: &[DeltaOp<'_>]) -> Result<(), WorkspaceError> {
    if delta.is_empty() {
        return Err(WorkspaceError::InvalidDelta);
    }
    if delta.len() > MAX_DELTA_OPS {
        return Err(WorkspaceError::TooLarge);
    }
    for (index, operation) in delta.iter().enumerate() {
        if let DeltaOp::Set { value, .. } = operation
            && value.len() > MAX_VALUE_BYTES
        {
            return Err(WorkspaceError::TooLarge);
        }
        if delta[..index]
            .iter()
            .any(|previous| previous.key() == operation.key())
        {
            return Err(WorkspaceError::InvalidDelta);
        }
    }
    Ok(())
}

fn apply_delta(snapshot: &mut Snapshot, delta: &[DeltaOp<'_>]) -> Result<(), WorkspaceError> {
    for operation in delta {
        match operation {
            DeltaOp::Set { key, value } => {
                if value.len() > MAX_VALUE_BYTES {
                    return Err(WorkspaceError::TooLarge);
                }
                if let Some(index) = snapshot
                    .entries
                    .iter()
                    .position(|entry| entry.is_some_and(|entry| entry.key == *key))
                {
                    let entry = snapshot.entries[index]
                        .as_mut()
                        .expect("the position matched an occupied entry");
                    entry.value = [0u8; MAX_VALUE_BYTES];
                    entry.value[..value.len()].copy_from_slice(value);
                    entry.value_len = value.len() as u16;
                } else {
                    let index = snapshot
                        .entries
                        .iter()
                        .position(|entry| entry.is_none())
                        .ok_or(WorkspaceError::Capacity)?;
                    let mut stored = [0u8; MAX_VALUE_BYTES];
                    stored[..value.len()].copy_from_slice(value);
                    snapshot.entries[index] = Some(Entry {
                        key: *key,
                        value_len: value.len() as u16,
                        value: stored,
                    });
                    snapshot.count += 1;
                }
            }
            DeltaOp::Delete { key } => {
                if let Some(index) = snapshot
                    .entries
                    .iter()
                    .position(|entry| entry.is_some_and(|entry| entry.key == *key))
                {
                    snapshot.entries[index] = None;
                    snapshot.count -= 1;
                }
            }
        }
    }
    Ok(())
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Deterministic model request digest. Not cryptographic and not an
/// authorization token; it only distinguishes retry requests for one key.
fn request_digest(workspace: WorkspaceId, expected_root: &RootRef, delta: &[DeltaOp<'_>]) -> u64 {
    let mut hash = FNV_OFFSET;
    hash = mix_u64(hash, 0x5753_524f_4f54_3031);
    hash = mix_u64(hash, workspace.0);
    hash = mix_u64(hash, expected_root.workspace.0);
    hash = mix_u64(hash, expected_root.root_id);
    hash = mix_u64(hash, expected_root.epoch);
    hash = mix_u64(hash, delta.len() as u64);
    for operation in delta {
        match operation {
            DeltaOp::Set { key, value } => {
                hash = mix_byte(hash, 1);
                hash = mix_u64(hash, *key);
                hash = mix_u64(hash, value.len() as u64);
                hash = mix_bytes(hash, value);
            }
            DeltaOp::Delete { key } => {
                hash = mix_byte(hash, 2);
                hash = mix_u64(hash, *key);
            }
        }
    }
    hash
}

fn mix_byte(mut hash: u64, byte: u8) -> u64 {
    hash ^= u64::from(byte);
    hash.wrapping_mul(FNV_PRIME)
}

fn mix_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash = mix_byte(hash, *byte);
    }
    hash
}

fn mix_u64(hash: u64, value: u64) -> u64 {
    mix_bytes(hash, &value.to_le_bytes())
}
