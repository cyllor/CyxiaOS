//! Draft F13 capability checks over the actual holder, family and object gates.
//! The owner resolves these protected records at admission, holds the gates
//! through registration of the in-flight reference and completion credit, and
//! supplies binding facts from its registries. CapRecord bytes convey no authority.
use crate::{
    control_plane::Identity,
    security::{
        Error, cap_record_v3::CapRecordV3, startup_catalog_v0199::file_owner::CreationRights,
    },
};
use core::borrow::Borrow;

const LIVE: u16 = 1;
const REVOKING: u16 = 2;
const TASK: u16 = 1;
const FILE: u16 = 2;
const DIRECTORY: u16 = 3;
pub(super) const VM_REGION: u16 = 9;
const OWNED_PAGE_SET: u16 = 10;
const SPAWN_GROUP: u16 = 11;
const TASK_SPAWN: u64 = 1;
const TASK_QUERY_JOIN: u64 = (1 << 1) | (1 << 2);
const CREATE_TRAVERSE: u64 = (1 << 10) | (1 << 14);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FamilyRecord {
    pub family_id: u64,
    pub record: CapRecordV3,
}

impl FamilyRecord {
    /// Close this subtree to new admission under its existing family gate.
    /// The actual holder is resolved by the owner. Accepted work retains its
    /// own in-flight references and is settled by execution evidence.
    pub fn begin_revoke(&mut self, holder: Identity) -> Result<(), Error> {
        let record = self.record;
        record.encode()?;
        if self.family_id == 0 || record.holder.id != holder.id {
            return Err(Error::Unauthorized);
        }
        if record.holder != holder {
            return Err(Error::Stale);
        }
        match record.state {
            REVOKING => Ok(()),
            LIVE => {
                let deny_generation = record
                    .deny_generation
                    .checked_add(1)
                    .ok_or(Error::Exhausted)?;
                // One mutation under the family owner's exclusive borrow.
                self.record = CapRecordV3 {
                    state: REVOKING,
                    deny_generation,
                    ..record
                };
                Ok(())
            }
            _ => Err(Error::Stale),
        }
    }
}

/// Binding for the exact operation and the result of resolving the original
/// holder's selector from the native registry. The caller supplies this from
/// protected state and its decoded operation, never from a CapRecord payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionScope {
    pub holder: Identity,
    pub family_id: u64,
    pub cap_id: u64,
    pub record_generation: u64,
    pub target: Identity,
    pub object_kind: u16,
    pub owner_group: u32,
    pub acl_generation: u64,
    pub rights: u64,
}

/// Facts sampled from the target object's authority under its existing gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectAuthority {
    pub target: Identity,
    pub object_kind: u16,
    pub acl_generation: u64,
    pub rights: u64,
    pub open: bool,
    pub owner: Option<Identity>,
}

/// Lease of the checked family and object borrows for one admission. The owner
/// must keep the holder, family and object gates held until it publishes.
#[derive(Debug)]
pub struct Admission<'a> {
    scope: AdmissionScope,
    leaf: &'a FamilyRecord,
    object: &'a ObjectAuthority,
}

impl Admission<'_> {
    pub fn scope(&self) -> AdmissionScope {
        self.scope
    }

    pub fn holder(&self) -> Identity {
        self.scope.holder
    }

    pub fn target(&self) -> Identity {
        self.object.target
    }

    pub fn owner_group(&self) -> u32 {
        self.scope.owner_group
    }

    pub fn family_id(&self) -> u64 {
        self.leaf.family_id
    }

    pub fn cap_id(&self) -> u64 {
        self.leaf.record.cap_id
    }
}

fn live(row: &FamilyRecord) -> Result<(), Error> {
    if row.family_id == 0 || (row.record.target.id == 0 && row.record.object_kind != SPAWN_GROUP) {
        return Err(Error::Invalid);
    }
    row.record.encode()?;
    if row.record.state != LIVE || row.record.deny_generation == u64::MAX {
        return Err(Error::Stale);
    }
    Ok(())
}

/// Check the resolved chain and live object before any admission mutation.
/// Borrow the authoritative rows while holding the actual gates in F13 order.
/// The chain may consist of references into a sparse protected registry.
pub fn check_admission<'a>(
    chain: &'a [impl Borrow<FamilyRecord>],
    scope: AdmissionScope,
    object: &'a ObjectAuthority,
) -> Result<Admission<'a>, Error> {
    let leaf = checked_chain(chain)?;
    let record = leaf.record;
    if !scope.holder.valid() || scope.record_generation == 0 || scope.acl_generation == 0 {
        return Err(Error::Invalid);
    }
    if leaf.family_id != scope.family_id
        || record.holder.id != scope.holder.id
        || record.cap_id != scope.cap_id
        || record.target.id != scope.target.id
        || object.target.id != scope.target.id
        || record.object_kind != scope.object_kind
        || object.object_kind != scope.object_kind
        || record.owner_group != scope.owner_group
    {
        return Err(Error::Unauthorized);
    }
    if !object.open
        || record.holder != scope.holder
        || record.record_generation != scope.record_generation
        || record.target != scope.target
        || object.target != scope.target
        || object.acl_generation != scope.acl_generation
    {
        return Err(Error::Stale);
    }
    if matches!(scope.object_kind, VM_REGION | OWNED_PAGE_SET) {
        let owner = object.owner.ok_or(Error::Unauthorized)?;
        if owner.id != scope.holder.id {
            return Err(Error::Unauthorized);
        }
        if owner != scope.holder {
            return Err(Error::Stale);
        }
    } else if scope.rights == 0 {
        return Err(Error::Unauthorized);
    }
    if scope.rights & !(record.rights & object.rights) != 0 {
        return Err(Error::Unauthorized);
    }
    Ok(Admission {
        scope,
        leaf,
        object,
    })
}

fn link(parent: &FamilyRecord, child: &FamilyRecord) -> Result<(), Error> {
    let p = parent.record;
    let c = child.record;
    if parent.family_id != child.family_id
        || p.cap_id == c.cap_id
        || c.parent_cap_id != p.cap_id
        || c.parent_generation != p.record_generation
        || p.depth.checked_add(1) != Some(c.depth)
    {
        return Err(Error::Stale);
    }
    if p.object_kind == c.object_kind && p.target == c.target && c.rights & !p.rights != 0 {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

fn live_link(parent: &FamilyRecord, child: &FamilyRecord) -> Result<(), Error> {
    live(parent)?;
    live(child)?;
    link(parent, child)
}

/// Check a complete root-to-leaf snapshot, at most eight edges. A live leaf
/// cannot hide an ancestor whose revocation has begun. The snapshot is not
/// authority to admit later, outside the gate that protects revocation.
pub fn check_ancestry(chain: &[FamilyRecord]) -> Result<(), Error> {
    checked_chain(chain).map(|_| ())
}

fn checked_chain(chain: &[impl Borrow<FamilyRecord>]) -> Result<&FamilyRecord, Error> {
    if chain.len() > 9 {
        return Err(Error::Invalid);
    }
    let leaf = chain.last().ok_or(Error::Invalid)?.borrow();
    for (i, row) in chain.iter().enumerate() {
        let row = row.borrow();
        live(row)?;
        if usize::from(row.record.depth) != i
            || chain[..i]
                .iter()
                .any(|p| p.borrow().record.cap_id == row.record.cap_id)
        {
            return Err(Error::Stale);
        }
        if i != 0 {
            link(chain[i - 1].borrow(), row)?;
        }
    }
    Ok(leaf)
}

/// Same-holder, same-object attenuation. ACL rights must be resolved by the
/// object owner; these checks do not establish that the holder is current.
pub fn check_same_object(parent: FamilyRecord, child: FamilyRecord, acl: u64) -> Result<(), Error> {
    live_link(&parent, &child)?;
    let p = parent.record;
    let c = child.record;
    if p.holder != c.holder
        || p.object_kind != c.object_kind
        || p.target != c.target
        || c.rights & !acl != 0
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

/// File creation has a different object type from the creating directory.
/// Reuse the existing signed creation-policy semantics, not a bitwise
/// intersection with directory rights. The caller still owes the native
/// parent ACL, quota, transaction, and atomic publication checks.
pub fn check_file_creation(
    parent: FamilyRecord,
    child: FamilyRecord,
    policy: CreationRights,
    new_acl: u32,
) -> Result<(), Error> {
    live_link(&parent, &child)?;
    let p = parent.record;
    let c = child.record;
    if p.holder != c.holder
        || p.object_kind != DIRECTORY
        || c.object_kind != FILE
        || p.target.id == c.target.id
        || p.rights & CREATE_TRAVERSE != CREATE_TRAVERSE
    {
        return Err(Error::Unauthorized);
    }
    let wanted = u32::try_from(c.rights).map_err(|_| Error::Unauthorized)?;
    let approved = policy.initial_acl(1, wanted)?;
    if new_acl & !approved != 0 || wanted & !new_acl != 0 {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

/// Check the initial grant for a newly created task. The owner still checks
/// the signed package and live SPAWN_GROUP binding, reserves both resource
/// dimensions, and publishes the task and grant together. The ordinary task
/// grant permits query/join under the task's ACL.
pub fn check_task_creation(
    parent: FamilyRecord,
    child: FamilyRecord,
    new_acl: u64,
) -> Result<(), Error> {
    live_link(&parent, &child)?;
    let p = parent.record;
    let c = child.record;
    if p.holder != c.holder
        || p.object_kind != SPAWN_GROUP
        || c.object_kind != TASK
        || p.rights != TASK_SPAWN
        || c.rights & !(TASK_QUERY_JOIN & new_acl) != 0
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}
