//! Draft F13 relationship checks over owner-supplied capability records.
//! Not an authorization result, registry, lock, grant issuer, or ABI. Native
//! admission must re-resolve these records under the actual family/object gates
//! and atomically register the in-flight reference and completion credit.
use crate::security::{
    Error, cap_record_v3::CapRecordV3, startup_catalog_v0199::file_owner::CreationRights,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FamilyRecord {
    pub family_id: u64,
    pub record: CapRecordV3,
}

fn live(row: FamilyRecord) -> Result<(), Error> {
    if row.family_id == 0 {
        return Err(Error::Invalid);
    }
    row.record.encode()?;
    if row.record.state != 1 {
        return Err(Error::Stale);
    }
    Ok(())
}

fn link(parent: FamilyRecord, child: FamilyRecord) -> Result<(), Error> {
    live(parent)?;
    live(child)?;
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
    Ok(())
}

/// Check a complete root-to-leaf snapshot, at most eight edges. A live leaf
/// cannot hide an ancestor whose revocation has begun. The snapshot is not
/// authority to admit later, outside the gate that protects revocation.
pub fn check_ancestry(chain: &[FamilyRecord]) -> Result<(), Error> {
    if chain.is_empty() || chain.len() > 9 {
        return Err(Error::Invalid);
    }
    for (i, &row) in chain.iter().enumerate() {
        live(row)?;
        if usize::from(row.record.depth) != i
            || chain[..i]
                .iter()
                .any(|p| p.record.cap_id == row.record.cap_id)
        {
            return Err(Error::Stale);
        }
        if i != 0 {
            link(chain[i - 1], row)?;
        }
    }
    Ok(())
}

/// Same-holder, same-object attenuation. ACL rights must be resolved by the
/// object owner; these checks do not establish that the holder is current.
pub fn check_same_object(parent: FamilyRecord, child: FamilyRecord, acl: u64) -> Result<(), Error> {
    link(parent, child)?;
    let p = parent.record;
    let c = child.record;
    if p.holder != c.holder
        || p.object_kind != c.object_kind
        || p.target != c.target
        || c.rights & !(p.rights & acl) != 0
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
    link(parent, child)?;
    let p = parent.record;
    let c = child.record;
    const CREATE_TRAVERSE: u64 = (1 << 10) | (1 << 14);
    if p.holder != c.holder
        || p.object_kind != 3
        || c.object_kind != 2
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
