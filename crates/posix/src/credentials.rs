//! Bounded Linux file-domain credentials. UID 0 has authority only inside this
//! compatibility domain: these IDs never replace native grants or OFD owners.
//! IDs are copied by fork; credential changes commit atomically after validation.
use crate::Errno;

pub const GROUPS_MAX: usize = 32;
pub const UNCHANGED: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Credentials {
    uid: [u32; 3], // real, effective, saved
    gid: [u32; 3],
    fsuid: u32,
    fsgid: u32,
    groups: [u32; GROUPS_MAX],
    group_count: usize,
    linux_dac: bool,
}

/// SO_PEERCRED is a snapshot taken at connect/listen/socketpair, not a lookup of
/// a potentially reused PID or the caller holding a transferred descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

impl Credentials {
    pub const fn root() -> Self {
        Self {
            uid: [0; 3],
            gid: [0; 3],
            fsuid: 0,
            fsgid: 0,
            groups: [0; GROUPS_MAX],
            group_count: 0,
            linux_dac: true,
        }
    }
    pub const fn native_root() -> Self {
        let mut root = Self::root();
        root.linux_dac = false;
        root
    }
    pub(crate) fn enable_linux_dac(&mut self) {
        self.linux_dac = true;
    }
    pub const fn real_uid(&self) -> u32 {
        self.uid[0]
    }
    pub const fn effective_uid(&self) -> u32 {
        self.uid[1]
    }
    pub const fn saved_uid(&self) -> u32 {
        self.uid[2]
    }
    pub const fn real_gid(&self) -> u32 {
        self.gid[0]
    }
    pub const fn effective_gid(&self) -> u32 {
        self.gid[1]
    }
    pub const fn saved_gid(&self) -> u32 {
        self.gid[2]
    }
    pub const fn fsuid(&self) -> u32 {
        self.fsuid
    }
    pub const fn fsgid(&self) -> u32 {
        self.fsgid
    }
    pub const fn uids(&self) -> [u32; 3] {
        self.uid
    }
    pub const fn gids(&self) -> [u32; 3] {
        self.gid
    }
    pub const fn privileged(&self) -> bool {
        self.uid[1] == 0
    }
    pub fn groups(&self) -> &[u32] {
        &self.groups[..self.group_count]
    }
    pub fn in_group(&self, gid: u32) -> bool {
        self.fsgid == gid || self.groups().contains(&gid)
    }
    pub const fn peer(&self, pid: u32) -> PeerCredentials {
        PeerCredentials {
            pid,
            uid: self.uid[1],
            gid: self.gid[1],
        }
    }
    pub fn set_groups(&mut self, groups: &[u32]) -> Result<(), Errno> {
        if !self.privileged() {
            return Err(Errno::Perm);
        }
        if groups.len() > GROUPS_MAX || groups.contains(&UNCHANGED) {
            return Err(Errno::Inval);
        }
        self.groups.fill(0);
        self.groups[..groups.len()].copy_from_slice(groups);
        self.group_count = groups.len();
        Ok(())
    }
    pub fn setuid(&mut self, uid: u32) -> Result<(), Errno> {
        if uid == UNCHANGED {
            return Err(Errno::Inval);
        }
        if self.privileged() {
            self.uid = [uid; 3];
        } else if uid == self.uid[0] || uid == self.uid[2] {
            self.uid[1] = uid;
        } else {
            return Err(Errno::Perm);
        }
        self.fsuid = uid;
        Ok(())
    }
    pub fn setgid(&mut self, gid: u32) -> Result<(), Errno> {
        if gid == UNCHANGED {
            return Err(Errno::Inval);
        }
        if self.privileged() {
            self.gid = [gid; 3];
        } else if gid == self.gid[0] || gid == self.gid[2] {
            self.gid[1] = gid;
        } else {
            return Err(Errno::Perm);
        }
        self.fsgid = gid;
        Ok(())
    }
    fn res(ids: [u32; 3], privileged: bool, requested: [u32; 3]) -> Result<[u32; 3], Errno> {
        if !privileged
            && requested
                .iter()
                .any(|id| *id != UNCHANGED && !ids.contains(id))
        {
            return Err(Errno::Perm);
        }
        let mut next = ids;
        for (value, requested) in next.iter_mut().zip(requested) {
            if requested != UNCHANGED {
                *value = requested;
            }
        }
        Ok(next)
    }
    pub fn setresuid(&mut self, real: u32, effective: u32, saved: u32) -> Result<(), Errno> {
        self.uid = Self::res(self.uid, self.privileged(), [real, effective, saved])?;
        self.fsuid = self.uid[1];
        Ok(())
    }
    pub fn setresgid(&mut self, real: u32, effective: u32, saved: u32) -> Result<(), Errno> {
        self.gid = Self::res(self.gid, self.privileged(), [real, effective, saved])?;
        self.fsgid = self.gid[1];
        Ok(())
    }
    fn re(ids: [u32; 3], privileged: bool, real: u32, effective: u32) -> Result<[u32; 3], Errno> {
        if !privileged
            && ((real != UNCHANGED && real != ids[0] && real != ids[1])
                || (effective != UNCHANGED && !ids.contains(&effective)))
        {
            return Err(Errno::Perm);
        }
        let mut next = ids;
        if real != UNCHANGED {
            next[0] = real;
        }
        if effective != UNCHANGED {
            next[1] = effective;
        }
        if real != UNCHANGED || (effective != UNCHANGED && effective != ids[0]) {
            next[2] = next[1];
        }
        Ok(next)
    }
    pub fn setreuid(&mut self, real: u32, effective: u32) -> Result<(), Errno> {
        self.uid = Self::re(self.uid, self.privileged(), real, effective)?;
        self.fsuid = self.uid[1];
        Ok(())
    }
    pub fn setregid(&mut self, real: u32, effective: u32) -> Result<(), Errno> {
        self.gid = Self::re(self.gid, self.privileged(), real, effective)?;
        self.fsgid = self.gid[1];
        Ok(())
    }
    pub fn setfsuid(&mut self, uid: u32) -> u32 {
        let previous = self.fsuid;
        if uid != UNCHANGED && (self.privileged() || self.uid.contains(&uid) || uid == previous) {
            self.fsuid = uid;
        }
        previous
    }
    pub fn setfsgid(&mut self, gid: u32) -> u32 {
        let previous = self.fsgid;
        if gid != UNCHANGED && (self.privileged() || self.gid.contains(&gid) || gid == previous) {
            self.fsgid = gid;
        }
        previous
    }
    /// The admitted executable closure has no set-ID activation. Successful
    /// exec still refreshes saved IDs from the effective IDs, as Linux does.
    pub fn after_exec(&mut self) {
        self.uid[2] = self.uid[1];
        self.gid[2] = self.gid[1];
        self.fsuid = self.uid[1];
        self.fsgid = self.gid[1];
    }
    /// requested uses POSIX R_OK/W_OK/X_OK (4/2/1). Owner/group/other selection
    /// is exclusive: owner denial must not fall back to permissive group bits.
    pub fn allows(
        &self,
        uid: u32,
        gid: u32,
        mode: u16,
        requested: u8,
        directory: bool,
        real_ids: bool,
    ) -> bool {
        if requested & !7 != 0 {
            return false;
        }
        let (caller_uid, caller_gid) = if real_ids {
            (self.uid[0], self.gid[0])
        } else {
            (self.fsuid, self.fsgid)
        };
        if caller_uid == 0 && self.linux_dac {
            return requested & 1 == 0 || directory || mode & 0o111 != 0;
        }
        let shift = if caller_uid == uid {
            6
        } else if caller_gid == gid || self.groups().contains(&gid) {
            3
        } else {
            0
        };
        ((mode >> shift) as u8 & requested) == requested
    }
    pub fn may_chmod(&self, uid: u32) -> bool {
        self.fsuid == 0 || self.fsuid == uid
    }
    pub fn may_signal(&self, target: &Self, signal: u32, same_session: bool) -> bool {
        self.privileged()
            || self.uid[..2]
                .iter()
                .any(|id| *id == target.uid[0] || *id == target.uid[2])
            || (signal == 18 && same_session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_identity_changes_are_atomic_and_drop_is_irreversible() {
        let mut c = Credentials::root();
        c.set_groups(&[3, 5]).unwrap();
        c.setgid(3).unwrap();
        c.setuid(1000).unwrap();
        let before = c;
        assert_eq!(c.setresuid(1000, 0, 1000), Err(Errno::Perm));
        assert_eq!(c.setresgid(3, 0, 3), Err(Errno::Perm));
        assert_eq!(c.set_groups(&[]), Err(Errno::Perm));
        assert_eq!(c, before);
        assert_eq!(c.setfsuid(0), 1000);
        assert_eq!(c.fsuid(), 1000);
    }
    #[test]
    fn saved_ids_can_be_used_until_an_explicit_permanent_drop() {
        let mut c = Credentials::root();
        c.setresuid(1000, 1000, 0).unwrap();
        c.setresuid(UNCHANGED, 0, UNCHANGED).unwrap();
        c.setuid(1000).unwrap();
        assert_eq!(c.setresuid(UNCHANGED, 0, UNCHANGED), Err(Errno::Perm));
        let mut c = Credentials::root();
        c.setreuid(1000, 1001).unwrap();
        assert_eq!(c.uids(), [1000, 1001, 1001]);
        c.after_exec();
        assert_eq!(c.saved_uid(), 1001);
    }
    #[test]
    fn dac_selection_and_signal_permissions_are_identity_bound() {
        let mut c = Credentials::root();
        c.set_groups(&[200]).unwrap();
        c.setgid(100).unwrap();
        c.setuid(1000).unwrap();
        assert!(!c.allows(1000, 200, 0o047, 4, false, false));
        assert!(c.allows(2000, 200, 0o040, 4, false, false));
        assert!(!c.allows(2000, 201, 0o040, 4, false, false));
        assert!(!c.may_signal(&Credentials::root(), 0, false));
        assert!(c.may_signal(&Credentials::root(), 18, true));
        let mut other = Credentials::root();
        other.setuid(1000).unwrap();
        assert!(c.may_signal(&other, 9, false));
        assert!(!Credentials::root().allows(1, 2, 0o600, 1, false, false));
    }
    #[test]
    fn group_limit_and_sentinel_do_not_publish_a_prefix() {
        let mut c = Credentials::root();
        c.set_groups(&[9]).unwrap();
        assert_eq!(c.set_groups(&[1; GROUPS_MAX + 1]), Err(Errno::Inval));
        assert_eq!(c.set_groups(&[UNCHANGED]), Err(Errno::Inval));
        assert_eq!(c.groups(), &[9]);
    }
}
