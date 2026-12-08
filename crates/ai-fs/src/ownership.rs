//! Stored ownership metadata. Authentication/DAC belong to each caller's
//! adapter; the trusted native shell retains its existing operator contract.
use super::{Error, FileSystem, Inode, Path, events};

impl FileSystem {
    pub(super) fn validate_owner(uid: u32, gid: u32) -> Result<(), Error> {
        if uid == u32::MAX || gid == u32::MAX {
            Err(Error::InvalidPath)
        } else {
            Ok(())
        }
    }
    pub fn inode_owner(&self, inode: Inode) -> Result<(u32, u32), Error> {
        let n = &self.nodes[self.inode_index(inode)?];
        Ok((n.uid, n.gid))
    }
    pub fn set_owner(&mut self, path: Path, uid: u32, gid: u32) -> Result<(), Error> {
        Self::validate_owner(uid, gid)?;
        if path == Path::ROOT {
            if (self.root_uid, self.root_gid) != (uid, gid) {
                self.snapshot_generation = None;
            }
            self.root_uid = uid;
            self.root_gid = gid;
            return self.notify_activity(None, events::Action::Attrib);
        }
        let index = self.find(path)?;
        self.set_node_owner(index, uid, gid);
        Ok(())
    }
    pub fn set_inode_owner(&mut self, inode: Inode, uid: u32, gid: u32) -> Result<(), Error> {
        Self::validate_owner(uid, gid)?;
        let index = self.inode_index(inode)?;
        self.set_node_owner(index, uid, gid);
        Ok(())
    }
    fn set_node_owner(&mut self, index: usize, uid: u32, gid: u32) {
        let n = &mut self.nodes[index];
        if n.linked && (n.uid, n.gid) != (uid, gid) {
            self.snapshot_generation = None;
        }
        n.uid = uid;
        n.gid = gid;
        self.record_change(index, events::Action::Attrib, 0);
    }
}
