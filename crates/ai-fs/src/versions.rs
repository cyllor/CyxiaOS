//! Versioned access to a pinned RAM inode. The outer owner authenticates the
//! caller and charges private buffers before use. All storage is caller-owned,
//! bounded by FILE_BYTES. Publication uses the ordinary write path. Neither a
//! private edit nor a sealed reader is a durable FILE receipt.

use super::{Error, FILE_BYTES, FileSystem, Inode, Kind, NODES, events::Action};
use sha2::{Digest, Sha256};

/// Live access facts supplied by the authorized owner at each operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileAccess {
    pub principal: u64,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pin {
    file: Inode,
    access: FileAccess,
    mode: u16,
    uid: u32,
    gid: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Source {
    pin: Pin,
    pub(crate) revision: u64,
    pub(crate) digest: [u8; 32],
}

/// The borrow excludes mutation of the underlying filesystem until each
/// branch has prepared its independent bytes or dropped its reference.
#[derive(Clone, Copy)]
pub struct FileRoot<'a> {
    pin: Pin,
    revision: u64,
    bytes: &'a [u8],
}

impl<'a> FileRoot<'a> {
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn access(&self) -> FileAccess {
        self.pin.access
    }

    pub(crate) fn source(&self) -> Source {
        Source {
            pin: self.pin,
            revision: self.revision,
            digest: Sha256::digest(self.bytes).into(),
        }
    }

    pub fn fork(&self) -> FileFork<'a> {
        FileFork {
            base: *self,
            private: None,
        }
    }

    /// Seal exactly the bytes present. The original expected length keeps a
    /// short write distinguishable from a complete output, including at EOF.
    pub fn seal(&self, source_key: u64, expected_bytes: u64) -> Result<SealedFile, Error> {
        if source_key == 0 || expected_bytes < self.bytes.len() as u64 {
            return Err(Error::InvalidDecision);
        }
        Ok(SealedFile {
            version: self.materialize(),
            source_key,
            complete: expected_bytes == self.bytes.len() as u64,
        })
    }

    fn materialize(&self) -> PrivateFile {
        let mut data = [0; FILE_BYTES];
        data[..self.bytes.len()].copy_from_slice(self.bytes);
        PrivateFile {
            base: self.source(),
            data,
            len: self.bytes.len(),
        }
    }
}

pub struct FileFork<'a> {
    base: FileRoot<'a>,
    private: Option<PrivateFile>,
}

impl FileFork<'_> {
    pub fn bytes(&self) -> &[u8] {
        match &self.private {
            Some(file) => &file.data[..file.len],
            None => self.base.bytes,
        }
    }

    /// A failed write leaves the branch and the shared base untouched.
    pub fn write_at(&mut self, offset: usize, input: &[u8]) -> Result<(), Error> {
        let end = offset
            .checked_add(input.len())
            .filter(|end| *end <= FILE_BYTES)
            .ok_or(Error::TooLarge)?;
        if input.is_empty() {
            return Ok(());
        }
        let file = self.private.get_or_insert_with(|| self.base.materialize());
        file.data[offset..end].copy_from_slice(input);
        file.len = file.len.max(end);
        Ok(())
    }

    pub fn prepare(self) -> Option<PrivateFile> {
        self.private
    }
}

pub struct PrivateFile {
    base: Source,
    data: [u8; FILE_BYTES],
    len: usize,
}

/// Reader-owned, immutable copy. Dropping the final borrow permits the
/// reader to retire the bytes, independent of later writes to the inode.
pub struct SealedFile {
    version: PrivateFile,
    source_key: u64,
    complete: bool,
}

impl SealedFile {
    pub fn source_key(&self) -> u64 {
        self.source_key
    }
    pub fn revision(&self) -> u64 {
        self.version.base.revision
    }
    pub fn digest(&self) -> [u8; 32] {
        self.version.base.digest
    }
    pub fn complete(&self) -> bool {
        self.complete
    }
    pub fn len(&self) -> usize {
        self.version.len
    }
    pub fn is_empty(&self) -> bool {
        self.version.len == 0
    }
}

impl FileSystem {
    pub fn file_root(&self, file: Inode, access: FileAccess) -> Result<FileRoot<'_>, Error> {
        let node = &self.nodes[self.inode_index(file)?];
        if node.kind != Kind::File {
            return Err(Error::IsDirectory);
        }
        if access.principal == 0 || access.generation == 0 {
            return Err(Error::Stale);
        }
        Ok(FileRoot {
            pin: Pin {
                file,
                access,
                mode: node.mode,
                uid: node.uid,
                gid: node.gid,
            },
            revision: self.revision,
            bytes: &node.data[..node.len],
        })
    }

    /// The same exclusive owner compares the pinned inode, authorization,
    /// revision and original bytes, then applies normal quota and write
    /// admission. No new open description or alternate cache is created.
    pub fn commit_private(&mut self, file: &PrivateFile, access: FileAccess) -> Result<u64, Error> {
        self.commit_branch(&[file], access)
    }

    /// Publish disjoint private edits from one pinned workspace revision.
    /// A stale member, duplicate inode or refused quota leaves every file
    /// and its change stream untouched. Inodes retain their open pins.
    pub fn commit_branch(
        &mut self,
        files: &[&PrivateFile],
        access: FileAccess,
    ) -> Result<u64, Error> {
        if files.is_empty() || files.len() > NODES {
            return Err(Error::InvalidDecision);
        }
        let mut seen = [false; NODES];
        let mut growth = 0usize;
        for file in files {
            let inode = file.base.pin.file;
            let live = self.file_root(inode, access)?;
            if live.revision != file.base.revision || live.source() != file.base {
                return Err(Error::Stale);
            }
            if seen[inode.index] {
                return Err(Error::InvalidDecision);
            }
            seen[inode.index] = true;
            growth = growth
                .checked_add(file.len.checked_sub(live.bytes.len()).ok_or(Error::Stale)?)
                .ok_or(Error::TooLarge)?;
        }
        let next = self.admit(false, growth)?;
        for file in files {
            self.write_admitted(file.base.pin.file.index, 0, &file.data[..file.len]);
        }
        self.changed(next);
        for file in files {
            self.record_change(file.base.pin.file.index, Action::Modify, 0);
        }
        Ok(next)
    }

    /// Publish only a complete output. The length check precedes the
    /// branch CAS. A partial artifact may still be inspected via FileRoot::seal.
    pub fn publish_output(
        &mut self,
        file: &PrivateFile,
        access: FileAccess,
        source_key: u64,
        expected_bytes: u64,
    ) -> Result<SealedFile, Error> {
        if source_key == 0 || expected_bytes != file.len as u64 {
            return Err(Error::InvalidDecision);
        }
        self.commit_private(file, access)?;
        self.file_root(file.base.pin.file, access)?
            .seal(source_key, expected_bytes)
    }

    pub(crate) fn sealed_head<'a>(
        &'a self,
        sealed: &SealedFile,
        access: FileAccess,
    ) -> Result<&'a [u8], Error> {
        let root = self.file_root(sealed.version.base.pin.file, access)?;
        if root.source() != sealed.version.base {
            return Err(Error::Stale);
        }
        Ok(root.bytes)
    }

    pub fn read_sealed(
        &self,
        sealed: &SealedFile,
        access: FileAccess,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let pin = sealed.version.base.pin;
        if self.file_root(pin.file, access)?.pin != pin {
            return Err(Error::Stale);
        }
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or(Error::TooLarge)?;
        if offset > sealed.len() as u64 {
            return Err(Error::TooLarge);
        }
        let end = end.min(sealed.len() as u64) as usize;
        let bytes = &sealed.version.data[offset as usize..end];
        out[..bytes.len()].copy_from_slice(bytes);
        Ok(bytes.len())
    }
}
