//! Versioned RAMFS serialization. Only linked inodes survive reboot;
//! open handles, caches, runtime counters and learned model state do not.
use super::{Error, FILE_BYTES, FileSystem, Kind, NODES, Node, PATH_BYTES, Path, RETAINED_BYTES};

const HEADER: usize = 32;
const RECORD: usize = 16 + PATH_BYTES;
const OWNED_HEADER: usize = 48;
const OWNED_RECORD: usize = RECORD + 8;
pub const MAX_BYTES: usize = OWNED_HEADER + NODES * OWNED_RECORD + RETAINED_BYTES;
const MAGIC: &[u8; 8] = b"CYXRAM01";

#[derive(Clone, Copy)]
struct Entry {
    path: Path,
    kind: Kind,
    mode: u16,
    uid: u32,
    gid: u32,
    serial: u64,
    data: usize,
    len: usize,
}
impl Entry {
    const EMPTY: Self = Self {
        path: Path::ROOT,
        kind: Kind::File,
        mode: 0,
        uid: 0,
        gid: 0,
        serial: 0,
        data: 0,
        len: 0,
    };
}

impl FileSystem {
    /// Last staged or recovered image with exactly the current snapshot bytes.
    /// Only the storage service can establish whether that image is durable.
    pub fn snapshot_generation(&self) -> Option<u64> {
        self.snapshot_generation
    }

    /// Bind the current image immediately after successful staging or recovery,
    /// while the CPU0 owner still excludes intervening filesystem mutations.
    pub fn bind_snapshot_generation(&mut self, generation: u64) {
        self.snapshot_generation = Some(generation);
    }

    /// CPU0 must exclude mutations for this bounded copy. No grant is created
    /// here: the storage service admits and owns its staging memory separately.
    pub fn write_snapshot(&self, output: &mut [u8]) -> Result<usize, Error> {
        // Check the whole image before touching output. The last linked inode
        // can still change the record size for all preceding inodes.
        let linked = self.nodes.iter().filter(|n| n.used && n.linked);
        let mut owned = self.root_uid != 0 || self.root_gid != 0 || self.root_mode != 0o755;
        let mut has_symlink = false;
        let mut count = 0usize;
        let mut payload = 0usize;
        for n in linked.clone() {
            // A serial at MAX cannot provide the public inode serial+1 identity.
            if n.serial == u64::MAX {
                return Err(Error::Exhausted);
            }
            owned |= n.uid != 0 || n.gid != 0;
            has_symlink |= n.kind == Kind::Symlink;
            count += 1;
            payload += n.len;
        }
        // v1/v2 retain their exact historical wire bytes when all ownership
        // is root:root and root metadata has the default value. v3 carries
        // root metadata and per-inode UID/GID; absent old IDs mean root:root.
        let version = if owned {
            3u32
        } else if has_symlink {
            2
        } else {
            1
        };
        let header = if owned { OWNED_HEADER } else { HEADER };
        let record = if owned { OWNED_RECORD } else { RECORD };
        let length = header + count * record + payload;
        if output.len() < length || length > MAX_BYTES {
            return Err(Error::TooLarge);
        }
        output[..8].copy_from_slice(MAGIC);
        output[8..12].copy_from_slice(&version.to_le_bytes());
        output[12..16].copy_from_slice(&(count as u32).to_le_bytes());
        output[16..24].copy_from_slice(&self.revision.to_le_bytes());
        output[24..header].fill(0);
        if owned {
            output[24..28].copy_from_slice(&self.root_uid.to_le_bytes());
            output[28..32].copy_from_slice(&self.root_gid.to_le_bytes());
            output[32..34].copy_from_slice(&self.root_mode.to_le_bytes());
        }
        let mut at = header;
        for n in linked {
            output[at] = match n.kind {
                Kind::File => 1,
                Kind::Directory => 2,
                Kind::Symlink => 3,
            };
            output[at + 1] = n.path.len as u8;
            output[at + 2..at + 4].copy_from_slice(&n.mode.to_le_bytes());
            output[at + 4..at + 12].copy_from_slice(&n.serial.to_le_bytes());
            output[at + 12..at + 16].copy_from_slice(&(n.len as u32).to_le_bytes());
            let path_end = at + 16 + n.path.len;
            output[at + 16..path_end].copy_from_slice(n.path.as_str().as_bytes());
            output[path_end..at + RECORD].fill(0);
            if owned {
                output[at + RECORD..at + RECORD + 4].copy_from_slice(&n.uid.to_le_bytes());
                output[at + RECORD + 4..at + record].copy_from_slice(&n.gid.to_le_bytes());
            }
            output[at + record..at + record + n.len].copy_from_slice(&n.data[..n.len]);
            at += record + n.len;
        }
        Ok(length)
    }

    /// Restore only into a fresh filesystem before processes can open handles.
    /// All records, topology and identities are validated before publication.
    /// Recovery replays already committed bytes as BOOTSTRAP, not a new write
    /// proposal that an AI model could alter or silently discard.
    pub fn restore_snapshot(&mut self, input: &[u8]) -> Result<(), Error> {
        if self.nodes.iter().any(|n| n.used) {
            return Err(Error::Exists);
        }
        if input.len() < HEADER || input.len() > MAX_BYTES || &input[..8] != MAGIC {
            return Err(Error::InvalidPath);
        }
        let version = u32::from_le_bytes(input[8..12].try_into().unwrap());
        if !matches!(version, 1 | 2 | 3) {
            return Err(Error::InvalidPath);
        }
        let header = if version == 3 { OWNED_HEADER } else { HEADER };
        let record_size = if version == 3 { OWNED_RECORD } else { RECORD };
        if input.len() < header {
            return Err(Error::InvalidPath);
        }
        let (root_uid, root_gid, root_mode) = if version == 3 {
            let uid = u32::from_le_bytes(input[24..28].try_into().unwrap());
            let gid = u32::from_le_bytes(input[28..32].try_into().unwrap());
            let mode = u16::from_le_bytes(input[32..34].try_into().unwrap());
            Self::validate_owner(uid, gid)?;
            if mode & !0o7777 != 0 || input[34..header].iter().any(|b| *b != 0) {
                return Err(Error::InvalidPath);
            }
            (uid, gid, mode)
        } else {
            if input[24..header].iter().any(|b| *b != 0) {
                return Err(Error::InvalidPath);
            }
            (0, 0, 0o755)
        };
        let count = u32::from_le_bytes(input[12..16].try_into().unwrap()) as usize;
        let revision = u64::from_le_bytes(input[16..24].try_into().unwrap());
        if count > NODES || revision == 0 {
            return Err(Error::InvalidPath);
        }
        let mut entries = [Entry::EMPTY; NODES];
        let mut at = header;
        let mut retained = 0usize;
        for i in 0..count {
            let record = input.get(at..at + record_size).ok_or(Error::InvalidPath)?;
            let kind = match record[0] {
                1 => Kind::File,
                2 => Kind::Directory,
                3 if version >= 2 => Kind::Symlink,
                _ => return Err(Error::InvalidPath),
            };
            let path_len = record[1] as usize;
            let mode = u16::from_le_bytes(record[2..4].try_into().unwrap());
            let serial = u64::from_le_bytes(record[4..12].try_into().unwrap());
            let len = u32::from_le_bytes(record[12..16].try_into().unwrap()) as usize;
            if !(2..PATH_BYTES).contains(&path_len)
                || mode & !0o7777 != 0
                || serial == 0
                || serial == u64::MAX
                || serial > revision
                || len > FILE_BYTES
                || (kind == Kind::Directory && len != 0)
                || record[16 + path_len..RECORD].iter().any(|b| *b != 0)
            {
                return Err(Error::InvalidPath);
            }
            let text =
                core::str::from_utf8(&record[16..16 + path_len]).map_err(|_| Error::InvalidPath)?;
            let path = Path::resolve(Path::ROOT, text)?;
            if path.as_str() != text
                || entries[..i]
                    .iter()
                    .any(|e| e.path == path || e.serial == serial)
            {
                return Err(Error::InvalidPath);
            }
            let (uid, gid) = if version == 3 {
                let uid = u32::from_le_bytes(record[RECORD..RECORD + 4].try_into().unwrap());
                let gid = u32::from_le_bytes(record[RECORD + 4..record_size].try_into().unwrap());
                Self::validate_owner(uid, gid)?;
                (uid, gid)
            } else {
                (0, 0)
            };
            let data = at + record_size;
            let payload = input.get(data..data + len).ok_or(Error::InvalidPath)?;
            retained = retained.checked_add(len).ok_or(Error::InvalidPath)?;
            if retained > RETAINED_BYTES {
                return Err(Error::InvalidPath);
            }
            if kind == Kind::Symlink {
                let target = core::str::from_utf8(payload).map_err(|_| Error::InvalidPath)?;
                Self::validate_link_target(target).map_err(|_| Error::InvalidPath)?;
            }
            entries[i] = Entry {
                path,
                kind,
                mode,
                uid,
                gid,
                serial,
                data,
                len,
            };
            at = data + len;
        }
        if at != input.len() {
            return Err(Error::InvalidPath);
        }
        for e in &entries[..count] {
            if e.path.parent() != Path::ROOT
                && !entries[..count]
                    .iter()
                    .any(|p| p.path == e.path.parent() && p.kind == Kind::Directory)
            {
                return Err(Error::NotDirectory);
            }
        }
        for (node, e) in self.nodes.iter_mut().zip(&entries[..count]) {
            *node = Node {
                path: e.path,
                parent: if e.path.parent() == Path::ROOT {
                    1
                } else {
                    entries[..count]
                        .iter()
                        .find(|parent| parent.path == e.path.parent())
                        .expect("validated snapshot parent")
                        .serial
                        + 1
                },
                kind: e.kind,
                used: true,
                linked: true,
                serial: e.serial,
                mode: e.mode,
                uid: e.uid,
                gid: e.gid,
                len: e.len,
                ..Node::EMPTY
            };
            node.data[..e.len].copy_from_slice(&input[e.data..e.data + e.len]);
        }
        self.root_uid = root_uid;
        self.root_gid = root_gid;
        self.root_mode = root_mode;
        self.revision = revision;
        self.snapshot_generation = None;
        self.changes = super::events::Journal::new();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "full-os")]
    extern crate std;
    use super::*;
    fn path(s: &str) -> Path {
        Path::resolve(Path::ROOT, s).unwrap()
    }
    #[test]
    fn reboot_preserves_contents_modes_identity_and_excludes_unlinked_handles() {
        let mut fs = FileSystem::new();
        fs.mkdir(path("/用户")).unwrap();
        fs.write(path("/用户/a file"), &[0x7e; FILE_BYTES], false)
            .unwrap();
        fs.set_mode(path("/用户/a file"), 0o640).unwrap();
        fs.write(path("/removed"), b"not durable", false).unwrap();
        let h = fs.pin(path("/removed")).unwrap();
        fs.remove(path("/removed"), false).unwrap();
        let id = fs.identity(path("/用户/a file")).unwrap();
        let mut bytes = [0; MAX_BYTES];
        let n = fs.write_snapshot(&mut bytes).unwrap();
        let mut recovered = FileSystem::new();
        recovered.restore_snapshot(&bytes[..n]).unwrap();
        assert_eq!(recovered.status().nodes, 2);
        assert_eq!(recovered.identity(path("/用户/a file")), Ok(id));
        assert_eq!(recovered.stat(path("/用户/a file")).unwrap().mode, 0o640);
        let mut data = [0; FILE_BYTES];
        assert_eq!(
            recovered.read(path("/用户/a file"), &mut data),
            Ok(FILE_BYTES)
        );
        assert_eq!(data, [0x7e; FILE_BYTES]);
        assert_eq!(recovered.inode_len(h), Err(Error::Stale));
        assert_eq!(recovered.restore_snapshot(&bytes[..n]), Err(Error::Exists));
    }
    #[test]
    fn invalid_snapshot_is_rejected_before_any_file_is_published() {
        let mut fs = FileSystem::new();
        fs.mkdir(path("/d")).unwrap();
        fs.write(path("/d/f"), b"hello", false).unwrap();
        let mut bytes = [0; MAX_BYTES];
        let n = fs.write_snapshot(&mut bytes).unwrap();
        for cut in [0, HEADER - 1, HEADER, n - 1] {
            let mut target = FileSystem::new();
            assert!(target.restore_snapshot(&bytes[..cut]).is_err());
            assert_eq!(target.status().nodes, 0);
        }
        // Change directory kind into file while retaining its child.
        bytes[HEADER] = 1;
        let mut target = FileSystem::new();
        assert_eq!(
            target.restore_snapshot(&bytes[..n]),
            Err(Error::NotDirectory)
        );
        assert_eq!(target.status().nodes, 0);
    }

    #[test]
    fn last_revision_can_update_but_cannot_create_an_unrepresentable_identity() {
        let mut fs = FileSystem::new();
        fs.revision = u64::MAX - 2;
        fs.write(path("/existing"), b"x", false).unwrap();
        assert_eq!(fs.identity(path("/existing")), Ok(u64::MAX));
        fs.bind_snapshot_generation(7);
        let before = fs.status();
        let cursor = fs.change_sequence();
        assert_eq!(fs.write(path("/new"), b"x", false), Err(Error::Exhausted));
        assert_eq!(fs.mkdir(path("/dir")), Err(Error::Exhausted));
        assert_eq!(
            fs.symlink(path("/link"), "/existing"),
            Err(Error::Exhausted)
        );
        assert_eq!(fs.status().nodes, before.nodes);
        assert_eq!(fs.status().revision, before.revision);
        assert_eq!(fs.status().decisions, before.decisions);
        assert_eq!(fs.change_sequence(), cursor);
        assert!(!fs.changes_lost(cursor));
        assert_eq!(fs.snapshot_generation(), Some(7));

        fs.write(path("/existing"), b"y", false).unwrap();
        assert_eq!(fs.status().revision, u64::MAX);
        let mut bytes = [0; 256];
        let n = fs.write_snapshot(&mut bytes).unwrap();
        let mut recovered = FileSystem::new();
        recovered.restore_snapshot(&bytes[..n]).unwrap();
        assert_eq!(recovered.identity(path("/existing")), Ok(u64::MAX));
        assert_eq!(
            recovered.write(path("/new"), b"z", false),
            Err(Error::Exhausted)
        );
    }

    #[test]
    fn exhausted_inode_identity_cannot_be_committed_as_a_snapshot() {
        let mut fs = FileSystem::new();
        fs.symlink_owned(path("/ref"), "/last", 1, 0).unwrap();
        fs.write(path("/last"), b"x", false).unwrap();
        // Inject invalid internal state to exercise the independent encoder guard.
        let last = fs.find(path("/last")).unwrap();
        fs.nodes[last].serial = u64::MAX;
        fs.revision = u64::MAX;
        let mut bytes = [0xa5; 320];
        assert_eq!(fs.write_snapshot(&mut bytes), Err(Error::Exhausted));
        assert_eq!(fs.write_snapshot(&mut bytes[..1]), Err(Error::Exhausted));
        assert_eq!(bytes, [0xa5; 320]);
    }

    #[test]
    fn only_linked_owners_upgrade_a_symlink_image_to_v3() {
        let mut fs = FileSystem::new();
        fs.symlink(path("/alias"), "/f").unwrap();
        fs.create_file_owned(path("/f"), 0o640, 7, 9).unwrap();
        let mut bytes = [0xa5; 291];
        // v3 header, two records and the two-byte link target.
        assert_eq!(fs.write_snapshot(&mut bytes[..289]), Err(Error::TooLarge));
        assert_eq!(bytes, [0xa5; 291]);
        assert_eq!(fs.write_snapshot(&mut bytes), Ok(290));
        assert_eq!(&bytes[8..16], &[3, 0, 0, 0, 2, 0, 0, 0]);
        assert_eq!(&bytes[168..170], b"/f");
        assert_eq!(&bytes[282..290], &[7, 0, 0, 0, 9, 0, 0, 0]);
        assert_eq!(bytes[290], 0xa5);

        let h = fs.pin(path("/f")).unwrap();
        fs.remove(path("/f"), false).unwrap();
        bytes.fill(0xa5);
        assert_eq!(fs.write_snapshot(&mut bytes), Ok(146));
        assert_eq!(&bytes[8..16], &[2, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(&bytes[144..146], b"/f");
        assert_eq!(bytes[146], 0xa5);
        fs.unpin(h).unwrap();
    }

    #[test]
    fn original_v1_bytes_restore_and_ordinary_snapshots_keep_v1_encoding() {
        // Construct the original wire schema independently of the writer.
        let mut legacy = [0; HEADER + RECORD + 3];
        legacy[..8].copy_from_slice(MAGIC);
        legacy[8..12].copy_from_slice(&1u32.to_le_bytes());
        legacy[12..16].copy_from_slice(&1u32.to_le_bytes());
        legacy[16..24].copy_from_slice(&9u64.to_le_bytes());
        legacy[HEADER] = 1;
        legacy[HEADER + 1] = 4;
        legacy[HEADER + 2..HEADER + 4].copy_from_slice(&0o640u16.to_le_bytes());
        legacy[HEADER + 4..HEADER + 12].copy_from_slice(&7u64.to_le_bytes());
        legacy[HEADER + 12..HEADER + 16].copy_from_slice(&3u32.to_le_bytes());
        legacy[HEADER + 16..HEADER + 20].copy_from_slice(b"/old");
        legacy[HEADER + RECORD..].copy_from_slice(b"v1\n");
        let mut fs = FileSystem::new();
        fs.restore_snapshot(&legacy).unwrap();
        assert_eq!(fs.identity(path("/old")), Ok(8));
        assert_eq!(fs.stat(path("/old")).unwrap().mode, 0o640);
        assert_eq!(fs.status().revision, 9);
        let mut data = [0; 3];
        assert_eq!(fs.read(path("/old"), &mut data), Ok(3));
        assert_eq!(&data, b"v1\n");
        let mut written = [0xa5; HEADER + RECORD + 3];
        assert_eq!(fs.write_snapshot(&mut written), Ok(legacy.len()));
        assert_eq!(written, legacy);
    }

    #[test]
    fn v2_rewrites_only_the_exact_image_in_a_dirty_buffer() {
        // Legacy v2 header followed by one fixed-size directory record and one
        // variable-size symlink record. The initial zeros include all padding.
        let mut legacy = [0; 32 + 112 + 112 + 6];
        legacy[..8].copy_from_slice(b"CYXRAM01");
        legacy[8..12].copy_from_slice(&2u32.to_le_bytes());
        legacy[12..16].copy_from_slice(&2u32.to_le_bytes());
        legacy[16..24].copy_from_slice(&9u64.to_le_bytes());
        legacy[32..36].copy_from_slice(&[2, 2, 0xed, 1]);
        legacy[36..44].copy_from_slice(&7u64.to_le_bytes());
        legacy[48..50].copy_from_slice(b"/d");
        legacy[144..148].copy_from_slice(&[3, 6, 0xff, 1]);
        legacy[148..156].copy_from_slice(&8u64.to_le_bytes());
        legacy[156..160].copy_from_slice(&6u32.to_le_bytes());
        legacy[160..166].copy_from_slice(b"/d/ref");
        legacy[256..].copy_from_slice(b"/fresh");
        let mut fs = FileSystem::new();
        fs.restore_snapshot(&legacy).unwrap();
        let mut output = [0xa5; 263];
        assert_eq!(fs.write_snapshot(&mut output), Ok(262));
        assert_eq!(&output[..262], &legacy[..]);
        assert_eq!(output[262], 0xa5);
    }

    #[test]
    fn v2_roundtrip_restores_links_as_links_and_v1_returns_after_last_link_is_removed() {
        let mut fs = FileSystem::new();
        fs.mkdir(path("/config")).unwrap();
        fs.write(path("/target"), b"contents", false).unwrap();
        fs.symlink(path("/config/current"), "/target//../用户")
            .unwrap();
        fs.symlink(path("/dangling"), "../missing").unwrap();
        let identity = fs.identity(path("/config/current")).unwrap();
        let retained = fs.status().bytes;
        let mut bytes = [0; 1024];
        let n = fs.write_snapshot(&mut bytes).unwrap();
        assert_eq!(&bytes[8..12], &2u32.to_le_bytes());
        let mut recovered = FileSystem::new();
        recovered.restore_snapshot(&bytes[..n]).unwrap();
        assert_eq!(recovered.status().bytes, retained);
        assert_eq!(
            recovered.stat(path("/config/current")).unwrap().kind,
            Kind::Symlink
        );
        assert_eq!(recovered.identity(path("/config/current")), Ok(identity));
        assert_eq!(
            recovered.pin(path("/config/current")),
            Err(Error::InvalidPath)
        );
        let mut target = [0; PATH_BYTES];
        let len = recovered
            .readlink(path("/config/current"), &mut target)
            .unwrap();
        assert_eq!(&target[..len], "/target//../用户".as_bytes());
        let len = recovered.readlink(path("/dangling"), &mut target).unwrap();
        assert_eq!(&target[..len], b"../missing");
        assert_eq!(recovered.change_sequence(), 0);
        recovered.remove(path("/config/current"), false).unwrap();
        recovered.remove(path("/dangling"), false).unwrap();
        recovered.write_snapshot(&mut bytes).unwrap();
        assert_eq!(&bytes[8..12], &1u32.to_le_bytes());
    }

    fn assert_invalid_snapshot_is_atomic(bytes: &[u8]) {
        let mut fs = FileSystem::new();
        assert_eq!(fs.restore_snapshot(bytes), Err(Error::InvalidPath));
        assert_eq!(fs.status().nodes, 0);
        assert_eq!(fs.status().bytes, 0);
        assert_eq!(fs.status().revision, 1);
        assert_eq!(fs.change_sequence(), 0);
    }

    #[test]
    fn malformed_link_snapshots_reject_before_publishing_any_record() {
        let mut fs = FileSystem::new();
        fs.mkdir(path("/d")).unwrap();
        fs.symlink(path("/d/link"), "/target").unwrap();
        let mut original = [0; 1024];
        let size = fs.write_snapshot(&mut original).unwrap();
        let link_record = HEADER + RECORD;
        let payload = link_record + RECORD;
        for version in [0u32, 1, 3, u32::MAX] {
            let mut bytes = original;
            bytes[8..12].copy_from_slice(&version.to_le_bytes());
            assert_invalid_snapshot_is_atomic(&bytes[..size]);
        }
        for invalid_byte in [0u8, 0xff] {
            let mut bytes = original;
            bytes[payload] = invalid_byte;
            assert_invalid_snapshot_is_atomic(&bytes[..size]);
        }
        let mut empty = original;
        empty[link_record + 12..link_record + 16].copy_from_slice(&0u32.to_le_bytes());
        assert_invalid_snapshot_is_atomic(&empty[..payload]);
        let mut too_long = original;
        too_long[link_record + 12..link_record + 16]
            .copy_from_slice(&((PATH_BYTES + 1) as u32).to_le_bytes());
        too_long[payload..payload + PATH_BYTES + 1].fill(b'x');
        assert_invalid_snapshot_is_atomic(&too_long[..payload + PATH_BYTES + 1]);
        // Unknown kind is invalid even in v2.
        let mut unknown = original;
        unknown[link_record] = 4;
        assert_invalid_snapshot_is_atomic(&unknown[..size]);
    }

    // Explicit historical wire constants; these tests must not silently
    // derive the expected image length from the implementation's MAX_BYTES.
    #[cfg(feature = "full-os")]
    fn boundary_image(version: u32, oversized: bool) -> std::vec::Vec<u8> {
        let (header, record) = if version == 3 { (48, 120) } else { (32, 112) };
        let count = if oversized { 33usize } else { 128usize };
        let mut image = std::vec![0u8; header];
        image[..8].copy_from_slice(b"CYXRAM01");
        image[8..12].copy_from_slice(&version.to_le_bytes());
        image[12..16].copy_from_slice(&(count as u32).to_le_bytes());
        image[16..24].copy_from_slice(&(count as u64).to_le_bytes());
        if version == 3 {
            image[24..28].copy_from_slice(&3u32.to_le_bytes());
            image[28..32].copy_from_slice(&4u32.to_le_bytes());
            image[32..34].copy_from_slice(&0o750u16.to_le_bytes());
        }
        for i in 0..count {
            let at = image.len();
            let link = !oversized && version == 2 && i == 0;
            let len = if oversized {
                8192
            } else if link {
                2
            } else if version == 2 && i == 1 {
                4094
            } else {
                2048
            };
            image.resize(at + record + len, 0);
            image[at] = if link { 3 } else { 1 };
            image[at + 1] = 3;
            let mode = if link { 0o777u16 } else { 0o600u16 };
            image[at + 2..at + 4].copy_from_slice(&mode.to_le_bytes());
            image[at + 4..at + 12].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            image[at + 12..at + 16].copy_from_slice(&(len as u32).to_le_bytes());
            image[at + 16..at + 19].copy_from_slice(&[
                b'/',
                b'a' + (i / 26) as u8,
                b'a' + (i % 26) as u8,
            ]);
            if version == 3 {
                image[at + 112..at + 116].copy_from_slice(&3u32.to_le_bytes());
                image[at + 116..at + 120].copy_from_slice(&4u32.to_le_bytes());
            }
            if link {
                image[at + record..].copy_from_slice(b"/x");
            } else {
                image[at + record..].fill(0x5a);
            }
        }
        image
    }

    #[cfg(feature = "full-os")]
    #[test]
    fn snapshot_aggregate_bound_fits_existing_slot_and_rejects_oversized_payload() {
        assert_eq!((NODES, FILE_BYTES, RETAINED_BYTES), (128, 8192, 262144));
        assert_eq!(
            (HEADER, RECORD, OWNED_HEADER, OWNED_RECORD),
            (32, 112, 48, 120)
        );
        assert_eq!(HEADER + NODES * RECORD + RETAINED_BYTES, 276512);
        assert_eq!(MAX_BYTES, 277552);
        assert!(MAX_BYTES <= 392704);
        // Each individual file is valid and the image fits the slot, but its
        // aggregate payload is too large. All three wire versions must reject.
        for version in [1, 2, 3] {
            let image = boundary_image(version, true);
            assert!(image.len() < MAX_BYTES);
            let mut fs = FileSystem::new();
            assert_eq!(fs.restore_snapshot(&image), Err(Error::InvalidPath));
            assert_eq!(fs.status().nodes, 0);
            assert_eq!(fs.status().bytes, 0);
            assert_eq!(fs.status().revision, 1);
            assert_eq!(fs.change_sequence(), 0);
            assert_eq!(fs.snapshot_generation(), None);
            assert_eq!((fs.root_uid, fs.root_gid, fs.root_mode), (0, 0, 0o755));
        }
    }

    #[cfg(feature = "full-os")]
    #[test]
    fn snapshot_versioned_maxima_roundtrip_without_partial_write() {
        for (version, expected) in [(1, 276512), (2, 276512), (3, 277552)] {
            let image = boundary_image(version, false);
            assert_eq!(image.len(), expected);
            let mut fs = FileSystem::new();
            fs.restore_snapshot(&image).unwrap();
            assert_eq!(fs.status().nodes, 128);
            assert_eq!(fs.status().bytes, 262144);
            let mut short = std::vec![0xa5; expected - 1];
            assert_eq!(fs.write_snapshot(&mut short), Err(Error::TooLarge));
            assert!(short.iter().all(|b| *b == 0xa5));
            let mut out = std::vec![0xa5; expected + 1];
            assert_eq!(fs.write_snapshot(&mut out), Ok(expected));
            assert_eq!(&out[..expected], image.as_slice());
            assert_eq!(out[expected], 0xa5);
        }
    }
}
