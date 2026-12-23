//! Read-only `/proc/cyxia/network` v1 virtual file.
//!
//! This module is compiled only for the FullOS object profile (`full-os`). It
//! is a bounded observation surface, not a procfs: only the single canonical
//! path below exists, and open/stat/read never touch RAMFS inodes. The path is
//! checked after pathname resolution and before any RAMFS `open_resolved` or
//! `readonly_asset` lookup, so a same-name RAMFS node cannot shadow it.
//!
//! Every open copies one complete v1 line (the network state formatter owns
//! the bytes) into the open file description. The bytes never change; `dup`
//! shares that description (and its offset) exactly like an ordinary file.
//! EOF is a 0-byte read at or past the snapshot length, and `fstat` reports
//! that length with mode 0444 uid/gid 0. Writes are EACCES; removing, renaming
//! or mkdir-ing the path (or its small directory chain) is EROFS.

use cyxia_posix::FileInfo;

pub(super) const STATUS_PATH: &str = "/proc/cyxia/network";
/// Distinct from ROOT_FILES (0x10000+), /dev/fd (0x20000) and PTYs (0x40000).
pub(super) const STATUS_INODE: u64 = 0x3_0000;
const V1_MAX: usize = cyxia_posix::NETSTATUS_V1_BYTES;

/// The frozen, exact absent line from `network::state::SnapshotV1::ABSENT`.
/// Used only when the F07 network module is not compiled into this build.
const ABSENT_V1: &[u8] = b"CYXIA_NET v1 stack=absent device=absent ipv4=none prefix=none gateway=none source=none dhcp=none endpoints=0 active=0 pending=0 draining=0 denied=0\n";
const _: () = assert!(ABSENT_V1.len() <= V1_MAX);
const _: () = assert!(ABSENT_V1[ABSENT_V1.len() - 1] == b'\n');

/// Ask the network state seqlock for a coherent snapshot at any CPU. The
/// formatter is the single owner of the v1 field order; this module never
/// formats, trims or rewrites bytes.
#[cfg(any(
    feature = "openssh-server",
    all(feature = "v0303-cosmic-net-state", any(target_arch = "x86_64", feature = "v0303-desktop-chrome-selftest"))
))]
fn encode(out: &mut [u8; V1_MAX]) -> usize {
    crate::network::state::snapshot_v1().encode_v1(out)
}

/// No compiled F07 network module means there is no initialized stack.
#[cfg(not(any(
    feature = "openssh-server",
    all(feature = "v0303-cosmic-net-state", any(target_arch = "x86_64", feature = "v0303-desktop-chrome-selftest"))
)))]
fn encode(out: &mut [u8; V1_MAX]) -> usize {
    out[..ABSENT_V1.len()].copy_from_slice(ABSENT_V1);
    ABSENT_V1.len()
}

pub(super) struct Snapshot {
    pub(super) bytes: [u8; V1_MAX],
    pub(super) len: usize,
}

pub(super) fn snapshot() -> Snapshot {
    let mut bytes = [0u8; V1_MAX];
    let len = encode(&mut bytes).min(V1_MAX);
    Snapshot { bytes, len }
}

pub(super) fn info(len: usize) -> FileInfo {
    FileInfo {
        inode: STATUS_INODE,
        size: len as u64,
        mode: 0o100444,
        links: 1,
        uid: 0,
        gid: 0,
    }
}

/// Path-level `stat`/`access` reports one freshly encoded snapshot's length.
/// An open then freezes its own (possibly newer) snapshot; this mirrors the
/// usual dynamic file-size vs. open-time-view distinction but never exposes
/// a partial line.
pub(super) fn path_info() -> FileInfo {
    info(snapshot().len)
}

pub(super) fn is_status(path: &str) -> bool {
    path == STATUS_PATH
}

/// Sibling read-only DHCPv4 DNS-server observation (`CYXIA_NETDNS v1`). This
/// is a separate schema/file so the frozen `/proc/cyxia/network` v1 bytes are
/// untouched. It reports only the DNS list carried by an accepted DHCP lease;
/// it is not a connectivity or resolution-success claim.
pub(super) const DNS_PATH: &str = "/proc/cyxia/network-dns";
pub(super) const DNS_INODE: u64 = 0x3_0002;

/// Same absent fallback policy as the state line: no compiled F07 network
/// module means there is no learned DNS list (count=0), never a fake server.
const DNS_EMPTY_V1: &[u8] = b"CYXIA_NETDNS v1 count=0\n";
const _: () = assert!(DNS_EMPTY_V1.len() <= V1_MAX);

#[cfg(any(
    feature = "openssh-server",
    all(feature = "v0303-cosmic-net-state", any(target_arch = "x86_64", feature = "v0303-desktop-chrome-selftest"))
))]
fn encode_dns(out: &mut [u8; V1_MAX]) -> usize {
    crate::network::state::dns_snapshot_v1().encode_v1(out)
}

#[cfg(not(any(
    feature = "openssh-server",
    all(feature = "v0303-cosmic-net-state", any(target_arch = "x86_64", feature = "v0303-desktop-chrome-selftest"))
)))]
fn encode_dns(out: &mut [u8; V1_MAX]) -> usize {
    out[..DNS_EMPTY_V1.len()].copy_from_slice(DNS_EMPTY_V1);
    DNS_EMPTY_V1.len()
}

pub(super) fn dns_snapshot() -> Snapshot {
    let mut bytes = [0u8; V1_MAX];
    let len = encode_dns(&mut bytes).min(V1_MAX);
    Snapshot { bytes, len }
}

pub(super) fn dns_path_info() -> FileInfo {
    let snapshot = dns_snapshot();
    FileInfo {
        inode: DNS_INODE,
        size: snapshot.len as u64,
        mode: 0o100444,
        links: 1,
        uid: 0,
        gid: 0,
    }
}

pub(super) fn is_dns(path: &str) -> bool {
    path == DNS_PATH
}

/// Writable proposal path next to the read-only status line. It is a sibling
/// (not a child): `/proc/cyxia/network` is virtual and the path walker never
/// stats it, so a nested name could not resolve. Reading returns the last
/// accepted proposal (`mode=none` before any write); writing is accepted only
/// with the kernel `ConfigAuthority`, never by file mode.
#[cfg(feature = "v0303-cosmic-net-config")]
pub(super) const CONFIG_PATH: &str = "/proc/cyxia/network-config";
#[cfg(feature = "v0303-cosmic-net-config")]
pub(super) const CONFIG_INODE: u64 = 0x3_0001;

#[cfg(feature = "v0303-cosmic-net-config")]
pub(super) fn is_config(path: &str) -> bool {
    path == CONFIG_PATH
}

/// A fresh bounded snapshot of the stored proposal, in the same immutable
/// per-open form as the status line. `config` owns the text spelling.
#[cfg(feature = "v0303-cosmic-net-config")]
pub(super) fn config_snapshot() -> Snapshot {
    let config = crate::network::config::snapshot_v1().config;
    let mut encoded = [0u8; crate::network::config::V1_MAX_BYTES];
    let len = crate::network::config::encode_v1(config, &mut encoded);
    let mut bytes = [0u8; V1_MAX];
    bytes[..len].copy_from_slice(&encoded[..len]);
    Snapshot { bytes, len }
}

#[cfg(feature = "v0303-cosmic-net-config")]
pub(super) fn config_path_info() -> FileInfo {
    let snapshot = config_snapshot();
    FileInfo {
        inode: CONFIG_INODE,
        size: snapshot.len as u64,
        // Informational only: the write gate is the Runner authority check,
        // not this mode. The numeric file is never matched as a RAMFS asset.
        mode: 0o100600,
        links: 1,
        uid: 0,
        gid: 0,
    }
}

/// Creation/removal must not destroy the virtual path or its directory chain.
/// Only these exact names (and descendants of the virtual file) are reserved;
/// unrelated `/proc` names keep their ordinary RAMFS semantics.
pub(super) fn is_protected(path: &str) -> bool {
    cyxia_posix::is_protected_netstatus_path(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_protected_set_is_only_the_directory_chain_and_the_file_subtree() {
        for path in [
            "/proc",
            "/proc/cyxia",
            "/proc/cyxia/network",
            "/proc/cyxia/network/child",
        ] {
            assert!(is_protected(path), "must be EROFS: {path}");
        }
        for path in [
            "/proc2",
            "/proc/self",
            "/proc/cyxia/other",
            "/tmp/proc",
            "/proc/cyxia/networkx",
        ] {
            assert!(!is_protected(path), "unrelated name changed: {path}");
        }
    }

    #[test]
    fn only_the_canonical_path_is_the_status_file() {
        assert!(is_status("/proc/cyxia/network"));
        assert!(!is_status("/proc/cyxia/network/"));
        assert!(!is_status("/proc/cyxia"));
        assert!(!is_status("proc/cyxia/network"));
    }

    #[test]
    fn info_reports_a_read_only_zero_owner_regular_file() {
        let info = info(148);
        assert_eq!(info.mode, 0o100444);
        assert_eq!(info.uid, 0);
        assert_eq!(info.gid, 0);
        assert_eq!(info.size, 148);
        assert_eq!(info.links, 1);
        assert_eq!(info.inode, STATUS_INODE);
    }

    #[test]
    fn snapshot_is_a_single_ascii_line_with_one_trailing_newline() {
        let snapshot = snapshot();
        assert!(snapshot.len > 0 && snapshot.len <= V1_MAX);
        let bytes = &snapshot.bytes[..snapshot.len];
        assert_eq!(bytes[bytes.len() - 1], b'\n');
        assert!(bytes.iter().all(|byte| byte.is_ascii()));
        assert_eq!(bytes.iter().filter(|byte| **byte == b'\n').count(), 1);
        assert!(bytes.starts_with(b"CYXIA_NET v1 "));
    }

    #[cfg(any(
        feature = "openssh-server",
        all(feature = "v0303-cosmic-net-state", any(target_arch = "x86_64", feature = "v0303-desktop-chrome-selftest"))
    ))]
    #[test]
    fn no_stack_fallback_literal_is_exactly_the_network_formatter_absent_line() {
        let mut out = [0u8; crate::network::state::V1_MAX_BYTES];
        let n = crate::network::state::SnapshotV1::ABSENT.encode_v1(&mut out);
        assert_eq!(&out[..n], ABSENT_V1);
    }
}
