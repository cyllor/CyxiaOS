//! Bounded writable network-configuration proposal (`CYXIA_NETCFG v1`).
//!
//! This module owns only *desired* configuration, not a live network stack.
//! A successful control write replaces one fixed-size, atomically published
//! value; nothing here calls into `runtime.rs`, `service.rs`, `state.rs` or
//! `TcpSet`. The lane that reconfigures the F07 stack is expected to poll
//! `snapshot_v1()` (compare `generation`) and apply the represented mode with
//! its own checked transition.
//!
//! Write authority is an explicit kernel value (`ConfigAuthority`) allocated by
//! the trusted launch policy in `user.rs`; Linux UID 0, file permissions and
//! user-supplied arguments are never consulted. A process without that value
//! can read the proposal but every write is `EACCES`.
//!
//! The live proposal is a fixed set of atomics (no heap, no allocation, no
//! lock): a seqlock publishes a complete `ConfigSnapshotV1` so any CPU can
//! read a coherent proposal. An accepted write additionally mirrors only the
//! canonical record into the protected RAMFS shadow inode and starts the
//! existing storage checkpoint; a successful write itself is not a durability
//! acknowledgement.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU64, Ordering, fence};

use cyxia_ai_fs::{FileSystem, Path as FsPath};
use cyxia_net_transport::tcp_set::NetConfig;
use cyxia_posix::Errno;

/// Hard upper bound for the complete `CYXIA_NETCFG v1` line including `\n`.
/// The longest valid static line is 83 bytes (worst-case dotted quads and
/// prefix 30); 128 leaves a fixed, reviewable bound without a heap buffer.
pub const V1_MAX_BYTES: usize = 128;

const HEADER: &str = "CYXIA_NETCFG v1 ";
const MODE_NONE_LINE: &str = "CYXIA_NETCFG v1 mode=none\n";
const MODE_DHCP_LINE: &str = "CYXIA_NETCFG v1 mode=dhcp\n";

/// Constructed only by the kernel launch policy (see `user.rs`). It is a
/// capability value, not an ambient property: the same UID 0 without this
/// value cannot obtain it from a syscall argument or a file mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigAuthority {
    None,
    /// The exact trusted immutable `/bin/cyxia-nm-shim` image launched by
    /// the kernel console policy.
    NmShim,
}

impl ConfigAuthority {
    pub fn may_write(self) -> bool {
        matches!(self, Self::NmShim)
    }
}

/// The complete configuration a control write may propose. The static value
/// is the same `NetConfig` type the F07 stack accepts; its constructor
/// enforces IPv4/prefix/gateway rules, so both sides share one validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkConfigV1 {
    Dhcp,
    Static(NetConfig),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigSnapshotV1 {
    /// Monotonic on every accepted write; starts at zero ("no proposal").
    pub generation: u64,
    /// `None` means no accepted proposal exists yet, or a later accepted
    /// `mode=none` clear (rendered `mode=none`; generation distinguishes them).
    pub config: Option<NetworkConfigV1>,
}

impl ConfigSnapshotV1 {
    pub const EMPTY: Self = Self {
        generation: 0,
        config: None,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    TooLong,
    MissingNewline,
    Malformed,
    BadHeader,
    BadMode,
    BadField,
    BadIpv4,
    BadPrefix,
    BadGateway,
    AddressRejected,
}

/// Parse exactly one canonical request line (or refuse). Only `mode=static`
/// with all three fields, or `mode=dhcp`, is accepted on the write path.
/// `mode=none` is not a config setter here; the write entry
/// `parse_write_v1` accepts only the canonical clear line separately.
/// The grammar is deliberately narrow: ASCII, one trailing `\n`, single
/// spaces, fixed field order, decimal octets with no leading zero sign.
pub fn parse_v1(request: &[u8]) -> Result<NetworkConfigV1, ConfigError> {
    if request.len() > V1_MAX_BYTES {
        return Err(ConfigError::TooLong);
    }
    let body = request
        .strip_suffix(b"\n")
        .ok_or(ConfigError::MissingNewline)?;
    if body.contains(&b'\n') || body.contains(&b'\r') || !body.is_ascii() {
        return Err(ConfigError::Malformed);
    }
    let text = core::str::from_utf8(body).map_err(|_| ConfigError::Malformed)?;
    let rest = text.strip_prefix(HEADER).ok_or(ConfigError::BadHeader)?;
    if rest == "mode=dhcp" {
        return Ok(NetworkConfigV1::Dhcp);
    }
    let fields = rest
        .strip_prefix("mode=static ")
        .ok_or(ConfigError::BadMode)?;
    let mut tokens = fields.split(' ');
    let ipv4 = tokens
        .next()
        .and_then(|token| token.strip_prefix("ipv4="))
        .ok_or(ConfigError::BadField)?;
    let prefix = tokens
        .next()
        .and_then(|token| token.strip_prefix("prefix="))
        .ok_or(ConfigError::BadField)?;
    let gateway = tokens
        .next()
        .and_then(|token| token.strip_prefix("gateway="))
        .ok_or(ConfigError::BadField)?;
    if tokens.next().is_some() {
        return Err(ConfigError::BadField);
    }
    let ipv4 = parse_octets(ipv4).ok_or(ConfigError::BadIpv4)?;
    let prefix = parse_prefix(prefix).ok_or(ConfigError::BadPrefix)?;
    let gateway = parse_octets(gateway).ok_or(ConfigError::BadGateway)?;
    let checked =
        NetConfig::checked(ipv4, prefix, gateway).map_err(|_| ConfigError::AddressRejected)?;
    Ok(NetworkConfigV1::Static(checked))
}

/// Parse one request accepted on the write path. This is the canonical
/// setter grammar plus one explicit down/clear line:
/// `CYXIA_NETCFG v1 mode=none\n` returns `Ok(None)` (clear the proposal).
/// A clear therefore bumps the generation like any other accepted write, so
/// the lane2 poller can observe it once and call its disconnect entry.
pub fn parse_write_v1(request: &[u8]) -> Result<Option<NetworkConfigV1>, ConfigError> {
    if request == MODE_NONE_LINE.as_bytes() {
        return Ok(None);
    }
    parse_v1(request).map(Some)
}

fn parse_octets(text: &str) -> Option<[u8; 4]> {
    let mut parts = text.split('.');
    let mut octets = [0u8; 4];
    for slot in &mut octets {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        if part.len() > 1 && part.as_bytes()[0] == b'0' {
            return None;
        }
        let mut value = 0u16;
        for byte in part.bytes() {
            if !byte.is_ascii_digit() {
                return None;
            }
            value = value * 10 + u16::from(byte - b'0');
        }
        if value > 255 {
            return None;
        }
        *slot = value as u8;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(octets)
}

fn parse_prefix(text: &str) -> Option<u8> {
    if text.is_empty() || text.len() > 2 {
        return None;
    }
    if text.len() > 1 && text.as_bytes()[0] == b'0' {
        return None;
    }
    let mut value = 0u16;
    for byte in text.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u16::from(byte - b'0');
    }
    u8::try_from(value).ok()
}

struct Encoder<'a> {
    out: &'a mut [u8; V1_MAX_BYTES],
    len: usize,
}

impl Write for Encoder<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.len.checked_add(text.len()).ok_or(fmt::Error)?;
        if end > V1_MAX_BYTES {
            return Err(fmt::Error);
        }
        self.out[self.len..end].copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Encode one canonical read line. `None` spells the explicit empty/cleared
/// value `mode=none`; the write path accepts that exact line as a clear via
/// `parse_write_v1`.
pub fn encode_v1(config: Option<NetworkConfigV1>, out: &mut [u8; V1_MAX_BYTES]) -> usize {
    let mut encoder = Encoder { out, len: 0 };
    let _ = match config {
        None => encoder.write_str(MODE_NONE_LINE),
        Some(NetworkConfigV1::Dhcp) => encoder.write_str(MODE_DHCP_LINE),
        Some(NetworkConfigV1::Static(net)) => write!(
            encoder,
            "{HEADER}mode=static ipv4={}.{}.{}.{} prefix={} gateway={}.{}.{}.{}\n",
            net.ipv4[0],
            net.ipv4[1],
            net.ipv4[2],
            net.ipv4[3],
            net.prefix_len,
            net.gateway[0],
            net.gateway[1],
            net.gateway[2],
            net.gateway[3]
        ),
    };
    debug_assert!(encoder.len <= V1_MAX_BYTES);
    encoder.len
}

/// The trusted boot copy lives in the RAMFS shadow inode of the already
/// virtual network-config pathname. Ordinary lookups hit the virtual control
/// file first; only these kernel helpers reach this inode through FileSystem.
/// The path is in `is_protected_netstatus_path`, so rename/unlink/symlink and
/// the other pathname mutations refuse it.
pub const BOOT_RECORD_PATH: &str = "/proc/cyxia/network-config";

/// Result of reading the persisted boot record. `Config(None)` is an explicit
/// `mode=none` clear and is different from `Absent` (no record was ever saved).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootRecordV1 {
    Absent,
    Config(Option<NetworkConfigV1>),
    Invalid,
}

fn boot_record_path() -> Result<FsPath, cyxia_ai_fs::Error> {
    FsPath::resolve(FsPath::ROOT, BOOT_RECORD_PATH)
}

/// Read only the kernel-written shadow inode; never a user-controlled path.
pub fn read_boot_record(fs: &mut FileSystem) -> BootRecordV1 {
    let Ok(path) = boot_record_path() else {
        return BootRecordV1::Invalid;
    };
    let entry = match fs.stat(path) {
        Ok(entry) => entry,
        Err(cyxia_ai_fs::Error::NotFound) => return BootRecordV1::Absent,
        Err(_) => return BootRecordV1::Invalid,
    };
    if entry.kind != cyxia_ai_fs::Kind::File || entry.len > V1_MAX_BYTES {
        return BootRecordV1::Invalid;
    }
    let mut bytes = [0u8; V1_MAX_BYTES];
    if fs.read(path, &mut bytes[..entry.len]).ok() != Some(entry.len) {
        return BootRecordV1::Invalid;
    }
    match parse_write_v1(&bytes[..entry.len]) {
        Ok(config) => BootRecordV1::Config(config),
        Err(_) => BootRecordV1::Invalid,
    }
}

/// Replace the trusted boot copy with the canonical encoding of one accepted
/// proposal. The caller invokes this only after `write_v1` succeeded with the
/// immutable NmShim authority; this helper itself is not a syscall surface.
pub fn write_boot_record(
    fs: &mut FileSystem,
    config: Option<NetworkConfigV1>,
) -> Result<(), Errno> {
    let path = boot_record_path().map_err(|_| Errno::Inval)?;
    let mut bytes = [0u8; V1_MAX_BYTES];
    let len = encode_v1(config, &mut bytes);
    fs.write(path, &bytes[..len], false).map_err(|_| Errno::Io)
}

const MODE_EMPTY: u64 = 0;
const MODE_STATIC: u64 = 1;
const MODE_DHCP: u64 = 2;

fn ipv4_word(address: [u8; 4]) -> u64 {
    u64::from(u32::from_be_bytes(address))
}

/// The one any-CPU-readable proposal mirror. `seq` is even outside a
/// publication and odd while one is in flight. Only the (single) page-write
/// path publishes; readers never take a lock and never see a partial update.
struct Cell {
    seq: AtomicU64,
    generation: AtomicU64,
    mode: AtomicU64,
    ipv4: AtomicU64,
    prefix: AtomicU64,
    gateway: AtomicU64,
}

impl Cell {
    const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            mode: AtomicU64::new(MODE_EMPTY),
            ipv4: AtomicU64::new(0),
            prefix: AtomicU64::new(0),
            gateway: AtomicU64::new(0),
        }
    }

    fn publish(&self, config: Option<NetworkConfigV1>) {
        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        let (mode, ipv4, prefix, gateway) = match config {
            None => (MODE_EMPTY, 0, 0, 0),
            Some(NetworkConfigV1::Dhcp) => (MODE_DHCP, 0, 0, 0),
            Some(NetworkConfigV1::Static(net)) => (
                MODE_STATIC,
                ipv4_word(net.ipv4),
                u64::from(net.prefix_len),
                ipv4_word(net.gateway),
            ),
        };
        self.mode.store(mode, Ordering::Relaxed);
        self.ipv4.store(ipv4, Ordering::Relaxed);
        self.prefix.store(prefix, Ordering::Relaxed);
        self.gateway.store(gateway, Ordering::Relaxed);
        let generation = self.generation.load(Ordering::Relaxed).wrapping_add(1);
        self.generation.store(generation, Ordering::Relaxed);
        fence(Ordering::Release);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
    }

    fn read(&self) -> ConfigSnapshotV1 {
        loop {
            let before = self.seq.load(Ordering::Acquire);
            if before & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let mode = self.mode.load(Ordering::Relaxed);
            let ipv4 = self.ipv4.load(Ordering::Relaxed);
            let prefix = self.prefix.load(Ordering::Relaxed);
            let gateway = self.gateway.load(Ordering::Relaxed);
            let generation = self.generation.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let after = self.seq.load(Ordering::Acquire);
            if before != after {
                core::hint::spin_loop();
                continue;
            }
            let config = match mode {
                MODE_EMPTY => None,
                MODE_DHCP => Some(NetworkConfigV1::Dhcp),
                MODE_STATIC => Some(NetworkConfigV1::Static(NetConfig {
                    ipv4: (ipv4 as u32).to_be_bytes(),
                    prefix_len: prefix as u8,
                    gateway: (gateway as u32).to_be_bytes(),
                })),
                _ => None,
            };
            return ConfigSnapshotV1 { generation, config };
        }
    }
}

/// A complete bounded store; the kernel owns one global instance. Tests build
/// local instances so they never race on the global publication.
pub struct Store {
    cell: Cell,
}

impl Store {
    pub const fn new() -> Self {
        Self { cell: Cell::new() }
    }

    pub fn snapshot(&self) -> ConfigSnapshotV1 {
        self.cell.read()
    }

    /// Validate the complete request, then publish it atomically.
    ///
    /// A non-`NmShim` authority is `EACCES` before the request bytes are
    /// parsed. A malformed request is `EINVAL` and leaves the store untouched.
    /// No partial write state exists: one call must contain one full line.
    pub fn write(&self, authority: ConfigAuthority, request: &[u8]) -> Result<usize, Errno> {
        if !authority.may_write() {
            return Err(Errno::Access);
        }
        match parse_write_v1(request) {
            Ok(config) => {
                // `None` is the explicit down/clear request (mode=none). It
                // publishes an empty config with a new generation, so the
                // lane2 consumer observes it through the same generation gate
                // as static/dhcp proposals.
                self.cell.publish(config);
                Ok(request.len())
            }
            Err(_) => Err(Errno::Inval),
        }
    }

    /// Publish one validated boot record. This is the only non-syscall writer
    /// of the store; callers run after storage recovery and before the first
    /// network poll so no DHCP frame precedes the restored selection.
    pub fn install_boot(&self, config: Option<NetworkConfigV1>) -> ConfigSnapshotV1 {
        self.cell.publish(config);
        self.snapshot()
    }
}

static CONFIG: Store = Store::new();

/// Latest complete proposal from any CPU (atomics only; no lock).
pub fn snapshot_v1() -> ConfigSnapshotV1 {
    CONFIG.snapshot()
}

/// The only write entry for the `/proc/cyxia/network-config` control path.
pub fn write_v1(authority: ConfigAuthority, request: &[u8]) -> Result<usize, Errno> {
    CONFIG.write(authority, request)
}

/// Read the RAMFS shadow record and install it before network start. Invalid
/// records fail closed to an explicit `mode=none` (never to feature DHCP).
/// Returns the record so the boot caller can log the distinction.
pub fn restore_boot(fs: &mut FileSystem) -> BootRecordV1 {
    let record = read_boot_record(fs);
    match record {
        BootRecordV1::Absent => {}
        BootRecordV1::Config(config) => {
            let _ = CONFIG.install_boot(config);
        }
        BootRecordV1::Invalid => {
            let _ = CONFIG.install_boot(None);
        }
    }
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATIC_LINE: &str =
        "CYXIA_NETCFG v1 mode=static ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2\n";
    const DHCP_LINE: &str = "CYXIA_NETCFG v1 mode=dhcp\n";

    fn static_config() -> NetworkConfigV1 {
        NetworkConfigV1::Static(NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 2]).unwrap())
    }

    fn encoded(config: Option<NetworkConfigV1>) -> ([u8; V1_MAX_BYTES], usize) {
        let mut out = [0u8; V1_MAX_BYTES];
        let len = encode_v1(config, &mut out);
        (out, len)
    }

    #[test]
    fn empty_store_encodes_the_explicit_none_line() {
        let (out, len) = encoded(None);
        assert_eq!(&out[..len], MODE_NONE_LINE.as_bytes());
        assert_eq!(
            ConfigSnapshotV1::EMPTY,
            ConfigSnapshotV1 {
                generation: 0,
                config: None
            }
        );
    }

    #[test]
    fn static_and_dhcp_round_trip_through_the_one_canonical_spelling() {
        assert_eq!(parse_v1(STATIC_LINE.as_bytes()), Ok(static_config()));
        assert_eq!(parse_v1(DHCP_LINE.as_bytes()), Ok(NetworkConfigV1::Dhcp));
        let (out, len) = encoded(Some(static_config()));
        assert_eq!(&out[..len], STATIC_LINE.as_bytes());
        let (out, len) = encoded(Some(NetworkConfigV1::Dhcp));
        assert_eq!(&out[..len], DHCP_LINE.as_bytes());
    }

    #[test]
    fn malformed_or_noncanonical_requests_are_refused_and_never_partially_parsed() {
        for request in [
            &b""[..],
            &b"CYXIA_NETCFG v1 mode=dhcp"[..],
            b"CYXIA_NETCFG v1 mode=dhcp\n\n",
            b"CYXIA_NETCFG v1 mode=dhcp \n",
            b"CYXIA_NETCFG v1 mode=dhcp\r\n",
            b" CYXIA_NETCFG v1 mode=dhcp\n",
            b"CYXIA_NETCFG v1 mode=static\n",
            b"CYXIA_NETCFG v1 mode=static ipv4=10.0.2.15 prefix=24\n",
            b"CYXIA_NETCFG v1 mode=static ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2\n\n",
            b"CYXIA_NETCFG v1 mode=static ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 \n",
            b"CYXIA_NETCFG v1 mode=static ipv4=10.0.2.15  prefix=24 gateway=10.0.2.2\n",
            b"CYXIA_NETCFG v1 mode=static ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 extra\n",
            b"CYXIA_NETCFG v1 mode=static ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2\njunk",
            b"CYXIA_NETCFG v1 mode=static ipv4=010.0.2.15 prefix=24 gateway=10.0.2.2\n",
            b"CYXIA_NETCFG v1 mode=static ipv4=10.0.2.256 prefix=24 gateway=10.0.2.2\n",
            b"CYXIA_NETCFG v1 mode=static ipv4=10.0.2.15 prefix=024 gateway=10.0.2.2\n",
            b"CYXIA_NETCFG v1 mode=static ipv4=10.0.2.15 prefix=31 gateway=10.0.2.2\n",
            b"CYXIA_NETCFG v1 mode=static ipv4=10.0.2.15 prefix=24 gateway=10.0.3.2\n",
            b"CYXIA_NETCFG v1 mode=static ipv4=0.0.0.0 prefix=24 gateway=10.0.2.2\n",
            b"CYXIA_NETCFG v1 mode=dhcp\x00\n",
            b"CYXIA_NETCFG v1 mode=dhcp \xff\n",
        ] {
            assert!(parse_v1(request).is_err(), "{request:?}");
        }
    }

    #[test]
    fn overlong_requests_are_rejected_by_the_fixed_bound() {
        let mut long = [b'a'; V1_MAX_BYTES + 1];
        long[V1_MAX_BYTES] = b'\n';
        assert_eq!(parse_v1(&long), Err(ConfigError::TooLong));
        // The longest valid static line is well inside the 128-byte bound.
        let (_, len) = encoded(Some(static_config()));
        assert!(len < V1_MAX_BYTES);
    }

    #[test]
    fn only_the_launch_authority_can_write() {
        let store = Store::new();
        for authority in [ConfigAuthority::None] {
            assert_eq!(
                store.write(authority, STATIC_LINE.as_bytes()),
                Err(Errno::Access)
            );
            assert_eq!(store.snapshot(), ConfigSnapshotV1::EMPTY);
        }
        assert_eq!(
            store.write(ConfigAuthority::NmShim, STATIC_LINE.as_bytes()),
            Ok(STATIC_LINE.len())
        );
        assert_eq!(store.snapshot().config, Some(static_config()));
    }

    #[test]
    fn accepted_writes_replace_the_proposal_and_bump_the_generation() {
        let store = Store::new();
        assert_eq!(store.snapshot(), ConfigSnapshotV1::EMPTY);
        let first = store.write(ConfigAuthority::NmShim, STATIC_LINE.as_bytes());
        assert_eq!(first, Ok(STATIC_LINE.len()));
        let after_first = store.snapshot();
        assert_eq!(after_first.generation, 1);
        assert_eq!(after_first.config, Some(static_config()));
        let second = store.write(ConfigAuthority::NmShim, DHCP_LINE.as_bytes());
        assert_eq!(second, Ok(DHCP_LINE.len()));
        let after_second = store.snapshot();
        assert_eq!(after_second.generation, 2);
        assert_eq!(after_second.config, Some(NetworkConfigV1::Dhcp));
        // A refused write must not change either field.
        assert_eq!(
            store.write(ConfigAuthority::None, STATIC_LINE.as_bytes()),
            Err(Errno::Access)
        );
        assert_eq!(
            store.write(ConfigAuthority::NmShim, b"garbage\n"),
            Err(Errno::Inval)
        );
        assert_eq!(store.snapshot(), after_second);
    }

    #[test]
    fn a_local_cell_round_trips_and_starts_empty() {
        let cell = Cell::new();
        assert_eq!(cell.read(), ConfigSnapshotV1::EMPTY);
        cell.publish(Some(NetworkConfigV1::Dhcp));
        let snap = cell.read();
        assert_eq!(snap.generation, 1);
        assert_eq!(snap.config, Some(NetworkConfigV1::Dhcp));
        cell.publish(Some(static_config()));
        assert_eq!(cell.read().config, Some(static_config()));
    }

    const CLEAR_LINE: &str = "CYXIA_NETCFG v1 mode=none\n";

    #[test]
    fn mode_none_is_a_canonical_clear_that_bumps_the_generation() {
        let store = Store::new();
        assert_eq!(
            store.write(ConfigAuthority::NmShim, DHCP_LINE.as_bytes()),
            Ok(DHCP_LINE.len())
        );
        let before = store.snapshot();
        assert_eq!(
            store.write(ConfigAuthority::NmShim, CLEAR_LINE.as_bytes()),
            Ok(CLEAR_LINE.len())
        );
        let cleared = store.snapshot();
        assert_eq!(cleared.config, None);
        assert_eq!(cleared.generation, before.generation + 1);
        // The cleared proposal re-encodes to the canonical mode=none read line.
        let (out, len) = encoded(cleared.config);
        assert_eq!(&out[..len], CLEAR_LINE.as_bytes());

        // A clear needs the same kernel authority, and non-canonical spellings
        // are refused without changing the store.
        assert_eq!(
            store.write(ConfigAuthority::None, CLEAR_LINE.as_bytes()),
            Err(Errno::Access)
        );
        for bad in [
            &b"CYXIA_NETCFG v1 mode=none"[..],
            b"CYXIA_NETCFG v1 mode=none \n",
            b"CYXIA_NETCFG v1 mode=None\n",
        ] {
            assert_eq!(store.write(ConfigAuthority::NmShim, bad), Err(Errno::Inval));
        }
        assert_eq!(store.snapshot(), cleared);

        // After a clear, a new static/dhcp proposal is accepted again.
        assert_eq!(
            store.write(ConfigAuthority::NmShim, DHCP_LINE.as_bytes()),
            Ok(DHCP_LINE.len())
        );
        assert_eq!(store.snapshot().config, Some(NetworkConfigV1::Dhcp));
    }

    #[test]
    fn boot_record_distinguishes_absent_from_explicit_none() {
        let mut fs = FileSystem::new();
        assert_eq!(read_boot_record(&mut fs), BootRecordV1::Absent);
        fs.mkdir(FsPath::resolve(FsPath::ROOT, "/proc").unwrap())
            .unwrap();
        fs.mkdir(FsPath::resolve(FsPath::ROOT, "/proc/cyxia").unwrap())
            .unwrap();
        write_boot_record(&mut fs, None).unwrap();
        assert_eq!(read_boot_record(&mut fs), BootRecordV1::Config(None));
        write_boot_record(&mut fs, Some(static_config())).unwrap();
        assert_eq!(
            read_boot_record(&mut fs),
            BootRecordV1::Config(Some(static_config()))
        );
        write_boot_record(&mut fs, Some(NetworkConfigV1::Dhcp)).unwrap();
        assert_eq!(
            read_boot_record(&mut fs),
            BootRecordV1::Config(Some(NetworkConfigV1::Dhcp))
        );
        // Corrupt shadow bytes are not a proposal; the boot caller fails closed.
        let path = FsPath::resolve(FsPath::ROOT, BOOT_RECORD_PATH).unwrap();
        fs.write(path, b"CYXIA_NETCFG v1 mode=dhcp\n\nextra", false)
            .unwrap();
        assert_eq!(read_boot_record(&mut fs), BootRecordV1::Invalid);
    }

    #[test]
    fn install_boot_publishes_a_generation_so_none_is_not_empty() {
        let store = Store::new();
        let installed = store.install_boot(None);
        assert_ne!(installed, ConfigSnapshotV1::EMPTY);
        assert_eq!(installed.generation, 1);
        assert_eq!(installed.config, None);
        let replaced = store.install_boot(Some(static_config()));
        assert_eq!(replaced.generation, 2);
        assert_eq!(replaced.config, Some(static_config()));
        assert_eq!(
            store.write(ConfigAuthority::NmShim, DHCP_LINE.as_bytes()),
            Ok(DHCP_LINE.len())
        );
        assert_eq!(store.snapshot().config, Some(NetworkConfigV1::Dhcp));
    }
}
