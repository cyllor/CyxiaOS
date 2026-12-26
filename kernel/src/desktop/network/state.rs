//! Read-only `CYXIA_NET v1` state: one CPU0-published seqlock mirror and a
//! pure bounded formatter. Observation only: reading grants no socket,
//! device, configuration or other authority and never takes the CPU0 gate.
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU64, Ordering, fence};

/// The complete encoded line, including its single trailing `\n`.
pub const V1_MAX_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SourceKind {
    None = 0,
    Static = 1,
    Dhcp = 2,
    Loopback = 3,
}

/// Administrative link state kept outside the frozen v1 line.
/// `Disconnected` is encoded as `stack=ready device=... ipv4=none source=none
/// dhcp=none` (a present stack with no selected source). It is never
/// `stack=absent` and never an address/connection success. A v1 schema change
/// is intentionally avoided: existing readers reject unknown fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    Up,
    Disconnected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DhcpPhase {
    None = 0,
    Pending = 1,
    Assigned = 2,
    Failed = 3,
}

/// A coherent point-in-time view. `stack` is "an initialized F07 service
/// exists"; `device` is "a physical transport is attached". Loopback is not a
/// device, and a pending/failed DHCP lease is never reported as an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotV1 {
    pub stack: bool,
    pub device: bool,
    pub ipv4: Option<[u8; 4]>,
    pub prefix: Option<u8>,
    pub gateway: Option<[u8; 4]>,
    pub source: SourceKind,
    pub dhcp: DhcpPhase,
    pub endpoints: u32,
    pub active: u32,
    pub pending: u32,
    pub draining: u32,
    pub denied: u64,
}

impl SnapshotV1 {
    pub const ABSENT: Self = Self {
        stack: false,
        device: false,
        ipv4: None,
        prefix: None,
        gateway: None,
        source: SourceKind::None,
        dhcp: DhcpPhase::None,
        endpoints: 0,
        active: 0,
        pending: 0,
        draining: 0,
        denied: 0,
    };

    /// Encode the frozen v1 line into `out[..len]`. Values are typed (numbers,
    /// checked IPv4 octets and closed enums), so no input can spell a newline,
    /// a space or another field. The longest possible line is 237 bytes
    /// including the trailing newline; 256 is a hard upper bound.
    pub fn encode_v1(&self, out: &mut [u8; V1_MAX_BYTES]) -> usize {
        let mut encoder = Encoder { out, len: 0 };
        let _ = self.encode_into(&mut encoder);
        debug_assert!(encoder.len <= V1_MAX_BYTES);
        encoder.len
    }

    fn encode_into(&self, out: &mut Encoder<'_>) -> fmt::Result {
        out.write_str("CYXIA_NET v1 stack=")?;
        out.write_str(if self.stack { "ready" } else { "absent" })?;
        out.write_str(" device=")?;
        out.write_str(if !self.device {
            "absent"
        } else if cfg!(feature = "fusion-e1000e") {
            "e1000e"
        } else {
            "virtio-net"
        })?;
        out.write_str(" ipv4=")?;
        match self.ipv4 {
            Some(ip) => write!(out, "{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])?,
            None => out.write_str("none")?,
        }
        out.write_str(" prefix=")?;
        match self.prefix {
            Some(prefix) => write!(out, "{prefix}")?,
            None => out.write_str("none")?,
        }
        out.write_str(" gateway=")?;
        match self.gateway {
            Some(gateway) => write!(
                out,
                "{}.{}.{}.{}",
                gateway[0], gateway[1], gateway[2], gateway[3]
            )?,
            None => out.write_str("none")?,
        }
        out.write_str(" source=")?;
        out.write_str(match self.source {
            SourceKind::None => "none",
            SourceKind::Static => "static",
            SourceKind::Dhcp => "dhcp",
            SourceKind::Loopback => "loopback",
        })?;
        out.write_str(" dhcp=")?;
        out.write_str(match self.dhcp {
            DhcpPhase::None => "none",
            DhcpPhase::Pending => "pending",
            DhcpPhase::Assigned => "assigned",
            DhcpPhase::Failed => "failed",
        })?;
        write!(
            out,
            " endpoints={} active={} pending={} draining={} denied={}\n",
            self.endpoints, self.active, self.pending, self.draining, self.denied
        )
    }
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

const FLAG_STACK: u64 = 1 << 0;
const FLAG_DEVICE: u64 = 1 << 1;
const FLAG_IPV4: u64 = 1 << 2;
const FLAG_PREFIX: u64 = 1 << 3;
const FLAG_GATEWAY: u64 = 1 << 4;
const SOURCE_SHIFT: u32 = 8;
const DHCP_SHIFT: u32 = 12;

fn flags_of(snapshot: &SnapshotV1) -> u64 {
    let mut flags = 0u64;
    if snapshot.stack {
        flags |= FLAG_STACK;
    }
    if snapshot.device {
        flags |= FLAG_DEVICE;
    }
    if snapshot.ipv4.is_some() {
        flags |= FLAG_IPV4;
    }
    if snapshot.prefix.is_some() {
        flags |= FLAG_PREFIX;
    }
    if snapshot.gateway.is_some() {
        flags |= FLAG_GATEWAY;
    }
    flags
        | (u64::from(snapshot.source as u8) << SOURCE_SHIFT)
        | (u64::from(snapshot.dhcp as u8) << DHCP_SHIFT)
}

fn ipv4_word(address: Option<[u8; 4]>) -> u64 {
    address.map_or(0, |ip| u64::from(u32::from_be_bytes(ip)))
}

/// The one any-CPU-readable mirror. Every field is an atomic word so a reader
/// can never observe a Rust data race. `seq` is even outside a publication and
/// odd while one is in flight; only CPU0 (under the existing foreground guard)
/// calls `publish`. All payload stores are relaxed and ordered by the
/// release/acquire fences around the sequence counter.
struct Cell {
    seq: AtomicU64,
    flags: AtomicU64,
    ipv4: AtomicU64,
    prefix: AtomicU64,
    gateway: AtomicU64,
    endpoints: AtomicU64,
    active: AtomicU64,
    pending: AtomicU64,
    draining: AtomicU64,
    denied: AtomicU64,
}

impl Cell {
    const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            flags: AtomicU64::new(0),
            ipv4: AtomicU64::new(0),
            prefix: AtomicU64::new(0),
            gateway: AtomicU64::new(0),
            endpoints: AtomicU64::new(0),
            active: AtomicU64::new(0),
            pending: AtomicU64::new(0),
            draining: AtomicU64::new(0),
            denied: AtomicU64::new(0),
        }
    }

    fn publish(&self, snapshot: &SnapshotV1) {
        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        self.flags.store(flags_of(snapshot), Ordering::Relaxed);
        self.ipv4.store(ipv4_word(snapshot.ipv4), Ordering::Relaxed);
        self.prefix
            .store(snapshot.prefix.map_or(0, u64::from), Ordering::Relaxed);
        self.gateway
            .store(ipv4_word(snapshot.gateway), Ordering::Relaxed);
        self.endpoints
            .store(u64::from(snapshot.endpoints), Ordering::Relaxed);
        self.active
            .store(u64::from(snapshot.active), Ordering::Relaxed);
        self.pending
            .store(u64::from(snapshot.pending), Ordering::Relaxed);
        self.draining
            .store(u64::from(snapshot.draining), Ordering::Relaxed);
        self.denied.store(snapshot.denied, Ordering::Relaxed);
        fence(Ordering::Release);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
    }

    fn read(&self) -> SnapshotV1 {
        loop {
            let before = self.seq.load(Ordering::Acquire);
            if before & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let flags = self.flags.load(Ordering::Relaxed);
            let ipv4 = self.ipv4.load(Ordering::Relaxed);
            let prefix = self.prefix.load(Ordering::Relaxed);
            let gateway = self.gateway.load(Ordering::Relaxed);
            let endpoints = self.endpoints.load(Ordering::Relaxed);
            let active = self.active.load(Ordering::Relaxed);
            let pending = self.pending.load(Ordering::Relaxed);
            let draining = self.draining.load(Ordering::Relaxed);
            let denied = self.denied.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let after = self.seq.load(Ordering::Acquire);
            if before != after {
                core::hint::spin_loop();
                continue;
            }
            let source = match (flags >> SOURCE_SHIFT) & 0xf {
                1 => SourceKind::Static,
                2 => SourceKind::Dhcp,
                3 => SourceKind::Loopback,
                _ => SourceKind::None,
            };
            let dhcp = match (flags >> DHCP_SHIFT) & 0xf {
                1 => DhcpPhase::Pending,
                2 => DhcpPhase::Assigned,
                3 => DhcpPhase::Failed,
                _ => DhcpPhase::None,
            };
            return SnapshotV1 {
                stack: flags & FLAG_STACK != 0,
                device: flags & FLAG_DEVICE != 0,
                ipv4: (flags & FLAG_IPV4 != 0).then(|| (ipv4 as u32).to_be_bytes()),
                prefix: (flags & FLAG_PREFIX != 0).then(|| prefix as u8),
                gateway: (flags & FLAG_GATEWAY != 0).then(|| (gateway as u32).to_be_bytes()),
                source,
                dhcp,
                endpoints: endpoints as u32,
                active: active as u32,
                pending: pending as u32,
                draining: draining as u32,
                denied,
            };
        }
    }
}

static PUBLISHED: Cell = Cell::new();

/// Read the latest complete snapshot from any CPU. This only loads atomics:
/// it never takes the CPU0/BUSY foreground gate and cannot return `Errno`.
pub fn snapshot_v1() -> SnapshotV1 {
    PUBLISHED.read()
}

/// Publish from the CPU0 owner only (the existing `runtime::with` guard).
pub(crate) fn publish_v1(snapshot: &SnapshotV1) {
    PUBLISHED.publish(snapshot);
}

/// Read-only DHCPv4 DNS-server observation (`CYXIA_NETDNS v1`). It is a
/// *separate* line and schema: the frozen `CYXIA_NET v1` bytes, field order
/// and length stay exactly as they were. The servers are only what an
/// accepted DHCPv4 lease carried (at most three, in lease order); this line
/// does not promise that name resolution works, that TCP succeeds or that
/// the internet is reachable, and no connectivity verdict is derived from it.
///
/// Consumer API (lane4 resolver / diagnostics): `state::dns_snapshot_v1()`
/// from any CPU (atomics only, never takes the CPU0/BUSY gate), then
/// `servers()` for the active `&[[u8; 4]]` slice. An empty slice means "no
/// DHCP DNS was learned", not "DNS works".
///
/// Connectivity evaluation (deliberate no-op): NetworkManager `Connectivity`
/// stays Unknown (0) with connectivity-check disabled. Its FULL/LIMITED/
/// PORTAL values are verdicts from an HTTP connectivity-check URI, not from
/// DNS resolution or a TCP connect. This slice adds no probe and changes no
/// shim property; a populated DNS list is not a connectivity claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsSnapshotV1 {
    /// Number of valid entries in `servers` (0..=3).
    pub count: u8,
    pub servers: [[u8; 4]; 3],
}

impl DnsSnapshotV1 {
    pub const NONE: Self = Self {
        count: 0,
        servers: [[0; 4]; 3],
    };

    /// Copy per-order from the TcpSet DHCP server slice, keeping at most 3.
    pub fn from_servers(servers: &[[u8; 4]]) -> Self {
        let mut snapshot = Self::NONE;
        let count = servers.len().min(3);
        snapshot.count = count as u8;
        snapshot.servers[..count].copy_from_slice(&servers[..count]);
        snapshot
    }

    /// The active prefix in DHCP-provided order (never more than 3).
    pub fn servers(&self) -> &[[u8; 4]] {
        &self.servers[..usize::from(self.count).min(3)]
    }

    /// Encode `CYXIA_NETDNS v1 count=N[ server=A.B.C.D ...]\n`. Typed values
    /// only, so no input can add a field, a newline or a control byte.
    pub fn encode_v1(&self, out: &mut [u8; V1_MAX_BYTES]) -> usize {
        let mut encoder = Encoder { out, len: 0 };
        let count = usize::from(self.count).min(3);
        let _ = write!(&mut encoder, "CYXIA_NETDNS v1 count={count}");
        for server in &self.servers[..count] {
            let _ = write!(
                &mut encoder,
                " server={}.{}.{}.{}",
                server[0], server[1], server[2], server[3]
            );
        }
        let _ = encoder.write_str("\n");
        debug_assert!(encoder.len <= V1_MAX_BYTES);
        encoder.len
    }
}

struct DnsCell {
    seq: AtomicU64,
    count: AtomicU64,
    servers: [AtomicU64; 3],
}

impl DnsCell {
    const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            count: AtomicU64::new(0),
            servers: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
        }
    }

    fn publish(&self, snapshot: &DnsSnapshotV1) {
        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        self.count
            .store(u64::from(snapshot.count).min(3), Ordering::Relaxed);
        for (word, server) in self.servers.iter().zip(snapshot.servers.iter()) {
            word.store(u64::from(u32::from_be_bytes(*server)), Ordering::Relaxed);
        }
        fence(Ordering::Release);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
    }

    fn read(&self) -> DnsSnapshotV1 {
        loop {
            let before = self.seq.load(Ordering::Acquire);
            if before & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let count = self.count.load(Ordering::Relaxed);
            let first = self.servers[0].load(Ordering::Relaxed);
            let second = self.servers[1].load(Ordering::Relaxed);
            let third = self.servers[2].load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let after = self.seq.load(Ordering::Acquire);
            if before != after {
                core::hint::spin_loop();
                continue;
            }
            return DnsSnapshotV1 {
                count: count.min(3) as u8,
                servers: [
                    (first as u32).to_be_bytes(),
                    (second as u32).to_be_bytes(),
                    (third as u32).to_be_bytes(),
                ],
            };
        }
    }
}

static PUBLISHED_DNS: DnsCell = DnsCell::new();

/// The latest accepted-lease DNS list from any CPU (atomics only). The
/// resolver/diagnostic consumers use this; no CPU0 gate is taken.
pub fn dns_snapshot_v1() -> DnsSnapshotV1 {
    PUBLISHED_DNS.read()
}

/// Publish from the CPU0 owner only (the existing `runtime::with` guard).
pub(crate) fn publish_dns_v1(snapshot: &DnsSnapshotV1) {
    PUBLISHED_DNS.publish(snapshot);
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABSENT: &str = "CYXIA_NET v1 stack=absent device=absent ipv4=none prefix=none gateway=none source=none dhcp=none endpoints=0 active=0 pending=0 draining=0 denied=0\n";
    const WIRED: &str = "CYXIA_NET v1 stack=ready device=virtio-net ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 source=static dhcp=none endpoints=2 active=1 pending=0 draining=0 denied=3\n";
    const DHCP: &str = "CYXIA_NET v1 stack=ready device=virtio-net ipv4=192.168.0.42 prefix=24 gateway=192.168.0.1 source=dhcp dhcp=assigned endpoints=0 active=0 pending=0 draining=0 denied=0\n";

    fn line(snapshot: &SnapshotV1) -> ([u8; V1_MAX_BYTES], usize) {
        let mut out = [0u8; V1_MAX_BYTES];
        let len = snapshot.encode_v1(&mut out);
        (out, len)
    }

    #[test]
    fn absent_is_exact_and_absent_by_default() {
        assert_eq!(snapshot_v1(), SnapshotV1::ABSENT);
        let (out, len) = line(&SnapshotV1::ABSENT);
        assert_eq!(&out[..len], ABSENT.as_bytes());
        assert_eq!(len, ABSENT.len());
    }

    #[test]
    fn static_wired_snapshot_is_exact() {
        let snapshot = SnapshotV1 {
            stack: true,
            device: true,
            ipv4: Some([10, 0, 2, 15]),
            prefix: Some(24),
            gateway: Some([10, 0, 2, 2]),
            source: SourceKind::Static,
            dhcp: DhcpPhase::None,
            endpoints: 2,
            active: 1,
            pending: 0,
            draining: 0,
            denied: 3,
        };
        let (out, len) = line(&snapshot);
        assert_eq!(&out[..len], WIRED.as_bytes());
        assert_eq!(len, WIRED.len());
    }

    #[test]
    fn dhcp_assigned_has_address_and_keeps_state() {
        let snapshot = SnapshotV1 {
            stack: true,
            device: true,
            ipv4: Some([192, 168, 0, 42]),
            prefix: Some(24),
            gateway: Some([192, 168, 0, 1]),
            source: SourceKind::Dhcp,
            dhcp: DhcpPhase::Assigned,
            ..SnapshotV1::ABSENT
        };
        let (out, len) = line(&snapshot);
        assert_eq!(&out[..len], DHCP.as_bytes());
    }

    #[test]
    fn dhcp_pending_has_no_address_and_never_says_connected() {
        let snapshot = SnapshotV1 {
            stack: true,
            device: true,
            source: SourceKind::Dhcp,
            dhcp: DhcpPhase::Pending,
            ..SnapshotV1::ABSENT
        };
        let (out, len) = line(&snapshot);
        assert!(
            core::str::from_utf8(&out[..len])
                .unwrap()
                .contains(" ipv4=none prefix=none gateway=none source=dhcp dhcp=pending ")
        );
    }

    #[test]
    fn loopback_stack_is_not_a_device() {
        let snapshot = SnapshotV1 {
            stack: true,
            source: SourceKind::Loopback,
            ..SnapshotV1::ABSENT
        };
        let (out, len) = line(&snapshot);
        let text = core::str::from_utf8(&out[..len]).unwrap();
        assert!(text.contains(" stack=ready device=absent ipv4=none "));
        assert!(text.contains(" source=loopback dhcp=none "));
    }

    #[test]
    fn maximal_line_fits_256_and_has_no_extra_newline_or_controls() {
        let snapshot = SnapshotV1 {
            stack: true,
            device: true,
            ipv4: Some([255, 255, 255, 255]),
            prefix: Some(32),
            gateway: Some([255, 255, 255, 255]),
            source: SourceKind::Loopback,
            dhcp: DhcpPhase::Assigned,
            endpoints: u32::MAX,
            active: u32::MAX,
            pending: u32::MAX,
            draining: u32::MAX,
            denied: u64::MAX,
        };
        let (out, len) = line(&snapshot);
        assert!(len <= V1_MAX_BYTES);
        assert_eq!(len, 234);
        assert_eq!(out[len - 1], b'\n');
        assert_eq!(out[..len].iter().filter(|b| **b == b'\n').count(), 1);
        assert!(!out[..len].contains(&b'\r'));
        assert!(out[..len - 1].iter().all(|b| (0x20..=0x7e).contains(b)));
        assert_eq!(&out[len..], &[0u8; V1_MAX_BYTES - 234]);
        // `prefix=none` and `stack=absent` are longer than their present
        // spellings; the absolute struct maximum (even for an inconsistent
        // combination) is 237 bytes and still below V1_MAX_BYTES.
        let worst = SnapshotV1 {
            stack: false,
            device: true,
            ipv4: Some([255, 255, 255, 255]),
            prefix: None,
            gateway: Some([255, 255, 255, 255]),
            source: SourceKind::Loopback,
            dhcp: DhcpPhase::Assigned,
            endpoints: u32::MAX,
            active: u32::MAX,
            pending: u32::MAX,
            draining: u32::MAX,
            denied: u64::MAX,
        };
        let (_, worst_len) = line(&worst);
        assert_eq!(worst_len, 237);
    }

    #[test]
    fn every_enum_value_stays_on_one_ascii_line() {
        for source in [
            SourceKind::None,
            SourceKind::Static,
            SourceKind::Dhcp,
            SourceKind::Loopback,
        ] {
            for dhcp in [
                DhcpPhase::None,
                DhcpPhase::Pending,
                DhcpPhase::Assigned,
                DhcpPhase::Failed,
            ] {
                let snapshot = SnapshotV1 {
                    stack: true,
                    device: true,
                    ipv4: Some([1, 2, 3, 4]),
                    prefix: Some(24),
                    gateway: Some([1, 2, 3, 1]),
                    source,
                    dhcp,
                    ..SnapshotV1::ABSENT
                };
                let (out, len) = line(&snapshot);
                assert_eq!(out[len - 1], b'\n');
                assert_eq!(out[..len].iter().filter(|b| **b == b'\n').count(), 1);
                assert!(!out[..len].contains(&b'\r'));
                assert!(out[..len - 1].iter().all(|b| (0x20..=0x7e).contains(b)));
            }
        }
    }

    #[test]
    fn local_cell_round_trips_and_starts_absent() {
        let cell = Cell::new();
        assert_eq!(cell.read(), SnapshotV1::ABSENT);
        let snapshot = SnapshotV1 {
            stack: true,
            device: true,
            ipv4: Some([203, 0, 113, 7]),
            prefix: Some(24),
            gateway: Some([203, 0, 113, 1]),
            source: SourceKind::Dhcp,
            dhcp: DhcpPhase::Assigned,
            endpoints: 32,
            active: 16,
            pending: 4,
            draining: 2,
            denied: u64::MAX,
        };
        cell.publish(&snapshot);
        assert_eq!(cell.read(), snapshot);
    }

    #[test]
    fn seqlock_never_tears_between_two_publications() {
        let cell = Cell::new();
        let a = SnapshotV1 {
            stack: true,
            device: true,
            ipv4: Some([10, 0, 2, 15]),
            prefix: Some(24),
            gateway: Some([10, 0, 2, 2]),
            source: SourceKind::Static,
            dhcp: DhcpPhase::None,
            endpoints: 1,
            active: 1,
            pending: 0,
            draining: 0,
            denied: 0,
        };
        let b = SnapshotV1 {
            stack: true,
            device: true,
            ipv4: Some([192, 168, 1, 9]),
            prefix: Some(30),
            gateway: Some([192, 168, 1, 1]),
            source: SourceKind::Dhcp,
            dhcp: DhcpPhase::Assigned,
            endpoints: 3,
            active: 2,
            pending: 1,
            draining: 0,
            denied: 7,
        };
        cell.publish(&a);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for i in 0..200_000u32 {
                    cell.publish(if i & 1 == 0 { &a } else { &b });
                }
            });
            for _ in 0..200_000u32 {
                let seen = cell.read();
                assert!(seen == a || seen == b);
            }
        });
    }

    #[test]
    fn dns_snapshot_is_a_separate_schema_with_count_and_ordered_servers() {
        assert_eq!(DnsSnapshotV1::NONE.count, 0);
        assert!(DnsSnapshotV1::NONE.servers().is_empty());
        let dns = DnsSnapshotV1::from_servers(&[[10, 0, 2, 3], [1, 1, 1, 1]]);
        let mut out = [0u8; V1_MAX_BYTES];
        let len = dns.encode_v1(&mut out);
        assert_eq!(
            &out[..len],
            b"CYXIA_NETDNS v1 count=2 server=10.0.2.3 server=1.1.1.1\n"
        );
        assert_eq!(DnsSnapshotV1::NONE.encode_v1(&mut out), 24);
        assert_eq!(&out[..24], b"CYXIA_NETDNS v1 count=0\n");
        // The frozen CYXIA_NET v1 line is not changed by the DNS observation.
        let mut state = [0u8; V1_MAX_BYTES];
        let n = SnapshotV1::ABSENT.encode_v1(&mut state);
        assert_eq!(&state[..n], ABSENT.as_bytes());
        assert!(
            !core::str::from_utf8(&state[..n])
                .unwrap()
                .contains("NETDNS")
        );
        // A DNS line always has exactly one trailing newline and ascii bytes.
        let text = core::str::from_utf8(&out[..len]).unwrap();
        assert!(text.ends_with("\n") && !text.contains('\r'));
    }

    #[test]
    fn dns_snapshot_from_servers_keeps_at_most_three_in_order() {
        let more = [[10, 0, 2, 3], [10, 0, 2, 4], [10, 0, 2, 5], [10, 0, 2, 6]];
        let dns = DnsSnapshotV1::from_servers(&more);
        assert_eq!(dns.count, 3);
        assert_eq!(dns.servers(), &more[..3]);
        let mut out = [0u8; V1_MAX_BYTES];
        let len = dns.encode_v1(&mut out);
        let text = core::str::from_utf8(&out[..len]).unwrap();
        assert!(text.starts_with("CYXIA_NETDNS v1 count=3 server=10.0.2.3 "));
        assert!(!text.contains("10.0.2.6"));
    }

    #[test]
    fn dns_cell_round_trips_and_starts_empty() {
        let cell = DnsCell::new();
        assert_eq!(cell.read(), DnsSnapshotV1::NONE);
        let one = DnsSnapshotV1::from_servers(&[[192, 168, 0, 1]]);
        cell.publish(&one);
        assert_eq!(cell.read(), one);
        let none = DnsSnapshotV1::NONE;
        cell.publish(&none);
        assert_eq!(cell.read(), none);
    }
}
