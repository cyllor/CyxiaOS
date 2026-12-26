use super::backend::{Backend, SLOTS};
use super::config::NetworkConfigV1;
use super::state::{DhcpPhase, DnsSnapshotV1, LinkState, SnapshotV1, SourceKind};
use cyxia_net_transport::{
    device::Port,
    tcp_set::{AddressSource, DatagramScope, DhcpState, NetConfig, QEMU_DNS_SERVER, TcpSet},
};
#[cfg(any(
    feature = "openssh-server",
    feature = "v0303-cosmic-net-internet",
    feature = "udp"
))]
use cyxia_net_transport::{
    dns::{Answer, DnsError, RetryPolicy},
    dns_udp,
};
use cyxia_posix::{
    Errno,
    inet::{Endpoint, Handle, InetSockets, MAX_INET_ENDPOINTS, SOCK_DGRAM, SOCK_STREAM},
};

/// Issued only by trusted kernel launch policy. UID values and user-supplied
/// socket arguments cannot construct or upgrade this authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeNetAuthority {
    None,
    LoopbackProbe,
    SshServer,
    /// Trusted loopback-only datagram diagnostic entry. It cannot create TCP
    /// sockets or reach non-loopback peers.
    LoopbackDatagram,
    /// Trusted DNS-only internet datagram client. The destination policy admits
    /// only port 53 at an acquired DHCP resolver or the QEMU resolver 10.0.2.3;
    /// source ports are kernel-chosen ephemeral ports.
    InternetDatagram,
    /// Trusted `net-web-probe` internet client: general IPv4 TCP (bind,
    /// listen, connect, accept) and general IPv4 unicast UDP. It is not the
    /// SSH server or loopback-probe role.
    InternetClient,
}

/// At most three DHCP-provided DNS servers are recorded (DnsSnapshotV1).
#[cfg(any(
    feature = "openssh-server",
    feature = "v0303-cosmic-net-internet",
    feature = "udp"
))]
const MAX_DNS_FAILOVER_SERVERS: usize = 3;
/// Hard ceiling on resolver send attempts across all failover servers:
/// three servers x `dns::MAX_ATTEMPTS` (4) = 12.
#[cfg(any(
    feature = "openssh-server",
    feature = "v0303-cosmic-net-internet",
    feature = "udp"
))]
const MAX_DNS_FAILOVER_ATTEMPTS: usize =
    MAX_DNS_FAILOVER_SERVERS * cyxia_net_transport::dns::MAX_ATTEMPTS as usize;

#[derive(Clone, Copy)]
struct Authorization {
    owner: u32,
    raw: u64,
    authority: NativeNetAuthority,
    generation: u64,
    peer: Option<Endpoint>,
}

/// Project kernel authorities onto the transport destination envelope.
/// InternetDatagram stays DNS-only; InternetClient is the trusted superset
/// granted general IPv4 unicast UDP alongside its general IPv4 TCP. Other
/// authorities and ordinary processes never acquire a datagram scope.
fn datagram_scope(authority: NativeNetAuthority) -> Option<DatagramScope> {
    match authority {
        NativeNetAuthority::LoopbackDatagram => Some(DatagramScope::LoopbackOnly),
        NativeNetAuthority::InternetDatagram => Some(DatagramScope::InternetDns),
        NativeNetAuthority::InternetClient => Some(DatagramScope::InternetGeneral),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Status {
    pub initialized: bool,
    pub physical: bool,
    pub ipv4: Option<[u8; 4]>,
    pub prefix: Option<u8>,
    pub gateway: Option<[u8; 4]>,
    /// How the address was obtained. A live Service reports its builder
    /// outcome; `None` belongs only to the absent v1 snapshot.
    pub source: SourceKind,
    pub dhcp: DhcpPhase,
    pub endpoints: usize,
    pub active: usize,
    pub pending: usize,
    pub draining: usize,
    pub denied: u64,
    pub turns: u64,
    pub frames: u64,
    /// Administrative link state: `Up` means a source is selected (a DHCP
    /// lease may still be pending); `Disconnected` has no source and refuses
    /// new sockets. This is not a claim of IP reachability.
    pub link: LinkState,
    /// Monotonic state-machine epoch; changes on every accepted
    /// disconnect/apply transition (and never on a rejected config).
    pub generation: u64,
    /// Errno of the last failed apply; cleared by a successful transition.
    pub last_error: Option<Errno>,
    /// DHCPv4-provided DNS servers (<=3, in lease order). Observation only;
    /// empty means no lease-supplied DNS was learned. Not part of the frozen
    /// CYXIA_NET v1 line: exposed separately by `/proc/cyxia/network-dns`.
    pub dns: DnsSnapshotV1,
}

impl Status {
    /// Project the observation-only status into the public v1 snapshot shape.
    /// The counters are bounded by the inet endpoint/slot tables, so the u32
    /// cast is total in this build (u32::MAX is the saturation fallback).
    pub fn snapshot_v1(&self) -> SnapshotV1 {
        SnapshotV1 {
            stack: self.initialized,
            device: self.physical,
            ipv4: self.ipv4,
            prefix: self.prefix,
            gateway: self.gateway,
            source: self.source,
            dhcp: self.dhcp,
            endpoints: u32::try_from(self.endpoints).unwrap_or(u32::MAX),
            active: u32::try_from(self.active).unwrap_or(u32::MAX),
            pending: u32::try_from(self.pending).unwrap_or(u32::MAX),
            draining: u32::try_from(self.draining).unwrap_or(u32::MAX),
            denied: self.denied,
        }
    }
}

#[cfg(any(
    feature = "openssh-server",
    feature = "v0303-cosmic-net-internet",
    feature = "udp"
))]
fn dns_failover_continues(error: DnsError) -> bool {
    !matches!(
        error,
        DnsError::Policy | DnsError::NoResolver | DnsError::Entropy | DnsError::Rcode(3)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use cyxia_net_transport::device::{self, MTU};
    use cyxia_net_transport::tcp_set::{
        AddressSource, Link, NetConfig, SLOT_BUFFER_SIZE, SocketStorage,
    };

    struct NoNic;
    impl Port for NoNic {
        fn send(&mut self, _frame: &[u8]) -> Result<(), device::Error> {
            Err(device::Error::WouldBlock)
        }
        fn receive(&mut self, _out: &mut [u8; MTU]) -> Result<Option<usize>, device::Error> {
            Ok(None)
        }
    }

    struct Sink;
    impl Port for Sink {
        fn send(&mut self, _frame: &[u8]) -> Result<(), device::Error> {
            Ok(())
        }
        fn receive(&mut self, _out: &mut [u8; MTU]) -> Result<Option<usize>, device::Error> {
            Ok(None)
        }
    }

    fn stack(source: AddressSource) -> TcpSet<'static, NoNic, SLOTS> {
        let buffers = || {
            vec![[0u8; SLOT_BUFFER_SIZE]; SLOTS]
                .leak()
                .try_into()
                .unwrap()
        };
        let storage = (0..=SLOTS)
            .map(|_| SocketStorage::EMPTY)
            .collect::<Vec<_>>()
            .leak()
            .try_into()
            .unwrap();
        TcpSet::new(
            NoNic,
            Link {
                mac: [2, 0, 0, 0, 0, 1],
                random_seed: 7,
            },
            source,
            0,
            buffers(),
            buffers(),
            storage,
        )
        .unwrap()
    }

    fn sink_stack(source: AddressSource) -> TcpSet<'static, Sink, SLOTS> {
        let buffers = || {
            vec![[0u8; SLOT_BUFFER_SIZE]; SLOTS]
                .leak()
                .try_into()
                .unwrap()
        };
        let storage = (0..=SLOTS)
            .map(|_| SocketStorage::EMPTY)
            .collect::<Vec<_>>()
            .leak()
            .try_into()
            .unwrap();
        TcpSet::new(
            Sink,
            Link {
                mac: [2, 0, 0, 0, 0, 1],
                random_seed: 7,
            },
            source,
            0,
            buffers(),
            buffers(),
            storage,
        )
        .unwrap()
    }

    #[test]
    fn static_status_exposes_prefix_gateway_and_source() {
        let config = NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 2]).unwrap();
        let service = Service::new(stack(AddressSource::Static(config)), true);
        let status = service.status();
        assert!(status.initialized);
        assert!(status.physical);
        assert_eq!(status.ipv4, Some([10, 0, 2, 15]));
        assert_eq!(status.prefix, Some(24));
        assert_eq!(status.gateway, Some([10, 0, 2, 2]));
        assert_eq!(status.source, SourceKind::Static);
        assert_eq!(status.dhcp, DhcpPhase::None);
        let snapshot = status.snapshot_v1();
        assert!(snapshot.stack);
        assert!(snapshot.device);
        assert_eq!(snapshot.source, SourceKind::Static);
        let mut out = [0u8; crate::network::state::V1_MAX_BYTES];
        let len = snapshot.encode_v1(&mut out);
        assert_eq!(
            &out[..len],
            b"CYXIA_NET v1 stack=ready device=virtio-net ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 source=static dhcp=none endpoints=0 active=0 pending=0 draining=0 denied=0\n"
        );
    }

    #[test]
    fn loopback_status_has_no_address_and_is_not_a_device() {
        let service = Service::new(stack(AddressSource::Loopback), false);
        let status = service.status();
        assert!(status.initialized);
        assert!(!status.physical);
        assert_eq!(status.ipv4, None);
        assert_eq!(status.prefix, None);
        assert_eq!(status.gateway, None);
        assert_eq!(status.source, SourceKind::Loopback);
        assert_eq!(status.dhcp, DhcpPhase::None);
        let snapshot = status.snapshot_v1();
        assert!(snapshot.stack);
        assert!(!snapshot.device);
        assert_eq!(snapshot.ipv4, None);
    }

    #[cfg(any(
        feature = "v0303-cosmic-net-dhcp",
        feature = "v0303-app-net",
        feature = "dhcpv4"
    ))]
    #[test]
    fn dhcp_status_is_pending_without_an_address_until_a_lease() {
        let service = Service::new(stack(AddressSource::Dhcp), true);
        let status = service.status();
        assert_eq!(status.source, SourceKind::Dhcp);
        assert_eq!(status.dhcp, DhcpPhase::Pending);
        assert_eq!(status.ipv4, None);
        assert_eq!(status.prefix, None);
        assert_eq!(status.gateway, None);
    }

    #[test]
    fn snapshot_projection_bounds_counters_and_keeps_observation_fields() {
        let status = Status {
            initialized: true,
            physical: true,
            ipv4: Some([192, 168, 0, 42]),
            prefix: Some(30),
            gateway: None,
            source: SourceKind::Dhcp,
            dhcp: DhcpPhase::Failed,
            endpoints: usize::MAX,
            active: usize::MAX,
            pending: usize::MAX,
            draining: usize::MAX,
            denied: u64::MAX,
            turns: 11,
            frames: 12,
            link: LinkState::Up,
            generation: 7,
            last_error: None,
            dns: DnsSnapshotV1::NONE,
        };
        let snapshot = status.snapshot_v1();
        assert_eq!(snapshot.endpoints, u32::MAX);
        assert_eq!(snapshot.active, u32::MAX);
        assert_eq!(snapshot.pending, u32::MAX);
        assert_eq!(snapshot.draining, u32::MAX);
        assert_eq!(snapshot.denied, u64::MAX);
        assert_eq!(snapshot.gateway, None);
        assert_eq!(snapshot.source, SourceKind::Dhcp);
        assert_eq!(snapshot.dhcp, DhcpPhase::Failed);
        let mut out = [0u8; crate::network::state::V1_MAX_BYTES];
        let len = snapshot.encode_v1(&mut out);
        assert!(len <= crate::network::state::V1_MAX_BYTES);
        assert!(
            core::str::from_utf8(&out[..len])
                .unwrap()
                .contains(" gateway=none source=dhcp dhcp=failed ")
        );
    }

    #[test]
    fn desktop_link_generation_fences_established_io_before_consuming_data() {
        let mut s = Service::new(stack(AddressSource::Loopback), false);
        let role = NativeNetAuthority::LoopbackProbe;
        let listener = s.socket(11, role).unwrap();
        let address = [127, 0, 0, 1];
        s.bind(11, listener, address, 8181).unwrap();
        s.listen(11, listener, 1).unwrap();
        let client = s.socket(22, role).unwrap();
        assert_eq!(s.connect(22, client, address, 8181), Err(Errno::Again));
        for i in 1..=10 {
            s.poll_turn(i);
        }
        let child = s.accept_for(11, listener, 33).unwrap();
        assert_eq!(s.write(33, child, b"pending"), Ok(7));
        for i in 11..=20 {
            s.poll_turn(i);
        }
        let mut out = [0; 7];
        s.generation += 1;
        assert_eq!(s.peek(22, client, &mut out), Err(Errno::Badf));
        assert_eq!(s.read(22, client, &mut out), Err(Errno::Badf));
        assert_eq!(s.write(33, child, b"denied"), Err(Errno::Badf));
        assert_eq!(out, [0; 7]);
        s.generation -= 1;
        let index = s.grant_index(22, client).unwrap();
        // A changed port on the same address must fail before peek or write.
        s.authorizations[index].as_mut().unwrap().peer = Some((address, 8182));
        assert_eq!(s.peek(22, client, &mut out), Err(Errno::Access));
        assert_eq!(s.read(22, client, &mut out), Err(Errno::Access));
        assert_eq!(s.write(22, client, b"denied"), Err(Errno::Access));
        assert_eq!(out, [0; 7]);
        s.authorizations[index].as_mut().unwrap().peer = Some((address, 8181));
        assert_eq!(s.read(22, client, &mut out), Ok(7));
        assert_eq!(out, *b"pending");
    }

    #[test]
    fn desktop_link_generation_exhaustion_preserves_current_endpoints_and_allows_shutdown() {
        let old = NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 2]).unwrap();
        let mut s = Service::new(sink_stack(AddressSource::Static(old)), true);
        s.generation = u64::MAX - 1;
        let h = s.socket(1, NativeNetAuthority::LoopbackProbe).unwrap();
        assert_eq!(s.apply(AddressSource::Static(old), 1), Err(Errno::Overflow));
        assert_eq!(s.socket_kind(1, h), Ok(SOCK_STREAM));
        assert_eq!(s.disconnect(2), Ok(u64::MAX));
        assert_eq!(s.socket_kind(1, h), Err(Errno::Badf));
        assert_eq!(s.apply(AddressSource::Static(old), 3), Err(Errno::Overflow));
        assert_eq!(s.status().link, LinkState::Disconnected);
    }

    #[test]
    fn disconnect_invalidates_endpoints_and_snapshot_has_no_address() {
        let config = NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 2]).unwrap();
        let mut service = Service::new(sink_stack(AddressSource::Static(config)), true);
        let handle = service
            .socket(11, NativeNetAuthority::LoopbackProbe)
            .unwrap();
        assert_eq!(service.status().endpoints, 1);
        let before = service.status().generation;
        assert_eq!(service.disconnect(10), Ok(before + 1));

        let status = service.status();
        assert_eq!(status.link, LinkState::Disconnected);
        assert!(status.initialized);
        assert!(status.physical);
        assert_eq!(status.ipv4, None);
        assert_eq!(status.prefix, None);
        assert_eq!(status.gateway, None);
        assert_eq!(status.source, SourceKind::None);
        assert_eq!(status.dhcp, DhcpPhase::None);
        assert_eq!(status.endpoints, 0);
        assert_eq!(status.generation, before + 1);
        assert_eq!(status.last_error, None);
        assert_eq!(service.status().denied, 0);
        assert_eq!(
            service.socket(11, NativeNetAuthority::LoopbackProbe),
            Err(Errno::Netunreach)
        );
        // The old raw handle is no longer authorized (generation bumped).
        assert_eq!(
            service.bind(11, handle, [127, 0, 0, 1], 0),
            Err(Errno::Badf)
        );
        // Repeated disconnect is idempotent and does not bump the epoch.
        assert_eq!(service.disconnect(11), Ok(before + 1));

        let mut out = [0u8; crate::network::state::V1_MAX_BYTES];
        let len = status.snapshot_v1().encode_v1(&mut out);
        assert_eq!(
            &out[..len],
            b"CYXIA_NET v1 stack=ready device=virtio-net ipv4=none prefix=none gateway=none source=none dhcp=none endpoints=0 active=0 pending=0 draining=0 denied=0\n"
        );
    }

    #[test]
    fn apply_reconfigures_static_after_disconnect_and_bumps_generation() {
        let old = NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 2]).unwrap();
        let new = NetConfig::checked([10, 0, 2, 16], 24, [10, 0, 2, 2]).unwrap();
        let mut service = Service::new(sink_stack(AddressSource::Static(old)), true);
        let before = service.status().generation;
        let next = service.apply(AddressSource::Static(new), 10).unwrap();
        assert!(next > before);
        let status = service.status();
        assert_eq!(status.link, LinkState::Up);
        assert_eq!(status.generation, next);
        assert_eq!(status.ipv4, Some([10, 0, 2, 16]));
        assert_eq!(status.prefix, Some(24));
        assert_eq!(status.gateway, Some([10, 0, 2, 2]));
        assert_eq!(status.source, SourceKind::Static);
        assert_eq!(status.dhcp, DhcpPhase::None);
        assert_eq!(status.last_error, None);
        // A new socket is admitted again only after the successful apply.
        assert!(
            service
                .socket(11, NativeNetAuthority::LoopbackProbe)
                .is_ok()
        );
    }

    #[test]
    fn invalid_static_apply_is_rejected_before_the_old_link_is_touched() {
        let old = NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 2]).unwrap();
        let mut service = Service::new(sink_stack(AddressSource::Static(old)), true);
        let before = service.status();
        let bad = AddressSource::Static(NetConfig {
            ipv4: [255, 255, 255, 255],
            prefix_len: 24,
            gateway: [0; 4],
        });
        assert_eq!(service.apply(bad, 10), Err(Errno::Inval));
        let after = service.status();
        assert_eq!(after.link, before.link);
        assert_eq!(after.generation, before.generation);
        assert_eq!(after.ipv4, before.ipv4);
        assert_eq!(after.source, SourceKind::Static);
        assert_eq!(after.last_error, Some(Errno::Inval));
    }

    #[test]
    fn failed_stack_stays_down_and_never_reports_connected() {
        let config = NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 2]).unwrap();
        let mut service = Service::new(sink_stack(AddressSource::Static(config)), true);
        // A clock regression makes TcpSet's sticky `failed` flag true.
        service.poll_turn(100);
        service.poll_turn(50);
        service.disconnect(60).unwrap();
        assert_eq!(service.status().link, LinkState::Disconnected);
        let result = service.apply(AddressSource::Static(config), 70);
        assert_eq!(result, Err(Errno::Pipe));
        let status = service.status();
        assert_eq!(status.link, LinkState::Disconnected);
        assert_eq!(status.ipv4, None);
        assert_eq!(status.source, SourceKind::None);
        assert_eq!(status.last_error, Some(Errno::Pipe));
    }

    #[test]
    fn config_proposal_static_maps_through_apply_config() {
        let old = NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 2]).unwrap();
        let new = NetConfig::checked([10, 0, 2, 17], 24, [10, 0, 2, 2]).unwrap();
        let mut service = Service::new(sink_stack(AddressSource::Static(old)), true);
        let next = service
            .apply_config(NetworkConfigV1::Static(new), 10)
            .unwrap();
        assert_eq!(service.status().ipv4, Some([10, 0, 2, 17]));
        assert_eq!(service.status().generation, next);
    }

    #[test]
    fn internet_client_gets_general_tcp_and_other_authorities_do_not() {
        let config = NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 2]).unwrap();
        let mut service = Service::new(sink_stack(AddressSource::Static(config)), true);
        assert_eq!(
            service.socket(11, NativeNetAuthority::None),
            Err(Errno::Access)
        );
        assert_eq!(
            service.socket(11, NativeNetAuthority::InternetDatagram),
            Err(Errno::Access)
        );
        let raw = service
            .socket(12, NativeNetAuthority::InternetClient)
            .unwrap();
        // General IPv4 TCP, not the loopback-only probe scope.
        let started = service.connect(12, raw, [93, 184, 216, 34], 80);
        assert!(matches!(started, Ok(()) | Err(Errno::Again)));
        let probe = service
            .socket(12, NativeNetAuthority::LoopbackProbe)
            .unwrap();
        assert_eq!(
            service.connect(12, probe, [93, 184, 216, 34], 80),
            Err(Errno::Access)
        );
    }

    #[test]
    fn parallel_https_connections_preserve_reserved_slots() {
        let config = NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 2]).unwrap();
        let mut service = Service::new(sink_stack(AddressSource::Static(config)), true);
        for i in 0..=SLOTS - 4 {
            let socket = service
                .socket(12, NativeNetAuthority::InternetClient)
                .unwrap();
            let result = service.connect(12, socket, [93, 184, 216, 34], 443);
            if i == SLOTS - 4 {
                assert_eq!(result, Err(Errno::Nobufs));
            } else {
                assert!(
                    matches!(result, Ok(()) | Err(Errno::Again)),
                    "{i}: {result:?}"
                );
            }
        }
    }

    #[test]
    fn internet_client_can_bind_and_listen_general_tcp() {
        let config = NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 2]).unwrap();
        let mut service = Service::new(sink_stack(AddressSource::Static(config)), true);
        let wildcard = service
            .socket(11, NativeNetAuthority::InternetClient)
            .unwrap();
        assert_eq!(service.bind(11, wildcard, [0, 0, 0, 0], 0), Ok(()));
        assert_eq!(service.listen(11, wildcard, 4), Ok(()));
        let explicit = service
            .socket(11, NativeNetAuthority::InternetClient)
            .unwrap();
        assert_eq!(service.bind(11, explicit, [10, 0, 2, 15], 40000), Ok(()));
    }

    #[test]
    fn internet_client_gets_general_udp_but_lower_roles_stay_scoped() {
        assert_eq!(
            datagram_scope(NativeNetAuthority::InternetClient),
            Some(DatagramScope::InternetGeneral)
        );
        assert_eq!(
            datagram_scope(NativeNetAuthority::InternetDatagram),
            Some(DatagramScope::InternetDns)
        );
        assert_eq!(
            datagram_scope(NativeNetAuthority::LoopbackDatagram),
            Some(DatagramScope::LoopbackOnly)
        );
        assert_eq!(datagram_scope(NativeNetAuthority::LoopbackProbe), None);
        assert_eq!(datagram_scope(NativeNetAuthority::SshServer), None);
    }

    #[cfg(feature = "udp")]
    fn dns_service() -> Service<'static, NoNic> {
        use cyxia_net_transport::tcp_set::{
            UDP_BUFFER_SIZE, UDP_METADATA_SLOTS, UDP_SLOTS, UdpPacketMetadata,
        };
        let buffers = || {
            vec![[0u8; SLOT_BUFFER_SIZE]; SLOTS]
                .leak()
                .try_into()
                .unwrap()
        };
        let storage = (0..=SLOTS + UDP_SLOTS)
            .map(|_| SocketStorage::EMPTY)
            .collect::<Vec<_>>()
            .leak()
            .try_into()
            .unwrap();
        let mut set = TcpSet::new(
            NoNic,
            Link {
                mac: [2, 0, 0, 0, 0, 1],
                random_seed: 7,
            },
            AddressSource::Loopback,
            0,
            buffers(),
            buffers(),
            storage,
        )
        .unwrap();
        for _ in 0..UDP_SLOTS {
            set.add_udp_socket(
                vec![UdpPacketMetadata::EMPTY; UDP_METADATA_SLOTS]
                    .leak()
                    .try_into()
                    .unwrap(),
                vec![0u8; UDP_BUFFER_SIZE].leak().try_into().unwrap(),
                vec![UdpPacketMetadata::EMPTY; UDP_METADATA_SLOTS]
                    .leak()
                    .try_into()
                    .unwrap(),
                vec![0u8; UDP_BUFFER_SIZE].leak().try_into().unwrap(),
            )
            .unwrap();
        }
        Service::new(set, false)
    }

    #[cfg(feature = "udp")]
    #[test]
    fn datagram_close_reuses_storage_across_ephemeral_binds() {
        let mut service = dns_service();
        let owner = 99;
        for _ in 0..=cyxia_net_transport::tcp_set::UDP_SLOTS {
            let socket = service
                .datagram_socket(owner, NativeNetAuthority::InternetClient)
                .unwrap();
            service.bind(owner, socket, [0; 4], 0).unwrap();
            let (_, port) = service.name(owner, socket, false).unwrap();
            assert_ne!(port, 0);
            service.close(owner, socket).unwrap();
            assert!(service.name(owner, socket, false).is_err());
        }
    }

    #[cfg(feature = "udp")]
    #[test]
    fn service_resolve_a_uses_loopback_udp_slot_and_releases_it() {
        use cyxia_net_transport::dns::{Address, MAX_QUERY_BYTES, QueryType, encode_query};
        let mut service = dns_service();
        let owner = 99;
        let raw = service
            .datagram_socket(owner, NativeNetAuthority::LoopbackDatagram)
            .unwrap();
        assert_eq!(service.bind(owner, raw, [127, 0, 0, 1], 53), Ok(()));

        let mut question = [0u8; MAX_QUERY_BYTES];
        let n = encode_query(0x4242, "example.com", QueryType::A, &mut question).unwrap();
        let mut reply = Vec::new();
        reply.extend_from_slice(&[0x42, 0x42, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        reply.extend_from_slice(&question[12..n]);
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 77]);
        assert_eq!(
            service.send_to(owner, raw, [127, 0, 0, 1], 49152, &reply),
            Ok(reply.len())
        );

        let answer = service
            .resolve_a_at(
                "example.com",
                [127, 0, 0, 1],
                0,
                RetryPolicy {
                    attempts: 1,
                    timeout_ms: 100,
                },
                &mut || 0x4242,
            )
            .unwrap();
        assert_eq!(answer.addresses(), &[Address::V4([192, 0, 2, 77])]);

        // The temporary slot was reset (not retired): another ordinary
        // datagram socket can bind again after the resolver returns.
        let raw2 = service
            .datagram_socket(100, NativeNetAuthority::LoopbackDatagram)
            .unwrap();
        assert_eq!(service.bind(100, raw2, [127, 0, 0, 1], 40001), Ok(()));
    }

    #[cfg(feature = "udp")]
    fn dns_reply(id: u16, rcode: u8, address: [u8; 4]) -> Vec<u8> {
        use cyxia_net_transport::dns::{MAX_QUERY_BYTES, QueryType, encode_query};
        let mut question = [0u8; MAX_QUERY_BYTES];
        let n = encode_query(id, "example.com", QueryType::A, &mut question).unwrap();
        let mut reply = Vec::new();
        reply.extend_from_slice(&id.to_be_bytes());
        reply.extend_from_slice(&(0x8180u16 | u16::from(rcode & 0x0f)).to_be_bytes());
        reply.extend_from_slice(&[0, 1, 0, if rcode == 0 { 1 } else { 0 }, 0, 0, 0, 0]);
        reply.extend_from_slice(&question[12..n]);
        if rcode == 0 {
            reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            reply.extend_from_slice(&address);
        }
        reply
    }

    #[cfg(feature = "udp")]
    #[test]
    fn service_resolve_a_servers_continues_after_servfail() {
        let mut service = dns_service();
        let owner = 110;
        let raw = service
            .datagram_socket(owner, NativeNetAuthority::LoopbackDatagram)
            .unwrap();
        assert_eq!(service.bind(owner, raw, [127, 0, 0, 1], 53), Ok(()));
        let servfail = dns_reply(0x1111, 2, [0, 0, 0, 0]);
        assert_eq!(
            service.send_to(owner, raw, [127, 0, 0, 1], 49152, &servfail),
            Ok(servfail.len())
        );
        let servers = [[127, 0, 0, 1], [127, 0, 0, 1]];
        let mut calls = 0u16;
        let mut ids = [0x1111u16, 0x2222].into_iter();
        let result = service.resolve_a_servers(
            "example.com",
            &servers,
            0,
            RetryPolicy {
                attempts: 1,
                timeout_ms: 50,
            },
            &mut || {
                calls = calls.saturating_add(1);
                ids.next().unwrap()
            },
        );
        // The first server answered SERVFAIL, so the second server was tried
        // and its unanswered attempt ended in Timeout.
        assert_eq!(result, Err(DnsError::Timeout));
        assert_eq!(calls, 2);
    }

    #[cfg(feature = "udp")]
    #[test]
    fn service_resolve_a_servers_failover_after_transport_error() {
        use cyxia_net_transport::dns::Address;
        let mut service = dns_service();
        let owner = 111;
        let raw = service
            .datagram_socket(owner, NativeNetAuthority::LoopbackDatagram)
            .unwrap();
        assert_eq!(service.bind(owner, raw, [127, 0, 0, 1], 53), Ok(()));
        let success = dns_reply(0x2222, 0, [192, 0, 2, 89]);
        assert_eq!(
            service.send_to(owner, raw, [127, 0, 0, 1], 49152, &success),
            Ok(success.len())
        );
        // 10.0.2.3 is not reachable from AddressSource::Loopback: send_to
        // returns Transport and the next server must still be tried.
        let servers = [[10, 0, 2, 3], [127, 0, 0, 1]];
        let mut ids = [0x1111u16, 0x2222].into_iter();
        let answer = service
            .resolve_a_servers(
                "example.com",
                &servers,
                0,
                RetryPolicy {
                    attempts: 1,
                    timeout_ms: 50,
                },
                &mut || ids.next().unwrap(),
            )
            .unwrap();
        assert_eq!(answer.addresses(), &[Address::V4([192, 0, 2, 89])]);
    }

    #[cfg(feature = "udp")]
    #[test]
    fn service_resolve_a_timeout_advances_floor_without_clock_regression() {
        let mut service = dns_service();
        assert_eq!(
            service.resolve_a_at(
                "example.com",
                [127, 0, 0, 1],
                0,
                RetryPolicy {
                    attempts: 1,
                    timeout_ms: 30,
                },
                &mut || 0x1111,
            ),
            Err(DnsError::Timeout)
        );
        assert_eq!(service.clock_floor, 30);
        // A later poll with an older (real) clock is clamped to the floor and
        // therefore does not trip TcpSet's sticky clock failure.
        let _ = service.poll_turn(0);
        let raw = service
            .datagram_socket(101, NativeNetAuthority::LoopbackDatagram)
            .unwrap();
        assert_eq!(service.bind(101, raw, [127, 0, 0, 1], 40002), Ok(()));
    }

    #[cfg(feature = "udp")]
    #[test]
    fn service_resolve_a_servers_is_capped_to_three_servers() {
        let mut service = dns_service();
        let mut calls = 0u16;
        let result = service.resolve_a_servers(
            "example.com",
            &[[127, 0, 0, 1]; 5],
            0,
            RetryPolicy {
                attempts: 1,
                timeout_ms: 10,
            },
            &mut || {
                calls = calls.saturating_add(1);
                0x7000 + calls
            },
        );
        assert_eq!(result, Err(DnsError::Timeout));
        assert_eq!(calls, 3);
        assert_eq!(service.clock_floor, 30);
    }

    #[cfg(feature = "udp")]
    #[test]
    fn dns_failover_stops_on_an_nxdomain_answer() {
        let mut service = dns_service();
        let owner = 112;
        let raw = service
            .datagram_socket(owner, NativeNetAuthority::LoopbackDatagram)
            .unwrap();
        assert_eq!(service.bind(owner, raw, [127, 0, 0, 1], 53), Ok(()));
        let nxdomain = dns_reply(0x3333, 3, [0, 0, 0, 0]);
        assert_eq!(
            service.send_to(owner, raw, [127, 0, 0, 1], 49152, &nxdomain),
            Ok(nxdomain.len())
        );
        let mut calls = 0u16;
        let result = service.resolve_a_servers(
            "example.com",
            &[[127, 0, 0, 1], [127, 0, 0, 1], [127, 0, 0, 1]],
            0,
            RetryPolicy {
                attempts: 1,
                timeout_ms: 50,
            },
            &mut || {
                calls = calls.saturating_add(1);
                0x3333
            },
        );
        assert_eq!(result, Err(DnsError::Rcode(3)));
        assert_eq!(calls, 1);
    }
}

pub struct Service<'a, P: Port> {
    sockets: InetSockets<Backend<'a, P>>,
    authorizations: [Option<Authorization>; MAX_INET_ENDPOINTS],
    physical: bool,
    denied: u64,
    source: SourceKind,
    link: LinkState,
    generation: u64,
    last_error: Option<Errno>,
    /// Highest millisecond the synchronous resolver advanced the TcpSet
    /// clock to. Later `poll_turn`/`apply`/`disconnect` inputs are clamped to
    /// this floor so TcpSet never sees a clock regression (which is sticky).
    clock_floor: u64,
}
impl<'a, P: Port> Service<'a, P> {
    pub fn new(mut set: TcpSet<'a, P, SLOTS>, physical: bool) -> Self {
        set.enable_loopback();
        let source = if set.dhcp_state() != DhcpState::NotApplicable {
            SourceKind::Dhcp
        } else if physical {
            SourceKind::Static
        } else {
            SourceKind::Loopback
        };
        Self {
            sockets: InetSockets::new(Backend::new(set), MAX_INET_ENDPOINTS),
            authorizations: [None; MAX_INET_ENDPOINTS],
            physical,
            denied: 0,
            source,
            link: LinkState::Up,
            generation: 1,
            last_error: None,
            clock_floor: 0,
        }
    }
    fn grant_index(&self, owner: u32, raw: u64) -> Result<usize, Errno> {
        self.authorizations
            .iter()
            .position(|a| {
                a.is_some_and(|a| {
                    a.owner == owner && a.raw == raw && a.generation == self.generation
                })
            })
            .ok_or(Errno::Badf)
    }
    fn authorization(&self, owner: u32, raw: u64) -> Result<NativeNetAuthority, Errno> {
        let index = self.grant_index(owner, raw)?;
        Ok(self.authorizations[index].ok_or(Errno::Badf)?.authority)
    }
    // The foreground owner serializes this comparison and the socket
    // operation. Never advance a read cursor or enqueue under a changed peer.
    fn check_stream(&mut self, owner: u32, raw: u64) -> Result<(), Errno> {
        let grant = self.authorizations[self.grant_index(owner, raw)?].ok_or(Errno::Badf)?;
        match self.sockets.name(owner, Handle::from_raw(raw), true) {
            Ok(actual) if grant.peer == Some(actual) => Ok(()),
            Ok(_) => self.deny(),
            // A fresh socket cannot transfer bytes. After terminal teardown
            // the backend reports the original EOF or reset without a tuple.
            Err(Errno::Notconn) => Ok(()),
            Err(error) => Err(error),
        }
    }
    fn deny<T>(&mut self) -> Result<T, Errno> {
        self.denied = self.denied.saturating_add(1);
        Err(Errno::Access)
    }
    pub fn socket(&mut self, owner: u32, authority: NativeNetAuthority) -> Result<u64, Errno> {
        if owner == 0
            || !matches!(
                authority,
                NativeNetAuthority::LoopbackProbe
                    | NativeNetAuthority::SshServer
                    | NativeNetAuthority::InternetClient
            )
        {
            return self.deny();
        }
        if self.link == LinkState::Disconnected {
            // No address source is selected. This is not an authority denial
            // and must not consume a slot or increment `denied`.
            return Err(Errno::Netunreach);
        }
        let slot = self
            .authorizations
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Mfile)?;
        let raw = self.sockets.socket(owner, SOCK_STREAM)?.raw();
        self.authorizations[slot] = Some(Authorization {
            owner,
            raw,
            authority,
            generation: self.generation,
            peer: None,
        });
        Ok(raw)
    }
    /// Loopback-only datagram diagnostic authority. A normal user process
    /// has `NativeNetAuthority::None` and is denied before a socket exists.
    pub fn datagram_socket(
        &mut self,
        owner: u32,
        authority: NativeNetAuthority,
    ) -> Result<u64, Errno> {
        if owner == 0
            || !matches!(
                authority,
                NativeNetAuthority::LoopbackDatagram
                    | NativeNetAuthority::InternetDatagram
                    | NativeNetAuthority::InternetClient
            )
        {
            return self.deny();
        }
        if self.link == LinkState::Disconnected {
            return Err(Errno::Netunreach);
        }
        let slot = self
            .authorizations
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Mfile)?;
        let raw = self.sockets.socket(owner, SOCK_DGRAM)?.raw();
        self.authorizations[slot] = Some(Authorization {
            owner,
            raw,
            authority,
            generation: self.generation,
            peer: None,
        });
        Ok(raw)
    }
    pub fn send_to(
        &mut self,
        owner: u32,
        raw: u64,
        address: [u8; 4],
        port: u16,
        bytes: &[u8],
    ) -> Result<usize, Errno> {
        let authority = self.authorization(owner, raw)?;
        let scope = datagram_scope(authority);
        if !scope.is_some_and(|scope| {
            self.sockets
                .backend()
                .set
                .datagram_destination_allowed(scope, address, port)
        }) {
            return self.deny();
        }
        self.sockets
            .send_to(owner, Handle::from_raw(raw), address, port, bytes)
    }
    pub fn recv_from(
        &mut self,
        owner: u32,
        raw: u64,
        out: &mut [u8],
    ) -> Result<(usize, [u8; 4], u16), Errno> {
        self.authorization(owner, raw)?;
        self.sockets.recv_from(owner, Handle::from_raw(raw), out)
    }
    pub fn socket_kind(&self, owner: u32, raw: u64) -> Result<u32, Errno> {
        self.authorization(owner, raw)?;
        self.sockets.socket_kind(owner, Handle::from_raw(raw))
    }
    pub fn bind(&mut self, owner: u32, raw: u64, address: [u8; 4], port: u16) -> Result<(), Errno> {
        let authority = self.authorization(owner, raw)?;
        let kind = self.sockets.socket_kind(owner, Handle::from_raw(raw))?;
        match authority {
            NativeNetAuthority::LoopbackProbe | NativeNetAuthority::LoopbackDatagram
                if address == [127, 0, 0, 1] => {}
            // InternetDatagram may bind only an ephemeral source port: port 0
            // makes InetSockets choose from 49152.. and reserves it atomically.
            NativeNetAuthority::InternetDatagram if port == 0 => {}
            // InternetClient's datagram half is general IPv4 unicast UDP,
            // still with an ephemeral-only source port.
            NativeNetAuthority::InternetClient if kind == SOCK_DGRAM && port == 0 => {}
            NativeNetAuthority::InternetClient if kind == SOCK_STREAM => {}
            NativeNetAuthority::SshServer if port == 2222 => {
                if address != [127, 0, 0, 1] && !self.physical {
                    return Err(Errno::Nodev);
                }
            }
            _ => return self.deny(),
        }
        self.sockets
            .bind_addr(owner, Handle::from_raw(raw), address, port)
    }
    pub fn listen(&mut self, owner: u32, raw: u64, backlog: usize) -> Result<(), Errno> {
        self.authorization(owner, raw)?;
        self.sockets
            .listen_with_backlog(owner, Handle::from_raw(raw), backlog)
    }
    pub fn connect(
        &mut self,
        owner: u32,
        raw: u64,
        address: [u8; 4],
        port: u16,
    ) -> Result<(), Errno> {
        let index = self.grant_index(owner, raw)?;
        let grant = self.authorizations[index].as_mut().ok_or(Errno::Badf)?;
        let kind = self.sockets.socket_kind(owner, Handle::from_raw(raw))?;
        let allowed = match grant.authority {
            NativeNetAuthority::LoopbackProbe => address == [127, 0, 0, 1] && port != 0,
            // General IPv4 TCP from the trusted client. Address validity,
            // loopback/unicast policy and link state stay with TcpSet/Service.
            NativeNetAuthority::InternetClient => kind == SOCK_STREAM && port != 0,
            _ => false,
        };
        if !allowed {
            return self.deny();
        }
        let result = self
            .sockets
            .connect(owner, Handle::from_raw(raw), address, port);
        if matches!(result, Ok(()) | Err(Errno::Again)) {
            grant.peer = Some((address, port));
        }
        result
    }
    pub fn accept_for(
        &mut self,
        backend_owner: u32,
        raw: u64,
        caller_owner: u32,
    ) -> Result<u64, Errno> {
        if caller_owner == 0 {
            return Err(Errno::Inval);
        }
        let authority = self.authorization(backend_owner, raw)?;
        let slot = self
            .authorizations
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Mfile)?;
        let accepted = self
            .sockets
            .accept_for(backend_owner, Handle::from_raw(raw), caller_owner)?
            .raw();
        let child = Handle::from_raw(accepted);
        let peer = match self.sockets.name(caller_owner, child, true) {
            Ok(peer) => peer,
            Err(error) => {
                let _ = self.sockets.close(caller_owner, child);
                return Err(error);
            }
        };
        if authority == NativeNetAuthority::LoopbackProbe && peer.0 != [127, 0, 0, 1] {
            let _ = self.sockets.close(caller_owner, child);
            return self.deny();
        }
        self.authorizations[slot] = Some(Authorization {
            owner: caller_owner,
            raw: accepted,
            authority,
            generation: self.generation,
            peer: Some(peer),
        });
        Ok(accepted)
    }

    pub fn connect_pending(&self, owner: u32, raw: u64) -> Result<bool, Errno> {
        self.sockets.connect_pending(owner, Handle::from_raw(raw))
    }

    pub fn nodelay(&self, owner: u32, raw: u64) -> Result<bool, Errno> {
        Ok(self
            .sockets
            .tcp_options(owner, Handle::from_raw(raw))?
            .nodelay)
    }
    pub fn keepalive(&self, owner: u32, raw: u64) -> Result<bool, Errno> {
        Ok(self
            .sockets
            .tcp_options(owner, Handle::from_raw(raw))?
            .keepalive)
    }
    pub fn set_nodelay(&mut self, owner: u32, raw: u64, enabled: bool) -> Result<(), Errno> {
        let mut options = self.sockets.tcp_options(owner, Handle::from_raw(raw))?;
        options.nodelay = enabled;
        self.sockets
            .set_tcp_options(owner, Handle::from_raw(raw), options)
    }
    pub fn set_keepalive(&mut self, owner: u32, raw: u64, enabled: bool) -> Result<(), Errno> {
        let mut options = self.sockets.tcp_options(owner, Handle::from_raw(raw))?;
        options.keepalive = enabled;
        self.sockets
            .set_tcp_options(owner, Handle::from_raw(raw), options)
    }
    pub fn read(&mut self, owner: u32, raw: u64, out: &mut [u8]) -> Result<usize, Errno> {
        self.check_stream(owner, raw)?;
        self.sockets.recv(owner, Handle::from_raw(raw), out)
    }
    pub fn peek(&mut self, owner: u32, raw: u64, out: &mut [u8]) -> Result<usize, Errno> {
        self.check_stream(owner, raw)?;
        self.sockets.peek(owner, Handle::from_raw(raw), out)
    }
    pub fn write(&mut self, owner: u32, raw: u64, bytes: &[u8]) -> Result<usize, Errno> {
        self.check_stream(owner, raw)?;
        self.sockets.send(owner, Handle::from_raw(raw), bytes)
    }
    pub fn shutdown(&mut self, owner: u32, raw: u64, how: u64) -> Result<(), Errno> {
        self.check_stream(owner, raw)?;
        self.sockets.shutdown(owner, Handle::from_raw(raw), how)
    }
    pub fn name(&self, owner: u32, raw: u64, peer: bool) -> Result<Endpoint, Errno> {
        self.sockets.name(owner, Handle::from_raw(raw), peer)
    }
    pub fn poll_nonconsuming(&self, owner: u32, raw: u64) -> Result<u32, Errno> {
        self.sockets.poll_nonconsuming(owner, Handle::from_raw(raw))
    }
    pub fn so_error(&mut self, owner: u32, raw: u64) -> Result<u32, Errno> {
        self.sockets.so_error(owner, Handle::from_raw(raw))
    }
    pub fn wake_mask(&self, owner: u32, raw: u64) -> Result<u32, Errno> {
        self.sockets.wake_mask(owner, Handle::from_raw(raw))
    }
    pub fn clear_wakes(&mut self) {
        self.sockets.backend_mut().clear_wakes();
    }
    /// Called only for the last OFD reference; fork/dup do not close here.
    pub fn close(&mut self, owner: u32, raw: u64) -> Result<(), Errno> {
        self.sockets.close(owner, Handle::from_raw(raw))?;
        if let Some(a) = self
            .authorizations
            .iter_mut()
            .find(|a| a.is_some_and(|a| a.owner == owner && a.raw == raw))
        {
            *a = None;
        }
        Ok(())
    }
    pub fn poll_turn(&mut self, now_ms: u64) -> bool {
        self.sockets
            .backend_mut()
            .poll(now_ms.max(self.clock_floor))
    }

    /// Resolve one IPv4/A name using the DHCP DNS server list.
    ///
    /// Server choice: the first DHCP-provided server from `status().dns`;
    /// with no lease server, the fixed QEMU resolver that
    /// `DatagramScope::InternetDns` explicitly admits for static `--net user`.
    /// This is a trusted kernel-internal helper, not a user syscall and not a
    /// new authority: no `Authorization` is installed and no socket is exposed.
    ///
    /// The call is synchronous. It reserves a free fixed UDP slot, binds an
    /// ephemeral source port on `0.0.0.0`, and drives `TcpSet::poll` itself
    /// with a bounded timeout clock (`dns_udp`). It always releases the slot.
    /// `now_ms` is clamped to the recorded clock floor and the floor advances
    /// to the final poll time, so a later `poll_turn`/`apply`/`disconnect`
    /// can never give TcpSet a smaller (sticky Clock-error) time.
    #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
    pub fn resolve_a(
        &mut self,
        name: &str,
        now_ms: u64,
        retry: RetryPolicy,
    ) -> Result<Answer, DnsError> {
        let dns = self.status().dns;
        let servers: &[[u8; 4]] = if dns.servers().is_empty() {
            &[QEMU_DNS_SERVER]
        } else {
            dns.servers()
        };
        let mut seeds = [0u16; MAX_DNS_FAILOVER_ATTEMPTS];
        for seed in &mut seeds {
            let mut bytes = [0u8; 2];
            crate::entropy::fill(&mut bytes).map_err(|_| DnsError::Entropy)?;
            *seed = u16::from_le_bytes(bytes);
        }
        let mut next = 0usize;
        let mut next_id = || {
            let id = seeds[next.min(seeds.len() - 1)];
            next = next.saturating_add(1);
            id
        };
        self.resolve_a_servers(name, servers, now_ms, retry, &mut next_id)
    }

    /// Ordered failover across the DHCP DNS server list. Each server gets the
    /// caller's bounded `retry` policy; total attempts are capped at
    /// [`MAX_DNS_FAILOVER_ATTEMPTS`] (3 servers x 4). An `Ok` answer or an
    /// `Rcode(3)` (NXDOMAIN) is definitive and returned immediately. On
    /// timeout, transport/malformed-reply errors, or other RCODEs the next
    /// server is tried; if all fail the last real `DnsError` is returned
    /// unchanged. Empty list -> `NoResolver`, bad policy -> `Policy`.
    #[cfg(any(
        feature = "openssh-server",
        feature = "v0303-cosmic-net-internet",
        feature = "udp"
    ))]
    pub fn resolve_a_servers(
        &mut self,
        name: &str,
        servers: &[[u8; 4]],
        now_ms: u64,
        retry: RetryPolicy,
        next_id: &mut dyn FnMut() -> u16,
    ) -> Result<Answer, DnsError> {
        if servers.is_empty() {
            return Err(DnsError::NoResolver);
        }
        if retry.attempts == 0 || retry.attempts > cyxia_net_transport::dns::MAX_ATTEMPTS {
            return Err(DnsError::Policy);
        }
        let server_count = servers.len().min(MAX_DNS_FAILOVER_SERVERS);
        let mut budget = usize::from(retry.attempts)
            .saturating_mul(server_count)
            .min(MAX_DNS_FAILOVER_ATTEMPTS);
        let mut last = DnsError::Timeout;
        for &server in &servers[..server_count] {
            if budget == 0 {
                break;
            }
            let mut per_server = retry;
            per_server.attempts = per_server.attempts.min(budget as u8);
            let attempted = usize::from(per_server.attempts);
            match self.resolve_a_at(name, server, now_ms, per_server, next_id) {
                Ok(answer) => return Ok(answer),
                Err(error) if dns_failover_continues(error) => {
                    last = error;
                    budget -= attempted;
                }
                Err(error) => return Err(error),
            }
        }
        Err(last)
    }

    /// Testable core of [`Self::resolve_a`] with an explicit server and query
    /// ID generator. Production callers should use `resolve_a` (DHCP first
    /// server + entropy). A loopback server is for host tests only: this
    /// internal path does not install a user socket authorization.
    #[cfg(any(
        feature = "openssh-server",
        feature = "v0303-cosmic-net-internet",
        feature = "udp"
    ))]
    pub fn resolve_a_at(
        &mut self,
        name: &str,
        server: [u8; 4],
        now_ms: u64,
        retry: RetryPolicy,
        next_id: &mut dyn FnMut() -> u16,
    ) -> Result<Answer, DnsError> {
        let slot = self.acquire_resolver_slot()?;
        let mut now = now_ms.max(self.clock_floor);
        let result = {
            let set = &mut self.sockets.backend_mut().set;
            dns_udp::resolve_a_name_at(set, slot, server, name, &mut now, retry, next_id)
        };
        self.clock_floor = self.clock_floor.max(now);
        self.sockets.backend_mut().release_udp(slot);
        result
    }

    /// Reserve a free fixed UDP slot and bind it to an ephemeral source port.
    /// The caller (or the error path here) releases it via `release_udp`.
    #[cfg(any(
        feature = "openssh-server",
        feature = "v0303-cosmic-net-internet",
        feature = "udp"
    ))]
    fn acquire_resolver_slot(&mut self) -> Result<usize, DnsError> {
        let slot = self
            .sockets
            .backend_mut()
            .reserve_resolver_udp()
            .ok_or(DnsError::Transport)?;
        let bound = {
            let set = &mut self.sockets.backend_mut().set;
            let mut found = None;
            for port in 49_152..=u16::MAX {
                if set.port_in_use(port) {
                    continue;
                }
                match set.udp_bind(slot, [0; 4], port) {
                    Ok(()) => {
                        found = Some(port);
                        break;
                    }
                    Err(cyxia_net_transport::tcp_set::Error::AddressInUse) => continue,
                    Err(_) => break,
                }
            }
            found.is_some()
        };
        if !bound {
            self.sockets.backend_mut().release_udp(slot);
            return Err(DnsError::Transport);
        }
        Ok(slot)
    }

    fn invalidate_endpoints(&mut self) {
        // Release through InetSockets (not only `set.close`) so every slot's
        // generation bumps and a stale raw handle can never alias a socket
        // created after reconnect. Every inet endpoint has an authorization.
        for authorization in self.authorizations.iter_mut() {
            if let Some(authorization) = authorization.take() {
                let _ = self
                    .sockets
                    .close(authorization.owner, Handle::from_raw(authorization.raw));
            }
        }
    }

    /// Take the link down without destroying the service/its buffers. Every
    /// user endpoint is invalidated, the backend charge/listener tables are
    /// cleared and TcpSet aborts its streams, stops DHCP and drops addresses.
    fn break_link(&mut self, now_ms: u64) {
        self.invalidate_endpoints();
        self.sockets.backend_mut().reset_after_disconnect();
        self.sockets.backend_mut().set.disconnect(now_ms);
        self.source = SourceKind::None;
        self.link = LinkState::Disconnected;
    }

    /// Administrator request: running stack -> disconnected. New sockets are
    /// refused with ENETUNREACH; old handles are invalid (BADF), not retained
    /// through the reconnect. Idempotent while already down (no epoch bump).
    pub fn disconnect(&mut self, now_ms: u64) -> Result<u64, Errno> {
        let now_ms = now_ms.max(self.clock_floor);
        if self.link == LinkState::Disconnected {
            return Ok(self.generation);
        }
        self.break_link(now_ms);
        // Revocation remains possible even at the last generation.
        self.generation = self.generation.saturating_add(1);
        self.last_error = None;
        Ok(self.generation)
    }

    fn validate_source(source: AddressSource) -> Result<(), Errno> {
        match source {
            AddressSource::Static(config) => {
                NetConfig::checked(config.ipv4, config.prefix_len, config.gateway)
                    .map_err(|_| Errno::Inval)?;
            }
            // Loopback is a constructor-only profile; not a wired config.
            AddressSource::Loopback => return Err(Errno::Inval),
            #[cfg(any(
                feature = "v0303-cosmic-net-dhcp",
                feature = "v0303-app-net",
                feature = "dhcpv4"
            ))]
            AddressSource::Dhcp => {}
        }
        Ok(())
    }

    fn set_errno(error: cyxia_net_transport::tcp_set::Error) -> Errno {
        use cyxia_net_transport::tcp_set::Error as SetError;
        match error {
            SetError::Configuration | SetError::Clock => Errno::Inval,
            SetError::Closed => Errno::Pipe,
            SetError::NoAddress => Errno::Netunreach,
            SetError::Capacity | SetError::Busy => Errno::Nobufs,
            SetError::AddressInUse => Errno::Addrinuse,
            SetError::Reset => Errno::Connreset,
            SetError::WouldBlock => Errno::Again,
            _ => Errno::Io,
        }
    }

    /// Apply the config selected by the (trusted) configuration path. A
    /// static config is validated before the old link is touched. An accepted
    /// call invalidates all old endpoints (same as `disconnect`) and starts
    /// the requested source from a clean TcpSet. There is deliberately no
    /// rollback to the previous config: failure after this point leaves the
    /// link Down and reports `last_error`, never a stale address/connected
    /// state. DHCP pending/failed is reported by `dhcp`, not as connected.
    pub fn apply(&mut self, source: AddressSource, now_ms: u64) -> Result<u64, Errno> {
        let now_ms = now_ms.max(self.clock_floor);
        if let Err(error) = Self::validate_source(source) {
            self.last_error = Some(error);
            return Err(error);
        }
        // Reserve the down and up transitions before touching a live link.
        let down = u64::from(self.link == LinkState::Up);
        let Some(next) = self.generation.checked_add(1 + down) else {
            self.last_error = Some(Errno::Overflow);
            return Err(Errno::Overflow);
        };
        if self.link == LinkState::Up {
            self.break_link(now_ms);
            self.generation += 1;
        }
        if let Err(error) = self.sockets.backend_mut().set.reconnect(source, now_ms) {
            let errno = Self::set_errno(error);
            self.last_error = Some(errno);
            return Err(errno);
        }
        self.source = match source {
            AddressSource::Static(_) => SourceKind::Static,
            AddressSource::Loopback => SourceKind::Loopback,
            #[cfg(any(
                feature = "v0303-cosmic-net-dhcp",
                feature = "v0303-app-net",
                feature = "dhcpv4"
            ))]
            AddressSource::Dhcp => SourceKind::Dhcp,
        };
        self.link = LinkState::Up;
        self.last_error = None;
        self.generation = next;
        Ok(self.generation)
    }

    /// Consume a proposal from the bounded `CYXIA_NETCFG v1` store. This does
    /// not decide whether the proposal is authorized (config.rs does); the
    /// caller is the CPU0 foreground service. A DHCP proposal is rejected as
    /// unsupported when this build did not compile the DHCP client.
    pub fn apply_config(&mut self, config: NetworkConfigV1, now_ms: u64) -> Result<u64, Errno> {
        match config {
            NetworkConfigV1::Static(config) => self.apply(AddressSource::Static(config), now_ms),
            NetworkConfigV1::Dhcp => {
                #[cfg(any(
                    feature = "v0303-cosmic-net-dhcp",
                    feature = "v0303-app-net",
                    feature = "dhcpv4"
                ))]
                {
                    self.apply(AddressSource::Dhcp, now_ms)
                }
                #[cfg(not(any(
                    feature = "v0303-cosmic-net-dhcp",
                    feature = "v0303-app-net",
                    feature = "dhcpv4"
                )))]
                {
                    self.last_error = Some(Errno::Opnotsupp);
                    let _ = now_ms;
                    Err(Errno::Opnotsupp)
                }
            }
        }
    }

    pub fn status(&self) -> Status {
        let b = self.sockets.backend();
        let (active, pending, draining) = b.counts();
        let config = b.set.acquired();
        let dhcp = match b.set.dhcp_state() {
            DhcpState::NotApplicable => DhcpPhase::None,
            DhcpState::Pending => DhcpPhase::Pending,
            DhcpState::Assigned => DhcpPhase::Assigned,
            DhcpState::Failed => DhcpPhase::Failed,
        };
        let dns = {
            #[cfg(any(
                feature = "v0303-cosmic-net-dhcp",
                feature = "v0303-app-net",
                feature = "dhcpv4"
            ))]
            {
                DnsSnapshotV1::from_servers(b.set.dns_servers())
            }
            #[cfg(not(any(
                feature = "v0303-cosmic-net-dhcp",
                feature = "v0303-app-net",
                feature = "dhcpv4"
            )))]
            {
                DnsSnapshotV1::NONE
            }
        };
        Status {
            initialized: true,
            physical: self.physical,
            ipv4: config.map(|c| c.ipv4),
            prefix: config.map(|c| c.prefix_len),
            // NetConfig uses 0.0.0.0 for "no gateway"; the v1 schema spells
            // that `none` and only emits an address for a real gateway.
            gateway: config.map(|c| c.gateway).filter(|g| *g != [0; 4]),
            source: self.source,
            dhcp,
            endpoints: self.sockets.open_count(),
            active,
            pending,
            draining,
            denied: self.denied,
            turns: b.turns,
            frames: b.frames,
            link: self.link,
            generation: self.generation,
            last_error: self.last_error,
            dns,
        }
    }
}
