extern crate std;
use super::*;
use crate::device::{self, MTU};
#[cfg(feature = "dhcpv4")]
use std::vec;
use std::{boxed::Box, cell::RefCell, collections::VecDeque, rc::Rc, vec::Vec};

const A_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const B_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(feature = "dhcpv4"), allow(dead_code))]
enum ServerMode {
    Normal,
    Silent,
    BadXid,
    UnusableRouter,
    ShortLease,
    Truncated,
    Nak,
}

#[derive(Default)]
struct Hub {
    block_a: bool,
    to_a: VecDeque<Vec<u8>>,
    to_b: VecDeque<Vec<u8>>,
    dhcp: Option<ServerMode>,
    /// Optional DHCP option 6 payload for the next reply (three slots, zeros
    /// are filtered by smoltcp). Lets a renewal ACK change the resolver list.
    dhcp_dns: Option<[[u8; 4]; 3]>,
    delay_dhcp: bool,
    delayed_reply: Option<Vec<u8>>,
}
type Shared = Rc<RefCell<Hub>>;

struct HubPort {
    hub: Shared,
    a: bool,
}

impl Port for HubPort {
    // This in-process link copies frames into the peer queue synchronously.
    fn tx_quiescent(&self) -> bool {
        true
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), device::Error> {
        let mut hub = self.hub.borrow_mut();
        if self.a && hub.block_a {
            return Err(device::Error::WouldBlock);
        }
        if self.a && is_dhcp_client_frame(frame) {
            if let Some(mode) = hub.dhcp
                && let Some(reply) = dhcp_reply(frame, mode, hub.dhcp_dns)
            {
                if hub.delay_dhcp {
                    hub.delayed_reply = Some(reply);
                } else {
                    hub.to_a.push_back(reply);
                }
            }
            return Ok(());
        }
        let queue = if self.a { &mut hub.to_b } else { &mut hub.to_a };
        // A lossy wire: an absent peer must not stall the sender's NIC.
        if queue.len() < 64 {
            queue.push_back(frame.to_vec());
        }
        Ok(())
    }
    fn receive(&mut self, out: &mut [u8; MTU]) -> Result<Option<usize>, device::Error> {
        let mut hub = self.hub.borrow_mut();
        let queue = if self.a { &mut hub.to_a } else { &mut hub.to_b };
        Ok(queue.pop_front().map(|frame| {
            out[..frame.len()].copy_from_slice(&frame);
            frame.len()
        }))
    }
}

fn is_dhcp_client_frame(frame: &[u8]) -> bool {
    frame.len() > 14 + 20 + 8
        && frame[12..14] == [8, 0]
        && frame[14 + 9] == 17
        && u16::from_be_bytes([frame[14 + 22], frame[14 + 23]]) == 67
}

#[cfg(feature = "dhcpv4")]
fn dhcp_reply(frame: &[u8], mode: ServerMode, dns: Option<[[u8; 4]; 3]>) -> Option<Vec<u8>> {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        DhcpMessageType, DhcpPacket, DhcpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
        EthernetRepr, IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr,
    };
    if mode == ServerMode::Silent {
        return None;
    }
    let eth = EthernetFrame::new_checked(frame).ok()?;
    let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    let dhcp = DhcpPacket::new_checked(udp.payload()).ok()?;
    let request = DhcpRepr::parse(&dhcp).ok()?;
    let message_type = match (request.message_type, mode) {
        (DhcpMessageType::Discover, _) => DhcpMessageType::Offer,
        (DhcpMessageType::Request, ServerMode::Nak) => DhcpMessageType::Nak,
        (DhcpMessageType::Request, _) => DhcpMessageType::Ack,
        _ => return None,
    };
    let server = Ipv4Address::new(10, 0, 2, 2);
    let xid = if mode == ServerMode::BadXid {
        request.transaction_id ^ 0x5a5a
    } else {
        request.transaction_id
    };
    let reply = DhcpRepr {
        message_type,
        transaction_id: xid,
        secs: 0,
        client_hardware_address: request.client_hardware_address,
        client_ip: Ipv4Address::UNSPECIFIED,
        your_ip: Ipv4Address::new(10, 0, 2, 15),
        server_ip: server,
        router: Some(if mode == ServerMode::UnusableRouter {
            Ipv4Address::new(10, 9, 9, 1)
        } else {
            server
        }),
        subnet_mask: Some(Ipv4Address::new(255, 255, 255, 0)),
        relay_agent_ip: Ipv4Address::UNSPECIFIED,
        broadcast: false,
        requested_ip: None,
        client_identifier: None,
        server_identifier: Some(server),
        parameter_request_list: None,
        dns_servers: dns.map(|servers| {
            servers
                .into_iter()
                .map(|s| Ipv4Address::new(s[0], s[1], s[2], s[3]))
                .collect()
        }),
        max_size: None,
        lease_duration: Some(if mode == ServerMode::ShortLease {
            90
        } else {
            86_400
        }),
        renew_duration: None,
        rebind_duration: None,
        additional_options: &[],
    };
    let dhcp_len = reply.buffer_len();
    let ip_repr = Ipv4Repr {
        src_addr: server,
        dst_addr: Ipv4Address::BROADCAST,
        next_header: IpProtocol::Udp,
        payload_len: 8 + dhcp_len,
        hop_limit: 64,
    };
    let mut out = vec![0u8; 14 + 20 + 8 + dhcp_len];
    let caps = ChecksumCapabilities::default();
    let mut frame_out = EthernetFrame::new_unchecked(&mut out[..]);
    EthernetRepr {
        src_addr: EthernetAddress(B_MAC),
        dst_addr: EthernetAddress(A_MAC),
        ethertype: EthernetProtocol::Ipv4,
    }
    .emit(&mut frame_out);
    let mut ip_out = Ipv4Packet::new_unchecked(frame_out.payload_mut());
    ip_repr.emit(&mut ip_out, &caps);
    let mut udp_out = UdpPacket::new_unchecked(ip_out.payload_mut());
    UdpRepr {
        src_port: 67,
        dst_port: 68,
    }
    .emit(
        &mut udp_out,
        &IpAddress::Ipv4(server),
        &IpAddress::Ipv4(Ipv4Address::BROADCAST),
        dhcp_len,
        |payload| {
            let mut packet = DhcpPacket::new_unchecked(payload);
            reply.emit(&mut packet).unwrap();
        },
        &caps,
    );
    if mode == ServerMode::Truncated {
        out.truncate(14 + 20 + 8 + 40);
    }
    Some(out)
}

#[cfg(not(feature = "dhcpv4"))]
fn dhcp_reply(_: &[u8], _: ServerMode, _: Option<[[u8; 4]; 3]>) -> Option<Vec<u8>> {
    None
}

type Rx<const N: usize> = [[u8; SLOT_BUFFER_SIZE]; N];

/// Leak fixed buffers so each test set owns `'static` caller storage.
fn arena<const N: usize>() -> (
    &'static mut Rx<N>,
    &'static mut Rx<N>,
    &'static mut [SocketStorage<'static>],
) {
    let rx = Box::leak(Box::new([[0u8; SLOT_BUFFER_SIZE]; N]));
    let tx = Box::leak(Box::new([[0u8; SLOT_BUFFER_SIZE]; N]));
    let storage = storage_slots(N + 1);
    (rx, tx, storage)
}

fn storage_slots(n: usize) -> &'static mut [SocketStorage<'static>] {
    let slots: Vec<SocketStorage<'static>> = (0..n).map(|_| SocketStorage::EMPTY).collect();
    Box::leak(slots.into_boxed_slice())
}

fn link(mac: [u8; 6], seed: u64) -> Link {
    Link {
        mac,
        random_seed: seed,
    }
}

fn static_set<const N: usize>(hub: &Shared, a: bool, ip: [u8; 4]) -> TcpSet<'static, HubPort, N> {
    static_with_limit(hub, a, ip, SLOT_BUFFER_SIZE).unwrap()
}

fn static_with_limit<const N: usize>(
    hub: &Shared,
    a: bool,
    ip: [u8; 4],
    buffer_bytes: usize,
) -> Result<TcpSet<'static, HubPort, N>, Error> {
    let (rx, tx, storage) = arena::<N>();
    let config = NetConfig::checked(ip, 24, [0; 4]).unwrap();
    TcpSet::new_with_buffer_limit(
        HubPort {
            hub: hub.clone(),
            a,
        },
        link(if a { A_MAC } else { B_MAC }, if a { 7 } else { 11 }),
        AddressSource::Static(config),
        0,
        rx,
        tx,
        storage,
        buffer_bytes,
    )
}

fn pump<const N: usize, const M: usize>(
    a: &mut TcpSet<'static, HubPort, N>,
    b: &mut TcpSet<'static, HubPort, M>,
    now: &mut u64,
    turns: usize,
) {
    for _ in 0..turns {
        *now += 10;
        a.poll(*now).unwrap();
        b.poll(*now).unwrap();
    }
}

#[test]
fn checked_rejects_bad_prefix_and_broadcast() {
    assert!(NetConfig::checked([10, 0, 2, 15], 31, [10, 0, 2, 2]).is_err());
    assert!(NetConfig::checked([255, 255, 255, 255], 24, [10, 0, 2, 2]).is_err());
    assert!(NetConfig::checked([0, 0, 0, 0], 24, [10, 0, 2, 2]).is_err());
    assert!(NetConfig::checked([10, 0, 2, 255], 24, [10, 0, 2, 2]).is_err());
    assert!(NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 3, 2]).is_err());
    assert!(NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 15]).is_err());
    let ok = NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 2]).unwrap();
    assert_eq!(
        (ok.ipv4, ok.prefix_len, ok.gateway),
        ([10, 0, 2, 15], 24, [10, 0, 2, 2])
    );
}

#[test]
fn storage_must_hold_one_slot_beyond_the_connection_bound() {
    let hub = Shared::default();
    let (rx, tx, _) = arena::<2>();
    let short = storage_slots(2);
    let config = NetConfig::checked([10, 0, 0, 1], 24, [0; 4]).unwrap();
    let result = TcpSet::<_, 2>::new(
        HubPort { hub, a: true },
        link(A_MAC, 7),
        AddressSource::Static(config),
        0,
        rx,
        tx,
        short,
    );
    assert_eq!(result.err(), Some(Error::Configuration));
}

#[test]
fn capacity_is_bounded() {
    let hub = Shared::default();
    let mut set = static_set::<2>(&hub, true, [10, 0, 0, 1]);
    assert_eq!(set.listen(2, 7), Err(Error::Capacity));
    set.listen(0, 7).unwrap();
    set.connect(1, [10, 0, 0, 2], 7).unwrap();
    assert_eq!(set.connect(2, [10, 0, 0, 2], 7), Err(Error::Capacity));
    assert_eq!(set.listen(0, 8), Err(Error::Busy));
    assert_eq!(set.state(0), SlotState::Listening);
    assert_eq!(set.state(1), SlotState::Connecting);
    assert_eq!(set.state(9), SlotState::Free);
}

fn established_pair(
    hub: &Shared,
    now: &mut u64,
) -> (TcpSet<'static, HubPort, 2>, TcpSet<'static, HubPort, 2>) {
    let mut a = static_set::<2>(hub, true, [10, 0, 0, 1]);
    let mut b = static_set::<2>(hub, false, [10, 0, 0, 2]);
    a.listen(0, 7).unwrap();
    b.connect(0, [10, 0, 0, 1], 7).unwrap();
    pump(&mut a, &mut b, now, 40);
    assert_eq!(a.state(0), SlotState::Established);
    assert_eq!(b.state(0), SlotState::Established);
    (a, b)
}

#[test]
fn loopback_uses_real_tcp_without_physical_frames_and_preserves_fin() {
    let hub = Shared::default();
    let mut set = static_set::<3>(&hub, true, [10, 0, 0, 1]);
    set.enable_loopback();
    set.listen_at(0, [127, 0, 0, 1], 2222).unwrap();
    set.connect(1, [127, 0, 0, 1], 2222).unwrap();
    for now in 1..=50 {
        set.poll(now * 10).unwrap();
        assert!(set.last_turn_frames() <= TURN_FRAME_BUDGET);
    }
    assert_eq!(set.state(0), SlotState::Established);
    assert_eq!(set.state(1), SlotState::Established);
    assert_eq!(set.endpoint(0, false), Some(([127, 0, 0, 1], 2222)));
    assert_eq!(set.endpoint(1, true), Some(([127, 0, 0, 1], 2222)));
    assert_eq!(set.send(1, b"real loopback TCP"), Ok(17));
    set.shutdown_write(1).unwrap();
    for now in 51..=100 {
        set.poll(now * 10).unwrap();
    }
    let ready = set.readiness(0).unwrap();
    assert!(ready.readable);
    assert_eq!(
        set.readiness(0).unwrap(),
        ready,
        "observing readiness cannot consume data"
    );
    let mut bytes = [0; 32];
    assert_eq!(set.recv(0, &mut bytes), Ok(17));
    assert_eq!(&bytes[..17], b"real loopback TCP");
    assert_eq!(set.recv(0, &mut bytes), Ok(0));
    assert!(
        hub.borrow().to_b.is_empty(),
        "127/8 never reached the physical NIC"
    );
}

#[test]
fn loopback_listener_does_not_accept_physical_address_connections() {
    let hub = Shared::default();
    let mut server = static_set::<2>(&hub, true, [10, 0, 0, 1]);
    let mut client = static_set::<2>(&hub, false, [10, 0, 0, 2]);
    server.enable_loopback();
    server.listen_at(0, [127, 0, 0, 1], 2222).unwrap();
    client.connect(0, [10, 0, 0, 1], 2222).unwrap();
    pump(&mut server, &mut client, &mut 0, 50);
    assert_eq!(server.state(0), SlotState::Listening);
    assert_eq!(client.state(0), SlotState::Closed);
}

#[test]
fn loopback_stream_exchange() {
    let hub = Shared::default();
    let mut now = 0;
    let (mut a, mut b) = established_pair(&hub, &mut now);
    let payload = *b"sixteen-byte-msg";
    assert_eq!(b.send(0, &payload), Ok(16));
    pump(&mut a, &mut b, &mut now, 20);
    let mut buf = [0u8; 64];
    assert_eq!(a.recv(0, &mut buf), Ok(16));
    assert_eq!(&buf[..16], &payload);
    assert_eq!(a.recv(0, &mut buf), Err(Error::WouldBlock));
}

#[test]
fn half_close_drains() {
    let hub = Shared::default();
    let mut now = 0;
    let (mut a, mut b) = established_pair(&hub, &mut now);
    assert_eq!(b.send(0, b"tail-bytes"), Ok(10));
    b.shutdown_write(0).unwrap();
    pump(&mut a, &mut b, &mut now, 30);
    let mut buf = [0u8; 64];
    assert_eq!(a.recv(0, &mut buf), Ok(10));
    assert_eq!(&buf[..10], b"tail-bytes");
    assert_eq!(
        a.recv(0, &mut buf),
        Ok(0),
        "EOF after the drained half-close"
    );
    // The half-closed peer still receives.
    assert_eq!(a.send(0, b"reply"), Ok(5));
    pump(&mut a, &mut b, &mut now, 20);
    assert_eq!(b.recv(0, &mut buf), Ok(5));
    a.close(0);
    pump(&mut a, &mut b, &mut now, 40);
    assert_eq!(a.state(0), SlotState::Free);
    a.listen(0, 7).unwrap();
    assert_eq!(a.state(0), SlotState::Listening);
}

#[test]
fn refused_connection_is_not_orderly_eof() {
    let hub = Shared::default();
    let mut a = static_set::<2>(&hub, true, [10, 0, 0, 1]);
    let mut b = static_set::<2>(&hub, false, [10, 0, 0, 2]);
    a.connect(0, [10, 0, 0, 2], 5050).unwrap();
    pump(&mut a, &mut b, &mut 0, 20);
    assert_eq!(a.state(0), SlotState::Closed);
    assert_eq!(a.recv(0, &mut [0; 8]), Err(Error::Reset));
}

#[test]
fn ephemeral_port_does_not_alias_a_listener() {
    let hub = Shared::default();
    let mut set = static_set::<2>(&hub, true, [10, 0, 0, 1]);
    set.listen(0, EPHEMERAL_FIRST).unwrap();
    set.connect(1, [10, 0, 0, 2], 80).unwrap();
    assert_ne!(
        set.socket(1).local_endpoint().unwrap().port,
        EPHEMERAL_FIRST
    );
}

#[test]
fn admitted_buffer_caps_the_actual_rx_window_and_tx_queue() {
    let hub = Shared::default();
    let mut a = static_with_limit::<2>(&hub, true, [10, 0, 0, 1], 64).unwrap();
    let mut b = static_set::<2>(&hub, false, [10, 0, 0, 2]);
    a.listen(0, 7).unwrap();
    b.connect(0, [10, 0, 0, 1], 7).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now, 30);
    assert_eq!(a.send(0, &[0xa7; 128]), Ok(64));
    assert_eq!(a.send(0, &[1]), Err(Error::WouldBlock));
    assert_eq!(b.send(0, &[0xb4; 128]), Ok(128));
    pump(&mut a, &mut b, &mut now, 30);
    let mut buf = [0; 128];
    assert_eq!(a.recv(0, &mut buf), Ok(64));
    assert!(buf[..64].iter().all(|&x| x == 0xb4));
    assert_eq!(a.recv(0, &mut buf), Err(Error::WouldBlock));
    assert!(matches!(
        static_with_limit::<1>(&hub, true, [10, 0, 0, 1], 0),
        Err(Error::Configuration)
    ));
    assert!(matches!(
        static_with_limit::<1>(&hub, true, [10, 0, 0, 1], SLOT_BUFFER_SIZE + 1),
        Err(Error::Configuration)
    ));
}

#[test]
fn closing_retains_the_charge_until_fin_exchange_and_tuple_through_time_wait() {
    let hub = Shared::default();
    let mut now = 0;
    let (mut a, mut b) = established_pair(&hub, &mut now);
    b.close(0);
    pump(&mut a, &mut b, &mut now, 20);
    assert!(b.close_pending(0));
    assert_eq!(a.recv(0, &mut [0; 1]), Ok(0));
    a.close(0);
    pump(&mut a, &mut b, &mut now, 20);
    assert!(!b.close_pending(0));
    assert_ne!(b.state(0), SlotState::Free);
    assert!(b.port_in_use(EPHEMERAL_FIRST));
    // Let smoltcp's TIME_WAIT expire normally.
    pump(&mut a, &mut b, &mut now, 1_100);
    assert_eq!(b.state(0), SlotState::Free);
    assert!(!b.port_in_use(EPHEMERAL_FIRST));
}

#[test]
fn assigned_and_automatic_connections_respect_local_port_reservations() {
    let hub = Shared::default();
    let mut set = static_set::<3>(&hub, true, [10, 0, 0, 1]);
    let peer = [10, 0, 0, 2];
    set.connect_from(0, peer, 7, Some(4096), &|p| p == 4096)
        .unwrap();
    assert_eq!(set.socket(0).local_endpoint().unwrap().port, 4096);
    assert_eq!(
        set.connect_from(1, peer, 7, Some(4096), &|_| false),
        Err(Error::AddressInUse)
    );
    set.connect_from(1, peer, 7, None, &|p| p == EPHEMERAL_FIRST)
        .unwrap();
    assert_eq!(
        set.socket(1).local_endpoint().unwrap().port,
        EPHEMERAL_FIRST + 1
    );
}

#[test]
fn close_of_free_slot_is_a_no_op() {
    let hub = Shared::default();
    let mut set = static_set::<2>(&hub, true, [10, 0, 0, 1]);
    set.close(0);
    set.close(5);
    assert_eq!(set.state(0), SlotState::Free);
    assert_eq!(set.dhcp_state(), DhcpState::NotApplicable);
    assert_eq!(set.acquired().unwrap().ipv4, [10, 0, 0, 1]);
}

#[test]
fn clock_regression_fails_closed() {
    let hub = Shared::default();
    let mut set = static_set::<2>(&hub, true, [10, 0, 0, 1]);
    set.poll(100).unwrap();
    assert_eq!(set.poll(50), Err(Error::Clock));
    assert_eq!(set.listen(0, 7), Err(Error::Closed));
}

#[cfg(feature = "dhcpv4")]
#[test]
fn dhcp_resolver_list_extends_internet_datagram_scope() {
    let hub = Shared::default();
    let mut set = static_set::<2>(&hub, true, [10, 0, 2, 15]);
    set.dhcp.dns[0] = [10, 0, 2, 4];
    set.dhcp.dns_count = 1;
    assert!(set.datagram_destination_allowed(DatagramScope::InternetDns, [10, 0, 2, 4], 53));
    assert!(!set.datagram_destination_allowed(DatagramScope::InternetDns, [10, 0, 2, 4], 54));
    assert!(!set.datagram_destination_allowed(DatagramScope::LoopbackOnly, [10, 0, 2, 4], 53));
}

#[test]
fn desktop_link_drops_backpressured_payload_on_revocation() {
    let hub = Shared::default();
    let mut now = 0;
    let (mut a, _b) = established_pair(&hub, &mut now);
    let marker = b"revoked-generation";
    hub.borrow_mut().block_a = true;
    a.send(0, marker).unwrap();
    a.poll(now + 1).unwrap();
    assert!(!a.device.tx_staging_empty());
    a.enable_loopback();
    a.disconnect(now + 2);
    assert_eq!(a.listen_at(0, [127, 0, 0, 1], 88), Err(Error::Closed));
    assert!(!a.datagram_destination_allowed(DatagramScope::LoopbackOnly, [127, 0, 0, 1], 88));
    hub.borrow_mut().block_a = false;
    let new = NetConfig::checked([10, 0, 0, 9], 24, [0; 4]).unwrap();
    a.reconnect(AddressSource::Static(new), now + 3).unwrap();
    a.poll(now + 4).unwrap();
    assert!(
        !hub.borrow()
            .to_b
            .iter()
            .any(|frame| frame.windows(marker.len()).any(|bytes| bytes == marker))
    );
}

#[test]
fn disconnect_clears_static_configuration_and_aborts_an_established_stream() {
    let hub = Shared::default();
    let mut a = static_set::<2>(&hub, true, [10, 0, 0, 1]);
    let mut b = static_set::<2>(&hub, false, [10, 0, 0, 2]);
    a.listen(0, 7).unwrap();
    b.connect(0, [10, 0, 0, 1], 7).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now, 40);
    assert_eq!(a.state(0), SlotState::Established);
    assert_eq!(b.state(0), SlotState::Established);

    a.disconnect(now + 10);
    assert_eq!(a.acquired(), None);
    assert_eq!(a.state(0), SlotState::Free);
    // The single bounded turn emitted the abort's RST to the peer.
    now += 10;
    b.poll(now).unwrap();
    assert_eq!(b.state(0), SlotState::Closed);

    // A fresh static configuration reuses the same fixed buffers/slots.
    let new = NetConfig::checked([10, 0, 0, 9], 24, [0; 4]).unwrap();
    a.reconnect(AddressSource::Static(new), now + 10).unwrap();
    assert_eq!(a.acquired().unwrap().ipv4, [10, 0, 0, 9]);
    assert_eq!(a.state(0), SlotState::Free);
    a.listen(0, 9).unwrap();
    assert_eq!(a.state(0), SlotState::Listening);
}

#[test]
fn rejected_reconnect_does_not_mutate_the_current_configuration() {
    let hub = Shared::default();
    let mut set = static_set::<2>(&hub, true, [10, 0, 0, 1]);
    assert_eq!(
        set.reconnect(AddressSource::Loopback, 10),
        Err(Error::Configuration)
    );
    let bad = AddressSource::Static(NetConfig {
        ipv4: [255, 255, 255, 255],
        prefix_len: 24,
        gateway: [0; 4],
    });
    assert_eq!(set.reconnect(bad, 10), Err(Error::Configuration));
    assert_eq!(set.acquired().unwrap().ipv4, [10, 0, 0, 1]);
    assert_eq!(set.dhcp_state(), DhcpState::NotApplicable);
}

#[cfg(feature = "dhcpv4")]
mod dhcp {
    use super::*;

    struct Bridge(HubPort);
    impl Port for Bridge {
        const BRIDGED_DHCP: bool = true;
        fn send(&mut self, frame: &[u8]) -> Result<(), device::Error> {
            self.0.send(frame)
        }
        fn receive(&mut self, out: &mut [u8; MTU]) -> Result<Option<usize>, device::Error> {
            self.0.receive(out)
        }
    }

    #[test]
    fn bridge_preserves_long_lease_but_revokes_short_lease_and_dns() {
        for (mode, seconds, assigned) in [
            (ServerMode::Normal, 305, true),
            (ServerMode::ShortLease, 95, false),
        ] {
            let hub = Shared::default();
            hub.borrow_mut().dhcp = Some(mode);
            hub.borrow_mut().dhcp_dns = Some([[10, 0, 2, 9], [0; 4], [0; 4]]);
            let (rx, tx, storage) = arena::<2>();
            let mut set = TcpSet::new(
                Bridge(HubPort {
                    hub: hub.clone(),
                    a: true,
                }),
                link(A_MAC, 7),
                AddressSource::Dhcp,
                0,
                rx,
                tx,
                storage,
            )
            .unwrap();
            for n in 1..=30 {
                set.poll(n * 100).unwrap();
            }
            assert_eq!(set.dhcp_state(), DhcpState::Assigned);
            hub.borrow_mut().dhcp = Some(ServerMode::Silent);
            for n in 4..=seconds {
                set.poll(n * 1000).unwrap();
            }
            assert_eq!(set.acquired().is_some(), assigned);
            assert_eq!(!set.dns_servers().is_empty(), assigned);
            assert_eq!(
                set.dhcp_state(),
                if assigned {
                    DhcpState::Assigned
                } else {
                    DhcpState::Pending
                }
            );
        }
    }

    fn dhcp_set(hub: &Shared) -> TcpSet<'static, HubPort, 2> {
        let (rx, tx, storage) = arena::<2>();
        TcpSet::new(
            HubPort {
                hub: hub.clone(),
                a: true,
            },
            link(A_MAC, 7),
            AddressSource::Dhcp,
            0,
            rx,
            tx,
            storage,
        )
        .unwrap()
    }

    fn drive(set: &mut TcpSet<'static, HubPort, 2>, now: &mut u64, step: u64, turns: usize) {
        for _ in 0..turns {
            *now += step;
            set.poll(*now).unwrap();
        }
    }

    #[test]
    fn dhcp_assigns_then_tcp_works() {
        let hub = Shared::default();
        hub.borrow_mut().dhcp = Some(ServerMode::Normal);
        let mut a = dhcp_set(&hub);
        assert_eq!(a.dhcp_state(), DhcpState::Pending);
        assert_eq!(a.acquired(), None);
        assert_eq!(a.connect(0, [10, 0, 2, 2], 7), Err(Error::NoAddress));
        assert_eq!(a.listen(0, 7), Err(Error::NoAddress));
        let mut now = 0;
        drive(&mut a, &mut now, 100, 30);
        assert_eq!(a.dhcp_state(), DhcpState::Assigned);
        let got = a.acquired().unwrap();
        assert_eq!(
            (got.ipv4, got.prefix_len, got.gateway),
            ([10, 0, 2, 15], 24, [10, 0, 2, 2])
        );
        let mut b = static_set::<2>(&hub, false, [10, 0, 2, 2]);
        b.listen(0, 7).unwrap();
        a.connect(0, [10, 0, 2, 2], 7).unwrap();
        pump(&mut a, &mut b, &mut now, 40);
        assert_eq!(a.state(0), SlotState::Established);
        assert_eq!(a.send(0, b"via-dhcp"), Ok(8));
        pump(&mut a, &mut b, &mut now, 20);
        let mut buf = [0u8; 16];
        assert_eq!(b.recv(0, &mut buf), Ok(8));
        assert_eq!(&buf[..8], b"via-dhcp");
    }

    #[test]
    fn dhcp_bounded_retry_fails_closed() {
        let hub = Shared::default();
        hub.borrow_mut().dhcp = Some(ServerMode::Silent);
        let mut a = dhcp_set(&hub);
        let mut now = 0;
        let steps = (DHCP_ACQUIRE_DEADLINE_MS / 1000) as usize;
        drive(&mut a, &mut now, 1000, steps - 1);
        assert_eq!(a.dhcp_state(), DhcpState::Pending);
        drive(&mut a, &mut now, 1000, 2);
        assert_eq!(a.dhcp_state(), DhcpState::Failed);
        assert_eq!(a.acquired(), None);
        assert_eq!(a.connect(0, [10, 0, 2, 2], 7), Err(Error::NoAddress));
        // A late server never revives a failed client.
        hub.borrow_mut().dhcp = Some(ServerMode::Normal);
        drive(&mut a, &mut now, 1000, 30);
        assert_eq!(a.dhcp_state(), DhcpState::Failed);
        assert_eq!(a.acquired(), None);
    }

    #[test]
    fn unusable_leases_share_the_original_acquisition_deadline() {
        let hub = Shared::default();
        hub.borrow_mut().dhcp = Some(ServerMode::UnusableRouter);
        hub.borrow_mut().delay_dhcp = true;
        let mut a = dhcp_set(&hub);
        let mut replies = 0;
        for now in (0..=DHCP_ACQUIRE_DEADLINE_MS).step_by(100) {
            let mut wire = hub.borrow_mut();
            if let Some(reply) = wire.delayed_reply.take() {
                wire.to_a.push_back(reply);
                replies += 1;
            }
            drop(wire);
            a.poll(now).unwrap();
        }
        assert!(replies > 4, "multiple unusable leases reached the client");
        assert_eq!(a.acquired(), None);
        assert_eq!(a.dhcp_state(), DhcpState::Failed);
    }

    #[test]
    fn late_first_poll_cannot_restart_acquisition() {
        let hub = Shared::default();
        hub.borrow_mut().dhcp = Some(ServerMode::Normal);
        let mut a = dhcp_set(&hub);
        a.poll(DHCP_ACQUIRE_DEADLINE_MS).unwrap();
        assert_eq!(a.acquired(), None);
        assert_eq!(a.dhcp_state(), DhcpState::Failed);
    }

    #[test]
    fn dhcp_malformed_offer_ignored() {
        for mode in [ServerMode::BadXid, ServerMode::Truncated] {
            let hub = Shared::default();
            hub.borrow_mut().dhcp = Some(mode);
            let mut a = dhcp_set(&hub);
            let mut now = 0;
            drive(&mut a, &mut now, 500, 60);
            assert_eq!(a.dhcp_state(), DhcpState::Pending);
            assert_eq!(a.acquired(), None);
            assert_eq!(a.connect(0, [10, 0, 2, 2], 7), Err(Error::NoAddress));
        }
    }

    #[test]
    fn dhcp_deconfigured_blocks_new_connect() {
        let hub = Shared::default();
        hub.borrow_mut().dhcp = Some(ServerMode::Normal);
        let mut a = dhcp_set(&hub);
        let mut now = 0;
        drive(&mut a, &mut now, 100, 30);
        assert_eq!(a.dhcp_state(), DhcpState::Assigned);
        hub.borrow_mut().dhcp = Some(ServerMode::Silent);
        drive(&mut a, &mut now, 1000, (DHCP_MAX_LEASE_SECS + 5) as usize);
        assert_eq!(a.dhcp_state(), DhcpState::Pending);
        assert_eq!(a.acquired(), None);
        assert_eq!(a.connect(0, [10, 0, 2, 2], 7), Err(Error::NoAddress));
    }

    #[test]
    fn disconnect_stops_dhcp_and_a_static_reconnect_is_not_revived_by_late_replies() {
        let hub = Shared::default();
        hub.borrow_mut().dhcp = Some(ServerMode::Normal);
        let mut a = dhcp_set(&hub);
        let mut now = 0;
        drive(&mut a, &mut now, 100, 30);
        assert_eq!(a.dhcp_state(), DhcpState::Assigned);
        a.disconnect(now + 1);
        assert_eq!(a.acquired(), None);
        assert_eq!(a.dhcp_state(), DhcpState::NotApplicable);
        let new = NetConfig::checked([10, 0, 2, 16], 24, [10, 0, 2, 2]).unwrap();
        a.reconnect(AddressSource::Static(new), now + 2).unwrap();
        assert_eq!(a.dhcp_state(), DhcpState::NotApplicable);
        assert_eq!(a.acquired().unwrap().ipv4, [10, 0, 2, 16]);
        drive(&mut a, &mut now, 100, 20);
        assert_eq!(a.acquired().unwrap().ipv4, [10, 0, 2, 16]);
        assert_eq!(a.dhcp_state(), DhcpState::NotApplicable);
    }

    #[test]
    fn static_reconnect_to_dhcp_is_pending_without_an_address() {
        let hub = Shared::default();
        hub.borrow_mut().dhcp = Some(ServerMode::Normal);
        let mut a = static_set::<2>(&hub, true, [10, 0, 0, 1]);
        a.reconnect(AddressSource::Dhcp, 1).unwrap();
        assert_eq!(a.dhcp_state(), DhcpState::Pending);
        assert_eq!(a.acquired(), None);
        assert_eq!(a.connect(0, [10, 0, 2, 2], 7), Err(Error::NoAddress));
        let mut now = 1;
        drive(&mut a, &mut now, 100, 30);
        assert_eq!(a.dhcp_state(), DhcpState::Assigned);
        assert_eq!(a.acquired().unwrap().ipv4, [10, 0, 2, 15]);
    }
    #[test]
    fn dhcp_renewal_updates_dns_without_dropping_the_lease() {
        let hub = Shared::default();
        hub.borrow_mut().dhcp = Some(ServerMode::Normal);
        hub.borrow_mut().dhcp_dns = Some([[10, 0, 2, 9], [0; 4], [0; 4]]);
        let mut a = dhcp_set(&hub);
        let mut now = 0;
        drive(&mut a, &mut now, 100, 30);
        assert_eq!(a.dhcp_state(), DhcpState::Assigned);
        assert_eq!(a.acquired().unwrap().ipv4, [10, 0, 2, 15]);
        assert_eq!(a.dns_servers(), &[[10, 0, 2, 9]]);
        assert!(a.datagram_destination_allowed(DatagramScope::InternetDns, [10, 0, 2, 9], 53));

        // DHCP got its first lease via broadcast. Renewal is unicast to
        // 10.0.2.2 and needs a real ARP peer for that server address.
        let mut b = static_set::<2>(&hub, false, [10, 0, 2, 2]);
        hub.borrow_mut().dhcp_dns = Some([[10, 0, 2, 8], [0; 4], [0; 4]]);
        for _ in 0..16_000 {
            now += 10;
            a.poll(now).unwrap();
            b.poll(now).unwrap();
        }
        assert_eq!(a.dhcp_state(), DhcpState::Assigned);
        assert_eq!(a.acquired().unwrap().ipv4, [10, 0, 2, 15]);
        assert_eq!(a.dns_servers(), &[[10, 0, 2, 8]]);
        assert!(a.datagram_destination_allowed(DatagramScope::InternetDns, [10, 0, 2, 8], 53));
        assert!(!a.datagram_destination_allowed(DatagramScope::InternetDns, [10, 0, 2, 9], 53));
    }

    #[test]
    fn dhcp_renewal_nak_drops_lease_then_fails_after_acquire_deadline() {
        let hub = Shared::default();
        hub.borrow_mut().dhcp = Some(ServerMode::Normal);
        hub.borrow_mut().dhcp_dns = Some([[10, 0, 2, 9], [0; 4], [0; 4]]);
        let mut a = dhcp_set(&hub);
        let mut now = 0;
        drive(&mut a, &mut now, 100, 30);
        assert_eq!(a.dhcp_state(), DhcpState::Assigned);
        assert_eq!(a.dns_servers(), &[[10, 0, 2, 9]]);

        let mut b = static_set::<2>(&hub, false, [10, 0, 2, 2]);
        hub.borrow_mut().dhcp = Some(ServerMode::Nak);
        for _ in 0..16_000 {
            now += 10;
            a.poll(now).unwrap();
            b.poll(now).unwrap();
        }
        assert_eq!(a.dhcp_state(), DhcpState::Pending);
        assert_eq!(a.acquired(), None);
        assert!(a.dns_servers().is_empty());
        assert_eq!(a.connect(0, [10, 0, 2, 2], 7), Err(Error::NoAddress));

        for _ in 0..6_100 {
            now += 10;
            a.poll(now).unwrap();
            b.poll(now).unwrap();
        }
        assert_eq!(a.dhcp_state(), DhcpState::Failed);
        assert_eq!(a.acquired(), None);
        assert!(a.dns_servers().is_empty());
        assert_eq!(a.connect(0, [10, 0, 2, 2], 7), Err(Error::NoAddress));
    }

    #[test]
    fn dhcp_expiry_clears_dns_and_then_fails_closed() {
        let hub = Shared::default();
        hub.borrow_mut().dhcp = Some(ServerMode::Normal);
        hub.borrow_mut().dhcp_dns = Some([[10, 0, 2, 9], [0; 4], [0; 4]]);
        let mut a = dhcp_set(&hub);
        let mut now = 0;
        drive(&mut a, &mut now, 100, 30);
        assert_eq!(a.dhcp_state(), DhcpState::Assigned);
        assert_eq!(a.dns_servers(), &[[10, 0, 2, 9]]);

        hub.borrow_mut().dhcp = Some(ServerMode::Silent);
        drive(&mut a, &mut now, 1000, (DHCP_MAX_LEASE_SECS + 5) as usize);
        assert_eq!(a.dhcp_state(), DhcpState::Pending);
        assert_eq!(a.acquired(), None);
        assert!(a.dns_servers().is_empty());
        assert_eq!(a.connect(0, [10, 0, 2, 2], 7), Err(Error::NoAddress));

        drive(&mut a, &mut now, 1000, 61);
        assert_eq!(a.dhcp_state(), DhcpState::Failed);
        assert_eq!(a.acquired(), None);
        assert!(a.dns_servers().is_empty());
        assert_eq!(a.connect(0, [10, 0, 2, 2], 7), Err(Error::NoAddress));
    }
}
