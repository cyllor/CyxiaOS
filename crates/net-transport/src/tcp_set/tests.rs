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
    Truncated,
}

#[derive(Default)]
struct Hub {
    to_a: VecDeque<Vec<u8>>,
    to_b: VecDeque<Vec<u8>>,
    dhcp: Option<ServerMode>,
}
type Shared = Rc<RefCell<Hub>>;

struct HubPort {
    hub: Shared,
    a: bool,
}

impl Port for HubPort {
    fn send(&mut self, frame: &[u8]) -> Result<(), device::Error> {
        let mut hub = self.hub.borrow_mut();
        if self.a && is_dhcp_client_frame(frame) {
            if let Some(mode) = hub.dhcp
                && let Some(reply) = dhcp_reply(frame, mode)
            {
                hub.to_a.push_back(reply);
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
fn dhcp_reply(frame: &[u8], mode: ServerMode) -> Option<Vec<u8>> {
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
    let message_type = match request.message_type {
        DhcpMessageType::Discover => DhcpMessageType::Offer,
        DhcpMessageType::Request => DhcpMessageType::Ack,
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
        router: Some(server),
        subnet_mask: Some(Ipv4Address::new(255, 255, 255, 0)),
        relay_agent_ip: Ipv4Address::UNSPECIFIED,
        broadcast: false,
        requested_ip: None,
        client_identifier: None,
        server_identifier: Some(server),
        parameter_request_list: None,
        dns_servers: None,
        max_size: None,
        lease_duration: Some(86_400),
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
fn dhcp_reply(_: &[u8], _: ServerMode) -> Option<Vec<u8>> {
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
    let (rx, tx, storage) = arena::<N>();
    let config = NetConfig::checked(ip, 24, [0; 4]).unwrap();
    TcpSet::new(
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
    )
    .unwrap()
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
mod dhcp {
    use super::*;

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
}
