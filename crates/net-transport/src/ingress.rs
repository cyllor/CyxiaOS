//! Structural admission of a single Ethernet frame for a configured Echo
//! listener. No connection state, credentials or authority are passed in.
use crate::device::MTU;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol, IpAddress,
    IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ListenerFrame {
    Syn,
    Other,
}

pub fn eligible(frame: &[u8], mac: [u8; 6], local: [u8; 4], peer: [u8; 4], port: u16) -> bool {
    listener_frame(frame, mac, local, peer, port).is_some()
}

/// Classify an ordinary TCP opening to the installed listener before the
/// socket considers allocating a half-open connection.
pub fn listener_frame(
    frame: &[u8],
    mac: [u8; 6],
    local: [u8; 4],
    peer: [u8; 4],
    port: u16,
) -> Option<ListenerFrame> {
    if frame.len() > MTU {
        return None;
    }
    let frame = EthernetFrame::new_checked(frame).ok()?;
    let mac = EthernetAddress(mac);
    let local = Ipv4Address::from_octets(local);
    let peer = Ipv4Address::from_octets(peer);
    let destination = frame.dst_addr();
    match frame.ethertype() {
        EthernetProtocol::Arp if destination == mac || destination.is_broadcast() => {
            let arp = ArpPacket::new_checked(frame.payload()).ok()?;
            let ArpRepr::EthernetIpv4 {
                operation,
                source_hardware_addr,
                source_protocol_addr,
                target_hardware_addr,
                target_protocol_addr,
            } = ArpRepr::parse(&arp).ok()?
            else {
                return None;
            };
            (source_hardware_addr == frame.src_addr()
                && source_hardware_addr.is_unicast()
                && source_protocol_addr == peer
                && target_protocol_addr == local
                && match operation {
                    ArpOperation::Request => true,
                    ArpOperation::Reply => destination == mac && target_hardware_addr == mac,
                    _ => false,
                })
            .then_some(ListenerFrame::Other)
        }
        EthernetProtocol::Ipv4 if destination == mac => {
            tcp_control(frame.payload(), local, peer, port).map(|kind| match kind {
                (TcpControl::Syn, false) => ListenerFrame::Syn,
                _ => ListenerFrame::Other,
            })
        }
        _ => None,
    }
}

fn tcp_control(
    payload: &[u8],
    local: Ipv4Address,
    peer: Ipv4Address,
    port: u16,
) -> Option<(TcpControl, bool)> {
    let checksums = ChecksumCapabilities::default();
    let ip = Ipv4Packet::new_checked(payload).ok()?;
    if ip.header_len() != 20
        || ip.more_frags()
        || ip.frag_offset() != 0
        || ip.src_addr() != peer
        || ip.dst_addr() != local
        || ip.next_header() != IpProtocol::Tcp
        || Ipv4Repr::parse(&ip, &checksums).is_err()
    {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    let tcp = TcpRepr::parse(
        &tcp,
        &IpAddress::Ipv4(peer),
        &IpAddress::Ipv4(local),
        &checksums,
    )
    .ok()?;
    (tcp.dst_port == port).then_some((tcp.control, tcp.ack_number.is_some()))
}
