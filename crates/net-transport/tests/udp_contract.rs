//! Host contract for the opt-in bounded UDP diagnostic datapath.
//! No NIC is attached: only the explicit loopback address is exercised.
use cyxia_net_transport::{
    device::{Error as PortError, MTU, Port},
    tcp_set::{
        AddressSource, DatagramScope, Error, Link, SLOT_BUFFER_SIZE, SocketStorage, TcpSet,
        UDP_BUFFER_SIZE, UDP_MAX_DATAGRAM, UDP_METADATA_SLOTS, UDP_SLOTS,
    },
};
use smoltcp::socket::udp::PacketMetadata;

struct NoNic;
impl Port for NoNic {
    fn send(&mut self, _frame: &[u8]) -> Result<(), PortError> {
        Err(PortError::WouldBlock)
    }
    fn receive(&mut self, _out: &mut [u8; MTU]) -> Result<Option<usize>, PortError> {
        Ok(None)
    }
}

fn leak<T>(value: T) -> &'static mut T {
    Box::leak(Box::new(value))
}

fn set() -> TcpSet<'static, NoNic, 1> {
    let rx = leak([[0u8; SLOT_BUFFER_SIZE]; 1]);
    let tx = leak([[0u8; SLOT_BUFFER_SIZE]; 1]);
    let storage = leak([SocketStorage::EMPTY; 1 + 1 + UDP_SLOTS]);
    TcpSet::new(
        NoNic,
        Link {
            mac: [2, 0, 0, 0, 0, 1],
            random_seed: 7,
        },
        AddressSource::Loopback,
        0,
        rx,
        tx,
        storage,
    )
    .unwrap()
}

fn try_add(set: &mut TcpSet<'static, NoNic, 1>) -> Result<usize, Error> {
    let rx_meta = leak([PacketMetadata::EMPTY; UDP_METADATA_SLOTS]);
    let rx_payload = leak([0u8; UDP_BUFFER_SIZE]);
    let tx_meta = leak([PacketMetadata::EMPTY; UDP_METADATA_SLOTS]);
    let tx_payload = leak([0u8; UDP_BUFFER_SIZE]);
    set.add_udp_socket(rx_meta, rx_payload, tx_meta, tx_payload)
}

fn add(set: &mut TcpSet<'static, NoNic, 1>) -> usize {
    try_add(set).unwrap()
}

#[test]
fn loopback_udp_sendto_recvfrom_and_queue_bounds() {
    let mut set = set();
    let slot = add(&mut set);
    assert_eq!(slot, 0);

    // No bind -> no send. The socket cannot reach an arbitrary endpoint by
    // simply calling sendto before the caller's bind/authority check.
    assert_eq!(
        set.udp_send_to(slot, [127, 0, 0, 1], 40000, b"ping"),
        Err(Error::Closed)
    );
    assert_eq!(set.udp_bind(slot, [127, 0, 0, 1], 40000), Ok(()));
    assert_eq!(
        set.udp_bind(slot, [127, 0, 0, 1], 40000),
        Err(Error::Socket)
    );
    assert_eq!(set.udp_local_endpoint(slot), Ok(([127, 0, 0, 1], 40000)));
    let oversized = [0u8; UDP_MAX_DATAGRAM + 1];
    assert_eq!(
        set.udp_send_to(slot, [127, 0, 0, 1], 40000, &oversized),
        Err(Error::Capacity)
    );
    assert_eq!(set.poll(1), Ok(()));
    assert_eq!(set.poll(2), Ok(()));
    // No amount of polling fabricates a datagram that was not queued.
    let mut buf = [0u8; 64];
    assert_eq!(set.udp_recv_from(slot, &mut buf), Err(Error::WouldBlock));

    assert_eq!(set.udp_send_to(slot, [127, 0, 0, 1], 40000, b"ping"), Ok(4));
    let mut got = None;
    for tick in 3..40 {
        assert_eq!(set.poll(tick), Ok(()));
        if let Ok((n, from)) = set.udp_recv_from(slot, &mut buf) {
            got = Some((n, from));
            break;
        }
    }
    let (n, from) = got.expect("loopback datagram was not delivered");
    assert_eq!(&buf[..n], b"ping");
    assert_eq!(from, ([127, 0, 0, 1], 40000));
    assert_eq!(set.udp_recv_from(slot, &mut buf), Err(Error::WouldBlock));

    for _ in 1..UDP_SLOTS {
        add(&mut set);
    }
    assert_eq!(try_add(&mut set), Err(Error::Capacity));
    set.udp_close(slot);
    assert_eq!(set.udp_local_endpoint(slot), Err(Error::Closed));
    assert_eq!(
        set.udp_send_to(slot, [127, 0, 0, 1], 40000, b"x"),
        Err(Error::Closed)
    );
}

#[test]
fn udp_source_address_and_size_are_not_widened() {
    let mut set = set();
    let slot = add(&mut set);
    assert_eq!(
        set.udp_bind(slot, [10, 0, 2, 15], 40000),
        Err(Error::Configuration)
    );
    assert_eq!(set.udp_bind(slot, [0, 0, 0, 0], 40000), Ok(()));
    assert_eq!(
        set.udp_send_to(slot, [10, 0, 2, 2], 53, b"x"),
        Err(Error::NoAddress)
    );
    assert_eq!(
        set.udp_send_to(slot, [224, 0, 0, 1], 53, b"x"),
        Err(Error::Configuration)
    );
    assert_eq!(
        set.udp_send_to(slot, [127, 0, 0, 1], 0, b"x"),
        Err(Error::Configuration)
    );
}

#[test]
fn loopback_authority_cannot_reach_external_and_internet_scope_is_dns_only() {
    let set = set();
    // Loopback-only/ordinary authorities get no external destination.
    assert!(set.datagram_destination_allowed(DatagramScope::LoopbackOnly, [127, 0, 0, 1], 40000));
    assert!(!set.datagram_destination_allowed(DatagramScope::LoopbackOnly, [10, 0, 2, 3], 53));
    assert!(!set.datagram_destination_allowed(DatagramScope::LoopbackOnly, [8, 8, 8, 8], 53));
    // InternetDatagram admits the QEMU resolver on DNS/53 only.
    assert!(set.datagram_destination_allowed(DatagramScope::InternetDns, [10, 0, 2, 3], 53));
    assert!(!set.datagram_destination_allowed(DatagramScope::InternetDns, [10, 0, 2, 3], 54));
    assert!(!set.datagram_destination_allowed(DatagramScope::InternetDns, [8, 8, 8, 8], 53));
    assert!(!set.datagram_destination_allowed(DatagramScope::InternetDns, [0, 0, 0, 0], 53));
    // Service maps absent/other authorities to None; no scope => no destination.
    let no_scope: Option<DatagramScope> = None;
    assert!(
        !no_scope.is_some_and(|scope| set.datagram_destination_allowed(scope, [10, 0, 2, 3], 53))
    );
}

#[test]
fn internet_general_scope_is_unicast_udp_only_for_internet_client() {
    let set = set();
    // Trusted InternetClient general UDP: any IPv4 unicast, any non-zero port.
    assert!(set.datagram_destination_allowed(
        DatagramScope::InternetGeneral,
        [93, 184, 216, 34],
        443
    ));
    assert!(set.datagram_destination_allowed(DatagramScope::InternetGeneral, [1, 1, 1, 1], 53));
    assert!(set.datagram_destination_allowed(DatagramScope::InternetGeneral, [10, 0, 2, 3], 54));
    // Loopback is in scope (as with InternetClient TCP); unspecified,
    // multicast/broadcast and port zero are not.
    assert!(set.datagram_destination_allowed(DatagramScope::InternetGeneral, [127, 0, 0, 1], 53));
    assert!(!set.datagram_destination_allowed(DatagramScope::InternetGeneral, [0, 0, 0, 0], 53));
    assert!(!set.datagram_destination_allowed(
        DatagramScope::InternetGeneral,
        [224, 0, 0, 251],
        1900
    ));
    assert!(!set.datagram_destination_allowed(
        DatagramScope::InternetGeneral,
        [255, 255, 255, 255],
        53
    ));
    assert!(!set.datagram_destination_allowed(DatagramScope::InternetGeneral, [8, 8, 8, 8], 0));
    // The lower InternetDatagram scope stays DNS-only.
    assert!(!set.datagram_destination_allowed(DatagramScope::InternetDns, [93, 184, 216, 34], 443));
}
