//! Actual smoltcp packet/stream tests for the isolated OpenSSH network service.
#![cfg(feature = "smoltcp")]
#[allow(dead_code)]
#[path = "../../../kernel/src/desktop/network.rs"]
mod network;

use cyxia_net_transport::{
    device::{self, MTU, Port},
    tcp_set::{AddressSource, Link, NetConfig, SLOT_BUFFER_SIZE, SocketStorage, TcpSet},
};
use cyxia_posix::{
    Errno,
    inet::{POLLIN, POLLOUT, POLLRDHUP},
};
use network::{NativeNetAuthority as Authority, SLOTS, Service};
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

#[derive(Default)]
struct Wire {
    inbox: [VecDeque<Vec<u8>>; 2],
    sent: [usize; 2],
    block: bool,
}
struct Nic(Rc<RefCell<Wire>>, usize);
impl Port for Nic {
    fn send(&mut self, frame: &[u8]) -> Result<(), device::Error> {
        let mut w = self.0.borrow_mut();
        if w.block {
            return Err(device::Error::WouldBlock);
        }
        w.sent[self.1] += 1;
        w.inbox[1 - self.1].push_back(frame.to_vec());
        Ok(())
    }
    fn receive(&mut self, out: &mut [u8; MTU]) -> Result<Option<usize>, device::Error> {
        Ok(self.0.borrow_mut().inbox[self.1].pop_front().map(|f| {
            out[..f.len()].copy_from_slice(&f);
            f.len()
        }))
    }
}
fn stack<const N: usize>(
    wire: &Rc<RefCell<Wire>>,
    side: usize,
    address: [u8; 4],
) -> TcpSet<'static, Nic, N> {
    let buffers = || vec![[0; SLOT_BUFFER_SIZE]; N].leak().try_into().unwrap();
    let storage = (0..=N)
        .map(|_| SocketStorage::EMPTY)
        .collect::<Vec<_>>()
        .leak();
    TcpSet::new(
        Nic(wire.clone(), side),
        Link {
            mac: [2, 0, 0, 0, 0, side as u8 + 1],
            random_seed: side as u64 + 7,
        },
        AddressSource::Static(NetConfig::checked(address, 24, [0; 4]).unwrap()),
        0,
        buffers(),
        buffers(),
        storage,
    )
    .unwrap()
}
fn service() -> (Service<'static, Nic>, Rc<RefCell<Wire>>) {
    let wire = Rc::new(RefCell::new(Wire::default()));
    (
        Service::new(stack::<SLOTS>(&wire, 0, [10, 0, 2, 15]), true),
        wire,
    )
}
fn pump(service: &mut Service<'_, Nic>, now: &mut u64) {
    for _ in 0..30 {
        *now += 10;
        service.poll_turn(*now);
    }
}
fn pair(service: &mut Service<'_, Nic>, now: &mut u64) -> (u64, u64, u64) {
    let listener = service.socket(11, Authority::LoopbackProbe).unwrap();
    service.bind(11, listener, [127, 0, 0, 1], 0).unwrap();
    let (address, port) = service.name(11, listener, false).unwrap();
    assert_eq!(address, [127, 0, 0, 1]);
    assert!(port >= 49152);
    service.listen(11, listener, 2).unwrap();
    let client = service.socket(22, Authority::LoopbackProbe).unwrap();
    assert_eq!(
        service.connect(22, client, address, port),
        Err(Errno::Again)
    );
    pump(service, now);
    let accepted = service.accept_for(11, listener, 33).unwrap();
    assert_eq!(service.name(33, accepted, false).unwrap(), (address, port));
    assert_eq!(service.name(22, client, true).unwrap(), (address, port));
    (listener, client, accepted)
}

#[test]
fn authority_addresses_generation_and_accept_owner_are_enforced() {
    let (mut s, wire) = service();
    let mut now = 0;
    assert_eq!(s.socket(0, Authority::SshServer), Err(Errno::Access));
    assert_eq!(s.socket(1, Authority::None), Err(Errno::Access));
    let ssh = s.socket(1, Authority::SshServer).unwrap();
    assert_eq!(s.bind(1, ssh, [0; 4], 2223), Err(Errno::Access));
    assert_eq!(s.connect(1, ssh, [127, 0, 0, 1], 2222), Err(Errno::Access));
    let (listener, client, accepted) = pair(&mut s, &mut now);
    assert_eq!(s.write(11, accepted, b"wrong owner"), Err(Errno::Badf));
    assert_eq!(s.write(33, accepted, b"ok"), Ok(2));
    pump(&mut s, &mut now);
    let mut out = [0; 8];
    assert_eq!(s.read(22, client, &mut out), Ok(2));
    assert_eq!(&out[..2], b"ok");
    s.close(11, listener).unwrap();
    assert_eq!(s.close(11, listener), Err(Errno::Badf));
    let fresh = s.socket(11, Authority::LoopbackProbe).unwrap();
    assert_ne!(fresh, listener);
    assert_eq!(s.listen(11, listener, 1), Err(Errno::Badf));
    assert_eq!(s.write(33, accepted, b"listener closed"), Ok(15));
    assert_eq!(
        wire.borrow().sent,
        [0, 0],
        "loopback traffic never used a NIC"
    );
}

#[test]
fn tcp_peek_distinguishes_idle_data_and_eof_without_consuming() {
    let (mut s, _) = service();
    let mut now = 0;
    let (_, client, server) = pair(&mut s, &mut now);
    let mut buf = [0; 4];
    assert_eq!(s.peek(33, server, &mut buf), Err(Errno::Again));
    assert!(s.peek(22, server, &mut buf).is_err());
    assert_eq!(s.write(22, client, b"test"), Ok(4));
    pump(&mut s, &mut now);
    let events = s.poll_nonconsuming(33, server).unwrap();
    for _ in 0..2 {
        assert_eq!(s.peek(33, server, &mut buf[..1]), Ok(1));
        assert_eq!(buf[0], b't');
        assert_eq!(s.poll_nonconsuming(33, server), Ok(events));
    }
    assert_eq!(s.read(33, server, &mut buf), Ok(4));
    assert_eq!(&buf, b"test");
    assert_eq!(s.peek(33, server, &mut buf), Err(Errno::Again));
    s.shutdown(22, client, 1).unwrap();
    pump(&mut s, &mut now);
    assert_eq!(s.peek(33, server, &mut buf), Ok(0));
    assert_eq!(s.read(33, server, &mut buf), Ok(0));
}

#[test]
fn readiness_is_nonconsuming_and_new_data_has_edges_while_already_readable() {
    let (mut s, _) = service();
    let mut now = 0;
    let (_, client, server) = pair(&mut s, &mut now);
    s.clear_wakes();
    s.write(22, client, b"a").unwrap();
    pump(&mut s, &mut now);
    assert_ne!(s.poll_nonconsuming(33, server).unwrap() & POLLIN, 0);
    assert_ne!(s.wake_mask(33, server).unwrap() & POLLIN, 0);
    let snapshot = s.poll_nonconsuming(33, server).unwrap();
    assert_eq!(s.poll_nonconsuming(33, server).unwrap(), snapshot);
    s.clear_wakes();
    pump(&mut s, &mut now);
    assert_eq!(
        s.wake_mask(33, server).unwrap(),
        0,
        "stable readability cannot invent EPOLLET edges"
    );
    s.write(22, client, b"b").unwrap();
    pump(&mut s, &mut now);
    assert_ne!(
        s.wake_mask(33, server).unwrap() & POLLIN,
        0,
        "new bytes must notify despite prior unread bytes"
    );
    let mut bytes = [0; 8];
    assert_eq!(s.read(33, server, &mut bytes), Ok(2));
    assert_eq!(&bytes[..2], b"ab");
    assert_eq!(s.read(33, server, &mut bytes), Err(Errno::Again));
    s.clear_wakes();
    s.shutdown(22, client, 1).unwrap();
    pump(&mut s, &mut now);
    assert_ne!(s.poll_nonconsuming(33, server).unwrap() & POLLRDHUP, 0);
    assert_ne!(s.wake_mask(33, server).unwrap() & POLLRDHUP, 0);
    assert_eq!(s.read(33, server, &mut bytes), Ok(0));
    assert_ne!(s.poll_nonconsuming(33, server).unwrap() & POLLOUT, 0);
    assert_eq!(s.so_error(33, server), Ok(0));
}

#[test]
fn external_ipv4_listener_uses_the_actual_packet_wire() {
    let (mut s, wire) = service();
    let mut peer = stack::<2>(&wire, 1, [10, 0, 2, 2]);
    let mut now = 0;
    let listener = s.socket(9, Authority::SshServer).unwrap();
    assert_eq!(s.nodelay(9, listener), Ok(false));
    assert_eq!(s.keepalive(9, listener), Ok(false));
    s.set_nodelay(9, listener, true).unwrap();
    s.set_keepalive(9, listener, true).unwrap();
    s.bind(9, listener, [0; 4], 2222).unwrap();
    s.listen(9, listener, 3).unwrap();
    peer.connect(0, [10, 0, 2, 15], 2222).unwrap();
    for _ in 0..60 {
        now += 10;
        s.poll_turn(now);
        peer.poll(now).unwrap();
    }
    let accepted = s.accept_for(9, listener, 10).unwrap();
    assert_eq!(s.nodelay(10, accepted), Ok(true));
    assert_eq!(s.keepalive(10, accepted), Ok(true));
    assert_eq!(s.name(10, accepted, false).unwrap(), ([10, 0, 2, 15], 2222));
    assert_eq!(s.name(10, accepted, true).unwrap().0, [10, 0, 2, 2]);
    peer.send(0, b"SSH-2.0-real-peer\r\n").unwrap();
    for _ in 0..20 {
        now += 10;
        s.poll_turn(now);
        peer.poll(now).unwrap();
    }
    let mut bytes = [0; 32];
    assert_eq!(s.read(10, accepted, &mut bytes), Ok(19));
    assert_eq!(&bytes[..19], b"SSH-2.0-real-peer\r\n");
    assert!(wire.borrow().sent[0] > 0 && wire.borrow().sent[1] > 0);
    let before = wire.borrow().sent;
    now += 30_001;
    for _ in 0..20 {
        now += 10;
        s.poll_turn(now);
        peer.poll(now).unwrap();
    }
    let after = wire.borrow().sent;
    assert!(
        after[0] > before[0] && after[1] > before[1],
        "enabled TCP keepalive produced and acknowledged actual packets"
    );
    assert_eq!(s.so_error(10, accepted), Ok(0));
}

#[test]
fn refused_connect_has_real_single_consume_so_error() {
    let (mut s, _) = service();
    let mut now = 0;
    let c = s.socket(4, Authority::LoopbackProbe).unwrap();
    assert_eq!(s.connect(4, c, [127, 0, 0, 1], 61234), Err(Errno::Again));
    pump(&mut s, &mut now);
    assert_eq!(s.so_error(4, c), Ok(Errno::Connrefused as u32));
    assert_eq!(s.so_error(4, c), Ok(0));
}

#[test]
fn read_shutdown_discards_data_but_keeps_the_send_half_and_fin_draining() {
    let (mut s, _) = service();
    let mut now = 0;
    let (_, client, server) = pair(&mut s, &mut now);
    s.write(22, client, b"discard").unwrap();
    pump(&mut s, &mut now);
    s.shutdown(33, server, 0).unwrap();
    let mut bytes = [0; 16];
    assert_eq!(s.read(33, server, &mut bytes), Ok(0));
    assert_eq!(s.write(33, server, b"reply"), Ok(5));
    s.close(33, server).unwrap();
    assert!(s.status().draining > 0);
    pump(&mut s, &mut now);
    assert_eq!(s.read(22, client, &mut bytes), Ok(5));
    assert_eq!(&bytes[..5], b"reply");
    assert_eq!(s.read(22, client, &mut bytes), Ok(0));
}

#[test]
fn internet_client_supports_getname_poll_shutdown_and_close() {
    let (mut s, _) = service();
    let mut now = 0;
    let listener = s.socket(11, Authority::LoopbackProbe).unwrap();
    s.bind(11, listener, [127, 0, 0, 1], 0).unwrap();
    let (address, port) = s.name(11, listener, false).unwrap();
    s.listen(11, listener, 2).unwrap();

    let client = s.socket(22, Authority::InternetClient).unwrap();
    assert_eq!(s.connect(22, client, address, port), Err(Errno::Again));
    pump(&mut s, &mut now);
    let accepted = s.accept_for(11, listener, 33).unwrap();

    // The client-side peer-name service is available to InternetClient, not
    // just to the loopback probe. An unbound connect still has a real local
    // port allocated by InetSockets.
    let local = s.name(22, client, false).unwrap();
    assert_eq!(local.0, [127, 0, 0, 1]);
    assert!(local.1 >= 49152);
    assert_eq!(s.name(22, client, true).unwrap(), (address, port));
    assert_eq!(s.name(33, accepted, false).unwrap(), (address, port));
    assert_eq!(s.so_error(22, client), Ok(0));
    assert_ne!(s.poll_nonconsuming(22, client).unwrap() & POLLOUT, 0);

    assert_eq!(s.write(22, client, b"ping"), Ok(4));
    pump(&mut s, &mut now);
    assert_ne!(s.poll_nonconsuming(33, accepted).unwrap() & POLLIN, 0);
    let mut bytes = [0; 8];
    assert_eq!(s.read(33, accepted, &mut bytes), Ok(4));
    assert_eq!(&bytes[..4], b"ping");

    assert_eq!(s.shutdown(22, client, 1), Ok(()));
    pump(&mut s, &mut now);
    assert_ne!(s.poll_nonconsuming(33, accepted).unwrap() & POLLRDHUP, 0);
    assert_eq!(s.read(33, accepted, &mut bytes), Ok(0));

    s.close(22, client).unwrap();
    assert_eq!(s.close(22, client), Err(Errno::Badf));
    assert_eq!(s.poll_nonconsuming(22, client), Err(Errno::Badf));
}
