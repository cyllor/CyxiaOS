extern crate std;
use super::*;
use std::{cell::RefCell, rc::Rc, vec::Vec};

#[derive(Default)]
struct Log {
    next: u32,
    closed: Vec<ConnId>,
    deny_connect: bool,
    connecting: bool,
    last_bound: Option<u16>,
    pending_accept: Option<ConnId>,
}

#[derive(Clone, Default)]
struct Mock(Rc<RefCell<Log>>);

impl Mock {
    fn fresh(&self) -> ConnId {
        let mut log = self.0.borrow_mut();
        log.next += 1;
        ConnId(log.next)
    }
}

impl InetBackend for Mock {
    fn port_in_use(&self, _: u16) -> bool {
        false
    }
    fn connect(
        &mut self,
        _: [u8; 4],
        _: u16,
        bound: Option<u16>,
        _: &dyn Fn(u16) -> bool,
    ) -> Result<ConnId, Errno> {
        self.0.borrow_mut().last_bound = bound;
        if self.0.borrow().deny_connect {
            return Err(Errno::Access);
        }
        Ok(self.fresh())
    }
    fn connect_status(&self, _: ConnId) -> Result<(), Errno> {
        if self.0.borrow().connecting {
            Err(Errno::Again)
        } else {
            Ok(())
        }
    }
    fn listen(&mut self, _: u16) -> Result<ConnId, Errno> {
        Ok(self.fresh())
    }
    fn accept(&mut self, _: ConnId) -> Result<Option<ConnId>, Errno> {
        Ok(self.0.borrow_mut().pending_accept.take())
    }
    fn send(&mut self, _: ConnId, bytes: &[u8]) -> Result<usize, Errno> {
        Ok(bytes.len())
    }
    fn recv(&mut self, _: ConnId, buf: &mut [u8]) -> Result<usize, Errno> {
        buf.iter_mut().for_each(|b| *b = 0x5a);
        Ok(buf.len())
    }
    fn shutdown_write(&mut self, _: ConnId) -> Result<(), Errno> {
        Ok(())
    }
    fn close(&mut self, id: ConnId) {
        self.0.borrow_mut().closed.push(id);
    }
    fn datagram_bind(&mut self, _: [u8; 4], _: u16) -> Result<ConnId, Errno> {
        Ok(self.fresh())
    }
    fn datagram_send_to(
        &mut self,
        _: ConnId,
        _: [u8; 4],
        _: u16,
        bytes: &[u8],
    ) -> Result<usize, Errno> {
        Ok(bytes.len())
    }
    fn datagram_recv_from(
        &mut self,
        _: ConnId,
        buf: &mut [u8],
    ) -> Result<(usize, [u8; 4], u16), Errno> {
        let n = buf.len().min(3);
        buf[..n].fill(0x5a);
        Ok((n, [127, 0, 0, 1], 9999))
    }
}

fn sockets(endpoints: usize) -> (InetSockets<Mock>, Mock) {
    let mock = Mock::default();
    (InetSockets::new(mock.clone(), endpoints), mock)
}

#[test]
fn dgram_is_admitted_and_raw_fails_real() {
    let (mut s, _) = sockets(4);
    assert!(s.socket(1, SOCK_DGRAM).is_ok());
    assert_eq!(s.socket(1, SOCK_RAW), Err(Errno::Protonosupport));
    assert_eq!(s.socket(1, 99), Err(Errno::Inval));
    assert!(s.socket(1, SOCK_STREAM).is_ok());
}

#[test]
fn datagram_bind_send_to_recv_from_and_close() {
    let (mut s, mock) = sockets(4);
    let h = s.socket(1, SOCK_DGRAM).unwrap();
    assert_eq!(s.connect(1, h, [127, 0, 0, 1], 9), Err(Errno::Opnotsupp));
    assert_eq!(s.listen(1, h), Err(Errno::Opnotsupp));
    assert_eq!(s.send(1, h, b"x"), Err(Errno::Notconn));
    s.bind(1, h, 44444).unwrap();
    assert_eq!(s.name(1, h, false), Ok(([0, 0, 0, 0], 44444)));
    assert_eq!(s.name(1, h, true), Err(Errno::Notconn));
    assert_eq!(
        s.send_to(2, h, [127, 0, 0, 1], 44444, b"abc"),
        Err(Errno::Badf)
    );
    assert_eq!(s.send_to(1, h, [127, 0, 0, 1], 44444, b"abc"), Ok(3));
    let mut buf = [0u8; 8];
    assert_eq!(s.recv_from(1, h, &mut buf), Ok((3, [127, 0, 0, 1], 9999)));
    assert_eq!(&buf[..3], &[0x5a; 3]);
    s.close(1, h).unwrap();
    assert_eq!(mock.0.borrow().closed, [ConnId(1)]);
    assert_eq!(
        s.send_to(1, h, [127, 0, 0, 1], 44444, b"x"),
        Err(Errno::Badf)
    );
}

#[test]
fn datagram_send_to_auto_binds_an_ephemeral_port() {
    let (mut s, _) = sockets(4);
    let h = s.socket(1, SOCK_DGRAM).unwrap();
    assert_eq!(s.send_to(1, h, [10, 0, 2, 3], 53, b"q"), Ok(1));
    let (address, port) = s.name(1, h, false).unwrap();
    assert_eq!(address, [0, 0, 0, 0]);
    assert!(port >= 49152);
}

#[test]
fn inet6_fails_real() {
    assert_eq!(InetSockets::<Mock>::domain_supported(AF_INET), Ok(()));
    assert_eq!(
        InetSockets::<Mock>::domain_supported(AF_INET6),
        Err(Errno::Afnotsupport)
    );
    assert_eq!(
        InetSockets::<Mock>::domain_supported(16),
        Err(Errno::Afnotsupport)
    );
}

#[test]
fn foreign_owner_ebadf() {
    let (mut s, _) = sockets(4);
    let h = s.socket(1, SOCK_STREAM).unwrap();
    assert_eq!(s.connect(2, h, [10, 0, 2, 2], 7), Err(Errno::Badf));
    assert_eq!(s.send(2, h, b"x"), Err(Errno::Badf));
    assert_eq!(s.close(2, h), Err(Errno::Badf));
    assert_eq!(s.connect(1, h, [10, 0, 2, 2], 7), Ok(()));
}

#[test]
fn close_reclaims_once() {
    let (mut s, mock) = sockets(4);
    let h = s.socket(1, SOCK_STREAM).unwrap();
    s.connect(1, h, [10, 0, 2, 2], 7).unwrap();
    assert_eq!(s.close(1, h), Ok(()));
    assert_eq!(s.close(1, h), Err(Errno::Badf));
    assert_eq!(mock.0.borrow().closed, [ConnId(1)]);
    // A reused slot never revalidates the stale handle.
    let again = s.socket(1, SOCK_STREAM).unwrap();
    assert_ne!(again, h);
    assert_eq!(s.send(1, h, b"x"), Err(Errno::Badf));
}

#[test]
fn reclaim_owner_closes_all() {
    let (mut s, mock) = sockets(4);
    let a = s.socket(1, SOCK_STREAM).unwrap();
    let b = s.socket(1, SOCK_STREAM).unwrap();
    let other = s.socket(2, SOCK_STREAM).unwrap();
    s.connect(1, a, [10, 0, 2, 2], 7).unwrap();
    s.bind(1, b, 80).unwrap();
    s.listen(1, b).unwrap();
    s.connect(2, other, [10, 0, 2, 2], 7).unwrap();
    s.reclaim_owner(1);
    let mut closed = mock.0.borrow().closed.clone();
    closed.sort_by_key(|c| c.0);
    assert_eq!(closed, [ConnId(1), ConnId(2)]);
    assert_eq!(s.close(1, a), Err(Errno::Badf));
    assert_eq!(s.send(2, other, b"x"), Ok(1));
    assert_eq!(s.open_count(), 1);
}

#[test]
fn endpoint_quota_backpressure() {
    let (mut s, mock) = sockets(2);
    let l = s.socket(1, SOCK_STREAM).unwrap();
    s.socket(1, SOCK_STREAM).unwrap();
    assert_eq!(s.socket(1, SOCK_STREAM), Err(Errno::Mfile));
    // accept with no free endpoint must not consume the backend connection.
    s.bind(1, l, 80).unwrap();
    s.listen(1, l).unwrap();
    mock.0.borrow_mut().pending_accept = Some(ConnId(42));
    assert_eq!(s.accept(1, l), Err(Errno::Mfile));
    assert_eq!(mock.0.borrow().pending_accept, Some(ConnId(42)));
    assert_eq!(
        sockets(MAX_INET_ENDPOINTS + 1).0.limit(),
        MAX_INET_ENDPOINTS
    );
}

#[test]
fn accept_yields_owned_connection() {
    let (mut s, mock) = sockets(4);
    let l = s.socket(1, SOCK_STREAM).unwrap();
    assert_eq!(s.listen(1, l), Err(Errno::Inval), "listen requires bind");
    s.bind(1, l, 80).unwrap();
    s.listen(1, l).unwrap();
    assert_eq!(s.accept(1, l), Err(Errno::Again));
    mock.0.borrow_mut().pending_accept = Some(ConnId(9));
    let c = s.accept(1, l).unwrap();
    let mut buf = [0u8; 3];
    assert_eq!(s.recv(1, c, &mut buf), Ok(3));
    assert_eq!(s.recv(2, c, &mut buf), Err(Errno::Badf));
    assert_eq!(s.send(1, l, b"x"), Err(Errno::Notconn));
    assert_eq!(s.shutdown_write(1, c), Ok(()));
}

#[test]
fn egress_denied_propagates() {
    let (mut s, mock) = sockets(4);
    mock.0.borrow_mut().deny_connect = true;
    let h = s.socket(1, SOCK_STREAM).unwrap();
    assert_eq!(s.connect(1, h, [8, 8, 8, 8], 443), Err(Errno::Access));
    assert_eq!(
        s.open_count(),
        1,
        "the socket survives; no connection residue"
    );
    assert_eq!(s.send(1, h, b"x"), Err(Errno::Notconn));
    assert_eq!(s.close(1, h), Ok(()));
    assert!(mock.0.borrow().closed.is_empty());
    assert_eq!(s.open_count(), 0);
}

#[test]
fn network_unreachable_uses_the_linux_errno() {
    // An endpoint with no assigned address (DHCP pending/failed) fails closed.
    assert_eq!(Errno::Netunreach as i32, 101);
}

#[test]
fn bind_reserves_the_port_across_owners_until_close() {
    let (mut s, _) = sockets(4);
    let a = s.socket(1, SOCK_STREAM).unwrap();
    let b = s.socket(2, SOCK_STREAM).unwrap();
    s.bind(1, a, 5050).unwrap();
    assert_eq!(s.bind(2, b, 5050), Err(Errno::Addrinuse));
    s.listen(1, a).unwrap();
    assert_eq!(s.bind(2, b, 5050), Err(Errno::Addrinuse));
    s.close(1, a).unwrap();
    s.bind(2, b, 5050).unwrap();
}

#[test]
fn bound_connect_preserves_port_and_retries_the_same_handshake() {
    let (mut s, mock) = sockets(4);
    let a = s.socket(1, SOCK_STREAM).unwrap();
    s.bind(1, a, 5050).unwrap();
    mock.0.borrow_mut().connecting = true;
    assert_eq!(s.connect(1, a, [10, 0, 0, 2], 80), Err(Errno::Again));
    mock.0.borrow_mut().connecting = false;
    s.connect(1, a, [10, 0, 0, 2], 80).unwrap();
    assert_eq!(mock.0.borrow().last_bound, Some(5050));
    assert_eq!(mock.0.borrow().next, 1);
}

#[test]
fn exhausted_descriptor_generation_moves_to_a_representable_free_slot() {
    let (mut s, _) = sockets(2);
    s.generations[0] = GEN_MAX;
    let last = s.socket(1, SOCK_STREAM).unwrap();
    assert!(last.raw() <= i32::MAX as u64);
    s.close(1, last).unwrap();
    let next = s.socket(1, SOCK_STREAM).unwrap();
    assert_eq!(next.raw(), 257);
}
