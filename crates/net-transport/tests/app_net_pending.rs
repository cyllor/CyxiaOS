//! Exercise the native broker's listener quota against a backpressured Ethernet link.
#[allow(dead_code)]
#[path = "../../../kernel/src/arch/aarch64/production/net_app_backend.rs"]
mod backend;

use backend::{Backend, SLOTS};
use cyxia_kernel_core::security::network::profile::NetworkProfile;
use cyxia_net_transport::device::{self, MTU, Port};
use cyxia_net_transport::tcp_set::{
    AddressSource, Link, NetConfig, SLOT_BUFFER_SIZE, SlotState, SocketStorage, TcpSet,
};
use cyxia_posix::{Errno, inet::InetBackend};
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

#[derive(Default)]
struct Wire {
    inbox: [VecDeque<Vec<u8>>; 2],
    block_server_tx: bool,
    blocked_sends: usize,
}

struct Endpoint(Rc<RefCell<Wire>>, usize);

impl Port for Endpoint {
    fn send(&mut self, frame: &[u8]) -> Result<(), device::Error> {
        let mut wire = self.0.borrow_mut();
        if self.1 == 0 && wire.block_server_tx {
            wire.blocked_sends += 1;
            return Err(device::Error::WouldBlock);
        }
        wire.inbox[1 - self.1].push_back(frame.to_vec());
        Ok(())
    }
    fn receive(&mut self, bytes: &mut [u8; MTU]) -> Result<Option<usize>, device::Error> {
        Ok(self.0.borrow_mut().inbox[self.1].pop_front().map(|frame| {
            bytes[..frame.len()].copy_from_slice(&frame);
            frame.len()
        }))
    }
}

fn stack<const N: usize>(wire: &Rc<RefCell<Wire>>, side: usize) -> TcpSet<'static, Endpoint, N> {
    let n = side as u8 + 1;
    let link = Link {
        mac: [2, 0, 0, 0, 0, n],
        random_seed: u64::from(n),
    };
    let config = NetConfig::checked([10, 0, 0, n], 24, [0; 4]).unwrap();
    let buffers = || vec![[0; SLOT_BUFFER_SIZE]; N].leak().try_into().unwrap();
    let storage = (0..=N)
        .map(|_| SocketStorage::EMPTY)
        .collect::<Vec<_>>()
        .leak();
    TcpSet::new(
        Endpoint(Rc::clone(wire), side),
        link,
        AddressSource::Static(config),
        0,
        buffers(),
        buffers(),
        storage,
    )
    .unwrap()
}

#[test]
fn pending_charge_survives_timeout_and_listener_close_until_reset_can_be_sent() {
    let wire = Rc::new(RefCell::new(Wire::default()));
    let mut stack0 = stack::<SLOTS>(&wire, 0);
    let mut peer = stack::<3>(&wire, 1);
    let mut server = Backend::new(
        &mut stack0,
        NetworkProfile {
            pending_limit: 1,
            ..NetworkProfile::reference()
        },
    );
    let mut now = 0;
    let pump = |server: &mut Backend<'_, '_, Endpoint>,
                peer: &mut TcpSet<'_, Endpoint, 3>,
                now: &mut u64| {
        for _ in 0..30 {
            *now += 10;
            peer.poll(*now).unwrap();
            server.poll(*now).unwrap();
        }
    };
    let target = [10, 0, 0, 1];
    let listener = server.listen(9090).unwrap();
    peer.connect(0, target, 9090).unwrap();
    pump(&mut server, &mut peer, &mut now);
    assert_eq!(server.set_ref().state(0), SlotState::Established);

    // Hold the ACK in the device's single TX staging slot. The idle socket
    // times out while its RST still cannot acquire that slot.
    wire.borrow_mut().block_server_tx = true;
    peer.send(0, b"pending").unwrap();
    pump(&mut server, &mut peer, &mut now);
    assert!(wire.borrow().blocked_sends > 0);
    now += 60_001;
    server.poll(now).unwrap();
    assert!(server.set_ref().close_pending(0));
    assert!(
        (1..SLOTS).all(|s| server.set_ref().state(s) == SlotState::Free),
        "the old reset still owns the only pending charge"
    );
    server.close(listener);
    assert_eq!(server.listen(9090), Err(Errno::Nobufs));

    wire.borrow_mut().block_server_tx = false;
    pump(&mut server, &mut peer, &mut now);
    assert_eq!(server.set_ref().state(0), SlotState::Free);
    let listener = server.listen(9090).unwrap();
    for slot in 1..=2 {
        peer.connect(slot, target, 9090).unwrap();
        pump(&mut server, &mut peer, &mut now);
        let child = server.accept(listener).unwrap().unwrap();
        assert_eq!(server.send(child, b"ready"), Ok(5));
    }
}
