use cyxia_net_transport::{
    device::{Error as PortError, MTU, Port},
    tcp::{BUFFER_SIZE, Config, Error, IDLE_TIMEOUT_SECS, Storage, Tcp},
};
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

#[derive(Default)]
struct Link {
    a: VecDeque<Vec<u8>>,
    b: VecDeque<Vec<u8>>,
    drop_one_ip: bool,
    seen_arp: bool,
    seen_ipv4: bool,
    burst: usize,
    receives: [usize; 2],
}
struct TestPort {
    link: Rc<RefCell<Link>>,
    a: bool,
}
impl Port for TestPort {
    fn burst_capacity(&self) -> usize {
        self.link.borrow().burst.max(1)
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), PortError> {
        let mut link = self.link.borrow_mut();
        link.seen_arp |= frame[12..14] == [8, 6];
        link.seen_ipv4 |= frame[12..14] == [8, 0];
        if link.drop_one_ip && frame[12..14] == [8, 0] {
            link.drop_one_ip = false;
            return Ok(());
        }
        let queue = if self.a { &mut link.b } else { &mut link.a };
        if queue.len() == 2 {
            return Err(PortError::WouldBlock);
        }
        queue.push_back(frame.to_vec());
        Ok(())
    }
    fn receive(&mut self, out: &mut [u8; MTU]) -> Result<Option<usize>, PortError> {
        let mut link = self.link.borrow_mut();
        link.receives[usize::from(!self.a)] += 1;
        let queue = if self.a { &mut link.a } else { &mut link.b };
        let Some(frame) = queue.pop_front() else {
            return Ok(None);
        };
        out[..frame.len()].copy_from_slice(&frame);
        Ok(Some(frame.len()))
    }
}

#[test]
fn idle_multichain_poll_stops_when_egress_has_no_work() {
    let link = Rc::new(RefCell::new(Link {
        burst: 8,
        ..Default::default()
    }));
    let (mut rx, mut tx) = ([0; BUFFER_SIZE], [0; BUFFER_SIZE]);
    let mut storage = [Storage::EMPTY];
    let mut tcp = Tcp::new(
        TestPort {
            link: link.clone(),
            a: false,
        },
        config(false),
        0,
        &mut rx,
        &mut tx,
        &mut storage,
    )
    .unwrap();
    tcp.listen().unwrap();
    link.borrow_mut().receives = [0; 2];
    tcp.poll(1).unwrap();
    // A larger TX ring must not cause repeated idle NIC/MMIO work in the
    // same paid turn. Initial ingress plus the final staged-TX service suffice.
    assert!(
        link.borrow().receives[1] <= 2,
        "idle NIC was polled repeatedly: {}",
        link.borrow().receives[1]
    );
}
#[test]
fn native_poll_exposes_bounded_scheduler_checkpoints() {
    let link = Rc::new(RefCell::new(Link {
        burst: 8,
        ..Default::default()
    }));
    let (mut rx, mut tx) = ([0; BUFFER_SIZE], [0; BUFFER_SIZE]);
    let mut storage = [Storage::EMPTY];
    let mut tcp = Tcp::new(
        TestPort { link, a: false },
        config(false),
        0,
        &mut rx,
        &mut tx,
        &mut storage,
    )
    .unwrap();
    tcp.listen().unwrap();
    let mut checkpoints = 0;
    let mut checkpoint = || checkpoints += 1;
    tcp.poll_with_checkpoints(1, &mut checkpoint).unwrap();
    drop(checkpoint);
    // TX and RX completion, the device flush, one ingress attempt, the first
    // bounded egress TX/RX attempt and the final flush are independently
    // settleable even for an idle multichain port.
    assert!(
        checkpoints >= 9,
        "only {checkpoints} safe points were exposed"
    );
    assert_eq!(IDLE_TIMEOUT_SECS, 60);
}

fn config(a: bool) -> Config {
    Config {
        mac: [2, 0, 0, 0, 0, if a { 1 } else { 2 }],
        local: [10, 0, 0, if a { 1 } else { 2 }],
        peer: [10, 0, 0, if a { 2 } else { 1 }],
        prefix_len: 24,
        local_port: if a { 40001 } else { 8443 },
        peer_port: if a { 8443 } else { 40001 },
        random_seed: if a { 0xdeadbeef } else { 0xf00dcafe },
    }
}
fn tcp_roundtrip(drop_syn: bool) {
    tcp_roundtrip_with_burst(drop_syn, 1);
}
fn tcp_roundtrip_with_burst(drop_syn: bool, burst: usize) {
    let link = Rc::new(RefCell::new(Link {
        drop_one_ip: drop_syn,
        burst,
        ..Default::default()
    }));
    let (mut arx, mut atx, mut brx, mut btx) = (
        [0; BUFFER_SIZE],
        [0; BUFFER_SIZE],
        [0; BUFFER_SIZE],
        [0; BUFFER_SIZE],
    );
    let mut a_storage = [Storage::EMPTY];
    let mut b_storage = [Storage::EMPTY];
    let mut a = Tcp::new(
        TestPort {
            link: link.clone(),
            a: true,
        },
        config(true),
        0,
        &mut arx,
        &mut atx,
        &mut a_storage,
    )
    .unwrap();
    let mut b = Tcp::new(
        TestPort {
            link: link.clone(),
            a: false,
        },
        config(false),
        0,
        &mut brx,
        &mut btx,
        &mut b_storage,
    )
    .unwrap();
    b.listen().unwrap();
    a.connect().unwrap();
    let payload: Vec<u8> = (0..65000).map(|i| (i * 17) as u8).collect();
    let mut sent = 0;
    let mut received = Vec::new();
    for ms in 0..20000 {
        a.poll(ms).unwrap();
        b.poll(ms).unwrap();
        if sent < payload.len()
            && let Ok(count) = a.send_tls(&payload[sent..])
        {
            sent += count;
        }
        let mut block = [0; 731];
        if let Ok(count) = b.receive_tls(&mut block) {
            received.extend_from_slice(&block[..count]);
        }
        if received.len() == payload.len() {
            break;
        }
    }
    assert_eq!(received, payload);
    let observed = a.observation();
    assert_eq!(observed.valid, 3);
    assert_eq!(observed.active, 1);
    assert!(observed.rtt_us < 1_000_000);
    assert!(link.borrow().seen_arp && link.borrow().seen_ipv4);
    assert_eq!(a.poll(0), Err(Error::Clock));
    assert_eq!(a.send_tls(b"stale"), Err(Error::Closed));
}

#[test]
fn multichain_poll_preserves_large_payload_and_retransmission() {
    tcp_roundtrip_with_burst(false, 8);
    tcp_roundtrip_with_burst(true, 8);
}

#[test]
fn reconnect_retains_backoff_and_entropy_gates_for_terminal_errors() {
    use cyxia_net_transport::tcp::{State, reconnect_due};
    for state in [
        Ok(State::Closed),
        Err(Error::Closed),
        Err(Error::Peer),
        Err(Error::Device),
        Err(Error::Clock),
        Err(Error::Socket),
    ] {
        assert!(!reconnect_due(state, 999, true));
        assert!(!reconnect_due(state, 1000, false));
        assert!(reconnect_due(state, 1000, true));
    }
    for state in [
        Ok(State::Established),
        Ok(State::SynSent),
        Err(Error::Configuration),
        Err(Error::WouldBlock),
    ] {
        assert!(!reconnect_due(state, 5000, true));
    }
}

#[test]
fn exact_send_backpressure_does_not_enqueue_any_prefix() {
    let link = Rc::new(RefCell::new(Link::default()));
    let (mut arx, mut atx, mut brx, mut btx) = (
        [0; BUFFER_SIZE],
        [0; BUFFER_SIZE],
        [0; BUFFER_SIZE],
        [0; BUFFER_SIZE],
    );
    let (mut sa, mut sb) = ([Storage::EMPTY], [Storage::EMPTY]);
    let mut a = Tcp::new(
        TestPort {
            link: link.clone(),
            a: true,
        },
        config(true),
        0,
        &mut arx,
        &mut atx,
        &mut sa,
    )
    .unwrap();
    let mut b = Tcp::new(
        TestPort { link, a: false },
        config(false),
        0,
        &mut brx,
        &mut btx,
        &mut sb,
    )
    .unwrap();
    assert_eq!(a.observation().valid, 0);
    b.listen().unwrap();
    a.connect().unwrap();
    for ms in 0..20 {
        a.poll(ms).unwrap();
        b.poll(ms).unwrap();
    }
    let payload = [7; BUFFER_SIZE - 2];
    a.send_exact(&payload).unwrap();
    let depth = a.observation().queued_bytes;
    assert_eq!(a.send_exact(&[1, 2, 3]), Err(Error::WouldBlock));
    assert_eq!(a.observation().queued_bytes, depth);
    a.send_exact(&[8, 9]).unwrap();
    assert_eq!(a.observation().queued_bytes, BUFFER_SIZE as u64);
    let mut output = Vec::new();
    for ms in 20..2000 {
        a.poll(ms).unwrap();
        b.poll(ms).unwrap();
        let mut bytes = [0; 4096];
        if let Ok(n) = b.receive_tls(&mut bytes) {
            output.extend_from_slice(&bytes[..n]);
        }
        if output.len() == BUFFER_SIZE {
            break;
        }
    }
    assert_eq!(output.len(), BUFFER_SIZE);
    assert!(output[..BUFFER_SIZE - 2].iter().all(|b| *b == 7));
    assert_eq!(&output[BUFFER_SIZE - 2..], &[8, 9]);
}
#[test]
fn native_stack_arp_tcp_fragmentation_and_backpressure() {
    tcp_roundtrip(false);
}

#[test]
fn deferred_cpu_turn_preserves_stream_and_terminal_reconnect_backoff() {
    use cyxia_net_transport::tcp::{State, reconnect_due};
    let link = Rc::new(RefCell::new(Link::default()));
    let (mut arx, mut atx, mut brx, mut btx) = (
        [0; BUFFER_SIZE],
        [0; BUFFER_SIZE],
        [0; BUFFER_SIZE],
        [0; BUFFER_SIZE],
    );
    let (mut sa, mut sb) = ([Storage::EMPTY], [Storage::EMPTY]);
    let mut a = Tcp::new(
        TestPort {
            link: link.clone(),
            a: true,
        },
        config(true),
        0,
        &mut arx,
        &mut atx,
        &mut sa,
    )
    .unwrap();
    let mut b = Tcp::new(
        TestPort {
            link: link.clone(),
            a: false,
        },
        config(false),
        0,
        &mut brx,
        &mut btx,
        &mut sb,
    )
    .unwrap();
    b.listen().unwrap();
    a.connect().unwrap();
    for ms in 0..20 {
        a.poll(ms).unwrap();
        b.poll(ms).unwrap();
    }
    let first = [0x16; 196];
    a.send_exact(&first).unwrap();
    let queued = a.observation().queued_bytes;
    let frames = {
        let l = link.borrow();
        (l.a.len(), l.b.len())
    };
    // This is the broker's no-credit path. Reading state must neither make
    // POLL report a disconnect nor silently advance unbilled device work.
    for elapsed in 0..1000 {
        assert_eq!(a.state(), Ok(State::Established));
        assert_eq!(b.state(), Ok(State::Established));
        assert!(!reconnect_due(a.state(), elapsed, true));
        assert_eq!(a.observation().queued_bytes, queued);
    }
    assert_eq!(
        {
            let l = link.borrow();
            (l.a.len(), l.b.len())
        },
        frames
    );
    let mut received = Vec::new();
    for ms in 1020..1100 {
        a.poll(ms).unwrap();
        b.poll(ms).unwrap();
        let mut out = [0; 97];
        if let Ok(n) = b.receive_tls(&mut out) {
            received.extend_from_slice(&out[..n]);
        }
    }
    assert_eq!(received, first);
    a.close(1100);
    let since = 1100;
    for now in 1100..2100 {
        assert_eq!(a.state(), Err(Error::Closed));
        assert!(!reconnect_due(a.state(), now - since, true));
    }
    // Skipped CPU turns retain the true terminal state and its original
    // backoff; WouldBlock here used to reset it forever in the native broker.
    assert!(reconnect_due(a.state(), 2100 - since, true));
}
#[test]
fn tcp_retransmits_a_dropped_syn() {
    tcp_roundtrip(true);
}

#[test]
fn malformed_network_configuration_is_rejected_before_interface_creation() {
    for mutate in 0..8 {
        let mut cfg = config(true);
        match mutate {
            0 => cfg.random_seed = 0,
            1 => cfg.mac = [0; 6],
            2 => cfg.mac[0] = 3,
            3 => cfg.local[0] = 0,
            4 => cfg.peer[0] = 224,
            5 => cfg.peer = cfg.local,
            6 => cfg.peer[3] = 255,
            _ => cfg.prefix_len = 33,
        }
        let mut rx = [0; BUFFER_SIZE];
        let mut tx = [0; BUFFER_SIZE];
        let mut storage = [Storage::EMPTY];
        assert!(matches!(
            Tcp::new(
                TestPort {
                    link: Rc::default(),
                    a: true
                },
                cfg,
                0,
                &mut rx,
                &mut tx,
                &mut storage
            ),
            Err(Error::Configuration)
        ));
    }
}

mod receive_checkpoints {
    //! Exercise the complete Tcp -> observation -> Ethernet -> Port path.
    //! Component-only NIC tests cannot detect a wrapper swallowing safe points.
    use cyxia_net_transport::{
        device::{Error as PortError, MTU, Port},
        tcp::{BUFFER_SIZE, Config, Error, Storage, Tcp},
    };
    use std::{cell::RefCell, rc::Rc};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Event {
        LegacyReceive,
        ReceiveBegin,
        Checkpoint,
        ReceiveEnd,
    }
    struct CheckpointPort {
        events: Rc<RefCell<Vec<Event>>>,
        fail: bool,
    }
    impl Port for CheckpointPort {
        fn send(&mut self, _: &[u8]) -> Result<(), PortError> {
            Ok(())
        }
        fn receive(&mut self, _: &mut [u8; MTU]) -> Result<Option<usize>, PortError> {
            self.events.borrow_mut().push(Event::LegacyReceive);
            if self.fail {
                Err(PortError::Device)
            } else {
                Ok(None)
            }
        }
        fn receive_with_checkpoint(
            &mut self,
            _: &mut [u8; MTU],
            checkpoint: &mut dyn FnMut(),
        ) -> Result<Option<usize>, PortError> {
            self.events.borrow_mut().push(Event::ReceiveBegin);
            checkpoint();
            self.events.borrow_mut().push(Event::ReceiveEnd);
            if self.fail {
                Err(PortError::Device)
            } else {
                Ok(None)
            }
        }
        fn burst_capacity(&self) -> usize {
            8
        }
    }
    fn run(fail: bool) -> (Result<cyxia_net_transport::tcp::State, Error>, Vec<Event>) {
        let events = Rc::new(RefCell::new(Vec::new()));
        let (mut rx, mut tx) = ([0; BUFFER_SIZE], [0; BUFFER_SIZE]);
        let mut storage = [Storage::EMPTY];
        let config = Config {
            mac: [2, 0, 0, 0, 0, 2],
            local: [10, 0, 0, 2],
            peer: [10, 0, 0, 1],
            prefix_len: 24,
            local_port: 8443,
            peer_port: 40001,
            random_seed: 0xf00dcafe,
        };
        let mut tcp = Tcp::new(
            CheckpointPort {
                events: events.clone(),
                fail,
            },
            config,
            0,
            &mut rx,
            &mut tx,
            &mut storage,
        )
        .unwrap();
        tcp.listen().unwrap();
        let mut checkpoint = || events.borrow_mut().push(Event::Checkpoint);
        let result = tcp.poll_with_checkpoints(1, &mut checkpoint);
        if fail {
            assert_eq!(
                tcp.poll_with_checkpoints(2, &mut || panic!("failed stream resumed")),
                Err(Error::Closed)
            );
        }
        let events = events.borrow().clone();
        (result, events)
    }
    fn assert_forwarded(events: &[Event]) {
        assert!(
            !events.contains(&Event::LegacyReceive),
            "observation wrapper swallowed RX checkpoints: {events:?}"
        );
        let mut receives = 0;
        for (i, event) in events.iter().enumerate() {
            if *event == Event::ReceiveBegin {
                assert_eq!(
                    events.get(i + 1..i + 3),
                    Some(&[Event::Checkpoint, Event::ReceiveEnd][..])
                );
                receives += 1;
            }
        }
        assert!(receives > 0, "no real receive boundary exercised");
    }
    #[test]
    fn tcp_observation_preserves_each_inner_receive_checkpoint() {
        let (result, events) = run(false);
        assert!(result.is_ok());
        assert_forwarded(&events);
    }
    #[test]
    fn receive_error_preserves_checkpoints_and_poisoning_without_retry() {
        let (result, events) = run(true);
        assert_eq!(result, Err(Error::Device));
        assert_forwarded(&events);
        assert_eq!(
            events.iter().filter(|v| **v == Event::ReceiveBegin).count(),
            1
        );
    }
}
