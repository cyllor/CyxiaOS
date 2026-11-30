use cyxia_cluster_transport::wire::{self, Decoder, Header, Kind, ReplayGate};

fn header() -> Header {
    Header {
        kind: Kind::Prepare,
        response: false,
        body_len: 3,
        session_seq: 0x0102_0304_0506_0708,
        request_id: [0x11; 16],
        cluster_id: [0x22; 32],
        config_epoch: 7,
        sender_boot: 9,
        receiver_boot: 11,
    }
}
#[test]
fn rpc_header_exact_offsets_and_response_bit() {
    let mut out = [0xaa; 96];
    let h = header();
    h.encode(&mut out).unwrap();
    assert_eq!(
        &out[..24],
        &[
            0x31, 0x43, 0x58, 0x43, 1, 0, 17, 0, 96, 0, 0, 0, 3, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1
        ]
    );
    assert_eq!(&out[24..40], &[0x11; 16]);
    assert_eq!(&out[40..72], &[0x22; 32]);
    assert_eq!(
        &out[72..96],
        &[
            7, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0
        ]
    );
    assert_eq!(Header::decode(&out), Ok(h));
    let response = Header {
        response: true,
        ..h
    };
    response.encode(&mut out).unwrap();
    assert_eq!(out[7], 0x80);
    assert_eq!(Header::decode(&out), Ok(response));
}
#[test]
fn fragmented_rpc_consumes_one_message_and_retains_suffix() {
    let mut buffer = Box::new([0; wire::MAX_FRAME]);
    let mut decoder = Decoder::new(&mut buffer);
    let mut frame = [0; 101];
    header().encode(&mut frame[..96]).unwrap();
    frame[96..].copy_from_slice(b"abcXY");
    for byte in &frame[..95] {
        assert_eq!(decoder.feed(&[*byte]).unwrap(), 1);
        assert!(decoder.message().is_none());
    }
    assert_eq!(decoder.feed(&frame[95..]).unwrap(), 4);
    assert_eq!(decoder.message().unwrap(), (header(), &b"abc"[..]));
    assert_eq!(decoder.feed(b"XY").unwrap(), 0);
    decoder.consume().unwrap();
    assert!(decoder.message().is_none());
}
#[test]
fn invalid_headers_poison_stream_and_never_allocate_body() {
    for byte in [0, 4, 8, 10, 14, 15] {
        let mut frame = [0; 96];
        header().encode(&mut frame).unwrap();
        frame[byte] = 0xff;
        let mut buffer = Box::new([0; wire::MAX_FRAME]);
        let mut decoder = Decoder::new(&mut buffer);
        assert!(decoder.feed(&frame).is_err());
        assert_eq!(decoder.feed(b"x"), Err(wire::Error::Poisoned));
        assert!(decoder.message().is_none());
    }
    for len in 0..96 {
        assert_eq!(Header::decode(&[0; 96][..len]), Err(wire::Error::Length));
    }
}
#[test]
fn replay_gate_checks_epochs_before_consuming_sequence() {
    let mut gate = ReplayGate::new(11, 9).unwrap();
    let h = Header {
        session_seq: 1,
        ..header()
    };
    assert_eq!(
        gate.accept(&Header {
            sender_boot: 10,
            session_seq: 100,
            ..h
        }),
        Err(wire::Error::Boot)
    );
    gate.accept(&h).unwrap();
    assert_eq!(gate.accept(&h), Err(wire::Error::Sequence));
    assert_eq!(
        gate.accept(&Header {
            kind: Kind::Hello,
            receiver_boot: 0,
            session_seq: 2,
            ..h
        }),
        Err(wire::Error::Boot)
    );
    gate.accept(&Header {
        session_seq: u64::MAX,
        ..h
    })
    .unwrap();
    assert_eq!(
        gate.accept(&Header {
            session_seq: 1,
            ..h
        }),
        Err(wire::Error::Sequence)
    );
}
#[test]
fn only_first_hello_may_omit_receiver_boot() {
    let mut gate = ReplayGate::new(11, 9).unwrap();
    let h = Header {
        kind: Kind::Hello,
        receiver_boot: 0,
        session_seq: 1,
        ..header()
    };
    gate.accept(&h).unwrap();
    assert_eq!(
        gate.accept(&Header {
            session_seq: 2,
            ..h
        }),
        Err(wire::Error::Boot)
    );
}
