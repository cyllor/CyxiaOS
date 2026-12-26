//! Test identities and ephemeral secrets only; nothing is written or logged.
extern crate std;
use super::*;
use ring::{aead, hkdf};
use rustls::{KeyLog, pki_types::PrivatePkcs8KeyDer};
use std::sync::Mutex;

#[derive(Debug, Default)]
struct TestSecret(Mutex<Vec<u8>>);
impl KeyLog for TestSecret {
    fn log(&self, label: &str, _: &[u8], secret: &[u8]) {
        if label == "CLIENT_TRAFFIC_SECRET_0" {
            *self.0.lock().unwrap() = secret.to_vec();
        }
    }
}
#[derive(Debug)]
struct Time;
impl TimeProvider for Time {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(core::time::Duration::from_secs(
            1_800_000_000,
        )))
    }
}
fn pairings(secret: Arc<TestSecret>) -> [Pairing; 2] {
    let mut fixtures = [
        (
            &include_bytes!("../tests/fixtures/a-test-cert.der")[..],
            &include_bytes!("../tests/fixtures/a-test-key.der")[..],
        ),
        (
            &include_bytes!("../tests/fixtures/b-test-cert.der")[..],
            &include_bytes!("../tests/fixtures/b-test-key.der")[..],
        ),
    ];
    fixtures.sort_by_key(|(cert, _)| node_id(&CertificateDer::from(*cert)).unwrap());
    core::array::from_fn(|i| {
        let mut p = Pairing::new_local_echo(
            CertificateDer::from(fixtures[i].0),
            PrivatePkcs8KeyDer::from(fixtures[i].1).into(),
            node_id(&CertificateDer::from(fixtures[1 - i].0)).unwrap(),
            Arc::new(Time),
        )
        .unwrap();
        Arc::get_mut(&mut p.client).unwrap().key_log = secret.clone();
        p
    })
}
fn transfer(a: &mut Session<'_>, b: &mut Session<'_>) {
    let n = b.receive_tls(a.pending_tls()).unwrap();
    a.consume_tls(n).unwrap();
}

#[test]
fn partial_tcp_writes_advance_in_place_and_clear_only_accepted_bytes() {
    let [small, large] = v019_local_pairings();
    let (mut ab, mut bb) = (Buffers::new(), Buffers::new());
    let mut a = small.client(&mut ab, 0).unwrap();
    let mut b = large.server(&mut bb, 0).unwrap();
    handshake(&mut a, &mut b);
    let message = [0x5a; 4096];
    for _ in 0..2 {
        a.send_plaintext(&message).unwrap();
        a.pump(0).unwrap();
        let wire = a.pending_tls().to_vec();
        assert!(wire.len() > message.len());
        let base = a.pending_tls().as_ptr();
        assert!(matches!(a.consume_tls(wire.len() + 1), Err(Error::Buffer)));
        a.consume_tls(0).unwrap();
        let mut at = 0;
        while at < wire.len() {
            let count = 73.min(wire.len() - at);
            assert_eq!(a.pending_tls(), &wire[at..]);
            assert_eq!(b.receive_tls(&a.pending_tls()[..count]).unwrap(), count);
            a.consume_tls(count).unwrap();
            assert!(a.buffers.output[at..at + count].iter().all(|&b| b == 0));
            at += count;
            if at < wire.len() {
                assert_eq!(a.pending_tls().as_ptr(), base.wrapping_add(at));
                a.pump(0).unwrap();
            }
        }
        assert!(a.pending_tls().is_empty());
        // The configured fragment limit can split one write across records.
        while b.plaintext().len() < message.len() {
            let previous = b.plaintext().len();
            b.pump(0).unwrap();
            assert!(b.plaintext().len() > previous);
        }
        assert_eq!(b.plaintext(), message);
        b.consume_plaintext(message.len()).unwrap();
    }
}
fn handshake(a: &mut Session<'_>, b: &mut Session<'_>) {
    handshake_with_alpn(a, b, Some(LOCAL_ECHO_ALPN));
}

fn handshake_with_alpn(a: &mut Session<'_>, b: &mut Session<'_>, alpn: Option<&[u8]>) {
    for _ in 0..100 {
        a.pump(0).unwrap();
        b.pump(0).unwrap();
        transfer(a, b);
        transfer(b, a);
        if a.authenticated_peer().is_some()
            && b.authenticated_peer().is_some()
            && a.pending_tls().is_empty()
            && b.pending_tls().is_empty()
        {
            let Connection::Client(client) = &a.connection else {
                panic!("fixture initiator must be a TLS client");
            };
            let Connection::Server(server) = &b.connection else {
                panic!("fixture responder must be a TLS server");
            };
            assert_eq!(client.alpn_protocol(), alpn);
            assert_eq!(server.alpn_protocol(), alpn);
            // The bounded local cipher delegates to ring AES-128-GCM/SHA256.
            // Verify the negotiated suite before deriving or sealing test records.
            let suite = rustls::CipherSuite::TLS13_AES_128_GCM_SHA256;
            assert_eq!(client.negotiated_cipher_suite().unwrap().suite(), suite);
            assert_eq!(server.negotiated_cipher_suite().unwrap().suite(), suite);
            return;
        }
    }
    panic!("handshake did not complete");
}
struct Size(usize);
impl hkdf::KeyType for Size {
    fn len(&self) -> usize {
        self.0
    }
}
fn expand(secret: &[u8], label: &[u8], len: usize) -> Vec<u8> {
    let mut info = (len as u16).to_be_bytes().to_vec();
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, secret);
    let mut result = vec![0; len];
    prk.expand(&[&info], Size(len))
        .unwrap()
        .fill(&mut result)
        .unwrap();
    result
}
fn nonce(iv: &[u8], sequence: u64) -> aead::Nonce {
    let mut nonce: [u8; 12] = iv.try_into().unwrap();
    for (n, s) in nonce[4..].iter_mut().zip(sequence.to_be_bytes()) {
        *n ^= s;
    }
    aead::Nonce::assume_unique_for_key(nonce)
}
fn seal(key: &aead::LessSafeKey, iv: &[u8], seq: u64, handshake: &[u8]) -> Vec<u8> {
    let len = handshake.len() + 1 + 16;
    let mut header = vec![23, 3, 3, (len >> 8) as u8, len as u8];
    let mut plain = handshake.to_vec();
    plain.push(22);
    key.seal_in_place_append_tag(nonce(iv, seq), aead::Aad::from(&header), &mut plain)
        .unwrap();
    header.extend(plain);
    header
}

#[test]
fn fragmented_key_update_requests_input_before_owned_plaintext_can_encrypt() {
    let secret = Arc::new(TestSecret::default());
    let [small, large] = pairings(secret.clone());
    let mut ab = Buffers::new();
    let mut bb = Buffers::new();
    let mut a = small.client(&mut ab, 0).unwrap();
    let mut b = large.server(&mut bb, 0).unwrap();
    handshake(&mut a, &mut b);
    let Connection::Client(client) = &mut a.connection else {
        unreachable!()
    };
    match client.process_tls_records(&mut []).state.unwrap() {
        ConnectionState::WriteTraffic(state) => state.refresh_traffic_keys().unwrap(),
        _ => panic!("fixture must be ready to update keys"),
    }
    a.pump(0).unwrap();
    let update = a.pending_tls().to_vec();
    a.consume_tls(update.len()).unwrap();
    let secret = secret.0.lock().unwrap();
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_128_GCM, &expand(&secret, b"key", 16)).unwrap(),
    );
    let iv = expand(&secret, b"iv", 12);
    let mut payload = update[5..].to_vec();
    let plain = key
        .open_in_place(nonce(&iv, 0), aead::Aad::from(&update[..5]), &mut payload)
        .unwrap();
    assert_eq!(plain, &[24, 0, 0, 1, 1, 22]);
    // Fragment the authenticated HANDSHAKE message itself across two separately
    // authenticated records, not merely a ciphertext record across TCP reads.
    let first = seal(&key, &iv, 0, &plain[..2]);
    let second = seal(&key, &iv, 1, &plain[2..5]);
    b.send_plaintext(b"owned reply").unwrap();
    b.receive_tls(&first).unwrap();
    assert_eq!(b.receive_capacity(), 0);
    b.pump(0).unwrap();
    assert!(b.has_pending_plaintext());
    assert!(b.pending_tls().is_empty());
    assert!(
        b.receive_capacity() > 0,
        "real no-progress control state must admit continuation"
    );
    let capacity = b.receive_capacity();
    assert_eq!(b.drain_receive_capacity(), capacity);
    b.receive_tls(&[]).unwrap();
    assert_eq!(
        b.receive_capacity(),
        capacity,
        "Again/empty read must retain the witness"
    );
    b.receive_tls(&second[..1]).unwrap();
    assert_eq!(b.receive_capacity(), 0);
    b.pump(0).unwrap();
    assert!(b.has_pending_plaintext() && b.pending_tls().is_empty());
    assert!(b.receive_capacity() > 0);
    b.receive_tls(&second[1..]).unwrap();
    let mut reply = Vec::new();
    for now in 1..20 {
        b.pump(now).unwrap();
        a.pump(now).unwrap();
        transfer(&mut b, &mut a);
        transfer(&mut a, &mut b);
        reply.extend_from_slice(a.plaintext());
        a.consume_plaintext(a.plaintext().len()).unwrap();
    }
    assert_eq!(reply, b"owned reply");
    assert!(a.authenticated_peer().is_some() && b.authenticated_peer().is_some());
}

#[test]
fn full_admitted_backlog_drains_before_more_input_or_owned_transmit() {
    let [small, large] = pairings(Arc::new(TestSecret::default()));
    let mut ab = Buffers::new();
    let mut bb = Buffers::new();
    let mut a = small.client(&mut ab, 0).unwrap();
    let mut b = large.server(&mut bb, 0).unwrap();
    handshake(&mut a, &mut b);
    let mut wire = Vec::new();
    for value in 1..=9 {
        a.send_plaintext(&vec![value; 4000]).unwrap();
        a.pump(0).unwrap();
        wire.extend_from_slice(a.pending_tls());
        a.consume_tls(a.pending_tls().len()).unwrap();
    }
    assert_eq!(
        b.receive_tls(&wire[..RECORD_BUFFER - 1]).unwrap(),
        RECORD_BUFFER - 1
    );
    assert_eq!(b.receive_capacity(), 1);
    assert_eq!(
        b.receive_tls(&wire[RECORD_BUFFER - 1..RECORD_BUFFER])
            .unwrap(),
        1
    );
    assert_eq!(b.receive_capacity(), 0);
    assert!(matches!(b.receive_tls(&[0]), Err(Error::WouldBlock)));
    b.send_plaintext(b"after backlog").unwrap();
    for value in (1..=8).step_by(2) {
        b.pump(0).unwrap();
        let mut expected = vec![value; 4000];
        assert_eq!(b.plaintext(), expected);
        assert_eq!(
            b.receive_capacity(),
            0,
            "productive input cannot replenish admitted backlog"
        );
        assert!(b.has_pending_plaintext() && b.pending_tls().is_empty());
        // Local Echo preserves unconsumed plaintext while appending the next
        // authenticated record. Neither progress nor retained plaintext is
        // a needs-input witness, and neither may release the owned reply.
        b.pump(0).unwrap();
        expected.extend_from_slice(&vec![value + 1; 4000]);
        assert_eq!(b.plaintext(), expected);
        assert_eq!(b.receive_capacity(), 0);
        assert!(b.has_pending_plaintext() && b.pending_tls().is_empty());
        b.consume_plaintext(4000).unwrap();
        assert_eq!(b.plaintext(), &expected[4000..]);
        b.consume_plaintext(4000).unwrap();
        assert!(b.plaintext().is_empty());
    }
    b.pump(0).unwrap();
    assert!(b.receive_capacity() >= wire.len() - RECORD_BUFFER);
    b.receive_tls(&wire[RECORD_BUFFER..]).unwrap();
    b.pump(0).unwrap();
    assert_eq!(b.plaintext(), vec![9; 4000]);
    b.consume_plaintext(4000).unwrap();
    b.pump(0).unwrap();
    assert!(!b.has_pending_plaintext());
    transfer(&mut b, &mut a);
    a.pump(0).unwrap();
    assert_eq!(a.plaintext(), b"after backlog");
}

#[test]
fn admitted_corruption_fails_before_owned_plaintext_is_encrypted() {
    let [small, large] = pairings(Arc::new(TestSecret::default()));
    let mut ab = Buffers::new();
    let mut bb = Buffers::new();
    let mut a = small.client(&mut ab, 0).unwrap();
    let mut b = large.server(&mut bb, 0).unwrap();
    handshake(&mut a, &mut b);
    a.send_plaintext(b"incoming").unwrap();
    a.pump(0).unwrap();
    let mut record = a.pending_tls().to_vec();
    *record.last_mut().unwrap() ^= 1;
    b.receive_tls(&record).unwrap();
    b.send_plaintext(b"must not pass corrupt input").unwrap();
    assert!(matches!(b.pump(0), Err(Error::Protocol(_))));
    assert!(b.pending_tls().is_empty() && b.plaintext().is_empty());
    assert!(!b.has_pending_plaintext());
    assert_eq!(b.receive_capacity(), 0);
    assert_eq!(b.authenticated_peer(), None);
}

#[test]
fn invalid_authenticated_key_update_revokes_owned_plaintext() {
    let secret = Arc::new(TestSecret::default());
    let [small, large] = pairings(secret.clone());
    let mut ab = Buffers::new();
    let mut bb = Buffers::new();
    let mut a = small.client(&mut ab, 0).unwrap();
    let mut b = large.server(&mut bb, 0).unwrap();
    handshake(&mut a, &mut b);
    let secret = secret.0.lock().unwrap();
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_128_GCM, &expand(&secret, b"key", 16)).unwrap(),
    );
    let iv = expand(&secret, b"iv", 12);
    // Authenticated TLS handshake syntax, invalid KeyUpdate request value 2.
    let record = seal(&key, &iv, 0, &[24, 0, 0, 1, 2]);
    b.receive_tls(&record).unwrap();
    b.send_plaintext(b"must not escape").unwrap();
    assert!(matches!(b.pump(0), Err(Error::Protocol(_))));
    assert!(!b.has_pending_plaintext());
    assert!(b.pending_tls().is_empty());
    assert_eq!(b.authenticated_peer(), None);
}

#[test]
fn authenticated_close_notify_precedes_owned_plaintext() {
    let [small, large] = pairings(Arc::new(TestSecret::default()));
    let mut ab = Buffers::new();
    let mut bb = Buffers::new();
    let mut a = small.client(&mut ab, 0).unwrap();
    let mut b = large.server(&mut bb, 0).unwrap();
    handshake(&mut a, &mut b);
    let Connection::Client(client) = &mut a.connection else {
        unreachable!()
    };
    let mut record = vec![0; RECORD_BUFFER];
    let count = match client.process_tls_records(&mut []).state.unwrap() {
        ConnectionState::WriteTraffic(mut state) => state.queue_close_notify(&mut record).unwrap(),
        _ => panic!("fixture must be ready to close"),
    };
    b.receive_tls(&record[..count]).unwrap();
    b.send_plaintext(b"must not escape").unwrap();
    assert!(matches!(b.pump(0), Err(Error::Closed)));
    assert!(!b.has_pending_plaintext());
    assert!(b.pending_tls().is_empty());
    assert_eq!(b.authenticated_peer(), None);
}

#[test]
fn local_echo_requires_pinned_handshake_and_distinct_alpn() {
    let mut fixtures = [
        (
            &include_bytes!("../tests/fixtures/a-test-cert.der")[..],
            &include_bytes!("../tests/fixtures/a-test-key.der")[..],
        ),
        (
            &include_bytes!("../tests/fixtures/b-test-cert.der")[..],
            &include_bytes!("../tests/fixtures/b-test-key.der")[..],
        ),
    ];
    fixtures.sort_by_key(|(cert, _)| node_id(&CertificateDer::from(*cert)).unwrap());
    let locals: [Pairing; 2] = core::array::from_fn(|i| {
        Pairing::new_local_echo(
            CertificateDer::from(fixtures[i].0),
            PrivatePkcs8KeyDer::from(fixtures[i].1).into(),
            node_id(&CertificateDer::from(fixtures[1 - i].0)).unwrap(),
            Arc::new(Time),
        )
        .unwrap()
    });
    assert_eq!(
        locals[0].client.alpn_protocols,
        vec![LOCAL_ECHO_ALPN.to_vec()]
    );
    assert_eq!(
        locals[1].server.alpn_protocols,
        vec![LOCAL_ECHO_ALPN.to_vec()]
    );
    let mut raw = [0u8; 20];
    raw[..2].copy_from_slice(&1u16.to_le_bytes());
    raw[2..4].copy_from_slice(&1u16.to_le_bytes());
    raw[4..8].copy_from_slice(&4u32.to_le_bytes());
    raw[8..16].copy_from_slice(&0x1234u64.to_le_bytes());
    raw[16..20].copy_from_slice(&[1, 2, 3, 4]);
    let mut a_buf = Buffers::new();
    let mut b_buf = Buffers::new();
    let mut a = locals[0].client(&mut a_buf, 0).unwrap();
    let mut b = locals[1].server(&mut b_buf, 0).unwrap();
    assert!(matches!(b.accept_local_echo(&raw), Err(Error::Handshake)));
    handshake(&mut a, &mut b);
    assert!(matches!(&b.connection, Connection::Server(server)
        if server.alpn_protocol() == Some(LOCAL_ECHO_ALPN)));
    let parsed = b.accept_local_echo(&raw).unwrap();
    assert_eq!(parsed.id(), 0x1234);
    assert_eq!(parsed.payload(), &[1, 2, 3, 4]);
    let mut bad = raw;
    bad[2] = 19;
    assert!(matches!(b.accept_local_echo(&bad), Err(Error::Buffer)));
    // Keep the valid pins and cipher while injecting the retired ALPN on
    // either role. Both directions must refuse the protocol mismatch.
    for legacy_client in [true, false] {
        let [mut small, mut large] = v019_local_pairings();
        if legacy_client {
            Arc::get_mut(&mut small.client).unwrap().alpn_protocols =
                vec![b"cyxia-cluster/1".to_vec()];
        } else {
            Arc::get_mut(&mut large.server).unwrap().alpn_protocols =
                vec![b"cyxia-cluster/1".to_vec()];
        }
        let mut client_buf = Buffers::new();
        let mut server_buf = Buffers::new();
        let mut client = small.client(&mut client_buf, 0).unwrap();
        let mut server = large.server(&mut server_buf, 0).unwrap();
        client.pump(0).unwrap();
        assert!(!client.pending_tls().is_empty());
        transfer(&mut client, &mut server);
        assert!(matches!(
            server.pump(0),
            Err(Error::Protocol(TlsError::NoApplicationProtocol))
        ));
        assert!(server.authenticated_peer().is_none());
        assert!(client.authenticated_peer().is_none());
        assert!(server.local_echo_proof().is_none());
        assert!(client.local_echo_proof().is_none());
        assert!(server.accept_local_echo(&raw).is_err());
        assert_eq!(server.receive_capacity(), 0);
        assert!(server.pending_tls().is_empty());
        assert!(matches!(server.pump(1), Err(Error::Closed)));
    }
}

#[test]
fn pinned_tls_without_negotiated_alpn_cannot_open_echo_admission() {
    use crate::admission::{Admission, Error as AdmissionError};

    for client_without_alpn in [true, false] {
        let [mut small, mut large] = v019_local_pairings();
        if client_without_alpn {
            Arc::get_mut(&mut small.client)
                .unwrap()
                .alpn_protocols
                .clear();
        } else {
            Arc::get_mut(&mut large.server)
                .unwrap()
                .alpn_protocols
                .clear();
        }
        let mut a_buf = Buffers::new();
        let mut b_buf = Buffers::new();
        let mut client = small.client(&mut a_buf, 0).unwrap();
        let mut server = large.server(&mut b_buf, 0).unwrap();
        handshake_with_alpn(&mut client, &mut server, None);
        assert!(client.authenticated_peer().is_some());
        assert!(server.authenticated_peer().is_some());
        assert!(client.local_echo_proof().is_none());
        assert!(server.local_echo_proof().is_none());

        let mut admission = Admission::new();
        let ticket = admission.begin_ns(0x0a00_0001, 0, 16).unwrap();
        assert_eq!(
            admission.authenticate(ticket, &server),
            Err(AdmissionError::Unauthenticated)
        );
        assert_eq!(admission.pending_count(), 0);
        assert_eq!(admission.active_count(), 0);
    }
}

fn v019_local_pairings() -> [Pairing; 2] {
    let mut fixtures = [
        (
            &include_bytes!("../tests/fixtures/a-test-cert.der")[..],
            &include_bytes!("../tests/fixtures/a-test-key.der")[..],
        ),
        (
            &include_bytes!("../tests/fixtures/b-test-cert.der")[..],
            &include_bytes!("../tests/fixtures/b-test-key.der")[..],
        ),
    ];
    fixtures.sort_by_key(|(cert, _)| node_id(&CertificateDer::from(*cert)).unwrap());
    core::array::from_fn(|i| {
        Pairing::new_local_echo(
            CertificateDer::from(fixtures[i].0),
            PrivatePkcs8KeyDer::from(fixtures[i].1).into(),
            node_id(&CertificateDer::from(fixtures[1 - i].0)).unwrap(),
            Arc::new(Time),
        )
        .unwrap()
    })
}
#[test]
fn v019_sec_n06_actual_tls_plaintext_requires_exact_generation_bound_active_ticket() {
    use crate::admission::{Admission, Error as AdmissionError};
    let locals = v019_local_pairings();
    let mut admission = Admission::new();
    let invalid = admission.begin(7, 0, 4).unwrap();
    let mut first_buffer = Buffers::new();
    let first = locals[1].server(&mut first_buffer, 0).unwrap();
    assert_eq!(
        admission.authenticate(invalid, &first),
        Err(AdmissionError::Unauthenticated)
    );
    assert_eq!(admission.pending_count(), 0);
    drop(first);
    let ticket = admission.begin(7, 0, 4).unwrap();
    let mut client_buf = Buffers::new();
    let mut server_buf = Buffers::new();
    let mut a = locals[0].client(&mut client_buf, 0).unwrap();
    let mut b = locals[1].server(&mut server_buf, 0).unwrap();
    handshake(&mut a, &mut b);
    let active = admission.authenticate(ticket, &b).unwrap();
    assert_eq!(admission.active_count(), 1);
    let duplicate = admission.begin(7, 0, 4).unwrap();
    assert_eq!(
        admission.authenticate(duplicate, &b),
        Err(AdmissionError::Duplicate)
    );
    assert_eq!(admission.pending_count(), 0);
    let mut frame = [0u8; 20];
    frame[..2].copy_from_slice(&1u16.to_le_bytes());
    frame[2..4].copy_from_slice(&1u16.to_le_bytes());
    frame[4..8].copy_from_slice(&4u32.to_le_bytes());
    frame[8..16].copy_from_slice(&9u64.to_le_bytes());
    frame[16..20].copy_from_slice(&[1, 2, 3, 4]);
    a.send_plaintext(&frame).unwrap();
    for now in 1..=16 {
        a.pump(now).unwrap();
        transfer(&mut a, &mut b);
        b.pump(now).unwrap();
        if b.plaintext() == frame.as_slice() {
            break;
        }
    }
    assert_eq!(b.plaintext(), frame.as_slice());
    let mut reply = [0u8; 20];
    assert_eq!(admission.reply(active, &b, &mut reply), Ok(20));
    assert_eq!(reply, frame);
    let mut unrelated_buf = Buffers::new();
    let unrelated = locals[1].server(&mut unrelated_buf, 0).unwrap();
    assert_eq!(
        admission.reply(active, &unrelated, &mut reply),
        Err(AdmissionError::Unauthenticated)
    );
    assert_eq!(admission.finish_drain(active), Err(AdmissionError::Busy));
    b.consume_plaintext(20).unwrap();
    b.abort();
    assert_eq!(
        admission.reply(active, &b, &mut reply),
        Err(AdmissionError::Unauthenticated)
    );
    assert_eq!(admission.active_count(), 1); // abort never frees unknown DMA
    admission.begin_drain(active).unwrap();
    admission.finish_drain(active).unwrap(); // host witness; native must prove TX/DMA
    assert_eq!(admission.finish_drain(active), Err(AdmissionError::Stale));
}
// Synthetic deterministic identities solely for the global/individual quota
// regression. Re-sign the existing self-signed test DER template with each
// test key; no production credential, TLS shortcut or forged EchoProof.
fn quota_test_identity(seed: u8) -> (Vec<u8>, Vec<u8>) {
    quota_test_identity_serial(seed, 0)
}

fn quota_test_identity_serial(seed: u8, serial_xor: u8) -> (Vec<u8>, Vec<u8>) {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let private_seed = [seed; 32];
    let key = Ed25519KeyPair::from_seed_unchecked(&private_seed).unwrap();
    let mut cert = include_bytes!("../tests/fixtures/a-test-cert.der").to_vec();
    assert_eq!(cert.len(), 347);
    assert_eq!(&cert[144..156], &ED25519_SPKI_PREFIX);
    assert_eq!(
        &cert[273..283],
        &[0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x41, 0]
    );
    cert[34] ^= serial_xor;
    cert[156..188].copy_from_slice(key.public_key().as_ref());
    let sig = key.sign(&cert[4..273]);
    cert[283..347].copy_from_slice(sig.as_ref());
    let mut pkcs8 = vec![
        0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
    ];
    pkcs8.extend_from_slice(&private_seed);
    (cert, pkcs8)
}

#[test]
fn v019_sec_n03_16_authenticated_connections_do_not_steal_17th_active_credit() {
    use crate::admission::{ACTIVE, Admission, Error as AdmissionError};
    let mut fixtures: Vec<_> = (1..=6).map(quota_test_identity).collect();
    fixtures.sort_by_key(|(cert, _)| node_id(&CertificateDer::from(cert.as_slice())).unwrap());
    let ids: Vec<_> = fixtures
        .iter()
        .map(|(cert, _)| node_id(&CertificateDer::from(cert.as_slice())).unwrap())
        .collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]));
    let pairs: Vec<_> = (0..5)
        .map(|i| {
            let make = |j: usize, peer: [u8; 32]| {
                Pairing::new_local_echo(
                    CertificateDer::from(fixtures[j].0.clone()),
                    PrivatePkcs8KeyDer::from(fixtures[j].1.clone()).into(),
                    peer,
                    Arc::new(Time),
                )
                .unwrap()
            };
            [make(i, ids[5]), make(5, ids[i])]
        })
        .collect();
    let mut gate = Admission::new();
    let mut tickets = [None; ACTIVE];
    let admit = |gate: &mut Admission, peer: usize, ip: u32, second: u64| {
        let pending = gate.begin(ip, second, 32).unwrap();
        let mut client_buf = Buffers::new();
        let mut server_buf = Buffers::new();
        let mut client = pairs[peer][0].client(&mut client_buf, 0).unwrap();
        let mut server = pairs[peer][1].server(&mut server_buf, 0).unwrap();
        handshake(&mut client, &mut server);
        assert_eq!(server.authenticated_peer(), Some(ids[peer]));
        gate.authenticate(pending, &server)
    };
    for (i, out) in tickets.iter_mut().enumerate() {
        *out = Some(admit(&mut gate, i / 4, i as u32 + 1, i as u64 + 1).unwrap());
    }
    assert_eq!(gate.active_count(), ACTIVE);
    // A fifth distinct client is below its own cap; the global cap denies it.
    assert_eq!(admit(&mut gate, 4, 99, 17), Err(AdmissionError::Capacity));
    assert_eq!(gate.active_count(), ACTIVE);
    assert_eq!(gate.pending_count(), 0);
    let retired = tickets[0].take().unwrap();
    gate.begin_drain(retired).unwrap();
    assert_eq!(admit(&mut gate, 4, 99, 18), Err(AdmissionError::Capacity));
    gate.finish_drain(retired).unwrap(); // host witness; native proves TX/DMA
    tickets[0] = Some(admit(&mut gate, 4, 99, 19).unwrap());
    assert_eq!(gate.active_count(), ACTIVE);
    gate.begin_restart();
    assert!(gate.restarting());
    assert_eq!(gate.finish_restart(), Err(AdmissionError::Busy));
    assert_eq!(gate.begin(100, 20, 32), Err(AdmissionError::Busy));
    for ticket in tickets.into_iter().flatten() {
        gate.finish_drain(ticket).unwrap();
    }
    assert_eq!(gate.active_count(), 0);
    gate.finish_restart().unwrap();
    assert!(!gate.restarting());
    let fresh = gate.begin(100, 20, 32).unwrap();
    gate.reject(fresh).unwrap();
}

#[test]
fn v019_sec_n06_echo_dispatch_encrypts_authenticated_request_before_consuming() {
    use crate::admission::Admission;
    let pairs = v019_local_pairings();
    let mut gate = Admission::new();
    let ticket = gate.begin(7, 0, 16).unwrap();
    let mut a_buf = Buffers::new();
    let mut b_buf = Buffers::new();
    let mut client = pairs[0].client(&mut a_buf, 0).unwrap();
    let mut server = pairs[1].server(&mut b_buf, 0).unwrap();
    handshake(&mut client, &mut server);
    let key = gate.authenticate(ticket, &server).unwrap();

    let mut frame = [0u8; 20];
    frame[..2].copy_from_slice(&1u16.to_le_bytes());
    frame[2..4].copy_from_slice(&1u16.to_le_bytes());
    frame[4..8].copy_from_slice(&4u32.to_le_bytes());
    frame[8..16].copy_from_slice(&123u64.to_le_bytes());
    frame[16..20].copy_from_slice(&[5, 6, 7, 8]);

    client.send_plaintext(&frame).unwrap();
    for now in 1..=16 {
        client.pump(now).unwrap();
        transfer(&mut client, &mut server);
        server.pump(now).unwrap();
        if server.plaintext() == frame.as_slice() {
            break;
        }
    }
    assert_eq!(server.plaintext(), frame.as_slice());
    assert_eq!(gate.dispatch_echo(key, &mut server).unwrap(), frame.len());
    assert!(server.plaintext().is_empty());
    assert!(server.has_pending_plaintext());
    assert_eq!(
        gate.confirm_tls_output_drained(key, &server),
        Err(crate::admission::Error::Busy)
    );
    assert_eq!(
        gate.dispatch_echo(key, &mut server),
        Err(crate::admission::Error::Busy)
    );
    gate.begin_drain(key).unwrap();
    assert_eq!(gate.finish_drain(key), Err(crate::admission::Error::Busy));
    // Plaintext was accepted only into the real pinned TLS session; the
    // ciphertext must traverse the live TLS record output to reach the peer.
    for now in 17..=40 {
        server.pump(now).unwrap();
        transfer(&mut server, &mut client);
        client.pump(now).unwrap();
        if client.plaintext() == frame.as_slice() {
            break;
        }
    }
    assert_eq!(client.plaintext(), frame.as_slice());
    client.consume_plaintext(frame.len()).unwrap();
    assert!(!server.has_pending_plaintext());
    gate.confirm_tls_output_drained(key, &server).unwrap();
    assert_eq!(
        gate.confirm_tls_output_drained(key, &server),
        Err(crate::admission::Error::Stale)
    );
    gate.finish_drain(key).unwrap(); // host only: native TX/DMA proof still required
}

#[test]
fn v019_sec_n06_echo_dispatch_rejects_mutating_opcode_without_queuing_response() {
    use crate::admission::{Admission, Error as AdmissionError};
    let pairs = v019_local_pairings();
    let mut gate = Admission::new();
    let ticket = gate.begin(7, 0, 16).unwrap();
    let mut a_buf = Buffers::new();
    let mut b_buf = Buffers::new();
    let mut client = pairs[0].client(&mut a_buf, 0).unwrap();
    let mut server = pairs[1].server(&mut b_buf, 0).unwrap();
    handshake(&mut client, &mut server);
    let active = gate.authenticate(ticket, &server).unwrap();
    let mut bad = [0u8; 16];
    bad[..2].copy_from_slice(&1u16.to_le_bytes());
    bad[2..4].copy_from_slice(&19u16.to_le_bytes()); // removed remote-placement RPC
    bad[8..16].copy_from_slice(&31u64.to_le_bytes());
    client.send_plaintext(&bad).unwrap();
    for now in 1..=16 {
        client.pump(now).unwrap();
        transfer(&mut client, &mut server);
        server.pump(now).unwrap();
        if server.plaintext() == bad.as_slice() {
            break;
        }
    }
    assert_eq!(server.plaintext(), bad.as_slice());
    assert_eq!(
        gate.dispatch_echo(active, &mut server),
        Err(AdmissionError::Invalid)
    );
    assert_eq!(server.plaintext(), bad.as_slice());
    assert!(!server.has_pending_plaintext());
}

#[test]
fn v019_sec_n05_fragmented_tls_records_preserve_echo_and_generation() {
    use crate::admission::{Admission, Error as AdmissionError};
    let pairs = v019_local_pairings();
    let mut a_buf = Buffers::new();
    let mut b_buf = Buffers::new();
    let mut client = pairs[0].client(&mut a_buf, 0).unwrap();
    let mut server = pairs[1].server(&mut b_buf, 0).unwrap();
    handshake(&mut client, &mut server);
    let mut gate = Admission::new();
    let pending = gate.begin(7, 0, 16).unwrap();
    let active = gate.authenticate(pending, &server).unwrap();
    let mut frame = [0u8; 20];
    frame[..2].copy_from_slice(&1u16.to_le_bytes());
    frame[2..4].copy_from_slice(&1u16.to_le_bytes());
    frame[4..8].copy_from_slice(&4u32.to_le_bytes());
    frame[8..16].copy_from_slice(&77u64.to_le_bytes());
    frame[16..20].copy_from_slice(&[1, 2, 3, 4]);

    client.send_plaintext(&frame[..8]).unwrap();
    for now in 1..=16 {
        client.pump(now).unwrap();
        transfer(&mut client, &mut server);
        server.pump(now).unwrap();
        if server.plaintext() == &frame[..8] {
            break;
        }
    }
    assert_eq!(server.plaintext(), &frame[..8]);
    assert_eq!(
        gate.dispatch_echo(active, &mut server),
        Err(AdmissionError::Busy)
    );
    assert!(!server.has_pending_plaintext());
    client.send_plaintext(&frame[8..]).unwrap();
    for now in 17..=32 {
        client.pump(now).unwrap();
        transfer(&mut client, &mut server);
        server.pump(now).unwrap();
        if server.plaintext() == frame.as_slice() {
            break;
        }
    }
    assert_eq!(server.plaintext(), frame.as_slice());
    assert_eq!(gate.dispatch_echo(active, &mut server), Ok(20));
    assert!(server.plaintext().is_empty());
}
#[test]
fn v019_sec_n05_two_coalesced_echoes_are_consumed_one_at_a_time() {
    use crate::admission::{Admission, Error as AdmissionError};
    let pairs = v019_local_pairings();
    let mut a_buf = Buffers::new();
    let mut b_buf = Buffers::new();
    let mut client = pairs[0].client(&mut a_buf, 0).unwrap();
    let mut server = pairs[1].server(&mut b_buf, 0).unwrap();
    handshake(&mut client, &mut server);
    let mut gate = Admission::new();
    let pending = gate.begin(7, 0, 16).unwrap();
    let active = gate.authenticate(pending, &server).unwrap();
    let mut frames = [0u8; 40];
    for i in 0..2 {
        let base = i * 20;
        frames[base..base + 2].copy_from_slice(&1u16.to_le_bytes());
        frames[base + 2..base + 4].copy_from_slice(&1u16.to_le_bytes());
        frames[base + 4..base + 8].copy_from_slice(&4u32.to_le_bytes());
        frames[base + 8..base + 16].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        frames[base + 16..base + 20].copy_from_slice(&[1, 2, 3, 4]);
    }
    client.send_plaintext(&frames).unwrap();
    for now in 1..=16 {
        client.pump(now).unwrap();
        transfer(&mut client, &mut server);
        server.pump(now).unwrap();
        if server.plaintext() == frames.as_slice() {
            break;
        }
    }
    assert_eq!(server.plaintext(), frames.as_slice());
    assert_eq!(gate.dispatch_echo(active, &mut server), Ok(20));
    assert_eq!(server.plaintext(), &frames[20..]);
    assert_eq!(
        gate.dispatch_echo(active, &mut server),
        Err(AdmissionError::Busy)
    );
    for now in 17..=40 {
        server.pump(now).unwrap();
        transfer(&mut server, &mut client);
        client.pump(now).unwrap();
        if client.plaintext() == &frames[..20] {
            break;
        }
    }
    assert_eq!(client.plaintext(), &frames[..20]);
    client.consume_plaintext(20).unwrap();
    gate.confirm_tls_output_drained(active, &server).unwrap();
    assert_eq!(gate.dispatch_echo(active, &mut server), Ok(20));
    assert!(server.plaintext().is_empty());
}
#[test]
fn v019_sec_n_native_tcp_adapter_preserves_partial_socket_io_and_ciphertext() {
    use crate::admission::Admission;
    use crate::native_tcp::{self, NativeSocket, SocketError};
    struct NativeBytes {
        incoming: Vec<u8>,
        received: usize,
        emitted: Vec<u8>,
        chunk: usize,
    }
    impl NativeSocket for NativeBytes {
        fn poll_native(&mut self, _now_ms: u64) -> Result<(), SocketError> {
            Ok(())
        }
        fn read_ciphertext(&mut self, out: &mut [u8]) -> Result<usize, SocketError> {
            if self.received == self.incoming.len() {
                return Err(SocketError::Again);
            }
            let count = out
                .len()
                .min(self.chunk)
                .min(self.incoming.len() - self.received);
            out[..count].copy_from_slice(&self.incoming[self.received..self.received + count]);
            self.received += count;
            Ok(count)
        }
        fn queue_ciphertext(&mut self, bytes: &[u8]) -> Result<usize, SocketError> {
            let count = self.chunk.min(bytes.len());
            self.emitted.extend_from_slice(&bytes[..count]);
            Ok(count)
        }
    }
    let pairs = v019_local_pairings();
    let mut c_buf = Buffers::new();
    let mut s_buf = Buffers::new();
    let mut client = pairs[0].client(&mut c_buf, 0).unwrap();
    let mut server = pairs[1].server(&mut s_buf, 0).unwrap();
    handshake(&mut client, &mut server);
    let mut gate = Admission::new();
    let p = gate.begin(7, 0, 16).unwrap();
    let active = gate.authenticate(p, &server).unwrap();
    let mut frame = [0u8; 20];
    frame[..2].copy_from_slice(&1u16.to_le_bytes());
    frame[2..4].copy_from_slice(&1u16.to_le_bytes());
    frame[4..8].copy_from_slice(&4u32.to_le_bytes());
    frame[8..16].copy_from_slice(&13u64.to_le_bytes());
    frame[16..20].copy_from_slice(&[9, 8, 7, 6]);
    client.send_plaintext(&frame).unwrap();
    client.pump(1).unwrap();
    let encrypted = client.pending_tls().to_vec();
    client.consume_tls(encrypted.len()).unwrap();
    let mut socket = NativeBytes {
        incoming: encrypted,
        received: 0,
        emitted: Vec::new(),
        chunk: 7,
    };
    let mut scratch = [0u8; 64];
    let mut echoes = 0;
    for now in 1..=120 {
        let progress = native_tcp::turn(
            &mut socket,
            &mut gate,
            active,
            &mut server,
            &mut scratch,
            now,
        )
        .unwrap();
        echoes += usize::from(progress.echo_queued != 0);
        if socket.received == socket.incoming.len()
            && !server.has_pending_plaintext()
            && server.pending_tls().is_empty()
            && echoes != 0
        {
            break;
        }
    }
    assert_eq!(echoes, 1, "partial records never generate two replies");
    assert_eq!(socket.received, socket.incoming.len());
    client.receive_tls(&socket.emitted).unwrap();
    client.pump(121).unwrap();
    assert_eq!(client.plaintext(), frame.as_slice());
    gate.begin_drain(active).unwrap();
    gate.finish_drain(active).unwrap(); // mock-only, no physical TX/DMA proof
}

#[test]
fn v019_sec_n_d_terminal_network_credit_requires_native_device_quiescence() {
    use crate::admission::{Admission, Error as AdmissionError};
    use crate::native_tcp::{self, Error as NativeError, NativeSocket, SocketError};
    struct EvidenceSocket {
        closed: bool,
        nic_done: bool,
    }
    impl NativeSocket for EvidenceSocket {
        fn terminal_tx_quiescent(&self) -> bool {
            self.closed && self.nic_done
        }
        fn poll_native(&mut self, _: u64) -> Result<(), SocketError> {
            Ok(())
        }
        fn read_ciphertext(&mut self, _: &mut [u8]) -> Result<usize, SocketError> {
            Err(SocketError::Again)
        }
        fn queue_ciphertext(&mut self, _: &[u8]) -> Result<usize, SocketError> {
            Err(SocketError::Again)
        }
    }
    let pair = v019_local_pairings();
    let mut client_buf = Buffers::new();
    let mut server_buf = Buffers::new();
    let mut client = pair[0].client(&mut client_buf, 0).unwrap();
    let mut server = pair[1].server(&mut server_buf, 0).unwrap();
    handshake(&mut client, &mut server);
    let mut gate = Admission::new();
    let pending = gate.begin(7, 0, 16).unwrap();
    let active = gate.authenticate(pending, &server).unwrap();

    let mut socket = EvidenceSocket {
        closed: false,
        nic_done: false,
    };
    assert_eq!(
        native_tcp::finish_session(&socket, &mut gate, active, &server),
        Err(NativeError::Admission(AdmissionError::Busy))
    );
    socket.closed = true;
    assert_eq!(
        native_tcp::finish_session(&socket, &mut gate, active, &server),
        Err(NativeError::Admission(AdmissionError::Busy))
    );
    socket.nic_done = true;
    let mut other_buf = Buffers::new();
    let other = pair[1].server(&mut other_buf, 0).unwrap();
    assert_eq!(
        native_tcp::finish_session(&socket, &mut gate, active, &other),
        Err(NativeError::Admission(AdmissionError::Unauthenticated))
    );
    assert_eq!(gate.active_count(), 1);
    native_tcp::finish_session(&socket, &mut gate, active, &server).unwrap();
    assert_eq!(gate.active_count(), 0);
    assert_eq!(
        native_tcp::finish_session(&socket, &mut gate, active, &server),
        Err(NativeError::Admission(AdmissionError::Stale))
    );
}
#[test]
fn v019_sec_n_d_tls_pending_reply_prevents_even_quiescent_socket_retirement() {
    use crate::admission::{Admission, Error as AdmissionError};
    use crate::native_tcp::{self, Error as NativeError, NativeSocket, SocketError};
    struct Terminal;
    impl NativeSocket for Terminal {
        fn terminal_tx_quiescent(&self) -> bool {
            true
        }
        fn poll_native(&mut self, _: u64) -> Result<(), SocketError> {
            Ok(())
        }
        fn read_ciphertext(&mut self, _: &mut [u8]) -> Result<usize, SocketError> {
            Err(SocketError::Again)
        }
        fn queue_ciphertext(&mut self, _: &[u8]) -> Result<usize, SocketError> {
            Err(SocketError::Again)
        }
    }
    let pair = v019_local_pairings();
    let mut client_buf = Buffers::new();
    let mut server_buf = Buffers::new();
    let mut client = pair[0].client(&mut client_buf, 0).unwrap();
    let mut server = pair[1].server(&mut server_buf, 0).unwrap();
    handshake(&mut client, &mut server);
    let mut gate = Admission::new();
    let pending = gate.begin(7, 0, 16).unwrap();
    let key = gate.authenticate(pending, &server).unwrap();
    let mut frame = [0u8; 16];
    frame[..2].copy_from_slice(&1u16.to_le_bytes());
    frame[2..4].copy_from_slice(&1u16.to_le_bytes());
    frame[8..16].copy_from_slice(&33u64.to_le_bytes());
    client.send_plaintext(&frame).unwrap();
    for now in 1..16 {
        client.pump(now).unwrap();
        transfer(&mut client, &mut server);
        server.pump(now).unwrap();
        if server.plaintext() == frame.as_slice() {
            break;
        }
    }
    assert_eq!(server.plaintext(), frame.as_slice());
    gate.dispatch_echo(key, &mut server).unwrap();
    assert_eq!(
        native_tcp::finish_session(&Terminal, &mut gate, key, &server),
        Err(NativeError::Admission(AdmissionError::Busy))
    );
    server.pump(16).unwrap();
    assert!(!server.pending_tls().is_empty());
    assert_eq!(
        native_tcp::finish_session(&Terminal, &mut gate, key, &server),
        Err(NativeError::Admission(AdmissionError::Busy))
    );
    server.consume_tls(server.pending_tls().len()).unwrap();
    // On real native TCP this consumed ciphertext is still separately
    // accounted; Terminal here simulates an independently verified device.
    native_tcp::finish_session(&Terminal, &mut gate, key, &server).unwrap();
    assert_eq!(gate.active_count(), 0);
}

#[test]
fn local_echo_admission_rejects_an_over_limit_cleartext_handshake_header() {
    let pair = v019_local_pairings();
    let mut buffers = Buffers::new();
    let mut server = pair[1].server(&mut buffers, 0).unwrap();
    // A 16381-byte body plus its four-byte header exceeds the message cap.
    let first_record = [22, 3, 3, 0, 2, 1, 0];
    let next_record = [22, 3, 3, 0, 2, 0x3f, 0xfd];
    assert_eq!(
        server.receive_tls(&first_record).unwrap(),
        first_record.len()
    );
    assert_eq!(server.receive_tls(&next_record[..6]).unwrap(), 6);
    assert!(matches!(
        server.receive_tls(&next_record[6..]),
        Err(Error::Protocol(TlsError::InvalidMessage(
            rustls::InvalidMessage::HandshakePayloadTooLarge
        )))
    ));
    assert!(server.authenticated_peer().is_none());
    assert_eq!(server.receive_capacity(), 0);
    assert!(matches!(server.pump(1), Err(Error::Closed)));
}

#[test]
fn authenticated_normal_close_requires_both_alerts_an_empty_output_and_live_proof() {
    let pair = v019_local_pairings();
    let mut client_buf = Buffers::new();
    let mut server_buf = Buffers::new();
    let mut client = pair[0].client(&mut client_buf, 0).unwrap();
    let mut server = pair[1].server(&mut server_buf, 0).unwrap();
    assert!(server.enable_normal_close().is_err());
    handshake(&mut client, &mut server);
    server.enable_normal_close().unwrap();
    let proof = server.local_echo_proof().unwrap();
    assert!(!server.retirement_tls_ready());

    let Connection::Client(connection) = &mut client.connection else {
        unreachable!()
    };
    let ConnectionState::WriteTraffic(mut writer) =
        connection.process_tls_records(&mut []).state.unwrap()
    else {
        panic!("client has authenticated write keys");
    };
    let mut alert = [0; 128];
    let n = writer.queue_close_notify(&mut alert).unwrap();
    server.receive_tls(&alert[..n - 1]).unwrap();
    server.pump(1).unwrap();
    assert!(!server.normal_close_complete());
    assert!(server.drain_receive_capacity() > 0);
    server.receive_tls(&alert[n - 1..n]).unwrap();
    server.pump(2).unwrap();
    assert_eq!(server.receive_capacity(), 0);
    assert_eq!(server.drain_receive_capacity(), 0);
    server.pump(2).unwrap();
    assert!(!server.pending_tls().is_empty());
    let mut response = server.pending_tls().to_vec();
    let last = response.len() - 1;
    server.consume_tls(last).unwrap();
    server.pump(3).unwrap();
    assert!(!server.retirement_tls_ready());
    server.consume_tls(1).unwrap();
    server.pump(4).unwrap();
    assert!(server.normal_close_complete());
    assert!(server.send_plaintext(b"late").is_err());
    assert_eq!(server.local_echo_proof(), Some(proof));
    assert!(matches!(
        connection.process_tls_records(&mut response).state,
        Ok(ConnectionState::PeerClosed)
    ));
    server.abort();
    assert!(!server.retirement_tls_ready());
    assert!(server.local_echo_proof().is_none());
}
#[test]
fn r87_sec_n03_one_authenticated_peer_cannot_consume_fifth_active_slot() {
    use crate::admission::{Admission, Error as AdmissionError};
    let locals = v019_local_pairings();
    let mut gate = Admission::new();
    let mut tickets = Vec::new();
    for i in 0..4 {
        let pending = gate.begin(i + 1, u64::from(i) + 1, 16).unwrap();
        let mut client_buf = Buffers::new();
        let mut server_buf = Buffers::new();
        let mut client = locals[0].client(&mut client_buf, 0).unwrap();
        let mut server = locals[1].server(&mut server_buf, 0).unwrap();
        handshake(&mut client, &mut server);
        tickets.push(gate.authenticate(pending, &server).unwrap());
    }
    let try_peer = |gate: &mut Admission, ip, time| {
        let pending = gate.begin(ip, time, 16).unwrap();
        let mut client_buf = Buffers::new();
        let mut server_buf = Buffers::new();
        let mut client = locals[0].client(&mut client_buf, 0).unwrap();
        let mut server = locals[1].server(&mut server_buf, 0).unwrap();
        handshake(&mut client, &mut server);
        gate.authenticate(pending, &server)
    };
    assert_eq!(try_peer(&mut gate, 99, 5), Err(AdmissionError::Capacity));
    assert_eq!(gate.pending_count(), 0);
    assert_eq!(gate.active_count(), 4);
    assert_eq!(try_peer(&mut gate, 1, 6), Err(AdmissionError::Capacity));
    assert_eq!(gate.pending_count(), 0);
    gate.begin_drain(tickets[0]).unwrap();
    assert_eq!(try_peer(&mut gate, 100, 7), Err(AdmissionError::Capacity));
    assert_eq!(gate.active_count(), 4);
    gate.finish_drain(tickets[0]).unwrap(); // host-only retirement witness
    assert_eq!(gate.finish_drain(tickets[0]), Err(AdmissionError::Stale));
    let new = try_peer(&mut gate, 100, 8).unwrap();
    assert_eq!(gate.active_count(), 4);
    assert_ne!(new, tickets[0]);
    assert_eq!(gate.pending_count(), 0);
}

#[test]
fn sec_n03_reissued_certificate_same_key_shares_active_quota() {
    use crate::admission::{Admission, Error as AdmissionError};
    let mut seeds = [1, 2];
    seeds.sort_by_key(|&seed| node_id(&CertificateDer::from(quota_test_identity(seed).0)).unwrap());
    let (cert_a, key_a) = quota_test_identity_serial(seeds[0], 0);
    let (cert_b, key_b) = quota_test_identity_serial(seeds[0], 1);
    let (cert_s, key_s) = quota_test_identity(seeds[1]);
    assert_ne!(cert_a, cert_b);
    let client_id = node_id(&CertificateDer::from(cert_a.as_slice())).unwrap();
    assert_eq!(
        node_id(&CertificateDer::from(cert_b.as_slice())).unwrap(),
        client_id
    );
    let server_id = node_id(&CertificateDer::from(cert_s.as_slice())).unwrap();
    let server_pair = Pairing::new_local_echo(
        CertificateDer::from(cert_s),
        PrivatePkcs8KeyDer::from(key_s).into(),
        client_id,
        Arc::new(Time),
    )
    .unwrap();
    let clients = [(cert_a, key_a), (cert_b, key_b)].map(|(cert, key)| {
        Pairing::new_local_echo(
            CertificateDer::from(cert),
            PrivatePkcs8KeyDer::from(key).into(),
            server_id,
            Arc::new(Time),
        )
        .unwrap()
    });
    let mut gate = Admission::new();
    for i in 0..5 {
        let pending = gate.begin(i as u32 + 1, i as u64 + 1, 16).unwrap();
        let mut client_buf = Buffers::new();
        let mut server_buf = Buffers::new();
        let mut client = clients[i % 2].client(&mut client_buf, 0).unwrap();
        let mut server = server_pair.server(&mut server_buf, 0).unwrap();
        handshake(&mut client, &mut server);
        assert_eq!(server.authenticated_peer(), Some(client_id));
        let result = gate.authenticate(pending, &server);
        if i < 4 {
            assert!(result.is_ok());
        } else {
            assert_eq!(result, Err(AdmissionError::Capacity));
        }
    }
    assert_eq!(gate.active_count(), 4);
    assert_eq!(gate.pending_count(), 0);
}
