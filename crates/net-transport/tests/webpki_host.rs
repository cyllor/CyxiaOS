#![cfg(feature = "tls")]
//! Host-only Web PKI certificate-verification prototype.
//!
//! This is NOT the native SEC-N pinned identity path (`crate::tls::Pin`): it
//! builds a `WebPkiServerVerifier` from a test root and checks the leaf DNS
//! name, trust chain and validity time. It exists only in host tests; no
//! x86 guest or kernel build compiles or links it, and no socket/DNS/clock
//! path is provided to a guest process by these tests.
//!
//! The test fixtures are self-signed test-only certificates generated for this
//! file: root CN "CyxiaOS WebPKI Host Test Root" (P-256, valid 2024-01-01 to
//! 2035-01-01, CA keyCertSign/cRLSign) and leaf CN/SAN "www.example.test" /
//! "example.test" (P-256, valid 2024-01-01 to 2031-01-01, serverAuth).
//! They are not a trust anchor for any production or guest configuration.

use std::sync::Arc;
use std::time::Duration;

use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

static ROOT_DER: &[u8] = include_bytes!("fixtures/webpki-host-root.der");
static LEAF_DER: &[u8] = include_bytes!("fixtures/webpki-host-leaf.der");
static OTHER_ROOT_DER: &[u8] = include_bytes!("fixtures/webpki-host-other-root.der");

const IN_VALIDITY: u64 = 1_782_864_000; // 2026-07-01T00:00:00Z
const BEFORE_VALIDITY: u64 = 1_703_980_800; // 2023-12-31T00:00:00Z
const AFTER_VALIDITY: u64 = 1_925_078_400; // 2031-01-02T00:00:00Z

fn time_at(seconds: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(seconds))
}

fn verifier(trusted_root: Option<&'static [u8]>) -> Arc<WebPkiServerVerifier> {
    let mut roots = RootCertStore::empty();
    if let Some(root) = trusted_root {
        roots.add(CertificateDer::from(root)).unwrap();
    }
    WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .unwrap()
}

fn verify(
    verifier: &WebPkiServerVerifier,
    name: &str,
    now: u64,
) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
    verifier.verify_server_cert(
        &CertificateDer::from(LEAF_DER),
        &[],
        &ServerName::try_from(name).unwrap(),
        &[],
        time_at(now),
    )
}

#[test]
fn webpki_verifier_accepts_trusted_leaf_with_matching_dns_name() {
    let verifier = verifier(Some(ROOT_DER));
    for name in ["www.example.test", "example.test"] {
        assert!(verify(&verifier, name, IN_VALIDITY).is_ok(), "name: {name}");
    }
}

#[test]
fn webpki_verifier_rejects_hostname_mismatch() {
    let verifier = verifier(Some(ROOT_DER));
    for name in ["other.example.test", "www.example.test.evil.invalid"] {
        assert!(
            verify(&verifier, name, IN_VALIDITY).is_err(),
            "name: {name}"
        );
    }
}

#[test]
fn webpki_verifier_rejects_expired_and_not_yet_valid_leaf() {
    let verifier = verifier(Some(ROOT_DER));
    assert!(verify(&verifier, "www.example.test", AFTER_VALIDITY).is_err());
    assert!(verify(&verifier, "www.example.test", BEFORE_VALIDITY).is_err());
}

#[test]
fn webpki_verifier_rejects_an_untrusted_trust_store() {
    let verifier = verifier(Some(OTHER_ROOT_DER));
    assert!(verify(&verifier, "www.example.test", IN_VALIDITY).is_err());
}

#[test]
fn tls_client_handshake_verifies_webpki_chain_and_carries_application_data() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use rustls::pki_types::PrivatePkcs8KeyDer;

    static LEAF_KEY_DER: &[u8] = include_bytes!("fixtures/webpki-host-leaf-key.der");

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ROOT_DER)).unwrap();
    let client_config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(LEAF_DER)],
            PrivatePkcs8KeyDer::from(LEAF_KEY_DER.to_vec()).into(),
        )
        .unwrap();

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let connection = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        let mut tls = rustls::StreamOwned::new(connection, stream);
        let mut message = [0u8; 4];
        tls.read_exact(&mut message).unwrap();
        assert_eq!(&message, b"ping");
        tls.write_all(b"pong").unwrap();
        tls.flush().unwrap();
        tls.conn.send_close_notify();
        tls.conn.write_tls(&mut tls.sock).unwrap();
        tls.sock.flush().unwrap();
    });

    let stream = std::net::TcpStream::connect(address).unwrap();
    let connection = rustls::ClientConnection::new(
        Arc::new(client_config),
        ServerName::try_from("www.example.test").unwrap(),
    )
    .unwrap();
    let mut tls = rustls::StreamOwned::new(connection, stream);
    tls.write_all(b"ping").unwrap();
    tls.flush().unwrap();
    let mut reply = [0u8; 4];
    tls.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"pong");
    server.join().unwrap();
}

#[test]
fn pinned_mozilla_roots_are_digest_bound_and_parse() {
    use cyxia_net_transport::webpki;

    assert!(webpki::roots_digest_is_pinned());
    let roots = webpki::pinned_root_store().unwrap();
    assert!(roots.len() >= 100, "roots: {}", roots.len());
    assert!(webpki::server_verifier(roots).is_ok());
}

#[test]
fn trusted_time_is_explicit_and_unavailable_fails_closed() {
    use cyxia_net_transport::webpki::{TimeSource, TrustedTime};
    use rustls::time_provider::TimeProvider;

    let none = TrustedTime::unavailable();
    assert_eq!(none.source(), TimeSource::Unavailable);
    assert!(none.current_time().is_none());
    assert!(!none.is_available());
    let wall = TrustedTime::wall_clock(IN_VALIDITY);
    assert_eq!(wall.source(), TimeSource::WallClock);
    assert_eq!(wall.current_time().unwrap().as_secs(), IN_VALIDITY);
}

#[test]
fn webpki_client_config_handshakes_and_negotiates_alpn() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use cyxia_net_transport::webpki::{self, TrustedTime};
    use rustls::pki_types::PrivatePkcs8KeyDer;

    static LEAF_KEY_DER: &[u8] = include_bytes!("fixtures/webpki-host-leaf-key.der");

    let provider = webpki::provider();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ROOT_DER)).unwrap();
    let mut client_config =
        webpki::client_config(roots, TrustedTime::wall_clock(IN_VALIDITY)).unwrap();
    client_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    assert!(!client_config.enable_early_data);
    let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(LEAF_DER)],
            PrivatePkcs8KeyDer::from(LEAF_KEY_DER.to_vec()).into(),
        )
        .unwrap();
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let connection = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        let mut tls = rustls::StreamOwned::new(connection, stream);
        let mut message = [0u8; 4];
        tls.read_exact(&mut message).unwrap();
        assert_eq!(&message, b"ping");
        assert_eq!(tls.conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
        tls.write_all(b"pong").unwrap();
        tls.flush().unwrap();
    });

    let stream = std::net::TcpStream::connect(address).unwrap();
    let connection = rustls::ClientConnection::new(
        Arc::new(client_config),
        webpki::server_name("www.example.test").unwrap(),
    )
    .unwrap();
    let mut tls = rustls::StreamOwned::new(connection, stream);
    tls.write_all(b"ping").unwrap();
    tls.flush().unwrap();
    let mut reply = [0u8; 4];
    tls.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"pong");
    assert_eq!(tls.conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
    server.join().unwrap();
}
