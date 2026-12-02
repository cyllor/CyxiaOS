//! Real rustls TLS 1.3 with mutually pinned Ed25519 public keys. This optional
//! module needs a quota-backed allocator and a platform CSPRNG. The isolated
//! native EL0 network service supplies these with a narrow EL1 broker.
extern crate alloc;

use crate::IDLE_TIMEOUT_SECS;
use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use ring::digest;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    ServerConfig, SignatureScheme,
    client::{
        Resumption, UnbufferedClientConnection,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::{
        ParsedCertificate, UnbufferedServerConnection,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    sign::{CertifiedKey, SigningKey, SingleCertAndKey},
    time_provider::TimeProvider,
    unbuffered::{ConnectionState, UnbufferedStatus},
};

#[path = "tls_handshake_bound.rs"]
mod handshake_bound;
use handshake_bound::{CleartextRecords, LOCAL_ECHO_CIPHER};

pub const RECORD_BUFFER: usize = 32768;
pub const PLAINTEXT_BUFFER: usize = 16384;
pub const MAX_CERTIFICATE: usize = 4096;
/// Absolute guest-monotonic bound for a fresh mutually authenticated session.
/// SEC-N frozen value is 3000 ms, NOT the 30 s active-idle bound: baseline
/// v0.19.9-implementation-spec.txt L1449 (待认证 TLS row: "单次 TLS 握手绝对
/// 截止 3000 ms") and L9696 (SEC-N contract: "接收记录空闲 1s 与握手绝对 3s
/// 独立"); SEC-N11 (L9805+) repeats "1s 记录/3s 握手、30s 空闲、300s 绝对".
pub const HANDSHAKE_TIMEOUT_MS: u64 = 3_000;
// Compile-time pins: the frozen baseline value must not drift silently, and
// the handshake deadline must stay strictly inside the idle policy window.
const _: () = assert!(HANDSHAKE_TIMEOUT_MS == 3_000);
const _: () = assert!(HANDSHAKE_TIMEOUT_MS < IDLE_TIMEOUT_SECS * 1000);
/// ALPNs are disjoint: the single-node read-only service is not the
/// historical remote-placement/member protocol.
pub const LOCAL_ECHO_ALPN: &[u8] = b"cyxia-echo/1";
// Session identities are monotonic within one isolated EL0 service lifetime.
// A failed/wrapped allocation refuses new TLS: no ABA receipt reuse.
static NEXT_SESSION: AtomicU64 = AtomicU64::new(0);
/// Unforgeable within a single native TLS service instance: never decoded
/// from a network message. A matching peer pin alone is NOT connection identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EchoProof {
    session: u64,
    peer: [u8; 32],
}
impl EchoProof {
    /// Identity quota uses the authenticated public-key pin, while exact
    /// session authorization continues to use the entire generation-bound proof.
    pub(crate) fn same_peer(self, other: Self) -> bool {
        self.peer == other.peer
    }
}

pub const LEGACY_CLUSTER_ALPN: &[u8] = b"cyxia-cluster/1";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationProtocol {
    LocalEcho,
    LegacyCluster,
}
impl ApplicationProtocol {
    const fn alpn(self) -> &'static [u8] {
        match self {
            Self::LocalEcho => LOCAL_ECHO_ALPN,
            Self::LegacyCluster => LEGACY_CLUSTER_ALPN,
        }
    }
}
const ED25519_SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0];

#[derive(Debug)]
pub enum Error {
    Identity,
    Entropy,
    Time,
    Clock,
    Timeout,
    Protocol(TlsError),
    Buffer,
    WouldBlock,
    Handshake,
    Closed,
    Direction,
}

/// Ed25519 public-key fingerprint, not a certificate signature or a claim of
/// measured boot. Parse the certificate with rustls-webpki before inspecting
/// its canonical RFC 8410 SubjectPublicKeyInfo.
pub fn node_id(certificate: &CertificateDer<'_>) -> Result<[u8; 32], Error> {
    if certificate.as_ref().len() > MAX_CERTIFICATE {
        return Err(Error::Identity);
    }
    let parsed = ParsedCertificate::try_from(certificate).map_err(|_| Error::Identity)?;
    let spki = parsed.subject_public_key_info();
    let bytes = spki.as_ref();
    if bytes.len() != 44 || bytes[..12] != ED25519_SPKI_PREFIX {
        return Err(Error::Identity);
    }
    let hash = digest::digest(&digest::SHA256, &bytes[12..]);
    Ok(core::array::from_fn(|i| hash.as_ref()[i]))
}

#[derive(Debug)]
struct Pin {
    node: [u8; 32],
    provider: Arc<CryptoProvider>,
}
impl Pin {
    fn certificate(
        &self,
        cert: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), TlsError> {
        if !intermediates.is_empty() || node_id(cert).ok() != Some(self.node) {
            return Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(())
    }
    fn signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if signed.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        self.certificate(cert, &[])?;
        verify_tls13_signature(
            msg,
            cert,
            signed,
            &self.provider.signature_verification_algorithms,
        )
    }
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        ocsp: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.certificate(cert, chain)?;
        if !ocsp.is_empty() {
            return Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 disabled".into()))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.signature(msg, cert, signed)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}
impl ClientCertVerifier for Pin {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        self.certificate(cert, chain)?;
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 disabled".into()))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.signature(msg, cert, signed)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// No API accepts "already authenticated" or a boolean trust override. Both
/// directions always verify a fixed public-key pin and a real Ed25519 TLS
/// CertificateVerify signature. Certificate validity dates are intentionally
/// not Web-PKI authority in this closed pairing model (§10.2).
pub struct Pairing {
    local: [u8; 32],
    peer: [u8; 32],
    application: ApplicationProtocol,
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    time: Arc<dyn TimeProvider>,
}
impl Pairing {
    pub fn new(
        certificate: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        peer: [u8; 32],
        time: Arc<dyn TimeProvider>,
    ) -> Result<Self, Error> {
        Self::configure(
            certificate,
            key,
            peer,
            time,
            rustls::crypto::ring::default_provider(),
        )
    }

    /// Native V0.19 single-node read-only Echo: distinct ALPN from legacy
    /// cluster RPC, with the same mandatory pinned mutual TLS 1.3 checks.
    pub fn new_local_echo(
        certificate: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        peer: [u8; 32],
        time: Arc<dyn TimeProvider>,
    ) -> Result<Self, Error> {
        Self::configure_application(
            certificate,
            key,
            peer,
            time,
            rustls::crypto::ring::default_provider(),
            ApplicationProtocol::LocalEcho,
        )
    }
    fn configure(
        certificate: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        peer: [u8; 32],
        time: Arc<dyn TimeProvider>,
        provider: CryptoProvider,
    ) -> Result<Self, Error> {
        Self::configure_application(
            certificate,
            key,
            peer,
            time,
            provider,
            ApplicationProtocol::LegacyCluster,
        )
    }
    fn configure_application(
        certificate: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        peer: [u8; 32],
        time: Arc<dyn TimeProvider>,
        provider: CryptoProvider,
        application: ApplicationProtocol,
    ) -> Result<Self, Error> {
        let (provider, local) = pinned_provider(&certificate, peer, &*time, provider, application)?;
        // Unlike from_der's permissive Unknown case, require demonstrable
        // equality of the provisioned Ed25519 certificate and private key.
        let certified =
            CertifiedKey::from_der(vec![certificate.clone()], key.clone_key(), &provider)
                .map_err(Error::Protocol)?;
        certified.keys_match().map_err(Error::Protocol)?;
        let pin = Arc::new(Pin {
            node: peer,
            provider: provider.clone(),
        });
        let mut client = ClientConfig::builder_with_details(provider.clone(), time.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(Error::Protocol)?
            .dangerous()
            .with_custom_certificate_verifier(pin.clone())
            .with_client_auth_cert(vec![certificate.clone()], key.clone_key())
            .map_err(Error::Protocol)?;
        client.resumption = Resumption::disabled();
        client.enable_early_data = false;
        client.enable_sni = false;
        client.max_fragment_size = Some(4096);
        client.alpn_protocols = vec![application.alpn().to_vec()];
        let server = pinned_server(provider, time.clone(), pin, application, certified)?;
        Ok(Self {
            local,
            peer,
            application,
            client: Arc::new(client),
            server,
            time,
        })
    }

    /// Only the smaller NodeID initiates the primary connection. Every new
    /// rustls connection generates a new X25519 KeyShare; resumption is off.
    pub fn client<'a>(&self, buffers: &'a mut Buffers, now_ms: u64) -> Result<Session<'a>, Error> {
        if self.local >= self.peer {
            return Err(Error::Direction);
        }
        let name = ServerName::try_from("paired.cyxia.invalid").map_err(|_| Error::Identity)?;
        let connection =
            UnbufferedClientConnection::new(self.client.clone(), name).map_err(Error::Protocol)?;
        Session::new(
            Connection::Client(connection),
            buffers,
            self.peer,
            self.time.clone(),
            self.application,
            now_ms,
        )
    }
    pub fn server<'a>(&self, buffers: &'a mut Buffers, now_ms: u64) -> Result<Session<'a>, Error> {
        if self.local <= self.peer {
            return Err(Error::Direction);
        }
        let connection =
            UnbufferedServerConnection::new(self.server.clone()).map_err(Error::Protocol)?;
        Session::new(
            Connection::Server(connection),
            buffers,
            self.peer,
            self.time.clone(),
            self.application,
            now_ms,
        )
    }
    pub fn local_node(&self) -> [u8; 32] {
        self.local
    }
}

fn pinned_provider(
    certificate: &CertificateDer<'_>,
    peer: [u8; 32],
    time: &dyn TimeProvider,
    mut provider: CryptoProvider,
    application: ApplicationProtocol,
) -> Result<(Arc<CryptoProvider>, [u8; 32]), Error> {
    if time.current_time().is_none() {
        return Err(Error::Time);
    }
    let local = node_id(certificate)?;
    if local == peer || peer == [0; 32] {
        return Err(Error::Identity);
    }
    provider.cipher_suites = vec![match application {
        ApplicationProtocol::LocalEcho => LOCAL_ECHO_CIPHER,
        ApplicationProtocol::LegacyCluster => {
            rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        }
    }];
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let mut probe = [0; 32];
    let entropy = provider.secure_random.fill(&mut probe);
    probe.fill(0);
    entropy.map_err(|_| Error::Entropy)?;
    Ok((Arc::new(provider), local))
}

fn pinned_server(
    provider: Arc<CryptoProvider>,
    time: Arc<dyn TimeProvider>,
    pin: Arc<Pin>,
    application: ApplicationProtocol,
    certified: CertifiedKey,
) -> Result<Arc<ServerConfig>, Error> {
    let mut server = ServerConfig::builder_with_details(provider, time)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(Error::Protocol)?
        .with_client_cert_verifier(pin)
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    server.send_tls13_tickets = 0;
    server.max_early_data_size = 0;
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    server.max_fragment_size = Some(4096);
    server.alpn_protocols = vec![application.alpn().to_vec()];
    Ok(Arc::new(server))
}

/// Passive local Echo TLS verifier with a separate certificate signing owner.
/// It owns the transcript, record keys and peer verification. Its provider
/// only supplies CertificateVerify signatures for the server handshake.
pub struct LocalEchoVerifier {
    peer: [u8; 32],
    server: Arc<ServerConfig>,
    time: Arc<dyn TimeProvider>,
}

impl LocalEchoVerifier {
    pub fn new(
        certificate: CertificateDer<'static>,
        signer: Arc<dyn SigningKey>,
        peer: [u8; 32],
        time: Arc<dyn TimeProvider>,
    ) -> Result<Self, Error> {
        let (provider, local) = pinned_provider(
            &certificate,
            peer,
            &*time,
            rustls::crypto::ring::default_provider(),
            ApplicationProtocol::LocalEcho,
        )?;
        if local <= peer {
            return Err(Error::Direction);
        }
        let certified = CertifiedKey::new(vec![certificate], signer);
        certified.keys_match().map_err(Error::Protocol)?;
        let pin = Arc::new(Pin {
            node: peer,
            provider: provider.clone(),
        });
        let server = pinned_server(
            provider,
            time.clone(),
            pin,
            ApplicationProtocol::LocalEcho,
            certified,
        )?;
        Ok(Self { peer, server, time })
    }

    pub fn server<'a>(&self, buffers: &'a mut Buffers, now_ms: u64) -> Result<Session<'a>, Error> {
        let connection =
            UnbufferedServerConnection::new(self.server.clone()).map_err(Error::Protocol)?;
        Session::new(
            Connection::Server(connection),
            buffers,
            self.peer,
            self.time.clone(),
            ApplicationProtocol::LocalEcho,
            now_ms,
        )
    }
}

pub struct Buffers {
    input: Box<[u8; RECORD_BUFFER]>,
    output: Box<[u8; RECORD_BUFFER]>,
    received: Box<[u8; PLAINTEXT_BUFFER]>,
    sending: Box<[u8; PLAINTEXT_BUFFER]>,
}
impl Buffers {
    pub fn new() -> Self {
        // Box::new([0; N]) can materialize N bytes in the caller's permanent
        // frame. The native service's never-returning run frame was 120400 B,
        // leaving insufficient space for a real TLS key-schedule call. Vec's
        // repeated-byte constructor initializes the allocator-owned region
        // directly; the checked boxed-slice conversion moves only a pointer.
        fn zeros<const N: usize>() -> Box<[u8; N]> {
            vec![0u8; N]
                .into_boxed_slice()
                .try_into()
                .unwrap_or_else(|_| unreachable!("fixed buffer length"))
        }
        Self {
            input: zeros(),
            output: zeros(),
            received: zeros(),
            sending: zeros(),
        }
    }
}
impl Default for Buffers {
    fn default() -> Self {
        Self::new()
    }
}

enum Connection {
    Client(UnbufferedClientConnection),
    Server(UnbufferedServerConnection),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum CloseState {
    Disabled,
    Waiting,
    PeerNotified,
    ReplyEncoded,
    Closed,
}

pub struct Session<'a> {
    connection: Connection,
    buffers: &'a mut Buffers,
    application: ApplicationProtocol,
    close: CloseState,
    session_serial: u64,
    input: usize,
    output: usize,
    received: usize,
    sending: usize,
    needs_input: bool,
    peer: [u8; 32],
    authenticated: bool,
    failed: bool,
    time: Arc<dyn TimeProvider>,
    last_ms: u64,
    handshake_deadline: u64,
    cleartext_records: CleartextRecords,
}
struct Step {
    close: CloseState,
    discard: usize,
    output: usize,
    received: usize,
    sent: bool,
    authenticated: bool,
}

impl<'a> Session<'a> {
    fn new(
        connection: Connection,
        buffers: &'a mut Buffers,
        peer: [u8; 32],
        time: Arc<dyn TimeProvider>,
        application: ApplicationProtocol,
        now_ms: u64,
    ) -> Result<Self, Error> {
        let handshake_deadline = now_ms
            .checked_add(HANDSHAKE_TIMEOUT_MS)
            .ok_or(Error::Clock)?;
        let session_serial = NEXT_SESSION
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_add(1))
            .map_err(|_| Error::Clock)?
            .checked_add(1)
            .ok_or(Error::Clock)?;
        buffers.input.fill(0);
        buffers.output.fill(0);
        buffers.received.fill(0);
        buffers.sending.fill(0);
        Ok(Self {
            connection,
            buffers,
            application,
            close: CloseState::Disabled,
            session_serial,
            input: 0,
            output: 0,
            received: 0,
            sending: 0,
            needs_input: false,
            peer,
            authenticated: false,
            failed: false,
            time,
            last_ms: now_ms,
            handshake_deadline,
            cleartext_records: CleartextRecords::default(),
        })
    }
    pub fn authenticated_peer(&self) -> Option<[u8; 32]> {
        if self.authenticated && !self.failed {
            Some(self.peer)
        } else {
            None
        }
    }
    /// Proof of one live rustls session and its *negotiated* Echo ALPN.
    /// The private serial binds it to a single native TLS connection and
    /// cannot be constructed by a peer, a model or an application wire frame.
    pub fn local_echo_proof(&self) -> Option<EchoProof> {
        let peer = self.authenticated_peer()?;
        if self.application != ApplicationProtocol::LocalEcho {
            return None;
        }
        let negotiated = match &self.connection {
            Connection::Client(connection) => connection.alpn_protocol(),
            Connection::Server(connection) => connection.alpn_protocol(),
        };
        (negotiated == Some(LOCAL_ECHO_ALPN)).then_some(EchoProof {
            session: self.session_serial,
            peer,
        })
    }
    /// A checked local read-only application message can be created only
    /// after a *real* pinned TLS handshake on the local-Echo ALPN. No network
    /// frame grants task, file, MMIO, device or policy rights.
    pub fn accept_local_echo<'b>(
        &self,
        message: &'b [u8],
    ) -> Result<crate::echo::Request<'b>, Error> {
        if self.authenticated_peer().is_none() {
            return Err(Error::Handshake);
        }
        if self.local_echo_proof().is_none() {
            return Err(Error::Direction);
        }
        crate::echo::parse_request(message).map_err(|_| Error::Buffer)
    }
    /// Enable reciprocal close_notify handling on this authenticated Echo session.
    pub fn enable_normal_close(&mut self) -> Result<(), Error> {
        if self.local_echo_proof().is_none() || self.close != CloseState::Disabled {
            return Err(Error::Handshake);
        }
        self.close = CloseState::Waiting;
        Ok(())
    }

    /// Both rustls close notifications and every buffered byte were accounted for.
    pub fn normal_close_complete(&self) -> bool {
        !self.failed
            && self.close == CloseState::Closed
            && self.input == 0
            && self.received == 0
            && self.sending == 0
            && self.output == 0
    }

    pub(crate) fn retirement_tls_ready(&self) -> bool {
        self.close == CloseState::Disabled || self.normal_close_complete()
    }

    fn peer_notified(&self) -> bool {
        matches!(
            self.close,
            CloseState::PeerNotified | CloseState::ReplyEncoded | CloseState::Closed
        )
    }
    pub fn receive_tls(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        if self.failed || (self.peer_notified() && !bytes.is_empty()) {
            return Err(Error::Closed);
        }
        let count = bytes.len().min(RECORD_BUFFER - self.input);
        if count == 0 && !bytes.is_empty() {
            return Err(Error::WouldBlock);
        }
        if self.application == ApplicationProtocol::LocalEcho
            && !self.authenticated
            && let Err(error) = self.cleartext_records.observe(&bytes[..count])
        {
            self.fail();
            return Err(Error::Protocol(error));
        }
        self.buffers.input[self.input..self.input + count].copy_from_slice(&bytes[..count]);
        self.input += count;
        if count != 0 {
            self.needs_input = false;
        }
        Ok(count)
    }
    /// Maximum next socket read. While TLS owns outgoing plaintext, finish
    /// admitted records before admitting more traffic. A real stalled pump
    /// permits another bounded read, including handshake messages fragmented
    /// across records. Callers retain any unread suffix in their transport.
    pub fn receive_capacity(&self) -> usize {
        if self.failed || self.peer_notified() || (self.sending != 0 && !self.needs_input) {
            0
        } else {
            RECORD_BUFFER - self.input
        }
    }
    /// Accepted plaintext still belongs to TLS, even before ciphertext exists.
    pub fn has_pending_plaintext(&self) -> bool {
        self.sending != 0
    }
    /// Pending ciphertext remains immutable until the TCP stream accepted it.
    pub fn pending_tls(&self) -> &[u8] {
        &self.buffers.output[..self.output]
    }
    pub fn consume_tls(&mut self, count: usize) -> Result<(), Error> {
        if count > self.output {
            return Err(Error::Buffer);
        }
        self.buffers.output.copy_within(count..self.output, 0);
        self.buffers.output[self.output - count..self.output].fill(0);
        self.output -= count;
        Ok(())
    }
    pub fn send_plaintext(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.failed || self.peer_notified() {
            return Err(Error::Closed);
        }
        if !self.authenticated {
            return Err(Error::Handshake);
        }
        if self.sending != 0 {
            return Err(Error::WouldBlock);
        }
        if bytes.len() > PLAINTEXT_BUFFER {
            return Err(Error::Buffer);
        }
        self.buffers.sending[..bytes.len()].copy_from_slice(bytes);
        self.sending = bytes.len();
        Ok(())
    }
    pub fn plaintext(&self) -> &[u8] {
        if self.failed {
            &[]
        } else {
            &self.buffers.received[..self.received]
        }
    }
    pub fn consume_plaintext(&mut self, count: usize) -> Result<(), Error> {
        if count > self.received {
            return Err(Error::Buffer);
        }
        self.buffers.received.copy_within(count..self.received, 0);
        self.buffers.received[self.received - count..self.received].fill(0);
        self.received -= count;
        Ok(())
    }
    /// One bounded rustls state transition; no socket wait. TLS itself enforces
    /// record sequence/key usage and processes authenticated KeyUpdate messages.
    pub fn pump(&mut self, now_ms: u64) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Closed);
        }
        if now_ms < self.last_ms {
            self.fail();
            return Err(Error::Clock);
        }
        self.last_ms = now_ms;
        if !self.authenticated && now_ms >= self.handshake_deadline {
            self.fail();
            return Err(Error::Timeout);
        }
        if self.time.current_time().is_none() {
            self.fail();
            return Err(Error::Time);
        }
        if self.output != 0
            || self.received == PLAINTEXT_BUFFER
            || (self.received != 0 && self.application != ApplicationProtocol::LocalEcho)
        {
            return Ok(());
        }
        // SEC-N05: preserve previously authenticated plaintext while
        // receiving the continuation of a fragmented Echo frame. Legacy
        // cluster TLS intentionally retains its previous one-record-at-a-time
        // backpressure contract. No additional
        // allocation is made: append only to the unused fixed buffer tail.
        let accepted = self.received;
        let incoming = &mut self.buffers.input[..self.input];
        let result = match &mut self.connection {
            Connection::Client(c) => step(
                c.process_tls_records(incoming),
                &mut self.buffers.output[..],
                &mut self.buffers.received[accepted..],
                &self.buffers.sending[..self.sending],
                self.input,
                self.close,
            ),
            Connection::Server(c) => step(
                c.process_tls_records(incoming),
                &mut self.buffers.output[..],
                &mut self.buffers.received[accepted..],
                &self.buffers.sending[..self.sending],
                self.input,
                self.close,
            ),
        };
        let progress = match result {
            Ok(s) => s,
            Err(e) => {
                self.fail();
                return Err(e);
            }
        };
        if progress.discard > self.input {
            self.fail();
            return Err(Error::Buffer);
        }
        // rustls retains incomplete handshake spans in caller storage. Never
        // deadlock on a valid-length but over-quota fragmented handshake.
        if self.input == RECORD_BUFFER
            && progress.discard == 0
            && progress.output == 0
            && progress.received == 0
        {
            self.fail();
            return Err(Error::Buffer);
        }
        self.buffers
            .input
            .copy_within(progress.discard..self.input, 0);
        self.buffers.input[self.input - progress.discard..self.input].fill(0);
        self.input -= progress.discard;
        self.needs_input = self.input != 0
            && progress.discard == 0
            && progress.output == 0
            && progress.received == 0
            && !progress.sent;
        self.output = progress.output;
        self.received = accepted
            .checked_add(progress.received)
            .ok_or(Error::Buffer)?;
        if progress.sent {
            self.buffers.sending[..self.sending].fill(0);
            self.sending = 0;
        }
        if progress.close == CloseState::PeerNotified && (self.input != 0 || self.received != 0) {
            self.fail();
            return Err(Error::Buffer);
        }
        self.close = progress.close;
        self.authenticated |= progress.authenticated;
        Ok(())
    }
    /// TCP EOF, reset, timeout, or transport failure invalidates the live TLS
    /// proof. A reconnect must construct a new session and redo reconciliation.
    pub fn abort(&mut self) {
        self.fail();
    }
    fn fail(&mut self) {
        self.failed = true;
        self.authenticated = false;
        self.buffers.input.fill(0);
        self.buffers.output.fill(0);
        self.buffers.received.fill(0);
        self.buffers.sending.fill(0);
        self.input = 0;
        self.output = 0;
        self.received = 0;
        self.sending = 0;
        self.needs_input = false;
    }
}
impl Drop for Session<'_> {
    fn drop(&mut self) {
        self.fail();
    }
}

fn step<T>(
    status: UnbufferedStatus<'_, '_, T>,
    output: &mut [u8],
    received: &mut [u8],
    sending: &[u8],
    input_len: usize,
    close: CloseState,
) -> Result<Step, Error> {
    let mut result = Step {
        close,
        discard: status.discard,
        output: 0,
        received: 0,
        sent: false,
        authenticated: false,
    };
    match status.state.map_err(Error::Protocol)? {
        ConnectionState::EncodeTlsData(mut state) => {
            result.output = state.encode(output).map_err(|_| Error::Buffer)?
        }
        ConnectionState::TransmitTlsData(state) => state.done(),
        ConnectionState::BlockedHandshake => {}
        ConnectionState::WriteTraffic(mut state) => {
            result.authenticated = true;
            // A WriteTraffic state can still retain an incomplete control
            // message. Finish all admitted input before encrypting application
            // bytes, rather than hiding that input to force a write state.
            if !sending.is_empty() && result.discard == input_len {
                result.output = state.encrypt(sending, output).map_err(|_| Error::Buffer)?;
                result.sent = true;
            } else if sending.is_empty() && close == CloseState::PeerNotified {
                result.output = state
                    .queue_close_notify(output)
                    .map_err(|_| Error::Buffer)?;
                if result.output == 0 {
                    return Err(Error::Closed);
                }
                result.close = CloseState::ReplyEncoded;
            }
        }
        ConnectionState::ReadTraffic(mut state) => {
            result.authenticated = true;
            if let Some(record) = state.next_record() {
                let record = record.map_err(Error::Protocol)?;
                if record.payload.len() > received.len() {
                    return Err(Error::Buffer);
                }
                received[..record.payload.len()].copy_from_slice(record.payload);
                result.received = record.payload.len();
                result.discard += record.discard;
            }
        }
        ConnectionState::PeerClosed if close == CloseState::Waiting => {
            result.close = CloseState::PeerNotified;
        }
        ConnectionState::Closed
            if matches!(close, CloseState::ReplyEncoded | CloseState::Closed) =>
        {
            result.close = CloseState::Closed;
        }
        ConnectionState::Closed | ConnectionState::PeerClosed => return Err(Error::Closed),
        ConnectionState::ReadEarlyData(_) => return Err(Error::Handshake),
        _ => return Err(Error::Handshake),
    }
    Ok(result)
}

#[cfg(test)]
#[path = "tls_duplex_tests.rs"]
mod duplex_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        crypto::{GetRandomFailed, SecureRandom},
        pki_types::PrivatePkcs8KeyDer,
    };
    #[derive(Debug)]
    struct MissingEntropy;
    impl SecureRandom for MissingEntropy {
        fn fill(&self, _: &mut [u8]) -> Result<(), GetRandomFailed> {
            Err(GetRandomFailed)
        }
    }
    #[derive(Debug)]
    struct Time;
    impl TimeProvider for Time {
        fn current_time(&self) -> Option<UnixTime> {
            Some(UnixTime::since_unix_epoch(core::time::Duration::from_secs(
                1,
            )))
        }
    }
    #[test]
    fn entropy_failure_prevents_pairing_construction() {
        let mut provider = rustls::crypto::ring::default_provider();
        provider.secure_random = &MissingEntropy;
        let result = Pairing::configure(
            CertificateDer::from(&include_bytes!("../tests/fixtures/a-test-cert.der")[..]),
            PrivatePkcs8KeyDer::from(&include_bytes!("../tests/fixtures/a-test-key.der")[..])
                .into(),
            [1; 32],
            Arc::new(Time),
            provider,
        );
        assert!(matches!(result, Err(Error::Entropy)));
    }

    /// SEC-N07 (baseline v0.19.9 L9756): key material and packet bodies probed
    /// through telemetry/logs must find no critical secret in any log or
    /// AI-readable snapshot. Pin that production `Pairing` wires rustls' no-op
    /// `NoKeyLog` in both roles and that no private key byte reaches any
    /// diagnostic surface. `Pairing`, `Session` and `IdentitySigner` hold the
    /// secret material and deliberately implement no `Debug` at all; the
    /// duplex suite's `TestSecret` KeyLog is a test-only capture injected
    /// after construction, never production wiring.
    #[test]
    fn n07_key_material_never_reaches_key_log_or_diagnostics() {
        use alloc::format;
        use rustls::KeyLog;

        let a_cert = CertificateDer::from(&include_bytes!("../tests/fixtures/a-test-cert.der")[..]);
        let b_cert = CertificateDer::from(&include_bytes!("../tests/fixtures/b-test-cert.der")[..]);
        let a_key = include_bytes!("../tests/fixtures/a-test-key.der");
        let b_key = include_bytes!("../tests/fixtures/b-test-key.der");
        let mut pairings = [
            Pairing::new_local_echo(
                a_cert.clone(),
                PrivatePkcs8KeyDer::from(&a_key[..]).into(),
                node_id(&b_cert).unwrap(),
                Arc::new(Time),
            )
            .unwrap(),
            Pairing::new_local_echo(
                b_cert.clone(),
                PrivatePkcs8KeyDer::from(&b_key[..]).into(),
                node_id(&a_cert).unwrap(),
                Arc::new(Time),
            )
            .unwrap(),
        ];
        pairings.sort_by_key(|pairing| pairing.local_node());

        // No key-log callback is wired in either role. The Debug name pins
        // the concrete rustls no-op type; `will_log == false` is rustls'
        // contract that `log` is then never called with any secret.
        const NSS_LABELS: [&str; 7] = [
            "CLIENT_RANDOM",
            "CLIENT_EARLY_TRAFFIC_SECRET",
            "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            "SERVER_TRAFFIC_SECRET_0",
            "CLIENT_TRAFFIC_SECRET_0",
            "EXPORTER_SECRET",
        ];
        for pairing in &pairings {
            for key_log in [&pairing.client.key_log, &pairing.server.key_log] {
                assert_eq!(format!("{:?}", key_log), "NoKeyLog");
                for label in NSS_LABELS {
                    assert!(!key_log.will_log(label), "key log must refuse {label}");
                }
            }
        }

        // Drive a real pinned mutual handshake to an authenticated Echo
        // session, recording every wire byte, then scan all diagnostic
        // output for the private seeds. Traffic secrets stay internal to
        // rustls; with NoKeyLog pinned above there is no export path.
        fn contains(haystack: &[u8], needle: &[u8]) -> bool {
            haystack
                .windows(needle.len())
                .any(|window| window == needle)
        }
        let mut wire = Vec::new();
        let mut ab = Buffers::new();
        let mut bb = Buffers::new();
        let mut client = pairings[0].client(&mut ab, 0).unwrap();
        let mut server = pairings[1].server(&mut bb, 0).unwrap();
        for _ in 0..100 {
            client.pump(0).unwrap();
            server.pump(0).unwrap();
            wire.extend_from_slice(client.pending_tls());
            wire.extend_from_slice(server.pending_tls());
            let n = server.receive_tls(client.pending_tls()).unwrap();
            client.consume_tls(n).unwrap();
            let n = client.receive_tls(server.pending_tls()).unwrap();
            server.consume_tls(n).unwrap();
            if client.authenticated_peer().is_some()
                && server.authenticated_peer().is_some()
                && client.pending_tls().is_empty()
                && server.pending_tls().is_empty()
            {
                break;
            }
        }
        let proof = client.local_echo_proof().expect("authenticated Echo proof");
        assert!(server.authenticated_peer().is_some());
        // The frozen 3 s bound gates only the pre-authentication handshake;
        // an established session answers to the idle policy, not this clock.
        client.pump(HANDSHAKE_TIMEOUT_MS + 1).unwrap();

        // The 48-byte PKCS8 fixtures end in the raw 32-byte Ed25519 seed.
        let secrets = [
            &a_key[..],
            &b_key[..],
            &a_key[a_key.len() - 32..],
            &b_key[b_key.len() - 32..],
        ];
        let diagnostics = [
            format!("{:?}", proof),
            format!("{:?}", ApplicationProtocol::LocalEcho),
            format!("{:?}", ApplicationProtocol::LegacyCluster),
            format!("{:?}", Error::Identity),
            format!("{:?}", Error::Entropy),
            format!("{:?}", Error::Time),
            format!("{:?}", Error::Clock),
            format!("{:?}", Error::Timeout),
            format!("{:?}", Error::Buffer),
            format!("{:?}", Error::WouldBlock),
            format!("{:?}", Error::Handshake),
            format!("{:?}", Error::Closed),
            format!("{:?}", Error::Direction),
            format!(
                "{:?}",
                Error::Protocol(TlsError::General("n07 diagnostic probe".into()))
            ),
            format!(
                "{:?}",
                Error::Protocol(TlsError::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure
                ))
            ),
        ];
        for secret in secrets {
            for diagnostic in &diagnostics {
                assert!(
                    !contains(diagnostic.as_bytes(), secret),
                    "private key bytes reached diagnostic output"
                );
            }
            assert!(
                !contains(&wire, secret),
                "private key bytes reached the TLS wire"
            );
        }
    }

    /// SEC-N11 frozen timing (baseline L1449/L9696): the handshake absolute
    /// deadline is 3 s, independent of the 30 s active-idle bound. It fails
    /// closed and permanently at exactly 3000 ms of guest-monotonic time.
    #[test]
    fn handshake_absolute_deadline_is_frozen_three_seconds() {
        assert_eq!(HANDSHAKE_TIMEOUT_MS, 3_000);
        let pairing = Pairing::new_local_echo(
            CertificateDer::from(&include_bytes!("../tests/fixtures/a-test-cert.der")[..]),
            PrivatePkcs8KeyDer::from(&include_bytes!("../tests/fixtures/a-test-key.der")[..])
                .into(),
            [0xff; 32],
            Arc::new(Time),
        )
        .unwrap();
        let mut buffers = Buffers::new();
        let mut session = pairing.client(&mut buffers, 0).unwrap();
        // One millisecond before the frozen deadline the handshake is still
        // admitted; the deadline itself refuses and invalidates the session.
        session.pump(HANDSHAKE_TIMEOUT_MS - 1).unwrap();
        assert!(matches!(
            session.pump(HANDSHAKE_TIMEOUT_MS),
            Err(Error::Timeout)
        ));
        assert!(session.authenticated_peer().is_none());
        assert!(session.plaintext().is_empty());
        assert_eq!(session.receive_capacity(), 0);
        assert!(matches!(
            session.pump(HANDSHAKE_TIMEOUT_MS + 1),
            Err(Error::Closed)
        ));
    }
}

/// Canonical RFC8410 Ed25519 public key, validated by webpki first.
pub fn public_key(certificate: &CertificateDer<'_>) -> Result<[u8; 32], Error> {
    if certificate.as_ref().len() > MAX_CERTIFICATE {
        return Err(Error::Identity);
    }
    let parsed = ParsedCertificate::try_from(certificate).map_err(|_| Error::Identity)?;
    let spki = parsed.subject_public_key_info();
    let bytes = spki.as_ref();
    if bytes.len() != 44 || bytes[..12] != ED25519_SPKI_PREFIX {
        return Err(Error::Identity);
    }
    Ok(core::array::from_fn(|i| bytes[i + 12]))
}
/// Own key only; peer verification takes a public key and its NodeID pin.
pub struct IdentitySigner(ring::signature::Ed25519KeyPair);
impl IdentitySigner {
    pub fn new(key: &[u8], public: [u8; 32]) -> Result<Self, Error> {
        use ring::signature::KeyPair;
        let key = ring::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(key)
            .map_err(|_| Error::Identity)?;
        if key.public_key().as_ref() != public {
            return Err(Error::Identity);
        }
        Ok(Self(key))
    }
    pub fn public_key(&self) -> [u8; 32] {
        use ring::signature::KeyPair;
        core::array::from_fn(|i| self.0.public_key().as_ref()[i])
    }
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signature = self.0.sign(message);
        core::array::from_fn(|i| signature.as_ref()[i])
    }
    pub fn verify(
        public: &[u8; 32],
        node: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> bool {
        digest::digest(&digest::SHA256, public).as_ref() == node
            && ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public)
                .verify(message, signature)
                .is_ok()
    }
}
