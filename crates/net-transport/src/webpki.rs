//! Application Web PKI trust configuration — distinct from the SEC-N pinned
//! identity (`crate::tls::Pairing`).
//!
//! This module is only a *configuration* boundary: it pins a Mozilla CA
//! bundle, checks the bytes against a hard-coded digest and builds a rustls
//! `WebPkiServerVerifier`/`ClientConfig`. It does not open sockets, resolve
//! DNS, read a clock or create a thread. A caller must provide:
//!
//! * a `TrustedTime` snapshot taken from the platform wall clock
//!   (`clock_gettime(CLOCK_REALTIME)` on x86 goes to the MC146818 RTC); a
//!   monotonic clock must never be substituted for it. `unavailable()` fails
//!   closed: no certificate can verify without an explicit time source.
//! * the target `ServerName` (used for both SNI and certificate DNS-name
//!   verification) and any ALPN protocol list it needs.
//! * entropy for the `ring` provider through the platform `getrandom`
//!   implementation. No entropy is invented by this module.
//!
//! The pinned CA bundle is `assets/webpki-roots.pem` (curl.se Mozilla extract
//! 2026-12-03, 113 roots); provenance/license are in
//! `assets/webpki-roots.json` and `assets/webpki-roots-LICENSE.txt`. This is
//! the CA data only, not a statement that the F07/F09/F13 owner approved that
//! trust source or that any guest HTTPS path exists.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;

use ring::digest;
use rustls::client::Resumption;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::{ClientConfig, RootCertStore};

/// The pinned Mozilla CA bundle (PEM, 113 certificates).
pub static ROOTS_PEM: &[u8] = include_bytes!("../assets/webpki-roots.pem");
/// SHA-256 of `ROOTS_PEM`, also recorded in `assets/webpki-roots.json`.
pub const ROOTS_SHA256: &str = "e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12";

#[derive(Debug)]
pub enum WebPkiError {
    RootDigestMismatch,
    RootPem(rustls::pki_types::pem::Error),
    NoRootsParsed,
    Protocol(rustls::Error),
    Verifier(rustls::client::VerifierBuilderError),
    BadServerName,
}

impl From<rustls::pki_types::pem::Error> for WebPkiError {
    fn from(value: rustls::pki_types::pem::Error) -> Self {
        Self::RootPem(value)
    }
}

impl From<rustls::Error> for WebPkiError {
    fn from(value: rustls::Error) -> Self {
        Self::Protocol(value)
    }
}

impl From<rustls::client::VerifierBuilderError> for WebPkiError {
    fn from(value: rustls::client::VerifierBuilderError) -> Self {
        Self::Verifier(value)
    }
}

/// Where a `TrustedTime` value came from; recorded so a caller cannot claim
/// certificate validity from an unlabeled/monotonic sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeSource {
    /// No trusted wall-clock sample: Web PKI verification must fail closed.
    Unavailable,
    /// Explicit seconds since the Unix epoch read from the platform wall
    /// clock (on x86: `clock_gettime(CLOCK_REALTIME)` / MC146818 RTC).
    WallClock,
    /// A caller-provided epoch value from another explicitly named source.
    CallerSupplied,
}

/// A bounded wall-clock snapshot for rustls certificate validity checks.
#[derive(Clone, Copy, Debug)]
pub struct TrustedTime {
    source: TimeSource,
    value: Option<UnixTime>,
}

impl TrustedTime {
    /// Fail closed: no certificate chain can be accepted without a time.
    pub const fn unavailable() -> Self {
        Self {
            source: TimeSource::Unavailable,
            value: None,
        }
    }

    /// Use an explicit Unix-epoch value read from the platform wall clock.
    /// Callers must record the read and its source; the monotonic clock is
    /// not an acceptable substitute for this argument.
    pub fn wall_clock(unix_seconds: u64) -> Self {
        Self {
            source: TimeSource::WallClock,
            value: Some(UnixTime::since_unix_epoch(Duration::from_secs(
                unix_seconds,
            ))),
        }
    }

    pub fn caller_supplied(unix_seconds: u64) -> Self {
        Self {
            source: TimeSource::CallerSupplied,
            value: Some(UnixTime::since_unix_epoch(Duration::from_secs(
                unix_seconds,
            ))),
        }
    }

    pub const fn source(&self) -> TimeSource {
        self.source
    }

    pub fn is_available(&self) -> bool {
        self.value.is_some()
    }
}

impl TimeProvider for TrustedTime {
    fn current_time(&self) -> Option<UnixTime> {
        self.value
    }
}

fn is_pinned(digest_bytes: &[u8]) -> bool {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if digest_bytes.len() != 32 || ROOTS_SHA256.as_bytes().len() != 64 {
        return false;
    }
    let mut equal = true;
    for (i, byte) in digest_bytes.iter().enumerate() {
        equal &= ROOTS_SHA256.as_bytes()[2 * i] == HEX[(byte >> 4) as usize];
        equal &= ROOTS_SHA256.as_bytes()[2 * i + 1] == HEX[(byte & 0x0f) as usize];
    }
    equal
}

/// Verify the pinned bundle bytes against the hard-coded SHA-256.
pub fn roots_digest_is_pinned() -> bool {
    is_pinned(digest::digest(&digest::SHA256, ROOTS_PEM).as_ref())
}

/// Build the default `ring` crypto provider. Its CSPRNG comes from the
/// platform `getrandom` implementation (no entropy is generated here).
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Parse the pinned CA bundle into a root store after checking its digest.
pub fn pinned_root_store() -> Result<RootCertStore, WebPkiError> {
    if !roots_digest_is_pinned() {
        return Err(WebPkiError::RootDigestMismatch);
    }
    let certs = CertificateDer::pem_slice_iter(ROOTS_PEM).collect::<Result<Vec<_>, _>>()?;
    let mut roots = RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(WebPkiError::NoRootsParsed);
    }
    Ok(roots)
}

/// Build a rustls Web PKI verifier over an already selected root store.
pub fn server_verifier(roots: RootCertStore) -> Result<Arc<WebPkiServerVerifier>, WebPkiError> {
    Ok(WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider()).build()?)
}

/// Build a TLS 1.3-only client configuration using `roots`, `time` and the
/// ring provider. Resumption and 0-RTT are disabled; SNI is derived from the
/// `ServerName` passed to `ClientConnection::new`. The caller still supplies
/// the ServerName (hostname verification is done by rustls-webpki) and may
/// set `alpn_protocols` on the returned config.
pub fn client_config(roots: RootCertStore, time: TrustedTime) -> Result<ClientConfig, WebPkiError> {
    let mut config = ClientConfig::builder_with_details(provider(), Arc::new(time))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

/// Parse a hostname into the rustls `ServerName` used for SNI and SAN
/// verification. Rustls-webpki enforces the DNS-name match itself.
pub fn server_name(host: &str) -> Result<ServerName<'static>, WebPkiError> {
    ServerName::try_from(alloc::string::String::from(host)).map_err(|_| WebPkiError::BadServerName)
}
