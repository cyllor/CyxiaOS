#![no_std]
#![no_main]
//! Sealed fixture verifying real TLS 1.3 pairs without NIC or host input.

extern crate alloc;
mod arena;
mod broker;
#[path = "../../shared/calls.rs"]
mod calls;
mod guest_start;
#[allow(dead_code)]
mod runtime;

use alloc::sync::Arc;
use cyxia_contracts::tls_signer::CAPACITY_TEST_JOBS;
use cyxia_local_echo::abi;
use cyxia_net_transport::{
    admission::Admission,
    tls::{Buffers, LocalEchoVerifier, Pairing, Session, node_id},
};
use runtime::{Clock, VerifierKey};
use rustls::{
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    server::ParsedCertificate,
};

fn transfer(source: &mut Session<'_>, target: &mut Session<'_>) -> Option<()> {
    let consumed = target.receive_tls(source.pending_tls()).ok()?;
    source.consume_tls(consumed).ok()
}

fn exercise() -> Option<()> {
    let server_certificate =
        CertificateDer::from(&include_bytes!(concat!(env!("OUT_DIR"), "/cert.der"))[..]);
    let client_certificate = CertificateDer::from(
        &include_bytes!("../../../crates/net-transport/tests/fixtures/a-test-cert.der")[..],
    );
    let client_key = PrivatePkcs8KeyDer::from(
        &include_bytes!("../../../crates/net-transport/tests/fixtures/a-test-key.der")[..],
    );
    let local = node_id(&server_certificate).ok()?;
    let peer = node_id(&client_certificate).ok()?;
    if broker::boot_identity()? != (local, peer) {
        return None;
    }
    let signing_key = ParsedCertificate::try_from(&server_certificate)
        .ok()?
        .subject_public_key_info();
    let server = LocalEchoVerifier::new(
        server_certificate,
        Arc::new(VerifierKey(signing_key)),
        peer,
        Arc::new(Clock),
    )
    .ok()?;
    let client = Pairing::new_local_echo(
        client_certificate,
        client_key.into(),
        local,
        Arc::new(Clock),
    )
    .ok()?;
    let mut server_buffers = Buffers::new();
    let mut client_buffers = Buffers::new();

    for connection in 1..=CAPACITY_TEST_JOBS as u64 {
        let now = broker::now().ok()?;
        let (connected, generation, source, _, _) = broker::poll().ok()?;
        if !connected || generation != connection {
            return None;
        }
        // Each fixture job owns one in-memory transport. Its drop settles
        // those buffers without relying on fabricated NIC or TCP custody.
        let mut gate = Admission::new();
        let ticket = gate
            .begin_ns(source, now.checked_mul(1_000_000)?, 16)
            .ok()?;
        broker::admission_granted(ticket, generation, source).ok()?;
        {
            let mut client = client.client(&mut client_buffers, now).ok()?;
            let mut server = server.server(&mut server_buffers, now).ok()?;
            for _ in 0..32 {
                let now = broker::now().ok()?;
                client.pump(now).ok()?;
                transfer(&mut client, &mut server)?;
                server.pump(now).ok()?;
                transfer(&mut server, &mut client)?;
                if client.local_echo_proof().is_some() && server.local_echo_proof().is_some() {
                    break;
                }
            }
            // The local client has verified the actual server CertificateVerify.
            // The server has independently verified the test client's identity.
            client.local_echo_proof()?;
            let verified = gate.authenticate(ticket, &server).ok()?;
            broker::tls_authenticated(&verified, generation, source).ok()?;
        }
        broker::yield_cpu();
    }
    Some(())
}

fn run() -> ! {
    let _ = exercise();
    broker::park()
}
