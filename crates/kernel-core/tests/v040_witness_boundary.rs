//! R-16 host-contract boundary guard.
//!
//! This is a source-structure guard, not native evidence and not an acceptance
//! gate. It pins one decision: the legacy kernel-core witnesses stay
//! constructible only in unit tests, while the production rustls/admission
//! and driver-virtio completion/reset paths retain their own evidence.
//! Design remains Proposed and the native gates remain NOT_RUN.
//!
//! If production starts consuming these host witnesses, or a production
//! evidence path disappears, this guard must be revisited with an explicit
//! adapter review. It must not be satisfied by re-labelling a host model as
//! production proof.

const NETWORK: &str = include_str!("../src/security/network.rs");
const DEVICE: &str = include_str!("../src/security/device.rs");
const TLS: &str = include_str!("../../net-transport/src/tls.rs");
const ADMISSION: &str = include_str!("../../net-transport/src/admission.rs");
const QUEUE: &str = include_str!("../../driver-virtio/src/queue.rs");
const RESET: &str = include_str!("../../driver-virtio/src/reset.rs");
const BLOCK_BATCHED: &str = include_str!("../../driver-virtio/src/block/batched.rs");

#[test]
fn host_witness_constructors_are_cfg_test_only() {
    for (name, source, marker) in [
        (
            "VerifiedTls::from_native_tls",
            NETWORK,
            "#[cfg(test)]\n    pub(crate) const fn from_native_tls(",
        ),
        (
            "RateLimiter::new",
            NETWORK,
            "#[cfg(test)]\n    pub const fn new() -> Self {\n        Self {\n            sources: [None; MAX_SOURCES],",
        ),
        (
            "RateLimiter::default",
            NETWORK,
            "#[cfg(test)]\nimpl Default for RateLimiter {",
        ),
        (
            "CompletionProof::from_driver",
            DEVICE,
            "#[cfg(test)]\n    pub(crate) const fn from_driver(token: Token) -> Self {",
        ),
        (
            "ReliableReset::from_driver",
            DEVICE,
            "#[cfg(test)]\n    pub(crate) const fn from_driver(\n        device_generation: u64,",
        ),
        (
            "FlushProof::from_driver",
            DEVICE,
            "#[cfg(test)]\n    pub(crate) const fn from_driver(through_batch: u64) -> Self {",
        ),
        (
            "device::Queue::new",
            DEVICE,
            "#[cfg(test)]\n    pub const fn new(device_generation: u64, queue_generation: u64) -> Self {",
        ),
    ] {
        assert!(
            source.contains(marker),
            "{name} must remain #[cfg(test)]-only; production cannot construct the host witness"
        );
    }
}

#[test]
fn flush_proof_witness_is_confined_to_the_unit_test_module() {
    let test_module = DEVICE
        .find("#[cfg(test)]\nmod tests {")
        .expect("device.rs unit-test module must remain present");
    let mut calls = 0usize;
    for (offset, _) in DEVICE.match_indices("FlushProof::from_driver") {
        assert!(
            offset > test_module,
            "FlushProof::from_driver must not be referenced from production scope"
        );
        calls += 1;
    }
    assert!(
        calls > 0,
        "FlushProof tests must still construct the test-only witness"
    );
    assert!(
        DEVICE.contains("Host-contract FLUSH completion witness"),
        "FlushProof must retain its host-test-only rustdoc boundary"
    );
}

#[test]
fn production_evidence_paths_keep_their_own_types_not_host_witnesses() {
    for (name, source) in [
        ("net-transport TLS", TLS),
        ("net-transport admission", ADMISSION),
        ("driver-virtio queue", QUEUE),
        ("driver-virtio reset", RESET),
        ("driver-virtio block reset producer", BLOCK_BATCHED),
    ] {
        for forbidden in [
            "VerifiedTls",
            "RateLimiter",
            "ReliableReset",
            "CompletionProof",
            "FlushProof",
            "from_native_tls",
            "cyxia_kernel_core::security",
        ] {
            assert!(
                !source.contains(forbidden),
                "{name} must not consume host witness {forbidden}; use the production fact path"
            );
        }
    }

    // True rustls negotiation facts and the sole production admission ledger.
    for required in [
        "pub fn authenticated_peer",
        "pub fn local_echo_proof",
        "with_protocol_versions(&[&rustls::version::TLS13])",
        "provider.cipher_suites = vec![LOCAL_ECHO_CIPHER]",
        "client.resumption = Resumption::disabled()",
        "client.enable_early_data = false",
        "server.max_early_data_size = 0",
        "server.send_tls13_tickets = 0",
    ] {
        assert!(
            TLS.contains(required),
            "production TLS fact missing: {required}"
        );
    }
    for required in [
        "pub struct Admission",
        "pub fn authenticate",
        "tls.local_echo_proof()",
    ] {
        assert!(
            ADMISSION.contains(required),
            "production admission fact missing: {required}"
        );
    }

    // The driver owns its own used-ring completion token and reset proof.
    for required in ["pub struct Completion", "pub fn release"] {
        assert!(
            QUEUE.contains(required),
            "driver completion fact missing: {required}"
        );
    }
    assert!(
        RESET.contains("pub struct ResetProof"),
        "driver ResetProof missing"
    );
    assert!(
        BLOCK_BATCHED.contains("pub fn reset_proof"),
        "driver reset proof producer missing"
    );

    // A matching wire value or host bookkeeper is not a substitute for the
    // real Session proof: production admission must require local_echo_proof.
    assert!(
        ADMISSION.contains("let Some(proof) = tls.local_echo_proof() else")
            && !ADMISSION.contains("authenticated_peer()"),
        "production admission must bind the full authenticated Echo session proof"
    );
}
