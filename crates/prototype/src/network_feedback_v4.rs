//! Version 4 network policy and receipt records shared by local replay
//! and the historical broker. These records carry no admission authority.

pub const TX_SERVICE_ID: u64 = 10;
pub const UNAUTH_SERVICE_ID: u64 = 12;
pub const OFFER_SERVICE_ID: u64 = 16;
pub const DOMAIN_PENDING: u64 = 0;
pub const DOMAIN_APPLIED: u64 = 1;
pub const DOMAIN_REJECTED: u64 = 2;
pub const DOMAIN_UNKNOWN: u64 = 3;
pub const DOMAIN_EXPIRED: u64 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyWire {
    pub version: u64,
    pub snapshot_ns: u64,
    pub installed_until_ns: u64,
    pub value: u64,
    pub plan_seq: u64,
    pub controller_epoch: u64,
    pub action_index: u64,
}
/// Protected replay operation, deliberately outside the model Action ABI.
/// The replay owner keeps this identity until the real quote owner replies.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuoteStopWire {
    pub boot_epoch: u64,
    pub replay_id: u64,
    pub owner_id: u64,
    pub owner_generation: u64,
    pub sequence: u64,
    pub issued_ns: u64,
}
impl QuoteStopWire {
    pub const EMPTY: Self = Self {
        boot_epoch: 0,
        replay_id: 0,
        owner_id: 0,
        owner_generation: 0,
        sequence: 0,
        issued_ns: 0,
    };
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuoteStopReceiptWire {
    pub command: QuoteStopWire,
    pub offer_version: u64,
    pub started_ns: u64,
    pub finished_ns: u64,
    pub outcome: u64,
}
impl QuoteStopReceiptWire {
    pub const EMPTY: Self = Self {
        command: QuoteStopWire::EMPTY,
        offer_version: 0,
        started_ns: 0,
        finished_ns: 0,
        outcome: DOMAIN_PENDING,
    };
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DomainInput {
    pub tx: PolicyWire,
    pub unauth: PolicyWire,
    pub offer: PolicyWire,
    pub placement: PolicyWire,
    pub placement_request_id: u64,
    pub placement_request_generation: u64,
    pub peer_ipv4: u64,
    pub available_cpu_milli: u64,
    pub memory_pages: u64,
    pub core_generation: u64,
    pub ledger_generation: u64,
    pub network_valid: u64,
    pub network_sample_ms: u64,
    pub network_rtt_us: u64,
    pub network_retrans_milli: u64,
    pub network_queued_bytes: u64,
    pub network_queue_depth: u64,
    pub network_active: u64,
    pub quote_stop: QuoteStopWire,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyReceiptWire {
    pub version: u64,
    pub actual: u64,
    pub outcome: u64,
    pub plan_seq: u64,
    pub controller_epoch: u64,
    pub action_index: u64,
    pub request_id: u64,
    pub request_generation: u64,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PendingPlacementWire {
    pub request_id: u64,
    pub request_generation: u64,
    pub queued_us: u64,
    pub cpu_milli: u64,
    pub memory_pages: u64,
    pub peer_ready: u64,
}
impl PendingPlacementWire {
    pub const EMPTY: Self = Self {
        request_id: 0,
        request_generation: 0,
        queued_us: 0,
        cpu_milli: 0,
        memory_pages: 0,
        peer_ready: 0,
    };
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DomainFeedback {
    pub tx: PolicyReceiptWire,
    pub unauth: PolicyReceiptWire,
    pub offer: PolicyReceiptWire,
    pub placement: PolicyReceiptWire,
    pub tx_ordinary: u64,
    pub tx_reserved: u64,
    pub auth_attempts: u64,
    pub auth_rejected: u64,
    pub auth_failures: u64,
    pub auth_slots: u64,
    pub recovery_slots: u64,
    pub pending_placements: u64,
    pub waiting_request_id: u64,
    pub waiting_request_generation: u64,
    pub peer_cpu_milli: u64,
    pub peer_memory_pages: u64,
    pub placement_fallbacks: u64,
    pub measurement_ms: u64,
    pub measurement_valid: u64,
    pub network: [u64; 4],
    pub security: [u64; 4],
    pub cluster: [u64; 4],
    pub tx_last_ordinary: u64,
    pub tx_last_reserved: u64,
    pub waiting: [PendingPlacementWire; 32],
    pub quote_stop: QuoteStopReceiptWire,
    pub quotes_stopped: u64,
}

const _: () = {
    assert!(core::mem::size_of::<DomainInput>() == 384);
    assert!(core::mem::size_of::<DomainFeedback>() == 2112);
    assert!(core::mem::offset_of!(DomainFeedback, waiting) == 488);
    assert!(core::mem::offset_of!(DomainFeedback, quote_stop) == 2024);
};
