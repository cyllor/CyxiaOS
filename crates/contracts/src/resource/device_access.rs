//! In-process F03/F08 handoff. These values do not grant authority, encode
//! wire messages or certify device stop. The submitting owner checks its
//! own queue, authorization and credit state before consuming a reservation.

/// The protected view and admission key selected before submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessIntent {
    pub request: u64,
    pub owner: u64,
    pub device: u64,
    pub key: u64,
    pub version: u64,
    pub generation: u64,
    pub lease_generation: u64,
    pub map_generation: u64,
    pub layout: u64,
    pub offset: u64,
    pub bytes: u64,
    pub device_writes: bool,
}

/// A submission and the exact view it consumed. Queue and device generations
/// are independent of the map generation and must survive a late stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundAccess {
    pub intent: AccessIntent,
    pub submit_id: u64,
    pub request_digest: u64,
    pub device_generation: u64,
    pub capability_version: u64,
    pub queue_id: u64,
    pub queue_generation: u64,
}

/// Implemented by the trusted owner of a live view. A successful bind keeps
/// it in custody until the owner reconciles stop and visibility evidence.
/// A refused bind changes no state. Replays only compare the existing bind.
pub trait AccessReservation {
    fn intent(&self) -> AccessIntent;
    fn binding(&self) -> Option<BoundAccess>;
    fn try_bind(&mut self, access: BoundAccess) -> bool;
}

/// Logical result from the retained submission. Even a successful result
/// carries no evidence of physical stop, visibility or output validity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessOutcome {
    Success,
    Failed,
    Unknown,
}

/// Optional return path for an owner holding a specific stop receipt.
/// The completion owner compares both keys with its retained record before
/// dispatch. The buffer owner still checks stop, revoke and visibility.
pub trait AccessSettlement {
    type Output;

    fn binding(&self) -> BoundAccess;
    fn completion_sequence(&self) -> u64;
    fn settle(self, outcome: AccessOutcome) -> Self::Output;
}
