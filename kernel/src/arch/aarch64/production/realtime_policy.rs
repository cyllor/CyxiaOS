//! One selection point for boot-owned scheduling requests. Legacy soft
//! manifests cannot encode strict authority. A direct SERIAL_V1 reservation
//! arrives separately from the protected platform owner and its issuer.
//! Failure of either path is terminal for that request, including on a board
//! which never supplies a strict reservation.
#![forbid(unsafe_code)]

use super::strict_realtime::{self, Domain, StrictBoot};
use cyxia_contracts::realtime::PeriodicContract;
use cyxia_kernel_core::{
    security::realtime::VerifiedRealtime, v0302::scheduling::realtime::strict::Fault,
};

pub(crate) struct Root<'a> {
    pub roster: &'a VerifiedRealtime,
    pub config: [u8; 32],
    pub image: [u8; 32],
    pub selector: u16,
    pub linux: bool,
    pub minimum_turn_ns: u64,
}

/// These alternatives represent distinct sources of authority, not fallback
/// priorities. Missing direct supply is still a strict request, never General.
pub(crate) enum Request<'a, const N: usize, const C: usize> {
    Catalog(Root<'a>),
    Serial(Option<StrictBoot<'a, N, C>>),
}

pub(crate) enum Admitted<const N: usize, const S: usize> {
    General,
    Soft(PeriodicContract),
    Serial(Domain<N, S>),
}

pub(crate) fn select<const N: usize, const S: usize, const C: usize>(
    request: Request<'_, N, C>,
) -> Result<Admitted<N, S>, Fault> {
    let root = match request {
        Request::Serial(boot) => return strict_realtime::install(boot).map(Admitted::Serial),
        Request::Catalog(root) => root,
    };
    if root.config != root.roster.config_digest() {
        return Err(Fault::Changed);
    }
    // V1 can name only 1..=3. V2 explicitly lists slot zero if periodic.
    if root.selector == 0 && !root.roster.contains_selector(0) {
        return Ok(Admitted::General);
    }
    let Some(contract) = root
        .roster
        .contract_for(root.selector, root.image, 0)
        .map_err(|_| Fault::Unqualified)?
    else {
        return Ok(Admitted::General);
    };
    // Linux wait/exit lacks a periodic completion contract. The native
    // signed root must allow a full delivery and settlement interval.
    if root.linux
        || root.minimum_turn_ns == 0
        || contract.budget_ns < root.minimum_turn_ns
        || contract.deadline_ns < root.minimum_turn_ns
    {
        return Err(Fault::Unsupported);
    }
    Ok(Admitted::Soft(contract))
}
