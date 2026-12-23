//! Boot placement of service roles on the signed worker profile.
//!
//! The resident loop and a remote worker cannot both own the same stack.
//! These roles require a worker until their continuation protocol supports
//! the resident loop. No slot grants a task, network or FILE capability.
#![forbid(unsafe_code)]

/// The task grant authenticates a little-endian root slot. A parallel group
/// needs its adjacent child worker as well. A FILE owner has its own grant
/// and cannot share either worker with the group.
#[cfg(any(cyxia_business_task_services, test))]
pub(super) const fn task_slot(
    grant: &[u8; 32],
    records: u64,
    parallel: bool,
    file_owner: Option<usize>,
) -> Option<usize> {
    let slot = u16::from_le_bytes([grant[24], grant[25]]) as usize;
    let last = slot + parallel as usize;
    if slot == 0 || last >= u64::BITS as usize {
        return None;
    }
    let required = (1u64 << slot) | (1u64 << last);
    if records & required != required {
        return None;
    }
    if let Some(file) = file_owner {
        if file == slot || file == last {
            return None;
        }
    }
    Some(slot)
}

/// Deterministic first-fit among registered workers that have no independent
/// service reservation. This decision is immutable after the engine handoff.
#[cfg(any(cyxia_resident_net, test))]
pub(super) const fn network_slot(eligible: u64, registered: u64, reserved: u64) -> Option<usize> {
    let candidates = eligible & registered & !reserved & !1;
    if candidates == 0 {
        None
    } else {
        Some(candidates.trailing_zeros() as usize)
    }
}
