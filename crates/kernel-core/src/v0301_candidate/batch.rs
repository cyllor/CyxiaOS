//! F05 §9.3.1 / §9.4.1: conservative same-phase redo batch selection.
//! Pure, bounded planning outside locks. The file authority must independently
//! validate all ready entries, actual after-image closure, parent phases,
//! frozen receipt keys, permissions, and actual credits. No I/O or durable
//! success occurs here; the existing two-FLUSH commit protocol is unchanged.
use crate::control_plane::Error;

pub const MAX_REQUESTS: usize = 4;
pub const MAX_HOMES: usize = 128;
pub const MAX_LOG_BLOCKS: u32 = 258;
const MAX_READY: usize = 64;
const FIRST_HOME: u32 = 4098;
const DISK_BLOCKS: u32 = 131072;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    Alloc,
    Bound,
    Terminal,
    Ack,
    Retire,
}

#[derive(Clone, Copy)]
pub struct Ready<'a> {
    pub sequence: u64,
    pub stage: Stage,
    pub view: u64,
    pub protection: u64,
    /// True for synchronous isolated, urgent, recovery, or mandatory separate
    /// boundaries (including FSYNC segments). Recovery uses its own reserved
    /// scheduler; this planner handles only ordinary new transactions.
    pub isolation: bool,
    /// Complete unique home block closure, including metadata and receipts.
    pub homes: &'a [u32],
}

pub struct Plan {
    count: usize,
    homes: [u32; MAX_HOMES],
    len: usize,
}

impl Plan {
    pub fn count(&self) -> usize {
        self.count
    }
    pub fn homes(&self) -> &[u32] {
        &self.homes[..self.len]
    }
    pub fn log_blocks(&self) -> u32 {
        2 * self.len as u32 + 2
    }
}

/// Ready set is already in trusted admission order. Stop at the first
/// incompatible entry: never skip it to fill the batch. Conservatively refuse
/// shared homes rather than inventing a merge of metadata or receipt records.
/// Caller can submit a legal disjoint prefix, then reconsider the rest.
pub fn select(ready: &[Ready<'_>], remaining: u32) -> Result<Plan, Error> {
    if ready.is_empty() || ready.len() > MAX_READY || remaining > 4096 {
        return Err(Error::Invalid);
    }
    if remaining < MAX_LOG_BLOCKS {
        return Err(Error::NotReady);
    }
    let mut previous = 0;
    for r in ready {
        if r.sequence <= previous || r.view == 0 || r.protection == 0 {
            return Err(Error::Invalid);
        }
        previous = r.sequence;
    }
    let first = ready[0];
    let mut plan = Plan {
        count: 0,
        homes: [0; MAX_HOMES],
        len: 0,
    };
    for r in ready.iter().take(MAX_REQUESTS) {
        if plan.count != 0
            && (first.isolation
                || r.isolation
                || r.stage != first.stage
                || r.view != first.view
                || r.protection != first.protection)
        {
            break;
        }
        if r.homes.is_empty() || r.homes.len() > MAX_HOMES {
            return Err(Error::Invalid);
        }
        for (i, &home) in r.homes.iter().enumerate() {
            if !(FIRST_HOME..DISK_BLOCKS).contains(&home) || r.homes[..i].contains(&home) {
                return Err(Error::Invalid);
            }
        }
        let len = plan.len + r.homes.len();
        if len > MAX_HOMES
            || (2 * len as u32 + 2) > remaining
            || r.homes.iter().any(|home| plan.homes().contains(home))
        {
            break;
        }
        plan.homes[plan.len..len].copy_from_slice(r.homes);
        plan.len = len;
        plan.count += 1;
    }
    if plan.count == 0 {
        return Err(Error::Exhausted);
    }
    Ok(plan)
}
