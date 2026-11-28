//! F12 §3.2, §7.5.3.1 lock-set preflight; no lock acquisition here.
use crate::control_plane::{
    Error,
    policy_lock_v0199::{ACQUISITION_BUDGET_NS, MAX_LOCKS_PER_IRQ_OFF, WORK_BUDGET_NS},
};

/// Index/registry references must be acquired separately, then revalidated.
/// Shard orders by resource class then stable ID. Each Key must name one real lock.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Class {
    Family,
    Root,
    Shard(u16),
    Policy,
    Task,
    RunQueue,
    AddressSpace,
    PageMeta,
    EndpointDeviceQueue,
}
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Key {
    pub class: Class,
    pub id: u64,
}
const EMPTY: Key = Key {
    class: Class::Root,
    id: 0,
};
const MAX_INPUT_KEYS: usize = 16 * MAX_LOCKS_PER_IRQ_OFF;

pub struct LockSet {
    keys: [Key; MAX_LOCKS_PER_IRQ_OFF],
    len: usize,
}
impl LockSet {
    /// Estimates must come from a frozen call-graph and worst-path table.
    /// No caller-provided estimate authorizes production execution by itself.
    pub fn preflight(input: &[Key], overhead_ns: u64, work_ns: u64) -> Result<Self, Error> {
        if input.is_empty() || input.len() > MAX_INPUT_KEYS {
            return Err(Error::Invalid);
        }
        if overhead_ns > ACQUISITION_BUDGET_NS || work_ns > WORK_BUDGET_NS {
            return Err(Error::Exhausted);
        }
        let mut out = Self {
            keys: [EMPTY; MAX_LOCKS_PER_IRQ_OFF],
            len: 0,
        };
        for &key in input {
            if matches!(key.class, Class::Root | Class::Policy) && key.id != 0 {
                return Err(Error::Invalid);
            }
            match out.keys().binary_search(&key) {
                Ok(_) => (),
                Err(at) => {
                    if out.len == MAX_LOCKS_PER_IRQ_OFF {
                        return Err(Error::Exhausted);
                    }
                    out.keys.copy_within(at..out.len, at + 1);
                    out.keys[at] = key;
                    out.len += 1;
                }
            }
        }
        Ok(out)
    }
    pub fn keys(&self) -> &[Key] {
        &self.keys[..self.len]
    }
}
