//! Resolve the sorted group lock set under CPU0 custody before masking IRQ.
//! Registrations are append-only. Each index permanently names its lock,
//! including the Policy gate shared with the ordinary control path.
#![cfg(all(feature = "v0301-sharded-tickets", cyxia_startup_catalog))]

use super::policy_lock;
use core::{mem::size_of, ptr::addr_of_mut, sync::atomic::AtomicBool};
use cyxia_arch_aarch64::cpu;
use cyxia_kernel_core::{
    control_plane::{Error, plan_wire_v2::MAX_ACTIONS, policy_lock_v0199::MAX_LOCKS_PER_IRQ_OFF},
    v0301_candidate::locks::{Class, Key, LockSet},
};

const STRUCTURAL: usize = 5;
const CAPACITY: usize = STRUCTURAL + 2 * MAX_ACTIONS;
const _: () = assert!(CAPACITY >= MAX_LOCKS_PER_IRQ_OFF);

struct Registry {
    keys: [Option<Key>; CAPACITY],
    len: usize,
}

impl Registry {
    const fn new() -> Self {
        let mut keys = [None; CAPACITY];
        keys[0] = Some(Key {
            class: Class::Root,
            id: 0,
        });
        keys[1] = Some(Key {
            class: Class::Policy,
            id: 0,
        });
        keys[2] = Some(Key {
            class: Class::Shard(1),
            id: 0,
        });
        keys[3] = Some(Key {
            class: Class::Shard(2),
            id: 0,
        });
        keys[4] = Some(Key {
            class: Class::Shard(3),
            id: 0,
        });
        Self {
            keys,
            len: STRUCTURAL,
        }
    }

    fn index(&self, key: Key) -> Option<usize> {
        self.keys[..self.len]
            .iter()
            .position(|entry| *entry == Some(key))
    }
}

static mut REGISTRY: Registry = Registry::new();
static GATES: [AtomicBool; CAPACITY] = [const { AtomicBool::new(false) }; CAPACITY];
pub(super) const CHAIN_PROTECTED_BYTES: usize =
    size_of::<Registry>() + size_of::<[AtomicBool; CAPACITY]>();

pub(super) struct BoundChain {
    gates: [&'static AtomicBool; MAX_LOCKS_PER_IRQ_OFF],
    len: usize,
}

impl BoundChain {
    pub(super) fn gates(&self) -> &[&'static AtomicBool] {
        &self.gates[..self.len]
    }
}

fn valid(key: Key) -> bool {
    match key.class {
        Class::Root | Class::Policy => key.id == 0,
        Class::Shard(id) => (1..=3).contains(&id) && key.id == 0,
        Class::Family => key.id != 0,
        Class::Task
        | Class::RunQueue
        | Class::AddressSpace
        | Class::PageMeta
        | Class::EndpointDeviceQueue => true,
    }
}

/// Called only after the native owner's signed scope and frozen facts have
/// been verified. Registry capacity is checked before adding any new key.
pub(super) fn resolve(locks: &LockSet) -> Result<BoundChain, Error> {
    assert_eq!(cpu::slot(), 0);
    let keys = locks.keys();
    if keys.is_empty() || keys.len() > MAX_LOCKS_PER_IRQ_OFF || keys.iter().any(|key| !valid(*key))
    {
        return Err(Error::Invalid);
    }
    // SAFETY: only the serialized CPU0 foreground registers keys. The returned
    // references point into separate static atomic storage, outside REGISTRY.
    let registry = unsafe { &mut *addr_of_mut!(REGISTRY) };
    let missing = keys
        .iter()
        .filter(|key| registry.index(**key).is_none())
        .count();
    if missing > CAPACITY - registry.len {
        return Err(Error::Exhausted);
    }
    let mut chain = BoundChain {
        gates: [&GATES[0]; MAX_LOCKS_PER_IRQ_OFF],
        len: keys.len(),
    };
    for (dest, &key) in chain.gates.iter_mut().zip(keys) {
        let index = registry.index(key).unwrap_or_else(|| {
            let index = registry.len;
            registry.keys[index] = Some(key);
            registry.len += 1;
            index
        });
        *dest = if key.class == Class::Policy {
            policy_lock::chain_gate()
        } else {
            &GATES[index]
        };
    }
    Ok(chain)
}
