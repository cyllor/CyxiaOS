//! F12 §7.5.3.1 candidate: derive one action's real lock keys from its
//! registered resource references (domain, target, owning shard, root-change
//! flag, capability family). Production wiring uses this to build the
//! `keys` input of [`super::publish::Action`]; the orchestrator's
//! `group_lock_set` then deduplicates, stably orders and preflights the union.
//!
//! Pure bounded derivation: no allocation, no I/O, no lock acquisition, no
//! live authorization/generation checks (those belong to the in-lock
//! revalidation under the real ordered chain). `#![forbid(unsafe_code)]` is
//! inherited from the parent module.
//!
//! Derivation rules (§3.2 lock order, §7.1 unique field owner, §7.3):
//! - capability family gate → `Family(family_id)` (id 0 is not a real family);
//! - root change → `Root(0)`; the root gate is taken only when root ledger
//!   facts change (§7.3 "仅需根变更时取根门");
//! - owning shard 1..=3 (CPU1–3) → `Shard(shard)` ledger gate, id 0;
//!   shard 0 = root ownership, no shard gate;
//! - every published action participates in the atomic policy-root swap →
//!   `Policy(0)` (§7.3 账本锁→policy_lock);
//! - object/queue gate → the owner domain's object class with id = target.
//!
//! Object-class mapping (candidate engineering choice; G1 must freeze the
//! reachable lock sets of all required combinations):
//! - D01 task-group weight / D02 spawn tokens → `Task`;
//! - D03 cache total (physical pages, FrameMeta unique authority) → `PageMeta`;
//! - D05 queue IPC quota / D07 soft coalesce / D08 service batch / D09 I/O
//!   share / D10 tx batch / D11 doorbell batch / D15 console pump →
//!   `EndpointDeviceQueue`;
//! - D04 file readahead/writeback, D06 IRQ routing, D12 unauth rate,
//!   D13 background budget, D14 recovery recipe: their unique owner gate is
//!   outside this candidate lock vocabulary, so only the structural gates
//!   above are derived. No lock is invented for them (§7.1 每参数仅一个写者);
//!   the production wiring must still route their writes through the owner's
//!   real authority, and D14 remains a single-action plan (§7.3).
//!
//! Keys are pushed in §3.2 order and each class appears at most once, so a
//! `KeyList` is sorted by `Key`'s `Ord` (class first, then id) by construction.
//! Deduplication across actions is deliberately left to `group_lock_set`.

use super::locks::{Class, Key};
use crate::control_plane::{Error, plan_wire_v2::PolicyActionV2};

/// Structural gates (family/root/shard/policy) plus at most one object gate:
/// one action derives at most 5 distinct keys. Capacity 8 keeps a full
/// 16-action group within `publish`'s MAX_ACTIONS * MAX_LOCKS_PER_IRQ_OFF
/// input-key bound even before deduplication.
pub const MAX_KEYS_PER_ACTION: usize = 8;

const EMPTY: Key = Key {
    class: Class::Root,
    id: 0,
};

/// Bounded per-action lock-key list; same fixed-array + len style as
/// [`super::locks::LockSet`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyList {
    keys: [Key; MAX_KEYS_PER_ACTION],
    len: usize,
}

impl KeyList {
    pub fn keys(&self) -> &[Key] {
        &self.keys[..self.len]
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    fn push(&mut self, key: Key) -> Result<(), Error> {
        if self.len == MAX_KEYS_PER_ACTION {
            return Err(Error::Exhausted);
        }
        self.keys[self.len] = key;
        self.len += 1;
        Ok(())
    }
}

/// Derive the real lock keys of one action from its registered facts.
///
/// - `domain`: local D01..D15 (1..=15), the unique owner of the written field;
/// - `target`: registered stable object id, used verbatim as the object gate
///   id (0 is a legal registered id for some object kinds);
/// - `shard`: owning shard, 0 = root, 1..=3 = CPU1–3 (§7.5.6 four delegations);
/// - `root_change`: whether this action changes root ledger facts;
/// - `family_id`: capability family gate, must be non-zero.
///
/// Invalid registration facts are refused before acceptance; no key is
/// derived for an unregistered domain/shard/family.
pub fn derive_action_keys(
    domain: u16,
    target: u64,
    shard: u16,
    root_change: bool,
    family_id: u64,
) -> Result<KeyList, Error> {
    if !(1..=15).contains(&domain) || shard > 3 || family_id == 0 {
        return Err(Error::Invalid);
    }
    let mut out = KeyList {
        keys: [EMPTY; MAX_KEYS_PER_ACTION],
        len: 0,
    };
    // Push in §3.2 lock order; classes are distinct, so the list stays sorted.
    out.push(Key {
        class: Class::Family,
        id: family_id,
    })?;
    if root_change {
        out.push(Key {
            class: Class::Root,
            id: 0,
        })?;
    }
    if shard != 0 {
        out.push(Key {
            class: Class::Shard(shard),
            id: 0,
        })?;
    }
    out.push(Key {
        class: Class::Policy,
        id: 0,
    })?;
    if let Some(class) = object_class(domain) {
        out.push(Key { class, id: target })?;
    }
    Ok(out)
}

/// Convenience wiring for a decoded Plan v2 action: domain/target come from
/// the wire, while shard/root-change/family are registration facts supplied
/// by the owner (they are deliberately not wire fields).
pub fn derive_for_plan_action(
    action: &PolicyActionV2<'_>,
    shard: u16,
    root_change: bool,
    family_id: u64,
) -> Result<KeyList, Error> {
    derive_action_keys(
        action.domain_id,
        action.target_id,
        shard,
        root_change,
        family_id,
    )
}

/// Owner-domain → object gate class. `None` means the owner's gate is outside
/// the candidate lock vocabulary; only structural gates are derived and no
/// lock is invented (see module doc).
fn object_class(domain: u16) -> Option<Class> {
    match domain {
        1 | 2 => Some(Class::Task),
        3 => Some(Class::PageMeta),
        5 | 7 | 8 | 9 | 10 | 11 | 15 => Some(Class::EndpointDeviceQueue),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::policy_lock_v0199::{ACQUISITION_BUDGET_NS, WORK_BUDGET_NS};
    use crate::v0301_candidate::locks::LockSet;

    const FAMILY: Key = Key {
        class: Class::Family,
        id: 7,
    };
    const ROOT: Key = Key {
        class: Class::Root,
        id: 0,
    };
    const POLICY: Key = Key {
        class: Class::Policy,
        id: 0,
    };

    fn shard(n: u16) -> Key {
        Key {
            class: Class::Shard(n),
            id: 0,
        }
    }

    #[test]
    fn root_change_shard_action_derives_full_ordered_set() {
        let list = derive_action_keys(1, 17, 1, true, 7).unwrap();
        assert_eq!(
            list.keys(),
            [
                FAMILY,
                ROOT,
                shard(1),
                POLICY,
                Key {
                    class: Class::Task,
                    id: 17
                }
            ]
        );
        assert_eq!(list.len(), 5);
        assert!(list.keys().windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn shard_local_without_root_change_omits_root_gate() {
        let list = derive_action_keys(10, 5, 2, false, 3).unwrap();
        assert_eq!(
            list.keys(),
            [
                Key {
                    class: Class::Family,
                    id: 3
                },
                shard(2),
                POLICY,
                Key {
                    class: Class::EndpointDeviceQueue,
                    id: 5
                }
            ]
        );
        let list = derive_action_keys(15, 9, 3, false, 3).unwrap();
        assert!(list.keys().contains(&shard(3)));
    }

    #[test]
    fn root_owned_without_root_change_has_no_shard_gate() {
        let list = derive_action_keys(3, 9, 0, false, 1).unwrap();
        assert_eq!(
            list.keys(),
            [
                Key {
                    class: Class::Family,
                    id: 1
                },
                POLICY,
                Key {
                    class: Class::PageMeta,
                    id: 9
                }
            ]
        );
    }

    #[test]
    fn owner_domains_map_to_their_object_gate() {
        for (domain, class) in [
            (1u16, Class::Task),
            (2, Class::Task),
            (3, Class::PageMeta),
            (5, Class::EndpointDeviceQueue),
            (7, Class::EndpointDeviceQueue),
            (8, Class::EndpointDeviceQueue),
            (9, Class::EndpointDeviceQueue),
            (10, Class::EndpointDeviceQueue),
            (11, Class::EndpointDeviceQueue),
            (15, Class::EndpointDeviceQueue),
        ] {
            let list = derive_action_keys(domain, 42, 1, false, 7).unwrap();
            assert_eq!(
                list.keys().last(),
                Some(&Key {
                    class,
                    id: 42
                }),
                "domain {domain}"
            );
        }
    }

    #[test]
    fn domains_without_vocabulary_object_class_derive_structural_gates_only() {
        for domain in [4u16, 6, 12, 13, 14] {
            let list = derive_action_keys(domain, 42, 1, true, 7).unwrap();
            assert_eq!(list.keys(), [FAMILY, ROOT, shard(1), POLICY]);
        }
    }

    #[test]
    fn invalid_registration_facts_are_refused() {
        for domain in [0u16, 16, 100] {
            assert_eq!(
                derive_action_keys(domain, 1, 1, true, 7),
                Err(Error::Invalid)
            );
        }
        for shard in [4u16, u16::MAX] {
            assert_eq!(
                derive_action_keys(1, 1, shard, true, 7),
                Err(Error::Invalid)
            );
        }
        assert_eq!(
            derive_action_keys(1, 1, 1, true, 0),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn derived_keys_pass_real_preflight_and_shared_gates_deduplicate() {
        // One action: the derived list is a legal preflight input.
        let one = derive_action_keys(5, 3, 1, true, 7).unwrap();
        let set = LockSet::preflight(one.keys(), ACQUISITION_BUDGET_NS, WORK_BUDGET_NS).unwrap();
        assert_eq!(set.keys().len(), 5);

        // 16 actions sharing one shard/family/root and structural-only owner
        // domains: 4 distinct real locks after orchestrator deduplication.
        let mut lists = [KeyList {
            keys: [EMPTY; MAX_KEYS_PER_ACTION],
            len: 0,
        }; 16];
        let mut flat = [EMPTY; 16 * MAX_KEYS_PER_ACTION];
        let mut len = 0;
        for (i, slot) in lists.iter_mut().enumerate() {
            let domain = [4u16, 6, 12, 13][i % 4];
            let target = (i / 4 + 1) as u64;
            *slot = derive_action_keys(domain, target, 1, true, 7).unwrap();
            for &key in slot.keys() {
                flat[len] = key;
                len += 1;
            }
        }
        let set = LockSet::preflight(&flat[..len], ACQUISITION_BUDGET_NS, WORK_BUDGET_NS).unwrap();
        assert_eq!(set.keys(), [FAMILY, ROOT, shard(1), POLICY]);
    }

    #[test]
    fn sixteen_distinct_queue_gates_exceed_the_real_lock_capacity() {
        // 16 distinct endpoint targets derive 16 distinct queue gates: the
        // combination is unsupported and preflight refuses it (≤8 actual locks).
        let mut flat = [EMPTY; 16 * MAX_KEYS_PER_ACTION];
        let mut len = 0;
        for i in 0..16u64 {
            let list = derive_action_keys(10, i + 1, 1, true, 7).unwrap();
            for &key in list.keys() {
                flat[len] = key;
                len += 1;
            }
        }
        // LockSet derives no PartialEq/Debug; name the error by match.
        assert!(matches!(
            LockSet::preflight(&flat[..len], ACQUISITION_BUDGET_NS, WORK_BUDGET_NS),
            Err(Error::Exhausted)
        ));
    }

    #[test]
    fn plan_action_wrapper_matches_explicit_facts() {
        let action = PolicyActionV2 {
            domain_id: 10,
            action_kind: 1,
            controller_epoch: 2,
            decision_seq: 4,
            snapshot_seq: 3,
            target_id: 5,
            target_generation: 1,
            ledger_generation: 5,
            core_generation: 6,
            expires_local_ns: 200,
            model_hash: [0; 32],
            candidate_set_hash: [1; 32],
            candidate_index: 1,
            action_payload: &[],
        };
        assert_eq!(
            derive_for_plan_action(&action, 1, true, 7).unwrap(),
            derive_action_keys(10, 5, 1, true, 7).unwrap()
        );
    }
}
