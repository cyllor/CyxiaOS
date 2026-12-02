//! Protected SnapshotReply v3 producer/reader custody. No generated metric
//! may stand in for a missing actual subsystem observation. This table is
//! owned by EL1; architecture adapter must authenticate the current cap,
//! task and target and use a checked copyout. Business code never waits for
//! a model. All 15 domains share the same registration/read mechanism.
use super::{
    Error, Identity,
    role_manifest_v0199::{NativeRoleManifest, SnapshotView},
};
use cyxia_control_model::native_v0199::{
    MAX_AGE_NS, SNAPSHOT_BYTES, SnapshotReplyV3, write_encoded_snapshot_age,
};
pub const TARGETS: usize = 96;
pub const VIEWS: usize = 96;
const _: () = assert!(TARGETS <= u8::MAX as usize + 1);
// All v3 fields except the canonical absent field 23.
const FIELD_MASK: u16 = 0x0f7f;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    pub domain: u16,
    pub object: Identity,
    pub owner: Identity,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ViewGrant {
    pub cap: u64,
    pub holder: Identity,
    pub endpoint: u64,
    pub view: SnapshotView,
    pub selector: u64,
    pub domain: u16,
    pub target: Identity,
    pub allowed_fields: u16,
}
#[derive(Clone, Copy)]
pub struct DomainObservation {
    pub target: Target,
    pub fields: [Option<u64>; 4],
}
#[derive(Clone, Copy)]
// Retired object IDs retain their highest generation within this boot.
// Same-ID replacement can reuse the slot, never the old generation.
struct Row {
    target: Target,
    snapshot: Option<SnapshotReplyV3>,
    active: bool,
}

struct PublishedWire {
    seq: u64,
    target: Target,
    bytes: [u8; SNAPSHOT_BYTES],
}

/// An observed owner row preflighted against the current protected registry.
/// The row stays private to its owner until `publish_single_capture`.
pub struct PreparedSnapshot {
    slot: usize,
    target: Target,
    row: SnapshotReplyV3,
    wire: [u8; SNAPSHOT_BYTES],
}

impl PreparedSnapshot {
    pub fn row(&self) -> &SnapshotReplyV3 {
        &self.row
    }

    pub(super) fn encoded_row(&self) -> &[u8; SNAPSHOT_BYTES] {
        &self.wire
    }
}

struct CaptureStamp {
    boot: u64,
    seq: u64,
    ledger: u64,
    cores: u64,
    sampled_ns: u64,
    common: [Option<u64>; 8],
}

impl CaptureStamp {
    fn row(&self, o: &DomainObservation) -> SnapshotReplyV3 {
        let mut fields = [None; 12];
        fields[..8].copy_from_slice(&self.common);
        fields[8..].copy_from_slice(&o.fields);
        SnapshotReplyV3 {
            snapshot_seq: self.seq,
            boot_epoch: self.boot,
            ledger_generation: self.ledger,
            core_generation: self.cores,
            target_id: o.target.object.id,
            target_generation: o.target.object.generation,
            sampled_ns: self.sampled_ns,
            domain: o.target.domain,
            fields,
        }
    }
}

pub struct SnapshotStore {
    boot: u64,
    sequence: u64,
    last_sample_ns: u64,
    last_ledger: u64,
    last_cores: u64,
    targets: [Option<Row>; TARGETS],
    grants: [Option<ViewGrant>; VIEWS],
    // One canonical wire from the latest successful staged publication.
    single_capture_wire: Option<PublishedWire>,
}
impl SnapshotStore {
    pub const fn empty() -> Self {
        Self {
            boot: 0,
            sequence: 0,
            last_sample_ns: 0,
            last_ledger: 0,
            last_cores: 0,
            targets: [None; TARGETS],
            grants: [None; VIEWS],
            single_capture_wire: None,
        }
    }
    pub fn new(boot: u64) -> Result<Self, Error> {
        let mut out = Self::empty();
        out.bind_boot(boot, || Ok(()))?;
        Ok(out)
    }
    /// Native static storage starts unbound. Bind once after independently
    /// verified boot confirmation; cannot reset a live registry.
    pub fn bind_boot(
        &mut self,
        boot: u64,
        verify_boot: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.boot != 0 {
            return Err(Error::Busy);
        }
        if boot == 0 {
            return Err(Error::Invalid);
        }
        verify_boot()?;
        self.boot = boot;
        Ok(())
    }
    pub fn register_target(
        &mut self,
        target: Target,
        verify_native_owner: impl FnOnce(Target) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.boot == 0 {
            return Err(Error::NotReady);
        }
        if !(1..=15).contains(&target.domain) || !target.object.valid() || !target.owner.valid() {
            return Err(Error::Denied);
        }
        let old = self.targets.iter().position(|r| {
            r.is_some_and(|r| {
                r.target.domain == target.domain && r.target.object.id == target.object.id
            })
        });
        let index = if let Some(i) = old {
            let r = self.targets[i].unwrap();
            if r.active {
                return Err(Error::Busy);
            }
            if target.object.generation <= r.target.object.generation {
                return Err(Error::Stale);
            }
            i
        } else {
            self.targets
                .iter()
                .position(Option::is_none)
                .ok_or(Error::Exhausted)?
        };
        verify_native_owner(target)?;
        self.targets[index] = Some(Row {
            target,
            snapshot: None,
            active: true,
        });
        Ok(())
    }
    pub fn register_view(
        &mut self,
        manifest: &NativeRoleManifest,
        g: ViewGrant,
        verify_actual_cap: impl FnOnce(ViewGrant) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.register_protected_view(g, |grant| {
            manifest.check_snapshot_view(grant.holder, grant.endpoint, 0, grant.view)?;
            verify_actual_cap(grant)
        })
    }

    /// The native adapter proves the exact holder, endpoint and view against
    /// its live protected registry. This also supports independently signed
    /// deployments that provision a subset of the full role manifest.
    pub fn register_protected_view(
        &mut self,
        g: ViewGrant,
        verify_view: impl FnOnce(ViewGrant) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.boot == 0 {
            return Err(Error::NotReady);
        }
        if g.cap == 0
            || g.selector == 0
            || !g.holder.valid()
            || g.endpoint == 0
            || g.allowed_fields == 0
            || g.allowed_fields & !FIELD_MASK != 0
            || !self
                .targets
                .iter()
                .flatten()
                .any(|r| r.active && r.target.domain == g.domain && r.target.object == g.target)
            || self
                .grants
                .iter()
                .flatten()
                .any(|v| v.cap == g.cap && v.selector == g.selector)
        {
            return Err(Error::Denied);
        }
        verify_view(g)?;
        let slot = self
            .grants
            .iter_mut()
            .find(|v| v.is_none())
            .ok_or(Error::Exhausted)?;
        *slot = Some(g);
        Ok(())
    }
    /// A resource owner can revoke an entire capture at the actual
    /// generation transition, even if no new observation is available.
    /// Older snapshots are not kept readable while waiting for sampling.
    pub fn advance_resources(
        &mut self,
        ledger: u64,
        cores: u64,
        verify_transition: impl FnOnce(u64, u64) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.boot == 0 {
            return Err(Error::NotReady);
        }
        if ledger == 0 || cores == 0 || ledger < self.last_ledger || cores < self.last_cores {
            return Err(Error::Stale);
        }
        if (ledger, cores) == (self.last_ledger, self.last_cores) {
            return Ok(());
        }
        verify_transition(ledger, cores)?;
        self.clear_capture();
        self.last_ledger = ledger;
        self.last_cores = cores;
        Ok(())
    }
    /// One frozen common accounting sample plus exact domain-owner
    /// observations. The native caller captures these under the proper
    /// ledger/object lock order; independently verifies live owner and
    /// raw source counters before any new sequence is published.
    pub fn capture(
        &mut self,
        ledger: u64,
        cores: u64,
        sampled_ns: u64,
        common: [Option<u64>; 8],
        observations: &[DomainObservation],
        mut verify_source: impl FnMut(&DomainObservation) -> Result<(), Error>,
    ) -> Result<u64, Error> {
        let stamp = self.capture_stamp(ledger, cores, sampled_ns, common, observations.len())?;
        // Record exact, already verified registry positions. A duplicate
        // slot denotes the same full live target, including owner/generation.
        let mut slots = [0u8; TARGETS];
        let mut seen = [false; TARGETS];
        for (i, o) in observations.iter().enumerate() {
            let at = self.capture_slot(o.target)?;
            if seen[at] {
                return Err(Error::Denied);
            }
            stamp.row(o).encode().map_err(|_| Error::Invalid)?;
            verify_source(o)?;
            slots[i] = at as u8;
            seen[at] = true;
        }
        // The old batch becomes stale as a whole, including objects not
        // selected in this round. No owner can see a partially new batch.
        self.clear_capture();
        for (o, &at) in observations.iter().zip(&slots) {
            self.targets[usize::from(at)]
                .as_mut()
                .expect("immutable capture preflight")
                .snapshot = Some(stamp.row(o));
        }
        self.sequence = stamp.seq;
        self.last_sample_ns = sampled_ns;
        self.last_ledger = ledger;
        self.last_cores = cores;
        Ok(stamp.seq)
    }

    /// Prepare a single observed row before deriving its owner evidence in
    /// a separate bounded grant. Readers still see the previous capture.
    pub fn prepare_single_capture(
        &self,
        ledger: u64,
        cores: u64,
        sampled_ns: u64,
        common: [Option<u64>; 8],
        observation: &DomainObservation,
        verify_source: impl FnOnce(&DomainObservation) -> Result<(), Error>,
    ) -> Result<PreparedSnapshot, Error> {
        let stamp = self.capture_stamp(ledger, cores, sampled_ns, common, 1)?;
        let slot = self.capture_slot(observation.target)?;
        let row = stamp.row(observation);
        let wire = row.encode().map_err(|_| Error::Invalid)?;
        verify_source(observation)?;
        Ok(PreparedSnapshot {
            slot,
            target: observation.target,
            row,
            wire,
        })
    }

    pub fn publish_single_capture(&mut self, prepared: PreparedSnapshot) -> Result<u64, Error> {
        let row = prepared.row;
        if self.boot == 0
            || self.boot != row.boot_epoch
            || self.sequence.checked_add(1) != Some(row.snapshot_seq)
            || row.sampled_ns < self.last_sample_ns
            || row.ledger_generation < self.last_ledger
            || row.core_generation < self.last_cores
            || !self.targets[prepared.slot]
                .as_ref()
                .is_some_and(|current| current.active && current.target == prepared.target)
        {
            return Err(Error::Stale);
        }
        // Advance the published sequence without walking the target table.
        // A row from an older sequence is absent from the new capture.
        self.targets[prepared.slot].as_mut().unwrap().snapshot = Some(row);
        self.sequence = row.snapshot_seq;
        self.last_sample_ns = row.sampled_ns;
        self.last_ledger = row.ledger_generation;
        self.last_cores = row.core_generation;
        self.single_capture_wire = Some(PublishedWire {
            seq: row.snapshot_seq,
            target: prepared.target,
            bytes: prepared.wire,
        });
        Ok(row.snapshot_seq)
    }

    fn clear_capture(&mut self) {
        self.single_capture_wire = None;
        for r in self.targets.iter_mut().flatten() {
            r.snapshot = None;
        }
    }

    fn capture_slot(&self, target: Target) -> Result<usize, Error> {
        self.targets
            .iter()
            .position(|r| r.as_ref().is_some_and(|r| r.active && r.target == target))
            .ok_or(Error::Denied)
    }

    fn capture_stamp(
        &self,
        ledger: u64,
        cores: u64,
        sampled_ns: u64,
        common: [Option<u64>; 8],
        count: usize,
    ) -> Result<CaptureStamp, Error> {
        if self.boot == 0 {
            return Err(Error::NotReady);
        }
        if ledger == 0
            || cores == 0
            || sampled_ns == 0
            || sampled_ns < self.last_sample_ns
            || count == 0
            || count > TARGETS
            || common[6].is_some()
            || common[7].is_some()
        {
            return Err(Error::Invalid);
        }
        // Ledger/core generations are native monotonic identities, not
        // merely tags for a caller to reuse after a resource replacement.
        if ledger < self.last_ledger || cores < self.last_cores {
            return Err(Error::Stale);
        }
        Ok(CaptureStamp {
            boot: self.boot,
            seq: self.sequence.checked_add(1).ok_or(Error::Exhausted)?,
            ledger,
            cores,
            sampled_ns,
            common,
        })
    }
    /// EL1-only owner handoff of exact captured evidence for candidate
    /// registration. Unlike a redacted user read, preserves the original
    /// snapshot bytes (including absent age) and requires the registered
    /// target/owner, current ledger/core generation and native owner check.
    pub fn frozen_for_owner(
        &self,
        target: Target,
        ledger: u64,
        cores: u64,
        now_ns: u64,
        verify_owner: impl FnOnce(Target) -> Result<(), Error>,
    ) -> Result<SnapshotReplyV3, Error> {
        if self.boot == 0 {
            return Err(Error::NotReady);
        }
        let r = self
            .targets
            .iter()
            .flatten()
            .find(|r| r.active && r.target == target)
            .ok_or(Error::Stale)?;
        let snap = r
            .snapshot
            .filter(|snapshot| snapshot.snapshot_seq == self.sequence)
            .ok_or(Error::NotReady)?;
        if snap.ledger_generation != ledger
            || snap.core_generation != cores
            || now_ns < snap.sampled_ns
            || now_ns - snap.sampled_ns >= MAX_AGE_NS
        {
            return Err(Error::Stale);
        }
        verify_owner(target)?;
        Ok(snap)
    }
    // Stable wide snapshot view API; regrouping arguments would change the public contract.
    #[allow(clippy::too_many_arguments)]
    pub fn read(
        &self,
        manifest: &NativeRoleManifest,
        actor: Identity,
        cpu: usize,
        cap: u64,
        domain: u16,
        selector: u64,
        ledger: u64,
        cores: u64,
        now_ns: u64,
        verify_live_cap: impl FnOnce(ViewGrant) -> Result<(), Error>,
    ) -> Result<[u8; SNAPSHOT_BYTES], Error> {
        self.read_protected(
            actor,
            cpu,
            cap,
            domain,
            selector,
            ledger,
            cores,
            now_ns,
            |grant| {
                manifest.check_snapshot_view(actor, grant.endpoint, cpu, grant.view)?;
                verify_live_cap(grant)
            },
        )
    }

    /// Read the exact registered view only after the native adapter proves
    /// that its independently provisioned rights and generation are live.
    #[allow(clippy::too_many_arguments)]
    pub fn read_protected(
        &self,
        actor: Identity,
        cpu: usize,
        cap: u64,
        domain: u16,
        selector: u64,
        ledger: u64,
        cores: u64,
        now_ns: u64,
        verify_view: impl FnOnce(ViewGrant) -> Result<(), Error>,
    ) -> Result<[u8; SNAPSHOT_BYTES], Error> {
        if self.boot == 0 {
            return Err(Error::NotReady);
        }
        if cpu != 0 {
            return Err(Error::Denied);
        }
        let grant = *self
            .grants
            .iter()
            .flatten()
            .find(|g| {
                g.cap == cap && g.holder == actor && g.selector == selector && g.domain == domain
            })
            .ok_or(Error::Denied)?;
        verify_view(grant)?;
        let r = self
            .targets
            .iter()
            .flatten()
            .find(|r| r.active && r.target.domain == domain && r.target.object == grant.target)
            .ok_or(Error::Stale)?;
        let snap = r
            .snapshot
            .as_ref()
            .filter(|snapshot| snapshot.snapshot_seq == self.sequence)
            .ok_or(Error::NotReady)?;
        let age_ns = now_ns.checked_sub(snap.sampled_ns).ok_or(Error::Stale)?;
        if snap.ledger_generation != ledger || snap.core_generation != cores || age_ns >= MAX_AGE_NS
        {
            return Err(Error::Stale);
        }
        let age_us = age_ns / 1000;
        if grant.allowed_fields == FIELD_MASK
            && let Some(wire) = &self.single_capture_wire
            && wire.seq == snap.snapshot_seq
            && wire.target == r.target
        {
            let mut bytes = wire.bytes;
            write_encoded_snapshot_age(&mut bytes, age_us);
            return Ok(bytes);
        }
        let mut snap = *snap;
        snap.fields[6] = Some(age_us);
        for (i, v) in snap.fields.iter_mut().enumerate() {
            if grant.allowed_fields & (1 << i) == 0 {
                *v = None;
            }
        }
        snap.encode().map_err(|_| Error::Invalid)
    }
    pub fn revoke_view(&mut self, holder: Identity, cap: u64) -> Result<(), Error> {
        let mut found = false;
        for v in &mut self.grants {
            if v.as_ref()
                .is_some_and(|g| g.holder == holder && g.cap == cap)
            {
                *v = None;
                found = true;
            }
        }
        if !found {
            return Err(Error::Denied);
        }
        self.single_capture_wire = None;
        Ok(())
    }
    pub fn retire_target(
        &mut self,
        target: Target,
        verify_native_stop: impl FnOnce(Target) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let row = self
            .targets
            .iter_mut()
            .flatten()
            .find(|r| r.active && r.target == target)
            .ok_or(Error::Stale)?;
        verify_native_stop(target)?;
        row.active = false;
        row.snapshot = None;
        if self
            .single_capture_wire
            .as_ref()
            .is_some_and(|wire| wire.target == target)
        {
            self.single_capture_wire = None;
        }
        for grant in &mut self.grants {
            if grant
                .as_ref()
                .is_some_and(|g| g.domain == target.domain && g.target == target.object)
            {
                *grant = None;
            }
        }
        Ok(())
    }
}
const _: () = assert!(core::mem::size_of::<SnapshotStore>() <= 64 * 1024);
#[cfg(test)]
mod tests {
    use super::super::role_manifest_v0199::{NativeRole, PrivateRegion, ROLES};
    use super::*;
    fn manifest() -> NativeRoleManifest {
        NativeRoleManifest {
            online_mask: 15,
            other_protected_pool_bytes: 1024,
            other_control_ns_per_100ms: 10,
            members: core::array::from_fn(|i| NativeRole {
                role: ROLES[i],
                actor: Identity {
                    id: u64::from(ROLES[i].id()),
                    generation: 1,
                },
                ttbr0_root: 0x100000 + i as u64 * 4096,
                private_rw: PrivateRegion {
                    base: 0x200000 + i as u64 * 4096,
                    bytes: 4096,
                },
                caps: ROLES[i].allowed_caps(),
                control_ns_per_100ms: 1,
                cpu_mask: 1,
                thread_count: 1,
                endpoint_id: 10 + i as u64,
            }),
        }
    }
    #[test]
    fn wave4_capture_resolves_slots_once_without_partial_publication() {
        let mut store = SnapshotStore::new(7).unwrap();
        let observations: [DomainObservation; TARGETS] = core::array::from_fn(|i| {
            let target = Target {
                domain: 2,
                object: Identity {
                    id: i as u64 + 1,
                    generation: 1,
                },
                owner: Identity {
                    id: 100,
                    generation: 1,
                },
            };
            DomainObservation {
                target,
                fields: [None, Some(1), None, Some(i as u64)],
            }
        });
        for o in observations {
            store.register_target(o.target, |_| Ok(())).unwrap();
        }
        let first = observations[0];
        let last = observations[TARGETS - 1];
        assert_eq!(
            store.capture(2, 3, 100, [None; 8], &[last, first], |_| Ok(())),
            Ok(1)
        );
        let mut verified = 0;
        assert_eq!(
            store.capture(2, 3, 101, [None; 8], &[first, first], |_| {
                verified += 1;
                Ok(())
            }),
            Err(Error::Denied)
        );
        assert_eq!(verified, 1);
        assert_eq!(
            store.capture(2, 3, 101, [None; 8], &[first, last], |o| {
                if o.target == last.target {
                    Err(Error::Denied)
                } else {
                    Ok(())
                }
            }),
            Err(Error::Denied)
        );
        for o in [first, last] {
            let retained = store
                .frozen_for_owner(o.target, 2, 3, 101, |_| Ok(()))
                .unwrap();
            assert_eq!(retained.snapshot_seq, 1);
            assert_eq!(&retained.fields[8..], &o.fields);
        }
        assert_eq!(
            store.capture(2, 3, 102, [None; 8], &[first], |_| Ok(())),
            Ok(2)
        );
        assert!(matches!(
            store.frozen_for_owner(last.target, 2, 3, 103, |_| panic!()),
            Err(Error::NotReady)
        ));
    }

    #[test]
    fn separately_prepared_capture_stays_private_and_cannot_replace_a_newer_row() {
        let mut store = SnapshotStore::new(7).unwrap();
        let target = Target {
            domain: 2,
            object: Identity {
                id: 2,
                generation: 1,
            },
            owner: Identity {
                id: 1,
                generation: 1,
            },
        };
        store.register_target(target, |_| Ok(())).unwrap();
        let o = DomainObservation {
            target,
            fields: [None, Some(1), None, Some(2)],
        };
        let omitted = DomainObservation {
            target: Target {
                object: Identity {
                    id: 5,
                    generation: 1,
                },
                ..target
            },
            ..o
        };
        store.register_target(omitted.target, |_| Ok(())).unwrap();
        let view = ViewGrant {
            cap: 1,
            holder: target.owner,
            endpoint: 2,
            view: SnapshotView::RedactedSupervision,
            selector: omitted.target.object.id,
            domain: target.domain,
            target: omitted.target.object,
            allowed_fields: 1 << 8,
        };
        store.register_protected_view(view, |_| Ok(())).unwrap();
        assert_eq!(
            store.capture(2, 3, 100, [None; 8], &[o, omitted], |_| Ok(())),
            Ok(1)
        );
        let draft = store
            .prepare_single_capture(2, 3, 101, [None; 8], &o, |_| Ok(()))
            .unwrap();
        assert_eq!((draft.row().snapshot_seq, draft.row().sampled_ns), (2, 101));
        assert!(store.single_capture_wire.is_none());
        assert_eq!(
            store
                .frozen_for_owner(target, 2, 3, 101, |_| Ok(()))
                .unwrap()
                .snapshot_seq,
            1
        );
        let current = store
            .prepare_single_capture(2, 3, 102, [None; 8], &o, |_| Ok(()))
            .unwrap();
        let published = *current.row();
        let encoded = *current.encoded_row();
        assert_eq!(store.publish_single_capture(current), Ok(2));
        assert_eq!(store.publish_single_capture(draft), Err(Error::Stale));
        assert_eq!(store.single_capture_wire.as_ref().unwrap().bytes, encoded);
        assert_eq!(
            store.frozen_for_owner(target, 2, 3, 103, |_| Ok(())),
            Ok(published)
        );
        assert_eq!(
            store.frozen_for_owner(omitted.target, 2, 3, 103, |_| panic!()),
            Err(Error::NotReady)
        );
        assert_eq!(
            store.read_protected(
                view.holder,
                0,
                view.cap,
                view.domain,
                view.selector,
                2,
                3,
                103,
                |_| Ok(())
            ),
            Err(Error::NotReady)
        );
        assert_eq!(
            store.capture(2, 3, 104, [None; 8], &[o, omitted], |_| Ok(())),
            Ok(3)
        );
        assert!(store.single_capture_wire.is_none());
    }

    #[test]
    fn cached_full_view_keeps_exact_wire_freshness_and_live_authorization() {
        let mut store = SnapshotStore::new(7).unwrap();
        let observation = DomainObservation {
            target: Target {
                domain: 1,
                object: Identity {
                    id: 2,
                    generation: 3,
                },
                owner: Identity {
                    id: 1,
                    generation: 1,
                },
            },
            fields: [Some(3), Some(100), None, Some(7)],
        };
        let target = observation.target;
        let full = ViewGrant {
            cap: 4,
            holder: target.owner,
            endpoint: 5,
            view: SnapshotView::ControllerRawEvidence,
            selector: target.object.id,
            domain: target.domain,
            target: target.object,
            allowed_fields: FIELD_MASK,
        };
        let redacted = ViewGrant {
            cap: 6,
            view: SnapshotView::RedactedSecurity,
            allowed_fields: 1 << 6,
            ..full
        };
        store.register_target(target, |_| Ok(())).unwrap();
        for grant in [full, redacted] {
            store.register_protected_view(grant, |_| Ok(())).unwrap();
        }
        let captured_at = 1_000;
        let mut common = [None; 8];
        common[0] = Some(42);
        let prepared = store
            .prepare_single_capture(2, 3, captured_at, common, &observation, |_| Ok(()))
            .unwrap();
        let raw = *prepared.row();
        assert_eq!(store.publish_single_capture(prepared), Ok(1));
        let read = |store: &SnapshotStore, grant: ViewGrant, now, auth| {
            store.read_protected(
                grant.holder,
                0,
                grant.cap,
                grant.domain,
                grant.selector,
                2,
                3,
                now,
                |live| {
                    assert_eq!(live, grant);
                    auth
                },
            )
        };
        for elapsed in [0, 1_234, MAX_AGE_NS - 1] {
            let mut expected = raw;
            expected.fields[6] = Some(elapsed / 1_000);
            let wire = read(&store, full, captured_at + elapsed, Ok(())).unwrap();
            assert_eq!(wire, expected.encode().unwrap());
            assert_eq!(SnapshotReplyV3::decode(&wire), Ok(expected));
        }
        assert_eq!(
            read(&store, full, captured_at + MAX_AGE_NS, Ok(())),
            Err(Error::Stale)
        );
        assert_eq!(
            read(&store, full, captured_at - 1, Ok(())),
            Err(Error::Stale)
        );
        assert_eq!(
            read(&store, full, captured_at, Err(Error::Denied)),
            Err(Error::Denied)
        );
        let mut filtered = raw;
        filtered.fields = [None; 12];
        filtered.fields[6] = Some(1);
        assert_eq!(
            read(&store, redacted, captured_at + 1_000, Ok(())),
            Ok(filtered.encode().unwrap())
        );
        assert_eq!(
            store.single_capture_wire.as_ref().unwrap().bytes,
            raw.encode().unwrap()
        );
        store.revoke_view(full.holder, full.cap).unwrap();
        assert!(store.single_capture_wire.is_none());
        assert_eq!(read(&store, full, captured_at, Ok(())), Err(Error::Denied));
    }

    #[test]
    fn resource_generation_regression_does_not_replace_current_batch() {
        let mut s = SnapshotStore::new(7).unwrap();
        let target = Target {
            domain: 2,
            object: Identity {
                id: 2,
                generation: 1,
            },
            owner: Identity {
                id: 1,
                generation: 1,
            },
        };
        s.register_target(target, |_| Ok(())).unwrap();
        let o = DomainObservation {
            target,
            fields: [None, Some(1), None, Some(2)],
        };
        let prepared = s
            .prepare_single_capture(2, 3, 100, [None; 8], &o, |_| Ok(()))
            .unwrap();
        assert_eq!(s.publish_single_capture(prepared), Ok(1));
        assert_eq!(
            s.capture(1, 4, 101, [None; 8], &[o], |_| panic!()),
            Err(Error::Stale)
        );
        assert_eq!(
            s.capture(3, 2, 101, [None; 8], &[o], |_| panic!()),
            Err(Error::Stale)
        );
        assert_eq!(
            s.frozen_for_owner(target, 2, 3, 101, |_| Ok(()))
                .unwrap()
                .snapshot_seq,
            1
        );
        assert_eq!(
            s.advance_resources(3, 4, |_, _| Err(Error::NotReady)),
            Err(Error::NotReady)
        );
        assert!(s.single_capture_wire.is_some());
        assert_eq!(
            s.frozen_for_owner(target, 2, 3, 102, |_| Ok(()))
                .unwrap()
                .snapshot_seq,
            1
        );
        s.advance_resources(3, 4, |l, c| {
            assert_eq!((l, c), (3, 4));
            Ok(())
        })
        .unwrap();
        assert!(s.single_capture_wire.is_none());
        assert!(matches!(
            s.frozen_for_owner(target, 2, 3, 102, |_| panic!()),
            Err(Error::NotReady)
        ));
        assert_eq!(
            s.capture(2, 3, 102, [None; 8], &[o], |_| panic!()),
            Err(Error::Stale)
        );
        assert_eq!(s.capture(3, 4, 102, [None; 8], &[o], |_| Ok(())), Ok(2));
    }
    #[test]
    fn native_frozen_snapshot_requires_bound_boot_and_exact_live_owner() {
        let mut s = SnapshotStore::empty();
        let target = Target {
            domain: 15,
            object: Identity {
                id: 15,
                generation: 1,
            },
            owner: Identity {
                id: 100,
                generation: 1,
            },
        };
        assert_eq!(
            s.register_target(target, |_| panic!()),
            Err(Error::NotReady)
        );
        assert_eq!(s.bind_boot(1, || Err(Error::Denied)), Err(Error::Denied));
        s.bind_boot(7, || Ok(())).unwrap();
        assert_eq!(s.bind_boot(8, || panic!()), Err(Error::Busy));
        s.register_target(target, |_| Ok(())).unwrap();
        let o = DomainObservation {
            target,
            fields: [Some(17), None, None, None],
        };
        let prepared = s
            .prepare_single_capture(2, 3, 100, [None; 8], &o, |_| Ok(()))
            .unwrap();
        s.publish_single_capture(prepared).unwrap();
        let v = s.frozen_for_owner(target, 2, 3, 101, |_| Ok(())).unwrap();
        assert_eq!(v.boot_epoch, 7);
        assert_eq!(v.snapshot_seq, 1);
        assert_eq!(v.fields[8], Some(17));
        assert_eq!(v.fields[6], None);
        let bad = Target {
            owner: Identity {
                generation: 2,
                ..target.owner
            },
            ..target
        };
        assert!(matches!(
            s.frozen_for_owner(bad, 2, 3, 101, |_| panic!()),
            Err(Error::Stale)
        ));
        assert!(matches!(
            s.frozen_for_owner(target, 3, 3, 101, |_| panic!()),
            Err(Error::Stale)
        ));
        assert!(matches!(
            s.frozen_for_owner(target, 2, 3, 101, |_| Err(Error::Denied)),
            Err(Error::Denied)
        ));
        s.retire_target(target, |_| Ok(())).unwrap();
        assert!(s.single_capture_wire.is_none());
        assert!(matches!(
            s.frozen_for_owner(target, 2, 3, 101, |_| panic!()),
            Err(Error::Stale)
        ));
        assert_eq!(s.register_target(target, |_| panic!()), Err(Error::Stale));
        assert_eq!(s.register_target(bad, |_| panic!()), Err(Error::Stale));
        let next = Target {
            object: Identity {
                generation: 2,
                ..target.object
            },
            owner: bad.owner,
            ..target
        };
        s.register_target(next, |_| Ok(())).unwrap();
        assert!(matches!(
            s.frozen_for_owner(next, 2, 3, 102, |_| panic!()),
            Err(Error::NotReady)
        ));
        assert_eq!(
            s.capture(2, 3, 102, [None; 8], &[o], |_| panic!()),
            Err(Error::Denied)
        );
        assert_eq!(
            s.capture(
                2,
                3,
                102,
                [None; 8],
                &[DomainObservation { target: next, ..o }],
                |_| Ok(())
            ),
            Ok(2)
        );
        assert_eq!(
            s.frozen_for_owner(next, 2, 3, 103, |_| Ok(()))
                .unwrap()
                .target_generation,
            2
        );
        assert!(matches!(
            s.frozen_for_owner(target, 2, 3, 103, |_| panic!()),
            Err(Error::Stale)
        ));
    }
    #[test]
    fn snapshot_scope_redaction_age_and_retirement() {
        let m = manifest();
        let owner = Identity {
            id: 100,
            generation: 1,
        };
        let target = Target {
            domain: 12,
            object: Identity {
                id: 200,
                generation: 1,
            },
            owner,
        };
        let mut store = SnapshotStore::new(3).unwrap();
        store.register_target(target, |_| Ok(())).unwrap();
        let role = m.members[1];
        let grant = ViewGrant {
            cap: 9,
            holder: role.actor,
            endpoint: role.endpoint_id,
            view: SnapshotView::RedactedSecurity,
            selector: 5,
            domain: 12,
            target: target.object,
            allowed_fields: (1 << 6) | (1 << 8) | (1 << 10),
        };
        store.register_view(&m, grant, |_| Ok(())).unwrap();
        let observation = DomainObservation {
            target,
            fields: [Some(5), None, Some(1), None],
        };
        let common = [Some(10), None, None, None, None, None, None, None];
        assert_eq!(
            store.capture(2, 3, 1000, common, &[observation], |_| Err(Error::Denied)),
            Err(Error::Denied)
        );
        assert!(matches!(
            store.read(&m, role.actor, 0, 9, 12, 5, 2, 3, 1000, |_| Ok(())),
            Err(Error::NotReady)
        ));
        assert_eq!(
            store.capture(2, 3, 1000, common, &[observation], |_| Ok(())),
            Ok(1)
        );
        let wire = store
            .read(&m, role.actor, 0, 9, 12, 5, 2, 3, 2000, |_| Ok(()))
            .unwrap();
        let snap = SnapshotReplyV3::decode(&wire).unwrap();
        assert_eq!(snap.snapshot_seq, 1);
        assert_eq!(snap.fields[6], Some(1));
        assert_eq!(snap.fields[8], Some(5));
        assert_eq!(snap.fields[0], None);
        assert_eq!(snap.fields[9], None);
        assert_eq!(
            store.read(
                &m,
                m.members[0].actor,
                0,
                9,
                12,
                5,
                2,
                3,
                2000,
                |_| panic!()
            ),
            Err(Error::Denied)
        );
        assert_eq!(
            store.read(
                &m,
                role.actor,
                0,
                9,
                12,
                5,
                2,
                3,
                1000 + MAX_AGE_NS,
                |_| Ok(())
            ),
            Err(Error::Stale)
        );
        assert_eq!(
            store.read(&m, role.actor, 0, 9, 12, 5, 3, 3, 2000, |_| Ok(())),
            Err(Error::Stale)
        );
        store.retire_target(target, |_| Ok(())).unwrap();
        assert_eq!(
            store.read(&m, role.actor, 0, 9, 12, 5, 2, 3, 2000, |_| panic!()),
            Err(Error::Denied)
        );
    }
}
