//! F04 in-memory capability discovery. The protected endpoint must retain
//! an immutable, authorized catalog view for the life of a snapshot.
//! Negotiation and cursor encoding are intentionally outside the legacy ABI.

use crate::{control_plane::Identity, security::Error};

use super::{
    configuration::{ConfigurationView, Phase, ProfileVersion},
    time::Instant,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub objects: u32,
    pub in_flight: u32,
    pub request_bytes: u32,
    pub batch_items: u32,
}

impl Limits {
    fn fits(self, limit: Self) -> bool {
        self.objects <= limit.objects
            && self.in_flight <= limit.in_flight
            && self.request_bytes <= limit.request_bytes
            && self.batch_items <= limit.batch_items
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capability {
    pub object: Identity,
    pub protocol_version: u16,
    pub implementation: Limits,
    pub configured: Limits,
    /// Existing capacity under the effective profile. New work must also
    /// fit the committed limits when the two profiles differ.
    pub admitted: Limits,
}

/// Facts joined under the owners' guards at a single publication point.
/// Admitted values belong to the effective profile, including during drain.
#[derive(Clone, Copy)]
pub struct Catalog<'a> {
    pub configured: ProfileVersion,
    pub effective: ProfileVersion,
    pub topology_epoch: u64,
    pub authority_epoch: u64,
    pub entries: &'a [Capability],
    pub max_page_entries: usize,
}

#[derive(Clone, Copy)]
pub struct SnapshotBinding {
    /// Unique protected snapshot object and generation.
    pub snapshot: Identity,
    pub holder: Identity,
    pub scope: Identity,
    pub query_digest: [u8; 32],
    pub expires: Instant,
}

#[derive(Clone, Copy)]
pub struct Cursor {
    snapshot: Identity,
    offset: usize,
}

pub struct Page<'a> {
    pub configured: ProfileVersion,
    pub effective: ProfileVersion,
    pub phase: Phase,
    pub topology_epoch: u64,
    pub authority_epoch: u64,
    pub entries: &'a [Capability],
    pub next: Option<Cursor>,
}

pub struct Snapshot<'a> {
    binding: SnapshotBinding,
    catalog: Catalog<'a>,
    phase: Phase,
    last_observed: Instant,
}

impl<'a> Snapshot<'a> {
    /// The catalog borrow pins the selected version. The live authorization
    /// callback checks the discovery cap, ACLs and generations in this scope.
    pub fn begin(
        binding: SnapshotBinding,
        configuration: ConfigurationView,
        catalog: Catalog<'a>,
        now: Instant,
        authorize: impl FnOnce(SnapshotBinding, &[Capability]) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        if !binding.snapshot.valid()
            || !binding.holder.valid()
            || !binding.scope.valid()
            || binding.query_digest == [0; 32]
            || now.timebase != binding.expires.timebase
            || now.time.0 >= binding.expires.time.0
            || catalog.topology_epoch == 0
            || catalog.authority_epoch == 0
            || catalog.max_page_entries == 0
        {
            return Err(Error::Invalid);
        }
        authorize(binding, &[])?;
        if configuration.commit_unknown() {
            return Err(Error::Unknown);
        }
        if configuration.configured() != catalog.configured
            || configuration.effective() != catalog.effective
        {
            return Err(Error::Stale);
        }
        if catalog.entries.iter().any(|row| {
            !row.object.valid()
                || row.protocol_version == 0
                || !row.configured.fits(row.implementation)
                || !row.admitted.fits(row.implementation)
                || (catalog.configured == catalog.effective && !row.admitted.fits(row.configured))
        }) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            binding,
            catalog,
            phase: configuration.phase(),
            last_observed: now,
        })
    }

    fn check_live(&mut self, holder: Identity, now: Instant) -> Result<(), Error> {
        if holder != self.binding.holder {
            return Err(Error::Unauthorized);
        }
        if now.timebase != self.last_observed.timebase || now.time.0 < self.last_observed.time.0 {
            return Err(Error::Stale);
        }
        self.last_observed = now;
        if now.time.0 >= self.binding.expires.time.0 {
            return Err(Error::Stale);
        }
        Ok(())
    }

    pub fn read_page(
        &mut self,
        holder: Identity,
        cursor: Option<Cursor>,
        count: usize,
        now: Instant,
        authorize: impl FnOnce(SnapshotBinding, &[Capability]) -> Result<(), Error>,
    ) -> Result<Page<'a>, Error> {
        self.check_live(holder, now)?;
        if count == 0 || count > self.catalog.max_page_entries {
            return Err(Error::Capacity);
        }
        let offset = match cursor {
            None => 0,
            Some(cursor) if cursor.snapshot == self.binding.snapshot => cursor.offset,
            Some(_) => return Err(Error::Stale),
        };
        let end = offset.saturating_add(count).min(self.catalog.entries.len());
        let entries = self.catalog.entries.get(offset..end).ok_or(Error::Stale)?;
        authorize(self.binding, entries)?;
        Ok(Page {
            configured: self.catalog.configured,
            effective: self.catalog.effective,
            phase: self.phase,
            topology_epoch: self.catalog.topology_epoch,
            authority_epoch: self.catalog.authority_epoch,
            entries,
            next: (end < self.catalog.entries.len()).then_some(Cursor {
                snapshot: self.binding.snapshot,
                offset: end,
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{super::configuration::Configuration, *};
    use core::num::NonZeroU64;
    use cyxia_contracts::TimeNs;

    #[test]
    fn discovery_revalidates_holder_and_revocation_on_every_page() {
        let active = ProfileVersion::new(7, [1; 32]).unwrap();
        let config = Configuration::<1>::new(active, 0);
        let holder = Identity {
            id: 1,
            generation: 2,
        };
        let at = |ns| Instant {
            timebase: NonZeroU64::MIN,
            time: TimeNs(ns),
        };
        let binding = SnapshotBinding {
            holder,
            scope: Identity {
                id: 2,
                generation: 2,
            },
            snapshot: Identity {
                id: 3,
                generation: 5,
            },
            query_digest: [4; 32],
            expires: at(100),
        };
        let limits = Limits {
            objects: 100,
            in_flight: 4,
            request_bytes: 512,
            batch_items: 16,
        };
        let row = |id| Capability {
            object: Identity { id, generation: 1 },
            protocol_version: 1,
            implementation: limits,
            configured: limits,
            admitted: limits,
        };
        let rows = [row(4), row(5)];
        let catalog = Catalog {
            configured: active,
            effective: active,
            topology_epoch: 8,
            authority_epoch: 9,
            entries: &rows,
            max_page_entries: 1,
        };
        let allow = |_: SnapshotBinding, _: &[Capability]| Ok(());
        let forged = Catalog {
            effective: ProfileVersion::new(8, [2; 32]).unwrap(),
            ..catalog
        };
        assert!(matches!(
            Snapshot::begin(binding, config.view(), forged, at(10), allow),
            Err(Error::Stale)
        ));
        let mut snapshot = Snapshot::begin(binding, config.view(), catalog, at(10), allow).unwrap();
        let first = snapshot.read_page(holder, None, 1, at(11), allow).unwrap();
        assert_eq!(first.entries, &rows[..1]);
        assert_eq!((first.configured, first.effective), (active, active));
        assert_eq!((first.topology_epoch, first.authority_epoch), (8, 9));
        assert!(matches!(
            snapshot.read_page(holder, first.next, 1, at(12), |claims, rows| {
                assert_eq!(claims.scope, binding.scope);
                assert_eq!(rows[0].object.id, 5);
                Err(Error::Unauthorized)
            }),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            snapshot.read_page(
                Identity {
                    generation: 3,
                    ..holder
                },
                first.next,
                1,
                at(12),
                allow
            ),
            Err(Error::Unauthorized)
        ));
        let second = snapshot
            .read_page(holder, first.next, 1, at(99), allow)
            .unwrap();
        assert_eq!(second.entries, &rows[1..]);
        assert!(second.next.is_none());
        assert!(matches!(
            snapshot.read_page(holder, first.next, 1, at(100), allow),
            Err(Error::Stale)
        ));
        assert!(matches!(
            snapshot.read_page(holder, first.next, 1, at(99), allow),
            Err(Error::Stale)
        ));
        let wrong_timebase = Instant {
            timebase: NonZeroU64::MAX,
            ..at(13)
        };
        assert!(matches!(
            Snapshot::begin(binding, config.view(), catalog, wrong_timebase, allow),
            Err(Error::Invalid)
        ));
    }
}
