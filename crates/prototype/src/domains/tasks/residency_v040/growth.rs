//! Explicit, writable CPU-only extent. The protected caller owns execution
//! exclusion and rechecks its actual grant before allocation and before make.
//! No shared prefix or accelerator placement is inferred from a KV key.
use super::*;
use crate::domains::{
    Error, ObjectKey,
    tasks::{Memory, MemoryBackend},
};

/// The registered KV length is an upper bound. Page tables, content,
/// permission and revoke come from the same backend as ordinary faults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivateCpuGrant {
    pub owner: ObjectKey,
    pub version: KVVersion,
    pub target: u64,
    pub base: u64,
    pub layout_generation: u64,
    pub authority_generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivateGrowth {
    pub map_generation: u64,
    pub bytes: u64,
    pub added_pages: usize,
}

#[derive(Clone, Copy)]
pub(super) struct PrivateBacking {
    grant: PrivateCpuGrant,
    bytes: u64,
    // Every region is tagged by the underlying Memory owner. The held
    // prefix includes unconfirmed rollback/stop until actual zero and free.
    regions: [u64; MAX_VERSION_PAGES],
    pub(super) held: usize,
    closing: bool,
}

fn pages(bytes: u64) -> usize {
    // validate_version bounds bytes at MAX_VERSION_PAGES * PAGE_BYTES.
    bytes.div_ceil(PAGE_BYTES) as usize
}

impl PrivateBacking {
    fn address(self, index: usize) -> u64 {
        // The maximum checked span is validated before opening the grant.
        self.grant.base + index as u64 * PAGE_BYTES
    }
}

impl ResidencyModel {
    fn private_indices(
        &self,
        grant: PrivateCpuGrant,
        expected: u64,
    ) -> Result<(usize, usize), Error> {
        let v = self.version_index(&grant.version).ok_or(Error::Stale)?;
        let version = self.versions[v].as_ref().ok_or(Error::Stale)?;
        if version.kv != grant.version || version.map_generation != expected {
            return Err(Error::Stale);
        }
        if grant.owner.id != grant.version.principal
            || grant.owner.generation == 0
            || grant.authority_generation == 0
            || grant.layout_generation == 0
            || grant.version.mode != AccessMode::ReadWrite
        {
            return Err(Error::Auth);
        }
        if version
            .private_cpu
            .is_some_and(|existing| existing.grant != grant)
        {
            return Err(Error::Stale);
        }
        let d = self.domain_index(grant.target).ok_or(Error::NotFound)?;
        if self.domains[d]
            .as_ref()
            .is_none_or(|domain| domain.kind != DomainKind::Cpu)
        {
            return Err(Error::Unsupported);
        }
        Ok((v, d))
    }

    /// Extend one exclusive version under both owner gates. The verifier
    /// checks current rights, layout, grant and the stopped CPU set. Its
    /// page argument counts only newly required physical frames.
    pub fn grow_private_cpu<const P: usize, const R: usize>(
        &mut self,
        grant: PrivateCpuGrant,
        expected: u64,
        bytes: u64,
        memory: &mut Memory<P, R>,
        backend: &mut impl MemoryBackend,
        verify: &mut impl FnMut(&PrivateCpuGrant, usize) -> Result<(), Error>,
    ) -> Result<PrivateGrowth, Error> {
        let (v, d) = self.private_indices(grant, expected)?;
        let version = self.versions[v].as_ref().ok_or(Error::Stale)?;
        if version.state != VersionState::Current {
            return Err(Error::Stale);
        }
        if grant.base == 0
            || !grant.base.is_multiple_of(PAGE_BYTES)
            || grant.base.checked_add(grant.version.length).is_none()
            || bytes == 0
            || bytes > grant.version.length
        {
            return Err(Error::Range);
        }
        if version.private_cpu.is_none()
            && (version.leases != 0
                || self.tickets.iter().flatten().any(|ticket| {
                    ticket.version == grant.version
                        && matches!(
                            ticket.state,
                            ResidencyState::Granted | ResidencyState::Finalized
                        )
                }))
        {
            return Err(Error::Busy);
        }
        let old = version.private_cpu.unwrap_or(PrivateBacking {
            grant,
            bytes: 0,
            regions: [0; MAX_VERSION_PAGES],
            held: 0,
            closing: false,
        });
        if old.closing || old.held != pages(old.bytes) {
            return Err(Error::Busy);
        }
        if bytes < old.bytes {
            return Err(Error::Range);
        }
        let delta = pages(bytes) - old.held;
        let domain = self.domains[d].as_ref().ok_or(Error::Stale)?;
        let peak = domain
            .residency_pages
            .checked_add(self.staging_pages(grant.target))
            .and_then(|n| n.checked_add(delta))
            .ok_or(Error::Overflow)?;
        if peak > domain.capacity_pages {
            return Err(Error::Capacity);
        }
        memory.check_private_delta(grant.owner, old.address(old.held), delta)?;
        for n in 0..old.held {
            memory.check_private_page(grant.owner, old.address(n), old.regions[n], true)?;
        }
        verify(&grant, delta)?;
        if bytes == old.bytes {
            return Ok(PrivateGrowth {
                map_generation: expected,
                bytes,
                added_pages: 0,
            });
        }
        let next = expected.checked_add(1).ok_or(Error::Overflow)?;
        let record = self.versions[v].as_mut().unwrap();
        record.leases = 1;
        record.writers = 1;
        record.private_cpu = Some(old);
        let slot = record.private_cpu.as_mut().unwrap();
        let domain = self.domains[d].as_mut().unwrap();
        let result = (|| {
            for n in old.held..pages(bytes) {
                slot.regions[n] =
                    memory.prepare_private_page(grant.owner, old.address(n), backend)?;
                slot.held += 1;
                domain.residency_pages += 1;
            }
            verify(&grant, delta)?;
            for n in old.held..slot.held {
                memory.publish_private_page(
                    grant.owner,
                    old.address(n),
                    slot.regions[n],
                    backend,
                )?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            // No partial extension is published. Keep every still-owned
            // page in the version record if a revoke/zero did not finish.
            self.rollback_private_cpu(grant, expected, memory, backend)?;
            return Err(error);
        }
        slot.bytes = bytes;
        record.map_generation = next;
        Ok(PrivateGrowth {
            map_generation: next,
            bytes,
            added_pages: delta,
        })
    }

    /// Retry just the unpublished suffix after a failed growth.
    pub fn rollback_private_cpu<const P: usize, const R: usize>(
        &mut self,
        grant: PrivateCpuGrant,
        expected: u64,
        memory: &mut Memory<P, R>,
        backend: &mut impl MemoryBackend,
    ) -> Result<(), Error> {
        self.retire_private(grant, expected, false, memory, backend)
    }

    /// Terminate the whole lease, including after a version was superseded.
    /// Closure blocks reuse immediately. Only actual revoke and zero refund
    /// the corresponding physical page.
    pub fn close_private_cpu<const P: usize, const R: usize>(
        &mut self,
        grant: PrivateCpuGrant,
        expected: u64,
        memory: &mut Memory<P, R>,
        backend: &mut impl MemoryBackend,
    ) -> Result<(), Error> {
        self.retire_private(grant, expected, true, memory, backend)
    }

    fn retire_private<const P: usize, const R: usize>(
        &mut self,
        grant: PrivateCpuGrant,
        expected: u64,
        close: bool,
        memory: &mut Memory<P, R>,
        backend: &mut impl MemoryBackend,
    ) -> Result<(), Error> {
        let (v, d) = self.private_indices(grant, expected)?;
        let version = self.versions[v].as_mut().unwrap();
        let slot = version.private_cpu.as_mut().ok_or(Error::Stale)?;
        if slot.closing && !close {
            return Err(Error::Busy);
        }
        let domain = self.domains[d].as_mut().unwrap();
        let keep = if close { 0 } else { pages(slot.bytes) };
        slot.closing = close;
        for n in keep..slot.held {
            memory.close_private_page(grant.owner, slot.address(n), slot.regions[n])?;
        }
        while slot.held > keep {
            let n = slot.held - 1;
            memory.retire_private_page(grant.owner, slot.address(n), slot.regions[n], backend)?;
            slot.held = n;
            domain.residency_pages -= 1;
        }
        if keep == 0 {
            version.private_cpu = None;
            version.leases = 0;
            version.writers = 0;
            if version.state == VersionState::Retiring {
                version.state = VersionState::Retired;
            }
            if close {
                // A saturated generation may retire but cannot grow again.
                version.map_generation = expected.saturating_add(1);
            }
        }
        Ok(())
    }
}
