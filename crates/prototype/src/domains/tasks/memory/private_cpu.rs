//! Private CPU buffers reuse the ordinary region and physical frame tables.
//! Preparation installs no PTE. Only the generation-owning growth operation
//! can publish or retire its pages, including an uncertain map attempt.

use super::*;

impl<const P: usize, const R: usize> Memory<P, R> {
    pub(in super::super) fn check_private_delta(
        &self,
        owner: ObjectKey,
        start: u64,
        count: usize,
    ) -> Result<(), Error> {
        let account = self.owners[self.owner(owner)?].ok_or(Error::Stale)?;
        if account.progress || account.committed {
            return Err(Error::Auth);
        }
        if count == 0 {
            return Ok(());
        }
        if count > account.quota.saturating_sub(account.used) {
            return Err(Error::Budget);
        }
        if self
            .frames
            .iter()
            .filter(|f| !f.progress && f.kind == Kind::Free && f.generation != u64::MAX)
            .take(count)
            .count()
            < count
            || self
                .regions
                .iter()
                .filter(|r| r.is_none())
                .take(count)
                .count()
                < count
        {
            return Err(Error::Capacity);
        }
        self.shared_lease
            .checked_add(count as u64)
            .ok_or(Error::Overflow)?;
        let end = start
            .checked_add((count as u64).checked_mul(PAGE_BYTES).ok_or(Error::Range)?)
            .ok_or(Error::Range)?;
        if self.regions.iter().flatten().any(|r| {
            r.owner == owner && start < r.base + r.pages as u64 * PAGE_BYTES && r.base < end
        }) {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub(in super::super) fn prepare_private_page(
        &mut self,
        owner: ObjectKey,
        address: u64,
        backend: &mut impl MemoryBackend,
    ) -> Result<u64, Error> {
        let oi = self.owner(owner)?;
        let generation = self.shared_lease.checked_add(1).ok_or(Error::Overflow)?;
        self.reserve(owner, address, 1, true)?;
        let ri = self.region(owner, address)?;
        let r = self.regions[ri].as_mut().ok_or(Error::Stale)?;
        r.private_cpu = true;
        r.map_generation = generation;
        let region = *r;
        if let Err(error) =
            self.install_anonymous(oi, region, address, backend, |b, frame| b.zero(frame))
        {
            self.regions[ri] = None;
            return Err(error);
        }
        self.shared_lease = generation;
        Ok(generation)
    }

    pub(in super::super) fn check_private_page(
        &self,
        owner: ObjectKey,
        address: u64,
        generation: u64,
        published: bool,
    ) -> Result<usize, Error> {
        let ri = self.region(owner, address).map_err(|_| Error::Stale)?;
        let region = self.regions[ri].ok_or(Error::Stale)?;
        if !region.private_cpu || region.map_generation != generation || region.draining {
            return Err(Error::Stale);
        }
        self.frames
            .iter()
            .position(|f| {
                matches!(f.kind,
                    Kind::Anonymous { owner:o, address:a, mapped, uncertain:false }
                        if o == owner && a == address && mapped == published
                )
            })
            .ok_or(Error::Stale)
    }

    pub(in super::super) fn publish_private_page(
        &mut self,
        owner: ObjectKey,
        address: u64,
        generation: u64,
        backend: &mut impl MemoryBackend,
    ) -> Result<(), Error> {
        let frame = self.check_private_page(owner, address, generation, false)?;
        self.frames[frame].kind = Kind::Anonymous {
            owner,
            address,
            mapped: false,
            uncertain: true,
        };
        backend.map(owner, address, frame, true)?;
        self.frames[frame].kind = Kind::Anonymous {
            owner,
            address,
            mapped: true,
            uncertain: false,
        };
        Ok(())
    }

    pub(in super::super) fn close_private_page(
        &mut self,
        owner: ObjectKey,
        address: u64,
        generation: u64,
    ) -> Result<(), Error> {
        let ri = self.region(owner, address).map_err(|_| Error::Stale)?;
        let r = self.regions[ri].as_mut().ok_or(Error::Stale)?;
        if !r.private_cpu || r.map_generation != generation {
            return Err(Error::Stale);
        }
        r.draining = true;
        Ok(())
    }

    pub(in super::super) fn retire_private_page(
        &mut self,
        owner: ObjectKey,
        address: u64,
        generation: u64,
        backend: &mut impl MemoryBackend,
    ) -> Result<(), Error> {
        let progress = self.unmap_region(owner, address, 1, Some(generation), backend)?;
        if progress.released != 1 || progress.remaining != 0 {
            return Err(Error::Stale);
        }
        Ok(())
    }
}
