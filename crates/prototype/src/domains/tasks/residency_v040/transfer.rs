//! Model-local view of the existing buffer row, held through submission.
//! The exclusive borrow serializes close with bind without a second ledger.

use super::*;
use cyxia_contracts::device_access::{
    AccessIntent, AccessOutcome, AccessReservation, AccessSettlement,
};

pub struct DeviceAccess<'a> {
    model: &'a mut ResidencyModel,
    index: usize,
}

/// A stop owner borrows the bound row through the F08 completion check.
/// The sequence is from the callback, never inferred from a submit ID.
pub struct DeviceRetirement<'a> {
    access: DeviceAccess<'a>,
    binding: BoundAccess,
    sequence: u64,
    proof: BufferRetireProof,
}

impl ResidencyModel {
    pub(super) fn staging_pages(&self, target: u64) -> usize {
        // Bounded above by MAX_AI_BUFFER_PAGES, including held views.
        self.buffers
            .iter()
            .flatten()
            .filter(|row| {
                row.staged && row.view.target == target && row.view.state != BufferState::Retired
            })
            .map(|row| row.view.pages)
            .sum()
    }

    /// Borrow an existing device preparation. No new charge or command is
    /// implied. An already bound row may only answer an exact replay.
    pub fn access_reservation(
        &mut self,
        view: &BufferView,
    ) -> Result<DeviceAccess<'_>, ResidencyError> {
        let index = self
            .buffer_index(view.request)
            .ok_or(ResidencyError::Stale)?;
        let record = self.buffers[index].as_ref().ok_or(ResidencyError::Stale)?;
        if !record.view.same_identity(view) || record.view.state == BufferState::Retired {
            return Err(ResidencyError::Stale);
        }
        let target = self
            .domain_index(view.target)
            .ok_or(ResidencyError::Stale)?;
        if !self.domains[target].is_some_and(|d| {
            d.kind == DomainKind::Device && d.capability == DeviceCapability::Supported
        }) {
            return Err(ResidencyError::Unsupported);
        }
        Ok(DeviceAccess { model: self, index })
    }

    /// Attach independently observed stop and visibility evidence to the
    /// original binding. No accounting changes until F08 settles the row.
    pub fn access_retirement(
        &mut self,
        view: &BufferView,
        binding: BoundAccess,
        sequence: u64,
        proof: BufferRetireProof,
    ) -> Result<DeviceRetirement<'_>, ResidencyError> {
        if sequence == 0 {
            return Err(ResidencyError::Invalid);
        }
        let access = self.access_reservation(view)?;
        if access.binding() != Some(binding)
            || proof.map_generation != view.map_generation
            || proof.lease_generation != view.lease_generation
        {
            return Err(ResidencyError::Stale);
        }
        Ok(DeviceRetirement {
            access,
            binding,
            sequence,
            proof,
        })
    }
}

impl AccessSettlement for DeviceRetirement<'_> {
    type Output = Result<BufferRetireOutcome, ResidencyError>;

    fn binding(&self) -> BoundAccess {
        self.binding
    }

    fn completion_sequence(&self) -> u64 {
        self.sequence
    }

    fn settle(self, outcome: AccessOutcome) -> Self::Output {
        let row = self.access.model.buffers[self.access.index].ok_or(ResidencyError::Stale)?;
        let close = match outcome {
            AccessOutcome::Success => BufferClose::Complete(self.binding),
            AccessOutcome::Failed | AccessOutcome::Unknown if row.staged => {
                BufferClose::AbortStaging(self.binding)
            }
            // An in-place writer might have changed the only copy. Stop
            // alone cannot validate it. Keep the row for explicit disposal.
            AccessOutcome::Failed | AccessOutcome::Unknown if self.binding.intent.device_writes => {
                BufferClose::HoldWrites(self.binding)
            }
            AccessOutcome::Failed | AccessOutcome::Unknown => BufferClose::Complete(self.binding),
        };
        self.access
            .model
            .retire_buffer(&row.view, close, self.proof)
    }
}

impl AccessReservation for DeviceAccess<'_> {
    fn intent(&self) -> AccessIntent {
        let view = self.model.buffers[self.index].as_ref().unwrap().view;
        AccessIntent {
            request: view.request,
            owner: view.version.principal,
            device: view.target,
            key: view.version.key,
            version: view.version.version,
            generation: view.version.generation,
            lease_generation: view.lease_generation,
            map_generation: view.map_generation,
            layout: view.layout,
            offset: view.offset,
            bytes: view.bytes,
            device_writes: view.mode == AccessMode::ReadWrite,
        }
    }

    fn binding(&self) -> Option<BoundAccess> {
        self.model.buffers[self.index].as_ref().unwrap().binding
    }

    fn try_bind(&mut self, access: BoundAccess) -> bool {
        let record = self.model.buffers[self.index].as_ref().unwrap();
        let view = record.view;
        if record.binding.is_some()
            || record.pins != 0
            || view.state != BufferState::Prepared
            || access.intent != self.intent()
            || access.submit_id == 0
            || access.request_digest == 0
            || access.device_generation == 0
            || access.capability_version == 0
            || access.queue_id == 0
            || access.queue_generation == 0
        {
            return false;
        }
        let Some(version) = self
            .model
            .versions
            .iter()
            .flatten()
            .find(|v| v.kv == view.version)
        else {
            return false;
        };
        if version.state != VersionState::Current
            || version.map_generation != view.map_generation
            || self
                .model
                .access_check(
                    view.lease_generation,
                    view.version,
                    view.offset,
                    view.bytes,
                    if access.intent.device_writes {
                        AccessKind::Write
                    } else {
                        AccessKind::Read
                    },
                )
                .is_err()
        {
            return false;
        }
        self.model.buffers[self.index].as_mut().unwrap().binding = Some(access);
        true
    }
}
