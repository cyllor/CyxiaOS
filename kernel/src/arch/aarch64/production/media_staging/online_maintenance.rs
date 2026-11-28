//! Live checkpoint owner for protected retention and block reclamation.

use super::super::{recovery, signed_resident::report_recovery};
use super::{
    RuntimeJournal, SignedResidentBoot, TlsBootPolicy, role_restart::RestartJournal, volume,
};
use cyxia_kernel_core::security::{
    Error,
    epoch_redo_v0199::EpochBlockIo,
    file_index_v0199::BLOCK_BYTES,
    file_media_unified_v1::{
        catalog_candidate::lifecycle::checkpoint_gc_target, protection_candidate::RestorePhase,
    },
    file_mount_v1::MountEvidence,
    recovery_v1::{
        RedoImage, RedoWriter,
        resident::snapshot_gc::{
            ExpirationReplay, MAINTENANCE_SLOT, append_checkpoint_delete_quiesced,
        },
    },
    snapshot_online_age_v1::{ONLINE_AGE_QUANTUM_NS, advance_online_age},
    startup_catalog_v0199::snapshot_authority::SnapshotAuthority,
};

#[derive(Clone, Copy)]
pub(in super::super) enum OnlineMaintenance {
    Age { elapsed_ns: u64 },
    Delete,
    Gc,
}

impl OnlineMaintenance {
    fn due(mounted: &MountEvidence, elapsed_ns: u64, may_delete: bool) -> Option<Self> {
        let snapshot = mounted.snapshot.as_ref()?;
        let protection = snapshot.protection?;
        if protection.restore_phase != RestorePhase::Idle || mounted.receipts.unresolved != 0 {
            return None;
        }
        if checkpoint_gc_target(mounted).is_some() {
            Some(Self::Gc)
        } else if may_delete && ExpirationReplay::can_append_quiesced(mounted) {
            Some(Self::Delete)
        } else if elapsed_ns >= ONLINE_AGE_QUANTUM_NS {
            Some(Self::Age { elapsed_ns })
        } else {
            None
        }
    }
}

impl SignedResidentBoot {
    pub(in super::super) fn online_snapshot_work(
        &self,
        elapsed_ns: u64,
        may_delete: bool,
    ) -> Option<OnlineMaintenance> {
        OnlineMaintenance::due(self.current_runtime_mount().ok()?, elapsed_ns, may_delete)
    }

    /// Serialize against role restarts and CPU3 FILE work before borrowing
    /// the single metered block owner. An unproven outcome closes the live
    /// view and prevents any new journal mutation until cold reconciliation.
    pub(in super::super) fn maintain_online_snapshots(
        &mut self,
        authority: SnapshotAuthority,
        action: OnlineMaintenance,
        checkpoint: &mut dyn FnMut() -> Result<(), Error>,
    ) -> Result<bool, Error> {
        authority.replay_principal(&self.config)?;
        if self.restarts.pending() {
            return Err(Error::Busy);
        }
        let epoch = self.policy()?.boot_epoch();
        let runtime = self.runtime.as_mut().ok_or(Error::Unauthorized)?;
        if runtime.maintenance_faulted || !runtime.layout.signed_unified() {
            return Err(Error::Unknown);
        }
        if runtime.mounted.boot.boot_epoch != epoch
            || !runtime.mounted.boot.matches(&runtime.mounted.security)
        {
            return Err(Error::Stale);
        }
        let policy = TlsBootPolicy::new(&self.config, runtime.key_manifest)?;
        recovery::with_epoch_io(checkpoint, |io| {
            #[cfg(cyxia_file_read_client)]
            let fence = super::super::signed_business::file_snapshot_maintenance(&runtime.mounted)?;
            let result = runtime
                .maintain(io, &mut self.restarts, policy, action)
                .and_then(|effect| {
                    #[cfg(cyxia_file_read_client)]
                    fence.release(&runtime.mounted)?;
                    if let Some((label, b, c)) = effect {
                        report_recovery(label, epoch, b, c);
                    }
                    Ok(effect.is_some())
                });
            if result.is_err() {
                runtime.maintenance_faulted = true;
            }
            result
        })
    }
}

impl RuntimeJournal {
    #[inline(never)]
    fn maintain(
        &mut self,
        io: &mut impl EpochBlockIo,
        restarts: &mut RestartJournal,
        policy: TlsBootPolicy<'_>,
        action: OnlineMaintenance,
    ) -> Result<Option<(&'static str, u64, u64)>, Error> {
        let epoch = self.mounted.boot.boot_epoch;
        let writer = RedoWriter::resume_exclusive(io, self.workspace, self.checkpoint)?;
        // The typed maintenance families have isolated prefixes. Finish any
        // earlier protection or FILE operations before assigning their extent.
        if writer.evidence().ok_or(Error::Unknown)?.transactions != 1 {
            self.rollover(io, restarts, policy)?;
        }
        let mut writer = RedoWriter::resume_exclusive(io, self.workspace, self.checkpoint)?;
        let (label, value) = match action {
            OnlineMaintenance::Age { elapsed_ns } => {
                let Some(age) = advance_online_age(
                    &mut writer,
                    &mut self.mounted,
                    epoch,
                    elapsed_ns,
                    &mut [0; BLOCK_BYTES],
                )?
                else {
                    return Ok(None);
                };
                ("V020_G1_ONLINE_AGE", age.online_age_ns)
            }
            OnlineMaintenance::Delete => {
                let generation = policy.config().principals()[MAINTENANCE_SLOT].generation;
                if !append_checkpoint_delete_quiesced(
                    &mut writer,
                    &self.mounted,
                    generation,
                    || Ok(()),
                )? {
                    return Ok(None);
                }
                ("V020_G1_ONLINE_DELETE", 0)
            }
            OnlineMaintenance::Gc => {
                let Some(target) = checkpoint_gc_target(&self.mounted) else {
                    return Ok(None);
                };
                let released = volume::append_resident_gc(
                    &mut writer,
                    &self.mounted,
                    target,
                    policy.config(),
                    |_, _| Ok(()),
                )?;
                ("V020_G1_ONLINE_GC", u64::from(released))
            }
        };
        self.rollover(io, restarts, policy)?;
        let lsn = self.checkpoint.checkpoint_lsn;
        let effect = match action {
            OnlineMaintenance::Age { .. } => (label, value, lsn),
            OnlineMaintenance::Delete => {
                let catalog = self
                    .mounted
                    .snapshot
                    .and_then(|s| s.catalog)
                    .ok_or(Error::Conflict)?;
                (label, lsn, catalog.generation)
            }
            OnlineMaintenance::Gc => (label, lsn, value),
        };
        Ok(Some(effect))
    }

    #[inline(never)]
    fn rollover(
        &mut self,
        io: &mut impl EpochBlockIo,
        restarts: &mut RestartJournal,
        policy: TlsBootPolicy<'_>,
    ) -> Result<(), Error> {
        let preflight = &self.mounted;
        let writer = RedoWriter::resume_exclusive(io, self.workspace, self.checkpoint)?;
        let (selected, mut mounted) = writer.checkpoint_resident(|disk, next| {
            let recovered = volume::validate_resident_homes_for_layout(
                disk,
                next,
                preflight.boot.boot_epoch,
                policy,
                self.layout,
            )?;
            if recovered.boot != preflight.boot || recovered.security != preflight.security {
                return Err(Error::Stale);
            }
            Ok(recovered)
        })?;
        volume::verify_checkpointed_allocation(io, selected, &mounted)?;
        mounted.retain_snapshot_writes(preflight)?;
        let mut raw = [0; BLOCK_BYTES];
        if volume::read_checkpoint_for(
            io,
            &mut raw,
            Some(policy.config()),
            volume::Checkpoints::Resident,
        )? != selected
        {
            return Err(Error::Conflict);
        }
        // The next extent uses the exact already-confirmed BootEpoch pair.
        // Boot first identifies a same-boot anchor, distinct from the
        // security-first transaction that allocates a new BootEpoch.
        let boot = mounted.boot.encode()?;
        let security = mounted.security.encode()?;
        let mut writer = RedoWriter::resume_exclusive(io, self.workspace, selected)?;
        writer.append(
            writer.prepare(2)?,
            &[
                RedoImage {
                    home: volume::BOOT_HOME,
                    contents: &boot,
                },
                RedoImage {
                    home: volume::SECURITY_HOME,
                    contents: &security,
                },
            ],
            |_| Ok(()),
        )?;
        restarts.rebind_checkpoint(selected, &raw)?;
        self.checkpoint = selected;
        self.mounted = mounted;
        Ok(())
    }
}
