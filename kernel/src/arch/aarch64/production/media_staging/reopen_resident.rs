//! Authenticate each resident redo scope before replay or retirement.

use super::{
    BootLogRecovery, BootPolicy, Disk, Policies, authority, verify_replay_homes, volume, workspace,
};
use cyxia_kernel_core::security::{
    Error,
    boot_epoch_v1::{BootEpochStoreV1, TlsBootPolicy},
    epoch_redo_v0199::EpochBlockIo,
    file_index_v0199::{BLOCK_BYTES as BLOCK, SecurityStateStoreV2},
    file_media_unified_v1::{
        ACL_INODE, BASELINE_SYSTEM_BLOCKS, BOOT_INODE, BUSINESS_INODES, CANONICAL_BUSINESS_START,
        CATALOG_INODE, PROTECTION_INODE, RECEIPTS_INODE, REQUEST_INODE, SECURITY_INODE, SLOT_INODE,
        SNAPSHOT_PROTECTION_BLOCK, catalog_candidate::lifecycle::checkpoint_gc_target,
    },
    file_media_v0199::{BITMAP_START, DATA_START, INODE_START, SuperblockV1},
    file_mount_v1::{Acl, MountEvidence},
    file_structure_v1::{INODE_BYTES, INODES},
    offline_config_v1::Principal,
    recovery_proof_store::RecoveryLocator,
    recovery_v1::{
        RedoTransaction,
        resident::{
            BulkSnapshotReplay, Journal, Record, head_epoch,
            snapshot::ProtectionReplay,
            snapshot_gc::{ExpirationReplay, GcReplay, MAINTENANCE_SLOT, append_checkpoint_delete},
            snapshot_restore::RestoreReplay,
        },
    },
    snapshot_online_age_v1::OnlineAgeReplay,
    snapshot_restore_native_v1::RestartPrefix,
    startup_catalog_v0199::snapshot_authority::SnapshotAuthority,
};

const RECEIPTS: u32 = volume::RECEIPTS_HOME;
const ACL: u32 = RECEIPTS + 7;
const ACL_BYTES: usize = 64;
const BUSINESS_INODE_PAGES: u32 = BUSINESS_INODES / (BLOCK / INODE_BYTES) as u32;
const ACL_PAGES: u32 = (INODES * ACL_BYTES / BLOCK) as u32;
const SYSTEM_RIGHTS: u32 = (1 << 8) | (1 << 9) | (1 << 13);

type Recovered = (SuperblockV1, MountEvidence, BootLogRecovery);

pub(super) fn reconcile(
    disk: &mut Disk,
    checkpoint: SuperblockV1,
    policies: &Policies<'_>,
    snapshots: volume::SnapshotLayout,
    locator: Option<RecoveryLocator>,
    snapshot_authority: Option<SnapshotAuthority>,
) -> Result<Option<Recovered>, Error> {
    let mut raw = [0; BLOCK];
    disk.read(volume::FIRST_LOG_BLOCK, &mut raw)?;
    let Some(epoch) = head_epoch(&raw)? else {
        // Retain the previous boot-only compatibility path for volumes
        // interrupted by older forward retirement of the six-block pair.
        return Ok(None);
    };
    if epoch != checkpoint.log_epoch && epoch.checked_add(1) != Some(checkpoint.log_epoch) {
        return Err(Error::Conflict);
    }
    let expected = volume::read_checkpoint_for(
        disk,
        &mut raw,
        policies.current.config(),
        volume::Checkpoints::Resident,
    )?;
    if checkpoint != expected {
        return Err(Error::Conflict);
    }
    volume::verify_resident_layout(disk, checkpoint, snapshots)?;
    let carrier = locator
        .map(|locator| Carrier::read(disk, locator, &mut raw))
        .transpose()?;
    disk.read(volume::SECURITY_HOME, &mut raw)?;
    let physical = SecurityStateStoreV2::decode(&raw)?;
    disk.read(volume::FIRST_LOG_BLOCK + 1, &mut raw)?;
    // The home is only a classifier. Journal::inspect verifies this header,
    // its ordered image digests and the entire extent before any writes.
    let resume = snapshots.signed_unified()
        && snapshot_authority.is_some()
        && u64::from_le_bytes(raw[40..48].try_into().unwrap()) == u64::from(volume::BOOT_HOME);
    if epoch != checkpoint.log_epoch {
        disk.read((checkpoint.generation & 1) as u32, &mut raw)?;
        let prior = SuperblockV1::decode(&raw)?;
        if physical.last_boot_epoch == 0
            || physical.last_boot_epoch > prior.generation
            || !snapshots.signed_unified() && physical.last_boot_epoch != prior.generation
        {
            return Err(Error::Conflict);
        }
        let policy = resident_policy(policies, &physical, physical.last_boot_epoch)?;
        let mounted = volume::validate_resident_homes_for_layout(
            disk,
            checkpoint,
            physical.last_boot_epoch,
            policy,
            snapshots,
        )?;
        let mut chain = Chain::new(
            prior,
            policies,
            snapshots,
            carrier,
            snapshot_authority,
            true,
            resume,
        );
        // SAFETY: synchronous cold staging alone owns the recovery workspace.
        let verified =
            Journal::inspect(disk, unsafe { workspace() }, checkpoint, Some(prior), |r| {
                chain.observe(r)
            })?;
        if let Some(state) = chain.current {
            let missing_lsns = checkpoint.checkpoint_lsn - verified.evidence().last_commit_lsn;
            if mounted.boot.boot_epoch != state.last_boot_epoch
                || !mounted.security.no_rollback_from(&state)
                || mounted.security.state_generation - state.state_generation > missing_lsns / 3
                || missing_lsns == 0 && mounted.security != state
            {
                return Err(Error::Conflict);
            }
        }
        verified.retire_checkpointed()?;
        return Ok(Some((
            checkpoint,
            mounted,
            BootLogRecovery::RetiredCheckpointed,
        )));
    }
    let boot_pair = if resume {
        None
    } else {
        match authority::recovery_log_for(
            disk,
            checkpoint,
            volume::Checkpoints::Resident,
            |epoch, state| policies.policy_for(state, epoch).map(|_| ()),
        ) {
            Ok(authority::BootLog::Committed(base)) => Some(base),
            // BootPair preparation uses the exact old/new policy path.
            Err(Error::Invalid | Error::Conflict | Error::Stale) => return Ok(None),
            Err(error) => return Err(error),
            Ok(_) => return Err(Error::Conflict),
        }
    };
    let mut chain = Chain::new(
        checkpoint,
        policies,
        snapshots,
        carrier,
        snapshot_authority,
        false,
        resume,
    );
    // Read-only inspection bounds every allowed home in every transaction,
    // including preparations and images overwritten later in the chain.
    let mut journal = Journal::inspect(disk, unsafe { workspace() }, checkpoint, None, |record| {
        chain.observe(record)
    })?;
    if resume && journal.evidence().transactions == 0 {
        if physical.last_boot_epoch == 0
            || physical.last_boot_epoch >= checkpoint.generation
            || chain
                .boot_anchor
                .is_some_and(|boot| !boot.matches(&physical))
            || chain.state.is_some_and(|state| state != physical)
        {
            return Err(Error::Conflict);
        }
        let policy = resident_policy(policies, &physical, physical.last_boot_epoch)?;
        let mounted = volume::validate_resident_homes_for_layout(
            &mut journal.raw_view(),
            checkpoint,
            physical.last_boot_epoch,
            policy,
            snapshots,
        )?;
        let cleared_blocks = journal.discard_uncommitted_start()?;
        return Ok(Some((
            checkpoint,
            mounted,
            BootLogRecovery::DiscardedPreparation { cleared_blocks },
        )));
    }
    let committed = chain.current.ok_or(Error::Conflict)?;
    let base = chain.initial.ok_or(Error::Conflict)?;
    if boot_pair.is_some_and(|verified| verified != base) {
        return Err(Error::Conflict);
    }
    let policy = resident_policy(policies, &base, base.last_boot_epoch)?;
    let old = if resume {
        base
    } else {
        let before = base.last_boot_epoch.checked_sub(1).ok_or(Error::Conflict)?;
        let old_policy = if physical == committed || physical == base {
            BootPolicy::Resident(policy)
        } else {
            policies.policy_for(&physical, before)?
        };
        old_policy.state(before, &base)?
    };
    if !committed.no_rollback_from(&old)
        || physical != committed && physical != base && physical != old
    {
        return Err(Error::Stale);
    }
    verify_replay_homes(&mut journal.raw_view(), &old, &committed)?;

    let (mut next, mut preflight) =
        verify_overlay(&mut journal, &chain, snapshots, policy, &mut raw, None)?;
    if snapshots.signed_unified()
        && chain.snapshot_principal_generation != 0
        && journal.evidence().transactions == 1
        && !journal.evidence().incomplete_tail
    {
        let reclaim = checkpoint_gc_target(&preflight);
        if reclaim.is_some() || ExpirationReplay::can_append(&preflight) {
            let mut rechecked = Chain::new(
                checkpoint,
                policies,
                snapshots,
                chain.carrier.take(),
                snapshot_authority,
                false,
                resume,
            );
            let generation = policy.config().principals()[MAINTENANCE_SLOT].generation;
            journal = journal.append_for_checkpoint(
                |writer| {
                    if let Some(target) = reclaim {
                        volume::append_resident_gc(
                            writer,
                            &preflight,
                            target,
                            policy.config(),
                            |_, _| Ok(()),
                        )?;
                    } else {
                        append_checkpoint_delete(writer, &preflight, generation)?;
                    }
                    Ok(())
                },
                |record| rechecked.observe(record),
            )?;
            chain = rechecked;
            // The same exclusive owner verified this mount immediately before
            // appending to the clean log. Cold recovery still reconstructs the
            // full predecessor from the durable witness.
            (next, preflight) = verify_overlay(
                &mut journal,
                &chain,
                snapshots,
                policy,
                &mut raw,
                Some(&preflight),
            )?;
        }
    }
    let selected = journal.checkpoint(|disk, former| {
        if former != checkpoint {
            return Err(Error::Conflict);
        }
        let mounted = volume::validate_resident_homes_for_layout(
            disk,
            next,
            committed.last_boot_epoch,
            policy,
            snapshots,
        )?;
        if mounted != preflight {
            return Err(Error::Conflict);
        }
        Ok(())
    })?;
    if selected != next {
        return Err(Error::Conflict);
    }
    #[cfg(target_os = "none")]
    {
        let completed = match &chain.bulk {
            BulkSnapshotReplay::None => None,
            BulkSnapshotReplay::Gc(replay) => replay
                .verified_commit()
                .map(|lsn| ("V020_SEC_F_SNAPSHOT_GC_REPLAY", lsn)),
            BulkSnapshotReplay::Expiration(replay) => replay
                .verified_commit()
                .map(|lsn| ("V020_SEC_F_SNAPSHOT_DELETE_REPLAY", lsn)),
            BulkSnapshotReplay::Restore(replay) => replay
                .commit_lsn()
                .map(|lsn| ("V020_SEC_F_SNAPSHOT_RESTORE_REPLAY", lsn)),
        };
        if let Some((label, lsn)) = completed {
            super::super::report(label, committed.last_boot_epoch, lsn, next.generation);
        }
        if let Some(age) = chain.age.committed_age() {
            super::super::report(
                "V020_SEC_F_SNAPSHOT_AGE_REPLAY",
                committed.last_boot_epoch,
                age.online_age_ns,
                age.commit_lsn,
            );
        }
    }
    #[cfg(target_os = "none")]
    if let Some((operation, lsn)) = chain.snapshot_replay.committed_operation() {
        use cyxia_kernel_core::security::file_media_unified_v1::SNAP_OP_FREEZE_SET;
        super::super::report(
            if operation == SNAP_OP_FREEZE_SET {
                "V020_SEC_F_SNAPSHOT_FREEZE_REPLAY"
            } else {
                "V020_SEC_F_SNAPSHOT_OPEN_REPLAY"
            },
            committed.last_boot_epoch,
            lsn,
            next.generation,
        );
    }
    Ok(Some((next, preflight, BootLogRecovery::Replayed)))
}

fn verify_overlay(
    journal: &mut Journal<'_, impl EpochBlockIo>,
    chain: &Chain<'_, '_>,
    snapshots: volume::SnapshotLayout,
    policy: TlsBootPolicy<'_>,
    raw: &mut [u8; BLOCK],
    just_verified: Option<&MountEvidence>,
) -> Result<(SuperblockV1, MountEvidence), Error> {
    let checkpoint = chain.checkpoint;
    let boot_epoch = chain.current.ok_or(Error::Conflict)?.last_boot_epoch;
    let next = SuperblockV1 {
        generation: checkpoint
            .generation
            .checked_add(1)
            .ok_or(Error::Exhausted)?,
        log_epoch: checkpoint
            .log_epoch
            .checked_add(1)
            .ok_or(Error::Exhausted)?,
        checkpoint_lsn: journal.evidence().last_commit_lsn,
        ..checkpoint
    };
    let gc_before = if let BulkSnapshotReplay::Gc(replay) = &chain.bulk {
        replay.verify_raw(&mut journal.raw_view(), raw)?;
        Some(match just_verified {
            Some(mount) => *mount,
            None => volume::validate_resident_homes_for_layout(
                &mut replay.predecessor(journal.view()),
                next,
                boot_epoch,
                policy,
                snapshots,
            )?,
        })
    } else {
        None
    };
    let expiration_before = if let BulkSnapshotReplay::Expiration(replay) = &chain.bulk {
        replay.verify_raw(&mut journal.raw_view(), raw)?;
        Some(match just_verified {
            Some(mount) => *mount,
            None => volume::validate_resident_homes_for_layout(
                &mut replay.predecessor(journal.view()),
                next,
                boot_epoch,
                policy,
                snapshots,
            )?,
        })
    } else {
        None
    };
    let preflight = volume::validate_resident_homes_for_layout(
        &mut journal.view(),
        next,
        boot_epoch,
        policy,
        snapshots,
    )?;
    if let BulkSnapshotReplay::Restore(replay) = &chain.bulk {
        let authority = chain
            .snapshot_authority
            .as_ref()
            .ok_or(Error::Unauthorized)?;
        let intent = authority.restore_intent().ok_or(Error::Unauthorized)?;
        let mounted = preflight.snapshot.as_ref().ok_or(Error::Conflict)?;
        if chain.snapshot_replay.touched() {
            let lsn = replay.commit_lsn().ok_or(Error::Conflict)?;
            let prefix = replay
                .verify_prefix(
                    &mut journal.view(),
                    mounted,
                    &intent.request()?,
                    intent.protection_generation(),
                    chain.snapshot_principal_generation,
                    |home| Ok(volume::resident_history_owns(home)),
                )?
                .ok_or(Error::Conflict)?;
            chain
                .snapshot_replay
                .verify_after_restore(checkpoint, mounted, &prefix, raw)?;
            replay.verify_raw_with_successors(raw, |home, page| {
                journal.read_raw_home_with_successor(home, lsn, page)
            })?;
        } else {
            replay.verify_raw(&mut journal.raw_view(), raw)?;
            replay.verify(
                &mut journal.view(),
                mounted,
                &intent.request()?,
                intent.protection_generation(),
                chain.snapshot_principal_generation,
                |home| Ok(volume::resident_history_owns(home)),
            )?;
        }
    } else {
        chain.snapshot_replay.verify(
            &mut journal.raw_view(),
            checkpoint,
            preflight.snapshot.as_ref(),
            raw,
            chain.file_changed_before_protection,
        )?;
    }
    if chain.age.touched() {
        journal.raw_view().read(SNAPSHOT_PROTECTION_BLOCK, raw)?;
        chain
            .age
            .verify(raw, preflight.snapshot.as_ref().ok_or(Error::Conflict)?)?;
    }
    if let (BulkSnapshotReplay::Gc(replay), Some(before)) = (&chain.bulk, gc_before) {
        replay.verify_transition(&before, &preflight, checkpoint.checkpoint_lsn)?;
    }
    let maintenance_generation = policy.config().principals()[MAINTENANCE_SLOT].generation;
    if let (BulkSnapshotReplay::Expiration(replay), Some(before)) = (&chain.bulk, expiration_before)
    {
        replay.verify_transition(
            &mut journal.raw_view(),
            &before,
            &preflight,
            maintenance_generation,
        )?;
    }
    if Some(preflight.security) != chain.current
        || chain.file_changed
            && !chain.snapshot_replay.touched()
            && !preflight.permits_replay_of_file_writes()
    {
        return Err(Error::Conflict);
    }
    if snapshots.signed_unified() {
        journal.check_home_targets(|home| {
            if home >= CANONICAL_BUSINESS_START && volume::resident_history_owns(home) {
                return Err(Error::Unauthorized);
            }
            Ok(())
        })?;
    }
    volume::verify_resident_receipt_commits(checkpoint, |slot, receipt| {
        journal.verify_receipt(RECEIPTS, slot, receipt)
    })?;
    Ok((next, preflight))
}

fn resident_policy<'a>(
    policies: &Policies<'a>,
    state: &SecurityStateStoreV2,
    epoch: u64,
) -> Result<TlsBootPolicy<'a>, Error> {
    match policies.policy_for(state, epoch)? {
        BootPolicy::Resident(policy) => Ok(policy),
        #[cfg(not(cyxia_startup_catalog))]
        BootPolicy::Staging(_) => Err(Error::Conflict),
    }
}

struct Carrier {
    locator: RecoveryLocator,
    inode: [u8; INODE_BYTES],
    acl: [u8; ACL_BYTES],
}

impl Carrier {
    fn read(
        io: &mut impl EpochBlockIo,
        locator: RecoveryLocator,
        raw: &mut [u8; BLOCK],
    ) -> Result<Self, Error> {
        let (block, offset) = locate(locator.inode_slot(), INODE_START, INODE_BYTES);
        io.read(block, raw)?;
        let inode = raw[offset..offset + INODE_BYTES].try_into().unwrap();
        let (block, offset) = locate(locator.inode_slot(), ACL, ACL_BYTES);
        io.read(block, raw)?;
        let acl: [u8; ACL_BYTES] = raw[offset..offset + ACL_BYTES].try_into().unwrap();
        locator.verify_file_metadata(&inode, &acl)?;
        Ok(Self {
            locator,
            inode,
            acl,
        })
    }

    fn authorize(&self, block: u32, contents: &[u8; BLOCK]) -> Result<(), Error> {
        if self.locator.physical_blocks().contains(&block) {
            return Err(Error::Unauthorized);
        }
        for (base, entry) in [(INODE_START, &self.inode[..]), (ACL, &self.acl[..])] {
            let (home, offset) = locate(self.locator.inode_slot(), base, entry.len());
            if block == home && contents[offset..offset + entry.len()] != *entry {
                return Err(Error::Unauthorized);
            }
        }
        let page_bits = 8 * BLOCK as u32;
        for carrier in self.locator.physical_blocks() {
            let bit = (carrier % page_bits) as usize;
            if block == BITMAP_START + carrier / page_bits
                && contents[bit / 8] & (1 << (bit % 8)) == 0
            {
                return Err(Error::Unauthorized);
            }
        }
        Ok(())
    }
}

fn locate(inode: u32, first: u32, bytes: usize) -> (u32, usize) {
    let at = inode as usize * bytes;
    (first + (at / BLOCK) as u32, at % BLOCK)
}

struct Chain<'a, 'p> {
    checkpoint: SuperblockV1,
    policies: &'p Policies<'a>,
    unified: bool,
    carrier: Option<Carrier>,
    retiring: bool,
    resume: bool,
    tx: Option<RedoTransaction>,
    boot_anchor: Option<BootEpochStoreV1>,
    initial: Option<SecurityStateStoreV2>,
    current: Option<SecurityStateStoreV2>,
    state: Option<SecurityStateStoreV2>,
    images: u32,
    file_change: bool,
    file_changed: bool,
    file_changed_before_protection: bool,
    snapshot_replay: ProtectionReplay,
    restarts: RestartPrefix,
    bulk: BulkSnapshotReplay,
    age: OnlineAgeReplay,
    snapshot_authority: Option<SnapshotAuthority>,
    snapshot_principal_generation: u64,
}

impl<'a, 'p> Chain<'a, 'p> {
    fn new(
        checkpoint: SuperblockV1,
        policies: &'p Policies<'a>,
        snapshots: volume::SnapshotLayout,
        carrier: Option<Carrier>,
        snapshot_authority: Option<SnapshotAuthority>,
        retiring: bool,
        resume: bool,
    ) -> Self {
        Self {
            checkpoint,
            policies,
            unified: snapshots.signed_unified(),
            carrier,
            retiring,
            resume,
            tx: None,
            boot_anchor: None,
            initial: None,
            current: None,
            state: None,
            images: 0,
            file_change: false,
            file_changed: false,
            file_changed_before_protection: false,
            snapshot_replay: ProtectionReplay::default(),
            restarts: RestartPrefix::default(),
            bulk: BulkSnapshotReplay::default(),
            age: OnlineAgeReplay::default(),
            snapshot_authority,
            snapshot_principal_generation: 0,
        }
    }

    fn observe(&mut self, record: Record<'_>) -> Result<(), Error> {
        match record {
            Record::Begin(tx) => {
                if self.current.is_none() && tx.log_blocks != authority::BOOT_LOG_BLOCKS {
                    return Err(Error::Conflict);
                }
                self.images = 0;
                self.state = None;
                self.file_change = false;
                self.tx = Some(tx);
            }
            Record::Image { home, contents } => {
                let tx = self.tx.ok_or(Error::Conflict)?;
                match self.current {
                    None => self.boot_image(home, contents)?,
                    Some(_)
                        if self.unified
                            && (self.age.touched() || OnlineAgeReplay::starts(tx, home)) =>
                    {
                        if !matches!(self.bulk, BulkSnapshotReplay::None)
                            || !self.allows_maintenance(tx, self.age.awaiting_effect())
                        {
                            return Err(Error::Unauthorized);
                        }
                        self.age.image(tx, self.images, home, contents)?;
                    }
                    Some(boot)
                        if self.unified
                            && (matches!(&self.bulk, BulkSnapshotReplay::Restore(replay) if !replay.complete())
                                || RestoreReplay::starts(tx, home)) =>
                    {
                        let intended = self
                            .snapshot_authority
                            .as_ref()
                            .and_then(SnapshotAuthority::restore_intent)
                            .is_some_and(|intent| intent.boot_epoch() == boot.last_boot_epoch);
                        if !intended
                            || self.snapshot_principal_generation == 0
                            || self.file_changed
                            || self.snapshot_replay.touched()
                        {
                            return Err(Error::Unauthorized);
                        }
                        if let Some(carrier) = &self.carrier {
                            carrier.authorize(home, contents)?;
                        }
                        if matches!(&self.bulk, BulkSnapshotReplay::None) {
                            self.bulk = BulkSnapshotReplay::Restore(RestoreReplay::after_restarts(
                                self.restarts,
                            ));
                        }
                        let BulkSnapshotReplay::Restore(replay) = &mut self.bulk else {
                            return Err(Error::Unauthorized);
                        };
                        replay.image(tx, self.images, home, contents, self.checkpoint)?;
                    }
                    Some(_)
                        if self.unified
                            && (matches!(&self.bulk, BulkSnapshotReplay::Gc(_))
                                || GcReplay::starts(tx, home)) =>
                    {
                        if !self
                            .allows_maintenance(tx, matches!(&self.bulk, BulkSnapshotReplay::Gc(_)))
                        {
                            return Err(Error::Unauthorized);
                        }
                        if matches!(&self.bulk, BulkSnapshotReplay::None) {
                            self.bulk = BulkSnapshotReplay::Gc(GcReplay::default());
                        }
                        let BulkSnapshotReplay::Gc(replay) = &mut self.bulk else {
                            return Err(Error::Unauthorized);
                        };
                        replay.image(tx, self.images, home, contents)?;
                    }
                    Some(_)
                        if self.unified
                            && (matches!(&self.bulk, BulkSnapshotReplay::Expiration(_))
                                || ExpirationReplay::starts(tx, home)) =>
                    {
                        if !self.allows_maintenance(
                            tx,
                            matches!(&self.bulk, BulkSnapshotReplay::Expiration(_)),
                        ) {
                            return Err(Error::Unauthorized);
                        }
                        if matches!(&self.bulk, BulkSnapshotReplay::None) {
                            self.bulk = BulkSnapshotReplay::Expiration(ExpirationReplay::default());
                        }
                        let BulkSnapshotReplay::Expiration(replay) = &mut self.bulk else {
                            return Err(Error::Unauthorized);
                        };
                        replay.image(tx, self.images, home, contents)?;
                    }
                    Some(current)
                        if home == volume::SECURITY_HOME
                            && tx.log_blocks == 4
                            && !self.snapshot_replay.in_progress() =>
                    {
                        let next = SecurityStateStoreV2::decode(contents)?;
                        // An incomplete tail cannot have a following witness.
                        self.restarts = self.restarts.after_restart(current, next)?;
                        self.snapshot_replay.role_restart()?;
                        self.state = Some(next);
                    }
                    Some(_)
                        if self.unified
                            && (self.snapshot_replay.in_progress()
                                || ProtectionReplay::is_snapshot_home(home)) =>
                    {
                        if self.snapshot_principal_generation == 0
                            || matches!(&self.bulk, BulkSnapshotReplay::Restore(replay)
                                if !replay.complete() || !replay.has_full_inode_witness())
                        {
                            return Err(Error::Unauthorized);
                        }
                        self.snapshot_replay.image(
                            tx,
                            self.images,
                            home,
                            contents,
                            self.snapshot_principal_generation,
                        )?;
                    }
                    Some(_) => {
                        if !self.snapshot_replay.allows_file_replay()
                            || matches!(&self.bulk, BulkSnapshotReplay::Restore(_))
                                && !self.snapshot_replay.has_committed_open()
                        {
                            return Err(Error::Unauthorized);
                        }
                        self.file_image(home, contents)?;
                    }
                }
                self.images += 1;
            }
            Record::End { committed } => {
                self.bulk.finish(committed)?;
                self.age.finish(committed)?;
                self.snapshot_replay.finish(committed, self.retiring)?;
                if committed {
                    if self.current.is_none() {
                        if self.images != 2 {
                            return Err(Error::Conflict);
                        }
                        self.initial = Some(self.state.ok_or(Error::Conflict)?);
                    }
                    self.current = self.state.or(self.current);
                    self.file_changed |= self.file_change;
                    if !self.snapshot_replay.touched() {
                        self.file_changed_before_protection |= self.file_change;
                    }
                }
                self.tx = None;
            }
        }
        Ok(())
    }

    fn allows_maintenance(&self, tx: RedoTransaction, continuing: bool) -> bool {
        !self.file_changed
            && !self.snapshot_replay.touched()
            && !matches!(&self.bulk, BulkSnapshotReplay::Restore(_))
            && self.snapshot_principal_generation != 0
            && (continuing
                || tx.first_log_block == volume::FIRST_LOG_BLOCK + authority::BOOT_LOG_BLOCKS)
    }

    fn boot_image(&mut self, home: u32, contents: &[u8; BLOCK]) -> Result<(), Error> {
        match (self.resume, self.images, home) {
            (false, 0, volume::SECURITY_HOME) | (true, 1, volume::SECURITY_HOME) => {
                let state = SecurityStateStoreV2::decode(contents)?;
                let epoch = state.last_boot_epoch;
                if epoch == 0
                    || epoch > self.checkpoint.generation
                    || self.resume
                        && (epoch == self.checkpoint.generation
                            || !self.boot_anchor.is_some_and(|boot| boot.matches(&state)))
                    || !self.unified && epoch != self.checkpoint.generation
                {
                    return Err(Error::Conflict);
                }
                let policy = self.policies.policy_for(&state, epoch)?;
                self.snapshot_principal_generation = self
                    .snapshot_authority
                    .zip(policy.config())
                    .and_then(|(authority, config)| authority.replay_principal(config).ok())
                    .map_or(0, |principal| principal.generation);
                if self.resume && self.snapshot_principal_generation == 0 {
                    return Err(Error::Unauthorized);
                }
                self.state = Some(state);
            }
            (true, 0, volume::BOOT_HOME) => {
                let boot = BootEpochStoreV1::decode(contents)?;
                if boot.fs_uuid != self.checkpoint.fs_uuid
                    || boot.boot_epoch == 0
                    || boot.boot_epoch >= self.checkpoint.generation
                {
                    return Err(Error::Conflict);
                }
                self.boot_anchor = Some(boot);
            }
            (false, 1, volume::BOOT_HOME) => {
                if !BootEpochStoreV1::decode(contents)?.matches(&self.state.ok_or(Error::Conflict)?)
                {
                    return Err(Error::Conflict);
                }
            }
            _ => return Err(Error::Conflict),
        }
        Ok(())
    }

    fn file_image(&mut self, home: u32, contents: &[u8; BLOCK]) -> Result<(), Error> {
        if let Some(carrier) = &self.carrier {
            carrier.authorize(home, contents)?;
        }
        if (RECEIPTS..ACL).contains(&home) {
            return Ok(());
        }
        self.file_change = true;
        if (BITMAP_START..INODE_START).contains(&home) {
            return self.bitmap(home, contents);
        }
        if (ACL..ACL + ACL_PAGES).contains(&home) {
            return self.acl(home, contents);
        }
        if (INODE_START..INODE_START + BUSINESS_INODE_PAGES).contains(&home)
            || home >= CANONICAL_BUSINESS_START
        {
            return Ok(());
        }
        // Boot, SecurityState, immutable inode rows, and the four snapshot
        // objects have their own protected owners.
        Err(Error::Unauthorized)
    }

    fn bitmap(&self, home: u32, contents: &[u8; BLOCK]) -> Result<(), Error> {
        if home != BITMAP_START {
            return Ok(());
        }
        let limit = if self.unified {
            CANONICAL_BUSINESS_START
        } else {
            DATA_START + BASELINE_SYSTEM_BLOCKS
        } as usize;
        for bit in 0..CANONICAL_BUSINESS_START as usize {
            if (contents[bit / 8] & (1 << (bit % 8)) != 0) != (bit < limit) {
                return Err(Error::Unauthorized);
            }
        }
        Ok(())
    }

    fn acl(&self, home: u32, contents: &[u8; BLOCK]) -> Result<(), Error> {
        let first = (home - ACL) as usize * BLOCK / ACL_BYTES;
        let owner = self
            .policies
            .current
            .config()
            .ok_or(Error::Unauthorized)?
            .principals()[0];
        for (offset, entry) in contents.chunks_exact(ACL_BYTES).enumerate() {
            let slot = (first + offset) as u16;
            if u32::from(slot) < BUSINESS_INODES {
                continue;
            }
            let live = matches!(
                slot,
                BOOT_INODE | RECEIPTS_INODE | ACL_INODE | SECURITY_INODE
            ) || self.unified
                && matches!(
                    slot,
                    CATALOG_INODE | SLOT_INODE | REQUEST_INODE | PROTECTION_INODE
                );
            let expected = Acl {
                inode_id: u32::from(slot),
                state: u32::from(live),
                inode_generation: u64::from(live),
                principal: if live {
                    owner
                } else {
                    Principal {
                        id: 0,
                        generation: 0,
                    }
                },
                owner_rights: 0,
                system_rights: if live { SYSTEM_RIGHTS } else { 0 },
                acl_generation: u64::from(live),
                parent: 0,
            };
            if Acl::decode(entry)? != expected {
                return Err(Error::Unauthorized);
            }
        }
        Ok(())
    }
}
