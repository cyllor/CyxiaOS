//! Protected D2 endpoint for the signed resident Supervisor.

use super::super::{E_AUTH, EFAULT, copy_window::VerifiedSpan};
use super::{
    ConfirmedBootPolicy, NativeRoleManifest, ROLE_COUNT, RoleRecovery, SignedCaller, Task,
    WINDOW_NS,
    media_staging::{self, OnlineMaintenance},
    registered_role_abi, report_recovery,
};
use cyxia_kernel_core::{
    control_plane::{Identity, control_rpc_v1::Error as RpcError, role_manifest_v0199::Role},
    security::{
        Error,
        file_media_unified_v1::{
            SNAP_CONTROL_CACHE_KIB, SNAP_MAX_REPLY_BYTES, SNAP_MAX_REQUEST_BYTES, SUPER_BYTES,
        },
        file_mount_v1::MountedSnapshots,
        file_service_v4::{REPLY_HEADER, REQUEST_HEADER},
        snapshot_online_age_v1::ONLINE_AGE_QUANTUM_NS,
        snapshot_protection_tx_v1::{freeze_set, open_writes},
        snapshot_request_store_v1::RequestRecord,
        snapshot_restore_native_v1::{self, StartupRestore},
        snapshot_service_v4::{FILE_REQ_KEY_BYTES, Operation, SnapshotRequest, encode_reply},
        startup_catalog_v0199::snapshot_authority::SnapshotAuthority,
    },
};

const FREEZE_WIRE_BYTES: usize = REQUEST_HEADER + FILE_REQ_KEY_BYTES + 16;
const OPEN_WIRE_BYTES: usize = REQUEST_HEADER + FILE_REQ_KEY_BYTES + 8 + 48;

struct QueuedProtection {
    bytes: [u8; OPEN_WIRE_BYTES],
    len: usize,
    selector: u64,
    actor: Identity,
    root: u64,
    index: usize,
}

struct Completion {
    digest: [u8; 32],
    result: Result<RequestRecord, Error>,
}

pub(super) struct SnapshotEndpoint {
    grant: SnapshotAuthority,
    endpoint: u64,
    file_generation: u64,
    reported: bool,
    pending: Option<QueuedProtection>,
    completion: Option<Completion>,
    restore: StartupRestore,
    age_origin_ns: Option<u64>,
    maintenance_after_ns: u64,
    expiration_after_ns: u64,
    #[cfg(cyxia_file_read_client)]
    publish_write_gate: Option<(u64, u64)>,
}

const _: () = assert!(
    core::mem::size_of::<SnapshotEndpoint>() + core::mem::size_of::<MountedSnapshots>()
        <= SNAP_CONTROL_CACHE_KIB as usize * 1024
);

impl SnapshotEndpoint {
    pub(super) fn bind(
        grant: SnapshotAuthority,
        policy: &ConfirmedBootPolicy<'_>,
    ) -> Result<Self, Error> {
        Ok(Self {
            endpoint: grant.protection_endpoint(policy)?,
            file_generation: policy.file_service_generation()?,
            grant,
            reported: false,
            pending: None,
            completion: None,
            restore: if grant
                .restore_intent()
                .is_some_and(|intent| intent.boot_epoch() == policy.boot_epoch())
            {
                StartupRestore::Pending
            } else {
                StartupRestore::Inactive
            },
            age_origin_ns: None,
            maintenance_after_ns: 0,
            expiration_after_ns: 0,
            #[cfg(cyxia_file_read_client)]
            publish_write_gate: None,
        })
    }

    pub(super) fn startup_endpoint(&self, role: Role) -> u64 {
        if role == Role::Supervisor {
            self.endpoint
        } else {
            0
        }
    }

    pub(super) fn recognizes(endpoint: u64) -> bool {
        SnapshotAuthority::is_protection_endpoint(endpoint)
    }

    pub(super) fn dispatch(
        &mut self,
        caller: &SignedCaller,
        call: [u64; 6],
        policy: &ConfirmedBootPolicy<'_>,
    ) -> i64 {
        self.admit(caller, call, policy)
            .unwrap_or_else(|error| error)
    }

    fn admit(
        &mut self,
        caller: &SignedCaller,
        [endpoint, src, len, selector, dst, cap]: [u64; 6],
        policy: &ConfirmedBootPolicy<'_>,
    ) -> Result<i64, i64> {
        if !Self::recognizes(endpoint)
            || caller.member.role != Role::Supervisor
            || !caller.registered()
        {
            return Err(E_AUTH);
        }
        if policy.file_service_generation() != Ok(self.file_generation) {
            return Err(RpcError::Stale as i64);
        }
        let len = usize::try_from(len).map_err(|_| RpcError::Format as i64)?;
        if !(REQUEST_HEADER..=SNAP_MAX_REQUEST_BYTES).contains(&len) {
            return Err(RpcError::Format as i64);
        }
        let cap = usize::try_from(cap).map_err(|_| EFAULT)?;
        if !(REPLY_HEADER..=SNAP_MAX_REPLY_BYTES).contains(&cap) {
            return Err(EFAULT);
        }
        let input = VerifiedSpan::verify_signed(caller, src, len, false)?;
        let output = VerifiedSpan::verify_signed(caller, dst, cap, true)?;
        let src_end = src.checked_add(len as u64).ok_or(EFAULT)?;
        let dst_end = dst.checked_add(cap as u64).ok_or(EFAULT)?;
        if src < dst_end && dst < src_end {
            return Err(EFAULT);
        }
        let mut wire = [0; SNAP_MAX_REQUEST_BYTES];
        input.copy_in(&mut wire[..len])?;
        let request =
            SnapshotRequest::decode(&wire[..len], selector).map_err(|error| error.errno())?;
        if cap < request.reply_bound() {
            return Err(EFAULT);
        }
        let (binding, _) = self
            .grant
            .authorize_protection(policy, caller.member.actor, endpoint, selector, &request)
            .map_err(errno)?;
        if !self.reported {
            self.reported = true;
            report_recovery(
                "V020_G1_SNAPSHOT_PROTECTION_AUTH",
                policy.boot_epoch(),
                binding.service_generation,
                u64::from(request.op),
            );
        }
        let expected = match request.operation {
            Operation::FreezeSet { .. } => FREEZE_WIRE_BYTES,
            Operation::OpenWrites { .. } => OPEN_WIRE_BYTES,
            _ => return Err(RpcError::Again as i64),
        };
        if len != expected {
            return Err(RpcError::Format as i64);
        }
        let digest = request.digest().map_err(errno)?;
        if let Some(done) = self
            .completion
            .as_ref()
            .filter(|done| done.digest == digest)
        {
            match done.result {
                Ok(receipt) => {
                    let mut response = [0; REPLY_HEADER + 16];
                    let length = encode_reply(
                        &request,
                        &receipt.reply(binding.service_generation, false),
                        &mut response,
                    )
                    .map_err(errno)?;
                    if !output.copy_out_and_check(&response[..length])? {
                        return Err(EFAULT);
                    }
                    return Ok(length as i64);
                }
                Err(error) => {
                    self.completion = None;
                    return Err(errno(error));
                }
            }
        }
        if self.pending.is_none() {
            self.pending = Some(QueuedProtection {
                bytes: wire[..OPEN_WIRE_BYTES].try_into().unwrap(),
                len,
                selector,
                actor: caller.member.actor,
                root: caller.root_asid(),
                index: caller.index,
            });
        }
        Err(RpcError::Again as i64)
    }

    pub(super) fn control_pending(&self) -> bool {
        #[cfg(cyxia_file_read_client)]
        if self.publish_write_gate.is_some() {
            return true;
        }
        self.restore == StartupRestore::Pending || self.pending.is_some()
    }

    pub(super) fn pending(&mut self, boot: &media_staging::SignedResidentBoot, now: u64) -> bool {
        self.age_origin_ns.get_or_insert(now);
        self.control_pending() || self.maintenance_work(boot, now).is_some()
    }

    fn maintenance_work(
        &self,
        boot: &media_staging::SignedResidentBoot,
        now: u64,
    ) -> Option<OnlineMaintenance> {
        if now < self.maintenance_after_ns {
            return None;
        }
        boot.online_snapshot_work(
            now.checked_sub(self.age_origin_ns?)?,
            now >= self.expiration_after_ns,
        )
    }

    pub(super) fn advance(
        &mut self,
        boot: &mut media_staging::SignedResidentBoot,
        manifest: &NativeRoleManifest,
        tasks: &[Task; ROLE_COUNT],
        now: u64,
        checkpoint: &mut dyn FnMut() -> Result<(), Error>,
    ) -> Result<(), Error> {
        #[cfg(cyxia_file_read_client)]
        if self.publish_write_gate.is_some() {
            checkpoint()?;
            return self.publish_writes(boot, checkpoint);
        }
        if self.restore == StartupRestore::Pending {
            checkpoint()?;
            return self.advance_restore(boot, checkpoint);
        }
        if self.pending.is_none() {
            return self.maintain(boot, now, checkpoint);
        }
        // A failed preflight checkpoint has not consumed any owner work.
        // Keep the accepted call in custody so the next turn can retry it.
        checkpoint()?;
        let Some(call) = self.pending.take() else {
            return Err(Error::Conflict);
        };
        let member = manifest.members[call.index];
        if !matches!(tasks[call.index].recovery, RoleRecovery::Live)
            || member.actor != call.actor
            || registered_role_abi(call.index, member, call.root).is_none()
        {
            return Err(Error::Stale);
        }
        let request = SnapshotRequest::decode(&call.bytes[..call.len], call.selector)
            .map_err(|_| Error::Invalid)?;
        let digest = request.digest()?;
        let (binding, grant) = self.grant.authorize_protection(
            &boot.policy()?,
            call.actor,
            self.endpoint,
            call.selector,
            &request,
        )?;
        // Authorization uses the current policy. A queued call still belongs
        // to the FILE generation that accepted it, even after a deferred turn.
        if binding.service_generation != self.file_generation {
            return Err(Error::Stale);
        }
        #[cfg(feature = "v020-production-g1-shared-io-load")]
        let _io_scope = {
            use super::super::super::scratch_blk::g1_shared_io::{self, Owner};
            let owner = if matches!(request.operation, Operation::OpenWrites { .. }) {
                Owner::OpenWrites
            } else {
                Owner::Other
            };
            g1_shared_io::scope(owner)
        };
        let acquired = boot.with_runtime_writer(checkpoint, |writer, mount, _| {
            let mut pages = [[0; SUPER_BYTES]; 2];
            let current_log_epoch = writer
                .evidence()
                .ok_or(Error::Unknown)?
                .superblock
                .log_epoch;
            let record = match request.operation {
                Operation::FreezeSet { .. } => {
                    #[cfg(cyxia_file_read_client)]
                    let prior = mount.snapshot.and_then(|snapshot| snapshot.protection);
                    freeze_set(writer, mount, binding, grant, &request, &mut pages, |_| {
                        #[cfg(cyxia_file_read_client)]
                        if let Some(prior) = prior {
                            super::super::signed_business::file_snapshot_writes(
                                binding.boot_epoch,
                                prior.live_view_epoch,
                                false,
                            )?;
                        }
                        Ok(())
                    })
                }
                Operation::OpenWrites { .. } => {
                    open_writes(writer, mount, binding, grant, &request, &mut pages, |_| {
                        Ok(())
                    })
                }
                _ => Err(Error::Invalid),
            };
            Ok(record.map(|record| (record, mount.writes_open(), current_log_epoch)))
        });
        // A pending role restart can defer writer acquisition. Only this
        // outer Busy is pre-effect. Keep the exact request and prior receipt
        // until another paid turn can revalidate the holder and try again.
        let result = match acquired {
            Err(Error::Busy) => {
                self.pending = Some(call);
                return Ok(());
            }
            Err(error) => Err(error),
            Ok(operation) => operation,
        };
        if let Ok((record, write_qualified, log_epoch)) = result
            && record.state.terminal()
        {
            report_recovery(
                "V020_G1_SNAPSHOT_PROTECTION_TERMINAL",
                binding.boot_epoch,
                record.key.request_seq,
                record.commit_lsn,
            );
            if write_qualified && matches!(request.operation, Operation::OpenWrites { .. }) {
                report_recovery(
                    if record.log_epoch == log_epoch {
                        "V020_G1_SNAPSHOT_WRITES_OPEN"
                    } else {
                        "V020_G1_SNAPSHOT_WRITES_REQUALIFIED"
                    },
                    binding.boot_epoch,
                    record.new_live_view_epoch,
                    record.commit_lsn,
                );
                #[cfg(cyxia_file_read_client)]
                {
                    self.publish_write_gate =
                        Some((binding.boot_epoch, record.new_live_view_epoch));
                }
            }
        }
        self.completion = Some(Completion {
            digest,
            result: result.map(|(record, _, _)| record),
        });
        #[cfg(cyxia_file_read_client)]
        self.publish_writes(boot, checkpoint)?;
        Ok(())
    }

    fn maintain(
        &mut self,
        boot: &mut media_staging::SignedResidentBoot,
        now: u64,
        checkpoint: &mut dyn FnMut() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let Some(action) = self.maintenance_work(boot, now) else {
            return Ok(());
        };
        checkpoint()?;
        match boot.maintain_online_snapshots(self.grant, action, checkpoint) {
            Ok(true) => {
                if matches!(action, OnlineMaintenance::Age { .. }) {
                    self.age_origin_ns = self
                        .age_origin_ns
                        .and_then(|origin| origin.checked_add(ONLINE_AGE_QUANTUM_NS));
                }
                Ok(())
            }
            Ok(false) => {
                if matches!(action, OnlineMaintenance::Delete) {
                    self.expiration_after_ns = now.saturating_add(ONLINE_AGE_QUANTUM_NS);
                } else {
                    self.maintenance_after_ns = now.saturating_add(WINDOW_NS);
                }
                Ok(())
            }
            Err(Error::Busy) => {
                self.maintenance_after_ns = now.saturating_add(WINDOW_NS);
                Ok(())
            }
            Err(error) => {
                self.maintenance_after_ns = now.saturating_add(ONLINE_AGE_QUANTUM_NS);
                Err(error)
            }
        }
    }

    fn advance_restore(
        &mut self,
        boot: &mut media_staging::SignedResidentBoot,
        checkpoint: &mut dyn FnMut() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let authority = self.grant;
        let receipt = self.restore.advance(|| {
            let intent = authority.restore_intent().ok_or(Error::Unauthorized)?;
            let request = intent.request()?;
            let policy = boot.policy()?;
            if intent.boot_epoch() != policy.boot_epoch() {
                return Err(Error::Stale);
            }
            let (binding, grant) =
                authority.authorize_restore(&policy, boot.current_runtime_mount()?, &request)?;
            let audit_inode = boot.audit_inode();
            let prefix = boot.restore_prefix();
            boot.with_runtime_writer(checkpoint, |writer, mount, _| {
                let mounted = *mount;
                // Keep acquisition Busy separate from all operation errors.
                Ok(snapshot_restore_native_v1::restore_after_restarts(
                    writer,
                    mount,
                    binding,
                    grant,
                    &request,
                    intent.protection_generation(),
                    audit_inode,
                    &mut snapshot_restore_native_v1::RestoreWorkspace::new(),
                    |home| media_staging::runtime_history_owns(&mounted, home),
                    || {
                        #[cfg(cyxia_file_read_client)]
                        super::super::signed_business::file_snapshot_fence()?;
                        Ok(())
                    },
                    prefix,
                )
                .map(|result| result.map(|receipt| (binding.boot_epoch, receipt))))
            })
        })?;
        let Some((epoch, receipt)) = receipt else {
            return Ok(());
        };
        report_recovery(
            "V020_G1_SNAPSHOT_RESTORED_FROZEN",
            epoch,
            receipt.new_live_view_epoch,
            receipt.commit_lsn,
        );
        Ok(())
    }

    #[cfg(cyxia_file_read_client)]
    fn publish_writes(
        &mut self,
        boot: &mut media_staging::SignedResidentBoot,
        checkpoint: &mut dyn FnMut() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let Some((epoch, view)) = self.publish_write_gate else {
            return Ok(());
        };
        use super::super::signed_business;
        let mut opened = signed_business::file_snapshot_writes(epoch, view, true);
        if opened == Err(Error::Stale) {
            let audit_inode = boot.audit_inode();
            opened = boot.with_runtime_writer(checkpoint, |writer, mounted, _| {
                if mounted.boot.boot_epoch != epoch
                    || !mounted.writes_open()
                    || mounted
                        .snapshot
                        .and_then(|snapshot| snapshot.protection)
                        .map(|proof| proof.live_view_epoch)
                        != Some(view)
                {
                    return Err(Error::Stale);
                }
                signed_business::file_snapshot_rebind(writer, mounted, audit_inode)
            });
            if opened.is_ok() {
                opened = signed_business::file_snapshot_writes(epoch, view, true);
            }
        }
        if opened == Err(Error::Busy) {
            return Ok(());
        }
        self.publish_write_gate = None;
        opened
    }
}

fn errno(error: Error) -> i64 {
    (match error {
        Error::Invalid => RpcError::Format,
        Error::Unauthorized => RpcError::Auth,
        Error::Stale => RpcError::Stale,
        Error::Conflict => RpcError::Conflict,
        Error::Capacity => RpcError::NoSpace,
        Error::Busy | Error::Exhausted => RpcError::Again,
        Error::Unknown => RpcError::Io,
    }) as i64
}
