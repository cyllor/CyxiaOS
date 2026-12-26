//! Multi-request block owner. Returned buffers remain pinned until acknowledge.
use super::{FLUSH, Operation, READ_ONLY, SECTOR_BYTES};
// Keep the exact completed token in the existing pending record until the
// caller acknowledges and the underlying queue releases its pinned DMA slot.
// This sentinel is never a start time and allocates no additional metadata.
const COMPLETED_RETAINED: u64 = u64::MAX;
const REQUEST_TIMEOUT_MS: u64 = 250;
const CAPACITY_ATTEMPTS: usize = 8;

use core::num::NonZeroU64;

use crate::{
    DiagnosticStage, Error, Platform, Transport,
    queue::{
        BatchBacking, BatchMemory, BatchQueue, MAX_CHAINS, NotifyStats, PollError, QueueBinding,
        Token,
    },
    reset::{BlockResetBackend, DeviceState, ResetProof},
};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockCompletion {
    pub(crate) binding: QueueBinding,
    // Preserve the submission selected by the used ring independently of
    // the public delivery fields, even for two identical operations.
    submitted: Token,
    pub token: Token,
    pub operation: Operation,
    pub notify_version: u64,
    pub latency_ns: u64,
    pub timing: crate::queue::CompletionTiming,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedBlock {
    pub token: Token,
    pub operation: Operation,
    pub completed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockTerminalCustody {
    /// A confirmed transport stop or its error. Neither proves a WRITE or FLUSH.
    pub reset: Option<Result<u64, Error>>,
    pub requests: [Option<RetainedBlock>; MAX_CHAINS],
}

pub type BatchedBlock = BatchedBlockIo<SECTOR_BYTES>;

enum CapacityCheck {
    Begin,
    PollEntry,
    PollCompletion,
    Drain,
}

enum Startup {
    Cold { mmio_reset_ns: Option<u64> },
    AfterProvenStop,
}

/// A queue whose read and write commands transfer a fixed whole number of
/// sectors. The header or status and the data must fit in their DMA page.
pub struct BatchedBlockIo<const BYTES: usize> {
    transport: Transport,
    queue: BatchQueue,
    sectors: u64,
    config_generation: u32,
    read_only: bool,
    pending: [Option<(Token, Operation, u64)>; MAX_CHAINS],
    state: DeviceState,
    initial_mmio_reset_ns: Option<u64>,
    first_generation: bool,
    reset: Option<Result<u64, Error>>,
    last_completed: u64,
}
impl<const BYTES: usize> BatchedBlockIo<BYTES> {
    pub fn attach(
        t: Transport,
        memory: &'static mut BatchMemory,
        p: &impl Platform,
    ) -> Result<Self, Error> {
        Self::attach_inner(t, memory, None, None, p, None)
    }

    /// Attach a writable device using only VERSION_1 and FLUSH. A read-only
    /// advertisement is rejected before the driver publishes features or a queue.
    pub fn attach_writable(
        t: Transport,
        memory: &'static mut BatchMemory,
        p: &impl Platform,
    ) -> Result<Self, Error> {
        Self::attach_inner(t, memory, Some(false), None, p, None)
    }

    /// Require a writable device with the admitted geometry before publishing
    /// any DMA queue. A mismatched capacity returns `Error::Response`.
    pub fn attach_writable_exact(
        t: Transport,
        memory: &'static mut BatchMemory,
        sectors: u64,
        p: &impl Platform,
    ) -> Result<Self, Error> {
        Self::attach_inner(t, memory, Some(false), Some(sectors), p, None)
    }

    /// Admit the signed writable MMIO boot device under the caller's
    /// Recovery grants. Checkpoints must neither access the device nor
    /// reenter this owner. An interrupted attach publishes no DMA queue.
    pub fn attach_writable_exact_with_checkpoint(
        t: Transport,
        memory: &'static mut BatchMemory,
        sectors: u64,
        p: &impl Platform,
        checkpoint: &mut dyn FnMut() -> Result<(), Error>,
    ) -> Result<Self, Error> {
        Self::attach_inner(t, memory, Some(false), Some(sectors), p, Some(checkpoint))
    }

    /// Require a read-only device with the admitted geometry before publishing
    /// the DMA queue for an archived volume.
    pub fn attach_readonly_exact(
        t: Transport,
        memory: &'static mut BatchMemory,
        sectors: u64,
        p: &impl Platform,
    ) -> Result<Self, Error> {
        Self::attach_inner(t, memory, Some(true), Some(sectors), p, None)
    }

    fn attach_inner(
        mut t: Transport,
        memory: &'static mut BatchMemory,
        expected_read_only: Option<bool>,
        expected_sectors: Option<u64>,
        p: &impl Platform,
        mut checkpoint: Option<&mut dyn FnMut() -> Result<(), Error>>,
    ) -> Result<Self, Error> {
        if BYTES == 0 || BYTES > 4096 - 16 || !BYTES.is_multiple_of(SECTOR_BYTES) {
            return Err(Error::Address);
        }
        let initial_mmio_reset_ns = if let Some(checkpoint) = checkpoint.as_deref_mut() {
            let observed = t.observe_mmio_reset(2, &[0], p, &mut *checkpoint)?;
            checkpoint()?;
            Some(observed)
        } else {
            if t.device_id() != 2 {
                return Err(Error::Device);
            }
            t.reset_for_negotiation(p)?;
            None
        };
        Self::attach_after_reset(
            t,
            BatchBacking::fresh(memory),
            expected_read_only,
            expected_sectors,
            p,
            Startup::Cold {
                mmio_reset_ns: initial_mmio_reset_ns,
            },
            checkpoint,
        )
    }

    fn attach_after_reset(
        mut t: Transport,
        memory: BatchBacking,
        expected_read_only: Option<bool>,
        expected_sectors: Option<u64>,
        p: &impl Platform,
        startup: Startup,
        checkpoint: Option<&mut dyn FnMut() -> Result<(), Error>>,
    ) -> Result<Self, Error> {
        t.set_status(3);
        t.select_device_features(1);
        p.barrier();
        let modern = t.device_features() & 1 != 0;
        t.select_device_features(0);
        p.barrier();
        let features = t.device_features();
        let read_only = features & READ_ONLY != 0;
        if !modern
            || features & FLUSH == 0
            || expected_read_only.is_some_and(|expected| expected != read_only)
        {
            t.fail();
            return Err(Error::Features);
        }
        t.select_driver_features(0);
        t.set_driver_features(features & (FLUSH | READ_ONLY));
        t.select_driver_features(1);
        t.set_driver_features(1);
        t.set_status(11);
        p.barrier();
        if t.status() & (8 | 64 | 128) != 8 {
            t.fail();
            return Err(Error::Features);
        }
        let (config_generation, sectors) = match Self::read_capacity(&t, p) {
            Ok(config) => config,
            Err(error) => {
                t.fail();
                p.barrier();
                return Err(error);
            }
        };
        if expected_sectors.is_some_and(|expected| expected != sectors) {
            t.fail();
            p.barrier();
            return Err(Error::Response);
        }
        if let Some(checkpoint) = checkpoint {
            checkpoint()?;
        }
        if matches!(startup, Startup::AfterProvenStop) {
            t.recheck_block_binding(p)?;
        }
        let queue = BatchQueue::configure_backing(&mut t, memory, 0, p)?;
        if matches!(startup, Startup::AfterProvenStop) {
            t.recheck_block_binding(p)?;
        }
        t.start(p)?;
        let initial_mmio_reset_ns = match startup {
            Startup::Cold { mmio_reset_ns } => mmio_reset_ns,
            Startup::AfterProvenStop => None,
        };
        Ok(Self {
            transport: t,
            queue,
            sectors,
            config_generation,
            read_only,
            pending: [None; MAX_CHAINS],
            state: DeviceState::Live,
            initial_mmio_reset_ns,
            first_generation: matches!(startup, Startup::Cold { .. }),
            reset: None,
            last_completed: 0,
        })
    }
    pub fn sectors(&self) -> u64 {
        self.sectors
    }
    pub fn read_only(&self) -> bool {
        self.read_only
    }
    pub fn capacity(&self) -> usize {
        self.queue.capacity()
    }
    pub(crate) fn binding(&self) -> QueueBinding {
        self.queue.binding()
    }

    /// A checked read may be delivered again while its original DMA slot is retained.
    pub(crate) fn copy_retained_read(
        &self,
        token: Token,
        operation: Operation,
        out: &mut [u8; BYTES],
    ) -> Result<(), Error> {
        if !matches!(operation, Operation::Read(_)) || !self.retains_completion(token, operation) {
            return Err(Error::Response);
        }
        self.queue
            .completed_response(token)?
            .copy_prefix_to(out, BYTES);
        Ok(())
    }

    /// Readback timestamp for the old MMIO queue's stopped state before
    /// this attach admitted DMA. It conveys no result of any old request.
    pub fn initial_mmio_reset_ns(&self) -> Option<u64> {
        self.initial_mmio_reset_ns
    }
    pub fn is_quiescent(&self) -> bool {
        self.state == DeviceState::Live
            && self.pending.iter().all(Option::is_none)
            && self.queue.is_quiescent()
    }

    /// Requests without a verified completion, then verified requests still
    /// held for acknowledgement. Reset alone changes neither count.
    pub fn retained_requests(&self) -> (usize, usize) {
        self.pending
            .iter()
            .flatten()
            .fold((0, 0), |(unknown, completed), (_, _, state)| {
                if *state == COMPLETED_RETAINED {
                    (unknown, completed + 1)
                } else {
                    (unknown + 1, completed)
                }
            })
    }

    /// Observe the custody of one verified completion without releasing it.
    pub fn retains_completion(&self, token: Token, operation: Operation) -> bool {
        self.retained_completion(token.slot) == Some((token, operation))
    }

    /// Read the actual receipt held by this device for an audit of its queue.
    pub fn retained_completion(&self, slot: u8) -> Option<(Token, Operation)> {
        match *self.pending.get(usize::from(slot))? {
            Some((token, operation, COMPLETED_RETAINED)) => Some((token, operation)),
            _ => None,
        }
    }

    /// Read old requests after the owner has permanently fenced submission.
    /// Only a verified and retained block completion sets `completed`.
    pub fn terminal_custody(&self) -> Option<BlockTerminalCustody> {
        matches!(
            self.state,
            DeviceState::RecoveryFenced | DeviceState::ResetAttempted
        )
        .then(|| BlockTerminalCustody {
            reset: self.reset,
            requests: self.pending.map(|request| {
                request.map(|(token, operation, time)| RetainedBlock {
                    token,
                    operation,
                    completed: time == COMPLETED_RETAINED,
                })
            }),
        })
    }

    /// Encode the one-shot block queue's observed DMA stop. The caller
    /// supplies the current boot's verified epoch. Request and durability
    /// obligations are unchanged by the proof.
    pub fn reset_proof(&self, boot_epoch: NonZeroU64) -> Option<ResetProof> {
        if self.reset_backend() != BlockResetBackend::ModernMmio || !self.first_generation {
            return None;
        }
        let observed = self.reset?.ok()?;
        Some(ResetProof::for_first_generation(
            boot_epoch.get(),
            2,
            0,
            observed,
        ))
    }

    pub fn free(&self) -> usize {
        self.queue.free()
    }
    pub fn notify_stats(&self) -> NotifyStats {
        let mut s = self.queue.stats();
        s.last_completed_version = self.last_completed;
        s
    }
    pub fn current_batch(&self, now: u64) -> u8 {
        self.queue.current_batch(now)
    }
    pub fn set_notify_policy(
        &mut self,
        batch: u8,
        version: u64,
        until: u64,
        now: u64,
    ) -> Result<(), Error> {
        self.queue.install(batch, version, until, now)
    }
    pub fn set_completion_interrupts(&mut self, enabled: bool, p: &impl Platform) {
        self.queue.set_completion_interrupts(enabled, p);
    }
    fn fail(&mut self, p: &impl Platform) {
        self.state = DeviceState::Failed;
        self.queue.poison(&mut self.transport, p);
    }

    /// Stop software submissions when the foreground owner has lost its
    /// execution budget. Preserve every exact token for a recovery owner.
    pub fn fence_for_recovery(&mut self) {
        if matches!(self.state, DeviceState::Live | DeviceState::Failed) {
            self.state = DeviceState::RecoveryFenced;
            self.queue.fence();
        }
    }

    /// Best-effort terminal stop under the existing exclusive MMIO owner.
    /// Completion/FLUSH obligations remain in custody, including after the
    /// device and its old queue read back disabled.
    pub fn stop_failed_mmio(&mut self, p: &impl Platform) -> Option<Result<u64, Error>> {
        self.stop_failed_mmio_with_checkpoint(p, || Ok(()))
    }

    /// End an exclusive upper-layer I/O session that will never run again.
    /// A local abort can strand accepted requests in a healthy transport.
    /// Fence those requests before attempting the same one-shot MMIO stop.
    pub fn stop_abandoned_mmio(
        &mut self,
        p: &impl Platform,
        checkpoint: impl FnMut() -> Result<(), Error>,
    ) -> Option<Result<u64, Error>> {
        if self.pending.iter().any(Option::is_some) {
            self.fence_for_recovery();
        }
        self.stop_failed_mmio_with_checkpoint(p, checkpoint)
    }

    /// The serialized recovery owner can renew its grant before the reset
    /// write and each observation. Refusal consumes the one-shot attempt
    /// without permitting another MMIO access or releasing any request.
    pub fn stop_failed_mmio_with_checkpoint(
        &mut self,
        p: &impl Platform,
        checkpoint: impl FnMut() -> Result<(), Error>,
    ) -> Option<Result<u64, Error>> {
        if !matches!(
            self.state,
            DeviceState::Failed | DeviceState::RecoveryFenced
        ) {
            return None;
        }
        self.state = DeviceState::ResetAttempted;
        self.queue.fence();
        let result = self.transport.observe_mmio_reset(2, &[0], p, checkpoint);
        self.reset = Some(result);
        Some(result)
    }

    pub(crate) fn reset_backend(&self) -> BlockResetBackend {
        self.transport.block_reset_backend()
    }

    pub(crate) fn stop_failed_block(&mut self, p: &impl Platform) {
        if self.reset_backend() == BlockResetBackend::ModernMmio {
            self.stop_failed_mmio(p);
        } else if matches!(
            self.state,
            DeviceState::Failed | DeviceState::RecoveryFenced
        ) {
            self.state = DeviceState::ResetAttempted;
            self.queue.fence();
            self.reset = Some(self.transport.observe_pci_block_reset(p));
        }
    }

    /// A clean session may stop only after all private, published and
    /// completed chains have been released. Preserve the first observation,
    /// including failure, across repeated shutdown queries.
    pub(crate) fn stop_drained(&mut self, p: &impl Platform) -> Result<u64, Error> {
        if self.pending.iter().any(Option::is_some) || self.queue.stats().descriptors != 0 {
            return Err(Error::Busy);
        }
        self.fence_for_recovery();
        self.stop_failed_block(p);
        self.reset.ok_or(Error::Device)?
    }

    /// The caller owns the original operation record after transfer. Recheck
    /// the old hardware queue immediately before reusing its pinned backing.
    pub(crate) fn rebind_stopped(mut self, p: &impl Platform) -> Result<Self, Error> {
        if self.state != DeviceState::ResetAttempted || !matches!(self.reset, Some(Ok(_))) {
            return Err(Error::Busy);
        }
        if !self.transport.block_queue_stopped(p)? {
            return Err(Error::Device);
        }
        let memory = self.queue.into_stopped_backing(&self.transport);
        Self::attach_after_reset(
            self.transport,
            memory,
            Some(self.read_only),
            Some(self.sectors),
            p,
            Startup::AfterProvenStop,
            None,
        )
    }
    // One complete generation-bracketed read. A checkpoint may occur after
    // this snapshot, never between the two halves of the capacity value.
    fn capacity_snapshot(t: &Transport, p: &impl Platform) -> Result<Option<(u32, u64)>, Error> {
        let before = t.config_generation();
        p.barrier();
        let lo = t.read_config_u32(0)?;
        let hi = t.read_config_u32(4)?;
        p.barrier();
        let sectors = u64::from(lo) | (u64::from(hi) << 32);
        Ok((t.config_generation() == before && sectors != 0).then_some((before, sectors)))
    }
    fn read_capacity(t: &Transport, p: &impl Platform) -> Result<(u32, u64), Error> {
        for _ in 0..CAPACITY_ATTEMPTS {
            if let Some(capacity) = Self::capacity_snapshot(t, p)? {
                return Ok(capacity);
            }
        }
        Err(Error::Device)
    }
    fn require_capacity(&mut self, p: &impl Platform) -> Result<(), Error> {
        if self.state != DeviceState::Live {
            return Err(Error::Device);
        }
        if self.transport.status() != 15
            || Self::read_capacity(&self.transport, p) != Ok((self.config_generation, self.sectors))
        {
            // Freeze new publications, including previously private batches.
            // Keep unresolved completions pinned; even unchanged capacity
            // after a generation change needs recovery-owner reconciliation.
            self.fail(p);
            return Err(Error::Device);
        }
        Ok(())
    }

    fn require_capacity_with_checkpoint<E>(
        &mut self,
        p: &impl Platform,
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
        check: CapacityCheck,
    ) -> Result<(), PollError<E>> {
        // A known failure wins before any renewal. Fencing an already failed
        // device would also freeze ACKs for independently verified completions.
        if self.state != DeviceState::Live {
            return Err(Error::Device.into());
        }
        if matches!(check, CapacityCheck::PollEntry) {
            checkpoint().map_err(PollError::Checkpoint)?;
        }
        let (status, snapshot) = match check {
            CapacityCheck::Begin => (
                DiagnosticStage::BlockBeginStatusChecked,
                DiagnosticStage::BlockBeginCapacitySnapshot,
            ),
            CapacityCheck::PollEntry | CapacityCheck::PollCompletion => (
                DiagnosticStage::BlockPollStatusChecked,
                DiagnosticStage::BlockPollCapacitySnapshot,
            ),
            CapacityCheck::Drain => (
                DiagnosticStage::BlockDrainStatusChecked,
                DiagnosticStage::BlockDrainCapacitySnapshot,
            ),
        };
        if self.transport.status() != 15 {
            self.fail(p);
            return Err(Error::Device.into());
        }
        p.diagnostic_stage(status as u64);
        checkpoint().map_err(PollError::Checkpoint)?;
        for attempt in 1..=CAPACITY_ATTEMPTS {
            let capacity = match Self::capacity_snapshot(&self.transport, p) {
                Ok(capacity) => capacity,
                Err(_) => {
                    self.fail(p);
                    return Err(Error::Device.into());
                }
            };
            if capacity.is_some_and(|value| value != (self.config_generation, self.sectors))
                || (capacity.is_none() && attempt == CAPACITY_ATTEMPTS)
            {
                // Preserve require_capacity's established device fault. A
                // later budget refusal cannot replace it with another cause.
                self.fail(p);
                return Err(Error::Device.into());
            }
            // Keep each generation/low/high/generation snapshot indivisible.
            // A grant may renew before the next retry or queue operation;
            // no callback is a configuration lease or a completion proof.
            p.diagnostic_stage(snapshot as u64);
            checkpoint().map_err(PollError::Checkpoint)?;
            if capacity.is_some() {
                break;
            }
        }
        Ok(())
    }
    pub fn begin(
        &mut self,
        operation: Operation,
        data: &[u8; BYTES],
        synchronous: bool,
        isolated: bool,
        p: &impl Platform,
    ) -> Result<Token, Error> {
        self.begin_recorded(operation, data, synchronous || isolated, p, |_| {})
    }

    /// Settle the existing execution grant between complete capacity snapshots
    /// and private queue preparation. Refusal fences this owner without MMIO
    /// reset or cancellation. Even when no token is returned, an already
    /// prepared request remains in pending and the queue's retained chains.
    /// The callback must not re-enter this owner or access its device.
    pub fn begin_with_checkpoint<E>(
        &mut self,
        operation: Operation,
        data: &[u8; BYTES],
        synchronous: bool,
        isolated: bool,
        p: &impl Platform,
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<Token, PollError<E>> {
        self.begin_recorded_with_checkpoint::<E, true>(
            operation,
            data,
            synchronous || isolated,
            p,
            |_| {},
            checkpoint,
        )
    }

    /// Record the original request before a fallible drain can publish it.
    pub(crate) fn begin_recorded(
        &mut self,
        operation: Operation,
        data: &[u8; BYTES],
        force_publish: bool,
        p: &impl Platform,
        record: impl FnOnce(Token),
    ) -> Result<Token, Error> {
        self.begin_recorded_with_checkpoint::<_, false>(
            operation,
            data,
            force_publish,
            p,
            record,
            &mut || Ok::<(), core::convert::Infallible>(()),
        )
        .map_err(PollError::into_driver)
    }

    fn begin_recorded_with_checkpoint<E, const METERED: bool>(
        &mut self,
        operation: Operation,
        data: &[u8; BYTES],
        force_publish: bool,
        p: &impl Platform,
        record: impl FnOnce(Token),
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<Token, PollError<E>> {
        let result =
            self.begin_inner::<E, METERED>(operation, data, force_publish, p, record, checkpoint);
        if matches!(result, Err(PollError::Checkpoint(_))) {
            self.fence_for_recovery();
        }
        result
    }

    fn begin_inner<E, const METERED: bool>(
        &mut self,
        operation: Operation,
        data: &[u8; BYTES],
        force_publish: bool,
        p: &impl Platform,
        record: impl FnOnce(Token),
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<Token, PollError<E>> {
        if METERED {
            self.require_capacity_with_checkpoint(p, checkpoint, CapacityCheck::Begin)?;
        } else {
            self.require_capacity(p)?;
        }
        let (kind, sector) = match operation {
            Operation::Read(s) => (0u32, s),
            Operation::Write(s) if !self.read_only => (1, s),
            Operation::Write(_) => return Err(Error::Unsupported.into()),
            Operation::Flush => (4, 0),
        };
        if kind != 4
            && self
                .sectors
                .checked_sub(sector)
                .is_none_or(|remaining| remaining < (BYTES / SECTOR_BYTES) as u64)
        {
            return Err(Error::Address.into());
        }
        let mut header = [0; 16];
        header[..4].copy_from_slice(&kind.to_le_bytes());
        header[8..16].copy_from_slice(&sector.to_le_bytes());
        let payload = if kind == 1 { data.as_slice() } else { &[] };
        let writable = if kind == 0 { BYTES + 1 } else { 1 };
        let started = p.now_ms();
        // This value is reserved for a verified completion. Check before
        // reserving DMA so a clock fault leaves no new device obligation.
        if started == COMPLETED_RETAINED {
            self.fail(p);
            return Err(Error::Timeout.into());
        }
        let pending = &mut self.pending;
        // Like the single-request block owner, require an explicit device
        // status write. A correct used length alone is not proof of success.
        match self.queue.enqueue_parts_with_checkpoint::<E, METERED>(
            &mut self.transport,
            (&header, payload),
            (writable, Some(0xff)),
            force_publish || kind == 4,
            p,
            |token| {
                pending[usize::from(token.slot)] = Some((token, operation, started));
                record(token);
            },
            checkpoint,
        ) {
            Ok(token) => Ok(token),
            Err(PollError::Driver(e)) => {
                if !matches!(e, Error::Busy | Error::Address) {
                    self.fail(p);
                }
                Err(e.into())
            }
            Err(error @ PollError::Checkpoint(_)) => Err(error),
        }
    }
    pub fn drain(&mut self, p: &impl Platform) -> Result<(), Error> {
        self.require_capacity(p)?;
        let result = self.queue.drain(&mut self.transport, p);
        if result.is_err() {
            self.fail(p);
        }
        result
    }

    /// Meter an explicit producer-turn drain before its indivisible queue
    /// publication. Begin's metered entry gates its implicit drains separately;
    /// queue publication itself and poll's automatic flush_due remain indivisible.
    /// The callback must not re-enter this owner or access its device. As in
    /// poll_with_checkpoint, refusal fences only in software and keeps every
    /// original token, start/deadline and pinned completion responsibility.
    /// A capacity snapshot is valid at its sampling point, not a configuration
    /// lease across grant renewal. Poll still rechecks capacity and the block
    /// response before that request may be acknowledged.
    pub fn drain_with_checkpoint<E>(
        &mut self,
        p: &impl Platform,
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<(), PollError<E>> {
        let result = self.drain_inner(p, checkpoint);
        if matches!(result, Err(PollError::Checkpoint(_))) {
            self.fence_for_recovery();
        }
        result
    }

    fn drain_inner<E>(
        &mut self,
        p: &impl Platform,
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<(), PollError<E>> {
        self.require_capacity_with_checkpoint(p, checkpoint, CapacityCheck::Drain)?;
        p.diagnostic_stage(DiagnosticStage::BlockDrainCapacityMatched as u64);
        checkpoint().map_err(PollError::Checkpoint)?;
        // No callback inside queue.drain: private-state transitions, avail.idx
        // release, notification and publication bookkeeping keep their order.
        let result = self.queue.drain(&mut self.transport, p);
        if result.is_err() {
            self.fail(p);
        }
        result.map_err(PollError::Driver)
    }

    pub fn poll(
        &mut self,
        out: &mut [u8; BYTES],
        p: &impl Platform,
    ) -> Result<Option<BlockCompletion>, Error> {
        self.poll_with_checkpoint(out, p, &mut || Ok::<(), core::convert::Infallible>(()))
            .map_err(PollError::into_driver)
    }

    /// Settle/renew the caller's execution grant at the queue's inner safe
    /// boundaries and around block-response validation. A refused grant is
    /// terminal for this owner: fence in software without MMIO/reset, retain
    /// exact tokens, original deadlines and pinned buffers for recovery.
    /// The callback must not re-enter this owner or access its device.
    pub fn poll_with_checkpoint<E>(
        &mut self,
        out: &mut [u8; BYTES],
        p: &impl Platform,
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<Option<BlockCompletion>, PollError<E>> {
        self.poll_metered(Some(out), p, checkpoint)
    }

    /// As in poll_with_checkpoint, but leave read data in its original
    /// CPU-owned slot for an in-place check before the caller acknowledges it.
    pub fn poll_retained_with_checkpoint<E>(
        &mut self,
        p: &impl Platform,
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<Option<BlockCompletion>, PollError<E>> {
        self.poll_metered(None, p, checkpoint)
    }

    fn poll_metered<E>(
        &mut self,
        out: Option<&mut [u8; BYTES]>,
        p: &impl Platform,
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<Option<BlockCompletion>, PollError<E>> {
        let result = self.poll_inner(out, p, checkpoint);
        if matches!(result, Err(PollError::Checkpoint(_))) {
            self.fence_for_recovery();
        }
        result
    }

    /// Verify an exact retained READ in 256-byte grants. The used entry,
    /// length, DMA acquire and status were validated by poll_inner. No DMA
    /// pointer leaves the owner, and even a dirty result still requires ACK.
    /// The checkpoint must not re-enter this owner or access its device.
    pub fn retained_read_is_zero_with_checkpoint<E>(
        &mut self,
        completion: BlockCompletion,
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<bool, PollError<E>> {
        if self.state != DeviceState::Live {
            return Err(Error::Device.into());
        }
        if completion.binding != self.binding()
            || completion.token != completion.submitted
            || !matches!(completion.operation, Operation::Read(_))
            || !self.retains_completion(completion.token, completion.operation)
        {
            return Err(Error::Response.into());
        }
        let response = self.queue.completed_response(completion.token)?;
        // Attachment requires a whole number of 512-byte sectors. Exclude
        // the trailing device status byte from the data scan.
        const _: () = assert!(SECTOR_BYTES.is_multiple_of(256));
        let mut zero = true;
        for offset in (0..BYTES).step_by(256) {
            if let Err(error) = checkpoint() {
                self.fence_for_recovery();
                return Err(PollError::Checkpoint(error));
            }
            zero &= response.zero_slice(offset);
        }
        Ok(zero)
    }

    /// Bounded backoff for a drained read batch after repeated empty polls.
    /// The caller must still poll normally, even if the original deadline
    /// has elapsed. Only that poll may validate a result or report timeout.
    pub fn wait_for_read_progress(&self, p: &impl Platform) {
        if self.state != DeviceState::Live {
            return;
        }
        let now = p.now_ms();
        for (_, operation, start) in self.pending.iter().flatten() {
            if !matches!(operation, Operation::Read(_))
                || *start == COMPLETED_RETAINED
                || now.wrapping_sub(*start) >= REQUEST_TIMEOUT_MS - 1
            {
                return;
            }
        }
        self.queue.wait_for_used_hint(p, now);
    }

    pub(crate) fn poll_retained(
        &mut self,
        p: &impl Platform,
    ) -> Result<Option<BlockCompletion>, Error> {
        self.poll_inner(None, p, &mut || Ok::<(), core::convert::Infallible>(()))
            .map_err(PollError::into_driver)
    }

    fn poll_inner<E>(
        &mut self,
        out: Option<&mut [u8; BYTES]>,
        p: &impl Platform,
        checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
    ) -> Result<Option<BlockCompletion>, PollError<E>> {
        self.require_capacity_with_checkpoint(p, checkpoint, CapacityCheck::PollEntry)?;
        // Sample the deadline before acquiring the used ring. An empty
        // observation made before the deadline cannot justify timing out after
        // a slow IRQ ACK/deschedule: the device may have completed meanwhile.
        // A later poll still uses the original start and 250 ms deadline, and
        // its fresh completion observation always precedes any timeout verdict.
        let observed_ms = p.now_ms();
        let completion = match self
            .queue
            .poll_in_place_metered(&mut self.transport, p, checkpoint)
        {
            Ok(c) => c,
            Err(PollError::Driver(e)) => {
                self.fail(p);
                return Err(PollError::Driver(e));
            }
            Err(error @ PollError::Checkpoint(_)) => return Err(error),
        };
        // IRQ ACK is a bounded device step too. Refusal here keeps a consumed
        // queue completion unverified at the block layer, with the old start.
        checkpoint().map_err(PollError::Checkpoint)?;
        if let Some(c) = completion {
            // The queue acquires DMA and acknowledges the interrupt after its
            // initial status check. A reset in that interval cannot certify a
            // block result or authorize releasing its pinned buffers.
            self.require_capacity_with_checkpoint(p, checkpoint, CapacityCheck::PollCompletion)?;
            let Some((token, operation, _)) = self.pending[usize::from(c.token.slot)] else {
                self.fail(p);
                return Err(Error::Queue.into());
            };
            let read = matches!(operation, Operation::Read(_));
            let expected = if read { BYTES + 1 } else { 1 };
            let Ok(response) = self.queue.completed_response(c.token) else {
                self.fail(p);
                return Err(Error::Queue.into());
            };
            if token != c.token || c.len != expected || response.get8(expected - 1) != 0 {
                self.fail(p);
                return Err(Error::Response.into());
            }
            if read && let Some(out) = out {
                response.copy_prefix_to(out, BYTES);
            }
            // A device completion is not the caller's acknowledgment.
            // Retain the original token/custody until acknowledge() actually
            // frees the pinned queue buffers, including if the caller fails.
            self.pending[usize::from(token.slot)] = Some((token, operation, COMPLETED_RETAINED));
            self.last_completed = self.last_completed.max(c.version);
            // Only a fully checked block result may survive a later grant
            // refusal as completed=true; its buffers still await explicit ACK.
            p.diagnostic_stage(DiagnosticStage::BlockResponseValidated as u64);
            checkpoint().map_err(PollError::Checkpoint)?;
            return Ok(Some(BlockCompletion {
                binding: self.binding(),
                submitted: token,
                token,
                operation,
                notify_version: c.version,
                latency_ns: c.latency_ns,
                timing: c.timing,
            }));
        }
        if self.pending.iter().flatten().any(|(_, _, start)| {
            *start != COMPLETED_RETAINED && observed_ms.wrapping_sub(*start) >= REQUEST_TIMEOUT_MS
        }) {
            self.fail(p);
            return Err(Error::Timeout.into());
        }
        Ok(None)
    }
    /// Recheck both the device binding and the retained block operation at
    /// delivery. Timing and notification statistics confer no release rights.
    pub fn acknowledge_completion(&mut self, completion: BlockCompletion) -> Result<(), Error> {
        if completion.token != completion.submitted {
            return Err(Error::Response);
        }
        self.acknowledge_bound(completion.binding, completion.token, completion.operation)
    }

    pub(crate) fn acknowledge_bound(
        &mut self,
        binding: QueueBinding,
        token: Token,
        operation: Operation,
    ) -> Result<(), Error> {
        if binding != self.binding() || !self.retains_completion(token, operation) {
            return Err(Error::Response);
        }
        self.acknowledge(token)
    }

    pub fn acknowledge(&mut self, token: Token) -> Result<(), Error> {
        let at = usize::from(token.slot);
        // Fail closed on an early, stale or forged acknowledgment. Only the
        // exact completion observed by poll() can terminate its DMA custody.
        if !matches!(self.pending.get(at), Some(Some((owned, _, COMPLETED_RETAINED))) if *owned == token)
        {
            return Err(Error::Response);
        }
        // A checked completion remains ACKable after an ordinary failure.
        // Recovery handoff or a reset attempt freezes the entire ledger.
        if matches!(
            self.state,
            DeviceState::RecoveryFenced | DeviceState::ResetAttempted
        ) {
            return Err(Error::Device);
        }
        self.queue.check_binding(&self.transport)?;
        self.queue.release(token)?;
        self.pending[at] = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Page;
    use core::{
        cell::Cell,
        ptr::{read_volatile, write_volatile},
    };
    use std::boxed::Box;
    struct Host {
        clock: Cell<u64>,
        idle_completion: Cell<Option<(usize, u8, bool)>>,
        idle_clock: Cell<Option<u64>>,
        mmio: usize,
        reset_on_completion_ack: Cell<bool>,
        clocks_before_reset: Cell<Option<u8>>,
        request_clock: Option<u64>,
        feature_banks: Option<[u32; 2]>,
        reject_features: bool,
        complete_mmio_reset: bool,
        clock_step_ns: u64,
    }
    unsafe impl Platform for Host {
        fn diagnostic_stage(&self, stage: u64) {
            if stage == crate::DiagnosticStage::QueueCompletionAck as u64
                && self.reset_on_completion_ack.replace(false)
            {
                // The initial queue status check and DMA acquisition already
                // succeeded. Model device reset immediately before IRQ ACK.
                unsafe { write_volatile((self.mmio + 0x70) as *mut u32, 0) };
            }
            if stage == crate::DiagnosticStage::QueueIdleAck as u64 {
                // The device completes after the poll sampled an empty used
                // ring. Model descheduling across the deadline during IRQ ACK.
                if let Some((base, slot, read)) = self.idle_completion.take() {
                    unsafe { complete(base, slot, read, 0) };
                }
                if let Some(now) = self.idle_clock.take() {
                    self.clock.set(now);
                }
            }
        }
        fn physical(&self, a: usize, _: usize) -> Result<u64, Error> {
            Ok(a as u64)
        }
        unsafe fn sync(&self, _: usize, _: usize) {}
        fn barrier(&self) {
            if self.feature_banks.is_some() || self.complete_mmio_reset {
                // Advancing a selector barrier exposes the selected device bank.
                let reg = |offset| (self.mmio + offset) as *mut u32;
                unsafe {
                    match read_volatile(reg(0x70)) {
                        3 => {
                            if let Some(banks) = self.feature_banks {
                                let bank = read_volatile(reg(0x14)) as usize;
                                write_volatile(reg(0x10), banks[bank]);
                            }
                        }
                        0 if self.complete_mmio_reset => write_volatile(reg(0x44), 0),
                        11 if self.reject_features => write_volatile(reg(0x70), 3),
                        _ => {}
                    }
                }
            }
        }
        fn now_ms(&self) -> u64 {
            self.request_clock.unwrap_or(self.clock.get() / 1_000_000)
        }
        fn now_ns(&self) -> u64 {
            if let Some(remaining) = self.clocks_before_reset.get() {
                self.clocks_before_reset.set(remaining.checked_sub(1));
                if remaining == 0 {
                    // The device requested a reset between reservation and drain.
                    unsafe { write_volatile((self.mmio + 0x70) as *mut u32, 15 | 64) };
                }
            }
            let now = self.clock.get();
            self.clock.set(now.saturating_add(self.clock_step_ns));
            now
        }
    }
    fn fixture() -> (BatchedBlock, Host, usize) {
        fixture_with_width()
    }
    fn fixture_with_width<const BYTES: usize>() -> (BatchedBlockIo<BYTES>, Host, usize) {
        let mmio = Box::leak(Box::new(Page::zeroed()));
        let p = Host {
            clock: Cell::new(0),
            idle_completion: Cell::new(None),
            idle_clock: Cell::new(None),
            mmio: mmio.address(),
            reset_on_completion_ack: Cell::new(false),
            clocks_before_reset: Cell::new(None),
            request_clock: None,
            feature_banks: None,
            reject_features: false,
            complete_mmio_reset: false,
            clock_step_ns: 0,
        };
        mmio.put32(0, 0x74726976);
        mmio.put32(4, 2);
        mmio.put32(8, 2);
        mmio.put32(0x34, 16);
        mmio.put32(0x70, 15);
        mmio.put32(0x100, 4096);
        let mut t = unsafe { Transport::attach(mmio.address(), 4096).unwrap() };
        let m = Box::leak(Box::new(BatchMemory::zeroed()));
        let base = m as *mut _ as usize;
        let q = BatchQueue::configure(&mut t, m, 0, &p).unwrap();
        (
            BatchedBlockIo {
                transport: t,
                queue: q,
                sectors: 4096,
                config_generation: 0,
                read_only: false,
                pending: [None; 8],
                state: DeviceState::Live,
                initial_mmio_reset_ns: None,
                first_generation: true,
                reset: None,
                last_completed: 0,
            },
            p,
            base,
        )
    }

    fn attach_fixture(
        low: u32,
        reject_features: bool,
    ) -> (&'static Page, Host, &'static mut BatchMemory) {
        let mmio = Box::leak(Box::new(Page::zeroed()));
        mmio.put32(0, 0x74726976);
        mmio.put32(4, 2);
        mmio.put32(8, 2);
        mmio.put32(0x34, 16);
        mmio.put32(0x100, 4096);
        let platform = Host {
            clock: Cell::new(0),
            idle_completion: Cell::new(None),
            idle_clock: Cell::new(None),
            mmio: mmio.address(),
            reset_on_completion_ack: Cell::new(false),
            clocks_before_reset: Cell::new(None),
            request_clock: None,
            feature_banks: Some([low, 1]),
            reject_features,
            complete_mmio_reset: false,
            clock_step_ns: 0,
        };
        (mmio, platform, Box::leak(Box::new(BatchMemory::zeroed())))
    }

    #[test]
    fn writable_attach_rejects_read_only_before_publishing_features_or_a_queue() {
        let (mmio, platform, memory) = attach_fixture(FLUSH | READ_ONLY, false);
        mmio.put32(0x20, 0xdead_beef);
        mmio.put32(0x24, 0x1122_3344);
        let transport = unsafe { Transport::attach(mmio.address(), 4096).unwrap() };

        assert!(matches!(
            BatchedBlock::attach_writable(transport, memory, &platform),
            Err(Error::Features)
        ));
        assert_eq!(mmio.get32(0x70), 3 | 128);
        assert_eq!(mmio.get32(0x20), 0xdead_beef);
        assert_eq!(mmio.get32(0x24), 0x1122_3344);
        assert_eq!(mmio.get32(0x44), 0);
        assert_eq!(mmio.get32(0x80), 0);
    }

    #[test]
    fn writable_attach_waits_for_features_ok_before_queue_enable_and_driver_ok() {
        for reject in [false, true] {
            let (mmio, platform, memory) = attach_fixture(!READ_ONLY, reject);
            let transport = unsafe { Transport::attach(mmio.address(), 4096).unwrap() };
            let result = BatchedBlock::attach_writable(transport, memory, &platform);
            if reject {
                assert!(matches!(result, Err(Error::Features)));
                assert_eq!((mmio.get32(0x70), mmio.get32(0x44)), (3 | 128, 0));
            } else {
                assert!(!result.unwrap().read_only());
                assert_eq!((mmio.get32(0x70), mmio.get32(0x44)), (15, 1));
            }
        }
    }

    #[test]
    fn exact_writable_capacity_is_checked_before_dma_queue_publication() {
        const SCRATCH_SECTORS: u64 = 1_048_576;
        let (mmio, platform, memory) = attach_fixture(FLUSH, false);
        let transport = unsafe { Transport::attach(mmio.address(), 4096).unwrap() };
        assert!(matches!(
            BatchedBlock::attach_writable_exact(transport, memory, SCRATCH_SECTORS, &platform),
            Err(Error::Response)
        ));
        assert_eq!((mmio.get32(0x70), mmio.get32(0x44)), (11 | 128, 0));
        for register in [0x80, 0x84, 0x90, 0x94, 0xa0, 0xa4] {
            assert_eq!(mmio.get32(register), 0);
        }

        let (mmio, platform, memory) = attach_fixture(FLUSH, false);
        mmio.put32(0x100, SCRATCH_SECTORS as u32);
        let transport = unsafe { Transport::attach(mmio.address(), 4096).unwrap() };
        let driver =
            BatchedBlock::attach_writable_exact(transport, memory, SCRATCH_SECTORS, &platform)
                .unwrap();
        assert_eq!(driver.sectors(), SCRATCH_SECTORS);
        assert_eq!((mmio.get32(0x70), mmio.get32(0x44)), (15, 1));
    }

    #[test]
    fn signed_attach_refusal_prevents_queue_publication_at_each_reset_boundary() {
        for (refuse_at, status, ready) in [(1, 15, 1), (2, 0, 0), (3, 0, 0), (4, 11, 0)] {
            let (mmio, mut platform, memory) = attach_fixture(FLUSH, false);
            let transport = unsafe { Transport::attach(mmio.address(), 4096).unwrap() };
            mmio.put32(0x70, 15);
            mmio.put32(0x44, 1);
            platform.complete_mmio_reset = true;
            let mut checkpoints = 0;

            let result = BatchedBlock::attach_writable_exact_with_checkpoint(
                transport,
                memory,
                4096,
                &platform,
                &mut || {
                    checkpoints += 1;
                    if checkpoints == refuse_at {
                        Err(Error::Busy)
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(result.err(), Some(Error::Busy));
            assert_eq!(checkpoints, refuse_at);
            assert_eq!((mmio.get32(0x70), mmio.get32(0x44)), (status, ready));
            for register in [0x80, 0x84, 0x90, 0x94, 0xa0, 0xa4] {
                assert_eq!(mmio.get32(register), 0);
            }
        }
    }

    #[test]
    fn signed_attach_waits_for_queue_readback_with_one_reset_deadline() {
        use crate::reset::RESET_DEADLINE_NS;
        for ready_at in [RESET_DEADLINE_NS - 1, RESET_DEADLINE_NS] {
            let (mmio, platform, memory) = attach_fixture(FLUSH, false);
            let transport = unsafe { Transport::attach(mmio.address(), 4096).unwrap() };
            mmio.put32(0x70, 15);
            mmio.put32(0x44, 1);
            let mut checkpoints = 0;

            let result = BatchedBlock::attach_writable_exact_with_checkpoint(
                transport,
                memory,
                4096,
                &platform,
                &mut || {
                    checkpoints += 1;
                    if checkpoints == 3 {
                        assert_eq!((mmio.get32(0x70), mmio.get32(0x44)), (0, 1));
                        assert_eq!(mmio.get32(0x80), 0);
                        mmio.put32(0x44, 0);
                        platform.clock.set(ready_at);
                    }
                    Ok(())
                },
            );
            if ready_at == RESET_DEADLINE_NS {
                assert_eq!(result.err(), Some(Error::Timeout));
                assert_eq!(checkpoints, 3);
                assert_eq!((mmio.get32(0x70), mmio.get32(0x44)), (0, 0));
                assert_eq!(mmio.get32(0x80), 0);
            } else {
                let attached = result.unwrap();
                assert_eq!(attached.initial_mmio_reset_ns(), Some(ready_at));
                assert_eq!(checkpoints, 5);
                assert_eq!((mmio.get32(0x70), mmio.get32(0x44)), (15, 1));
            }
        }
    }

    #[test]
    fn ordinary_batched_attach_still_supports_read_only_io() {
        let (mmio, platform, memory) = attach_fixture(FLUSH | READ_ONLY, false);
        let transport = unsafe { Transport::attach(mmio.address(), 4096).unwrap() };
        let mut block = BatchedBlock::attach(transport, memory, &platform).unwrap();
        assert_eq!(block.initial_mmio_reset_ns(), None);
        assert!(block.read_only());
        assert_eq!(
            block.begin(Operation::Write(0), &[0; 512], true, true, &platform),
            Err(Error::Unsupported)
        );
        assert!(
            block
                .begin(Operation::Read(0), &[0; 512], true, true, &platform)
                .is_ok()
        );
    }

    #[test]
    fn exact_readonly_attach_checks_access_and_geometry_before_dma() {
        const ARCHIVE_SECTORS: u64 = 1_048_576;
        for (features, sectors, expected_error) in [
            (FLUSH, ARCHIVE_SECTORS, Some(Error::Features)),
            (FLUSH | READ_ONLY, 4096, Some(Error::Response)),
            (FLUSH | READ_ONLY, ARCHIVE_SECTORS, None),
        ] {
            let (mmio, platform, memory) = attach_fixture(features, false);
            mmio.put32(0x100, sectors as u32);
            let transport = unsafe { Transport::attach(mmio.address(), 4096).unwrap() };
            let result =
                BatchedBlock::attach_readonly_exact(transport, memory, ARCHIVE_SECTORS, &platform);
            if let Some(error) = expected_error {
                assert_eq!(result.err(), Some(error));
                assert_eq!(mmio.get32(0x44), 0);
                for register in [0x80, 0x84, 0x90, 0x94, 0xa0, 0xa4] {
                    assert_eq!(mmio.get32(register), 0);
                }
            } else {
                let driver = result.unwrap();
                assert!(driver.read_only());
                assert_eq!(driver.sectors(), ARCHIVE_SECTORS);
                assert_eq!((mmio.get32(0x70), mmio.get32(0x44)), (15, 1));
            }
        }
    }

    #[test]
    fn capacity_change_stops_dispatch_and_retains_unreconciled_dma() {
        let (mmio, mut platform, memory) = attach_fixture(FLUSH, false);
        let base = memory as *mut _ as usize;
        let transport = unsafe { Transport::attach(mmio.address(), 4096).unwrap() };
        let mut block = BatchedBlock::attach_writable(transport, memory, &platform).unwrap();
        let token = block
            .begin(Operation::Write(0), &[0; 512], true, false, &platform)
            .unwrap();
        let published = block.notify_stats().published;
        mmio.put32(0x100, 2048);
        mmio.put32(0xfc, 1);
        assert_eq!(
            block.begin(Operation::Read(1), &[0; 512], true, false, &platform),
            Err(Error::Device)
        );
        assert_eq!(block.drain(&platform), Err(Error::Device));
        assert_eq!(block.poll(&mut [0; 512], &platform), Err(Error::Device));
        assert_eq!(block.acknowledge(token), Err(Error::Response));
        assert_eq!(block.notify_stats().published, published);
        assert_eq!(block.free(), block.capacity() - 1);
        assert!(!block.is_quiescent());
        assert_ne!(mmio.get32(0x70) & 128, 0);
        assert_eq!(
            unsafe { read_volatile((base + 4098) as *const u16) },
            1u16.to_le()
        );
        platform.complete_mmio_reset = true;
        platform.clock.set(123_000);
        assert_eq!(block.stop_failed_mmio(&platform), Some(Ok(123_000)));
        let custody = block.terminal_custody().unwrap();
        assert_eq!(custody.reset, Some(Ok(123_000)));
        let held = custody.requests[token.slot as usize].unwrap();
        assert_eq!(
            (held.token, held.operation, held.completed),
            (token, Operation::Write(0), false)
        );
        assert_eq!((mmio.get32(0x70), mmio.get32(0x44)), (0, 0));
        assert_eq!(block.stop_failed_mmio(&platform), None);
        assert_eq!(block.terminal_custody(), Some(custody));
        assert_eq!(block.acknowledge(token), Err(Error::Response));
        assert_eq!(block.retained_requests(), (1, 0));
        assert_eq!(block.free(), block.capacity() - 1);
    }

    #[test]
    fn drain_failure_during_begin_preserves_the_reserved_operation() {
        for operation in [Operation::Read(0), Operation::Write(0), Operation::Flush] {
            let (mut block, platform, _) = fixture();
            platform.clocks_before_reset.set(Some(0));

            assert_eq!(
                block.begin(operation, &[0; 512], true, true, &platform),
                Err(Error::Device)
            );
            assert_eq!(block.free(), block.capacity() - 1);
            assert_eq!(block.notify_stats().published, 0);
            block.fence_for_recovery();

            let custody = block.terminal_custody().unwrap();
            assert_eq!(block.retained_requests(), (1, 0));
            let held = custody.requests[0].unwrap();
            assert_eq!((held.token.slot, held.token.generation), (0, 1));
            assert_eq!(held.operation, operation);
            assert!(!held.completed);
        }
    }

    #[test]
    fn failed_request_clock_never_leaves_an_unrecorded_published_write() {
        let (mut block, mut platform, _) = fixture();
        platform.request_clock = Some(u64::MAX);

        assert_eq!(
            block.begin(Operation::Write(0), &[0; 512], true, true, &platform),
            Err(Error::Timeout)
        );
        block.fence_for_recovery();
        assert_eq!(block.notify_stats().published, 0);
        assert_eq!(block.free(), block.capacity());
        assert_eq!(block.retained_requests(), (0, 0));
    }

    #[test]
    fn recovery_fence_retains_pending_block_without_more_transport_io() {
        let (mut block, platform, _) = fixture();
        platform.clock.set(1_000_000);
        let read = Operation::Read(0);
        let token = block
            .begin(read, &[0; 512], true, false, &platform)
            .unwrap();
        let published = block.notify_stats().published;

        block.fence_for_recovery();

        let custody = block.terminal_custody().unwrap();
        assert_eq!(custody.reset, None);
        assert_eq!(
            custody.requests[usize::from(token.slot)].unwrap().token,
            token
        );
        assert_eq!(
            block.pending[usize::from(token.slot)],
            Some((token, read, 1))
        );
        assert_eq!(block.retained_requests(), (1, 0));
        assert_eq!(
            block.begin(read, &[0; 512], true, false, &platform),
            Err(Error::Device)
        );
        assert_eq!(block.drain(&platform), Err(Error::Device));
        assert_eq!(block.acknowledge(token), Err(Error::Response));
        assert_eq!(block.notify_stats().published, published);
        assert_eq!(block.transport.status(), 15);
    }

    #[test]
    fn terminal_block_custody_cannot_release_a_request_after_reset_timeout() {
        let (mut block, mut platform, base) = fixture();
        let operation = Operation::Read(0);
        let mut bytes = [0; 512];
        let token = block
            .begin(operation, &bytes, true, false, &platform)
            .unwrap();
        unsafe { complete(base, token.slot, true, 0) };
        assert_eq!(
            block.poll(&mut bytes, &platform).unwrap().unwrap().token,
            token
        );
        block.fence_for_recovery();
        assert_eq!(block.acknowledge(token), Err(Error::Device));
        platform.clock_step_ns = 25_000_000;
        assert_eq!(block.stop_failed_mmio(&platform), Some(Err(Error::Timeout)));
        let custody = block.terminal_custody().unwrap();
        assert_eq!(custody.reset, Some(Err(Error::Timeout)));
        assert_eq!(
            custody.requests[usize::from(token.slot)],
            Some(RetainedBlock {
                token,
                operation,
                completed: true
            })
        );
        assert_eq!(block.acknowledge(token), Err(Error::Device));
        assert_eq!(block.stop_failed_mmio(&platform), None);
        assert_eq!(block.terminal_custody(), Some(custody));
        assert_eq!(block.retained_requests(), (0, 1));
    }

    #[test]
    fn abandoned_block_session_seals_the_exact_retained_request_even_if_transport_is_live() {
        let (mut block, mut platform, _) = fixture();
        let operation = Operation::Read(0);
        let token = block
            .begin(operation, &[0; 512], true, true, &platform)
            .unwrap();
        let published = block.notify_stats().published;
        assert_eq!(published, 1);
        assert_eq!(block.stop_failed_mmio(&platform), None);

        platform.complete_mmio_reset = true;
        platform.clock.set(123_000);
        assert_eq!(
            block.stop_abandoned_mmio(&platform, || Ok(())),
            Some(Ok(123_000)),
        );

        let custody = block.terminal_custody().unwrap();
        assert_eq!(custody.reset, Some(Ok(123_000)));
        assert_eq!(
            custody.requests[usize::from(token.slot)],
            Some(RetainedBlock {
                token,
                operation,
                completed: false
            }),
        );
        assert_eq!(block.retained_requests(), (1, 0));
        assert_eq!(block.acknowledge(token), Err(Error::Response));
        assert_eq!(block.free(), block.capacity() - 1);
        assert_eq!(
            block.begin(operation, &[0; 512], true, true, &platform),
            Err(Error::Device)
        );
        assert_eq!(block.notify_stats().published, published);
        assert_eq!(block.stop_abandoned_mmio(&platform, || Ok(())), None);
    }

    #[test]
    fn abandoned_block_session_without_an_obligation_does_not_reset_a_healthy_queue() {
        let (mut block, platform, _) = fixture();
        assert!(block.is_quiescent());
        assert_eq!(
            block.stop_abandoned_mmio(&platform, || Err(Error::Busy)),
            None
        );
        assert!(block.is_quiescent());
        assert_eq!(block.transport.status(), 15);
        assert!(block.terminal_custody().is_none());
    }

    #[test]
    fn reset_proof_keeps_the_unconfirmed_write_in_custody() {
        let (mut block, mut platform, _) = fixture();
        let operation = Operation::Write(0);
        let token = block
            .begin(operation, &[0; 512], true, true, &platform)
            .unwrap();
        block.fence_for_recovery();
        let epoch = core::num::NonZeroU64::new(7).unwrap();
        assert_eq!(block.reset_proof(epoch), None);

        platform.complete_mmio_reset = true;
        platform.clock.set(123_000);
        assert_eq!(block.stop_failed_mmio(&platform), Some(Ok(123_000)));
        let raw = block.reset_proof(epoch).unwrap().encode();
        assert_eq!(
            u32::from_le_bytes(raw[..4].try_into().unwrap()),
            0x4359_5250
        );
        assert_eq!(
            u64::from_le_bytes(raw[8..16].try_into().unwrap()),
            epoch.get()
        );
        assert_eq!(u32::from_le_bytes(raw[16..20].try_into().unwrap()), 2);
        assert_eq!(&raw[20..24], &[0; 4]);
        assert_eq!(u64::from_le_bytes(raw[56..64].try_into().unwrap()), 123_000);
        assert_eq!(block.reset_proof(epoch).unwrap().encode(), raw);
        assert_eq!(
            block.terminal_custody().unwrap().requests[usize::from(token.slot)],
            Some(RetainedBlock {
                token,
                operation,
                completed: false
            }),
        );
        assert_eq!(block.acknowledge(token), Err(Error::Response));
    }

    #[test]
    fn reset_checkpoints_can_refuse_before_or_after_the_status_write() {
        for refuse_at in [1, 3] {
            let (mut block, platform, _) = fixture();
            let operation = Operation::Write(0);
            let token = block
                .begin(operation, &[0; 512], true, false, &platform)
                .unwrap();
            block.fence_for_recovery();

            let mut checkpoints = 0;
            assert_eq!(
                block.stop_failed_mmio_with_checkpoint(&platform, || {
                    checkpoints += 1;
                    if checkpoints == refuse_at {
                        Err(Error::Busy)
                    } else {
                        Ok(())
                    }
                }),
                Some(Err(Error::Busy))
            );
            assert_eq!(checkpoints, refuse_at);
            let status = if refuse_at == 1 { 15 } else { 0 };
            assert_eq!(block.transport.status(), status);
            assert!(block.transport.queue_enabled());
            assert_eq!(block.stop_failed_mmio(&platform), None);
            assert_eq!(block.retained_requests(), (1, 0));
            assert_eq!(block.reset_proof(core::num::NonZeroU64::MIN), None);
            assert_eq!(
                block.terminal_custody().unwrap().requests[usize::from(token.slot)],
                Some(RetainedBlock {
                    token,
                    operation,
                    completed: false
                }),
            );
        }
    }

    #[test]
    fn reset_checkpoints_do_not_restart_the_device_deadline() {
        let (mut block, mut platform, _) = fixture();
        platform.complete_mmio_reset = true;
        block.fence_for_recovery();

        let mut checkpoints = 0;
        assert_eq!(
            block.stop_failed_mmio_with_checkpoint(&platform, || {
                checkpoints += 1;
                if checkpoints == 2 {
                    platform.clock.set(crate::reset::RESET_DEADLINE_NS);
                }
                Ok(())
            }),
            Some(Err(Error::Timeout))
        );
        assert_eq!(checkpoints, 2);
        assert_eq!(block.transport.status(), 0);
        assert!(!block.transport.queue_enabled());
        assert_eq!(block.stop_failed_mmio(&platform), None);
    }

    #[test]
    fn config_change_prevents_publication_of_a_private_batch_even_at_same_capacity() {
        let (mmio, platform, memory) = attach_fixture(FLUSH, false);
        let transport = unsafe { Transport::attach(mmio.address(), 4096).unwrap() };
        let mut block = BatchedBlock::attach_writable(transport, memory, &platform).unwrap();
        block.set_notify_policy(2, 1, 1_000_000, 0).unwrap();
        block
            .begin(Operation::Write(0), &[0; 512], false, false, &platform)
            .unwrap();
        assert_eq!(block.notify_stats().published, 0);
        mmio.put32(0xfc, 1);
        assert_eq!(block.drain(&platform), Err(Error::Device));
        assert_eq!(block.notify_stats().published, 0);
        assert!(!block.is_quiescent());
    }
    unsafe fn complete(base: usize, slot: u8, read: bool, status: u8) {
        unsafe { complete_with_status(base, slot, read, Some(status)) }
    }

    unsafe fn complete_with_status(base: usize, slot: u8, read: bool, status: Option<u8>) {
        let bytes = if read { 512 } else { 0 };
        unsafe { complete_transfer(base, slot, bytes, bytes as u32 + 1, status) }
    }

    unsafe fn complete_transfer(
        base: usize,
        slot: u8,
        bytes: usize,
        used_len: u32,
        status: Option<u8>,
    ) {
        unsafe {
            let desc = base + usize::from(slot) * 32 + 16;
            let response = u64::from_le(read_volatile(desc as *const u64)) as usize;
            for i in 0..bytes {
                write_volatile((response + i) as *mut u8, 0x5a);
            }
            if let Some(status) = status {
                write_volatile((response + bytes) as *mut u8, status);
            }
            let used = base + 8192;
            let n = u16::from_le(read_volatile((used + 2) as *const u16));
            let at = used + 4 + usize::from(n % 16) * 8;
            write_volatile(at as *mut u32, u32::from(slot * 2).to_le());
            write_volatile((at + 4) as *mut u32, used_len.to_le());
            write_volatile((used + 2) as *mut u16, n.wrapping_add(1).to_le());
        }
    }
    #[test]
    fn four_sector_transfers_cover_the_full_range_and_keep_exact_custody() {
        const BYTES: usize = 4 * SECTOR_BYTES;
        let (mut b, p, memory) = fixture_with_width::<BYTES>();
        let data = [0x42; BYTES];
        let mut out = [0; BYTES];
        for sector in [4093, u64::MAX] {
            assert_eq!(
                b.begin(Operation::Write(sector), &data, true, true, &p),
                Err(Error::Address)
            );
        }
        assert!(b.is_quiescent());

        let op = Operation::Write(4092);
        let token = b.begin(op, &data, true, true, &p).unwrap();
        let head = memory + usize::from(token.slot) * 32;
        let request = unsafe { u64::from_le(read_volatile(head as *const u64)) } as usize;
        assert_eq!(
            unsafe { ((head + 8) as *const u32).read_volatile() },
            2064u32.to_le()
        );
        assert_eq!(
            unsafe { ((request + 8) as *const u64).read_volatile() },
            4092u64.to_le()
        );
        assert_eq!(
            unsafe { ((request + 16 + BYTES - 1) as *const u8).read_volatile() },
            0x42
        );
        unsafe { complete_transfer(memory, token.slot, 0, 1, Some(0)) };
        let completion = b.poll(&mut out, &p).unwrap().unwrap();
        assert_eq!((completion.token, completion.operation), (token, op));
        assert_eq!(b.free(), 7);
        b.acknowledge(token).unwrap();

        let op = Operation::Read(4092);
        let token = b.begin(op, &data, true, true, &p).unwrap();
        let response = memory + usize::from(token.slot) * 32 + 16;
        assert_eq!(
            unsafe { ((response + 8) as *const u32).read_volatile() },
            2049u32.to_le()
        );
        unsafe { complete_transfer(memory, token.slot, BYTES, 2049, Some(0)) };
        let completion = b.poll(&mut out, &p).unwrap().unwrap();
        assert_eq!((completion.token, completion.operation), (token, op));
        assert_eq!(out, [0x5a; BYTES]);
        assert_eq!(b.free(), 7);
        b.acknowledge(token).unwrap();
        assert!(b.is_quiescent());
    }
    #[test]
    fn retained_zero_scan_covers_every_byte_and_requires_a_live_read() {
        const BYTES: usize = 4 * SECTOR_BYTES;
        let (mut block, platform, memory) = fixture_with_width::<BYTES>();
        let mut pay = || Ok::<(), ()>(());
        for dirty in 0..=BYTES {
            let token = block
                .begin(Operation::Read(0), &[0; BYTES], true, true, &platform)
                .unwrap();
            // SAFETY: emulate the device before posting the used entry. The
            // response includes a status byte after all four sectors.
            unsafe {
                let desc = memory + usize::from(token.slot) * 32 + 16;
                let response = u64::from_le(read_volatile(desc as *const u64)) as *mut u8;
                response.write_bytes(0, BYTES + 1);
                if dirty < BYTES {
                    write_volatile(response.add(dirty), 1 << (dirty % 8));
                }
                complete_transfer(memory, token.slot, 0, BYTES as u32 + 1, None);
            }
            let completion = block
                .poll_retained_with_checkpoint(&platform, &mut pay)
                .unwrap()
                .unwrap();
            let mut slices = 0;
            assert_eq!(
                block.retained_read_is_zero_with_checkpoint(completion, &mut || {
                    slices += 1;
                    Ok::<(), ()>(())
                }),
                Ok(dirty == BYTES)
            );
            assert_eq!(slices, 8);
            assert_eq!(block.retained_requests(), (0, 1));
            let mut wrong = completion;
            wrong.operation = Operation::Read(4);
            assert_eq!(
                block.retained_read_is_zero_with_checkpoint(wrong, &mut pay),
                Err(PollError::Driver(Error::Response))
            );
            block.acknowledge_completion(completion).unwrap();
            assert_eq!(
                block.retained_read_is_zero_with_checkpoint(completion, &mut pay),
                Err(PollError::Driver(Error::Response))
            );
        }
    }

    #[test]
    fn refused_zero_slice_fences_verified_and_outstanding_requests() {
        for refuse in 1..=8 {
            let (mut block, platform, memory) = fixture_with_width::<2048>();
            let token = block
                .begin(Operation::Read(0), &[0; 2048], true, true, &platform)
                .unwrap();
            block
                .begin(Operation::Read(4), &[0; 2048], true, true, &platform)
                .unwrap();
            unsafe { complete_transfer(memory, token.slot, 2048, 2049, Some(0)) };
            let completion = block
                .poll_retained_with_checkpoint(&platform, &mut || Ok::<(), ()>(()))
                .unwrap()
                .unwrap();
            let mut slices = 0;
            assert_eq!(
                block.retained_read_is_zero_with_checkpoint(completion, &mut || {
                    slices += 1;
                    (slices != refuse).then_some(()).ok_or(refuse)
                }),
                Err(PollError::Checkpoint(refuse))
            );
            assert_eq!(slices, refuse);
            assert!(block.state == DeviceState::RecoveryFenced);
            assert_eq!(block.retained_requests(), (1, 1));
            assert_eq!(block.acknowledge_completion(completion), Err(Error::Device));
        }
    }

    #[test]
    fn four_sector_read_with_short_or_missing_status_keeps_dma_quarantined() {
        const BYTES: usize = 4 * SECTOR_BYTES;
        for (len, status) in [(2048, Some(0)), (2049, None), (2049, Some(1))] {
            let (mut b, p, memory) = fixture_with_width::<BYTES>();
            let mut out = [0xaa; BYTES];
            let token = b.begin(Operation::Read(0), &out, true, true, &p).unwrap();
            unsafe { complete_transfer(memory, token.slot, BYTES, len, status) };
            assert_eq!(b.poll(&mut out, &p), Err(Error::Response));
            assert_eq!(out, [0xaa; BYTES]);
            assert_eq!(b.free(), 7);
            assert_eq!(b.acknowledge(token), Err(Error::Response));
            assert_eq!(
                b.begin(Operation::Read(0), &out, true, true, &p),
                Err(Error::Device)
            );
        }
    }
    #[test]
    fn real_four_sector_batch_retains_buffers_through_ack() {
        let (mut b, p, m) = fixture();
        assert!(b.is_quiescent());
        b.set_notify_policy(4, 9, 1_000_000, 0).unwrap();
        let ts: [Token; 4] = core::array::from_fn(|i| {
            b.begin(Operation::Read(i as u64), &[0; 512], false, false, &p)
                .unwrap()
        });
        assert_eq!(b.notify_stats().doorbells, 1);
        assert!(!b.is_quiescent());
        assert_eq!(b.notify_stats().last_completed_version, 0);
        unsafe {
            complete(m, ts[2].slot, true, 0);
        }
        let mut out = [0; 512];
        let c = b.poll(&mut out, &p).unwrap().unwrap();
        assert_eq!(c.operation, Operation::Read(2));
        assert_eq!(out, [0x5a; 512]);
        assert_eq!(b.free(), 4);
        assert_eq!(c.notify_version, 9);
        b.acknowledge(c.token).unwrap();
        assert_eq!(b.free(), 5);
        assert!(!b.is_quiescent());
    }
    #[test]
    fn used_observation_precedes_ack_and_keeps_ambiguous_deadlines_unknown() {
        let (mut block, p, memory) = fixture();
        p.clock.set(20);
        let token = block
            .begin(Operation::Read(0), &[0; 512], true, true, &p)
            .unwrap();
        // SAFETY: the test device returns this exact outstanding read.
        unsafe { complete(memory, token.slot(), true, 0) };
        p.clock.set(100);
        let completion = block
            .poll_with_checkpoint(&mut [0; 512], &p, &mut || {
                p.clock.set(p.clock.get() + 10);
                Ok::<_, ()>(())
            })
            .unwrap()
            .unwrap();
        let timing = completion.timing;
        assert_eq!(timing.prepared_ns, 20);
        assert!(timing.used_observed_ns >= 100);
        assert!(timing.ack_ns > timing.used_observed_ns);
        assert_eq!(completion.latency_ns, timing.ack_ns - 20);
        assert_eq!(
            timing.by_deadline(timing.used_observed_ns, Some(0)),
            Some(true)
        );
        assert_eq!(timing.by_deadline(timing.used_observed_ns, Some(1)), None);
        assert_eq!(timing.by_deadline(18, Some(1)), Some(false));
        assert_eq!(timing.by_deadline(20, Some(0)), None);
        assert_eq!(timing.by_deadline(u64::MAX, None), None);
        assert_eq!(timing.by_deadline(u64::MAX, Some(u64::MAX)), None);
        assert!(!block.is_quiescent());
        block.acknowledge_completion(completion).unwrap();
    }

    #[test]
    fn predeadline_empty_poll_cannot_timeout_after_completion_during_ack() {
        let (mut b, p, m) = fixture();
        let token = b
            .begin(Operation::Read(0), &[0; 512], true, true, &p)
            .unwrap();
        p.idle_completion.set(Some((m, token.slot, true)));
        p.idle_clock.set(Some(250_000_000));
        let mut out = [0; 512];
        assert_eq!(b.poll(&mut out, &p), Ok(None));
        assert_eq!(p.clock.get(), 250_000_000);
        let completion = b.poll(&mut out, &p).unwrap().unwrap();
        assert_eq!(completion.token, token);
        assert_eq!(out, [0x5a; 512]);
        assert_eq!(b.notify_stats().errors, 0);
        assert!(
            !b.is_quiescent(),
            "completion still owns DMA until acknowledge"
        );
        b.acknowledge(token).unwrap();
        assert_eq!(b.free(), b.capacity());
        assert!(b.is_quiescent());
    }
    #[test]
    fn empty_queue_observed_after_original_deadline_still_times_out() {
        let (mut b, p, _) = fixture();
        let token = b
            .begin(Operation::Read(0), &[0; 512], true, true, &p)
            .unwrap();
        p.clock.set(249_000_000);
        assert_eq!(b.poll(&mut [0; 512], &p), Ok(None));
        p.clock.set(250_000_000);
        assert_eq!(b.poll(&mut [0; 512], &p), Err(Error::Timeout));
        assert!(!b.is_quiescent());
        assert_eq!(b.free(), b.capacity() - 1);
        assert!(b.acknowledge(token).is_err());
        assert_eq!(
            b.begin(Operation::Read(1), &[0; 512], true, true, &p),
            Err(Error::Device)
        );
    }
    #[test]
    fn stalled_empty_poll_does_not_restart_or_extend_original_deadline() {
        let (mut b, p, _) = fixture();
        b.begin(Operation::Read(0), &[0; 512], true, true, &p)
            .unwrap();
        p.idle_clock.set(Some(250_000_000));
        assert_eq!(b.poll(&mut [0; 512], &p), Ok(None));
        assert_eq!(b.poll(&mut [0; 512], &p), Err(Error::Timeout));
        assert_eq!(b.notify_stats().published, 1);
        assert_eq!(b.notify_stats().completed, 0);
    }

    // Exercise the actual legacy begin when the metered API is absent. A
    // removed checkpoint path must fail behaviorally, not only fail to build.
    #[allow(dead_code)]
    trait LegacyBeginCheckpoint<const BYTES: usize> {
        fn begin_with_checkpoint<E>(
            &mut self,
            operation: Operation,
            data: &[u8; BYTES],
            synchronous: bool,
            isolated: bool,
            p: &impl Platform,
            checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
        ) -> Result<Token, PollError<E>>;
    }
    impl<const BYTES: usize> LegacyBeginCheckpoint<BYTES> for BatchedBlockIo<BYTES> {
        fn begin_with_checkpoint<E>(
            &mut self,
            operation: Operation,
            data: &[u8; BYTES],
            synchronous: bool,
            isolated: bool,
            p: &impl Platform,
            _checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
        ) -> Result<Token, PollError<E>> {
            self.begin(operation, data, synchronous, isolated, p)
                .map_err(PollError::Driver)
        }
    }

    #[test]
    fn metered_begin_refusal_before_acceptance_keeps_the_empty_queue() {
        // Match scratch_blk's actual 2048-byte READ/WRITE request width.
        for operation in [Operation::Read(0), Operation::Write(0), Operation::Flush] {
            for refused_at in 1..=4 {
                let (mut block, platform, memory) = fixture_with_width::<2048>();
                let meter = MeteredHost {
                    inner: &platform,
                    refused: Cell::new(false),
                };
                let mut calls = 0;
                let result = block.begin_with_checkpoint(
                    operation,
                    &[0x42; 2048],
                    true,
                    false,
                    &meter,
                    &mut || {
                        calls += 1;
                        if calls == refused_at {
                            meter.refused.set(true);
                            Err(calls)
                        } else {
                            Ok(())
                        }
                    },
                );
                assert_eq!(result, Err(PollError::Checkpoint(refused_at)));
                assert_eq!(calls, refused_at);
                assert!(matches!(block.state, DeviceState::RecoveryFenced));
                assert_eq!(block.pending, [None; MAX_CHAINS]);
                assert_eq!(block.queue.retained_chains(), [None; MAX_CHAINS]);
                assert_eq!(block.free(), block.capacity());
                assert_eq!(block.notify_stats().published, 0);
                assert_eq!(block.reset, None);
                assert_eq!(block.transport.status(), 15);
                assert_eq!(unsafe { read_volatile((memory + 4098) as *const u16) }, 0);
            }
        }
    }

    #[test]
    fn metered_begin_prepared_refusal_keeps_an_enumerable_private_request() {
        for operation in [Operation::Read(0), Operation::Write(0), Operation::Flush] {
            let (mut block, platform, memory) = fixture_with_width::<2048>();
            platform.clock.set(5_000_000);
            let meter = MeteredHost {
                inner: &platform,
                refused: Cell::new(false),
            };
            let mut calls = 0;
            assert_eq!(
                block.begin_with_checkpoint(
                    operation,
                    &[0x42; 2048],
                    true,
                    false,
                    &meter,
                    &mut || {
                        calls += 1;
                        if calls == 5 {
                            meter.refused.set(true);
                            Err("prepared")
                        } else {
                            Ok(())
                        }
                    },
                ),
                Err(PollError::Checkpoint("prepared"))
            );
            assert_eq!(calls, 5);
            let original = block.pending;
            let (token, held_operation, started) =
                original.iter().flatten().next().copied().unwrap();
            assert_eq!((held_operation, started), (operation, 5));
            assert_eq!(original.iter().flatten().count(), 1);
            let chain = block.queue.retained_chains()[usize::from(token.slot)].unwrap();
            assert_eq!(chain.token, token);
            assert_eq!(chain.state, crate::queue::RetainedState::Private);
            assert_eq!(block.retained_requests(), (1, 0));
            assert_eq!(block.free(), block.capacity() - 1);
            assert_eq!(block.notify_stats().published, 0);
            assert_eq!(block.transport.status(), 15);
            assert_eq!(block.reset, None);
            assert_eq!(unsafe { read_volatile((memory + 4098) as *const u16) }, 0);
            let custody = block.terminal_custody().unwrap();
            assert_eq!(
                custody.requests[usize::from(token.slot)].unwrap().token,
                token
            );
            assert!(block.acknowledge(token).is_err());
            assert_eq!(
                block.begin_with_checkpoint(
                    operation,
                    &[0; 2048],
                    true,
                    false,
                    &meter,
                    &mut || -> Result<(), ()> { panic!("fenced begin renewed its grant") },
                ),
                Err(PollError::Driver(Error::Device))
            );
            assert_eq!(block.pending, original, "dirty private slot was reused");
        }
    }

    #[test]
    fn metered_begin_refusal_preserves_previously_published_custody() {
        for refused_at in 1..=5 {
            let (mut block, platform, memory) = fixture();
            platform.clock.set(5_000_000);
            let first = block
                .begin(Operation::Write(0), &[0x42; 512], true, false, &platform)
                .unwrap();
            let original = block.pending[usize::from(first.slot)];
            let meter = MeteredHost {
                inner: &platform,
                refused: Cell::new(false),
            };
            let mut calls = 0;
            let result = block.begin_with_checkpoint(
                Operation::Read(1),
                &[0; 512],
                true,
                false,
                &meter,
                &mut || {
                    calls += 1;
                    if calls == refused_at {
                        meter.refused.set(true);
                        Err(calls)
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(result, Err(PollError::Checkpoint(refused_at)));
            assert_eq!(block.pending[usize::from(first.slot)], original);
            assert_eq!(
                block.queue.retained_chains()[usize::from(first.slot)]
                    .unwrap()
                    .state,
                crate::queue::RetainedState::Published
            );
            assert_eq!(block.notify_stats().published, 1);
            assert_eq!(unsafe { read_volatile((memory + 4098) as *const u16) }, 1);
            assert_eq!(
                block.retained_requests(),
                (if refused_at == 5 { 2 } else { 1 }, 0)
            );
            assert_eq!(block.transport.status(), 15);
            assert_eq!(block.reset, None);
            assert!(block.acknowledge(first).is_err());
        }
    }

    #[test]
    fn metered_begin_refusal_after_old_private_flush_preserves_publication() {
        let (mut block, platform, memory) = fixture();
        block.set_notify_policy(8, 9, 1_000_000_000, 0).unwrap();
        let first = block
            .begin(Operation::Read(0), &[0; 512], false, false, &platform)
            .unwrap();
        let original = block.pending;
        platform.clock.set(crate::queue::MAX_DELAY_NS);
        let mut calls = 0;
        assert_eq!(
            block.begin_with_checkpoint(
                Operation::Read(1),
                &[0; 512],
                false,
                false,
                &platform,
                &mut || {
                    calls += 1;
                    if calls == 4 {
                        Err("after old flush")
                    } else {
                        Ok(())
                    }
                }
            ),
            Err(PollError::Checkpoint("after old flush"))
        );
        assert_eq!(calls, 4);
        assert_eq!(block.pending, original);
        assert_eq!(
            block.queue.retained_chains()[usize::from(first.slot)]
                .unwrap()
                .state,
            crate::queue::RetainedState::Published
        );
        assert_eq!(block.notify_stats().published, 1);
        assert_eq!(block.notify_stats().pending, 0);
        assert_eq!(unsafe { read_volatile((memory + 4098) as *const u16) }, 1);
        assert_eq!(block.retained_requests(), (1, 0));
        assert_eq!(block.transport.status(), 15);
        assert_eq!(block.reset, None);
        assert!(block.acknowledge(first).is_err());
    }

    #[test]
    fn metered_begin_renewals_preserve_the_original_device_deadline() {
        let (mut block, platform, _) = fixture();
        platform.clock.set(5_000_000);
        let mut calls = 0;
        let token = block
            .begin_with_checkpoint(
                Operation::Read(0),
                &[0; 512],
                true,
                false,
                &platform,
                &mut || {
                    calls += 1;
                    if calls == 3 || calls == 5 {
                        platform.clock.set(254_000_000);
                    }
                    Ok::<(), ()>(())
                },
            )
            .unwrap();
        assert_eq!(calls, 5);
        assert_eq!(block.pending[usize::from(token.slot)].unwrap().2, 5);
        let original = block.pending;
        assert_eq!(block.poll(&mut [0; 512], &platform), Ok(None));
        platform.clock.set(255_000_000);
        assert_eq!(block.poll(&mut [0; 512], &platform), Err(Error::Timeout));
        assert_eq!(block.pending, original);
        assert_eq!(block.retained_requests(), (1, 0));
        assert_eq!(block.notify_stats().published, 1);
        assert!(block.acknowledge(token).is_err());
    }

    #[test]
    fn metered_begin_records_custody_before_the_last_gate_or_publication() {
        for refuse in [false, true] {
            let (mut block, platform, memory) = fixture();
            let recorded = Cell::new(None);
            let mut calls = 0;
            let result = block.begin_recorded_with_checkpoint::<_, true>(
                Operation::Read(0),
                &[0; 512],
                true,
                &platform,
                |token| {
                    assert_eq!(recorded.replace(Some(token)), None);
                    assert_eq!(unsafe { read_volatile((memory + 4098) as *const u16) }, 0);
                },
                &mut || {
                    calls += 1;
                    assert_eq!(recorded.get().is_some(), calls == 5);
                    assert_eq!(unsafe { read_volatile((memory + 4098) as *const u16) }, 0);
                    if calls == 5 && refuse {
                        Err("recorded")
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(calls, 5);
            let token = recorded.get().unwrap();
            assert_eq!(block.pending[usize::from(token.slot)].unwrap().0, token);
            assert_eq!(
                result,
                if refuse {
                    Err(PollError::Checkpoint("recorded"))
                } else {
                    Ok(token)
                }
            );
            assert_eq!(block.notify_stats().published, u64::from(!refuse));
        }
    }

    #[test]
    fn metered_begin_rechecks_queue_facts_after_each_resuming_gate() {
        for gate in 3..=5 {
            for bad_status in [false, true] {
                let (mut block, platform, memory) = fixture();
                let mut calls = 0;
                let result = block.begin_with_checkpoint(
                    Operation::Read(0),
                    &[0; 512],
                    true,
                    false,
                    &platform,
                    &mut || {
                        calls += 1;
                        if calls == gate {
                            unsafe {
                                if bad_status {
                                    write_volatile((platform.mmio + 0x70) as *mut u32, 15 | 64);
                                } else {
                                    // No published owner can authenticate this new used head.
                                    write_volatile((memory + 8194) as *mut u16, 1);
                                }
                            }
                        }
                        Ok::<(), ()>(())
                    },
                );
                assert_eq!(
                    result,
                    Err(PollError::Driver(if bad_status {
                        Error::Device
                    } else {
                        Error::Queue
                    }))
                );
                assert_eq!(calls, gate);
                assert_eq!(block.retained_requests(), (usize::from(gate == 5), 0));
                assert_eq!(block.notify_stats().published, 0);
                assert_eq!(block.reset, None);
                assert!(matches!(block.state, DeviceState::Failed));
            }
        }
    }

    #[test]
    fn metered_begin_renewal_refreshes_only_publication_age() {
        let (mut block, platform, memory) = fixture();
        block.set_notify_policy(8, 9, 1_000_000_000, 0).unwrap();
        let mut calls = 0;
        let token = block
            .begin_with_checkpoint(
                Operation::Read(0),
                &[0; 512],
                false,
                false,
                &platform,
                &mut || {
                    calls += 1;
                    if calls == 5 {
                        platform.clock.set(crate::queue::MAX_DELAY_NS);
                    }
                    Ok::<(), ()>(())
                },
            )
            .unwrap();
        assert_eq!(calls, 5);
        assert_eq!(
            block.notify_stats().published,
            1,
            "renewal hid the original publication-age cap"
        );
        assert_eq!(block.pending[usize::from(token.slot)].unwrap().2, 0);
        unsafe { complete(memory, token.slot, true, 0) };
        platform.clock.set(100_000);
        let completion = block.poll(&mut [0; 512], &platform).unwrap().unwrap();
        assert_eq!(
            completion.latency_ns, 100_000,
            "queue start moved across renewal"
        );
        block.acknowledge(token).unwrap();
        assert!(block.is_quiescent());
    }

    // The fallback executes the real pre-fix drain if the metered inherent
    // method is missing. It makes removal of that API a behavioral RED (no
    // inner checkpoints), rather than treating a compile error as evidence.
    #[allow(dead_code)]
    trait LegacyDrainCheckpoint {
        fn drain_with_checkpoint<E>(
            &mut self,
            p: &impl Platform,
            checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
        ) -> Result<(), PollError<E>>;
    }
    impl<const BYTES: usize> LegacyDrainCheckpoint for BatchedBlockIo<BYTES> {
        fn drain_with_checkpoint<E>(
            &mut self,
            p: &impl Platform,
            _checkpoint: &mut (impl FnMut() -> Result<(), E> + ?Sized),
        ) -> Result<(), PollError<E>> {
            self.drain(p).map_err(PollError::Driver)
        }
    }

    #[test]
    fn metered_drain_refusal_at_every_boundary_keeps_exact_custody() {
        for operation in [Operation::Read(0), Operation::Write(0)] {
            // Zero, one or two private requests: the first request may have
            // been published by the second begin's pre-enqueue flush_due.
            for private in 0..=2 {
                for refused_at in 1..=3 {
                    let (mut block, platform, memory) = fixture();
                    block.set_notify_policy(8, 9, 1_000_000_000, 0).unwrap();
                    platform.clock.set(5_000_000);
                    let first = block
                        .begin(operation, &[0x42; 512], false, false, &platform)
                        .unwrap();
                    if private == 1 {
                        platform.clock.set(5_050_000);
                    }
                    let second_op = match operation {
                        Operation::Read(_) => Operation::Read(1),
                        _ => Operation::Write(1),
                    };
                    let second = block
                        .begin(second_op, &[0x43; 512], false, false, &platform)
                        .unwrap();
                    if private == 0 {
                        block.drain(&platform).unwrap();
                    }
                    let original = block.pending;
                    let chains = block.queue.retained_chains();
                    assert_eq!(
                        chains
                            .iter()
                            .flatten()
                            .filter(|chain| chain.state == crate::queue::RetainedState::Private)
                            .count(),
                        private
                    );
                    let stats = block.notify_stats();
                    let available = unsafe { read_volatile((memory + 4098) as *const u16) };
                    let meter = MeteredHost {
                        inner: &platform,
                        refused: Cell::new(false),
                    };
                    let mut calls = 0;
                    let result = block.drain_with_checkpoint(&meter, &mut || {
                        calls += 1;
                        if calls == refused_at {
                            meter.refused.set(true);
                            Err(refused_at)
                        } else {
                            Ok(())
                        }
                    });
                    assert_eq!(
                        result,
                        Err(PollError::Checkpoint(refused_at)),
                        "explicit drain skipped its inner execution-grant check"
                    );
                    assert_eq!(calls, refused_at);
                    assert!(matches!(block.state, DeviceState::RecoveryFenced));
                    assert_eq!(
                        block.transport.status(),
                        15,
                        "refusal poisoned/reset the transport"
                    );
                    assert_eq!(
                        block.pending, original,
                        "token/operation/original start changed"
                    );
                    assert_eq!(block.queue.retained_chains(), chains);
                    assert_eq!(block.notify_stats(), stats);
                    assert_eq!(
                        unsafe { read_volatile((memory + 4098) as *const u16) },
                        available
                    );
                    assert_eq!(block.free(), block.capacity() - 2);
                    assert_eq!(block.retained_requests(), (2, 0));
                    let retained = block.terminal_custody().unwrap();
                    assert_eq!(retained.reset, None);
                    for token in [first, second] {
                        assert_eq!(
                            retained.requests[usize::from(token.slot)],
                            Some(RetainedBlock {
                                token,
                                operation: original[usize::from(token.slot)].unwrap().1,
                                completed: false,
                            })
                        );
                        assert!(block.acknowledge(token).is_err());
                    }
                    assert_eq!(block.drain(&meter), Err(Error::Device));
                    assert_eq!(
                        block.drain_with_checkpoint(&meter, &mut || -> Result<(), usize> {
                            panic!("fenced drain invoked another checkpoint")
                        }),
                        Err(PollError::Driver(Error::Device))
                    );
                    assert_eq!(block.poll(&mut [0; 512], &meter), Err(Error::Device));
                    assert_eq!(
                        block.poll_with_checkpoint(
                            &mut [0; 512],
                            &meter,
                            &mut || -> Result<(), usize> {
                                panic!("fenced poll invoked another checkpoint")
                            }
                        ),
                        Err(PollError::Driver(Error::Device))
                    );
                    assert_eq!(
                        block.begin(operation, &[0; 512], false, false, &meter),
                        Err(Error::Device)
                    );
                    assert!(matches!(block.state, DeviceState::RecoveryFenced));
                    assert_eq!(block.transport.status(), 15);
                    assert_eq!(block.pending, original);
                    assert_eq!(block.queue.retained_chains(), chains);
                }
            }
        }
    }

    #[test]
    fn metered_drain_renewals_do_not_restart_the_absolute_device_deadline() {
        let (mut block, platform, _) = fixture();
        block.set_notify_policy(8, 9, 1_000_000_000, 0).unwrap();
        platform.clock.set(5_000_000);
        let token = block
            .begin(Operation::Read(0), &[0; 512], false, false, &platform)
            .unwrap();
        let original = block.pending[usize::from(token.slot)];
        let mut calls = 0;
        assert_eq!(
            block.drain_with_checkpoint(&platform, &mut || {
                calls += 1;
                platform.clock.set(254_000_000);
                Ok::<(), ()>(())
            }),
            Ok(())
        );
        assert_eq!(
            calls, 3,
            "successful drain never settled or renewed its execution grant"
        );
        assert_eq!(block.pending[usize::from(token.slot)], original);
        assert_eq!(block.poll(&mut [0; 512], &platform), Ok(None));
        platform.clock.set(255_000_000);
        assert_eq!(block.poll(&mut [0; 512], &platform), Err(Error::Timeout));
        assert_eq!(block.pending[usize::from(token.slot)], original);
        assert_eq!(block.retained_requests(), (1, 0));
        assert_eq!(block.notify_stats().published, 1);
        assert!(block.acknowledge(token).is_err());
    }

    // Mutate config generation at the second barrier of a snapshot. The
    // actual Transport still performs all MMIO reads; callbacks can see only
    // whole snapshots, never the half-read low/high capacity pair.
    struct DrainHost<'a> {
        inner: &'a Host,
        stage: Cell<u64>,
        snapshot_barriers: Cell<usize>,
        unstable_snapshots: usize,
        refused: Cell<bool>,
    }
    impl<'a> DrainHost<'a> {
        fn new(inner: &'a Host, unstable_snapshots: usize) -> Self {
            Self {
                inner,
                stage: Cell::new(0),
                snapshot_barriers: Cell::new(0),
                unstable_snapshots,
                refused: Cell::new(false),
            }
        }
        fn live(&self) {
            assert!(
                !self.refused.get(),
                "drain touched the platform after refusal"
            );
        }
    }
    unsafe impl Platform for DrainHost<'_> {
        fn physical(&self, address: usize, len: usize) -> Result<u64, Error> {
            self.live();
            self.inner.physical(address, len)
        }
        unsafe fn sync(&self, address: usize, len: usize) {
            self.live();
            unsafe { self.inner.sync(address, len) };
        }
        fn diagnostic_stage(&self, stage: u64) {
            self.live();
            self.stage.set(stage);
            self.inner.diagnostic_stage(stage);
        }
        fn barrier(&self) {
            self.live();
            if matches!(self.stage.get(), 29 | 30 | 36 | 37) {
                let count = self.snapshot_barriers.get() + 1;
                self.snapshot_barriers.set(count);
                if count.is_multiple_of(2) && count / 2 <= self.unstable_snapshots {
                    let address = (self.inner.mmio + 0xfc) as *mut u32;
                    unsafe { write_volatile(address, read_volatile(address) + 1) };
                }
            }
            self.inner.barrier();
        }
        fn now_ms(&self) -> u64 {
            self.live();
            self.inner.now_ms()
        }
        fn now_ns(&self) -> u64 {
            self.live();
            self.inner.now_ns()
        }
    }

    #[test]
    fn metered_begin_checks_every_whole_capacity_snapshot_before_preparation() {
        for refused_at in 1..=12 {
            let (mut block, platform, memory) = fixture();
            block.config_generation = 7;
            let meter = DrainHost::new(&platform, 7);
            let mut calls = 0;
            let result = block.begin_with_checkpoint(
                Operation::Read(0),
                &[0; 512],
                true,
                false,
                &meter,
                &mut || {
                    calls += 1;
                    let expected = match calls {
                        1 => 36,
                        2..=9 => 37,
                        10 => 38,
                        11 => 39,
                        _ => 40,
                    };
                    assert_eq!(meter.stage.get(), expected);
                    if calls <= 9 {
                        assert_eq!(meter.snapshot_barriers.get(), 2 * (calls - 1));
                    }
                    assert_eq!(unsafe { read_volatile((memory + 4098) as *const u16) }, 0);
                    if calls == refused_at {
                        meter.refused.set(true);
                        Err(calls)
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(result, Err(PollError::Checkpoint(refused_at)));
            assert_eq!(calls, refused_at);
            assert!(matches!(block.state, DeviceState::RecoveryFenced));
            assert_eq!(
                block.retained_requests(),
                (usize::from(refused_at == 12), 0)
            );
            assert_eq!(block.notify_stats().published, 0);
            assert_eq!(block.transport.status(), 15);
            assert_eq!(block.reset, None);
        }
    }

    #[test]
    fn metered_begin_known_capacity_fault_precedes_later_budget_refusal() {
        for unstable in [0, CAPACITY_ATTEMPTS] {
            let (mut block, platform, _) = fixture();
            // An immediate matching snapshot has the wrong owner generation;
            // eight unstable snapshots have no accepted capacity at all.
            block.config_generation = 99;
            let meter = DrainHost::new(&platform, unstable);
            let expected_checks = if unstable == 0 { 1 } else { CAPACITY_ATTEMPTS };
            let mut calls = 0;
            let result = block.begin_with_checkpoint(
                Operation::Read(0),
                &[0; 512],
                true,
                false,
                &meter,
                &mut || {
                    calls += 1;
                    if calls > expected_checks {
                        Err("later refusal")
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(result, Err(PollError::Driver(Error::Device)));
            assert_eq!(calls, expected_checks);
            assert!(matches!(block.state, DeviceState::Failed));
            assert_eq!(block.pending, [None; MAX_CHAINS]);
            assert_eq!(block.reset, None);
        }
    }

    #[test]
    fn metered_drain_checks_every_complete_retry_snapshot_before_publication() {
        // Seven inconclusive reads followed by the eighth matching snapshot:
        // one status + eight snapshot + one pre-publication checkpoint.
        for refused_at in 1..=10 {
            let (mut block, platform, memory) = fixture();
            block.set_notify_policy(8, 9, 1_000_000_000, 0).unwrap();
            let token = block
                .begin(Operation::Read(0), &[0; 512], false, false, &platform)
                .unwrap();
            let original = block.pending;
            // Model generation converging to the owner's previously captured
            // configuration, without changing capacity or the request start.
            block.config_generation = 7;
            let meter = DrainHost::new(&platform, 7);
            let mut calls = 0;
            let result = block.drain_with_checkpoint(&meter, &mut || {
                calls += 1;
                assert_eq!(
                    meter.stage.get(),
                    if calls == 1 {
                        29
                    } else if calls == 10 {
                        31
                    } else {
                        30
                    }
                );
                assert_eq!(meter.snapshot_barriers.get(), 2 * (calls - 1).min(8));
                assert_eq!(unsafe { read_volatile((memory + 4098) as *const u16) }, 0);
                if calls == refused_at {
                    meter.refused.set(true);
                    Err(calls)
                } else {
                    Ok(())
                }
            });
            assert_eq!(result, Err(PollError::Checkpoint(refused_at)));
            assert_eq!(calls, refused_at);
            assert!(matches!(block.state, DeviceState::RecoveryFenced));
            assert_eq!(block.pending, original);
            assert_eq!(block.reset, None);
            assert_eq!(block.transport.status(), 15);
            assert_eq!(block.retained_requests(), (1, 0));
            assert_eq!(
                block.queue.retained_chains()[usize::from(token.slot)]
                    .unwrap()
                    .state,
                crate::queue::RetainedState::Private
            );
            assert!(block.acknowledge(token).is_err());
        }
    }

    #[test]
    fn metered_drain_eighth_matching_snapshot_can_publish_after_renewal() {
        let (mut block, platform, _) = fixture();
        block.set_notify_policy(8, 9, 1_000_000_000, 0).unwrap();
        let token = block
            .begin(Operation::Write(0), &[0x42; 512], false, false, &platform)
            .unwrap();
        let original = block.pending;
        block.config_generation = 7;
        let meter = DrainHost::new(&platform, 7);
        let mut calls = 0;
        assert_eq!(
            block.drain_with_checkpoint(&meter, &mut || {
                calls += 1;
                assert_eq!(meter.snapshot_barriers.get(), 2 * (calls - 1).min(8));
                Ok::<(), ()>(())
            }),
            Ok(())
        );
        assert_eq!(calls, 10);
        assert_eq!(meter.snapshot_barriers.get(), 16);
        assert_eq!(block.pending, original);
        assert_eq!(
            block.queue.retained_chains()[usize::from(token.slot)]
                .unwrap()
                .state,
            crate::queue::RetainedState::Published
        );
        assert_eq!(block.retained_requests(), (1, 0));
        assert_eq!(block.notify_stats().published, 1);
        assert!(
            block.acknowledge(token).is_err(),
            "drain alone certified a block response"
        );
    }

    #[test]
    fn metered_drain_known_driver_fault_precedes_a_later_refusal() {
        for fault in 0..5 {
            let (mut block, platform, _) = fixture();
            block.set_notify_policy(8, 9, 1_000_000_000, 0).unwrap();
            let token = block
                .begin(Operation::Read(0), &[0; 512], false, false, &platform)
                .unwrap();
            let original = block.pending;
            let meter = DrainHost::new(&platform, if fault == 3 { 8 } else { 0 });
            let expected_checks = [0, 1, 1, 8, 3][fault];
            unsafe {
                match fault {
                    0 => write_volatile((platform.mmio + 0x70) as *mut u32, 15 | 64),
                    1 => write_volatile((platform.mmio + 0x100) as *mut u32, 4097),
                    2 => write_volatile((platform.mmio + 0xfc) as *mut u32, 1),
                    4 => {
                        block.transport.set_status(0);
                        block.transport.set_status(15);
                    }
                    _ => {}
                }
            }
            let mut calls = 0;
            let result = block.drain_with_checkpoint(&meter, &mut || {
                calls += 1;
                if calls > expected_checks {
                    Err("later refusal")
                } else {
                    Ok(())
                }
            });
            assert_eq!(
                result,
                Err(PollError::Driver(if fault == 4 {
                    Error::Queue
                } else {
                    Error::Device
                }))
            );
            assert_eq!(calls, expected_checks);
            assert!(matches!(block.state, DeviceState::Failed));
            assert_eq!(block.pending, original);
            assert_eq!(block.retained_requests(), (1, 0));
            assert_eq!(block.reset, None);
            assert_eq!(block.notify_stats().published, 0);
            assert!(block.acknowledge(token).is_err());
        }
    }

    #[test]
    fn metered_drain_success_matches_unmetered_publication_and_custody() {
        for operation in [Operation::Read(0), Operation::Write(0)] {
            let mut outcomes = std::vec::Vec::new();
            for metered in [false, true] {
                let (mut block, platform, memory) = fixture();
                block.set_notify_policy(8, 9, 1_000_000_000, 0).unwrap();
                let token = block
                    .begin(operation, &[0x42; 512], false, false, &platform)
                    .unwrap();
                let original = block.pending;
                if metered {
                    block
                        .drain_with_checkpoint(&platform, &mut || Ok::<(), ()>(()))
                        .unwrap();
                } else {
                    block.drain(&platform).unwrap();
                }
                assert_eq!(block.pending, original);
                assert!(matches!(block.state, DeviceState::Live));
                assert_eq!(block.reset, None);
                assert_eq!(
                    block.queue.retained_chains()[usize::from(token.slot)]
                        .unwrap()
                        .state,
                    crate::queue::RetainedState::Published
                );
                assert!(block.acknowledge(token).is_err());
                outcomes.push((
                    block.notify_stats(),
                    block.free(),
                    block.retained_requests(),
                    unsafe { read_volatile((memory + 4098) as *const u16) },
                    block.transport.status(),
                ));
            }
            assert_eq!(outcomes[0], outcomes[1]);
        }
    }

    // Exercise the real Transport reads. Each pair of platform barriers is
    // one complete generation/low/high/generation snapshot; the callback
    // must never run between the two halves. This deliberately changes
    // generation to model bounded retry, not native MMIO timing.
    struct CapacityHost<'a> {
        inner: &'a Host,
        stage: Cell<u64>,
        barriers: Cell<usize>,
        check_barriers: Cell<usize>,
        unstable: usize,
        zero_capacity_retries: bool,
        refused: Cell<bool>,
    }
    impl<'a> CapacityHost<'a> {
        fn new(inner: &'a Host, unstable: usize) -> Self {
            Self {
                inner,
                stage: Cell::new(0),
                barriers: Cell::new(0),
                check_barriers: Cell::new(0),
                unstable,
                zero_capacity_retries: false,
                refused: Cell::new(false),
            }
        }
        fn live(&self) {
            assert!(!self.refused.get(), "capacity work continued after refusal");
        }
    }
    unsafe impl Platform for CapacityHost<'_> {
        fn physical(&self, address: usize, len: usize) -> Result<u64, Error> {
            self.live();
            self.inner.physical(address, len)
        }
        unsafe fn sync(&self, address: usize, len: usize) {
            self.live();
            unsafe { self.inner.sync(address, len) };
        }
        fn diagnostic_stage(&self, stage: u64) {
            self.live();
            self.stage.set(stage);
            if stage == 32 {
                self.check_barriers.set(0);
            }
            self.inner.diagnostic_stage(stage);
        }
        fn barrier(&self) {
            self.live();
            // Stage zero also runs the pre-fix initial capacity path, so the
            // regression is a behavioral failure rather than a missing API.
            if matches!(self.stage.get(), 0 | 32 | 33) {
                let count = self.barriers.get() + 1;
                self.barriers.set(count);
                let within_check = self.check_barriers.get() + 1;
                self.check_barriers.set(within_check);
                if self.zero_capacity_retries && !within_check.is_multiple_of(2) {
                    let sectors = if within_check / 2 < self.unstable {
                        0
                    } else {
                        4096
                    };
                    unsafe { write_volatile((self.inner.mmio + 0x100) as *mut u32, sectors) };
                } else if !self.zero_capacity_retries
                    && count.is_multiple_of(2)
                    && count / 2 <= self.unstable
                {
                    let generation = (self.inner.mmio + 0xfc) as *mut u32;
                    unsafe { write_volatile(generation, read_volatile(generation) + 1) };
                }
            }
            self.inner.barrier();
        }
        fn now_ms(&self) -> u64 {
            self.live();
            self.inner.now_ms()
        }
        fn now_ns(&self) -> u64 {
            self.live();
            self.inner.now_ns()
        }
    }

    #[test]
    fn metered_poll_capacity_refusal_stops_before_the_next_snapshot_or_queue_access() {
        // Refuse after status, after each inconclusive snapshot, or after
        // the eighth matching snapshot. Published DMA custody stays exact.
        for refused_snapshot in 0..=8 {
            let (mut block, platform, memory) = fixture();
            platform.clock.set(5_000_000);
            let token = block
                .begin(Operation::Read(0), &[0; 512], true, true, &platform)
                .unwrap();
            unsafe { complete(memory, token.slot, true, 0) };
            let original = block.pending;
            let chains = block.queue.retained_chains();
            block.config_generation = 7;
            let meter = CapacityHost::new(&platform, 7);
            let mut out = [0xaa; 512];
            let result = block.poll_with_checkpoint(&mut out, &meter, &mut || {
                assert!(meter.barriers.get().is_multiple_of(2));
                let at_refusal = if refused_snapshot == 0 {
                    meter.stage.get() == 32
                } else {
                    meter.stage.get() == 33 && meter.barriers.get() == 2 * refused_snapshot
                };
                if at_refusal {
                    meter.refused.set(true);
                    Err("capacity grant refused")
                } else {
                    Ok(())
                }
            });
            assert_eq!(result, Err(PollError::Checkpoint("capacity grant refused")));
            assert_eq!(meter.barriers.get(), 2 * refused_snapshot);
            assert!(matches!(block.state, DeviceState::RecoveryFenced));
            assert_eq!(block.transport.status(), 15);
            assert_eq!(block.reset, None);
            assert_eq!(block.pending, original);
            assert_eq!(block.queue.retained_chains(), chains);
            assert_eq!(block.retained_requests(), (1, 0));
            assert_eq!(out, [0xaa; 512]);
            assert!(block.acknowledge(token).is_err());
        }
    }

    #[test]
    fn metered_poll_capacity_eighth_match_can_resume_without_restarting_the_request() {
        let (mut block, platform, memory) = fixture();
        platform.clock.set(5_000_000);
        let token = block
            .begin(Operation::Read(0), &[0; 512], true, true, &platform)
            .unwrap();
        let original = block.pending[usize::from(token.slot)];
        unsafe { complete(memory, token.slot, true, 0) };
        block.config_generation = 7;
        let meter = CapacityHost::new(&platform, 7);
        let mut capacity_checks = std::vec::Vec::new();
        let mut out = [0xaa; 512];
        let completion = block
            .poll_with_checkpoint(&mut out, &meter, &mut || {
                assert!(meter.barriers.get().is_multiple_of(2));
                if matches!(meter.stage.get(), 32 | 33) {
                    capacity_checks.push((meter.stage.get(), meter.barriers.get()));
                    // A renewed execution grant may cross the original
                    // device deadline; an observed completion still wins.
                    platform.clock.set(255_000_000);
                }
                Ok::<(), ()>(())
            })
            .unwrap()
            .unwrap();
        let mut expected = std::vec![(32, 0)];
        expected.extend((1..=8).map(|snapshot| (33, 2 * snapshot)));
        expected.extend([(32, 16), (33, 18)]);
        assert_eq!(capacity_checks, expected);
        assert_eq!(completion.token, token);
        assert_eq!(completion.operation, Operation::Read(0));
        assert_eq!(original.unwrap().2, 5);
        assert_eq!(out, [0x5a; 512]);
        assert_eq!(block.retained_requests(), (0, 1));
        assert_eq!(block.free(), block.capacity() - 1);
        block.acknowledge(token).unwrap();
        assert!(block.is_quiescent());
    }

    #[test]
    fn metered_poll_capacity_recheck_refusal_keeps_queue_completion_unverified() {
        for refused_stage in [32, 33] {
            let (mut block, platform, memory) = fixture();
            platform.clock.set(5_000_000);
            let token = block
                .begin(Operation::Read(0), &[0; 512], true, true, &platform)
                .unwrap();
            let original = block.pending;
            unsafe { complete(memory, token.slot, true, 0) };
            let meter = CapacityHost::new(&platform, 0);
            let mut seen = 0;
            let mut out = [0xaa; 512];
            assert_eq!(
                block.poll_with_checkpoint(&mut out, &meter, &mut || {
                    if meter.stage.get() == refused_stage {
                        seen += 1;
                        if seen == 2 {
                            meter.refused.set(true);
                            return Err("recheck refused");
                        }
                    }
                    Ok(())
                }),
                Err(PollError::Checkpoint("recheck refused"))
            );
            assert_eq!(seen, 2);
            assert!(matches!(block.state, DeviceState::RecoveryFenced));
            assert_eq!(block.pending, original);
            assert_eq!(block.retained_requests(), (1, 0));
            assert_eq!(block.reset, None);
            assert_eq!(block.transport.status(), 15);
            assert_eq!(out, [0xaa; 512]);
            assert_eq!(
                block.queue.retained_chains()[usize::from(token.slot)]
                    .unwrap()
                    .state,
                crate::queue::RetainedState::Complete
            );
            assert!(block.acknowledge(token).is_err());
        }
    }

    #[test]
    fn metered_poll_capacity_two_eighth_matches_use_at_most_twenty_nine_checkpoints() {
        let (mut block, platform, memory) = fixture();
        let token = block
            .begin(Operation::Read(0), &[0; 512], true, true, &platform)
            .unwrap();
        unsafe { complete(memory, token.slot, true, 0) };
        let mut meter = CapacityHost::new(&platform, 7);
        // Seven zero-valued inconclusive snapshots per check, then the
        // original nonzero geometry. No device generation is invented.
        meter.zero_capacity_retries = true;
        let mut calls = 0;
        let mut capacity_ordinals = std::vec::Vec::new();
        let completion = block
            .poll_with_checkpoint(&mut [0; 512], &meter, &mut || {
                calls += 1;
                if matches!(meter.stage.get(), 32 | 33) {
                    assert!(meter.barriers.get().is_multiple_of(2));
                    capacity_ordinals.push((meter.stage.get(), calls));
                }
                Ok::<(), ()>(())
            })
            .unwrap()
            .unwrap();
        let mut expected = std::vec![(32, 2)];
        expected.extend((3..=10).map(|ordinal| (33, ordinal)));
        expected.push((32, 20));
        expected.extend((21..=28).map(|ordinal| (33, ordinal)));
        assert_eq!(capacity_ordinals, expected);
        assert_eq!(calls, 29);
        assert_eq!(meter.stage.get(), 34);
        assert_eq!(meter.barriers.get(), 32);
        assert_eq!(completion.token, token);
        assert_eq!(block.retained_requests(), (0, 1));
        block.acknowledge(token).unwrap();
        assert!(block.is_quiescent());
    }

    #[test]
    fn metered_poll_capacity_eighth_unstable_snapshot_is_device_fault_before_callback() {
        let (mut block, platform, _) = fixture();
        let token = block
            .begin(Operation::Read(0), &[0; 512], true, true, &platform)
            .unwrap();
        let original = block.pending;
        block.config_generation = 8;
        let meter = CapacityHost::new(&platform, 8);
        let mut snapshots_checked = 0;
        assert_eq!(
            block.poll_with_checkpoint(&mut [0; 512], &meter, &mut || {
                if meter.stage.get() == 33 {
                    snapshots_checked += 1;
                    if snapshots_checked == 8 {
                        return Err("later refusal must not mask device fault");
                    }
                }
                Ok(())
            }),
            Err(PollError::Driver(Error::Device))
        );
        assert_eq!(snapshots_checked, 7);
        // The failure poison may issue another platform barrier. Count
        // snapshots from generation instead of including that fail path.
        assert_eq!(
            unsafe { read_volatile((platform.mmio + 0xfc) as *const u32) },
            8
        );
        assert!(matches!(block.state, DeviceState::Failed));
        assert_eq!(block.pending, original);
        assert_eq!(block.retained_requests(), (1, 0));
        assert_eq!(block.reset, None);
        assert!(block.acknowledge(token).is_err());
    }

    // Reject any access other than a used-header acquisition followed by
    // its barrier. Publish a response on a chosen barrier to test ordering.
    struct HintHost {
        base: usize,
        slot: u8,
        publish: usize,
        pending: Cell<bool>,
        probes: Cell<usize>,
        ms: Cell<u64>,
    }
    unsafe impl Platform for HintHost {
        fn physical(&self, _: usize, _: usize) -> Result<u64, Error> {
            panic!("unexpected mapping")
        }
        unsafe fn sync(&self, address: usize, len: usize) {
            assert_eq!((address, len), (self.base + 8192, 4));
            assert!(!self.pending.replace(true));
        }
        fn barrier(&self) {
            assert!(self.pending.replace(false));
            self.probes.set(self.probes.get() + 1);
            if self.probes.get() == self.publish {
                // SAFETY: fixture owns this pinned, published read.
                unsafe { complete(self.base, self.slot, true, 0) };
            }
        }
        fn now_ms(&self) -> u64 {
            assert!(!self.pending.get());
            self.ms.get()
        }
    }

    #[test]
    fn idle_read_hint_is_bounded_and_cannot_extend_the_original_timeout() {
        let (mut block, platform, base) = fixture();
        let token = block
            .begin(Operation::Read(0), &[0; 512], true, false, &platform)
            .unwrap();
        let hint = HintHost {
            base,
            slot: token.slot,
            publish: 0,
            pending: Cell::new(false),
            probes: Cell::new(0),
            ms: Cell::new(0),
        };
        let pending = block.pending;
        block.wait_for_read_progress(&hint);
        assert_eq!(hint.probes.get(), 16, "frozen clock must not hang");
        assert!(!hint.pending.get());
        for ms in [249, 250, 251] {
            hint.ms.set(ms);
            block.wait_for_read_progress(&hint);
            assert_eq!(hint.probes.get(), 16);
        }
        assert_eq!(block.pending, pending);
        platform.clock.set(250_000_000);
        assert!(matches!(
            block.poll(&mut [0; 512], &platform),
            Err(Error::Timeout)
        ));
        hint.ms.set(0);
        block.wait_for_read_progress(&hint);
        assert_eq!(hint.probes.get(), 16);
    }

    #[test]
    fn idle_read_hint_never_consumes_or_certifies_a_completion() {
        for fault in [None, Some(0x70), Some(0x100)] {
            let (mut block, platform, base) = fixture();
            let token = block
                .begin(Operation::Read(0), &[0; 512], true, false, &platform)
                .unwrap();
            let hint = HintHost {
                base,
                slot: token.slot,
                publish: 3,
                pending: Cell::new(false),
                probes: Cell::new(0),
                ms: Cell::new(0),
            };
            let before = block.pending;
            block.wait_for_read_progress(&hint);
            assert_eq!(hint.probes.get(), 3);
            assert!(!hint.pending.get());
            assert_eq!(block.pending, before);
            assert_eq!(block.notify_stats().completed, 0);
            let mut out = [0; 512];
            if let Some(offset) = fault {
                // SAFETY: emulate a reset or a capacity change on fixture MMIO.
                unsafe { write_volatile((platform.mmio + offset) as *mut u32, 1) };
                assert!(matches!(
                    block.poll(&mut out, &platform),
                    Err(Error::Device)
                ));
                assert_eq!(out, [0; 512]);
                assert_eq!(block.pending, before);
            } else {
                assert_eq!(
                    block.poll(&mut out, &platform).unwrap().unwrap().token,
                    token
                );
                assert_eq!(out, [0x5a; 512]);
                block.acknowledge(token).unwrap();
                assert!(block.is_quiescent());
            }
        }
    }

    /// Model an exhausted execution grant: any later device-facing platform
    /// operation is a test failure, including poison/reset barriers and clocks.
    struct MeteredHost<'a> {
        inner: &'a Host,
        refused: Cell<bool>,
    }
    impl MeteredHost<'_> {
        fn live(&self) {
            assert!(
                !self.refused.get(),
                "device work continued after grant refusal"
            );
        }
    }
    unsafe impl Platform for MeteredHost<'_> {
        fn physical(&self, address: usize, len: usize) -> Result<u64, Error> {
            self.live();
            self.inner.physical(address, len)
        }
        unsafe fn sync(&self, address: usize, len: usize) {
            self.live();
            unsafe { self.inner.sync(address, len) };
        }
        fn diagnostic_stage(&self, stage: u64) {
            self.live();
            self.inner.diagnostic_stage(stage);
        }
        fn barrier(&self) {
            self.live();
            self.inner.barrier();
        }
        fn now_ms(&self) -> u64 {
            self.live();
            self.inner.now_ms()
        }
        fn now_ns(&self) -> u64 {
            self.live();
            self.inner.now_ns()
        }
    }

    #[test]
    fn metered_poll_refusal_at_every_boundary_keeps_original_custody() {
        const BYTES: usize = 4 * SECTOR_BYTES;
        // Queue status/publication/index/element/decode/validation/DMA/result,
        // plus block entry/capacity/ACK/recheck/verified-result boundaries.
        const CHECKPOINTS: usize = 15;
        for operation in [Operation::Read(0), Operation::Write(0), Operation::Flush] {
            for refused_at in 1..=CHECKPOINTS {
                let (mut block, platform, memory) = fixture_with_width::<BYTES>();
                platform.clock.set(5_000_000);
                block.set_notify_policy(1, 9, 1_000_000_000, 0).unwrap();
                let token = block
                    .begin(operation, &[0x42; BYTES], true, true, &platform)
                    .unwrap();
                let original = block.pending[usize::from(token.slot)].unwrap();
                let read = matches!(operation, Operation::Read(_));
                unsafe {
                    complete_transfer(
                        memory,
                        token.slot,
                        if read { BYTES } else { 0 },
                        if read { BYTES as u32 + 1 } else { 1 },
                        Some(0),
                    );
                }
                let meter = MeteredHost {
                    inner: &platform,
                    refused: Cell::new(false),
                };
                let mut checkpoints = 0;
                let mut out = [0xaa; BYTES];
                let result = block.poll_with_checkpoint(&mut out, &meter, &mut || {
                    checkpoints += 1;
                    if checkpoints == refused_at {
                        meter.refused.set(true);
                        Err(refused_at)
                    } else {
                        Ok(())
                    }
                });
                assert_eq!(result, Err(PollError::Checkpoint(refused_at)));
                assert_eq!(checkpoints, refused_at);
                assert!(matches!(block.state, DeviceState::RecoveryFenced));
                assert!(!block.is_quiescent());
                assert_eq!(block.free(), block.capacity() - 1);
                assert_eq!(
                    block.transport.status(),
                    15,
                    "refusal poisoned/reset the device"
                );
                assert_eq!(block.reset, None);
                let completed = refused_at == CHECKPOINTS;
                let retained = block.terminal_custody().unwrap();
                assert_eq!(retained.reset, None);
                assert_eq!(
                    retained.requests[usize::from(token.slot)],
                    Some(RetainedBlock {
                        token,
                        operation,
                        completed,
                    })
                );
                assert_eq!(
                    block.retained_requests(),
                    (usize::from(!completed), usize::from(completed))
                );
                let current = block.pending[usize::from(token.slot)].unwrap();
                assert_eq!((current.0, current.1), (original.0, original.1));
                assert_eq!(
                    current.2,
                    if completed {
                        COMPLETED_RETAINED
                    } else {
                        original.2
                    }
                );
                let queue_state = block.queue.retained_chains()[usize::from(token.slot)].unwrap();
                assert_eq!(queue_state.token, token);
                assert_eq!(
                    queue_state.state,
                    if refused_at >= 11 {
                        crate::queue::RetainedState::Complete
                    } else {
                        crate::queue::RetainedState::Published
                    }
                );
                assert_eq!(
                    block.notify_stats().last_completed_version,
                    if completed { 9 } else { 0 }
                );
                assert_eq!(out, [if completed && read { 0x5a } else { 0xaa }; BYTES]);
                assert!(block.acknowledge(token).is_err());
                assert_eq!(
                    block.begin(operation, &[0; BYTES], true, true, &meter),
                    Err(Error::Device)
                );
                assert_eq!(block.free(), block.capacity() - 1);
            }
        }
    }

    #[test]
    fn metered_empty_poll_refusal_keeps_unobserved_request_and_original_start() {
        for refused_at in 1..=7 {
            let (mut block, platform, _) = fixture();
            platform.clock.set(7_000_000);
            let token = block
                .begin(Operation::Flush, &[0; 512], true, true, &platform)
                .unwrap();
            let original = block.pending[usize::from(token.slot)].unwrap();
            let meter = MeteredHost {
                inner: &platform,
                refused: Cell::new(false),
            };
            let mut checkpoints = 0;
            assert_eq!(
                block.poll_with_checkpoint(&mut [0; 512], &meter, &mut || {
                    checkpoints += 1;
                    if checkpoints == refused_at {
                        meter.refused.set(true);
                        Err(refused_at)
                    } else {
                        Ok(())
                    }
                }),
                Err(PollError::Checkpoint(refused_at))
            );
            assert_eq!(checkpoints, refused_at);
            assert_eq!(block.pending[usize::from(token.slot)], Some(original));
            assert_eq!(block.retained_requests(), (1, 0));
            assert_eq!(block.terminal_custody().unwrap().reset, None);
            assert_eq!(block.transport.status(), 15);
            assert!(block.acknowledge(token).is_err());
        }
    }

    #[test]
    fn metered_queue_completion_is_not_a_verified_block_response() {
        for (len, status) in [(512, Some(0)), (513, None), (513, Some(1))] {
            let (mut block, platform, memory) = fixture();
            let token = block
                .begin(Operation::Read(0), &[0; 512], true, true, &platform)
                .unwrap();
            unsafe { complete_transfer(memory, token.slot, 512, len, status) };
            let mut checks = 0;
            let mut out = [0xaa; 512];
            assert_eq!(
                block.poll_with_checkpoint(&mut out, &platform, &mut || {
                    checks += 1;
                    Ok::<(), ()>(())
                }),
                Err(PollError::Driver(Error::Response))
            );
            assert_eq!(
                checks, 14,
                "invalid response reached verified-result boundary"
            );
            assert_eq!(block.retained_requests(), (1, 0));
            assert_eq!(out, [0xaa; 512]);
            assert!(block.acknowledge(token).is_err());
            block.fence_for_recovery();
            assert_eq!(
                block.terminal_custody().unwrap().requests[usize::from(token.slot)],
                Some(RetainedBlock {
                    token,
                    operation: Operation::Read(0),
                    completed: false
                })
            );
        }
    }

    #[test]
    fn metered_grant_renewal_preserves_original_absolute_device_deadline() {
        let (mut block, platform, _) = fixture();
        platform.clock.set(5_000_000);
        let token = block
            .begin(Operation::Flush, &[0; 512], true, true, &platform)
            .unwrap();
        platform.clock.set(254_000_000); // One millisecond before the original deadline.
        let mut checks = 0;
        assert_eq!(
            block.poll_with_checkpoint(&mut [0; 512], &platform, &mut || {
                checks += 1;
                if checks == 4 {
                    platform.clock.set(255_000_000);
                }
                Ok::<(), ()>(())
            }),
            Ok(None)
        );
        assert_eq!(checks, 7);
        assert_eq!(block.pending[usize::from(token.slot)].unwrap().2, 5);
        assert_eq!(
            block.poll_with_checkpoint(&mut [0; 512], &platform, &mut || Ok::<(), ()>(())),
            Err(PollError::Driver(Error::Timeout))
        );
        assert_eq!(block.notify_stats().published, 1);
        assert_eq!(block.notify_stats().completed, 0);
        assert_eq!(block.pending[usize::from(token.slot)].unwrap().2, 5);
        assert!(block.acknowledge(token).is_err());
    }

    #[test]
    fn metered_verified_completion_wins_at_deadline_and_retains_until_ack() {
        let (mut block, platform, memory) = fixture();
        let token = block
            .begin(Operation::Read(0), &[0; 512], true, true, &platform)
            .unwrap();
        platform.clock.set(250_000_000);
        unsafe { complete(memory, token.slot, true, 0) };
        let mut checks = 0;
        let mut out = [0; 512];
        let completion = block
            .poll_with_checkpoint(&mut out, &platform, &mut || {
                checks += 1;
                Ok::<(), ()>(())
            })
            .unwrap()
            .unwrap();
        assert_eq!(checks, 15);
        assert_eq!(completion.token, token);
        assert_eq!(out, [0x5a; 512]);
        assert_eq!(block.retained_requests(), (0, 1));
        assert_eq!(block.free(), block.capacity() - 1);
        block.acknowledge(token).unwrap();
        assert!(block.is_quiescent());
    }

    #[test]
    fn already_completed_flush_wins_over_elapsed_timeout() {
        let (mut b, p, m) = fixture();
        let token = b
            .begin(Operation::Flush, &[0; 512], true, true, &p)
            .unwrap();
        unsafe { complete(m, token.slot, false, 0) };
        p.clock.set(250_000_000);
        let completion = b.poll(&mut [0; 512], &p).unwrap().unwrap();
        assert_eq!(completion.operation, Operation::Flush);
        b.acknowledge(token).unwrap();
    }
    #[test]
    fn native_sec_d06_completion_keeps_exact_token_until_valid_ack() {
        let (mut b, p, m) = fixture();
        let token = b
            .begin(Operation::Flush, &[0; 512], true, true, &p)
            .unwrap();
        // A caller cannot return DMA/descriptor custody before the actual
        // used-ring completion and checked device status are observed.
        assert_eq!(b.acknowledge(token), Err(Error::Response));
        assert!(!b.retains_completion(token, Operation::Flush));
        unsafe { complete(m, token.slot, false, 0) };
        let c = b.poll(&mut [0; 512], &p).unwrap().unwrap();
        assert_eq!(c.token, token);
        assert_eq!(c.operation, Operation::Flush);
        assert!(b.retains_completion(token, Operation::Flush));
        assert!(!b.retains_completion(token, Operation::Read(0)));
        assert!(!b.is_quiescent());
        // A delayed ACK does not convert the held completion into a timeout.
        p.clock.set(300_000_000);
        assert_eq!(b.poll(&mut [0; 512], &p), Ok(None));
        let forged = Token {
            generation: token.generation + 1,
            ..token
        };
        assert!(!b.retains_completion(forged, Operation::Flush));
        assert_eq!(b.acknowledge(forged), Err(Error::Response));
        assert!(!b.is_quiescent());
        b.acknowledge(token).unwrap();
        assert!(b.is_quiescent());
        assert_eq!(b.acknowledge(token), Err(Error::Response));
        assert!(!b.retains_completion(token, Operation::Flush));
    }

    #[test]
    fn native_sec_d04_partial_completion_and_timeout_keep_unknown_dma_pinned() {
        let (mut block, platform, memory_base) = fixture();
        block.set_notify_policy(2, 10, 1_000_000, 0).unwrap();
        let first = block
            .begin(Operation::Read(0), &[0; 512], false, false, &platform)
            .unwrap();
        let second = block
            .begin(Operation::Read(1), &[0; 512], false, false, &platform)
            .unwrap();
        assert_ne!(first, second);
        unsafe { complete(memory_base, first.slot, true, 0) };
        let mut out = [0; 512];
        let finished = block.poll(&mut out, &platform).unwrap().unwrap();
        assert_eq!(finished.token, first);
        assert_eq!(out, [0x5a; 512]);
        assert_eq!(block.free(), block.capacity() - 2);
        // Only the first request has a checked device completion. After the
        // other times out, the second request's descriptor and DMA pages must
        // never be reused or inferred cancelled.
        platform.clock.set(250_000_000);
        assert_eq!(block.poll(&mut out, &platform), Err(Error::Timeout));
        // A retry must report the known fault. A fresh grant refusal here
        // would fence the owner and prevent ACK of the first completion.
        assert_eq!(
            block.poll_with_checkpoint(&mut out, &platform, &mut || Err("no grant")),
            Err(PollError::Driver(Error::Device))
        );
        assert!(!block.is_quiescent());
        assert_eq!(block.free(), block.capacity() - 2);
        assert_eq!(
            block.begin(Operation::Read(2), &[0; 512], true, true, &platform),
            Err(Error::Device)
        );
        assert_eq!(block.acknowledge(second), Err(Error::Response));
        // The independent first completion is proven; returning its pages
        // does not turn the still-unknown second request into a free slot.
        block.acknowledge(first).unwrap();
        assert!(!block.is_quiescent());
        assert_eq!(block.free(), block.capacity() - 1);
    }

    #[test]
    fn missing_block_status_never_publishes_success_or_releases_dma() {
        for reused in [false, true] {
            for operation in [Operation::Read(1), Operation::Write(1), Operation::Flush] {
                let (mut b, p, m) = fixture();
                if reused {
                    b.set_notify_policy(1, 1, 1_000_000, 0).unwrap();
                    let prior = b
                        .begin(Operation::Read(0), &[0; 512], true, true, &p)
                        .unwrap();
                    unsafe { complete(m, prior.slot, true, 0) };
                    let c = b.poll(&mut [0; 512], &p).unwrap().unwrap();
                    b.acknowledge(c.token).unwrap();
                    assert_eq!(b.free(), b.capacity());
                }
                b.set_notify_policy(1, 2, 1_000_000, 0).unwrap();
                let token = b.begin(operation, &[0; 512], true, true, &p).unwrap();
                assert_eq!(token.slot, 0);
                let mut out = [0xaa; 512];
                // A device publishes a full used record but omits the status
                // byte. Neither a fresh zero nor a released zero is evidence.
                unsafe {
                    complete_with_status(
                        m,
                        token.slot,
                        matches!(operation, Operation::Read(_)),
                        None,
                    )
                };
                assert_eq!(b.poll(&mut out, &p), Err(Error::Response));
                assert_eq!(out, [0xaa; 512]);
                assert_eq!(b.notify_stats().last_completed_version, u64::from(reused));
                assert_eq!(b.acknowledge(token), Err(Error::Response));
                assert!(!b.is_quiescent());
                assert_eq!(b.free(), b.capacity() - 1);
                assert_eq!(
                    b.begin(Operation::Flush, &[0; 512], true, true, &p),
                    Err(Error::Device)
                );
            }
        }
    }

    #[test]
    fn reset_during_completion_ack_never_certifies_block_result() {
        for operation in [Operation::Read(1), Operation::Write(1), Operation::Flush] {
            let (mut b, p, m) = fixture();
            b.set_notify_policy(1, 2, 1_000_000, 0).unwrap();
            let token = b.begin(operation, &[0; 512], true, true, &p).unwrap();
            unsafe { complete(m, token.slot, matches!(operation, Operation::Read(_)), 0) };
            p.reset_on_completion_ack.set(true);
            let mut out = [0xaa; 512];
            assert_eq!(b.poll(&mut out, &p), Err(Error::Device));
            assert!(!p.reset_on_completion_ack.get());
            assert_eq!(out, [0xaa; 512]);
            assert_eq!(b.notify_stats().last_completed_version, 0);
            assert_eq!(b.acknowledge(token), Err(Error::Response));
            assert_eq!(b.free(), b.capacity() - 1);
            assert!(!b.is_quiescent());
            b.transport.set_status(15);
            assert_eq!(
                b.begin(Operation::Flush, &[0; 512], true, true, &p),
                Err(Error::Device)
            );
        }
    }

    #[test]
    fn invalid_device_status_never_releases_or_acknowledges_policy() {
        let (mut b, p, m) = fixture();
        b.set_notify_policy(1, 2, 1_000_000, 0).unwrap();
        let token = b
            .begin(Operation::Write(0), &[7; 512], true, false, &p)
            .unwrap();
        unsafe {
            complete(m, token.slot, false, 1);
        }
        assert_eq!(b.poll(&mut [0; 512], &p), Err(Error::Response));
        assert_eq!(b.notify_stats().last_completed_version, 0);
        assert_eq!(b.free(), 7);
    }

    #[test]
    fn block_receipt_must_match_the_original_binding_and_operation_until_ack() {
        let (mut a, pa, ma) = fixture_with_width::<2048>();
        let (mut b, pb, mb) = fixture_with_width::<2048>();
        let op = Operation::Write(4);
        let ta = a.begin(op, &[9; 2048], true, true, &pa).unwrap();
        let tb = b.begin(op, &[9; 2048], true, true, &pb).unwrap();
        assert_eq!((ta.slot(), ta.generation()), (tb.slot(), tb.generation()));
        unsafe {
            complete(ma, ta.slot(), false, 0);
            complete(mb, tb.slot(), false, 0);
        }
        let ca = a.poll(&mut [0; 2048], &pa).unwrap().unwrap();
        let cb = b.poll(&mut [0; 2048], &pb).unwrap().unwrap();
        let mut wrong = ca;
        wrong.operation = Operation::Flush;
        assert_eq!(a.acknowledge_completion(wrong), Err(Error::Response));
        wrong = cb;
        wrong.token = ta;
        assert_eq!(a.acknowledge_completion(wrong), Err(Error::Response));
        assert_eq!(a.retained_requests(), (0, 1));
        assert_eq!(b.retained_requests(), (0, 1));
        a.acknowledge_completion(ca).unwrap();
        assert_eq!(a.acknowledge_completion(ca), Err(Error::Response));
        b.acknowledge_completion(cb).unwrap();
        assert!(a.is_quiescent() && b.is_quiescent());
    }

    #[test]
    fn a_delivery_cannot_switch_to_a_different_submission_of_the_same_operation() {
        let (mut device, p, memory) = fixture();
        let op = Operation::Flush;
        let first = device.begin(op, &[0; 512], true, true, &p).unwrap();
        let second = device.begin(op, &[0; 512], true, true, &p).unwrap();
        unsafe {
            complete(memory, first.slot(), false, 0);
            complete(memory, second.slot(), false, 0);
        }
        let original = device.poll(&mut [0; 512], &p).unwrap().unwrap();
        let other = device.poll(&mut [0; 512], &p).unwrap().unwrap();
        let mut changed = original;
        changed.token = other.token;
        assert_eq!(device.acknowledge_completion(changed), Err(Error::Response));
        assert_eq!(device.retained_requests(), (0, 2));
        device.acknowledge_completion(other).unwrap();
        device.acknowledge_completion(original).unwrap();
        assert!(device.is_quiescent());
    }

    #[test]
    fn cdi_close_keeps_a_late_read_until_delivery_then_observes_one_stop() {
        use crate::cdi::{BlockSessionV1, BlockShutdownStatus, RequestStatus};
        use cyxia_contracts::{Generation, RedemptionId, TaskId};
        let (device, mut p, memory) = fixture();
        p.complete_mmio_reset = true;
        let mut s = BlockSessionV1::from_new_device(
            device,
            TaskId::new(1).unwrap(),
            Generation::new(1).unwrap(),
        );
        let grant = RedemptionId::new(7).unwrap();
        let key = s.next_key(grant).unwrap();
        let op = Operation::Read(2);
        assert_eq!(
            s.submit(key, op, &[0; 512], 100, &p),
            Ok(RequestStatus::Pending)
        );
        let close = s.begin_shutdown().unwrap();
        assert_eq!(s.next_key(grant), Err(Error::Device));
        assert_eq!(s.receipt(key), Err(Error::Busy));
        p.clock.set(100);
        assert_eq!(s.poll(key, &mut [0; 512], &p), Err(Error::Timeout));
        assert_eq!(
            s.poll_shutdown(close, &p),
            Ok(BlockShutdownStatus::Draining)
        );
        assert_eq!(s.begin_shutdown(), Ok(close));
        unsafe { complete(memory, 0, true, 0) };
        let mut out = [0; 512];
        assert_eq!(s.poll(key, &mut out, &p), Ok(Some(op)));
        assert_eq!(out, [0x5a; 512]);
        let receipt = s.receipt(key).unwrap();
        assert_eq!(receipt.timing.used_observed_ns, 100);
        assert_eq!(
            receipt.timing.by_deadline(receipt.deadline_ns, Some(0)),
            Some(true)
        );
        p.clock.set(150);
        assert_eq!(
            (receipt.key, receipt.operation, receipt.deadline_ns),
            (key, op, 100)
        );
        assert_eq!(
            (receipt.submit_id.slot(), receipt.transferred_bytes),
            (0, 512)
        );
        assert_eq!(
            s.poll_shutdown(close, &p),
            Ok(BlockShutdownStatus::Draining)
        );
        assert_eq!(s.receipt(key), Ok(receipt));
        s.acknowledge(key).unwrap();
        assert_eq!(s.receipt(key), Err(Error::Response));
        let stopped = s.poll_shutdown(close, &p).unwrap();
        assert!(matches!(stopped, BlockShutdownStatus::Stopped { .. }));
        p.complete_mmio_reset = false;
        p.clock.set(100_000);
        assert_eq!(s.poll_shutdown(close, &p), Ok(stopped));
        assert_eq!(s.next_key(grant), Err(Error::Device));
    }

    #[test]
    fn cdi_close_rejects_prepared_submissions_and_never_exchanges_tickets() {
        use crate::cdi::{BlockSessionV1, BlockShutdownStatus, RequestStatus};
        use cyxia_contracts::{Generation, RedemptionId, TaskId};
        let (a, mut pa, memory) = fixture();
        let (b, _, _) = fixture();
        let holder = TaskId::new(1).unwrap();
        let generation = Generation::new(1).unwrap();
        let mut a = BlockSessionV1::from_new_device(a, holder, generation);
        let mut b = BlockSessionV1::from_new_device(b, holder, generation);
        let key = a.next_key(RedemptionId::new(7).unwrap()).unwrap();
        a.prepare(key, Operation::Flush, &[0; 512], 100).unwrap();
        let close = a.begin_shutdown().unwrap();
        let foreign = b.begin_shutdown().unwrap();
        assert_eq!(a.poll_shutdown(foreign, &pa), Err(Error::Response));
        assert_eq!(
            a.publish(key, &pa),
            Ok(RequestStatus::Rejected(Error::Device))
        );
        assert_eq!(unsafe { read_volatile((memory + 4098) as *const u16) }, 0);
        assert_eq!(
            a.poll_shutdown(close, &pa),
            Ok(BlockShutdownStatus::Draining)
        );
        a.cancel(key).unwrap();
        pa.clock_step_ns = 1_000_000;
        assert_eq!(a.poll_shutdown(close, &pa), Err(Error::Timeout));
        pa.complete_mmio_reset = true;
        assert_eq!(a.poll_shutdown(close, &pa), Err(Error::Timeout));
    }

    #[test]
    fn cdi_original_write_occupies_one_slot_until_its_own_ack() {
        use crate::cdi::{BlockSessionV1, RequestStatus};
        use cyxia_contracts::{Generation, RedemptionId, TaskId};
        let (device, platform, memory) = fixture();
        let mut session = BlockSessionV1::from_new_device(
            device,
            TaskId::new(4).unwrap(),
            Generation::new(2).unwrap(),
        );
        let grant = RedemptionId::new(7).unwrap();
        let key = session.next_key(grant).unwrap();
        let operation = Operation::Write(37);
        let data = [9; 512];
        let deadline = 900_000;
        assert_eq!(
            session.submit(key, operation, &data, deadline, &platform),
            Ok(RequestStatus::Pending)
        );
        assert_eq!(
            session.submit(key, operation, &data, deadline, &platform),
            Ok(RequestStatus::Pending)
        );
        assert_eq!(
            session.submit(key, operation, &[8; 512], deadline, &platform),
            Err(Error::Response)
        );
        assert_eq!(
            session.submit(key, operation, &data, deadline + 1, &platform),
            Err(Error::Response)
        );
        assert_eq!(
            session.submit(key, Operation::Flush, &data, deadline, &platform),
            Err(Error::Response)
        );
        assert_eq!(session.cancel(key), Err(Error::Busy));
        assert_eq!(session.acknowledge(key), Err(Error::Busy));
        assert_eq!(session.next_key(grant), Err(Error::Busy));
        let avail = || unsafe { u16::from_le(read_volatile((memory + 4098) as *const u16)) };
        assert_eq!(avail(), 1);
        platform.clock.set(deadline);
        assert_eq!(
            session.poll(key, &mut [0; 512], &platform),
            Err(Error::Timeout)
        );
        assert_eq!(session.query(key), Ok(RequestStatus::Pending));
        unsafe { complete(memory, 0, false, 0) };
        assert_eq!(
            session.poll(key, &mut [0; 512], &platform),
            Ok(Some(operation))
        );
        assert_eq!(
            session.submit(key, operation, &data, deadline, &platform),
            Ok(RequestStatus::Completed(operation))
        );
        assert_eq!(session.acknowledge(key), Ok(()));
        assert_eq!(
            session.submit(key, operation, &data, deadline, &platform),
            Err(Error::Response)
        );
        assert_eq!(session.acknowledge(key), Err(Error::Response));
        assert_ne!(session.next_key(grant).unwrap(), key);
        assert_eq!(avail(), 1);
    }

    #[test]
    fn cdi_partial_submit_and_real_reset_never_certify_an_unknown_flush() {
        use crate::cdi::{BlockSessionV1, BlockShutdownStatus, RequestStatus};
        use cyxia_contracts::{Generation, RedemptionId, TaskId};
        let (device, mut platform, _) = fixture();
        platform.complete_mmio_reset = true;
        // CDI checks the caller's deadline before the queue takes a clock sample.
        platform.clocks_before_reset.set(Some(1));
        let mut session = BlockSessionV1::from_new_device(
            device,
            TaskId::new(4).unwrap(),
            Generation::new(2).unwrap(),
        );
        let key = session.next_key(RedemptionId::new(7).unwrap()).unwrap();
        assert_eq!(
            session.submit(key, Operation::Flush, &[0; 512], 1_000_000, &platform),
            Ok(RequestStatus::Unknown(Error::Device))
        );
        let close = session.begin_shutdown().unwrap();
        assert_eq!(
            session.poll_shutdown(close, &platform),
            Ok(BlockShutdownStatus::Unknown(key))
        );
        let recovery = session.recover_mmio(key, &platform).unwrap();
        assert_eq!(recovery.key, key);
        assert_eq!(recovery.operation, Operation::Flush);
        assert!(recovery.reset.is_ok());
        assert_eq!(
            session.query(key),
            Ok(RequestStatus::Unknown(Error::Device))
        );
        assert_eq!(session.recover_mmio(key, &platform), Ok(recovery));
        assert_eq!(
            session.poll_shutdown(close, &platform),
            Ok(BlockShutdownStatus::Unknown(key))
        );
        assert_eq!(session.rebind_for_reads(key, &platform), Err(Error::Device));
        assert_eq!(session.receipt(key), Err(Error::Busy));
        assert_eq!(session.cancel(key), Err(Error::Busy));
        assert_eq!(session.acknowledge(key), Err(Error::Busy));
    }

    #[test]
    fn cdi_replays_the_retained_read_only_to_its_original_session() {
        use crate::cdi::{BlockSessionV1, RequestStatus};
        use cyxia_contracts::{Generation, RedemptionId, TaskId};
        let holder = TaskId::new(4).unwrap();
        let generation = Generation::new(2).unwrap();
        let grant = RedemptionId::new(7).unwrap();
        let (first, p, memory) = fixture();
        let (second, _, _) = fixture();
        let mut a = BlockSessionV1::from_new_device(first, holder, generation);
        let mut b = BlockSessionV1::from_new_device(second, holder, generation);
        let key = a.next_key(grant).unwrap();
        let foreign = b.next_key(grant).unwrap();
        assert_ne!(key, foreign);
        assert_eq!(
            a.submit(key, Operation::Read(1), &[0; 512], 100, &p),
            Ok(RequestStatus::Pending)
        );
        unsafe { complete(memory, 0, true, 0) };
        let mut out = [0xaa; 512];
        assert_eq!(a.poll(foreign, &mut out, &p), Err(Error::Response));
        assert_eq!(out, [0xaa; 512]);
        assert_eq!(a.poll(key, &mut out, &p), Ok(Some(Operation::Read(1))));
        assert_eq!(out, [0x5a; 512]);
        p.clock.set(100);
        out.fill(0xbb);
        assert_eq!(a.poll(key, &mut out, &p), Ok(Some(Operation::Read(1))));
        assert_eq!(out, [0x5a; 512]);
        assert_eq!(a.acknowledge(foreign), Err(Error::Response));
        a.acknowledge(key).unwrap();
        assert_eq!(a.poll(key, &mut out, &p), Err(Error::Response));
        b.cancel(foreign).unwrap();
    }

    #[test]
    fn cdi_expired_or_cancelled_preparation_cannot_publish_or_extend_its_deadline() {
        use crate::cdi::{BlockSessionV1, RequestStatus};
        use cyxia_contracts::{Generation, RedemptionId, TaskId};
        let (device, p, memory) = fixture();
        let mut s = BlockSessionV1::from_new_device(
            device,
            TaskId::new(1).unwrap(),
            Generation::new(1).unwrap(),
        );
        let grant = RedemptionId::new(7).unwrap();
        let expired = s.next_key(grant).unwrap();
        s.prepare(expired, Operation::Flush, &[0; 512], 100)
            .unwrap();
        p.clock.set(100);
        assert_eq!(
            s.publish(expired, &p),
            Ok(RequestStatus::Rejected(Error::Timeout))
        );
        assert_eq!(
            s.submit(expired, Operation::Flush, &[0; 512], 101, &p),
            Err(Error::Response)
        );
        assert_eq!(s.recover_mmio(expired, &p), Err(Error::Busy));
        s.cancel(expired).unwrap();
        let unused = s.next_key(grant).unwrap();
        s.cancel(unused).unwrap();
        assert_eq!(s.publish(unused, &p), Err(Error::Response));
        assert_eq!(unsafe { read_volatile((memory + 4098) as *const u16) }, 0);
    }

    #[test]
    fn cdi_abandon_closes_future_admission_and_preserves_an_already_verified_ack() {
        use crate::cdi::{BlockSessionV1, RequestStatus};
        use cyxia_contracts::{Generation, RedemptionId, TaskId};
        let holder = TaskId::new(1).unwrap();
        let generation = Generation::new(1).unwrap();
        let grant = RedemptionId::new(1).unwrap();
        for completed in [false, true] {
            let (device, p, memory) = fixture();
            let mut session = BlockSessionV1::from_new_device(device, holder, generation);
            let key = session.next_key(grant).unwrap();
            session
                .prepare(key, Operation::Flush, &[0; 512], 1_000_000)
                .unwrap();
            if completed {
                session.publish(key, &p).unwrap();
                unsafe { complete(memory, 0, false, 0) };
                assert_eq!(
                    session.poll(key, &mut [0; 512], &p),
                    Ok(Some(Operation::Flush))
                );
            }
            session.abandon(Error::Device);
            if completed {
                assert_eq!(
                    session.query(key),
                    Ok(RequestStatus::Completed(Operation::Flush))
                );
                session.acknowledge(key).unwrap();
            } else {
                assert_eq!(
                    session.publish(key, &p),
                    Ok(RequestStatus::Rejected(Error::Device))
                );
                session.cancel(key).unwrap();
            }
            assert_eq!(session.next_key(grant), Err(Error::Device));
            assert_eq!(
                unsafe { read_volatile((memory + 4098) as *const u16) },
                u16::from(completed)
            );
        }
    }
}
