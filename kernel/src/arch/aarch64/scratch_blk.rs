//! Dedicated scratch VirtIO-blk plumbing shared by the V0.19.9 §9.2.1 format
//! fixture (`v0199_format_fixture.rs`), V0.20 media staging
//! (`production/media_staging.rs`), and the read-only history fixture.
//!
//! Each 4 KiB block is transferred in two contiguous four-sector requests.
//! Each request has its own validated and acknowledged device completion.
//! The lane uses synchronous isolated FLUSH for durability boundaries.
//!
//! UNSAFE BOUNDARY REGISTRATION (baseline SEC-BUF: minimal trusted boundaries).
//! Global invariant: callers assert cpu::slot()==0 and drive the device
//! synchronously on CPU0 after the business CPUs were stopped (staging) or
//! while they only run the smp business fixture (format fixture); no IRQ
//! handler or secondary CPU touches the queue (completion interrupts are off).
//! * QUEUE (static mut BatchMemory): the device's DMA ring/bounce memory.
//!   `attach` claims it once and retains the driver in DEVICE. Returning
//!   from the service leaves the driver, tokens and queue in custody.
//!   Under v020-production this storage lives
//!   in the `.bss.sec_n` range registered as permanently pinned static Arena
//!   pages. This accounts for the storage across requests, independently of
//!   the device queue's per-request DMA ownership.
//! * TERMINAL: CPU0 seals one detached copy of the original requests and
//!   stop result. The recovery owner can take that custody once, without
//!   borrowing the driver's queues or changing any DMA ownership.
//! * Transport::attach: MMIO window bounded to the virt board's virtio-mmio
//!   range 0x0a000000..0x0a200000 through the high-half device alias.
//! * LAST_ERROR_{CODE,SECTOR,SITE}, MAX_LATENCY_{NS,SECTOR}, SLOW (atomics):
//!   diagnostic only. Written by the CPU0 caller when a scratch request fails / completes,
//!   read by the same CPU0 caller afterwards (`last_error`, `max_latency_us`);
//!   they never influence control flow or DMA.
use super::*;
use crate::virtio_platform::{Board, block_budget_observation as budget_observation};
use core::{
    mem::MaybeUninit,
    num::NonZeroU64,
    sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
};
#[cfg(any(feature = "v020-production-media-staging", cyxia_startup_catalog))]
use cyxia_driver_virtio::reset::{RESET_PROOF_BYTES, ResetProof};
use cyxia_driver_virtio::{
    Error as DriverError, Platform, Transport,
    block::{BatchedBlockIo, BlockTerminalCustody, Operation, SECTOR_BYTES},
    queue::{BatchMemory, PollError, Token},
};
#[cfg(any(feature = "v020-production-media-signed", cyxia_startup_catalog))]
use cyxia_kernel_core::security::durable_role_epoch_v0199::ConfirmedBootPolicy;
#[cfg(all(
    cyxia_startup_catalog,
    not(feature = "v020-production-g1-shared-io-load")
))]
use cyxia_kernel_core::security::epoch_redo_v0199::MAX_ZERO_READ_BLOCKS;
use cyxia_kernel_core::security::{
    Error as SecurityError, file_index_v0199::BLOCK_BYTES, file_media_v0199::BLOCK_COUNT,
};

const TRANSFER_BYTES: usize = BLOCK_BYTES / 2;
const SECTORS_PER_TRANSFER: u64 = (TRANSFER_BYTES / SECTOR_BYTES) as u64;
const SECTORS_PER_BLOCK: u64 = (BLOCK_BYTES / SECTOR_BYTES) as u64;
const CHAINS_PER_BLOCK: usize = BLOCK_BYTES / TRANSFER_BYTES;
const EMPTY_INPUT: [u8; TRANSFER_BYTES] = [0; TRANSFER_BYTES];
pub(crate) type ScratchBlock = BatchedBlockIo<TRANSFER_BYTES>;

#[cfg(all(cyxia_startup_catalog, feature = "v020-production-g1-shared-io-load"))]
#[path = "scratch_blk/g1_shared_io.rs"]
pub(crate) mod g1_shared_io;

#[cfg_attr(
    feature = "v020-production",
    unsafe(link_section = ".bss.sec_n.dma"),
    unsafe(export_name = "V020_DMA_BLOCK_QUEUE")
)]
static mut QUEUE: BatchMemory = BatchMemory::zeroed();
#[cfg_attr(feature = "v020-production", unsafe(link_section = ".bss.sec_n"))]
static mut DEVICE: MaybeUninit<ScratchBlock> = MaybeUninit::uninit();
static CLAIMED: AtomicBool = AtomicBool::new(false);
static DEVICE_MMIO: AtomicU64 = AtomicU64::new(0);
static CONFIRMED_EPOCH: AtomicU64 = AtomicU64::new(0);
const EMPTY: u8 = 0;
const SEALED: u8 = 1;
#[cfg(any(feature = "v020-production-media-staging", cyxia_startup_catalog))]
const TRANSFERRED: u8 = 2;
static TERMINAL_STATE: AtomicU8 = AtomicU8::new(EMPTY);
static mut TERMINAL: MaybeUninit<ScratchTerminalCustody> = MaybeUninit::uninit();

/// Immutable terminal custody for the one-shot VirtIO block owner (id 2,
/// queue 0, initial generation). An unbound snapshot is diagnostic only.
pub(crate) struct ScratchTerminalCustody {
    mmio: u64,
    epoch: Option<NonZeroU64>,
    retained: BlockTerminalCustody,
    #[cfg(any(feature = "v020-production-media-staging", cyxia_startup_catalog))]
    reset_proof: Option<ResetProof>,
}

#[cfg(any(feature = "v020-production-media-staging", cyxia_startup_catalog))]
impl ScratchTerminalCustody {
    pub(crate) fn report_handoff(&self, confirmed_epoch: u64) {
        // A sealed pre-epoch record cannot inherit the caller's later epoch.
        // Nor does a disagreement between two in-kernel witnesses authorize
        // the consumer to call this custody epoch-bound.
        let epoch = self
            .epoch
            .filter(|epoch| epoch.get() == confirmed_epoch)
            .map_or(0, NonZeroU64::get);
        let (state, detail) = match self.retained.reset {
            None => (0, 0),
            Some(Ok(observed)) => (1, observed),
            Some(Err(error)) => (2, error as u64),
        };
        report("V020_SEC_D_BLOCK_HANDOFF", self.mmio, 2, 0);
        report("V020_SEC_D_BLOCK_RECOVERY", epoch, state, detail);
        if epoch != 0
            && let Some(proof) = self.reset_proof
        {
            emit_reset_proof(proof);
        }
        for request in self.retained.requests.iter().flatten() {
            let slot = u64::from(request.token.slot());
            report(
                "V020_SEC_D_BLOCK_RECOVERY_CHAIN",
                slot,
                request.token.generation(),
                u64::from(request.completed),
            );
            let (kind, sector) = match request.operation {
                Operation::Read(sector) => (KIND_READ, sector),
                Operation::Write(sector) => (KIND_WRITE, sector),
                Operation::Flush => (KIND_FLUSH, 0),
            };
            report("V020_SEC_D_BLOCK_RECOVERY_OP", slot, kind, sector);
        }
    }
}

#[cfg(any(feature = "v020-production-media-staging", cyxia_startup_catalog))]
fn emit_reset_proof(proof: ResetProof) {
    const PREFIX: &[u8] = b"V020_SEC_D_BLOCK_RESET_PROOF ";
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut line = [0; PREFIX.len() + 2 * RESET_PROOF_BYTES + 1];
    line[..PREFIX.len()].copy_from_slice(PREFIX);
    for (pair, byte) in line[PREFIX.len()..].chunks_exact_mut(2).zip(proof.encode()) {
        pair[0] = HEX[usize::from(byte >> 4)];
        pair[1] = HEX[usize::from(byte & 15)];
    }
    line[PREFIX.len() + 2 * RESET_PROOF_BYTES] = b'\n';
    for fragment in line.chunks(96) {
        super::super::log(fragment);
    }
}

/// Only the verified policy of the media transaction owner can bind
/// subsequent terminal custody. A pre-confirmation seal never gains an epoch.
#[cfg(any(feature = "v020-production-media-signed", cyxia_startup_catalog))]
pub(crate) fn bind_confirmed_epoch(policy: &ConfirmedBootPolicy<'_>) -> Result<(), SecurityError> {
    let epoch = NonZeroU64::new(policy.boot_epoch()).ok_or(SecurityError::Unauthorized)?;
    if cpu::slot() != 0
        || DEVICE_MMIO.load(Ordering::Relaxed) == 0
        || TERMINAL_STATE.load(Ordering::Relaxed) != EMPTY
    {
        return Err(SecurityError::Unauthorized);
    }
    CONFIRMED_EPOCH
        .compare_exchange(0, epoch.get(), Ordering::Relaxed, Ordering::Relaxed)
        .map(|_| ())
        .map_err(|_| SecurityError::Conflict)
}

fn retain_for_recovery(device: &ScratchBlock) {
    let Some(custody) = device.terminal_custody() else {
        return;
    };
    if TERMINAL_STATE.load(Ordering::Relaxed) != EMPTY {
        return;
    }
    let epoch = NonZeroU64::new(CONFIRMED_EPOCH.load(Ordering::Relaxed));
    let sealed = ScratchTerminalCustody {
        mmio: DEVICE_MMIO.load(Ordering::Relaxed),
        epoch,
        retained: custody,
        #[cfg(any(feature = "v020-production-media-staging", cyxia_startup_catalog))]
        reset_proof: epoch.and_then(|epoch| device.reset_proof(epoch)),
    };
    // SAFETY: only the one-shot CPU0 owner publishes, before any recovery
    // readback. IRQ handlers and secondaries never access this record.
    unsafe { core::ptr::addr_of_mut!(TERMINAL).write(MaybeUninit::new(sealed)) };
    TERMINAL_STATE.store(SEALED, Ordering::Release);
}

#[cfg(any(feature = "v020-production-media-staging", cyxia_startup_catalog))]
pub(crate) fn take_terminal_custody() -> Option<&'static ScratchTerminalCustody> {
    if cpu::slot() != 0
        || TERMINAL_STATE
            .compare_exchange(SEALED, TRANSFERRED, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return None;
    }
    // SAFETY: the acquire observes completed initialization before the seal.
    // The monotonic terminal state excludes any further writer.
    Some(unsafe { (&*core::ptr::addr_of!(TERMINAL)).assume_init_ref() })
}

// First failure of a scratch request, kept so the caller can report the real
// driver error instead of the collapsed `SecurityError::Unknown`.
static LAST_ERROR_CODE: AtomicU64 = AtomicU64::new(0);
static LAST_ERROR_SECTOR: AtomicU64 = AtomicU64::new(0);
static LAST_ERROR_SITE: AtomicU64 = AtomicU64::new(0);

/// Worst observed device completion latency per request kind (read, write,
/// flush), against the driver's fixed 250 ms per-request deadline.
static MAX_LATENCY_NS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
/// First sector of the request that set the worst latency, per kind.
static MAX_LATENCY_SECTOR: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
/// Completions at or above SLOW_NS (a fifth of the 250 ms deadline), per kind.
static SLOW: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
const SLOW_NS: u64 = 50_000_000;

fn observe(kind: u64, sector: u64, latency_ns: u64) {
    let k = kind as usize - 1;
    // CPU0 is the only writer (module header), so load/compare/store is exact.
    if latency_ns > MAX_LATENCY_NS[k].load(Ordering::Relaxed) {
        MAX_LATENCY_NS[k].store(latency_ns, Ordering::Relaxed);
        MAX_LATENCY_SECTOR[k].store(sector, Ordering::Relaxed);
    }
    if latency_ns >= SLOW_NS {
        SLOW[k].fetch_add(1, Ordering::Relaxed);
    }
}

/// Worst completion latency in microseconds as `(read, write, flush)`.
#[cfg(any(feature = "v020-production-media-staging", cyxia_startup_catalog))]
pub(crate) fn max_latency_us() -> (u64, u64, u64) {
    let us = |k: usize| MAX_LATENCY_NS[k].load(Ordering::Relaxed) / 1_000;
    (us(0), us(1), us(2))
}

/// Per kind `(read, write, flush)`: sector of the worst request and the number
/// of completions at or above 50 ms.
#[cfg(any(feature = "v020-production-media-staging", cyxia_startup_catalog))]
pub(crate) fn latency_detail() -> ([u64; 3], [u64; 3]) {
    let at = |a: &[AtomicU64; 3]| core::array::from_fn(|k| a[k].load(Ordering::Relaxed));
    (at(&MAX_LATENCY_SECTOR), at(&SLOW))
}

/// Request kind in the failure site code (`site = kind * 10 + phase`).
const KIND_READ: u64 = 1;
const KIND_WRITE: u64 = 2;
const KIND_FLUSH: u64 = 3;
/// Request phase in the failure site code.
const PHASE_BEGIN: u64 = 1;
const PHASE_DRAIN: u64 = 2;
const PHASE_POLL: u64 = 3;
const PHASE_ACK: u64 = 4;
/// Completion that the driver accepted but this layer rejected (wrong token
/// or operation); recorded with driver code 0.
const PHASE_MISMATCH: u64 = 5;

/// Record the first failure. `code` is the driver `Error` discriminant + 1,
/// or 0 when this layer (not the driver) rejected a completion.
fn record(code: u64, sector: u64, kind: u64, phase: u64) -> SecurityError {
    if LAST_ERROR_SITE.load(Ordering::Relaxed) == 0 {
        LAST_ERROR_CODE.store(code, Ordering::Relaxed);
        LAST_ERROR_SECTOR.store(sector, Ordering::Relaxed);
        LAST_ERROR_SITE.store(kind * 10 + phase, Ordering::Relaxed);
    }
    SecurityError::Unknown
}

fn driver(sector: u64, kind: u64, phase: u64) -> impl FnOnce(DriverError) -> SecurityError {
    move |e| record(e as u64 + 1, sector, kind, phase)
}

/// First recorded scratch failure as `(driver code, sector, site)`; `None` if
/// no request failed. Driver codes are `cyxia_driver_virtio::Error` order + 1
/// (Address=1 .. Timeout=6, Device=7, Response=8, Exhausted=9).
#[cfg(any(feature = "v020-production-media-staging", cyxia_startup_catalog))]
pub(crate) fn last_error() -> Option<(u64, u64, u64)> {
    let site = LAST_ERROR_SITE.load(Ordering::Relaxed);
    (site != 0).then(|| {
        (
            LAST_ERROR_CODE.load(Ordering::Relaxed),
            LAST_ERROR_SECTOR.load(Ordering::Relaxed),
            site,
        )
    })
}

/// Why no usable dedicated scratch block device was attached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AttachError {
    /// No virtio-mmio block device (id 2) in the board range.
    Absent = 1,
    /// More than one block device: the scratch target is ambiguous.
    Ambiguous = 2,
    /// The modern VirtIO, access mode or FLUSH requirements were not met.
    Device = 3,
    /// Not exactly 512 MiB.
    Geometry = 4,
    /// The bounded batch notify policy was refused.
    Policy = 5,
    /// The boot's exclusive CPU0 owner already claimed the pinned queue.
    Owner = 6,
    /// No Recovery grant for the next probe, reset observation or DMA setup.
    #[cfg(cyxia_startup_catalog)]
    Budget = 7,
}

fn select(info: &BootInfo) -> Result<(Transport, u64), AttachError> {
    let candidate =
        crate::virtio_platform::find_mmio(info, cyxia_contracts::virtio::NativeDevice::Block)
            .map_err(|error| match error {
                DriverError::Device => AttachError::Ambiguous,
                _ => AttachError::Device,
            })?
            .ok_or(AttachError::Absent)?;
    let pa = candidate.resource().base.0;
    Ok((candidate.bind().map_err(|_| AttachError::Device)?, pa))
}

/// Attach the one dedicated 512 MiB scratch block device. Call at most once.
#[cfg(any(not(cyxia_startup_catalog), feature = "v0199-format-selftest"))]
pub(crate) fn attach(info: &BootInfo) -> Result<&'static mut ScratchBlock, AttachError> {
    attach_with(info, ScratchBlock::attach_writable_exact, 120_000_000_000)
}

/// Use the signed boot's live Recovery ledger from the first probe until
/// queue admission. The driver checkpoints the reset independently of I/O.
#[cfg(cyxia_startup_catalog)]
pub(crate) fn attach_metered(
    info: &BootInfo,
    checkpoint: &mut dyn FnMut() -> Result<(), SecurityError>,
) -> Result<&'static mut ScratchBlock, AttachError> {
    checkpoint().map_err(|_| AttachError::Budget)?;
    let mut budget_refused = false;
    let attached = attach_with(
        info,
        |transport, queue, sectors, platform| {
            ScratchBlock::attach_writable_exact_with_checkpoint(
                transport,
                queue,
                sectors,
                platform,
                &mut || {
                    checkpoint().map_err(|_| {
                        budget_refused = true;
                        DriverError::Busy
                    })
                },
            )
        },
        120_000_000_000,
    );
    if budget_refused {
        return Err(AttachError::Budget);
    }
    attached
}

/// Take custody of the one read-only 512 MiB archive without publishing a
/// DMA queue when the device has the wrong access mode or geometry.
#[cfg(feature = "v020-history-readonly-selftest")]
pub(crate) fn attach_readonly(info: &BootInfo) -> Result<&'static mut ScratchBlock, AttachError> {
    attach_with(info, ScratchBlock::attach_readonly_exact, 1_000_000_000)
}

fn attach_with(
    info: &BootInfo,
    attach_device: impl FnOnce(
        Transport,
        &'static mut BatchMemory,
        u64,
        &Board,
    ) -> Result<ScratchBlock, DriverError>,
    deadline_ns: u64,
) -> Result<&'static mut ScratchBlock, AttachError> {
    let (transport, mmio) = select(info)?;
    if cpu::slot() != 0 || CLAIMED.swap(true, Ordering::AcqRel) {
        return Err(AttachError::Owner);
    }
    // SAFETY: the one-shot CPU0 claim gives this call exclusive access to QUEUE.
    let queue = unsafe { &mut *core::ptr::addr_of_mut!(QUEUE) };
    let device = attach_device(
        transport,
        queue,
        u64::from(BLOCK_COUNT) * SECTORS_PER_BLOCK,
        &Board,
    )
    .map_err(|error| match error {
        DriverError::Response => AttachError::Geometry,
        _ => AttachError::Device,
    })?;
    // SAFETY: only this call can initialize DEVICE. The returned borrow is
    // exclusive, and no later attach can drop or reset its retained state.
    let device = unsafe {
        let slot = core::ptr::addr_of_mut!(DEVICE).cast::<ScratchBlock>();
        slot.write(device);
        &mut *slot
    };
    // Bounded fixture notify policy: batch both requests for one block.
    // FLUSH requests stay synchronous regardless of the batch policy.
    let now = Board.now_ns();
    device
        .set_notify_policy(2, 1, now.saturating_add(deadline_ns), now)
        .map_err(|_| AttachError::Policy)?;
    device.set_completion_interrupts(false, &Board);
    DEVICE_MMIO.store(mmio, Ordering::Relaxed);
    Ok(device)
}

fn operation(first: u64, i: usize, write: bool) -> Operation {
    let sector = first + i as u64 * SECTORS_PER_TRANSFER;
    if write {
        Operation::Write(sector)
    } else {
        Operation::Read(sector)
    }
}

// Validate the whole block before publishing either request. The transfer
// counts as complete only after both used records have been acknowledged.
pub(crate) fn sectors(
    device: &mut ScratchBlock,
    first: u64,
    write: Option<&[u8; BLOCK_BYTES]>,
    out: &mut [u8; BLOCK_BYTES],
) -> Result<(), SecurityError> {
    admit_ordinary(device, CHAINS_PER_BLOCK)?;
    let result = transfer(
        device,
        first,
        write,
        out,
        &mut || Ok(()),
        #[cfg(all(cyxia_startup_catalog, feature = "v0303-dynamic-runtime-trial"))]
        None,
    );
    finish_io(device, result, &mut || Ok(()))
}

// Reserve a complete block transfer for the metered runtime owner once the
// signed epoch has been confirmed. Pre-epoch format and archive paths retain
// their original geometry and use the driver directly.
fn admit_ordinary(device: &ScratchBlock, chains: usize) -> Result<(), SecurityError> {
    if CONFIRMED_EPOCH.load(Ordering::Relaxed) != 0
        && device
            .free()
            .checked_sub(chains)
            .is_none_or(|remaining| remaining < CHAINS_PER_BLOCK)
    {
        return Err(SecurityError::Busy);
    }
    Ok(())
}

#[cfg(cyxia_startup_catalog)]
pub(crate) fn sectors_metered(
    device: &mut ScratchBlock,
    first: u64,
    write: Option<&[u8; BLOCK_BYTES]>,
    out: &mut [u8; BLOCK_BYTES],
    checkpoint: &mut dyn FnMut() -> Result<(), SecurityError>,
) -> Result<(), SecurityError> {
    drive_metered(device, checkpoint, |device, checkpoint| {
        transfer(
            device,
            first,
            write,
            out,
            checkpoint,
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            Some(Board.now_ns()),
        )
    })
}

/// Read a bounded consecutive range using the existing DMA slots. A zero
/// answer is published only after every requested byte was inspected and all
/// matching completions acknowledged. Nonzero data is not a device failure:
/// finish the batch and let the media owner reject its contents.
#[cfg(all(
    cyxia_startup_catalog,
    not(feature = "v020-production-g1-shared-io-load")
))]
pub(crate) fn check_zero_blocks_metered(
    device: &mut ScratchBlock,
    first: u64,
    blocks: usize,
    completed_blocks: &mut u64,
    checkpoint: &mut dyn FnMut() -> Result<(), SecurityError>,
) -> Result<bool, SecurityError> {
    if blocks == 0
        || blocks > MAX_ZERO_READ_BLOCKS
        || !first.is_multiple_of(SECTORS_PER_BLOCK)
        || device
            .sectors()
            .checked_sub(first)
            .is_none_or(|remaining| remaining < blocks as u64 * SECTORS_PER_BLOCK)
    {
        return Err(SecurityError::Invalid);
    }
    // This is an exclusive, read-only boot scan, not an adopter of work that
    // was admitted by another operation. Keep any old custody untouched.
    if !device.is_quiescent() {
        return Err(SecurityError::Busy);
    }
    let width = (device.capacity() / CHAINS_PER_BLOCK).min(MAX_ZERO_READ_BLOCKS);
    if width == 0 {
        return Err(SecurityError::Invalid);
    }
    let mut nonzero = 0;
    drive_metered(device, checkpoint, |device, checkpoint| {
        let mut offset = 0;
        while offset < blocks {
            let count = (blocks - offset).min(width);
            read_zero_batch(
                device,
                first + offset as u64 * SECTORS_PER_BLOCK,
                count,
                &mut nonzero,
                completed_blocks,
                checkpoint,
            )?;
            offset += count;
        }
        Ok(())
    })?;
    Ok(nonzero == 0)
}

/// Read and check a consecutive multi-batch range with a sliding window that
/// keeps the existing queue full. Descriptor preparation for later blocks
/// overlaps the host's completion of earlier ones, so the device is never idle
/// between batches. No DMA geometry grows: at most the existing `MAX_CHAINS`
/// slots are in flight and the single `TRANSFER_BYTES` completion buffer is
/// reused. Every byte is still inspected and every matching completion
/// acknowledged before a zero answer is published; on any refusal the metered
/// driver fences and retains all outstanding tokens for recovery.
#[cfg(all(
    cyxia_startup_catalog,
    not(feature = "v020-production-g1-shared-io-load")
))]
pub(crate) fn check_zero_range_metered(
    device: &mut ScratchBlock,
    first: u64,
    blocks: usize,
    completed_blocks: &mut u64,
    checkpoint: &mut dyn FnMut() -> Result<(), SecurityError>,
) -> Result<bool, SecurityError> {
    if blocks == 0
        || !first.is_multiple_of(SECTORS_PER_BLOCK)
        || device
            .sectors()
            .checked_sub(first)
            .is_none_or(|remaining| remaining < blocks as u64 * SECTORS_PER_BLOCK)
    {
        return Err(SecurityError::Invalid);
    }
    // Exclusive, read-only boot scan. Quiescence is verified once before any
    // submission: the window below only ever tracks this scan's own reads, so
    // it never adopts or reorders work admitted by another operation. Between
    // waves the queue intentionally holds this scan's in-flight reads, which is
    // why the per-batch quiescence re-check is not repeated.
    if !device.is_quiescent() {
        return Err(SecurityError::Busy);
    }
    if device.capacity() == 0 {
        return Err(SecurityError::Invalid);
    }
    let mut nonzero = 0;
    drive_metered(device, checkpoint, |device, checkpoint| {
        read_zero_range_pipeline(
            device,
            first,
            blocks,
            &mut nonzero,
            completed_blocks,
            checkpoint,
        )
    })?;
    Ok(nonzero == 0)
}

#[cfg(all(
    cyxia_startup_catalog,
    not(feature = "v020-production-g1-shared-io-load")
))]
fn read_zero_range_pipeline(
    device: &mut ScratchBlock,
    first: u64,
    blocks: usize,
    nonzero: &mut u64,
    completed_blocks: &mut u64,
    checkpoint: &mut (impl FnMut() -> Result<(), SecurityError> + ?Sized),
) -> Result<(), SecurityError> {
    const CHAINS: usize = cyxia_driver_virtio::queue::MAX_CHAINS;
    const _: () = assert!(CHAINS <= cyxia_driver_virtio::queue::MAX_CHAINS);
    // Acked-transfer ring used only to recognize when both halves of a block
    // have completed. It stores the exact transfer index, so a slot reused by a
    // later generation can never be mistaken for the adjacent sibling. The ring
    // is wider than the in-flight window so a sibling's record survives until
    // its pair is acknowledged.
    const DONE_RING: usize = 2 * CHAINS;
    const DONE_MASK: usize = DONE_RING - 1;
    const _: () = assert!(DONE_RING > CHAINS && DONE_RING.is_power_of_two());

    let total = blocks * CHAINS_PER_BLOCK;
    let capacity = device.capacity().min(CHAINS);
    let started_ns = Board.now_ns();
    budget_observation::request(KIND_READ, first);

    // A sliding scan can span many accounting windows. Keep the age of
    // each live submission for the voluntary pause only. The device still
    // owns the original request timeouts and all completion decisions.
    let mut inflight: [Option<(Token, usize, u64)>; CHAINS] = [None; CHAINS];
    let mut acked: [Option<usize>; DONE_RING] = [None; DONE_RING];
    let mut next = 0usize;
    // Loop on the admitted-but-unacknowledged count, not the whole range: once
    // nonzero content is seen no further reads are admitted, and the scan ends
    // when the in-flight window drains.
    let mut inflight_count = 0usize;
    let mut tail_drained = false;

    // Prime the queue with this scan's first reads.
    while next < total && next < capacity {
        checkpoint()?;
        let sector = first + next as u64 * SECTORS_PER_TRANSFER;
        budget_observation::before(budget_observation::Work::Begin, next as u64);
        let begun = device
            .begin_with_checkpoint(
                Operation::Read(sector),
                &EMPTY_INPUT,
                false,
                false,
                &Board,
                checkpoint,
            )
            .map_err(|error| match error {
                PollError::Driver(error) => driver(sector, KIND_READ, PHASE_BEGIN)(error),
                PollError::Checkpoint(error) => error,
            });
        budget_observation::after(budget_observation::Work::Begin);
        let token = begun?;
        inflight[usize::from(token.slot())] = Some((token, next, started_ns));
        inflight_count += 1;
        next += 1;
    }
    checkpoint()?;
    budget_observation::before(budget_observation::Work::Drain, u64::MAX);
    let drained = device
        .drain_with_checkpoint(&Board, checkpoint)
        .map_err(|error| match error {
            PollError::Driver(error) => driver(first, KIND_READ, PHASE_DRAIN)(error),
            PollError::Checkpoint(error) => error,
        });
    budget_observation::after(budget_observation::Work::Drain);
    drained?;

    // Reuse the ordinary path's single completion buffer; no new resident DMA
    // pool or four-block staging array is introduced.
    #[repr(align(8))]
    struct CompletionBytes([u8; TRANSFER_BYTES]);
    const _: () = assert!(TRANSFER_BYTES.is_multiple_of(256));
    let mut bytes = CompletionBytes([0; TRANSFER_BYTES]);
    let mut empty_polls = 0u8;

    while inflight_count != 0 {
        checkpoint()?;
        budget_observation::before(budget_observation::Work::Poll, u64::MAX);
        let polled = device
            .poll_with_checkpoint(&mut bytes.0, &Board, checkpoint)
            .map_err(|error| match error {
                #[cfg(all(cyxia_startup_catalog, feature = "v0303-dynamic-runtime-trial"))]
                PollError::Driver(DriverError::Timeout) => {
                    seal_timed_out_request(device);
                    driver(first, KIND_READ, PHASE_POLL)(DriverError::Timeout)
                }
                PollError::Driver(error) => driver(first, KIND_READ, PHASE_POLL)(error),
                PollError::Checkpoint(error) => error,
            });
        budget_observation::after(budget_observation::Work::Poll);
        let Some(completion) = polled? else {
            empty_polls = empty_polls.saturating_add(1);
            if empty_polls > 1 {
                checkpoint()?;
                device.wait_for_read_progress(&Board);
                if empty_polls >= 8 {
                    checkpoint()?;
                    // An older outstanding read still rules out deferring a
                    // crossed window. Once all slots turn over, a stale scan
                    // origin must not suppress the new batch's paid yield.
                    let oldest = inflight
                        .iter()
                        .flatten()
                        .map(|&(_, _, start)| start)
                        .min()
                        .ok_or(SecurityError::Unknown)?;
                    production::pause_scratch_read(oldest, true, checkpoint)?;
                }
            } else {
                core::hint::spin_loop();
            }
            continue;
        };
        empty_polls = 0;
        let slot = usize::from(completion.token.slot());
        let Some((stored, t, _)) = inflight[slot] else {
            return Err(record(0, first, KIND_READ, PHASE_MISMATCH));
        };
        let sector = first + t as u64 * SECTORS_PER_TRANSFER;
        if stored != completion.token || completion.operation != Operation::Read(sector) {
            return Err(record(0, sector, KIND_READ, PHASE_MISMATCH));
        }
        budget_observation::before(budget_observation::Work::Copy, t as u64);
        observe(KIND_READ, sector, completion.latency_ns);
        // The driver still owns this completed token until acknowledge. Renew
        // before each bounded scan slice so a refusal preserves that custody
        // together with every other submitted token for recovery.
        for slice in bytes.0.as_chunks::<256>().0 {
            checkpoint()?;
            for &word in slice.as_chunks::<8>().0 {
                *nonzero |= u64::from_ne_bytes(word);
            }
        }
        budget_observation::after(budget_observation::Work::Copy);
        checkpoint()?;
        budget_observation::before(budget_observation::Work::Acknowledge, t as u64);
        let acknowledged = device
            .acknowledge_completion(completion)
            .map_err(driver(sector, KIND_READ, PHASE_ACK));
        budget_observation::after(budget_observation::Work::Acknowledge);
        acknowledged?;
        inflight[slot] = None;
        inflight_count -= 1;
        if acked[(t ^ 1) & DONE_MASK] == Some(t ^ 1) {
            // Match the per-batch counter only after both halves completed.
            *completed_blocks += 1;
        }
        acked[t & DONE_MASK] = Some(t);
        // Refill the freed slot with this scan's next read so the host never
        // idles between batches. Once nonzero content is seen, stop admitting
        // new reads but still finish and acknowledge everything in flight.
        if next < total && *nonzero == 0 {
            checkpoint()?;
            let sector = first + next as u64 * SECTORS_PER_TRANSFER;
            let submitted_ns = Board.now_ns();
            budget_observation::before(budget_observation::Work::Begin, next as u64);
            let begun = device
                .begin_with_checkpoint(
                    Operation::Read(sector),
                    &EMPTY_INPUT,
                    false,
                    false,
                    &Board,
                    checkpoint,
                )
                .map_err(|error| match error {
                    PollError::Driver(error) => driver(sector, KIND_READ, PHASE_BEGIN)(error),
                    PollError::Checkpoint(error) => error,
                });
            budget_observation::after(budget_observation::Work::Begin);
            let token = begun?;
            inflight[usize::from(token.slot())] = Some((token, next, submitted_ns));
            inflight_count += 1;
            next += 1;
            if next == total && !tail_drained {
                checkpoint()?;
                budget_observation::before(budget_observation::Work::Drain, u64::MAX);
                let drained = device
                    .drain_with_checkpoint(&Board, checkpoint)
                    .map_err(|error| match error {
                        PollError::Driver(error) => driver(first, KIND_READ, PHASE_DRAIN)(error),
                        PollError::Checkpoint(error) => error,
                    });
                budget_observation::after(budget_observation::Work::Drain);
                drained?;
                tail_drained = true;
            }
        }
    }
    Ok(())
}

#[cfg(all(
    cyxia_startup_catalog,
    not(feature = "v020-production-g1-shared-io-load")
))]
fn read_zero_batch(
    device: &mut ScratchBlock,
    first: u64,
    blocks: usize,
    nonzero: &mut u64,
    completed_blocks: &mut u64,
    checkpoint: &mut (impl FnMut() -> Result<(), SecurityError> + ?Sized),
) -> Result<(), SecurityError> {
    const CHAINS: usize = MAX_ZERO_READ_BLOCKS * CHAINS_PER_BLOCK;
    const _: () = assert!(CHAINS <= cyxia_driver_virtio::queue::MAX_CHAINS);
    let count = blocks * CHAINS_PER_BLOCK;
    let started_ns = Board.now_ns();
    let mut tokens = [None; CHAINS];
    budget_observation::request(KIND_READ, first);
    for (i, slot) in tokens[..count].iter_mut().enumerate() {
        checkpoint()?;
        let sector = first + i as u64 * SECTORS_PER_TRANSFER;
        budget_observation::before(budget_observation::Work::Begin, i as u64);
        let begun = device
            .begin_with_checkpoint(
                Operation::Read(sector),
                &EMPTY_INPUT,
                false,
                false,
                &Board,
                checkpoint,
            )
            .map_err(|error| match error {
                PollError::Driver(error) => driver(sector, KIND_READ, PHASE_BEGIN)(error),
                PollError::Checkpoint(error) => error,
            });
        budget_observation::after(budget_observation::Work::Begin);
        *slot = Some(begun?);
    }
    checkpoint()?;
    budget_observation::before(budget_observation::Work::Drain, u64::MAX);
    let drained = device
        .drain_with_checkpoint(&Board, checkpoint)
        .map_err(|error| match error {
            PollError::Driver(error) => driver(first, KIND_READ, PHASE_DRAIN)(error),
            PollError::Checkpoint(error) => error,
        });
    budget_observation::after(budget_observation::Work::Drain);
    drained?;
    let mut done = [false; CHAINS];
    let mut remaining = count;
    // The ordinary path already uses one TRANSFER_BYTES completion buffer.
    // Do not add a four-block staging array or another resident DMA pool.
    // Align the ordinary completion copy for wide loads on strict-align
    // targets. The driver's volatile DMA accesses are unchanged.
    #[repr(align(8))]
    struct CompletionBytes([u8; TRANSFER_BYTES]);
    const _: () = assert!(TRANSFER_BYTES.is_multiple_of(256));
    let mut bytes = CompletionBytes([0; TRANSFER_BYTES]);
    let mut empty_polls = 0u8;
    while remaining != 0 {
        checkpoint()?;
        budget_observation::before(budget_observation::Work::Poll, u64::MAX);
        let polled = device
            .poll_with_checkpoint(&mut bytes.0, &Board, checkpoint)
            .map_err(|error| match error {
                #[cfg(all(cyxia_startup_catalog, feature = "v0303-dynamic-runtime-trial"))]
                PollError::Driver(DriverError::Timeout) => {
                    seal_timed_out_request(device);
                    driver(first, KIND_READ, PHASE_POLL)(DriverError::Timeout)
                }
                PollError::Driver(error) => driver(first, KIND_READ, PHASE_POLL)(error),
                PollError::Checkpoint(error) => error,
            });
        budget_observation::after(budget_observation::Work::Poll);
        let Some(completion) = polled? else {
            empty_polls = empty_polls.saturating_add(1);
            if empty_polls > 1 {
                // Between polls (Poll after), renew before the bounded
                // used-index hint. The loop head renews again before the
                // next full poll. Neither hint nor wait certifies a result.
                checkpoint()?;
                device.wait_for_read_progress(&Board);
                if empty_polls >= 8 {
                    checkpoint()?;
                    production::pause_scratch_read(started_ns, true, checkpoint)?;
                }
            } else {
                core::hint::spin_loop();
            }
            continue;
        };
        empty_polls = 0;
        let Some(i) = tokens[..count]
            .iter()
            .position(|t| *t == Some(completion.token))
        else {
            return Err(record(0, first, KIND_READ, PHASE_MISMATCH));
        };
        let sector = first + i as u64 * SECTORS_PER_TRANSFER;
        if done[i] || completion.operation != Operation::Read(sector) {
            return Err(record(0, sector, KIND_READ, PHASE_MISMATCH));
        }
        budget_observation::before(budget_observation::Work::Copy, i as u64);
        observe(KIND_READ, sector, completion.latency_ns);
        // The driver still owns this completed token until acknowledge. Renew
        // before each bounded scan slice, so a refusal preserves that custody
        // together with every other submitted token for recovery.
        for slice in bytes.0.as_chunks::<256>().0 {
            checkpoint()?;
            // Only zero versus nonzero matters. OR all 32 words without
            // short-circuiting or folding each word back down to a byte.
            for &word in slice.as_chunks::<8>().0 {
                *nonzero |= u64::from_ne_bytes(word);
            }
        }
        budget_observation::after(budget_observation::Work::Copy);
        // Account for the final slice before releasing the completed DMA slot.
        checkpoint()?;
        budget_observation::before(budget_observation::Work::Acknowledge, i as u64);
        let acknowledged = device
            .acknowledge_completion(completion)
            .map_err(driver(sector, KIND_READ, PHASE_ACK));
        budget_observation::after(budget_observation::Work::Acknowledge);
        acknowledged?;
        done[i] = true;
        remaining -= 1;
        if done[i ^ 1] {
            // Match Disk::read's counter only after both halves completed.
            *completed_blocks += 1;
        }
    }
    Ok(())
}

#[cfg(cyxia_startup_catalog)]
fn drive_metered(
    device: &mut ScratchBlock,
    checkpoint: &mut dyn FnMut() -> Result<(), SecurityError>,
    work: impl FnOnce(
        &mut ScratchBlock,
        &mut dyn FnMut() -> Result<(), SecurityError>,
    ) -> Result<(), SecurityError>,
) -> Result<(), SecurityError> {
    let mut budget_fault = false;
    let observed = budget_observation::enter();
    let result = work(device, &mut || {
        let sample = budget_observation::checkpoint_enter(observed);
        let result = checkpoint();
        budget_observation::checkpoint_exit(sample, result.as_ref().err().copied());
        result.inspect_err(|_| budget_fault = true)
    });
    budget_observation::leave(observed);
    if budget_fault {
        // A failed meter cannot authorize a reset. The pinned driver keeps
        // any earlier requests and tokens with their original deadlines.
        device.fence_for_recovery();
        retain_for_recovery(device);
        return result;
    }
    finish_io(device, result, checkpoint)
}

/// A synchronous MMIO status-zero write may drain the host's stalled
/// backend before it returns. Once a paid request has timed out, no finite
/// recovery window can cover that operation. Close admission and transfer
/// the exact requests with reset=None, just as for a refused meter. The
/// immutable seal prevents finish_io from performing a second action.
/// No DMA page is reusable. Neither a successful stop nor a completed
/// write or FLUSH can be inferred from this transfer of custody.
#[cfg(all(cyxia_startup_catalog, feature = "v0303-dynamic-runtime-trial"))]
fn seal_timed_out_request(device: &mut ScratchBlock) {
    device.fence_for_recovery();
    retain_for_recovery(device);
}

fn finish_io(
    device: &mut ScratchBlock,
    result: Result<(), SecurityError>,
    checkpoint: &mut dyn FnMut() -> Result<(), SecurityError>,
) -> Result<(), SecurityError> {
    let mut budget_refused = false;
    if result.is_err()
        && TERMINAL_STATE.load(Ordering::Relaxed) == EMPTY
        && let Some(stop) = device.stop_abandoned_mmio(&Board, || {
            checkpoint().map_err(|_| {
                budget_refused = true;
                DriverError::Busy
            })
        })
    {
        retain_for_recovery(device);
        if budget_refused {
            return result;
        }
        let (unknown, completed) = device.retained_requests();
        report(
            "V020_SEC_D_BLOCK_CUSTODY",
            unknown as u64,
            completed as u64,
            u64::from(stop.is_ok()),
        );
        // An early media error might precede a verified BootEpoch. Report
        // the device observation without claiming a bound durable receipt.
        match stop {
            Ok(observed) => report("V020_SEC_D_BLOCK_MMIO_STOPPED", 2, 0, observed),
            Err(error) => report("V020_SEC_D_BLOCK_MMIO_UNKNOWN", 2, 0, error as u64),
        }
    }
    result
}

fn transfer(
    device: &mut ScratchBlock,
    first: u64,
    write: Option<&[u8; BLOCK_BYTES]>,
    out: &mut [u8; BLOCK_BYTES],
    checkpoint: &mut (impl FnMut() -> Result<(), SecurityError> + ?Sized),
    #[cfg(all(cyxia_startup_catalog, feature = "v0303-dynamic-runtime-trial"))]
    metered_start_ns: Option<u64>,
) -> Result<(), SecurityError> {
    let kind = if write.is_some() {
        KIND_WRITE
    } else {
        KIND_READ
    };
    budget_observation::request(kind, first);
    if !first.is_multiple_of(SECTORS_PER_BLOCK)
        || device
            .sectors()
            .checked_sub(first)
            .is_none_or(|remaining| remaining < SECTORS_PER_BLOCK)
    {
        return Err(driver(first, kind, PHASE_BEGIN)(DriverError::Address));
    }
    let mut tokens = [None; CHAINS_PER_BLOCK];
    for (i, slot) in tokens.iter_mut().enumerate() {
        checkpoint()?;
        let input = write.map_or(&EMPTY_INPUT, |data| {
            data[i * TRANSFER_BYTES..]
                .first_chunk::<TRANSFER_BYTES>()
                .unwrap()
        });
        let sector = first + i as u64 * SECTORS_PER_TRANSFER;
        let op = operation(first, i, write.is_some());
        budget_observation::before(budget_observation::Work::Begin, i as u64);
        let begun = device
            .begin_with_checkpoint(op, input, false, false, &Board, checkpoint)
            .map_err(|error| match error {
                PollError::Driver(error) => driver(sector, kind, PHASE_BEGIN)(error),
                PollError::Checkpoint(error) => error,
            });
        budget_observation::after(budget_observation::Work::Begin);
        *slot = Some(begun?);
    }
    #[cfg(all(cyxia_startup_catalog, feature = "v020-production-g1-shared-io-load"))]
    g1_shared_io::record_occupied(device);
    checkpoint()?;
    budget_observation::before(budget_observation::Work::Drain, u64::MAX);
    let drained = device
        .drain_with_checkpoint(&Board, checkpoint)
        .map_err(|error| match error {
            PollError::Driver(error) => driver(first, kind, PHASE_DRAIN)(error),
            PollError::Checkpoint(error) => error,
        });
    budget_observation::after(budget_observation::Work::Drain);
    drained?;
    complete(
        device,
        first,
        &tokens,
        write.is_some(),
        out,
        checkpoint,
        #[cfg(all(cyxia_startup_catalog, feature = "v0303-dynamic-runtime-trial"))]
        metered_start_ns,
    )?;
    #[cfg(all(cyxia_startup_catalog, feature = "v020-production-g1-shared-io-load"))]
    g1_shared_io::record_transfer(device, usize::from(write.is_some()))?;
    Ok(())
}

fn complete(
    device: &mut ScratchBlock,
    first: u64,
    tokens: &[Option<Token>; CHAINS_PER_BLOCK],
    write: bool,
    out: &mut [u8; BLOCK_BYTES],
    checkpoint: &mut (impl FnMut() -> Result<(), SecurityError> + ?Sized),
    #[cfg(all(cyxia_startup_catalog, feature = "v0303-dynamic-runtime-trial"))]
    metered_start_ns: Option<u64>,
) -> Result<(), SecurityError> {
    let kind = if write { KIND_WRITE } else { KIND_READ };
    let mut done = [false; CHAINS_PER_BLOCK];
    let mut remaining = tokens.len();
    let mut bytes = [0; TRANSFER_BYTES];
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    let mut empty_reads = 0u8;
    while remaining != 0 {
        checkpoint()?;
        budget_observation::before(budget_observation::Work::Poll, u64::MAX);
        let polled = device
            .poll_with_checkpoint(&mut bytes, &Board, checkpoint)
            .map_err(|error| match error {
                #[cfg(all(cyxia_startup_catalog, feature = "v0303-dynamic-runtime-trial"))]
                PollError::Driver(DriverError::Timeout) if metered_start_ns.is_some() => {
                    seal_timed_out_request(device);
                    driver(first, kind, PHASE_POLL)(DriverError::Timeout)
                }
                PollError::Driver(error) => driver(first, kind, PHASE_POLL)(error),
                PollError::Checkpoint(error) => error,
            });
        budget_observation::after(budget_observation::Work::Poll);
        let Some(c) = polled? else {
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            if !write {
                // Ordinary boot metadata and runtime page reads drain two
                // chains. As in the zero scan, check the used index only
                // between paid full polls, never in place of a completion.
                empty_reads = empty_reads.saturating_add(1);
                if empty_reads > 1 {
                    checkpoint()?;
                    device.wait_for_read_progress(&Board);
                    #[cfg(cyxia_startup_catalog)]
                    if empty_reads >= 8
                        && let Some(started_ns) = metered_start_ns
                    {
                        checkpoint()?;
                        production::pause_scratch_read(
                            started_ns,
                            CONFIRMED_EPOCH.load(Ordering::Relaxed) == 0,
                            checkpoint,
                        )?;
                    }
                    continue;
                }
            }
            core::hint::spin_loop();
            continue;
        };
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        {
            empty_reads = 0;
        }
        let Some(i) = tokens.iter().position(|t| *t == Some(c.token)) else {
            return Err(record(0, first, kind, PHASE_MISMATCH));
        };
        let sector = first + i as u64 * SECTORS_PER_TRANSFER;
        if done[i] || c.operation != operation(first, i, write) {
            return Err(record(0, sector, kind, PHASE_MISMATCH));
        }
        budget_observation::before(budget_observation::Work::Copy, i as u64);
        observe(kind, sector, c.latency_ns);
        if !write {
            out[i * TRANSFER_BYTES..(i + 1) * TRANSFER_BYTES].copy_from_slice(&bytes);
        }
        budget_observation::after(budget_observation::Work::Copy);
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        if !write {
            // A long poll/host stall must still pass the recovery meter
            // before ownership of this completed DMA token is released.
            checkpoint()?;
        }
        budget_observation::before(budget_observation::Work::Acknowledge, i as u64);
        let acknowledged = device
            .acknowledge_completion(c)
            .map_err(driver(sector, kind, PHASE_ACK));
        budget_observation::after(budget_observation::Work::Acknowledge);
        acknowledged?;
        done[i] = true;
        remaining -= 1;
    }
    Ok(())
}

/// Synchronous isolated FLUSH: only the actual device completion, not queue
/// admission or a CPU barrier, may satisfy this call.
pub(crate) fn flush(device: &mut ScratchBlock) -> Result<(), SecurityError> {
    admit_ordinary(device, 1)?;
    let result = issue_flush(
        device,
        &mut || Ok(()),
        #[cfg(all(cyxia_startup_catalog, feature = "v0303-dynamic-runtime-trial"))]
        false,
    );
    finish_io(device, result, &mut || Ok(()))
}

#[cfg(cyxia_startup_catalog)]
pub(crate) fn flush_metered(
    device: &mut ScratchBlock,
    checkpoint: &mut dyn FnMut() -> Result<(), SecurityError>,
) -> Result<(), SecurityError> {
    drive_metered(device, checkpoint, |device, checkpoint| {
        issue_flush(
            device,
            checkpoint,
            #[cfg(feature = "v0303-dynamic-runtime-trial")]
            true,
        )
    })
}

fn issue_flush(
    device: &mut ScratchBlock,
    checkpoint: &mut (impl FnMut() -> Result<(), SecurityError> + ?Sized),
    #[cfg(all(cyxia_startup_catalog, feature = "v0303-dynamic-runtime-trial"))] metered: bool,
) -> Result<(), SecurityError> {
    budget_observation::request(KIND_FLUSH, 0);
    checkpoint()?;
    budget_observation::before(budget_observation::Work::Begin, 0);
    let begun = device
        .begin_with_checkpoint(
            Operation::Flush,
            &EMPTY_INPUT,
            true,
            true,
            &Board,
            checkpoint,
        )
        .map_err(|error| match error {
            PollError::Driver(error) => driver(0, KIND_FLUSH, PHASE_BEGIN)(error),
            PollError::Checkpoint(error) => error,
        });
    budget_observation::after(budget_observation::Work::Begin);
    let token = begun?;
    #[cfg(all(cyxia_startup_catalog, feature = "v020-production-g1-shared-io-load"))]
    g1_shared_io::record_occupied(device);
    let mut bytes = [0; TRANSFER_BYTES];
    loop {
        checkpoint()?;
        budget_observation::before(budget_observation::Work::Poll, 0);
        let polled = device
            .poll_with_checkpoint(&mut bytes, &Board, checkpoint)
            .map_err(|error| match error {
                #[cfg(all(cyxia_startup_catalog, feature = "v0303-dynamic-runtime-trial"))]
                PollError::Driver(DriverError::Timeout) if metered => {
                    seal_timed_out_request(device);
                    driver(0, KIND_FLUSH, PHASE_POLL)(DriverError::Timeout)
                }
                PollError::Driver(error) => driver(0, KIND_FLUSH, PHASE_POLL)(error),
                PollError::Checkpoint(error) => error,
            });
        budget_observation::after(budget_observation::Work::Poll);
        match polled? {
            Some(c) => {
                if c.token != token || c.operation != Operation::Flush {
                    return Err(record(0, 0, KIND_FLUSH, PHASE_MISMATCH));
                }
                observe(KIND_FLUSH, 0, c.latency_ns);
                budget_observation::before(budget_observation::Work::Acknowledge, 0);
                let acknowledged = device
                    .acknowledge_completion(c)
                    .map_err(driver(0, KIND_FLUSH, PHASE_ACK));
                budget_observation::after(budget_observation::Work::Acknowledge);
                acknowledged?;
                #[cfg(all(cyxia_startup_catalog, feature = "v020-production-g1-shared-io-load"))]
                g1_shared_io::record_transfer(device, 2)?;
                return Ok(());
            }
            None => core::hint::spin_loop(),
        }
    }
}
