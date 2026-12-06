//! Read-only load on the signed scratch device's actual descriptor owner.
//! No trial operations are routed into the ordinary file or audit endpoints.

use super::{
    Board, CHAINS_PER_BLOCK, CONFIRMED_EPOCH, EMPTY_INPUT, Operation, Platform, SECTORS_PER_BLOCK,
    SECTORS_PER_TRANSFER, ScratchBlock, SecurityError, TRANSFER_BYTES, Token, admit_ordinary, cpu,
    drive_metered,
};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use cyxia_contracts::CPU_ACCOUNTING_WINDOW_NS;
use cyxia_driver_virtio::queue::MAX_CHAINS;
use cyxia_kernel_core::security::file_media_v0199::BITMAP_START;
use sha2::{Digest, Sha256};

const ORDINARY: usize = MAX_CHAINS - CHAINS_PER_BLOCK;
const SECTORS: [u64; ORDINARY] = [
    0,
    SECTORS_PER_TRANSFER,
    SECTORS_PER_BLOCK,
    SECTORS_PER_BLOCK + SECTORS_PER_TRANSFER,
    BITMAP_START as u64 * SECTORS_PER_BLOCK,
    BITMAP_START as u64 * SECTORS_PER_BLOCK + SECTORS_PER_TRANSFER,
];

// Stopped-memory wire. Header has the initial hardware counters and hold
// geometry, followed by sector/token/digest rows and per-owner I/O witnesses.
const HEADER: usize = 14;
const CHAIN_WORDS: usize = 7;
const OWNER_WORDS: usize = 7;
const OWNER_BASE: usize = HEADER + ORDINARY * CHAIN_WORDS;
const WORDS: usize = OWNER_BASE + 5 * OWNER_WORDS;
const START: usize = 2;
const PEAK: usize = 10;
const LAST: usize = 11;
const PUBLISHED: usize = 12;
const COMPLETED: usize = 13;

#[unsafe(export_name = "V020_G1_SHARED_IO_TRACE")]
#[used]
static TRACE: [AtomicU64; WORDS] = [const { AtomicU64::new(0) }; WORDS];

#[derive(Clone, Copy)]
pub(crate) enum Owner {
    Other = 0,
    OpenWrites = 1,
    FileFsync = 2,
    Audit = 3,
    File = 4,
}

static OWNER: AtomicUsize = AtomicUsize::new(Owner::Other as usize);

pub(crate) struct Scope(usize);

impl Drop for Scope {
    fn drop(&mut self) {
        OWNER.store(self.0, Ordering::Relaxed);
    }
}

/// The signed CPU0 foreground never re-enters a live metered disk borrow.
pub(crate) fn scope(owner: Owner) -> Scope {
    assert_eq!(cpu::slot(), 0);
    Scope(OWNER.swap(owner as usize, Ordering::Relaxed))
}

fn get(at: usize) -> u64 {
    TRACE[at].load(Ordering::Relaxed)
}

fn set(at: usize, value: u64) {
    TRACE[at].store(value, Ordering::Relaxed);
}

pub(crate) fn start(
    device: &mut ScratchBlock,
    checkpoint: &mut dyn FnMut() -> Result<(), SecurityError>,
) -> Result<(), SecurityError> {
    if TRACE[0].load(Ordering::Acquire) != 0 {
        return Ok(());
    }
    let epoch = CONFIRMED_EPOCH.load(Ordering::Relaxed);
    if cpu::slot() != 0 || epoch == 0 {
        return Err(SecurityError::Unauthorized);
    }
    if !device.is_quiescent() || device.capacity() != MAX_CHAINS || device.free() != MAX_CHAINS {
        return Err(SecurityError::Conflict);
    }
    drive_metered(device, checkpoint, |device, checkpoint| {
        let before = device.notify_stats();
        let mut tokens = [None; ORDINARY];
        for (token, sector) in tokens.iter_mut().zip(SECTORS) {
            checkpoint()?;
            *token = Some(ordinary_read(device, sector)?);
        }
        checkpoint()?;
        let filled = device.notify_stats();
        if ordinary_read(device, 0) != Err(SecurityError::Busy)
            || device.notify_stats() != filled
            || device.free() != CHAINS_PER_BLOCK
        {
            return Err(SecurityError::Conflict);
        }
        device.drain(&Board).map_err(|_| SecurityError::Unknown)?;
        drain_ordinary(device, &tokens, checkpoint)?;
        let retained = device.notify_stats();
        if device.retained_requests() != (0, ORDINARY)
            || retained.published.checked_sub(before.published) != Some(ORDINARY as u64)
            || retained.completed.checked_sub(before.completed) != Some(ORDINARY as u64)
        {
            return Err(SecurityError::Conflict);
        }
        let now = Board.now_ns();
        let head = [
            epoch,
            now,
            device.capacity() as u64,
            ORDINARY as u64,
            device.free() as u64,
            u64::from(retained.descriptors),
            before.published,
            before.completed,
            1,
            u64::from(retained.descriptors),
            now,
            retained.published,
            retained.completed,
        ];
        for (i, value) in head.into_iter().enumerate() {
            set(i + 1, value);
        }
        TRACE[0].store(1, Ordering::Release);
        Ok(())
    })
}

fn ordinary_read(device: &mut ScratchBlock, sector: u64) -> Result<Token, SecurityError> {
    admit_ordinary(device, 1)?;
    device
        .begin(Operation::Read(sector), &EMPTY_INPUT, false, false, &Board)
        .map_err(|_| SecurityError::Unknown)
}

fn drain_ordinary(
    device: &mut ScratchBlock,
    tokens: &[Option<Token>; ORDINARY],
    checkpoint: &mut dyn FnMut() -> Result<(), SecurityError>,
) -> Result<(), SecurityError> {
    let mut seen = [false; ORDINARY];
    let mut remaining = ORDINARY;
    let mut bytes = [0; TRANSFER_BYTES];
    while remaining != 0 {
        checkpoint()?;
        let Some(completed) = device
            .poll(&mut bytes, &Board)
            .map_err(|_| SecurityError::Unknown)?
        else {
            core::hint::spin_loop();
            continue;
        };
        let i = tokens
            .iter()
            .position(|&token| token == Some(completed.token))
            .ok_or(SecurityError::Conflict)?;
        if seen[i] || completed.operation != Operation::Read(SECTORS[i]) {
            return Err(SecurityError::Conflict);
        }
        let at = HEADER + CHAIN_WORDS * i;
        set(at, SECTORS[i]);
        set(at + 1, u64::from(completed.token.slot()));
        set(at + 2, completed.token.generation());
        for (offset, word) in Sha256::digest(bytes).chunks_exact(8).enumerate() {
            set(
                at + 3 + offset,
                u64::from_le_bytes(word.try_into().unwrap()),
            );
        }
        // These completed ordinary operations retain their exact DMA slots.
        // The measured file/snapshot/audit owner can only use the remainder.
        seen[i] = true;
        remaining -= 1;
    }
    Ok(())
}

pub(super) fn record_occupied(device: &ScratchBlock) {
    if TRACE[0].load(Ordering::Acquire) != 0 {
        TRACE[PEAK].fetch_max(
            u64::from(device.notify_stats().descriptors),
            Ordering::Relaxed,
        );
    }
}

pub(super) fn record_transfer(
    device: &ScratchBlock,
    operation: usize,
) -> Result<(), SecurityError> {
    if TRACE[0].load(Ordering::Acquire) == 0 {
        return Ok(());
    }
    let stats = device.notify_stats();
    if device.free() != CHAINS_PER_BLOCK
        || stats.pending != 0
        || stats.inflight != 0
        || stats.errors != 0
        || u64::from(stats.descriptors) != get(6)
        || !(0..ORDINARY).all(|i| {
            let at = HEADER + CHAIN_WORDS * i;
            u8::try_from(get(at + 1))
                .ok()
                .and_then(|slot| device.retained_completion(slot))
                .is_some_and(|(token, op)| {
                    token.generation() == get(at + 2) && op == Operation::Read(get(at))
                })
        })
    {
        return Err(SecurityError::Conflict);
    }
    let now = Board.now_ns();
    let at = OWNER_BASE + OWNER_WORDS * OWNER.load(Ordering::Relaxed);
    TRACE[at + operation].fetch_add(1, Ordering::Relaxed);
    if get(at + 3) == 0 {
        set(at + 3, now);
    }
    set(at + 4, now);
    if let Some(window) =
        (now / CPU_ACCOUNTING_WINDOW_NS).checked_sub(get(START) / CPU_ACCOUNTING_WINDOW_NS)
        && window < 64
    {
        TRACE[at + 5].fetch_or(1 << window, Ordering::Relaxed);
        if operation == 2 {
            TRACE[at + 6].fetch_or(1 << window, Ordering::Relaxed);
        }
    }
    set(PUBLISHED, stats.published);
    set(COMPLETED, stats.completed);
    set(LAST, now);
    Ok(())
}
