//! Exclusive, non-user-mapped page loans for Fusion's local sockets.
//! Only CPU0's serialized foreground calls the provider. The frame pool and
//! its recorder remain authoritative, including on failed staging and close.
use super::pool;
use core::{mem, ptr};
use cyxia_contracts::TaskId;
use cyxia_kernel_core::frames::FrameHandle;
use cyxia_posix::{
    Errno,
    unix::{CONNECTIONS, ENDPOINTS, Page, Provider},
};

// A connected pair owns two endpoints, a connection and two directional rings.
// Keep only generation-bearing receipts in BSS. No payload or per-PID arena.
const LIMIT: usize = ENDPOINTS + 3 * CONNECTIONS;
static mut LIVE: [Option<(FrameHandle, TaskId)>; LIMIT] = [None; LIMIT];
static mut PEAK: usize = 0;
static mut REFUSED: u64 = 0;

pub(crate) struct SocketFrames;

pub(crate) fn stats() -> (u64, u64, u64) {
    // SAFETY: same single foreground owner as allocate/release.
    unsafe {
        let used = (&*ptr::addr_of!(LIVE)).iter().flatten().count();
        (used as u64, PEAK as u64, REFUSED)
    }
}

fn reserve(payer: u32) -> Result<(usize, FrameHandle), Errno> {
    let task = TaskId::new(payer).map_err(|_| Errno::Inval)?;
    let free = pool::snapshot()?.free;
    // The model accepts a bounded free-page input. Clamp excess only.
    let (allowed, _) =
        cyxia_ai_runtime::full_os_pool_anonymous_memory_policy(free.min(16384) as u32, 1)
            .map_err(|_| Errno::Io)?;
    if !allowed {
        return Err(Errno::Again);
    }
    // SAFETY: neither interrupts nor any other CPU accesses these receipts.
    let live = unsafe { &mut *ptr::addr_of_mut!(LIVE) };
    let index = live.iter().position(Option::is_none).ok_or(Errno::Nospc)?;
    let frame = pool::allocate(task)?;
    live[index] = Some((frame, task));
    unsafe {
        PEAK = PEAK.max(live.iter().flatten().count());
    }
    Ok((index, frame))
}

impl Provider for SocketFrames {
    fn allocate<T: 'static>(payer: u32, value: T) -> Result<Page<T>, Errno> {
        const {
            assert!(mem::size_of::<T>() <= 4096 && mem::align_of::<T>() <= 4096);
        }
        let (index, frame) = reserve(payer).inspect_err(|_| {
            // SAFETY: serialized CPU0 diagnostic counter.
            unsafe {
                REFUSED = REFUSED.saturating_add(1);
            }
        })?;
        // SAFETY: the pool has granted a unique zeroed 4 KiB page. Its only
        // mapping is the writable NX supervisor alias. No user PTE is installed.
        let address = (crate::HIGH + frame.address().0) as *mut T;
        unsafe {
            address.write(value);
            Ok(Page::loan(payer, &mut *address, index, release::<T>))
        }
    }
}

fn release<T: 'static>(value: &'static mut T, index: usize) {
    // SAFETY: a receipt is private to one live loan. Do not keep a table
    // borrow while a connection destructor releases its two ring pages.
    let receipt = unsafe { (&*ptr::addr_of!(LIVE))[index] };
    let (frame, task) = receipt.expect("missing Unix socket receipt");
    assert_eq!(value as *mut T as u64, crate::HIGH + frame.address().0);
    pool::check_owned(frame, task).expect("stale Unix socket receipt");
    // SAFETY: Page::drop surrendered the unique reference. Destroy children
    // before revoking the parent. No aliases or DMA survive this call.
    unsafe {
        ptr::drop_in_place(value);
    }
    pool::release(frame, task).expect("Unix socket frame revoke");
    unsafe {
        (&mut *ptr::addr_of_mut!(LIVE))[index] = None;
    }
}
