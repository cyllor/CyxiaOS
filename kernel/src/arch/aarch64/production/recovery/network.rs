//! F14 custody of the one resident NIC. This record contains no queue pages
//! or packet data. The driver retains every descriptor until physical stop.
//! Only a closed producer can publish. Publication does not grant reset rights.
use core::{
    mem::MaybeUninit,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
use cyxia_driver_virtio::{
    Error,
    net::BatchedNet,
    queue::{MAX_CHAINS, RetainedChain},
};

type Chains = [[Option<RetainedChain>; MAX_CHAINS]; 2];

// Unsafe boundary registration: the first terminal owner writes HOLD once,
// before publishing BOOT. No code can clear the claim or replace a record.
static CLAIMED: AtomicBool = AtomicBool::new(false);
static BOOT: AtomicU64 = AtomicU64::new(0);
static mut HOLD: MaybeUninit<(u64, Chains)> = MaybeUninit::uninit();

/// Connection zero covers a failure between queue activation and first accept.
/// The connection identifies the owner at fencing, not the origin of every RX.
pub(crate) fn retain(net: &BatchedNet, boot: u64, connection: u64) -> Result<(), Error> {
    if boot == 0 {
        return Err(Error::Address);
    }
    let chains = net.fenced_chains().ok_or(Error::Busy)?;
    if CLAIMED.swap(true, Ordering::AcqRel) {
        return (held(boot, connection) == Some(&chains))
            .then_some(())
            .ok_or(Error::Busy);
    }
    // SAFETY: the unique claim precedes the only write. Readers require BOOT.
    unsafe { core::ptr::addr_of_mut!(HOLD).write(MaybeUninit::new((connection, chains))) };
    BOOT.store(boot, Ordering::Release);
    Ok(())
}

/// An exact-epoch query reads the frozen software table. Neither a published
/// chain nor a later device write implies a completed or releasable request.
pub(crate) fn held(boot: u64, connection: u64) -> Option<&'static Chains> {
    if boot == 0 || BOOT.load(Ordering::Acquire) != boot {
        return None;
    }
    // SAFETY: the matching acquire sees initialized, permanently sealed HOLD.
    let (owner, chains) = unsafe { (&*core::ptr::addr_of!(HOLD)).assume_init_ref() };
    (*owner == connection).then_some(chains)
}

type Stop = Result<[cyxia_driver_virtio::reset::ResetProof; 2], Error>;

// UNSAFE BOUNDARY REGISTRATION: only the first authorized cleanup owner
// writes the reset result. Neither this cell nor its claim can be reused.
static ATTEMPTED: AtomicBool = AtomicBool::new(false);
static RECORDED: AtomicBool = AtomicBool::new(false);
static mut STOP: MaybeUninit<Stop> = MaybeUninit::uninit();

/// Only the current resident owner may use its remaining paid slice for
/// reset. Retirement without another grant leaves the frozen chains alone.
pub(crate) fn stop_once(
    net: &mut BatchedNet,
    platform: &impl cyxia_driver_virtio::Platform,
    boot: u64,
    connection: u64,
    deadline_ns: u64,
) -> Stop {
    let original = held(boot, connection).ok_or(Error::Busy)?;
    if net.fenced_chains().as_ref() != Some(original) {
        return Err(Error::Busy);
    }
    if ATTEMPTED.swap(true, Ordering::AcqRel) {
        return stop_result(boot, connection).unwrap_or(Err(Error::Busy));
    }
    let checkpoint = || {
        (platform.now_ns() < deadline_ns)
            .then_some(())
            .ok_or(Error::Exhausted)
    };
    let observed =
        checkpoint().and_then(|()| net.stop_native_with_checkpoint(boot, platform, checkpoint));
    // SAFETY: the successful atomic claim is unique and readers wait for RECORDED.
    unsafe { core::ptr::addr_of_mut!(STOP).write(MaybeUninit::new(observed)) };
    RECORDED.store(true, Ordering::Release);
    observed
}

/// None means no result has been published for this owner. An error keeps
/// both queues in custody, including a reset write with a missing readback.
pub(crate) fn stop_result(boot: u64, connection: u64) -> Option<Stop> {
    held(boot, connection)?;
    if !RECORDED.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: the matching acquire sees a permanently sealed Copy value.
    Some(unsafe { *(&*core::ptr::addr_of!(STOP)).assume_init_ref() })
}
