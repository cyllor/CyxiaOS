//! Finite, boot-specific host entropy for the offline COSMIC fixture.
//! The loader consumes a distinct record before handing off. Never recycle bytes.
use core::sync::atomic::{AtomicUsize, Ordering};
use cyxia_posix::Errno;
static CURSOR: AtomicUsize = AtomicUsize::new(65536);
pub fn init(_: &cyxia_contracts::BootInfo) {}
pub fn fill(out: &mut [u8]) -> Result<(), Errno> {
    let at = CURSOR
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            v.checked_add(out.len()).filter(|&n| n <= 0x200000)
        })
        .map_err(|_| Errno::Io)?;
    let p = (crate::HIGH + cyxia_platform_virt::RAM_BASE + at as u64) as *mut u8;
    // SAFETY: exclusively claimed initialized range outside the font and time header.
    unsafe {
        core::ptr::copy_nonoverlapping(p, out.as_mut_ptr(), out.len());
        for i in 0..out.len() {
            p.add(i).write_volatile(0)
        }
    }
    Ok(())
}
pub fn read(out: &mut [u8], _: bool) -> Result<usize, Errno> {
    fill(out)?;
    Ok(out.len())
}
