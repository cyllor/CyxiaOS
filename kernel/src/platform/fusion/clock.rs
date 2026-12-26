//! EFI GetTime at boot plus elapsed virtual timer ticks.
use cyxia_arch_aarch64::timer;
use cyxia_platform_virt::RAM_BASE;
pub fn init(_: &cyxia_contracts::BootInfo) {}
pub fn seconds() -> Option<u64> {
    let p = (crate::HIGH + RAM_BASE + 0xe000) as *const u64;
    // SAFETY: the loader writes a pair into the private boot header before handoff.
    let (epoch, counter) = unsafe { (p.read(), p.add(1).read()) };
    epoch.checked_add(timer::ticks().checked_sub(counter)? / timer::frequency())
}
pub fn realtime_seconds() -> Result<u64, cyxia_posix::Errno> {
    seconds().ok_or(cyxia_posix::Errno::Nodev)
}
