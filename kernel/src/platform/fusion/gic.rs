//! One ACPI-described GICv3 redistributor, no SGIs, SPIs or DMA.
use crate::HIGH;
use core::arch::asm;
use cyxia_contracts::{GicResource, PlatformError};
use cyxia_driver_gicv2::IrqAck;

pub(crate) struct Gic {
    redist: usize,
}
impl Gic {
    // SAFETY: the boot code owns these exclusive Device mappings on CPU0.
    pub(crate) unsafe fn new(r: GicResource) -> Result<Self, PlatformError> {
        if r.distributor.0 != HIGH + 0x2c010000
            || r.cpu.0 != HIGH + 0x2c100000
            || r.cpu_len < 131072
            || r.distributor_len < 65536
        {
            return Err(PlatformError::Invalid);
        }
        let dist = r.distributor.0 as usize;
        let redist = r.cpu.0 as usize;
        unsafe {
            let rd = |p: usize| (p as *const u32).read_volatile();
            let wr = |p: usize, x: u32| (p as *mut u32).write_volatile(x);
            if rd(redist + 12) != 0 || rd(redist + 8) & 16 == 0 {
                return Err(PlatformError::Unsupported);
            }
            wr(redist + 20, rd(redist + 20) & !2);
            Self::wait(redist + 20, 4)?;
            let bank = redist + 0x10000;
            wr(bank + 0x180, u32::MAX);
            Self::wait(redist, 8)?;
            wr(bank + 0x280, u32::MAX);
            wr(bank + 0x80, u32::MAX);
            wr(bank + 0x418, 0x80808080);
            // Fusion exposes the NS affinity-routing view. Enable Group 1
            // using bit 1 and require the write to take effect.
            wr(dist, rd(dist) | 2);
            Self::wait(dist, 1 << 31)?;
            if rd(dist) & 0x12 != 0x12 {
                return Err(PlatformError::Unsupported);
            }
            asm!("dsb sy","mrs x9,icc_sre_el1","orr x9,x9,#1","msr icc_sre_el1,x9","isb",
                "msr icc_ctlr_el1,xzr","mov x9,#255","msr icc_pmr_el1,x9",
                "msr icc_bpr1_el1,xzr","mov x9,#1","msr icc_igrpen1_el1,x9","isb",
                out("x9") _,options(nostack));
        }
        Ok(Self { redist })
    }
    unsafe fn wait(p: usize, mask: u32) -> Result<(), PlatformError> {
        for _ in 0..100000 {
            if unsafe { (p as *const u32).read_volatile() } & mask == 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(PlatformError::Again)
    }
    pub(crate) fn cpu_interface_count(&self) -> u32 {
        1
    }
    pub(crate) fn discover_local_target(&self) -> Result<Option<u8>, PlatformError> {
        Ok(None)
    }
    pub(crate) unsafe fn attach_cpu(_: GicResource) -> Result<Self, PlatformError> {
        Err(PlatformError::Unsupported)
    }
    pub(crate) fn send_sgi(&self, _: u8, _: u8) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported)
    }
    pub(crate) fn enable(&self, id: u32) -> Result<(), PlatformError> {
        if id != 27 {
            return Err(PlatformError::Unsupported);
        }
        // SAFETY: the sole caller owns the virtual timer PPI on CPU0.
        unsafe {
            let enable = (self.redist + 0x10100) as *mut u32;
            enable.write_volatile(1 << id);
            asm!("dsb sy", "isb", options(nostack));
            if enable.read_volatile() & (1 << id) == 0 {
                return Err(PlatformError::Invalid);
            }
        }
        Ok(())
    }
    pub(crate) fn acknowledge(&self) -> IrqAck {
        let token: u64;
        unsafe { asm!("mrs {},icc_iar1_el1","dsb sy",out(reg) token,options(nostack)) }
        IrqAck::from_token(token as u32)
    }
    pub(crate) fn end(&self, ack: IrqAck) {
        if let IrqAck::Active { token, .. } = ack {
            unsafe {
                asm!("isb","msr icc_eoir1_el1,{}","isb",in(reg) u64::from(token),options(nostack))
            }
        }
    }
}
