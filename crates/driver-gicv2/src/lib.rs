#![no_std]
use cyxia_contracts::*;
#[derive(Debug, Clone, Copy)]
pub enum IrqAck {
    Spurious,
    Active { token: u32, id: u32 },
}
impl IrqAck {
    pub const fn from_token(token: u32) -> Self {
        let id = token & 0x3ff;
        if id >= 1020 {
            Self::Spurious
        } else {
            Self::Active { token, id }
        }
    }
}
/// Hardware-discovered banked CPU target bits. One atomic word makes the
/// entire eight-slot assignment unique even when secondary CPUs register
/// concurrently. No logical CPU index is interpreted as a hardware bit.
pub struct CpuTargets(core::sync::atomic::AtomicU64);
impl Default for CpuTargets {
    fn default() -> Self {
        Self::new()
    }
}
impl CpuTargets {
    pub const fn new() -> Self {
        Self(core::sync::atomic::AtomicU64::new(0))
    }
    pub fn target(&self, slot: usize) -> Option<u8> {
        if slot >= 8 {
            return None;
        }
        let bits = self.0.load(core::sync::atomic::Ordering::Acquire);
        Self::registered_bit(bits, slot)
    }

    /// Translate a nonempty logical CPU set through one registration snapshot.
    /// A missing registration rejects the entire route.
    pub fn target_mask(&self, slots: u8) -> Option<u8> {
        if slots == 0 {
            return None;
        }
        let bits = self.0.load(core::sync::atomic::Ordering::Acquire);
        (0..8)
            .filter(|&slot| slots & (1 << slot) != 0)
            .try_fold(0, |mask, slot| {
                Some(mask | Self::registered_bit(bits, slot)?)
            })
    }

    fn registered_bit(bits: u64, slot: usize) -> Option<u8> {
        let target = (bits >> (slot * 8)) as u8;
        (target.count_ones() == 1).then_some(target)
    }
    pub fn register(&self, slot: usize, target: u8) -> Result<(), PlatformError> {
        use core::sync::atomic::Ordering;
        if slot >= 8 || target.count_ones() != 1 {
            return Err(PlatformError::Invalid);
        }
        let shift = slot * 8;
        let mut old = self.0.load(Ordering::Acquire);
        loop {
            let existing = (old >> shift) as u8;
            if existing == target {
                return Ok(());
            }
            if existing != 0 || (0..8).any(|other| (old >> (other * 8)) as u8 == target) {
                return Err(PlatformError::Invalid);
            }
            let next = old | (u64::from(target) << shift);
            // Strong CAS: each failure observes a real competing registration;
            // at most eight slots can ever be assigned. No global spinlock.
            match self
                .0
                .compare_exchange(old, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(current) => old = current,
            }
        }
    }
}

pub struct Gic {
    dist: usize,
    cpu: usize,
    lines: u32,
}
impl Gic {
    /// # Safety
    /// Both MMIO ranges must be valid, Device-mapped and exclusively controlled by this driver.
    pub unsafe fn new(r: GicResource) -> Result<Self, PlatformError> {
        if r.distributor_len < 4096 || r.cpu_len < 4096 {
            return Err(PlatformError::Invalid);
        }
        let mut g = Self {
            dist: r.distributor.0 as usize,
            cpu: r.cpu.0 as usize,
            lines: 0,
        };
        unsafe {
            g.write(g.dist, 0, 0);
            g.lines = 32 * ((g.read(g.dist, 4) & 31) + 1);
            g.lines = g.lines.min(1020);
            for bank in 0..g.lines.div_ceil(32) {
                g.write(g.dist, 0x180 + bank as usize * 4, u32::MAX);
                g.write(g.dist, 0x280 + bank as usize * 4, u32::MAX);
            }
            g.write(g.cpu, 4, 0xff);
            g.write(g.cpu, 8, 0);
            g.write(g.cpu, 0, 1);
            g.write(g.dist, 0, 1);
        }
        Ok(g)
    }
    /// Attach a secondary CPU without resetting the shared distributor/SPIs.
    /// # Safety
    /// Primary initialization must be complete. This CPU exclusively owns its
    /// banked PPI registers and CPU interface; both MMIO ranges are Device-mapped.
    pub unsafe fn attach_cpu(r: GicResource) -> Result<Self, PlatformError> {
        if r.distributor_len < 4096 || r.cpu_len < 4096 {
            return Err(PlatformError::Invalid);
        }
        let mut g = Self {
            dist: r.distributor.0 as usize,
            cpu: r.cpu.0 as usize,
            lines: 0,
        };
        unsafe {
            g.lines = (32 * ((g.read(g.dist, 4) & 31) + 1)).min(1020);
            g.write(g.dist, 0x180, 0xffff0000); // banked PPIs only
            g.write(g.dist, 0x280, 0xffff0000);
            g.write(g.cpu, 4, 0xff);
            g.write(g.cpu, 8, 0);
            g.write(g.cpu, 0, 1);
        }
        Ok(g)
    }
    unsafe fn read(&self, base: usize, offset: usize) -> u32 {
        unsafe { core::ptr::read_volatile((base + offset) as *const u32) }
    }
    unsafe fn write(&self, base: usize, offset: usize, v: u32) {
        unsafe { core::ptr::write_volatile((base + offset) as *mut u32, v) }
    }
    pub fn enable(&self, id: u32) -> Result<(), PlatformError> {
        if id >= self.lines {
            return Err(PlatformError::Invalid);
        }
        let target = if id >= 32 {
            // A single interface can deliver SPIs locally without a writable
            // target bit. Ambiguous multi-interface masks still fail before
            // any configuration or enable write.
            self.discover_local_target()?
        } else {
            None
        };
        unsafe {
            core::ptr::write_volatile((self.dist + 0x400 + id as usize) as *mut u8, 0xa0);
            if let Some(mask) = target {
                core::ptr::write_volatile((self.dist + 0x800 + id as usize) as *mut u8, mask);
            }
            let off = 0xc00 + (id / 16) as usize * 4;
            let cfg = self.read(self.dist, off) & !(3 << ((id % 16) * 2));
            self.write(self.dist, off, cfg);
            self.write(self.dist, 0x100 + (id / 32) as usize * 4, 1 << (id % 32));
        }
        Ok(())
    }
    /// Banked GICC_IAR for the verified EL1 vector. A read consumes the
    /// pending interrupt. The vector hands that exact token to `end`.
    pub fn acknowledge_register(&self) -> usize {
        self.cpu + 0xc
    }
    pub fn acknowledge(&self) -> IrqAck {
        let token = unsafe { core::ptr::read_volatile(self.acknowledge_register() as *const u32) };
        IrqAck::from_token(token)
    }
    pub fn end(&self, ack: IrqAck) {
        if let IrqAck::Active { token, .. } = ack {
            unsafe { self.write(self.cpu, 0x10, token) }
        }
    }
    /// Mask a level-triggered device SPI before EOIR. The queue owner clears
    /// the device level later. The original IAR token, including its upper
    /// bits, must be returned to this same CPU interface.
    pub fn end_masked_spi(&self, ack: IrqAck) -> Result<(), PlatformError> {
        let IrqAck::Active { id, .. } = ack else {
            return Err(PlatformError::Unsupported);
        };
        if !(32..self.lines).contains(&id) {
            return Err(PlatformError::Unsupported);
        }
        self.mask(id)?;
        Self::routing_barrier();
        self.end(ack);
        Self::routing_barrier();
        Ok(())
    }
    pub fn mask(&self, id: u32) -> Result<(), PlatformError> {
        if id >= self.lines {
            return Err(PlatformError::Invalid);
        }
        unsafe { self.write(self.dist, 0x180 + (id / 32) as usize * 4, 1 << (id % 32)) }
        Ok(())
    }
    pub fn enabled(&self, id: u32) -> bool {
        id < self.lines
            && unsafe { self.read(self.dist, 0x100 + (id / 32) as usize * 4) } & (1 << (id % 32))
                != 0
    }
    pub fn active(&self, id: u32) -> bool {
        id < self.lines
            && unsafe { self.read(self.dist, 0x300 + (id / 32) as usize * 4) } & (1 << (id % 32))
                != 0
    }
    fn routing_barrier() {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("dsb sy", "isb", options(nostack, preserves_flags));
        }
        #[cfg(not(target_arch = "aarch64"))]
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
    /// Number of implemented GICv2 CPU interfaces, from GICD_TYPER.CPUNumber.
    pub fn cpu_interface_count(&self) -> u32 {
        ((unsafe { self.read(self.dist, 4) } >> 5) & 7) + 1
    }

    /// Historical explicit target-bit-index adapter. New topology-aware
    /// callers must use the hardware-registered target mask instead.
    pub fn route_masked_spi(&self, id: u32, cpu: u16) -> Result<(), PlatformError> {
        if cpu >= 8 {
            return Err(PlatformError::Unsupported);
        }
        self.route_masked_spi_target(id, 1u8 << cpu)
    }
    /// The routing owner serializes its health/DRAIN snapshot and ordinary
    /// IRQ delivery. Translate through the target actually reported by this
    /// logical CPU and commit only to an inactive, masked SPI.
    pub fn route_eligible_spi(
        &self,
        id: u32,
        slot: usize,
        targets: &CpuTargets,
        healthy: u64,
        draining: u64,
    ) -> Result<u8, PlatformError> {
        if slot >= 8 || healthy & !draining & (1 << slot) == 0 {
            return Err(PlatformError::Unsupported);
        }
        let target = targets.target(slot).ok_or(PlatformError::Unsupported)?;
        self.route_masked_spi_target(id, target)?;
        Ok(target)
    }
    pub fn route_masked_spi_target(&self, id: u32, mask: u8) -> Result<(), PlatformError> {
        if !(32..self.lines).contains(&id) || mask.count_ones() != 1 {
            return Err(PlatformError::Unsupported);
        }
        Self::routing_barrier();
        if self.enabled(id) || self.active(id) {
            return Err(PlatformError::Again);
        }
        unsafe {
            core::ptr::write_volatile((self.dist + 0x800 + id as usize) as *mut u8, mask);
        }
        Self::routing_barrier();
        if self.spi_target_mask(id)? != mask {
            return Err(PlatformError::Invalid);
        }
        Ok(())
    }
    pub fn spi_target_mask(&self, id: u32) -> Result<u8, PlatformError> {
        if !(32..self.lines).contains(&id) {
            return Err(PlatformError::Unsupported);
        }
        Ok(unsafe { core::ptr::read_volatile((self.dist + 0x800 + id as usize) as *const u8) })
    }
    pub fn unmask(&self, id: u32) -> Result<(), PlatformError> {
        if id >= self.lines {
            return Err(PlatformError::Invalid);
        }
        Self::routing_barrier();
        unsafe {
            self.write(self.dist, 0x100 + (id / 32) as usize * 4, 1 << (id % 32));
        }
        Self::routing_barrier();
        Ok(())
    }
    /// Read this CPU interface's banked target bit. Logical CPU indices must
    /// not be assumed to equal a GICv2 target-list bit.
    pub fn local_target_mask(&self) -> Result<u8, PlatformError> {
        self.discover_local_target()?
            .ok_or(PlatformError::Unsupported)
    }

    /// A zero target is meaningful only with one implemented CPU interface.
    pub fn discover_local_target(&self) -> Result<Option<u8>, PlatformError> {
        let mask = unsafe { core::ptr::read_volatile((self.dist + 0x800) as *const u8) };
        if mask.count_ones() == 1 {
            Ok(Some(mask))
        } else if mask == 0 && self.cpu_interface_count() == 1 {
            Ok(None)
        } else {
            Err(PlatformError::Unsupported)
        }
    }
    /// Publish an SGI to an explicit, previously registered CPU target list.
    /// The return proves the MMIO notification was issued, never that a remote
    /// CPU handled it; the receiver's keyed mailbox owns that completion.
    pub fn send_sgi(&self, id: u8, targets: u8) -> Result<(), PlatformError> {
        if id >= 16 || targets == 0 {
            return Err(PlatformError::Invalid);
        }
        Self::routing_barrier();
        unsafe {
            self.write(self.dist, 0xf00, (u32::from(targets) << 16) | u32::from(id));
        }
        Self::routing_barrier();
        Ok(())
    }
    /// Software-pend an owned interrupt, e.g. the isolated kernel selftest's SPI.
    pub fn pend(&self, id: u32) -> Result<(), PlatformError> {
        if id < 32 || id >= self.lines {
            return Err(PlatformError::Invalid);
        }
        unsafe { self.write(self.dist, 0x200 + (id / 32) as usize * 4, 1 << (id % 32)) }
        Ok(())
    }
}
