use crate::*;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformError {
    Again,
    Invalid,
    Unsupported,
}
pub trait ClockSource {
    fn now_ns(&self) -> TimeNs;
}
pub trait ClockEvent {
    fn set_deadline(&mut self, deadline: TimeNs) -> Result<(), PlatformError>;
}
pub trait ConsoleOps {
    fn try_write(&mut self, data: &[u8]) -> Result<usize, PlatformError>;
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UartResource {
    pub base: PhysAddr,
    pub len: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtcResource {
    pub base: PhysAddr,
    pub len: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GicResource {
    pub distributor: PhysAddr,
    pub cpu: PhysAddr,
    pub distributor_len: u64,
    pub cpu_len: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioMmioResource {
    pub base: PhysAddr,
    pub len: u64,
    pub irq: u32,
}
impl VirtioMmioResource {
    pub const EMPTY: Self = Self {
        base: PhysAddr(0),
        len: 0,
        irq: 0,
    };
}
/// Maximum CPU descriptions in this bounded boot ABI, not a fixed AI core count.
pub const BOOT_CPUS: usize = 8;
/// Shared per-CPU storage capacity for this revision. It bounds slot-indexed
/// tables only; runtime eligibility remains online ∩ healthy ∩ admitted and
/// is independent of any CPU ID, role mask or boot-description count.
pub const CPU_CAPACITY: usize = BOOT_CPUS;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsciConduit {
    Hvc,
    Smc,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuResource {
    /// Full MPIDR affinity: Aff3[39:32], Aff2[23:16], Aff1[15:8], Aff0[7:0].
    pub affinity: u64,
    pub psci: bool,
}
impl CpuResource {
    pub const EMPTY: Self = Self {
        affinity: 0,
        psci: false,
    };
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootInfo {
    pub ram: [MemoryRegion; 8],
    pub ram_count: usize,
    pub reserved: [MemoryRegion; 32],
    pub reserved_count: usize,
    pub uart: Option<UartResource>,
    pub rtc: Option<RtcResource>,
    pub gic: Option<GicResource>,
    pub timer_irq: Option<u32>,
    pub virtio: [VirtioMmioResource; 32],
    pub virtio_count: usize,
    pub dtb_len: usize,
    pub cpus: [CpuResource; BOOT_CPUS],
    pub cpu_count: usize,
    pub psci: Option<PsciConduit>,
}
impl BootInfo {
    pub const EMPTY: Self = Self {
        ram: [MemoryRegion::EMPTY; 8],
        ram_count: 0,
        reserved: [MemoryRegion::EMPTY; 32],
        reserved_count: 0,
        uart: None,
        rtc: None,
        gic: None,
        timer_irq: None,
        virtio: [VirtioMmioResource::EMPTY; 32],
        virtio_count: 0,
        dtb_len: 0,
        cpus: [CpuResource::EMPTY; BOOT_CPUS],
        cpu_count: 0,
        psci: None,
    };
}
