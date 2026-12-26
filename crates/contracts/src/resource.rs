use crate::*;

pub mod device_access;

/// Shared 100 ms accounting window in ResourceSchema.v1.
pub const CPU_ACCOUNTING_WINDOW_NS: u64 = 100_000_000;

/// Hard IRQ entry and GIC acknowledgement target in ResourceSchema.v1, §3.2.
pub const IRQ_HANDLER_US: u64 = 25;

/// Test the elapsed counter ticks with one additional tick for quantization.
/// Strict comparison avoids overflowing when `elapsed_ticks` is u64::MAX.
pub const fn irq_handler_ticks_in_budget(frequency_hz: u32, elapsed_ticks: u64) -> bool {
    elapsed_ticks < (frequency_hz as u64 * IRQ_HANDLER_US) / 1_000_000
}

/// D12 minimum time between unauthenticated ingress rate changes.
pub const D12_HOLD_NS: u64 = 1_000_000_000;

/// D14 minimum time between accepted restart recipes for one service.
pub const D14_COOLDOWN_NS: u64 = 1_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetLimit(pub PageCount);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanAllowance {
    pub plan: PlanId,
    pub limit: PageCount,
    pub expires: TimeNs,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PagePermissions {
    writable: bool,
    executable: bool,
}
impl PagePermissions {
    pub const fn new(writable: bool, executable: bool) -> Result<Self, ContractError> {
        if writable && executable {
            Err(ContractError::Invalid)
        } else {
            Ok(Self {
                writable,
                executable,
            })
        }
    }
    pub const fn writable(self) -> bool {
        self.writable
    }
    pub const fn executable(self) -> bool {
        self.executable
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionKind {
    Ram,
    Reserved,
    Device,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion {
    pub start: PhysAddr,
    pub len: u64,
    pub kind: RegionKind,
}
impl MemoryRegion {
    pub const EMPTY: Self = Self {
        start: PhysAddr(0),
        len: 0,
        kind: RegionKind::Reserved,
    };
    pub fn end(self) -> Result<u64, ContractError> {
        self.start
            .0
            .checked_add(self.len)
            .ok_or(ContractError::Invalid)
    }
    pub fn overlaps(self, other: Self) -> bool {
        match (self.end(), other.end()) {
            (Ok(a), Ok(b)) => self.start.0 < b && other.start.0 < a,
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::irq_handler_ticks_in_budget;

    #[test]
    fn irq_handler_tick_budget_includes_rounding_at_the_frozen_boundary() {
        assert!(irq_handler_ticks_in_budget(1_000_000, 24));
        assert!(!irq_handler_ticks_in_budget(1_000_000, 25));
        assert!(irq_handler_ticks_in_budget(62_500_000, 1_561));
        assert!(!irq_handler_ticks_in_budget(62_500_000, 1_562));
        assert!(!irq_handler_ticks_in_budget(0, 0));
        assert!(!irq_handler_ticks_in_budget(u32::MAX, u64::MAX));
    }
}
