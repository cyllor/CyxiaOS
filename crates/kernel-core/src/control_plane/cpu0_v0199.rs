//! Placement checks over dense CPU slots, plus compatibility for the
//! V0.19.9 / V0.20 control role manifest.
//!
//! The native signed scheduler supplies a protected generation and roster.
//! Slot zero is eligible on the same terms as its peers. The legacy role
//! masks remain a wire and IRQ constraint and confer no placement authority.
//! None of these checks acquires an execution permit or consumes budget.
use super::{
    Error, Plane,
    cores::{Phase, Snapshot},
};
use cyxia_contracts::CPU_CAPACITY;

// Keep the historical public names tied to the frozen role manifest.
pub use super::fixed::ALL_BUSINESS_COUNT;
pub use super::role_manifest_v0199::{
    BUSINESS_MASK, CONTROL_CPU, CONTROL_MASK, REQUIRED_ONLINE_MASK as ONLINE,
};

pub const BUSINESS_THREAD_ID_BASE: u64 = 0x100;
/// Reserved even in builds with the network worker disabled. Native child
/// thread IDs end before this boundary and never overlap service execution.
pub const NETWORK_WORKER_THREAD_ID: u64 = 0x200;
pub const CONTROL_BUDGET_NS: u64 = 70_000_000;
pub const CONTROL_WINDOW_NS: u64 = cyxia_contracts::CPU_ACCOUNTING_WINDOW_NS;

/// The four-vCPU reference machine has no elastic control-core reallocation.
/// On fault, protected active obligations remain owned until terminal proof;
/// no business CPU automatically becomes the controller.
pub const fn fixed_masks(online: u64, control: u64, business: u64) -> bool {
    online == ONLINE && control == CONTROL_MASK && business == BUSINESS_MASK
}
// The storage limit bounds representable dense slots. It never marks a
// slot online or admitted, even on a smaller or sparse deployment.
const _: () = assert!(CPU_CAPACITY > 0 && CPU_CAPACITY <= u64::BITS as usize);
pub(crate) const SLOT_MASK: u64 = u64::MAX >> (u64::BITS as usize - CPU_CAPACITY);

/// Intersect already-admitted slots with a live health observation. Reject
/// the whole observation on a malformed mask rather than truncating it.
pub(crate) const fn eligible_business_mask(
    admitted: u64,
    healthy: u64,
    draining: u64,
    quarantined: u64,
) -> u64 {
    if (admitted | healthy | draining | quarantined) & !SLOT_MASK != 0 {
        return 0;
    }
    admitted & healthy & !(draining | quarantined)
}

/// The protected caller has already intersected admission with online,
/// workload affinity, ISA and partition. No slot number grants permission.
pub const fn permits_business(
    cpu: u16,
    admitted: u64,
    healthy: u64,
    draining: u64,
    quarantined: u64,
) -> bool {
    (cpu as usize) < CPU_CAPACITY
        && eligible_business_mask(admitted, healthy, draining, quarantined) & (1u64 << cpu) != 0
}

/// Fixed-layout inputs come only from old registry and IRQ adapters.
/// Reject a damaged B field for *every* target, including a valid peer.
pub(crate) const fn valid_v0199_masks(
    business: u64,
    healthy: u64,
    draining: u64,
    suspect: u64,
) -> bool {
    business & !BUSINESS_MASK == 0 && (healthy | draining | suspect) & !ONLINE == 0
}

pub const fn permits_business_v0199(
    cpu: u16,
    business: u64,
    healthy: u64,
    draining: u64,
    suspect: u64,
) -> bool {
    valid_v0199_masks(business, healthy, draining, suspect)
        && permits_business(cpu, business, healthy, draining, suspect)
}

/// Verify only the fixed V0.19.9 ownership ledger used by the legacy manager.
pub fn validate_snapshot(snapshot: Snapshot) -> Result<(), Error> {
    if snapshot.phase != Phase::Stable
        || snapshot.transition != 0
        || snapshot.quarantined != 0
        || !fixed_masks(snapshot.online, snapshot.control, snapshot.business)
        || !snapshot.permits(CONTROL_CPU, Plane::Control)
        || snapshot.permits(CONTROL_CPU, Plane::Business)
    {
        return Err(Error::Denied);
    }
    for cpu in 1..=3 {
        if snapshot.permits(cpu, Plane::Control) || !snapshot.permits(cpu, Plane::Business) {
            return Err(Error::Denied);
        }
    }
    Ok(())
}

/// Rules apply to CPU0's *single physical control budget* (not one budget per
/// operations/security/controller/learner role). A model or supervisor cannot
/// change total reserved/actual guest execution time or the window.
pub struct ControlWindow {
    pub window_id: u64,
    pub cpu: usize,
    pub reserved_ns: u64,
    pub actual_ns: u64,
}
impl ControlWindow {
    pub fn validate(&self) -> Result<(), Error> {
        if self.window_id == 0
            || self.cpu != CONTROL_CPU
            || self.reserved_ns > CONTROL_BUDGET_NS
            || self.actual_ns > CONTROL_BUDGET_NS
            || self.actual_ns > CONTROL_WINDOW_NS
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::super::cores::{Limits, Ownership, ScaleProposal};
    use super::*;
    fn limits() -> Limits {
        Limits {
            resource_epoch: 1,
            min_control_cores: 1,
            min_control_capacity: 100,
            min_business_capacity: 300,
            committed_business_capacity: 300,
            protected_control: CONTROL_MASK,
            protected_business: BUSINESS_MASK,
            cooldown_ticks: 0,
        }
    }
    #[test]
    fn cpu0_is_the_only_control_and_three_others_are_business() {
        let s = Ownership::new_v0199_cpu0(ONLINE, [100; 4], [1, 2, 4, 8], limits())
            .unwrap()
            .snapshot();
        assert_eq!(s.control, CONTROL_MASK);
        assert_eq!(s.business, BUSINESS_MASK);
        validate_snapshot(s).unwrap();
        let mut bad = s;
        bad.control = 0b0010;
        assert_eq!(validate_snapshot(bad), Err(Error::Denied));
        bad = s;
        bad.business = 0b1100;
        assert_eq!(validate_snapshot(bad), Err(Error::Denied));
        bad = s;
        bad.online = 0b0111;
        assert_eq!(validate_snapshot(bad), Err(Error::Denied));
    }
    #[test]
    fn disabled_dynamic_handoff_and_cpu0_budget_does_not_reallocate() {
        let mut o = Ownership::new_v0199_cpu0(ONLINE, [100; 4], [1, 2, 4, 8], limits()).unwrap();
        assert_eq!(
            o.begin(
                ScaleProposal {
                    generation: 1,
                    resource_epoch: 1,
                    sequence: 1,
                    desired_control: 2,
                    deadline: 100,
                },
                1,
                limits()
            ),
            Err(Error::Denied)
        );
        assert_eq!(o.snapshot().control, CONTROL_MASK);
        assert!(
            ControlWindow {
                window_id: 1,
                cpu: 0,
                reserved_ns: 70_000_000,
                actual_ns: 70_000_000
            }
            .validate()
            .is_ok()
        );
        assert_eq!(
            ControlWindow {
                window_id: 1,
                cpu: 1,
                reserved_ns: 70_000_000,
                actual_ns: 10_000_000
            }
            .validate(),
            Err(Error::Denied)
        );
        assert_eq!(
            ControlWindow {
                window_id: 1,
                cpu: 0,
                reserved_ns: 70_000_001,
                actual_ns: 10_000_000
            }
            .validate(),
            Err(Error::Denied)
        );
    }
}
