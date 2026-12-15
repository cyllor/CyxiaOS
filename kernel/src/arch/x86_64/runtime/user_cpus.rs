//! Boot-scoped x86 execution pool populated from MADT and local CPU startup.
use core::{
    num::NonZeroU64,
    sync::atomic::{AtomicBool, Ordering},
};
use cyxia_kernel_core::v0302::topology::{CpuRef, CpuTopology, Qualification, Requirements};

const CAPACITY: usize = cyxia_arch_x86_64::interrupts::MAX_CPUS;
const USER_CONTEXT: u64 = 1;
const CODE: NonZeroU64 = NonZeroU64::MIN;
pub(crate) const USER_REQUIREMENTS: Requirements<'static> = Requirements {
    features: USER_CONTEXT,
    code_generation: CODE,
    affinity: None,
    partition: None,
};

struct Pool {
    topology: CpuTopology<CAPACITY>,
    by_slot: [Option<CpuRef>; CAPACITY],
}

static PUBLISHED: AtomicBool = AtomicBool::new(false);
static mut USER_CPUS: Option<Pool> = None;

pub(super) fn publish(apic_ids: &[u8]) {
    assert_eq!(super::cpu_slot(), 0);
    assert!(!PUBLISHED.load(Ordering::Relaxed));
    let mut pool = Pool {
        topology: CpuTopology::new(0, NonZeroU64::MIN),
        by_slot: [None; CAPACITY],
    };
    let online = super::online_cpus();
    for (slot, &id) in apic_ids.iter().enumerate() {
        // The local online publication follows trap-stack, guarded root,
        // FX/SSE2 and SYSCALL setup and the local timer calibration. Peers
        // have verified their actual APIC ID and are executing the immutable
        // boot text. The IRQ deadline is wall-clock capability only.
        let initialized = online & (1 << slot) != 0;
        let cpu = pool
            .topology
            .discover(u64::from(id), if initialized { USER_CONTEXT } else { 0 })
            .expect("MADT CPU instance");
        pool.by_slot[slot] = Some(cpu);
        if initialized {
            pool.topology
                .qualify(Qualification {
                    cpu,
                    protection_verified: initialized,
                    clock_verified: super::TIMER_HZ[slot].load(Ordering::Acquire) != 0,
                    resources_reserved: initialized,
                    code_ack: CODE,
                })
                .expect("x86 user CPU qualification");
        }
    }
    // SAFETY: only the boot CPU writes once before the worker release. Every
    // reader acquires this publication and the pool is immutable thereafter.
    unsafe { core::ptr::addr_of_mut!(USER_CPUS).write(Some(pool)) };
    PUBLISHED.store(true, Ordering::Release);
}

fn pool() -> Option<&'static Pool> {
    if !PUBLISHED.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: the write before publication is complete and never repeated.
    unsafe { (&*core::ptr::addr_of!(USER_CPUS)).as_ref() }
}

pub(crate) fn user_topology() -> &'static CpuTopology<CAPACITY> {
    &pool().expect("user CPU pool published at boot").topology
}

pub(crate) fn user_cpu_ref(slot: usize) -> Option<CpuRef> {
    *pool()?.by_slot.get(slot)?
}

pub(crate) fn eligible_user_cpu(slot: usize) -> Option<CpuRef> {
    let pool = pool()?;
    let cpu = (*pool.by_slot.get(slot)?)?;
    (super::failure() == 0
        && super::online_cpus() & (1 << slot) != 0
        && pool.topology.permits(cpu, USER_REQUIREMENTS))
    .then_some(cpu)
}
