//! Execute the native loader's handoff checks with real LifecycleBinding and
//! AbiBinding types. Hardware and the signed scheduler have explicit seams.
use cyxia_kernel_core::control_plane::{
    Identity, cpu0_v0199 as profile,
    role_manifest_v0199::{
        ControlCpuMembership, LifecycleBinding, NativeRole, PrivateRegion, ROLE_COUNT, ROLES,
    },
};
use cyxia_kernel_core::security::syscall_binding::AbiBinding;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU64, AtomicUsize, Ordering};

const EPOCH: u64 = 29;
const ROOT: u64 = (0xa0 << 48) | 0x1000;
const TARGET: usize = 2;
static SLOT: AtomicUsize = AtomicUsize::new(0);
static MPIDR_OK: AtomicBool = AtomicBool::new(true);
static ROLE_STOPPED: AtomicBool = AtomicBool::new(true);
static ENTRY_QUIET: AtomicBool = AtomicBool::new(true);
static BUSY: AtomicUsize = AtomicUsize::new(0);
static DELEGATED: AtomicBool = AtomicBool::new(false);
static ENABLED: AtomicU64 = AtomicU64::new(0b1110);
static HEALTHY: AtomicU64 = AtomicU64::new(0b1111);
static LIVE: AtomicU64 = AtomicU64::new(EPOCH);

mod cpu {
    use super::*;
    pub fn registered_slot() -> Option<usize> {
        Some(SLOT.load(Ordering::Acquire))
    }
}

mod signed_resident {
    use super::*;
    pub fn role_entry_pending() -> bool {
        !ROLE_STOPPED.load(Ordering::Acquire)
    }
}

mod signed_business {
    use super::*;
    pub fn cpu0_entry_quiescent() -> bool {
        ENTRY_QUIET.load(Ordering::Acquire)
    }
    pub fn role_route_busy(source: usize, target: usize) -> bool {
        BUSY.load(Ordering::Acquire) & ((1 << source) | (1 << target)) != 0
    }
    pub struct Layout {
        pub healthy_mask: u64,
        pub business_mask: u64,
        pub generation: u64,
    }
    pub fn layout(epoch: u64) -> Layout {
        Layout {
            healthy_mask: HEALTHY.load(Ordering::Acquire),
            business_mask: ENABLED.load(Ordering::Acquire),
            generation: epoch,
        }
    }
    pub fn is_live_epoch(epoch: u64) -> bool {
        LIVE.load(Ordering::Acquire) == epoch && epoch != 0
    }
}

mod role_loader {
    use super::*;
    fn delegated(_index: usize) -> bool {
        DELEGATED.load(Ordering::Acquire)
    }
    pub static PIE_ASID: [AtomicU8; 1] = [AtomicU8::new(0xa0)];
    pub static PIE_SYSCALL_ABI: [AtomicU16; 1] = [AtomicU16::new(3)];
    fn lifecycle_placement(cpu: usize) -> Result<ControlCpuMembership, ()> {
        (cpu::registered_slot() == Some(cpu) && MPIDR_OK.load(Ordering::Acquire))
            .then_some(ControlCpuMembership::REQUIRED_ONLINE)
            .ok_or(())
    }
    pub fn install(member: NativeRole) -> bool {
        let binding = LifecycleBinding::new(member, 0xa0, 3).unwrap();
        handoff::publish(0, binding).is_some()
    }
    pub fn revoke() -> bool {
        handoff::revoke(0).is_some()
    }
    mod handoff {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../kernel/src/arch/aarch64/production/role_loader/handoff.rs"
        ));
        pub(super) fn overlap(member: NativeRole) {
            // Force a read/revoke interleaving while a worker owns the borrow.
            // In this test the parent module represents the trusted writer.
            let registration = &PUBLISHED[0];
            registration
                .with_live(|binding| {
                    std::thread::scope(|scope| {
                        scope.spawn(|| {
                            assert!(
                                registration
                                    .with_live(|peer| peer.authenticate_binding(
                                        member,
                                        crate::ROOT,
                                        crate::TARGET
                                    ))
                                    .flatten()
                                    .is_some()
                            );
                            assert!(!super::revoke());
                            assert!(!super::install(member));
                        });
                    });
                    assert!(
                        binding
                            .authenticate_binding(member, crate::ROOT, crate::TARGET)
                            .is_some()
                    );
                })
                .unwrap();
        }
    }
    pub fn overlap(member: NativeRole) {
        handoff::overlap(member);
    }
    pub(super) use handoff::{HANDOFF_METADATA_BYTES, authorize_handoff};
}

#[test]
fn only_a_stopped_owner_can_offer_a_valid_native_record_to_the_actual_live_target() {
    use role_loader::authorize_handoff;
    let member = NativeRole {
        role: ROLES[0],
        actor: Identity {
            id: u64::from(ROLES[0].id()),
            generation: 7,
        },
        ttbr0_root: 0x1000,
        private_rw: PrivateRegion {
            base: 0x2000,
            bytes: 4096,
        },
        caps: 0,
        control_ns_per_100ms: 2_000_000,
        cpu_mask: 0b0101,
        thread_count: 1,
        endpoint_id: 0,
    };
    let offer = || authorize_handoff(0, &member, ROOT, EPOCH, TARGET);
    assert!(offer().is_none());
    assert!(role_loader::install(member));
    assert!(!role_loader::install(member));
    assert!(
        role_loader::HANDOFF_METADATA_BYTES >= ROLE_COUNT * std::mem::size_of::<LifecycleBinding>()
    );
    role_loader::overlap(member);
    assert!(authorize_handoff(usize::MAX, &member, ROOT, EPOCH, TARGET).is_none());
    assert!(authorize_handoff(0, &member, ROOT, EPOCH + 1, TARGET).is_none());
    for fact in [&LIVE, &ENABLED, &HEALTHY] {
        let old = fact.swap(0, Ordering::AcqRel);
        assert!(offer().is_none());
        fact.store(old, Ordering::Release);
    }
    for target in [0, 1, 3, 4, 64, usize::MAX] {
        assert!(authorize_handoff(0, &member, ROOT, EPOCH, target).is_none());
    }
    for root in [ROOT ^ (1 << 48), ROOT ^ 4096, 0] {
        assert!(authorize_handoff(0, &member, root, EPOCH, TARGET).is_none());
    }
    let mut stale = member;
    stale.actor.generation -= 1;
    assert!(authorize_handoff(0, &stale, ROOT, EPOCH, TARGET).is_none());
    let mut forged = member;
    forged.cpu_mask |= 2;
    assert!(authorize_handoff(0, &forged, ROOT, EPOCH, 1).is_none());
    for busy in 0..16 {
        BUSY.store(busy, Ordering::Release);
        assert_eq!(offer().is_some(), busy & 0b0101 == 0);
    }
    BUSY.store(0, Ordering::Release);
    for fact in [&ROLE_STOPPED, &ENTRY_QUIET, &MPIDR_OK] {
        fact.store(false, Ordering::Release);
        assert!(offer().is_none());
        fact.store(true, Ordering::Release);
    }
    let proof = offer().unwrap();
    assert!(
        std::mem::size_of_val(&proof) <= std::mem::size_of::<NativeRole>() + 32,
        "each job still transports a copy of the immutable registration"
    );
    assert_eq!(proof.actor(), member.actor);
    assert_eq!(proof.root_asid(), ROOT);
    assert_eq!(proof.target(), TARGET);
    assert!(proof.authenticate(EPOCH).is_none());
    let old = std::thread::spawn(move || {
        SLOT.store(1, Ordering::Release);
        assert!(proof.authenticate(EPOCH).is_none());
        SLOT.store(TARGET, Ordering::Release);
        assert!(authorize_handoff(0, &member, ROOT, EPOCH, TARGET).is_none());
        let check = || proof.authenticate(EPOCH);
        assert_eq!(check().unwrap().native_version(), Some(3));
        assert!(
            proof
                .authenticate_assignment(EPOCH, 1, member.actor)
                .is_none()
        );
        assert!(
            proof
                .authenticate_assignment(EPOCH, 0, stale.actor)
                .is_none()
        );
        assert_eq!(
            proof.authenticate_assignment(EPOCH, 0, member.actor),
            check()
        );
        DELEGATED.store(true, Ordering::Release);
        assert!(check().is_none(), "stopped-root writer owns registration");
        DELEGATED.store(false, Ordering::Release);
        assert!(proof.authenticate(EPOCH + 1).is_none());
        MPIDR_OK.store(false, Ordering::Release);
        assert!(check().is_none());
        MPIDR_OK.store(true, Ordering::Release);
        for fact in [&LIVE, &ENABLED, &HEALTHY] {
            let old = fact.swap(0, Ordering::AcqRel);
            assert!(check().is_none());
            fact.store(old, Ordering::Release);
        }
        role_loader::PIE_ASID[0].store(0x50, Ordering::Release);
        assert!(check().is_none());
        role_loader::PIE_ASID[0].store(0xa0, Ordering::Release);
        role_loader::PIE_SYSCALL_ABI[0].store(0, Ordering::Release);
        assert!(check().is_none());
        role_loader::PIE_SYSCALL_ABI[0].store(3, Ordering::Release);
        assert!(check().is_some());
        proof
    })
    .join()
    .unwrap();
    {
        SLOT.store(0, Ordering::Release);
        assert!(role_loader::revoke());
        assert!(!role_loader::revoke());
        SLOT.store(TARGET, Ordering::Release);
        assert!(
            old.authenticate(EPOCH).is_none(),
            "revoke before clearing ABI"
        );
        SLOT.store(0, Ordering::Release);
        let mut next = member;
        next.actor.generation += 1;
        // Keep even the same ASID in this stricter test. A registration
        // change alone must retire the previously valid authorization.
        assert!(role_loader::install(next));
        assert!(offer().is_none());
        let fresh = authorize_handoff(0, &next, ROOT, EPOCH, TARGET).unwrap();
        SLOT.store(TARGET, Ordering::Release);
        assert!(old.authenticate(EPOCH).is_none());
        assert!(
            fresh
                .authenticate_assignment(EPOCH, 0, next.actor)
                .is_some()
        );
    }
}
