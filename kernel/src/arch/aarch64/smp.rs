//! Opt-in native multicore execution gate, deliberately separate from the
//! existing CPU0 desktop/shell. Only this bounded workload is certified here.
//! The base control-role program is a deterministic fixture. The retired
//! ai-control-selftest / model-v13-selftest fixtures replay pre-cutover
//! CPU1-control history and build only under the explicit legacy-coreset
//! feature; design §2 fixes control EL0 to CPU0 (cpu0_v0199::CONTROL_MASK).
//! The independent net-selftest branch adds CPU0-owned DMA for EL1 Ethernet
//! bring-up and does not run the core-transition proof fixture. No remote
//! resources, RCU readers or production workers exist in this profile. The
//! resulting proof provider MUST NOT be used by production.
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use cyxia_arch_aarch64::{cpu, mmu, timer, user};
use cyxia_contracts::{BootInfo, GicResource, PhysAddr};
#[cfg(feature = "fusion-resident")]
use crate::machine::fusion::Gic;
#[cfg(not(feature = "fusion-resident"))]
use cyxia_driver_gicv2::Gic;
use cyxia_driver_gicv2::IrqAck;
#[cfg(any(cyxia_business_package, feature = "v0302-cdcf-device-irqs"))]
#[path = "smp/cpu_inventory.rs"]
pub(crate) mod cpu_inventory;
#[cfg(any(cyxia_business_package, feature = "v0302-cdcf-device-irqs"))]
pub(crate) static CPU_FACTS: cpu_inventory::BootInventory = cpu_inventory::BootInventory::new();
#[cfg(feature = "v0303-browser-start-selftest")]
#[path = "smp/browser_start.rs"]
mod browser_start;
#[cfg(all(
    feature = "v0303-browser-start-selftest",
    any(
        feature = "v020-production",
        feature = "prototype-runtime",
        feature = "v0303-realtime-selftest",
        feature = "v0199-control-bringup",
        feature = "legacy-coreset",
        feature = "net-selftest",
        feature = "ported",
        cyxia_startup_catalog
    )
))]
compile_error!("the isolated browser startup trial requires plain smp-selftest");
#[cfg(feature = "legacy-coreset")]
use cyxia_kernel_core::control_plane::cores::{Proof, ScaleProposal};
use cyxia_kernel_core::control_plane::{
    Error, Plane,
    cores::{Limits, Ownership},
    dispatch::{Gate, Token},
};
#[cfg(feature = "ai-control-selftest")]
#[path = "../../runtime/control/control_service.rs"]
mod controller;
#[path = "smp/irq_timing.rs"]
mod irq_timing;
#[cfg(any(
    all(feature = "v020-production", feature = "v0303-realtime"),
    feature = "v0303-realtime-selftest"
))]
#[path = "smp/realtime.rs"]
pub(crate) mod realtime;
// The native gate is also built independently of the isolated trial. The
// reference board has no qualified strict supply to install at startup.
#[cfg(any(
    all(feature = "v020-production", feature = "v0303-realtime"),
    feature = "v0303-realtime-strict-selftest"
))]
#[path = "production/strict_realtime.rs"]
pub(crate) mod strict_realtime;
#[cfg(all(feature = "v020-production", feature = "v0303-realtime"))]
#[path = "production/realtime_policy.rs"]
pub(crate) mod realtime_policy;
pub(super) use irq_timing::Arrival as IrqArrival;
#[cfg(cyxia_signed_resident)]
pub(super) const IRQ_TIMING_BYTES: usize = irq_timing::PROTECTED_BYTES;
#[cfg(feature = "model-v13-selftest")]
#[path = "../../runtime/control/prototype_model.rs"]
mod prototype_model;
// RETIREMENT MARKER (design §2: control EL0 runs only on CPU0). Both fixtures
// above are pre-cutover history, not live control topologies: controller::run
// drives Ownership with control=CPU1 and dynamic CPU1<->CPU2 migration, and
// prototype_model installs its EL0 image into CPU1's control root (space 3)
// and asserts cpu::slot()==1. Re-hosting them on CPU0 would falsify the
// retired mechanism they exercise, so they are gated behind the explicit
// legacy-coreset retirement umbrella instead of silently building a CPU1
// control gate. The default smp-selftest profile never compiles them.
#[cfg(all(feature = "ai-control-selftest", not(feature = "legacy-coreset")))]
compile_error!(
    "ai-control-selftest is retired pre-cutover CPU1-control history; enable legacy-coreset explicitly to replay it"
);
#[cfg(all(feature = "model-v13-selftest", not(feature = "legacy-coreset")))]
compile_error!(
    "model-v13-selftest is retired pre-cutover CPU1-control history; enable legacy-coreset explicitly to replay it"
);
#[cfg(feature = "prototype-runtime")]
#[path = "../../runtime/control/prototype_runtime.rs"]
pub(crate) mod prototype_runtime;
#[cfg(feature = "v0199-advice-e2e-selftest")]
#[path = "v0199_advice_e2e.rs"]
mod v0199_advice_e2e;
// V0.20 shares fixed-core PSCI and GIC setup. The explicit diagnostic
// build adds the EL0 fixture, test network identity and scratch media.
#[cfg(feature = "v020-production-diagnostic")]
#[path = "production.rs"]
pub(crate) mod production;
#[cfg(cyxia_startup_catalog)]
#[path = "production/authorized.rs"]
pub(crate) mod production;
#[cfg(all(
    feature = "v020-production",
    not(feature = "v020-production-diagnostic"),
    not(cyxia_startup_catalog)
))]
#[path = "production/resident.rs"]
pub(crate) mod production;
#[cfg(cyxia_signed_resident)]
#[path = "production/signed_exec_trap.rs"]
pub(crate) mod signed_exec_trap;
#[cfg(all(
    feature = "v020-production",
    any(
        feature = "v0199-cpu0-role-selftest",
        feature = "v0199-advice-e2e-selftest",
        feature = "v0199-control-bringup",
        feature = "v0199-epoch-disk-selftest",
        feature = "v0199-format-selftest",
        feature = "v0199-sec-n-selftest",
        feature = "ai-control-selftest",
        feature = "legacy-coreset",
        feature = "prototype-runtime",
        feature = "net-selftest",
        feature = "model-v13-selftest",
        feature = "storage-v13-selftest"
    )
))]
compile_error!("v020-production requires the plain smp-selftest profile");
#[cfg(feature = "v0199-cpu0-role-selftest")]
#[path = "v0199_role_selftest.rs"]
mod v0199_role_selftest;
// The advice-chain E2E fixture owns the CPU0 EL0 turn loop and the shared
// execute()/context() mechanism; it must not be combined with another profile
// that also hijacks CPU0 or rewrites the dispatch/execute path.
#[cfg(all(
    feature = "v0199-advice-e2e-selftest",
    any(
        feature = "v0199-cpu0-role-selftest",
        feature = "ai-control-selftest",
        feature = "legacy-coreset",
        feature = "prototype-runtime",
        feature = "net-selftest",
        feature = "model-v13-selftest",
        feature = "storage-v13-selftest"
    )
))]
compile_error!("v0199-advice-e2e-selftest requires the plain smp-selftest profile");
#[cfg(any(
    feature = "v0199-control-bringup",
    feature = "v0199-epoch-disk-selftest"
))]
#[path = "v0199_control_bringup.rs"]
mod v0199_control_bringup;
#[cfg(feature = "v0199-control-bringup")]
pub(super) use v0199_control_bringup::BudgetMeter;
#[cfg(feature = "v0199-d01-scheduler-selftest")]
#[path = "v0199_d01_fixture.rs"]
mod v0199_d01_fixture;
#[cfg(feature = "v0199-epoch-disk-selftest")]
#[path = "v0199_d02_fixture.rs"]
mod v0199_d02_fixture;
#[cfg(feature = "v0199-epoch-disk-selftest")]
#[path = "v0199_d05_fixture.rs"]
mod v0199_d05_fixture;
#[cfg(feature = "v0199-epoch-disk-selftest")]
#[path = "v0199_d07_fixture.rs"]
mod v0199_d07_fixture;
#[cfg(feature = "v0199-d11-rng-selftest")]
#[path = "v0199_d11_fixture.rs"]
mod v0199_d11_fixture;
#[cfg(feature = "v0199-epoch-disk-selftest")]
#[path = "v0199_d15_fixture.rs"]
mod v0199_d15_fixture;
#[cfg(feature = "v0199-epoch-disk-selftest")]
#[path = "v0199_effect_fixture.rs"]
mod v0199_effect_fixture;
#[cfg(feature = "v0199-epoch-disk-selftest")]
#[path = "v0199_epoch_disk.rs"]
mod v0199_epoch_disk;
#[cfg(feature = "v0199-format-selftest")]
#[cfg_attr(
    not(feature = "v020-history-readonly-selftest"),
    path = "v0199_format_fixture.rs"
)]
#[cfg_attr(
    feature = "v020-history-readonly-selftest",
    path = "v020_history_readonly_fixture.rs"
)]
mod v0199_format_fixture;
// Dedicated scratch VirtIO-blk plumbing, shared by the format fixture and the
// v020 opt-in media-staging lane (production/media_staging.rs).
#[cfg(any(
    feature = "v0199-format-selftest",
    feature = "v020-production-media-staging",
    cyxia_startup_catalog
))]
#[path = "scratch_blk.rs"]
mod scratch_blk;
// SEC-N local-echo guest loader + SVC 0x43 broker, shared by the SEC-N fixture
// and the V0.20 diagnostic boot (production/net.rs).
#[cfg(any(
    feature = "v0199-sec-n-selftest",
    feature = "v020-production-diagnostic",
    cyxia_resident_net
))]
#[path = "sec_n_broker.rs"]
mod sec_n_broker;
#[cfg(feature = "v0199-sec-n-selftest")]
#[path = "v0199_sec_n_fixture.rs"]
mod v0199_sec_n_fixture;
// The SEC-N deployment fixture owns the CPU0 EL0 turn loop (its own private guest
// TTBR0); it must not be combined with another profile that also hijacks CPU0 or
// rewrites the dispatch/execute path.
#[cfg(all(
    feature = "v0199-sec-n-selftest",
    any(
        feature = "v0199-cpu0-role-selftest",
        feature = "v0199-advice-e2e-selftest",
        feature = "v0199-control-bringup",
        feature = "v0199-epoch-disk-selftest",
        feature = "v0199-format-selftest",
        feature = "ai-control-selftest",
        feature = "legacy-coreset",
        feature = "prototype-runtime",
        feature = "net-selftest",
        feature = "model-v13-selftest",
        feature = "storage-v13-selftest"
    )
))]
compile_error!("v0199-sec-n-selftest requires the plain smp-selftest profile");
#[cfg(feature = "v0199-epoch-disk-selftest")]
#[path = "v0199_ram_inventory.rs"]
mod v0199_ram_inventory;
#[cfg(all(
    feature = "v0199-control-bringup",
    feature = "v0199-epoch-disk-selftest"
))]
compile_error!("epoch scratch disk and role bringup require separate evidence profiles");
#[cfg(all(
    feature = "v0199-format-selftest",
    any(
        feature = "v0199-control-bringup",
        feature = "v0199-epoch-disk-selftest"
    )
))]
compile_error!(
    "format scratch disk requires a separate evidence profile from role bringup and epoch scratch"
);
#[cfg(feature = "register-v15-selftest")]
#[path = "../../diagnostics/register_evidence.rs"]
mod register_evidence;
const C: usize = cyxia_contracts::BOOT_CPUS;
const PRIVATE_SPACES: usize = C * 2
    + if cfg!(feature = "v0199-cpu0-role-selftest") {
        8
    } else {
        0
    }
    + if cfg!(feature = "v0199-advice-e2e-selftest") {
        8
    } else {
        0
    }
    + if cfg!(feature = "v020-production-diagnostic") {
        8
    } else {
        0
    }
    + if cfg!(feature = "v0199-d01-scheduler-selftest") {
        2
    } else {
        0
    };
const EXEC_STACK_BYTES: usize = crate::machine::SMP_EXEC_STACK_BYTES;
const STACK_BYTES: usize = 4096 + EXEC_STACK_BYTES;
const CODE: u64 = 0x10000;
const DATA: u64 = 0x20000;
const STACK: u64 = 0x30000;
#[used]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".cyxia.boot")]
static CYXIA_SMP_PROFILE: [u64; 6] = [1, 4, 8, 1, 0, 0];
const REQUIRED: usize = 4; // Test configuration only; never an AI core-count rule.
#[cfg(feature = "v020-production")]
const VARIABLE_RESIDENT_CPUS: bool = cfg!(feature = "v0303-asid-retire-selftest")
    || cfg!(all(
        feature = "v0302-candidate",
        not(any(
            cyxia_startup_catalog,
            cyxia_signed_resident,
            feature = "v020-production-diagnostic",
            feature = "v020-production-resident-net",
            feature = "v020-el1-kaslr",
            feature = "v020-panic-stop-selftest",
        ))
    ));
#[cfg(feature = "v0302-resident-stop-selftest")]
const _: () = assert!(
    VARIABLE_RESIDENT_CPUS,
    "V0.30.2 stop fixture requires unsigned resident boot"
);

core::arch::global_asm!(
    include_str!("../../../../crates/arch-aarch64/src/secondary.S"),
    max_cpus = const C,
    exec_stack_pages = const EXEC_STACK_BYTES / 4096,
    software_pan = const crate::machine::SOFTWARE_PAN,
    secondary_copy_windows = const crate::machine::SECONDARY_COPY_WINDOWS,
    el1_kaslr = const cfg!(feature = "v020-el1-kaslr") as u8,
);
core::arch::global_asm!(
    include_str!("smp_user.S"),
    d02_enabled = const cfg!(feature = "v0199-epoch-disk-selftest") as u8,
    d01_enabled = const cfg!(feature = "v0199-d01-scheduler-selftest") as u8,
    rt_enabled = const cfg!(feature = "v0303-realtime-selftest") as u8,
);
#[cfg(feature = "v0199-advice-e2e-selftest")]
core::arch::global_asm!(include_str!("v0199_advice_user.S"));
#[repr(C, align(4096))]
struct Page([u64; 512]);
impl Page {
    const ZERO: Self = Self([0; 512]);
}
#[repr(C, align(4096))]
struct Stacks([u8; C * STACK_BYTES]);
#[cfg_attr(feature = "v020-el1-kaslr", unsafe(link_section = ".stack.secondary"))]
#[cfg_attr(feature = "v020-el1-kaslr", used)]
static mut STACKS: Stacks = Stacks([0; C * STACK_BYTES]);
#[unsafe(no_mangle)]
static mut SMP_STACK_TOPS: [u64; C] = [0; C];
// CPU0 writes these before releasing BOOT_READY. Thereafter only CPU i writes
// the two data/stack pages belonging to its slot; tables are never modified.
static mut ROOTS: [Page; PRIVATE_SPACES] = [const { Page::ZERO }; PRIVATE_SPACES];
static mut MIDDLES: [Page; PRIVATE_SPACES] = [const { Page::ZERO }; PRIVATE_SPACES];
static mut LEAVES: [Page; PRIVATE_SPACES] = [const { Page::ZERO }; PRIVATE_SPACES];
static mut DATA_PAGES: [Page; PRIVATE_SPACES] = [const { Page::ZERO }; PRIVATE_SPACES];
static mut USER_STACKS: [Page; PRIVATE_SPACES] = [const { Page::ZERO }; PRIVATE_SPACES];
static mut GICS: [Option<Gic>; C] = [const { None }; C];
static mut RESOURCE: Option<GicResource> = None;
static AFFINITIES: [AtomicU64; C] = [const { AtomicU64::new(u64::MAX) }; C];
static BOOT_READY: AtomicBool = AtomicBool::new(false);
static ONLINE: AtomicU64 = AtomicU64::new(1);
static QUIT: AtomicBool = AtomicBool::new(false);
static STOPPED: AtomicU64 = AtomicU64::new(0);
static TIMER_IRQ: AtomicU64 = AtomicU64::new(0);
static GATES: [Gate; C] = [const { Gate::new() }; C];
static PROGRESS: [AtomicU64; C * 2] = [const { AtomicU64::new(0) }; C * 2];
#[unsafe(export_name = "CYXIA_TIMER_IRQS")]
static IRQS: [AtomicU64; C] = [const { AtomicU64::new(0) }; C];
static FAULT_PROBES: [AtomicU64; C] = [const { AtomicU64::new(0) }; C];
static FAILURES: [AtomicU64; C] = [const { AtomicU64::new(0) }; C];
static LAST_ESR: [AtomicU64; C] = [const { AtomicU64::new(0) }; C];
#[repr(C, align(4096))]
pub struct Evidence {
    pub words: [AtomicU64; 512],
}
#[used]
#[unsafe(no_mangle)]
pub static SMP_EVIDENCE: Evidence = Evidence {
    words: [const { AtomicU64::new(0) }; 512],
};
static LAST_FAR: [AtomicU64; C] = [const { AtomicU64::new(0) }; C];
unsafe extern "C" {
    static cyxia_secondary_start: u8;
    #[cfg(feature = "v020-production")]
    static mut low_l1: u8;
    static smp_user_start: u8;
    static smp_user_end: u8;
    static ram_l3: u8;
    #[cfg(feature = "v0199-advice-e2e-selftest")]
    static v0199_advice_user_start: u8;
    #[cfg(feature = "v0199-advice-e2e-selftest")]
    static v0199_advice_user_end: u8;
}
#[cfg(not(cyxia_signed_resident))]
fn index(slot: usize, plane: Plane) -> usize {
    slot * 2 + usize::from(plane == Plane::Control)
}
fn phys(address: u64) -> u64 {
    crate::machine::kernel_address::ram_pa(address, 1).expect("pinned kernel RAM address")
}
#[cfg(feature = "v020-production-diagnostic")]
fn builtin_asid(root: u64) -> u8 {
    let first = phys(core::ptr::addr_of!(ROOTS) as u64);
    let stride = core::mem::size_of::<Page>() as u64;
    let offset = root.checked_sub(first).expect("builtin root below fixture");
    assert!(offset % stride == 0);
    let index = offset / stride;
    assert!(index < (C * 2) as u64);
    0x90 + u8::try_from(index).expect("builtin root index")
}
fn cookie(i: usize) -> u64 {
    0x43595800 + i as u64
}
fn deadline() -> u64 {
    timer::ticks()
        .checked_add(timer::frequency() * 5)
        .expect("deadline")
}
pub(crate) fn gic() -> &'static Gic {
    gic_for_slot(cpu::slot())
}
fn gic_for_slot(slot: usize) -> &'static Gic {
    // Each slot is initialized on its own CPU before it enables interrupts.
    unsafe {
        (&*core::ptr::addr_of!(GICS).cast::<Option<Gic>>().add(slot))
            .as_ref()
            .unwrap()
    }
}
fn report_payload<'a>(data: &'a mut [u8], label: &str, a: u64, b: u64, c: u64) -> &'a [u8] {
    // All resident reports use this fixed decimal format. Direct writes
    // keep the EL1 telemetry call graph independent of formatter vtables.
    let mut used = label.len();
    data[..used].copy_from_slice(label.as_bytes());
    for (prefix, mut value) in [(b" a=", a), (b" b=", b), (b" c=", c)] {
        let mut decimal = [0; 20];
        let mut start = decimal.len();
        loop {
            start -= 1;
            decimal[start] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        let after_prefix = used + prefix.len();
        data[used..after_prefix].copy_from_slice(prefix);
        used = after_prefix + decimal.len() - start;
        data[after_prefix..used].copy_from_slice(&decimal[start..]);
    }
    data[used] = b'\n';
    &data[..=used]
}
pub(crate) fn report(label: &str, a: u64, b: u64, c: u64) {
    // CPU0 alone owns the framed UART writer; secondary CPUs publish atomics.
    let mut data = [0; 192];
    super::log(report_payload(&mut data, label, a, b, c));
}
pub(super) fn check_failures() {
    for i in 1..REQUIRED {
        let error = FAILURES[i].load(Ordering::Acquire);
        if error != 0 {
            report(
                "SMP_ERROR",
                i as u64,
                error,
                LAST_ESR[i].load(Ordering::Acquire),
            );
            report(
                "SMP_ERROR_FAR",
                i as u64,
                LAST_FAR[i].load(Ordering::Acquire),
                0,
            );
            panic!("secondary failure");
        }
    }
}
fn wait(mut condition: impl FnMut() -> bool) {
    let end = deadline();
    while !condition() {
        check_failures();
        if timer::ticks() >= end {
            panic!("SMP deadline");
        }
        core::hint::spin_loop();
    }
}
pub fn fatal(code: u64) -> ! {
    stop_failed(code)
}
#[cfg(feature = "v020-production")]
fn stop_failed(code: u64) -> ! {
    crate::machine::panic_stop::stop(code)
}

#[cfg(not(feature = "v020-production"))]
fn stop_failed(code: u64) -> ! {
    if let Some(failure) = cpu::registered_slot().and_then(|slot| FAILURES.get(slot)) {
        failure.store(code, Ordering::Release);
    }
    super::halt()
}
/// Handle only this profile's private timer and EL0 traps. No production global
/// IRQ singleton or CPU0 user scheduler is touched by a secondary CPU.
pub fn exception(frame: &mut super::ExceptionFrame, kind: u64, irq: Option<IrqArrival>) {
    let slot = cpu::slot();
    #[cfg(feature = "v0303-realtime-selftest")]
    realtime::trap(slot, kind);
    #[cfg(feature = "v0303-asid-retire-selftest")]
    production::frames::retirement_observe(frame, kind);
    #[cfg(feature = "v0303-window-selftest")]
    crate::machine::window_selftest::observe_dispatch(frame, kind);
    #[cfg(any(cyxia_business_package, cyxia_resident_net))]
    {
        #[cfg(not(cyxia_business_task_services))]
        let tracked = false;
        #[cfg(cyxia_business_task_services)]
        let tracked = production::signed_business::tracked_entry_active(slot);
        // V0.30.3 C3: CPU0 has an explicit GENERAL business record. A kind
        // 8/9 capture from that active record is an ordinary business capture
        // (record 3's ACTIVE/STOPPED_ROOTS), not a role capture.
        #[cfg(cyxia_business_package)]
        let cpu0_general = slot == 0
            && production::signed_business::cpu0_business_entry_active();
        #[cfg(not(cyxia_business_package))]
        let cpu0_general = false;
        if (slot != 0 || tracked || cpu0_general) && matches!(kind, 8 | 9) {
            verify_business_trap(slot, frame, kind);
        }
    }
    LAST_ESR[slot].store(frame.esr, Ordering::Relaxed);
    LAST_FAR[slot].store(frame.far, Ordering::Relaxed);
    let _timing;
    if let Some(irq) = irq {
        let gic = gic_for_slot(slot);
        #[cfg(feature = "prototype-runtime")]
        let (ack, before_iar, acknowledged) = {
            // Prototype SPI drain observes this marker even before IAR.
            prototype_runtime::irq_enter(slot);
            let before_iar = timer::ticks();
            let ack = gic.acknowledge();
            (ack, before_iar, irq_timing::after_iar())
        };
        #[cfg(not(feature = "prototype-runtime"))]
        let (ack, before_iar, acknowledged) = (
            IrqAck::from_token(irq.token),
            irq.before_iar,
            irq.acknowledged,
        );
        let timer_irq = TIMER_IRQ.load(Ordering::Relaxed) as u32;
        _timing = irq_timing::Timing::acknowledged(
            slot,
            [irq.entry, before_iar, acknowledged],
            kind,
            ack,
            timer_irq,
        );
        match ack {
            #[cfg(cyxia_business_package)]
            IrqAck::Active { id, token } if id == production::signed_business::SETTLEMENT_WAKE_IRQ => {
                if !production::signed_business::valid_settlement_wake(slot, token) {
                    fatal(10 + kind);
                }
                // Bounded receive side: mirror the producer sequence only.
                // No gate, no apply, no receipt, no budget. Only the
                // foreground may claim a mailbox with Recovery credit.
                // Repeated or coalesced notifications stay idempotent.
                production::signed_business::observe_settlement_wake();
                gic.end(ack);
            }
            #[cfg(cyxia_business_realtime)]
            IrqAck::Active { id, token } if id == production::signed_business::REALTIME_WAKE_IRQ => {
                if !production::signed_business::valid_realtime_wake(slot, token) {
                    fatal(10 + kind);
                }
                // Complete the full IAR token. A late lower-EL notification
                // still follows the ordinary preemption and capture path.
                gic.end(ack);
            }
            #[cfg(all(cyxia_business_task_services, feature = "v0303-native-owner-trial"))]
            IrqAck::Active { id, .. } if id == production::signed_business::VM_STOP_IRQ => {
                // A running lane gets no receipt until user.S saves the full
                // Context and the tracked-entry wrapper checks its return.
                production::signed_business::handle_vm_stop_irq(slot);
                gic.end(ack);
            }
            #[cfg(cyxia_business_task_services)]
            IrqAck::Active { id, .. } if id == production::signed_business::VM_TLB_IRQ => {
                // The target executes its own maintenance before publishing
                // its keyed ACK. No VM/ledger lock or foreground activation
                // is taken in this bounded IRQ path.
                production::signed_business::handle_vm_tlb_irq(slot);
                gic.end(ack);
            }
            #[cfg(feature = "v0302-cdcf-device-irqs")]
            IrqAck::Active { .. } if crate::virtio_platform::irq::handle(gic, slot, ack) => {
                // A tagged EL0 stop must finish user::capture even when an
                // SPI, rather than the slice timer, interrupted the worker.
                if kind != 9 || !cfg!(all(
                    feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog
                )) {
                    return;
                }
            }
            IrqAck::Active { id, .. } if id == timer_irq => {
                let period = None;
                #[cfg(cyxia_business_package)]
                let period = if slot != 0 && kind == 5 {
                    production::signed_business::idle_timer_period(slot).or(period)
                } else {
                    period
                };
                #[cfg(cyxia_resident_net)]
                let period = if kind == 5 {
                    production::network_worker::idle_timer_period(slot).or(period)
                } else {
                    period
                };
                #[cfg(feature = "v020-production-authenticated-net")]
                let active_poll = if slot == 0 && kind == 5 {
                    sec_n_broker::active_poll_period()
                } else {
                    None
                };
                #[cfg(feature = "v020-production-authenticated-net")]
                let period = active_poll.or(period);
                #[cfg(any(
                    feature = "v020-production-signed-resident",
                    all(
                        feature = "v020-production",
                        not(feature = "v020-production-diagnostic")
                    )
                ))]
                let period = (slot == 0 && kind == 5)
                    .then(production::timer_period_ticks)
                    .or(period);
                // The final owner arms once. If no periodic owner is active,
                // consume the one-shot (including ordinary EL0 slices).
                // Both actions clear the old timer level before EOIR.
                unsafe {
                    if let Some(period) = period {
                        timer::arm_after(period);
                    } else {
                        cpu::disable_timer();
                    }
                }
                // The interrupted CPU is the only writer of its timer count.
                let count = &IRQS[slot];
                count.store(count.load(Ordering::Relaxed) + 1, Ordering::Release);
                gic.end(ack);
                #[cfg(feature = "prototype-runtime")]
                prototype_runtime::irq_exit(slot);
                #[cfg(feature = "v020-production-authenticated-net")]
                if active_poll.is_some() {
                    return;
                }
            }
            #[cfg(any(
                feature = "v020-production-signed-resident",
                all(
                    feature = "v020-production",
                    not(feature = "v020-production-diagnostic")
                )
            ))]
            IrqAck::Spurious if kind == 5 => {}
            #[cfg(feature = "v020-production-authenticated-net")]
            IrqAck::Spurious
                if slot == 0 && kind == 5 && sec_n_broker::rearm_active_poll_timer() =>
            {
                return;
            }
            _ => fatal(10 + kind),
        }
        #[cfg(any(
            feature = "v020-production-signed-resident",
            all(
                feature = "v020-production",
                not(feature = "v020-production-diagnostic")
            )
        ))]
        if kind == 5 {
            return;
        }
    }
    if (kind == 8 || kind == 9)
        && let Some(pc) = unsafe {
            user::capture(
                &frame.regs,
                frame.elr,
                frame.spsr,
                frame.esr,
                frame.far,
                kind,
            )
        }
    {
        frame.elr = pc;
        frame.spsr = 0x3c5;
        return;
    }
    stop_failed(40 + kind)
}

#[cfg(any(cyxia_business_package, cyxia_resident_net))]
fn verify_business_trap(slot: usize, _frame: &super::ExceptionFrame, _kind: u64) {
    // The authorized dispatcher has already checked CPU0. A remote role
    // consumes only the translation check here, never the IRQ or EL0 return.
    #[cfg(all(feature = "v040-role-handoff", cyxia_business_package, cyxia_startup_catalog))]
    if slot != 0 && production::verify_remote_role_capture(slot, _frame, _kind) {
        return;
    }
    #[cfg(cyxia_business_task_services)]
    if production::signed_business::verify_tracked_capture(slot, _kind, _frame.spsr) {
        return;
    }
    #[cfg(cyxia_resident_net)]
    if production::net_resident::verify_resident_trap(slot, _frame, _kind) {
        return;
    }
    #[cfg(cyxia_business_package)]
    production::signed_business::verify_captured_root(slot);
    #[cfg(not(cyxia_business_package))]
    fatal(0x534e_0001);
}

unsafe fn init_memory() {
    unsafe {
        let code = core::ptr::addr_of!(smp_user_start) as u64;
        let end = core::ptr::addr_of!(smp_user_end) as u64;
        assert!(code.is_multiple_of(4096) && end - code <= 4096);
        for i in 0..PRIVATE_SPACES {
            let root = core::ptr::addr_of_mut!(ROOTS).cast::<Page>().add(i);
            let mid = core::ptr::addr_of_mut!(MIDDLES).cast::<Page>().add(i);
            let leaf = core::ptr::addr_of_mut!(LEAVES).cast::<Page>().add(i);
            let data = core::ptr::addr_of_mut!(DATA_PAGES).cast::<Page>().add(i);
            let stack = core::ptr::addr_of_mut!(USER_STACKS).cast::<Page>().add(i);
            (*root).0[0] = phys(mid as u64) | 3;
            (*mid).0[0] = phys(leaf as u64) | 3;
            (*leaf).0[(CODE / 4096) as usize] =
                mmu::encode_user_leaf(PhysAddr(phys(code)), false, true).unwrap();
            (*leaf).0[(DATA / 4096) as usize] =
                mmu::encode_user_leaf(PhysAddr(phys(data as u64)), true, false).unwrap();
            (*leaf).0[(STACK / 4096) as usize] =
                mmu::encode_user_leaf(PhysAddr(phys(stack as u64)), true, false).unwrap();
            (*data).0[0] = cookie(i);
        }
        init_secondary_stacks();
    }
}

fn secondary_stack_base() -> u64 {
    #[cfg(not(feature = "v020-el1-kaslr"))]
    return core::ptr::addr_of_mut!(STACKS) as u64;
    #[cfg(feature = "v020-el1-kaslr")]
    {
        // The stack arena is outside the moving image. Its physical
        // literal retains the direct address after text relocates.
        let pa: u64;
        unsafe {
            core::arch::asm!("ldr {}, =__secondary_stacks_phys", out(reg) pa, options(nostack));
        }
        super::HIGH + pa
    }
}

/// Install guard pages and stack tops before permitting any PSCI CPU_ON.
unsafe fn init_secondary_stacks() {
    unsafe {
        let base = secondary_stack_base();
        let boot_leaves = (core::ptr::addr_of!(ram_l3) as u64 + super::HIGH) as *mut u64;
        for slot in 0..C {
            let guard = base + slot as u64 * STACK_BYTES as u64;
            let page = (phys(guard) - cyxia_platform_virt::RAM_BASE) / 4096;
            boot_leaves.add(page as usize).write_volatile(0);
            (*core::ptr::addr_of_mut!(SMP_STACK_TOPS))[slot] = guard + STACK_BYTES as u64;
        }
        core::arch::asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack)
        );
    }
}

#[cfg(any(cyxia_business_package, feature = "v0302-cdcf-device-irqs"))]
fn register_execution_cpu(slot: usize) {
    let affinity = cpu::affinity();
    let (pfr0, mmfr0) = cpu::execution_features();
    assert!(
        cpu::registered_slot() == Some(slot)
            && AFFINITIES[slot].load(Ordering::Acquire) == affinity
            && CPU_FACTS.register(slot, affinity, timer::frequency(), pfr0, mmfr0),
        "unverified boot CPU or shared clock"
    );
}

#[cfg(feature = "v020-production")]
fn bring_up_production(info: &BootInfo) {
    assert_eq!(cpu::slot(), 0);
    let supported = if VARIABLE_RESIDENT_CPUS {
        1..=crate::machine::panic_stop::CPU_CAPACITY
    } else {
        REQUIRED..=REQUIRED
    };
    if !supported.contains(&info.cpu_count) {
        report(
            "SMP_REJECT_CPU_COUNT",
            info.cpu_count as u64,
            *supported.start() as u64,
            if VARIABLE_RESIDENT_CPUS {
                *supported.end() as u64
            } else {
                0
            },
        );
        panic!("unsupported CPU count for resident profile");
    }
    let bootstrap = cpu::affinity();
    let (affinities, count, conduit) = if VARIABLE_RESIDENT_CPUS {
        let found = cyxia_platform_virt::discover_cpus(info, bootstrap).expect("CPU topology");
        let (affinities, count) = found.into_parts();
        let conduit = if count == 1 {
            None
        } else {
            assert!(
                info.cpus[..info.cpu_count]
                    .iter()
                    .all(|cpu| cpu.affinity == bootstrap || cpu.psci),
                "secondary CPU lacks PSCI start method"
            );
            Some(info.psci.expect("secondary PSCI conduit"))
        };
        (affinities, count, conduit)
    } else {
        let topo = cyxia_platform_virt::cpu_topology(info, bootstrap).expect("PSCI topology");
        (topo.affinity, topo.count, Some(topo.conduit))
    };
    let mut resource = info.gic.unwrap();
    resource.distributor.0 += super::HIGH;
    resource.cpu.0 += super::HIGH;
    let irq = info.timer_irq.unwrap();
    assert!((16..32).contains(&irq));
    TIMER_IRQ.store(irq as u64, Ordering::Relaxed);
    // SAFETY: The DTB-validated resources use the high Device alias. CPU0
    // exclusively controls the GIC before starting secondaries.
    let controller = unsafe { Gic::new(resource) }.unwrap();
    let interfaces = controller.cpu_interface_count() as usize;
    if count > interfaces {
        report("SMP_REJECT_GIC_CAPACITY", count as u64, interfaces as u64, 0);
        panic!("DTB CPUs exceed GIC CPU interfaces");
    }
    // SAFETY: CPU0 owns these pre-SMP writes. BOOT_READY releases all state
    // to workers.
    unsafe {
        *core::ptr::addr_of_mut!(RESOURCE) = Some(resource);
        *core::ptr::addr_of_mut!(GICS).cast::<Option<Gic>>() = Some(controller);
        #[cfg(not(feature = "prototype-runtime"))]
        #[cfg(not(feature = "fusion-resident"))]
        irq_timing::register_iar(gic());
        #[cfg(feature = "v020-production-diagnostic")]
        init_memory();
        #[cfg(not(feature = "v020-production-diagnostic"))]
        init_secondary_stacks();
    }
    for (slot, &affinity) in affinities[..count].iter().enumerate() {
        AFFINITIES[slot].store(affinity, Ordering::Release);
    }
    crate::machine::panic_stop::register_cpu(gic(), 0, count == 1);
    #[cfg(any(cyxia_business_package, feature = "v0302-cdcf-device-irqs"))]
    register_execution_cpu(0);
    #[cfg(cyxia_business_package)]
    production::signed_business::register_realtime_wake(gic(), 0);
    #[cfg(cyxia_business_task_services)]
    production::signed_business::register_vm_tlb_cpu(gic(), 0);
    BOOT_READY.store(true, Ordering::Release);
    unsafe {
        core::arch::asm!("dsb sy", options(nostack));
    }
    if let Some(conduit) = conduit {
        let entry = core::ptr::addr_of!(cyxia_secondary_start) as u64;
        assert!((cyxia_platform_virt::ENTRY..cyxia_platform_virt::ENTRY + 4096).contains(&entry));
        for (slot, &affinity) in affinities[..count].iter().enumerate().skip(1) {
            assert!(
                !cpu::exception_admission_closed(),
                "terminal stop during CPU start"
            );
            // SAFETY: affinity and conduit came from DTB topology. The assembly
            // entry verifies the slot and enters with its prepared stack.
            let result = unsafe { cpu::start(conduit, affinity, entry, slot as u64) };
            report("SMP_CPU_ON", slot as u64, affinity, result as u64);
            assert_eq!(result, 0, "CPU_ON must report success");
        }
    }
    let online = (1 << count) - 1;
    wait(|| ONLINE.load(Ordering::Acquire) == online);
    #[cfg(any(cyxia_business_package, feature = "v0302-cdcf-device-irqs"))]
    assert!(CPU_FACTS.seal(info, online), "incomplete boot CPU facts");
    // SAFETY: each secondary publishes ONLINE from the high entry after
    // leaving the temporary TTBR0 root. CPU0 is the only writer of that
    // retired tree and there are no later CPU_ON calls for this boot.
    unsafe {
        let root = (core::ptr::addr_of_mut!(low_l1) as u64 + super::HIGH) as *mut u64;
        let slot = (cyxia_platform_virt::ENTRY >> 30) as usize;
        root.add(slot).write_volatile(0);
        core::arch::asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack)
        );
    }
    assert!(
        crate::machine::panic_stop::publish_ready(online, ONLINE.load(Ordering::Acquire)),
        "terminal stop requires every booted CPU"
    );
    report("SMP_BOOT_OK", count as u64, online, 0);
    #[cfg(feature = "v0303-window-selftest")]
    crate::machine::window_selftest::run(info);
    #[cfg(any(
        feature = "v020-panic-stop-selftest",
        feature = "v0302-resident-stop-selftest"
    ))]
    crate::machine::panic_stop::exercise(info);
}

// SAFETY: called only after the stop coordinator acquires its registered
// ready state. Each CPU in the sealed mask published its own GIC interface.
#[cfg(feature = "v020-production")]
pub(super) unsafe fn gic_for_terminal_stop(slot: usize) -> Option<&'static Gic> {
    if slot >= crate::machine::panic_stop::CPU_CAPACITY {
        return None;
    }
    unsafe { (&*core::ptr::addr_of!(GICS).cast::<Option<Gic>>().add(slot)).as_ref() }
}
#[cfg(not(cyxia_startup_catalog))]
fn context(i: usize) -> user::Context {
    let mut ctx = user::Context::empty();
    ctx.pc = CODE;
    ctx.sp = STACK + 4096;
    ctx.regs[0] = cookie(i);
    ctx.regs[1] = DATA;
    ctx.tpidr_el0 = cookie(i);
    for r in 0..32 {
        ctx.simd[r] = [cookie(i), r as u64];
    }
    ctx
}
#[cfg(not(cyxia_startup_catalog))]
fn execute(ctx: &mut user::Context, i: usize) {
    let root = unsafe { core::ptr::addr_of!(ROOTS).cast::<Page>().add(i) as u64 };
    let quantum = (timer::frequency() / 1000).max(1);
    // IRQs stay masked in EL1; only user::enter enables EL0 interrupt delivery.
    // A non-yielding user program must be forcibly returned by the private PPI.
    unsafe {
        timer::arm(timer::ticks().saturating_add(quantum));
        let root = phys(root);
        #[cfg(feature = "v020-production-diagnostic")]
        if i < C * 2 {
            // init_memory installs these immutable, non-global mappings
            // before CPU_ON. Their tables and frames stay pinned for the boot.
            user::enter_immutable(ctx, root, builtin_asid(root));
        } else {
            user::enter(ctx, root);
        }
        #[cfg(not(feature = "v020-production-diagnostic"))]
        user::enter(ctx, root);
        cpu::disable_timer();
    }
}
#[cfg(not(cyxia_signed_resident))]
fn fixture_yielded(ctx: &user::Context) -> bool {
    ctx.kind == 9
}
#[cfg(not(cyxia_signed_resident))]
fn probes(slot: usize, i: usize) {
    // Probe an EL1-only address, an unmapped private address, code write, NX data,
    // and the user stack guard. A successful access/SVC is failure, not evidence.
    let kernel_address = (core::ptr::addr_of!(BOOT_READY) as u64) & !7;
    for (mode, address, ec, fsc) in [
        (1, kernel_address, 0x24, 0x0f),
        (1, 0x40000, 0x24, 0x07),
        (2, CODE, 0x24, 0x4f),
        (3, DATA, 0x20, 0x0f),
        (2, STACK - 4096, 0x24, 0x47),
    ] {
        let mut ctx = context(i);
        ctx.regs[1] = address;
        ctx.regs[2] = mode;
        // A timer may preempt a probe before the access. Resume, don't confuse
        // an IRQ with a permission fault. No new authority is created here.
        let end = deadline();
        loop {
            execute(&mut ctx, i);
            if ctx.kind != 9 {
                break;
            }
            if timer::ticks() >= end {
                fatal(70);
            }
        }
        if ctx.kind != 8 || ctx.esr >> 26 != ec || ctx.far != address || ctx.esr & 0x7f != fsc {
            fatal(71 + mode);
        }
        FAULT_PROBES[slot].fetch_add(1, Ordering::Release);
    }
}
#[unsafe(no_mangle)]
extern "C" fn secondary_entry(slot: usize) -> ! {
    if slot != cpu::slot() || slot >= C {
        fatal(1);
    }
    while !BOOT_READY.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    if cpu::affinity() != AFFINITIES[slot].load(Ordering::Acquire) {
        fatal(2);
    }
    #[cfg(feature = "v0199-epoch-disk-selftest")]
    unsafe {
        timer::init_cpu_accounting();
    }
    let resource = unsafe { (*core::ptr::addr_of!(RESOURCE)).unwrap() };
    let controller = unsafe { Gic::attach_cpu(resource) }.unwrap();
    controller
        .enable(TIMER_IRQ.load(Ordering::Acquire) as u32)
        .unwrap();
    unsafe {
        *core::ptr::addr_of_mut!(GICS)
            .cast::<Option<Gic>>()
            .add(slot) = Some(controller);
    }
    #[cfg(feature = "v020-production")]
    crate::machine::panic_stop::register_cpu(gic(), slot, false);
    #[cfg(any(cyxia_business_package, feature = "v0302-cdcf-device-irqs"))]
    register_execution_cpu(slot);
    #[cfg(cyxia_business_package)]
    production::signed_business::register_realtime_wake(gic(), slot);
    #[cfg(cyxia_business_task_services)]
    production::signed_business::register_vm_tlb_cpu(gic(), slot);
    ONLINE.fetch_or(1 << slot, Ordering::Release);
    #[cfg(feature = "v0303-browser-start-selftest")]
    if slot != 0 {
        // Only CPU0 may enter either user address space in this trial.
        loop {
            timer::idle();
        }
    }
    #[cfg(feature = "v0303-realtime-selftest")]
    if slot > 0 {
        realtime::worker(slot);
    }
    #[cfg(feature = "v0303-asid-retire-selftest")]
    production::frames::retirement_worker(slot);
    #[cfg(feature = "v020-panic-stop-late-selftest")]
    crate::machine::panic_stop::hold_healthy_peer_until_result(slot);
    #[cfg(feature = "register-v15-selftest")]
    register_evidence::worker(slot);
    #[cfg(cyxia_business_package)]
    production::signed_business::worker(slot);
    #[cfg(all(cyxia_resident_net, not(cyxia_business_package)))]
    production::network_worker::worker(slot);
    #[cfg(all(
        not(cyxia_business_package),
        any(
            feature = "v020-production-signed-resident",
            all(
                feature = "v020-production",
                not(feature = "v020-production-diagnostic")
            )
        )
    ))]
    {
        // Startup has yet to authorize any business EL0. The parked CPUs stay
        // online with their exception vectors and interrupt interfaces active.
        unsafe { timer::enable_irqs() };
        loop {
            timer::idle();
        }
    }
    #[cfg(all(
        not(feature = "v020-production-signed-resident"),
        any(
            not(feature = "v020-production"),
            feature = "v020-production-diagnostic"
        )
    ))]
    secondary_work(slot)
}

#[cfg(all(
    not(feature = "v020-production-signed-resident"),
    any(
        not(feature = "v020-production"),
        feature = "v020-production-diagnostic"
    )
))]
fn secondary_work(slot: usize) -> ! {
    let mut contexts = [context(slot * 2), context(slot * 2 + 1)];
    let mut tested = [false; 2];
    #[cfg(feature = "prototype-runtime")]
    let mut runtime_worker = prototype_runtime::Worker::new();
    #[cfg(feature = "ai-control-selftest")]
    let mut service_context = controller::context();
    while !QUIT.load(Ordering::Acquire) {
        let view = GATES[slot].view();
        if !view.enabled {
            #[cfg(feature = "prototype-runtime")]
            if slot == 2 {
                // Retire contexts before publishing task/reference stop events.
                contexts = [context(slot * 2), context(slot * 2 + 1)];
                prototype_runtime::stop_turn(&mut runtime_worker);
            }
            #[cfg(feature = "prototype-runtime")]
            prototype_runtime::idle_worker();
            #[cfg(not(feature = "prototype-runtime"))]
            core::hint::spin_loop();
            continue;
        }
        #[cfg(feature = "prototype-runtime")]
        prototype_runtime::resume_turn(slot);
        let Some(token) = view.token else {
            fatal(3);
        };
        let Ok(permit) = GATES[slot].try_enter(token) else {
            continue;
        };
        // The native D02 diagnostic worker is admitted only under the
        // ordinary fixed business gate. It exclusively reuses the dormant
        // private slot 3 after actual architectural stop/TLBI/scrub.
        #[cfg(feature = "v0199-epoch-disk-selftest")]
        if slot == 1
            && token.plane == Plane::Business
            && (v0199_d02_fixture::worker_step() || v0199_d05_fixture::worker_step())
        {
            drop(permit);
            continue;
        }
        #[cfg(feature = "v0199-d01-scheduler-selftest")]
        if slot == 1
            && token.plane == Plane::Business
            && v0199_d01_fixture::worker_step(token.generation)
        {
            drop(permit);
            continue;
        }
        let role = usize::from(token.plane == Plane::Control);
        let i = index(slot, token.plane);
        // Retired pre-cutover replay: a control token here is the old CPU1
        // control gate, reachable only under the explicit legacy-coreset
        // umbrella (see the retirement compile_error at the module head).
        #[cfg(feature = "model-v13-selftest")]
        if role == 1 {
            prototype_model::step();
            drop(permit);
            continue;
        }
        #[cfg(feature = "prototype-runtime")]
        if role == 1 {
            // The standalone advisory worker is an ordinary CPU0 turn.
            drop(permit);
            prototype_runtime::idle_worker();
            continue;
        }
        if !tested[role] {
            probes(slot, i);
            tested[role] = true;
        }
        #[cfg(feature = "ai-control-selftest")]
        if role == 1 {
            controller::step(&mut service_context);
            drop(permit);
            continue;
        }
        #[cfg(feature = "prototype-runtime")]
        if !prototype_runtime::business_enter(slot) {
            drop(permit);
            prototype_runtime::idle_worker();
            continue;
        }
        let ctx = &mut contexts[role];
        #[cfg(feature = "prototype-runtime")]
        let runtime_start = timer::ticks();
        execute(ctx, i);
        let valid = fixture_yielded(ctx)
            && ctx.regs[0] == cookie(i)
            && ctx.tpidr_el0 == cookie(i)
            && !ctx
                .simd
                .iter()
                .enumerate()
                .any(|(r, v)| *v != [cookie(i), r as u64]);
        if !valid {
            fatal(4);
        }
        // All user writes completed before user::enter returned its TLB barrier.
        PROGRESS[i].fetch_add(1, Ordering::Release);
        #[cfg(feature = "prototype-runtime")]
        prototype_runtime::business_complete(slot, runtime_start);
        drop(permit);
    }
    unsafe {
        cpu::disable_timer();
    }
    STOPPED.fetch_or(1 << slot, Ordering::Release);
    super::halt()
}
/// Legacy dynamic-transition resource limits (CPU1 control). Only the legacy
/// ai-control-selftest / legacy-coreset profiles use these; the default fixed
/// CPU0 fixture builds its own cpu0_v0199 limits.
#[cfg(any(feature = "ai-control-selftest", feature = "legacy-coreset"))]
fn limits() -> Limits {
    Limits {
        resource_epoch: 1,
        min_control_cores: 1,
        min_control_capacity: 1,
        min_business_capacity: 1,
        committed_business_capacity: 1,
        protected_control: 2,
        protected_business: 1,
        cooldown_ticks: 0,
    }
}
#[cfg_attr(feature = "v020-production", allow(dead_code))]
fn plane(mask: u64, slot: usize) -> Plane {
    if mask & (1 << slot) != 0 {
        Plane::Control
    } else {
        Plane::Business
    }
}
fn close_gate(gate: &Gate) {
    let token = gate.view().token.expect("configured gate");
    wait(|| match gate.close(token) {
        Ok(()) => true,
        Err(Error::Busy) => false,
        Err(_) => panic!("stale dispatch configuration"),
    });
}
/// Retired legacy dynamic CoreSet transition exercise. It is kept for history
/// behind the non-default legacy-coreset feature and NEVER runs in the default
/// fixed-CPU0 smp-selftest fixture.
#[cfg(feature = "legacy-coreset")]
fn transition(ownership: &mut Ownership<C>, target: u64, sequence: u64) {
    transition_request(
        ownership,
        ScaleProposal {
            generation: ownership.snapshot().generation,
            resource_epoch: 1,
            sequence,
            desired_control: target,
            deadline: deadline(),
        },
    );
}
#[cfg(feature = "legacy-coreset")]
fn transition_request(ownership: &mut Ownership<C>, proposal: ScaleProposal) {
    let target = proposal.desired_control;
    let old = ownership.snapshot();
    let changed = old.control ^ target;
    // Revoke the real dispatch gates BEFORE entering the abstract transition.
    // Until close's RMW, an entered dispatch is old in-flight work, not new work.
    for (slot, gate) in GATES.iter().enumerate().take(REQUIRED).skip(1) {
        if changed & (1 << slot) != 0 {
            close_gate(gate);
        }
    }
    let now = timer::ticks();
    let ticket = ownership.begin(proposal, now, limits()).unwrap();
    wait(|| (1..REQUIRED).all(|slot| changed & (1 << slot) == 0 || GATES[slot].quiescent()));
    for slot in 1..REQUIRED {
        if changed & (1 << slot) == 0 {
            continue;
        }
        // In this closed test profile the only work is the tracked EL0 dispatch.
        // Its return disabled low walks and completed TLBI; IRQ was EOI'd and
        // timer disabled. No DMA, RCU, IPI workers or production references exist.
        ownership
            .acknowledge_drain(ticket, slot, Proof::DRAIN, timer::ticks())
            .unwrap();
        ownership
            .acknowledge_handoff(ticket, slot, Proof::HANDOFF, timer::ticks())
            .unwrap();
    }
    let snapshot = ownership.publish(ticket, timer::ticks(), limits()).unwrap();
    for (slot, gate) in GATES.iter().enumerate().take(REQUIRED).skip(1) {
        if changed & (1 << slot) != 0 {
            let generation = gate
                .view()
                .token
                .unwrap()
                .generation
                .checked_add(1)
                .unwrap();
            gate.open(Token {
                generation,
                plane: plane(snapshot.control, slot),
            })
            .unwrap();
        }
    }
    assert_eq!(snapshot.control & snapshot.business, 0);
    report(
        if cfg!(feature = "ai-control-selftest") {
            "SMP_SCALE_MODEL"
        } else {
            "SMP_SCALE_FIXTURE"
        },
        snapshot.control,
        snapshot.business,
        snapshot.generation,
    );
}
// Under v020-production boot.rs routes directly to production::run(info), so the
// fixture dispatch below is intentionally bypassed (still live for every other
// smp-selftest profile).
#[cfg_attr(feature = "v020-production", allow(dead_code))]
#[cfg_attr(feature = "v0303-realtime-selftest", allow(unreachable_code))]
#[cfg_attr(feature = "v0303-browser-start-selftest", allow(unreachable_code))]
pub fn run(
    info: &BootInfo,
    #[cfg(feature = "v0199-control-bringup")] mut budget: BudgetMeter,
) -> ! {
    if info.cpu_count != REQUIRED {
        report(
            "SMP_REJECT_CPU_COUNT",
            info.cpu_count as u64,
            REQUIRED as u64,
            0,
        );
        panic!("unsupported CPU count for this acceptance profile");
    }
    let topo = cyxia_platform_virt::cpu_topology(info, cpu::affinity()).expect("PSCI topology");
    assert_eq!(
        topo.count, REQUIRED,
        "this acceptance profile requires exactly four vCPUs"
    );
    let mut resource = info.gic.unwrap();
    resource.distributor.0 += super::HIGH;
    resource.cpu.0 += super::HIGH;
    let irq = info.timer_irq.unwrap();
    assert!((16..32).contains(&irq));
    TIMER_IRQ.store(irq as u64, Ordering::Relaxed);
    unsafe {
        *core::ptr::addr_of_mut!(RESOURCE) = Some(resource);
        *core::ptr::addr_of_mut!(GICS).cast::<Option<Gic>>() = Some(Gic::new(resource).unwrap());
        #[cfg(not(feature = "prototype-runtime"))]
        #[cfg(not(feature = "fusion-resident"))]
        irq_timing::register_iar(gic());
        init_memory();
        #[cfg(feature = "register-v15-selftest")]
        register_evidence::init();
        #[cfg(feature = "ai-control-selftest")]
        controller::init();
        #[cfg(feature = "model-v13-selftest")]
        prototype_model::init();
        #[cfg(feature = "prototype-runtime")]
        prototype_runtime::init();
    }
    for (slot, affinity) in AFFINITIES.iter().enumerate().take(topo.count) {
        affinity.store(topo.affinity[slot], Ordering::Release);
    }
    BOOT_READY.store(true, Ordering::Release);
    unsafe {
        core::arch::asm!("dsb sy", options(nostack));
    }
    // This symbol is deliberately linked at a physical low entry address.
    let entry = core::ptr::addr_of!(cyxia_secondary_start) as u64;
    assert!((cyxia_platform_virt::ENTRY..cyxia_platform_virt::ENTRY + 4096).contains(&entry));
    for slot in 1..topo.count {
        let result = unsafe { cpu::start(topo.conduit, topo.affinity[slot], entry, slot as u64) };
        report(
            "SMP_CPU_ON",
            slot as u64,
            topo.affinity[slot],
            result as u64,
        );
        assert_eq!(result, 0, "CPU_ON must report success");
    }
    #[cfg(feature = "v0199-control-bringup")]
    {
        gic().enable(irq).unwrap();
        budget.wait_for(|| ONLINE.load(Ordering::Acquire) == 15);
    }
    #[cfg(not(feature = "v0199-control-bringup"))]
    wait(|| ONLINE.load(Ordering::Acquire) == 15);
    report(
        "SMP_BOOT_OK",
        topo.count as u64,
        ONLINE.load(Ordering::Acquire),
        0,
    );
    #[cfg(feature = "register-v15-selftest")]
    register_evidence::finish();
    #[cfg(feature = "v0303-realtime-selftest")]
    realtime::run(irq);
    #[cfg(feature = "v0303-browser-start-selftest")]
    browser_start::run(info, irq);
    for (slot, gate) in GATES.iter().enumerate().take(REQUIRED).skip(1) {
        gate.open(Token {
            generation: 1,
            // Fixed CPU0 topology (design §2): CPU1-3 are all business. Only
            // the explicit legacy-coreset retirement umbrella opens the old
            // CPU1 control gate; ai-control-selftest / model-v13-selftest
            // require that feature (retirement compile_error at module head)
            // and never run in the default profile.
            plane: if cfg!(feature = "legacy-coreset") {
                plane(2, slot)
            } else {
                Plane::Business
            },
        })
        .unwrap();
    }
    #[cfg(feature = "storage-v13-selftest")]
    super::prototype_storage::run(info);
    #[cfg(feature = "prototype-runtime")]
    {
        gic().enable(irq).unwrap();
        prototype_runtime::run(info);
    }
    #[cfg(feature = "net-selftest")]
    super::net_selftest::run(info);
    #[cfg(feature = "model-v13-selftest")]
    prototype_model::run();
    #[cfg(feature = "v0199-epoch-disk-selftest")]
    v0199_epoch_disk::run(info);
    #[cfg(feature = "v0199-format-selftest")]
    v0199_format_fixture::run(info);
    #[cfg(feature = "v0199-sec-n-selftest")]
    v0199_sec_n_fixture::run(info);
    #[cfg(feature = "v0199-control-bringup")]
    v0199_control_bringup::run(budget);
    #[cfg(all(
        feature = "v0199-cpu0-role-selftest",
        not(any(
            feature = "v0199-control-bringup",
            feature = "v0199-epoch-disk-selftest",
            feature = "v0199-format-selftest"
        ))
    ))]
    v0199_role_selftest::run();
    #[cfg(feature = "v0199-advice-e2e-selftest")]
    v0199_advice_e2e::run();
    #[cfg(feature = "ai-control-selftest")]
    {
        let ownership =
            Ownership::<C>::new(15, 2, [1; C], core::array::from_fn(|i| 1 << i), limits()).unwrap();
        controller::run(ownership)
    }
    // Retired legacy dynamic CoreSet transition exercise; never the default.
    #[cfg(feature = "legacy-coreset")]
    {
        let ownership =
            Ownership::<C>::new(15, 2, [1; C], core::array::from_fn(|i| 1 << i), limits()).unwrap();
        fixture(ownership)
    }
    // Default V0.20 acceptance: validate the fixed CPU0 control topology.
    #[cfg(not(any(
        feature = "v0199-cpu0-role-selftest",
        feature = "v0199-advice-e2e-selftest",
        feature = "ai-control-selftest",
        feature = "net-selftest",
        feature = "model-v13-selftest",
        feature = "prototype-runtime",
        feature = "storage-v13-selftest",
        feature = "v0199-sec-n-selftest",
        feature = "legacy-coreset"
    )))]
    fixed_cpu0_fixture()
}
/// Default V0.20 smp-selftest fixture: validate the FIXED CPU0 control
/// topology (C={CPU0}, B={CPU1,CPU2,CPU3}) while CPU1-3 run only business EL0
/// fixtures. Positive: control on CPU0, business on CPU1-3. Negative: business
/// on CPU0 denied, control on CPU1-3 denied, no second control core. On a CPU0
/// fault the ledger fails closed (control quarantined, no business promotion)
/// while in-flight business obligations keep running until deterministic
/// cleanup. The retired dynamic CoreSet transition exercise never runs here.
#[cfg(not(any(
    feature = "v0199-cpu0-role-selftest",
    feature = "v0199-advice-e2e-selftest",
    feature = "ai-control-selftest",
    feature = "net-selftest",
    feature = "model-v13-selftest",
    feature = "prototype-runtime",
    feature = "storage-v13-selftest",
    feature = "v0199-sec-n-selftest",
    feature = "legacy-coreset"
)))]
fn fixed_cpu0_fixture() -> ! {
    use cyxia_kernel_core::control_plane::cpu0_v0199 as profile;
    let fixed_limits = Limits {
        resource_epoch: 1,
        min_control_cores: 1,
        min_control_capacity: 1,
        min_business_capacity: 3,
        committed_business_capacity: 3,
        protected_control: profile::CONTROL_MASK,
        protected_business: profile::BUSINESS_MASK,
        cooldown_ticks: 0,
    };
    let mut ownership = Ownership::<REQUIRED>::new_v0199_cpu0(
        profile::ONLINE,
        [1; REQUIRED],
        core::array::from_fn(|i| 1 << i),
        fixed_limits,
    )
    .expect("fixed CPU0 control ownership");
    let snapshot = ownership.snapshot();
    // Positive: exactly one CPU0 control core and three business cores.
    profile::validate_snapshot(snapshot).expect("single CPU0 + three business cores");
    assert_eq!(snapshot.control, 0b0001);
    assert_eq!(snapshot.business, 0b1110);
    assert!(snapshot.permits(0, Plane::Control));
    // Negative: CPU0 can never run ordinary business, and no business core
    // (CPU1-3) may run control.
    assert!(!snapshot.permits(0, Plane::Business));
    for slot in 1..REQUIRED {
        assert!(snapshot.permits(slot, Plane::Business));
        assert!(!snapshot.permits(slot, Plane::Control));
    }
    // Negative: a second control core or business-on-CPU0 snapshot is denied.
    let mut second_control = snapshot;
    second_control.control = 0b0011;
    assert!(profile::validate_snapshot(second_control).is_err());
    let mut business_on_cpu0 = snapshot;
    business_on_cpu0.business = 0b1111;
    assert!(profile::validate_snapshot(business_on_cpu0).is_err());
    report(
        "SMP_FIXED_CPU0",
        snapshot.control,
        snapshot.business,
        snapshot.generation,
    );
    // CPU1-3 run only business fixtures; wait for bounded business progress.
    wait(|| (1..REQUIRED).all(|slot| PROGRESS[slot * 2].load(Ordering::Acquire) >= 4));
    // Fail closed on a CPU0 fault: quarantine the control core, never promote
    // a business core to control. In-flight business obligations keep running.
    let _ticket = ownership.fault(0, timer::ticks()).unwrap();
    let quarantined = ownership.snapshot();
    assert_ne!(quarantined.quarantined & 1, 0);
    assert!(!quarantined.permits(0, Plane::Control));
    for slot in 1..REQUIRED {
        assert!(!quarantined.permits(slot, Plane::Control));
        assert!(quarantined.permits(slot, Plane::Business));
    }
    report(
        "SMP_CONTROL_STALL",
        quarantined.quarantined,
        quarantined.control,
        quarantined.business,
    );
    // Deterministic cleanup: close every business gate and stop the workers.
    for gate in GATES.iter().take(REQUIRED).skip(1) {
        close_gate(gate);
    }
    wait(|| (1..REQUIRED).all(|i| GATES[i].quiescent()));
    QUIT.store(true, Ordering::Release);
    wait(|| STOPPED.load(Ordering::Acquire) == 14);
    check_failures();
    for slot in 1..REQUIRED {
        assert!(IRQS[slot].load(Ordering::Acquire) > 0);
        report(
            "SMP_CPU_EVIDENCE",
            slot as u64,
            IRQS[slot].load(Ordering::Acquire),
            PROGRESS[slot * 2].load(Ordering::Acquire),
        );
    }
    // QMP-readable evidence page for the fixed CPU0 topology.
    let final_snapshot = ownership.snapshot();
    for (i, value) in [
        0x4359_5853_4d50_3031,
        1,
        0,
        15,
        14,
        0b0001,
        0b1110,
        0,
        final_snapshot.quarantined,
        final_snapshot.control,
        final_snapshot.business,
        0,
        0,
        0,
        0,
        0,
    ]
    .into_iter()
    .enumerate()
    {
        SMP_EVIDENCE.words[i].store(value, Ordering::Relaxed);
    }
    for slot in 0..REQUIRED {
        let start = 16 + slot * 8;
        let values = [
            AFFINITIES[slot].load(Ordering::Acquire),
            PROGRESS[slot * 2].load(Ordering::Acquire),
            PROGRESS[slot * 2 + 1].load(Ordering::Acquire),
            IRQS[slot].load(Ordering::Acquire),
            FAULT_PROBES[slot].load(Ordering::Acquire),
            FAILURES[slot].load(Ordering::Acquire),
            unsafe { (*core::ptr::addr_of!(DATA_PAGES).cast::<Page>().add(slot * 2)).0[1] },
            unsafe {
                (*core::ptr::addr_of!(DATA_PAGES)
                    .cast::<Page>()
                    .add(slot * 2 + 1))
                .0[1]
            },
        ];
        for (offset, value) in values.into_iter().enumerate() {
            SMP_EVIDENCE.words[start + offset].store(value, Ordering::Relaxed);
        }
    }
    SMP_EVIDENCE.words[2].store(1, Ordering::Release);
    super::log(b"SMP_SCOPE model=fixed_cpu0 production_isolation=false physical_isolation=false\n");
    super::log(b"SMP_SELFTEST_PASS cpus=4\n");
    super::halt()
}

/// Retired legacy dynamic C/B/T/Q transition fixture (CPU1 control). Kept for
/// history behind the non-default legacy-coreset feature; the default
/// smp-selftest profile runs fixed_cpu0_fixture instead.
#[cfg(feature = "legacy-coreset")]
fn fixture(mut ownership: Ownership<C>) -> ! {
    wait(|| {
        PROGRESS[3].load(Ordering::Acquire) >= 4
            && PROGRESS[4].load(Ordering::Acquire) >= 4
            && PROGRESS[6].load(Ordering::Acquire) >= 4
    });
    transition(&mut ownership, 6, 1);
    wait(|| PROGRESS[5].load(Ordering::Acquire) >= 4);
    let control_at_close = PROGRESS[5].load(Ordering::Acquire);
    transition(&mut ownership, 2, 2);
    let business_before = PROGRESS[4].load(Ordering::Acquire);
    wait(|| PROGRESS[4].load(Ordering::Acquire) >= business_before + 4);
    // The old role must have stopped; one dispatch could finish while closing.
    assert!(PROGRESS[5].load(Ordering::Acquire) <= control_at_close + 1);
    // Model/controller stall: no more control work, but business is not blocked.
    close_gate(&GATES[1]);
    wait(|| GATES[1].quiescent());
    ownership.fault(1, timer::ticks()).unwrap();
    let stopped = PROGRESS[3].load(Ordering::Acquire);
    let before = PROGRESS[6].load(Ordering::Acquire);
    wait(|| PROGRESS[6].load(Ordering::Acquire) >= before + 8);
    assert_eq!(PROGRESS[3].load(Ordering::Acquire), stopped);
    report(
        "SMP_CONTROL_STALL",
        stopped,
        before,
        PROGRESS[6].load(Ordering::Acquire),
    );
    for gate in GATES.iter().take(REQUIRED).skip(1) {
        close_gate(gate);
    }
    wait(|| (1..REQUIRED).all(|i| GATES[i].quiescent()));
    QUIT.store(true, Ordering::Release);
    wait(|| STOPPED.load(Ordering::Acquire) == 14);
    check_failures();
    for slot in 1..REQUIRED {
        assert!(IRQS[slot].load(Ordering::Acquire) > 0);
        assert_eq!(
            FAULT_PROBES[slot].load(Ordering::Acquire),
            if slot == 2 { 10 } else { 5 }
        );
        report(
            "SMP_CPU_EVIDENCE",
            slot as u64,
            IRQS[slot].load(Ordering::Acquire),
            FAULT_PROBES[slot].load(Ordering::Acquire),
        );
        report(
            "SMP_ROLE_PROGRESS",
            slot as u64,
            PROGRESS[slot * 2].load(Ordering::Acquire),
            PROGRESS[slot * 2 + 1].load(Ordering::Acquire),
        );
    }
    let final_snapshot = ownership.snapshot();
    // Publish a separate QMP-readable page, not just a string "PASS". The runner
    // stops the VM and hashes this exact page after reading the final frame.
    for (i, value) in [
        0x4359_5853_4d50_3031,
        1,
        0,
        15,
        14,
        2,
        6,
        2,
        final_snapshot.quarantined,
        final_snapshot.control,
        final_snapshot.business,
        0,
        0,
        0,
        0,
        0,
    ]
    .into_iter()
    .enumerate()
    {
        SMP_EVIDENCE.words[i].store(value, Ordering::Relaxed);
    }
    for slot in 0..REQUIRED {
        let start = 16 + slot * 8;
        let values = [
            AFFINITIES[slot].load(Ordering::Acquire),
            PROGRESS[slot * 2].load(Ordering::Acquire),
            PROGRESS[slot * 2 + 1].load(Ordering::Acquire),
            IRQS[slot].load(Ordering::Acquire),
            FAULT_PROBES[slot].load(Ordering::Acquire),
            FAILURES[slot].load(Ordering::Acquire),
            unsafe { (*core::ptr::addr_of!(DATA_PAGES).cast::<Page>().add(slot * 2)).0[1] },
            unsafe {
                (*core::ptr::addr_of!(DATA_PAGES)
                    .cast::<Page>()
                    .add(slot * 2 + 1))
                .0[1]
            },
        ];
        for (offset, value) in values.into_iter().enumerate() {
            SMP_EVIDENCE.words[start + offset].store(value, Ordering::Relaxed);
        }
    }
    SMP_EVIDENCE.words[2].store(1, Ordering::Release);
    super::log(b"SMP_SCOPE model=fixture production_isolation=false physical_isolation=false\n");
    super::log(b"SMP_SELFTEST_PASS cpus=4\n");
    super::halt()
}
