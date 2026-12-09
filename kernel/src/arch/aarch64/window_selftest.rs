//! Isolated target-side evidence for the real, closed window trampoline.
//!
//! This fixture owns one permanently pinned static data page. It grants no
//! FrameMeta authority and never frees a table or data frame. Each negative
//! terminates through existing exception/stop code; none resumes after a fault.

use core::{
    arch::asm,
    ptr,
    sync::atomic::{AtomicU64, Ordering},
};
use cyxia_arch_aarch64::{cpu, mmu};
use cyxia_contracts::{BootInfo, PagePermissions, PhysAddr};
use cyxia_kernel_core::security::Error;

use super::{
    ExceptionFrame, HIGH, kernel_address, window_maintenance as leases,
    window_maintenance_arch as arch, window_path,
};

#[cfg(any(
    cyxia_startup_catalog,
    cyxia_business_package,
    cyxia_file_owner_package,
    feature = "v020-production-diagnostic",
    feature = "v020-el1-kaslr",
    feature = "v020-panic-stop-selftest",
    feature = "v0302-resident-stop-selftest"
))]
compile_error!("window self-test requires the isolated unsigned resident profile");

const SELECTED: usize = cfg!(feature = "v0303-window-selftest-l3-ro") as usize
    + cfg!(feature = "v0303-window-selftest-copy-closed") as usize
    + cfg!(feature = "v0303-window-selftest-table-closed") as usize
    + cfg!(feature = "v0303-window-selftest-maintenance-closed") as usize
    + cfg!(feature = "v0303-window-selftest-bridge-fault") as usize
    + cfg!(feature = "v0303-window-selftest-maintenance-fault") as usize
    + cfg!(feature = "v0303-window-selftest-callback-fault") as usize;
const _: () = assert!(SELECTED <= 1, "select exactly one terminal window scenario");
const CASE: u64 = if cfg!(feature = "v0303-window-selftest-l3-ro") {
    1
} else if cfg!(feature = "v0303-window-selftest-copy-closed") {
    2
} else if cfg!(feature = "v0303-window-selftest-table-closed") {
    3
} else if cfg!(feature = "v0303-window-selftest-maintenance-closed") {
    4
} else if cfg!(feature = "v0303-window-selftest-bridge-fault") {
    5
} else if cfg!(feature = "v0303-window-selftest-maintenance-fault") {
    6
} else if cfg!(feature = "v0303-window-selftest-callback-fault") {
    7
} else {
    0
};
const COPY_VA: u64 = HIGH + 0x8000_0000;
const TABLE_VA: u64 = COPY_VA + 4096;
const FAULT_VA: u64 = HIGH + 0x1_0000_0000;
const MAGIC: u64 = 0x4359_5857_494e_4e01;
const SUCCESS: u64 = 0x5733_0000;
const UNEXPECTED_RETURN: u64 = 0x5733_ffff;
const SEED: u64 = 0x5749_4e44_4f57_0001;

// The first 32 words are schema v1, all remaining page bytes stay zero.
// 0 magic, 1 schema, 2 case, 3 stage, 4 CPUs, 5 owner CPU;
// 6 N, 7 B, 8 M, 9 normal L3, 10 fixture frame, 11 prelude mask;
// 12 copy descriptor, 13 table descriptor, 14 outstanding descriptor;
// 15 FAR target, 16 fault PC, 17 observed root, 18 empty TTBR0, 19 DAIF, 20 TCR;
// 21 dispatch count, 22 kind, 23 ESR, 24 FAR, 25 ELR, 26 dispatch root;
// 27 unexpected return. 28..31 reserved zero; no retirement-success field.
#[repr(C, align(4096))]
struct Evidence([AtomicU64; 32]);
#[used]
#[unsafe(no_mangle)]
static CYXIA_WINDOW_NATIVE_EVIDENCE: Evidence = Evidence([const { AtomicU64::new(0) }; 32]);
#[repr(C, align(4096))]
struct Fixture([u64; 512]);
#[used]
#[unsafe(no_mangle)]
static mut CYXIA_WINDOW_NATIVE_PAGE: Fixture = Fixture([0; 512]);
#[used]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".cyxia.boot")]
static CYXIA_WINDOW_NATIVE_PROFILE: [u64; 2] = [1, CASE];
const _: () = assert!(core::mem::size_of::<Evidence>() == 4096);
core::arch::global_asm!(include_str!("window_selftest.S"));
unsafe extern "C" {
    fn cyxia_window_test_load(address: u64) -> u64;
    fn cyxia_window_test_store(address: u64, value: u64);
    fn cyxia_window_test_root_fault(root: u64, observation: *mut u64) -> !;
    static cyxia_window_test_load_fault: u8;
    static cyxia_window_test_store_fault: u8;
    static cyxia_window_test_root_brk: u8;
}

fn put(index: usize, value: u64) {
    CYXIA_WINDOW_NATIVE_EVIDENCE.0[index].store(value, Ordering::Release);
}
fn stage(value: u64) {
    put(3, value);
}

/// Observation only: the production dispatcher still owns the fault outcome.
/// Bridge/M exceptions cannot reach this hook because the existing assembly
/// guard takes emergency before ordinary Rust exception dispatch.
pub(crate) fn observe_dispatch(frame: &ExceptionFrame, kind: u64) {
    if cpu::registered_slot() != Some(0) {
        return;
    }
    let evidence = &CYXIA_WINDOW_NATIVE_EVIDENCE.0;
    if evidence[0].load(Ordering::Acquire) != MAGIC {
        return;
    }
    put(22, kind);
    put(23, frame.esr);
    put(24, frame.far);
    put(25, frame.elr);
    put(26, arch::context().ttbr1);
    evidence[21].fetch_add(1, Ordering::Release);
}

fn arm(target: u64, pc: u64, stage_value: u64) {
    let context = arch::context();
    put(15, target);
    put(16, pc);
    put(17, context.ttbr1);
    put(18, context.ttbr0);
    put(19, context.daif);
    put(20, context.tcr);
    stage(stage_value);
    crate::smp::report("V0303_WINDOW_ARM", CASE, target, stage_value);
}

/// Runs only after normal SMP startup registered all actual stop participants.
pub(crate) fn run(info: &BootInfo) -> ! {
    assert_eq!(cpu::registered_slot(), Some(0));
    unsafe {
        asm!("msr daifset, #15", options(nomem, nostack, preserves_flags));
    }
    let path = window_path::for_cpu(0).expect("fixture normal path");
    let context = arch::context();
    assert!(leases::closed());
    let page = ptr::addr_of_mut!(CYXIA_WINDOW_NATIVE_PAGE).cast::<u64>();
    let physical = kernel_address::ram_pa(page as u64, 4096).expect("fixture static RAM");
    let readonly = mmu::encode_leaf(
        PhysAddr(physical),
        PagePermissions::new(false, false).unwrap(),
        mmu::MemoryAttr::Normal,
    )
    .unwrap()
        | (1 << 11);
    let writable = mmu::encode_leaf(
        PhysAddr(physical),
        PagePermissions::new(true, false).unwrap(),
        mmu::MemoryAttr::Normal,
    )
    .unwrap()
        | (1 << 11);
    for (index, value) in [
        (0, MAGIC),
        (1, 1),
        (2, CASE),
        (4, info.cpu_count as u64),
        (6, path.root()),
        (7, path.bridge()),
        (8, path.maintenance()),
        (9, path.entry(0).unwrap() as u64 - HIGH),
        (10, physical),
        (12, readonly),
        (13, writable),
    ] {
        put(index, value);
    }
    stage(1);
    crate::smp::report("V0303_WINDOW_BEGIN", CASE, info.cpu_count as u64, 0);

    // The exclusive fixture page is static for this boot and cannot retire.
    // All aliases below are raw, bounded to its first word, with DAIF masked.
    unsafe {
        page.write_volatile(SEED);
        assert_eq!(
            leases::with_slot(0, readonly, || {
                assert_eq!(arch::context(), context);
                ptr::without_provenance::<u64>(COPY_VA as usize).read_volatile()
            }),
            Ok(SEED)
        );
        assert!(leases::closed());
        assert_eq!(
            leases::with_slot(1, writable, || {
                assert_eq!(arch::context(), context);
                ptr::without_provenance_mut::<u64>(TABLE_VA as usize).write_volatile(SEED + 1);
            }),
            Ok(())
        );
        assert!(leases::closed());
        assert_eq!(page.read_volatile(), SEED + 1);
        let callback_error = leases::with_slot(1, writable, || {
            ptr::without_provenance_mut::<u64>(TABLE_VA as usize).write_volatile(SEED + 2);
            Err::<(), _>(Error::Invalid)
        });
        assert_eq!(callback_error, Ok(Err(Error::Invalid)));
        assert!(leases::closed());
        assert_eq!(page.read_volatile(), SEED + 2);
        // Deliberate compare miss through the real assembly tail. No valid
        // descriptor may appear, and M must still be invalidated on exit.
        assert_eq!(
            arch::exchange(
                path.root(),
                path.bridge(),
                path.maintenance(),
                window_path::MAINTENANCE_VA,
                readonly,
                0
            ),
            0
        );
        assert_eq!(arch::context(), context);
        assert!(leases::closed());
        assert_eq!(
            leases::with_slot::<()>(2, readonly, || panic!("invalid slot callback")),
            Err(Error::Invalid)
        );
    }
    put(11, 0x3f);
    stage(2);
    crate::smp::report("V0303_WINDOW_PRELUDE", CASE, 0x3f, 1);
    let load_pc = ptr::addr_of!(cyxia_window_test_load_fault) as u64;
    match CASE {
        0 => {
            arm(0, 0, 3);
            crate::smp::fatal(SUCCESS);
        }
        1 => {
            let target = path.entry(0).unwrap() as u64;
            arm(
                target,
                ptr::addr_of!(cyxia_window_test_store_fault) as u64,
                3,
            );
            // A write of the already-zero word must still permission-fault.
            unsafe {
                cyxia_window_test_store(target, 0);
            }
        }
        2 | 3 | 4 => {
            let target = if CASE == 2 {
                COPY_VA
            } else if CASE == 3 {
                TABLE_VA
            } else {
                window_path::MAINTENANCE_VA
            };
            arm(target, load_pc, 3);
            unsafe {
                cyxia_window_test_load(target);
            }
        }
        5 | 6 => {
            arm(0, ptr::addr_of!(cyxia_window_test_root_brk) as u64, 3);
            let root = if CASE == 5 {
                path.bridge()
            } else {
                path.maintenance()
            };
            // No Rust or stack reference after changing to B/M. Assembly
            // records the actual root before faulting at the bound BRK PC.
            unsafe {
                cyxia_window_test_root_fault(root, CYXIA_WINDOW_NATIVE_EVIDENCE.0[17].as_ptr());
            }
        }
        7 => unsafe {
            let _ = leases::with_slot(1, writable, || {
                put(14, path.entry(1).unwrap().read_volatile());
                arm(FAULT_VA, load_pc, 4);
                cyxia_window_test_load(FAULT_VA);
            });
        },
        _ => unreachable!(),
    }
    put(27, 1);
    stage(5);
    crate::smp::fatal(UNEXPECTED_RETURN)
}
