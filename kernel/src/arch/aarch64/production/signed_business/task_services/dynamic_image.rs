//! Pure page and initial-stack construction for the signed dynamic SDK slice.
//! FILE and VM owners retain all authority; these helpers only prepare bytes.

pub(super) use cyxia_posix::executable::paged::OwnedPageRead;
use cyxia_posix::{
    ImageAbi,
    auxv::{DynamicAuxv, build_dynamic_stack},
    executable::{Error, Region, StackConfig, paged::Plan},
};

pub(super) const EXECUTABLE_PATH: &[u8] = b"/app/sdk-probe";
pub(super) const RUNTIME_LIBRARY_ENVIRONMENT: &[u8] = b"LD_LIBRARY_PATH=/lib/aarch64-linux-gnu";

#[derive(Clone, Copy)]
pub(super) struct DynamicEntry {
    pub(super) pc: u64,
    pub(super) sp: u64,
    pub(super) tpidr_el0: u64,
}

/// Build the real SysV stack for the approved application and interpreter.
/// Entropy is supplied by the trusted caller. HWCAP is conservatively zero;
/// no vDSO is named because this slice has not mapped one. Original ld.so sets
/// TLS and transfers to AT_ENTRY after relocation and libc initialization.
pub(super) fn build_initial_stack(
    stack: &mut [u8],
    base: u64,
    main: &Plan<Region>,
    interpreter: &Plan<Region>,
    random: [u8; 16],
    #[cfg(feature = "v0303-browser-runtime-trial")] executable_path: &[u8],
) -> Result<DynamicEntry, Error> {
    #[cfg(not(feature = "v0303-browser-runtime-trial"))]
    let executable_path = EXECUTABLE_PATH;
    let config = StackConfig {
        phdr: main.phdr_address(),
        phnum: main.phnum(),
        entry: main.entry(),
        uid: 1000,
        euid: 1000,
        gid: 1000,
        egid: 1000,
        secure: false,
        random,
    };
    let dynamic = DynamicAuxv {
        interp_bias: interpreter.load_bias(),
        hwcap: 0,
        clktck: 100,
        sysinfo_ehdr: 0,
        platform: Some(b"aarch64"),
    };
    let initial = build_dynamic_stack(
        stack,
        base,
        &[executable_path],
        &[RUNTIME_LIBRARY_ENVIRONMENT],
        &config,
        executable_path,
        ImageAbi::Aarch64,
        main.profile(),
        main,
        interpreter,
        &dynamic,
    )?;
    Ok(DynamicEntry {
        pc: interpreter.entry(),
        sp: initial.sp,
        tpidr_el0: 0,
    })
}
