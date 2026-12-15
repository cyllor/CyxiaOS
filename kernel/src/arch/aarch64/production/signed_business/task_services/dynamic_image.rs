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

// A self-contained offline page needs no networking, path escape or renderer
// credentials. Only the signed V4 browser entry gets these startup parameters.
// DISPLAY names a local socket. It never confers a session or socket grant.
#[cfg(feature = "v0303-browser-image-trial")]
const X11_PAGE: &[u8] = concat!(
    "data:text/html,<!doctype html><title>Cyxia input ready</title>",
    "<style>body{margin:0;height:100vh;display:grid;place-items:center;",
    "background:rgb(41,85,153);color:white;font:24px sans-serif}</style>",
    "<body>Click the page<script>",
    "let clicked=false;",
    "onclick=e=>{if(e.isTrusted&&e.button===0){clicked=true;",
    "document.body.style.background='rgb(170,79,24)';",
    "document.title='Cyxia pointer accepted';document.body.textContent='Press A'}};",
    "onkeydown=e=>{if(clicked&&e.isTrusted&&e.code==='KeyA'){clicked=false;",
    "document.body.style.background='rgb(26,139,80)';",
    "document.title='Cyxia key accepted';document.body.textContent='Input received'}};",
    "</script>"
)
.as_bytes();

#[derive(Clone, Copy)]
pub(super) struct DynamicEntry {
    pub(super) pc: u64,
    pub(super) sp: u64,
    pub(super) tpidr_el0: u64,
}

/// Build the real SysV stack for the approved application and interpreter.
/// Entropy is supplied by the trusted caller. HWCAP is conservatively zero;
/// the supplied vDSO is the helper sealed by the same root owner. Original ld.so sets
/// TLS and transfers to AT_ENTRY after relocation and libc initialization.
pub(super) fn build_initial_stack(
    stack: &mut [u8],
    base: u64,
    main: &Plan<Region>,
    interpreter: &Plan<Region>,
    random: [u8; 16],
    vdso_base: u64,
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
        sysinfo_ehdr: vdso_base,
        platform: Some(b"aarch64"),
    };
    let argv: &[&[u8]] = &[executable_path];
    let envp: &[&[u8]] = &[RUNTIME_LIBRARY_ENVIRONMENT];
    #[cfg(feature = "v0303-browser-image-trial")]
    let (argv, envp): (&[&[u8]], &[&[u8]]) = match executable_path {
        b"/app/content_shell" | b"/app/out/CyxiaOSArm64/content_shell" => (
            &[
                executable_path,
                b"--ozone-platform=x11",
                b"--disable-gpu",
                X11_PAGE,
            ],
            &[RUNTIME_LIBRARY_ENVIRONMENT, b"DISPLAY=:0"],
        ),
        _ => (argv, envp),
    };
    let initial = build_dynamic_stack(
        stack,
        base,
        argv,
        envp,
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
