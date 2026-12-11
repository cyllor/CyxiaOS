//! Inspect a real ELF with the guest parser and explicit ISA/layout selection.
//! Page totals are admission inputs, not a model decision or proof of execution.
//! Dynamic inspection checks the supplied files. Guest execution also requires
//! the runtime owner to bind the requested interpreter path to an authorized object.
use cyxia_contracts::{ImageAbi, user_layout::ImageProfile};
use cyxia_posix::executable::{PAGE_SIZE, parse_for_profile};

fn check_backing(
    profile: ImageProfile,
    required_pages: usize,
    stack_hint: u64,
) -> Result<(), String> {
    let layout = profile.layout();
    if required_pages > layout.exec_pool_pages {
        return Err(format!(
            "image and stack need {required_pages} pages, exceeding the backing pool"
        ));
    }
    if stack_hint > layout.stack_pages as u64 * PAGE_SIZE {
        return Err("GNU_STACK size hint exceeds the selected stack".into());
    }
    Ok(())
}

#[cfg(feature = "linux-elf")]
fn bias(value: &str) -> Result<u64, String> {
    let parsed = match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => value.parse(),
    };
    parsed.map_err(|_| format!("invalid load bias {value}"))
}

#[cfg(feature = "linux-elf")]
fn stage_entry_stack<P: Copy + Into<cyxia_posix::executable::Region>>(
    pair: &cyxia_posix::executable::DynamicPair<'_, P>,
    base: u64,
    execfn: &str,
) -> Result<(), String> {
    use cyxia_posix::auxv::{
        AT_BASE, AT_ENTRY, AT_NULL, AT_PHDR, DynamicAuxv, build_dynamic_stack,
    };
    use cyxia_posix::executable::StackConfig;
    use std::io::Read;

    if !execfn.starts_with('/')
        || execfn[1..]
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
    {
        return Err("supply an absolute package path for --stage-stack".into());
    }
    let main = &pair.main.image;
    let mut random = [0; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(|err| format!("cannot seed the diagnostic stack: {err}"))?;
    // The diagnostic stack is private to this process. Its unprivileged sample
    // credentials and CPU mask are never installed in a guest process.
    let config = StackConfig {
        phdr: main.phdr_address,
        phnum: main.phnum,
        entry: main.entry,
        uid: 65534,
        euid: 65534,
        gid: 65534,
        egid: 65534,
        secure: true,
        random,
    };
    let auxv = DynamicAuxv {
        interp_bias: pair.interp_bias,
        hwcap: 0,
        clktck: 100,
        sysinfo_ehdr: 0,
        platform: Some(b"aarch64"),
    };
    let mut bytes = [0; PAGE_SIZE as usize];
    let stack = build_dynamic_stack(
        &mut bytes,
        base,
        &[execfn.as_bytes()],
        &[],
        &config,
        execfn.as_bytes(),
        main.abi,
        main.profile,
        main,
        &pair.interp,
        &auxv,
    )
    .map_err(|err| format!("entry stack: {err:?}"))?;
    println!(
        "staged_stack_sp={:#x} start_pc={:#x} execfn={execfn}",
        stack.sp, pair.interp.entry
    );
    for record in bytes[(stack.auxiliary - base) as usize..].chunks_exact(16) {
        let tag = u64::from_le_bytes(record[..8].try_into().unwrap());
        let name = match tag {
            AT_BASE => "AT_BASE",
            AT_ENTRY => "AT_ENTRY",
            AT_PHDR => "AT_PHDR",
            AT_NULL => break,
            _ => continue,
        };
        println!(
            "{name}={:#x}",
            u64::from_le_bytes(record[8..].try_into().unwrap())
        );
    }
    Ok(())
}

#[cfg(feature = "linux-elf")]
fn inspect_pair<P: Copy + Into<cyxia_posix::executable::Region>>(
    window: P,
    abi: ImageAbi,
    path: &str,
    interpreter: &str,
    main_bias: u64,
    interpreter_bias: u64,
    stack: Option<(u64, &str)>,
) -> Result<(usize, u64), String> {
    use cyxia_posix::executable::{
        parse_dynamic_executable, parse_dynamic_pair_at, parse_interpreter,
    };

    let main = std::fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    let loader = std::fs::read(interpreter).map_err(|error| format!("{interpreter}: {error}"))?;
    println!("main={path} bytes={} bias={main_bias:#x}", main.len());
    println!(
        "interpreter={interpreter} bytes={} bias={interpreter_bias:#x}",
        loader.len()
    );
    let pair = parse_dynamic_pair_at(&main, &loader, abi, (window, main_bias), (window, interpreter_bias))
        .map_err(|error| {
            // A pair can fail at the main image before the interpreter has been examined.
            let main_result = parse_dynamic_executable(&main, abi, window, main_bias)
                .map(|plan| plan.image.entry);
            let interpreter_result = parse_interpreter(&loader, abi, window, interpreter_bias)
                .map(|plan| plan.entry);
            format!("main_layout={main_result:?}\ninterpreter_layout={interpreter_result:?}\npair_layout=Err({error:?})")
        })?;
    let main_pages = pair.main.image.pages().count();
    let interpreter_pages = pair.interp.pages().count();
    if let Some((base, execfn)) = stack {
        stage_entry_stack(&pair, base, execfn)?;
    }
    println!(
        "requested_interpreter={}",
        pair.main.interp_path.escape_ascii()
    );
    println!(
        "main_entry={:#x} load_pages={main_pages}",
        pair.main.image.entry
    );
    println!(
        "interpreter_entry={:#x} load_pages={interpreter_pages}",
        pair.interp.entry
    );
    if let Some(features) = pair.interp.aarch64_feature_1_and {
        println!("interpreter_aarch64_feature_1_and={features:#x}");
    }
    println!(
        "main_phdr={:#x} main_tls_bytes={}",
        pair.main.image.phdr_address,
        pair.main.image.tls().map_or(0, |tls| tls.memory_size)
    );
    println!(
        "interpreter_phdr={:#x} interpreter_tls_bytes={}",
        pair.interp.phdr_address,
        pair.interp.tls().map_or(0, |tls| tls.memory_size)
    );
    Ok((
        main_pages + interpreter_pages,
        pair.main
            .image
            .stack_size_hint
            .max(pair.interp.stack_size_hint),
    ))
}

fn inspect() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: check_elf_layout <legacy|full-os-v1|full-os-v2|full-os-v3|v8-host|service> <aarch64|x86_64> <elf> [--dynamic-pair <interpreter> <main-bias> <interpreter-bias> [--stage-stack <package-execfn>]]";
    let name = args.next().ok_or(usage)?;
    let profile = match name.as_str() {
        "legacy" => Some(ImageProfile::Legacy),
        "full-os-v1" => Some(ImageProfile::FullOsV1),
        "full-os-v2" => Some(ImageProfile::FullOsV2),
        "full-os-v3" => Some(ImageProfile::FullOsV3),
        "v8-host" | "service" => None,
        _ => return Err(usage.into()),
    };
    let abi = match args.next().as_deref() {
        Some("aarch64") => ImageAbi::Aarch64,
        Some("x86_64") => ImageAbi::X86_64,
        _ => return Err(usage.into()),
    };
    let path = args.next().ok_or(usage)?;
    let extra: Vec<_> = args.collect();
    #[cfg(feature = "linux-elf")]
    let (pair_args, execfn) = match extra.as_slice() {
        [args @ .., flag, execfn] if flag == "--stage-stack" => (args, Some(execfn.as_str())),
        args => (args, None),
    };
    #[cfg(feature = "linux-elf")]
    if let [mode, interpreter, main_bias, interpreter_bias] = pair_args
        && mode == "--dynamic-pair"
    {
        let main_bias = bias(main_bias)?;
        let interpreter_bias = bias(interpreter_bias)?;
        if let Some(profile) = profile {
            if execfn.is_some() {
                return Err("--stage-stack requires an AArch64 Chromium process class".into());
            }
            println!("profile={} abi={abi:?}", profile.name());
            let (image_pages, stack_hint) = inspect_pair(
                profile,
                abi,
                &path,
                interpreter,
                main_bias,
                interpreter_bias,
                None,
            )?;
            let required_pages = image_pages + profile.layout().stack_pages;
            println!("required_pages={required_pages}");
            check_backing(profile, required_pages, stack_hint)?;
        } else {
            use cyxia_kernel_core::security::memory::browser_layout::{
                ProcessClass, ProcessLayout, Purpose,
            };
            use cyxia_posix::executable::Region;
            if abi != ImageAbi::Aarch64 {
                return Err("the Chromium process classes require AArch64".into());
            }
            let class = if name == "v8-host" {
                ProcessClass::V8Host
            } else {
                ProcessClass::Service
            };
            let layout = ProcessLayout::candidate(class);
            layout
                .validate()
                .map_err(|err| format!("invalid process layout: {err:?}"))?;
            let range = layout
                .regions()
                .iter()
                .find(|region| region.purpose == Purpose::ImageLoader)
                .ok_or("process layout lacks the image/loader window")?
                .range;
            println!(
                "process_class={name} abi={abi:?} image_window={:#x}..{:#x}",
                range.start, range.end
            );
            let window = Region {
                address: range.start,
                size: range.bytes(),
            };
            let stack = if let Some(execfn) = execfn {
                let range = layout
                    .aslr_window(Purpose::MainStack)
                    .ok_or("missing main stack window")?;
                let checked = layout
                    .stack_with_guard(Purpose::MainStack, range.end - PAGE_SIZE, PAGE_SIZE)
                    .map_err(|err| format!("invalid stack placement: {err:?}"))?;
                println!(
                    "stack_guard={:#x}..{:#x}",
                    checked.guard.start, checked.guard.end
                );
                Some((checked.stack.start, execfn))
            } else {
                None
            };
            let (pages, _) = inspect_pair(
                window,
                abi,
                &path,
                interpreter,
                main_bias,
                interpreter_bias,
                stack,
            )?;
            println!("image_pages={pages}\nbacking=UNBOUND\nguest_execution=NOT_RUN");
        }
        println!("pair_layout=Ok");
        return Ok(());
    }
    #[cfg(not(feature = "linux-elf"))]
    if extra.first().is_some_and(|mode| mode == "--dynamic-pair") {
        return Err("--dynamic-pair requires the linux-elf feature".into());
    }
    if !extra.is_empty() {
        return Err(usage.into());
    }
    let profile = profile.ok_or("the Chromium process classes require --dynamic-pair")?;
    let bytes = std::fs::read(&path).map_err(|error| format!("{path}: {error}"))?;
    let plan = parse_for_profile(&bytes, abi, profile)
        .map_err(|error| format!("{path}: profile={} abi={abi:?}: {error:?}", profile.name()))?;
    let layout = plan.profile.layout();
    let load_pages = plan.pages().count();
    let required_pages = load_pages + layout.stack_pages;
    println!("path={path}");
    println!("file_bytes={}", bytes.len());
    println!("profile={}", plan.profile.name());
    println!("abi={:?}", plan.abi);
    println!("entry={:#x}", plan.entry);
    println!("phdr={:#x}", plan.phdr_address);
    println!("image_base={:#x}", layout.image_base);
    println!("image_end={:#x}", layout.image_end);
    println!("load_pages={load_pages}");
    println!("stack_base={:#x}", layout.stack_base);
    println!("stack_pages={}", layout.stack_pages);
    println!("stack_size_hint={}", plan.stack_size_hint);
    println!("required_pages={required_pages}");
    println!("exec_pool_pages={}", layout.exec_pool_pages);
    println!("heap_base={:#x}", layout.heap_base);
    println!("heap_pages={}", layout.heap_pages);
    println!(
        "tls_memory_bytes={}",
        plan.tls().map_or(0, |tls| tls.memory_size)
    );
    check_backing(profile, required_pages, plan.stack_size_hint)
}

fn main() {
    if let Err(error) = inspect() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
