use super::startup_catalog::load;
use std::{env, fs, path::Path};

#[path = "business_realtime.rs"]
mod realtime;

const MAX_ELF_BYTES: usize = 128 * 1024;

pub(super) fn build(default_catalog: bool) {
    if env::var_os("CARGO_FEATURE_V0303_BROWSER_PROFILE").is_some() {
        assert!(
            env::var_os("CARGO_FEATURE_V0303_NATIVE_FORK_VM_TRIAL").is_none(),
            "The signed V4 browser profile requires its own single-root capacity"
        );
        for input in [
            "src",
            "build",
            "Cargo.toml",
            "../crates",
            "../tools/chromium_va_layout.py",
            "../tools/chromium_browser_profile.py",
        ] {
            println!("cargo:rerun-if-changed={input}");
        }
        let output = std::path::PathBuf::from(env::var_os("OUT_DIR").unwrap());
        let status = std::process::Command::new("python3")
            .args(["-E", "-s", "-B", "../tools/chromium_browser_profile.py"])
            .arg(output.join("browser-profile.sha256"))
            .status()
            .expect("hash browser profile sources");
        assert!(status.success(), "browser input fingerprint failed");
    }
    let has_realtime = realtime::discover(default_catalog);
    // Capability is compiled by default. Package selection is independent:
    // a native-only catalog never fabricates a Linux package or a VM grant.
    println!("cargo:rerun-if-env-changed=CYXIA_LINUX_COMPAT");
    println!("cargo:rustc-check-cfg=cfg(cyxia_linux_process)");
    let capable = env::var_os("CARGO_FEATURE_V0303_LINUX_PROCESS_TRIAL").is_some();
    let enabled = match env::var("CYXIA_LINUX_COMPAT").as_deref() {
        Err(env::VarError::NotPresent) => capable,
        Ok("on") if capable => true,
        Ok("off") => false,
        _ => panic!("CYXIA_LINUX_COMPAT requires on with Linux support, or off"),
    };
    let native_owner = env::var_os("CARGO_FEATURE_V0303_NATIVE_OWNER_TRIAL").is_some();
    let dynamic_runtime = env::var_os("CARGO_FEATURE_V0303_DYNAMIC_RUNTIME_TRIAL").is_some();
    println!("cargo:rustc-check-cfg=cfg(cyxia_business_package)");
    println!("cargo:rustc-check-cfg=cfg(cyxia_mobile_roots)");
    println!("cargo:rustc-check-cfg=cfg(cyxia_business_task_services)");
    println!("cargo:rustc-check-cfg=cfg(cyxia_file_owner_package)");
    println!("cargo:rustc-check-cfg=cfg(cyxia_file_read_client)");
    if !default_catalog {
        assert!(
            !native_owner,
            "Native owner requires a signed startup catalog"
        );
        return;
    }
    let input = env::var_os("CYXIA_STARTUP_CATALOG_DIR").expect("startup catalog directory");
    let input = Path::new(&input);
    let package = input.join("business-package.elf");
    let signature = input.join("business-package.sig");
    let grants = input.join("business-task-services.bin");
    let grant_signature = input.join("business-task-services.sig");
    let linux_inputs = [
        ("linux-process.elf", 64, MAX_ELF_BYTES),
        ("linux-process.sig", 64, 64),
    ];
    let linux_count = linux_inputs
        .iter()
        .filter(|(name, _, _)| {
            input
                .join(name)
                .try_exists()
                .expect("Linux process input metadata")
        })
        .count();
    let linux_process = linux_count != 0;
    assert!(
        !linux_process || (enabled && linux_count == linux_inputs.len()),
        "Linux process assets require enabled compatibility and a complete ELF/signature pair"
    );
    let native_runtime_bytes = if env::var_os("CARGO_FEATURE_V0303_GROUP_ARENA_TRIAL").is_some() {
        256
    } else {
        128
    };
    let native_owner_inputs = [
        (
            "native-owner-runtime.bin",
            native_runtime_bytes,
            native_runtime_bytes,
        ),
        ("native-owner-runtime.sig", 64, 64),
    ];
    let native_owner_count = native_owner_inputs
        .iter()
        .filter(|(name, _, _)| {
            input
                .join(name)
                .try_exists()
                .expect("native owner runtime input metadata")
        })
        .count();
    assert!(
        (native_owner && linux_process && native_owner_count == native_owner_inputs.len())
            || (!native_owner && native_owner_count == 0),
        "Native owner assets require the explicit trial and a complete runtime/signature pair"
    );
    let file_owner = [
        ("file-owner.elf", 64, MAX_ELF_BYTES),
        ("file-owner.bin", 24, 24),
        ("file-owner.sig", 64, 64),
    ];
    let owner_inputs = file_owner
        .iter()
        .filter(|(name, _, _)| {
            input
                .join(name)
                .try_exists()
                .expect("file owner input metadata")
        })
        .count();
    assert!(
        owner_inputs == 0 || owner_inputs == file_owner.len(),
        "file owner inputs must be supplied together"
    );
    let has_file_client = match (
        input.join("file-client.bin").try_exists(),
        input.join("file-client.sig").try_exists(),
    ) {
        (Ok(false), Ok(false)) => false,
        (Ok(true), Ok(true)) if owner_inputs == file_owner.len() => true,
        _ => panic!("file client manifest and signature require the signed file-owner package"),
    };
    let max_objects = if env::var_os("CARGO_FEATURE_V0303_BROWSER_IMAGE_TRIAL").is_some() {
        8
    } else if env::var_os("CARGO_FEATURE_V0303_BROWSER_RUNTIME_TRIAL").is_some() {
        6
    } else {
        3
    };
    let dynamic_inputs = [
        ("dynamic-sdk-manifest.bin", 608, 128 + max_objects * 160),
        ("dynamic-sdk-manifest.sig", 64, 64),
    ];
    let dynamic_count = dynamic_inputs
        .iter()
        .filter(|(name, _, _)| {
            input
                .join(name)
                .try_exists()
                .expect("dynamic runtime input metadata")
        })
        .count();
    assert!(
        (dynamic_runtime
            && native_owner
            && has_file_client
            && dynamic_count == dynamic_inputs.len())
            || (!dynamic_runtime && dynamic_count == 0),
        "Dynamic SDK assets require the explicit trial, signed FILE owner/client and complete manifest/signature pair"
    );
    // Watch the directory when the optional pair is absent so adding both
    // deployment assets causes Cargo to rebuild the immutable inventory.
    println!("cargo:rerun-if-changed={}", input.display());
    let has_grants = match (grants.try_exists(), grant_signature.try_exists()) {
        (Ok(false), Ok(false)) => false,
        (Ok(true), Ok(true)) => true,
        _ => panic!(
            "business-task-services.bin and business-task-services.sig must be supplied together"
        ),
    };
    assert!(
        !linux_process || has_grants,
        "Linux package requires a signed native VM grant"
    );
    match (package.try_exists(), signature.try_exists()) {
        (Ok(false), Ok(false)) if !has_grants && owner_inputs == 0 && !has_realtime => return,
        (Ok(true), Ok(true)) => (),
        _ => panic!("business-package.elf and business-package.sig must be supplied together"),
    }
    let out = env::var_os("OUT_DIR").expect("startup build output directory");
    let out = Path::new(&out).join("startup-catalog");
    for (name, min, max) in [
        ("business-package.elf", 64, MAX_ELF_BYTES),
        ("business-package.sig", 64, 64),
    ] {
        fs::write(out.join(name), load(input, name, min, max)).expect(name);
    }
    println!("cargo:rustc-cfg=cyxia_business_package");
    // Plain, individually sealed ABI3 roots have no CPU-local service
    // dependencies. Never move an admitted periodic contract or an owner
    // with an independent VM, device, or completion reservation.
    let plain_roots = !has_grants
        && owner_inputs == 0
        && env::var_os("CARGO_FEATURE_V020_PRODUCTION_RESIDENT_NET").is_none();
    if plain_roots && !has_realtime {
        println!("cargo:rustc-cfg=cyxia_mobile_roots");
    }
    // Local service debt follows the grant, not the movable root. A pending
    // service blocks relocation in the same scheduler as a business grant.
    if plain_roots && env::var_os("CYXIA_COMPLETION_SUPPLY").is_none() {
        println!("cargo:rustc-cfg=cyxia_completion_supply");
    }
    if has_realtime {
        realtime::stage(input, &out);
    }
    if linux_process {
        println!("cargo:rustc-cfg=cyxia_linux_process");
        for (name, min, max) in linux_inputs {
            fs::write(out.join(name), load(input, name, min, max)).expect(name);
        }
    }
    if native_owner {
        for (name, min, max) in native_owner_inputs {
            fs::write(out.join(name), load(input, name, min, max)).expect(name);
        }
    }
    if dynamic_runtime {
        for (name, min, max) in dynamic_inputs {
            fs::write(out.join(name), load(input, name, min, max)).expect(name);
        }
    }
    if owner_inputs != 0 {
        assert!(
            env::var_os("CARGO_FEATURE_PROTOTYPE_MEMORY").is_some(),
            "file owner requires native FrameMeta"
        );
        for (name, min, max) in file_owner {
            fs::write(out.join(name), load(input, name, min, max)).expect(name);
        }
        println!("cargo:rustc-cfg=cyxia_file_owner_package");
    }
    if has_file_client {
        let segmented = env::var_os("CARGO_FEATURE_V0303_SEGMENTED_RUNTIME_TRIAL").is_some();
        let (min, max) = if segmented { (128, 32 * 64) } else { (64, 64) };
        let clients = load(input, "file-client.bin", min, max);
        assert_eq!(clients.len() % 64, 0, "partial FILE client grant");
        let signatures = load(input, "file-client.sig", clients.len(), clients.len());
        fs::write(out.join("file-client.bin"), clients).expect("file-client.bin");
        fs::write(out.join("file-client.sig"), signatures).expect("file-client.sig");
        println!("cargo:rustc-cfg=cyxia_file_read_client");
    }
    if has_grants {
        assert!(
            env::var_os("CARGO_FEATURE_PROTOTYPE_MEMORY").is_some(),
            "business task services require native FrameMeta"
        );
        for (name, len) in [
            ("business-task-services.bin", 32),
            ("business-task-services.sig", 64),
        ] {
            fs::write(out.join(name), load(input, name, len, len)).expect(name);
        }
        println!("cargo:rustc-cfg=cyxia_business_task_services");
    }
}
