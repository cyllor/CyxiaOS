// Build adapters are selected here; PC builds never invoke ARM user compilers.
#[path = "build/aarch64.rs"]
mod aarch64;
#[path = "build/os.rs"]
mod os;
#[path = "build/x86_64.rs"]
mod x86_64;

fn build_driver_manifest() {
    use std::{env, path::PathBuf, process::Command};

    for path in [
        "../crates/contracts",
        "../crates/driver-virtio",
        "../Cargo.toml",
        "../Cargo.lock",
        "../tools/cdcf_dpt.py",
        "../tools/cdcf_compiler_inputs.py",
        "../tools/elf64.py",
        "build/cdcf-policy.json",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    if env::var_os("CARGO_FEATURE_V0302_CDCF_BENCH_SELFTEST").is_some() {
        for path in [
            "src",
            "build",
            "Cargo.toml",
            "../crates",
            "../user",
            "../ports",
            "../vendor",
            "../.cargo",
            "../Cargo.toml",
            "../rust-toolchain.toml",
            "../tools/build_sources.py",
            "../tools/cdcf_benchmark_source.py",
        ] {
            println!("cargo:rerun-if-changed={path}");
        }
        let result = Command::new("python3")
            .args(["-E", "-s", "-B", "../tools/cdcf_benchmark_source.py"])
            .arg(out.join("cdcf-benchmark.sha256"))
            .status()
            .expect("fingerprint benchmark inputs");
        assert!(result.success(), "benchmark source fingerprint failed");
    }
    let result = Command::new("python3")
        .args([
            "-E",
            "-s",
            "-B",
            "../tools/cdcf_dpt.py",
            "prelink",
            "--target",
        ])
        .arg(env::var_os("TARGET").expect("Cargo kernel target"))
        .arg("--rustc")
        .arg(env::var_os("RUSTC").expect("Cargo compiler"))
        .arg("--output")
        .arg(out.join("cdcf-build.sha256"))
        .status()
        .expect("run offline CDCF input validation");
    assert!(result.success(), "CDCF driver build inputs rejected");
    println!("cargo:rustc-link-arg=--undefined=CYXIA_CDCF_BUILD_V1");
}

fn main() {
    const CONTROL_PLANE: &str = "CYXIA_CONTROL_PLANE";
    println!("cargo:rerun-if-env-changed={CONTROL_PLANE}");
    println!("cargo:rustc-check-cfg=cfg(cyxia_control_plane_disabled)");
    println!("cargo:rustc-check-cfg=cfg(cyxia_signed_resident)");
    match std::env::var(CONTROL_PLANE) {
        Err(std::env::VarError::NotPresent) => (),
        Ok(mode) if mode == "on" => (),
        Ok(mode) if mode == "off" => println!("cargo:rustc-cfg=cyxia_control_plane_disabled"),
        _ => panic!("{CONTROL_PLANE} must be on or off"),
    }
    // F02-01/G3 candidate: opt-in GENERAL-only native completion reserve.
    // Default off keeps the original signed business dispatch/settlement path
    // unchanged. The source module rejects RT/task-service/file/network
    // profiles at compile time; see signed_business/completion_supply.rs.
    const COMPLETION_SUPPLY: &str = "CYXIA_COMPLETION_SUPPLY";
    println!("cargo:rustc-check-cfg=cfg(cyxia_completion_supply)");
    println!("cargo:rerun-if-env-changed={COMPLETION_SUPPLY}");
    match std::env::var(COMPLETION_SUPPLY).as_deref() {
        Ok("1") => println!("cargo:rustc-cfg=cyxia_completion_supply"),
        Ok("0") | Err(_) => (),
        Ok(_) => panic!("{COMPLETION_SUPPLY} must be 0 or 1"),
    }
    // Also included by the standalone native user-service compilation.
    println!("cargo:rerun-if-changed=../crates/contracts/src/user_layout.rs");
    build_driver_manifest();
    match std::env::var("TARGET").as_deref() {
        Ok("aarch64-unknown-none-softfloat") => aarch64::build(),
        Ok("x86_64-unknown-none") => x86_64::build(),
        other => panic!("unsupported kernel target: {other:?}"),
    }
}
