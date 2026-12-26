use std::{env, path::PathBuf, process::Command};
fn desktop_trial() -> bool {
    env::var_os("CARGO_FEATURE_V0303_DESKTOP_CHROME_SELFTEST").is_some()
}
fn catalog_budget() -> usize {
    if desktop_trial() {
        return 238 * 1024 * 1024;
    }
    if env::var_os("CARGO_FEATURE_LARGE_MEMORY").is_some() {
        52 * 1024 * 1024
    } else {
        48 * 1024 * 1024
    }
}
fn checked(cmd: &mut Command) {
    let status = cmd.status().expect("cannot run user toolchain");
    assert!(status.success(), "user image build failed");
}
fn assets(directory: &std::path::Path, paths: &mut Vec<PathBuf>) {
    if !directory.exists() {
        return;
    }
    for entry in std::fs::read_dir(directory).expect("read rootfs directory") {
        let entry = entry.expect("read rootfs entry");
        let kind = entry.file_type().expect("rootfs file type");
        assert!(
            !kind.is_symlink(),
            "rootfs boot catalog cannot follow symlinks"
        );
        if kind.is_dir() {
            assets(&entry.path(), paths);
        } else {
            assert!(kind.is_file(), "rootfs must contain regular files");
            paths.push(entry.path());
        }
    }
}
#[path = "business_package.rs"]
mod business_package;
#[path = "network_deployment.rs"]
mod network_deployment;
#[path = "role_services.rs"]
mod role_services;
#[path = "startup_catalog.rs"]
mod startup_catalog;
#[path = "v0199_roles.rs"]
mod v0199_roles;

pub fn build() {
    if env::var_os("CARGO_FEATURE_FUSION_SESSION").is_some() {
        assert!(
            env::var_os("CYXIA_STARTUP_CATALOG_DIR").is_none(),
            "do not mix signed deployment inputs with the development session"
        );
    }
    let default_catalog = startup_catalog::build();
    business_package::build(default_catalog);
    network_deployment::build(default_catalog);
    network_deployment::app_net_inputs();
    role_services::build(default_catalog);
    if default_catalog
        || env::var_os("CARGO_FEATURE_V0199_CONTROL_BRINGUP").is_some()
        || env::var_os("CARGO_FEATURE_V0199_EPOCH_DISK_SELFTEST").is_some()
        || env::var_os("CARGO_FEATURE_V020_PRODUCTION_DIAGNOSTIC").is_some()
    {
        v0199_roles::build(default_catalog);
    }
    println!("cargo:rerun-if-env-changed=CYXIA_RUST_EGL_PROBE_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_RUST_REACTOR_PROBE_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_SMITHAY_PROBE_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_SMITHAY_WAYLAND_PROBE_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_SMITHAY_WAYLAND_CLIENT_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_SMITHAY_XDG_PROBE_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_SMITHAY_XDG_CLIENT_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_SMITHAY_MULTI_PROBE_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_SMITHAY_MULTI_CLIENT_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_SMITHAY_INTERACTIVE_PROBE_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_SMITHAY_INTERACTIVE_CLIENT_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_SMITHAY_RESIZE_PROBE_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_SMITHAY_RESIZE_CLIENT_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_SMITHAY_DYNAMIC_PROBE_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_SMITHAY_DYNAMIC_CLIENT_ELF");
    if env::var_os("CARGO_FEATURE_FUSION_RESIDENT").is_some()
        || env::var_os("CARGO_FEATURE_FUSION_SESSION").is_some()
    {
        println!("cargo:rustc-link-arg=--defsym=__fusion=1");
    }
    if env::var_os("CARGO_FEATURE_FUSION_COSMIC").is_some() {
        assert!(env::var_os("CYXIA_STARTUP_CATALOG_DIR").is_none());
        println!("cargo:rustc-link-arg=--defsym=__fusion_cosmic=1");
    }
    if desktop_trial() {
        println!("cargo:rustc-link-arg=--defsym=__desktop_trial=1");
    }
    println!("cargo:rerun-if-changed=linker/aarch64.ld");
    println!(
        "cargo:rustc-link-arg=-T{}/linker/aarch64.ld",
        env::var("CARGO_MANIFEST_DIR").unwrap()
    );
    if env::var_os("CARGO_FEATURE_V020_EL1_KASLR").is_some() {
        for arg in [
            "-pie",
            "-znotext",
            "--no-dynamic-linker",
            "--apply-dynamic-relocs",
        ] {
            println!("cargo:rustc-link-arg={arg}");
        }
    }
    println!("cargo:rerun-if-changed=../user");
    println!("cargo:rerun-if-env-changed=CYXIA_CC");
    println!("cargo:rerun-if-env-changed=CYXIA_PORTED_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_EGL_PROBE_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_WAYLAND_SHM_PROBE_ELF");
    println!("cargo:rerun-if-env-changed=CYXIA_CONTROL_FAULT");
    if env::var_os("CARGO_FEATURE_AI_CONTROL_SELFTEST").is_some() {
        let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("..");
        for path in [
            "user/control-service",
            "crates/control-model",
            "ports/control-service",
        ] {
            println!("cargo:rerun-if-changed={}", root.join(path).display());
        }
        let out = PathBuf::from(env::var("OUT_DIR").unwrap());
        let fault = env::var("CYXIA_CONTROL_FAULT").unwrap_or_else(|_| "none".into());
        assert!(
            ["none", "hang", "bad-mask", "snapshot-write", "model-write"].contains(&fault.as_str()),
            "invalid test fault"
        );
        let mut cmd = Command::new(env::var("RUSTC").unwrap());
        cmd.arg(root.join("user/control-service/main.rs"))
            .args([
                "--edition=2024",
                "--target",
                "aarch64-unknown-none-softfloat",
                "--crate-name",
                "cyxia_control_service",
                "-C",
                "opt-level=2",
                "-C",
                "panic=abort",
                "-C",
                "relocation-model=static",
                "-C",
                "overflow-checks=yes",
                "-C",
                "link-arg=--build-id=none",
                "-C",
                "link-arg=-zmax-page-size=4096",
                "-A",
                "dead_code",
            ])
            .arg("--cfg")
            .arg(format!("service_fault=\"{fault}\""))
            .arg("-C")
            .arg(format!(
                "link-arg=-T{}",
                root.join("user/control-service/linker.ld").display()
            ))
            .arg("-o")
            .arg(out.join("control-service.elf"));
        checked(&mut cmd);
        let mode = ["none", "hang", "bad-mask", "snapshot-write", "model-write"]
            .iter()
            .position(|v| *v == fault)
            .unwrap();
        std::fs::write(out.join("control-mode.rs"), mode.to_string()).unwrap();
    }
    if env::var_os("CARGO_FEATURE_MODEL_V13_SELFTEST").is_some() {
        let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("..");
        for path in [
            "user/prototype-control",
            "crates/prototype/src/model.rs",
            "ports/prototype",
        ] {
            println!("cargo:rerun-if-changed={}", root.join(path).display());
        }
        let out = PathBuf::from(env::var("OUT_DIR").unwrap());
        checked(
            Command::new(env::var("RUSTC").unwrap())
                .arg(root.join("user/prototype-control/main.rs"))
                .args([
                    "--edition=2024",
                    "--target",
                    "aarch64-unknown-none-softfloat",
                    "--crate-name",
                    "cyxia_prototype_control",
                    "-C",
                    "opt-level=2",
                    "-C",
                    "strip=debuginfo",
                    "-C",
                    "panic=abort",
                    "-C",
                    "relocation-model=static",
                    "-C",
                    "overflow-checks=yes",
                    "-C",
                    "link-arg=--build-id=none",
                    "-C",
                    "link-arg=-zmax-page-size=4096",
                    "-A",
                    "dead_code",
                ])
                .arg("-C")
                .arg(format!(
                    "link-arg=-T{}",
                    root.join("user/prototype-control/linker.ld").display()
                ))
                .arg("-o")
                .arg(out.join("prototype-control.elf")),
        );
    }
    if env::var_os("CARGO_FEATURE_PROTOTYPE_RUNTIME").is_some() {
        let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("..");
        for path in [
            "user/prototype-runtime",
            "crates/contracts/src",
            "crates/prototype/src/boot_model.rs",
            "crates/prototype/src/learning/seed.rs",
            "crates/prototype/src/model.rs",
            "crates/prototype/src/features.rs",
            "crates/prototype/src/policy_wire.rs",
            "crates/prototype/src/domains/types.rs",
            "ports/prototype",
        ] {
            println!("cargo:rerun-if-changed={}", root.join(path).display());
        }
        println!("cargo:rerun-if-env-changed=CYXIA_RUNTIME_FAULT");
        let fault = env::var("CYXIA_RUNTIME_FAULT").unwrap_or_else(|_| "none".into());
        assert!(
            ["none", "hang-once", "no-stop-ack"].contains(&fault.as_str()),
            "invalid runtime fault"
        );
        let out = PathBuf::from(env::var("OUT_DIR").unwrap());
        std::fs::write(
            out.join("runtime-fault.rs"),
            match fault.as_str() {
                "hang-once" => "1",
                "no-stop-ack" => "2",
                _ => "0",
            },
        )
        .unwrap();
        let rustc = env::var("RUSTC").unwrap();
        let contracts = out.join("libcyxia_contracts.rlib");
        checked(
            Command::new(&rustc)
                .arg(root.join("crates/contracts/src/lib.rs"))
                .args([
                    "--edition=2024",
                    "--target",
                    "aarch64-unknown-none-softfloat",
                    "--crate-name",
                    "cyxia_contracts",
                    "--crate-type=rlib",
                    "-C",
                    "opt-level=2",
                    "-C",
                    "panic=abort",
                    "-C",
                    "overflow-checks=yes",
                    "-o",
                ])
                .arg(&contracts),
        );
        checked(
            Command::new(rustc)
                .arg(root.join("user/prototype-runtime/main.rs"))
                .arg("--extern")
                .arg(format!("cyxia_contracts={}", contracts.display()))
                .args([
                    "--edition=2024",
                    "--target",
                    "aarch64-unknown-none-softfloat",
                    "--crate-name",
                    "cyxia_prototype_runtime",
                    "-C",
                    "opt-level=2",
                    "-C",
                    "strip=debuginfo",
                    "-C",
                    "panic=abort",
                    "-C",
                    "relocation-model=static",
                    "-C",
                    "overflow-checks=yes",
                    "-C",
                    "link-arg=--build-id=none",
                    "-C",
                    "link-arg=-zmax-page-size=4096",
                    "-A",
                    "dead_code",
                ])
                .arg("-C")
                .arg(format!(
                    "link-arg=-T{}",
                    root.join("user/prototype-runtime/linker.ld").display()
                ))
                .arg("-o")
                .arg(out.join("prototype-runtime.elf")),
        );
    }
    if env::var_os("CARGO_FEATURE_SELFTEST").is_some() {
        return;
    }
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../user");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    if env::var_os("CARGO_FEATURE_PORTED").is_some() {
        println!("cargo:rerun-if-env-changed=CYXIA_SYSROOT");
        let directory = env::var_os("CYXIA_SYSROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("../artifacts/sysroot/aarch64-musl"));
        let mut catalog = String::from("const PORTED: &[(&str, &str, &[u8])] = &[\n");
        let mut executable_paths = Vec::new();
        let mut total = 0usize;
        let wayland = env::var_os("CARGO_FEATURE_V0303_BROWSER_WAYLAND_SELFTEST").is_some();
        let desktop_clients = [
            "dbus-daemon",
            "dbus-send",
            "cosmic-session",
            "cosmic-panel",
            "cosmic-bg",
            "cosmic-settings-daemon",
            "cosmic-notifications",
            "cosmic-applet-time",
            "cosmic-applet-workspaces",
            "cosmic-applet-network",
            "cyxia-nm-shim",
            "netstate-probe",
            "chromium-launcher",
        ];
        for name in [
            "probe",
            "cosmic-comp",
            "wayland-client-probe",
            "bash",
            "bash-probe",
            "sshd",
            "sshd-session",
            "sshd-auth",
            "ssh-keygen",
            "sftp-server",
            "openssh-probe",
            "xau-probe",
            "x11-probe",
            "x11-inspect",
            "socket-probe",
            "signal-probe",
            "desktop-api-probe",
            "pipe-probe",
            "file-probe",
            "clock-probe",
            "event-probe",
            "timerfd-probe",
            "edge-probe",
            "rust-reactor-probe",
            "smithay-probe",
            "smithay-wayland-probe",
            "smithay-wayland-client",
            "smithay-xdg-probe",
            "smithay-xdg-client",
            "smithay-multi-probe",
            "smithay-multi-client",
            "smithay-interactive-probe",
            "smithay-interactive-client",
            "smithay-resize-probe",
            "smithay-resize-client",
            "smithay-dynamic-probe",
            "smithay-dynamic-client",
            "fd-share-probe",
            "scm-probe",
            "memfd-probe",
            "egl-probe",
            "rust-egl-probe",
            "rust-std-probe",
            "wayland-probe",
            "wayland-shm-probe",
            "xkbcommon-probe",
            "cyxia-save",
            "cyxia-terminal",
            "cyxia-sh",
            "pty-probe",
            "job-control-probe",
            "signal-unwind-probe",
            "termios-edit-probe",
            "thread-probe",
            "glib-spawn-probe",
            "spawn-probe",
            "xorg",
            "twm",
            "openbox",
            "gtk-probe",
            "pcmanfm",
            "lxpanel",
        ]
        .into_iter()
        .chain(desktop_clients.into_iter().filter(|_| desktop_trial()))
        {
            let wayland_program = matches!(name, "cosmic-comp" | "wayland-client-probe")
                || desktop_trial() && desktop_clients.contains(&name);
            // Never pull the X server/window manager from a reused SDK into a
            // Wayland trial. The control probe is a distinct executable.
            if wayland && !wayland_program && name != "probe" || !wayland && wayland_program {
                continue;
            }
            let openbox = env::var_os("CARGO_FEATURE_OPENBOX").is_some();
            if matches!(name, "smithay-dynamic-probe" | "smithay-dynamic-client")
                && env::var_os("CARGO_FEATURE_SMITHAY_DYNAMIC_PROBE").is_none()
            {
                continue;
            }
            if matches!(name, "smithay-resize-probe" | "smithay-resize-client")
                && env::var_os("CARGO_FEATURE_SMITHAY_RESIZE_PROBE").is_none()
            {
                continue;
            }
            if matches!(
                name,
                "smithay-interactive-probe" | "smithay-interactive-client"
            ) && env::var_os("CARGO_FEATURE_SMITHAY_INTERACTIVE_PROBE").is_none()
            {
                continue;
            }
            if matches!(name, "smithay-multi-probe" | "smithay-multi-client")
                && env::var_os("CARGO_FEATURE_SMITHAY_MULTI_PROBE").is_none()
            {
                continue;
            }
            if matches!(name, "smithay-xdg-probe" | "smithay-xdg-client")
                && env::var_os("CARGO_FEATURE_SMITHAY_XDG_PROBE").is_none()
            {
                continue;
            }
            if matches!(name, "smithay-wayland-probe" | "smithay-wayland-client")
                && env::var_os("CARGO_FEATURE_SMITHAY_WAYLAND_PROBE").is_none()
            {
                continue;
            }
            if name == "smithay-probe" && env::var_os("CARGO_FEATURE_SMITHAY_PROBE").is_none() {
                continue;
            }
            if name == "rust-egl-probe" && env::var_os("CARGO_FEATURE_RUST_EGL_PROBE").is_none() {
                continue;
            }
            if name == "rust-reactor-probe"
                && env::var_os("CARGO_FEATURE_RUST_REACTOR_PROBE").is_none()
            {
                continue;
            }
            if name == "egl-probe" && env::var_os("CARGO_FEATURE_MESA_PROBE").is_none() {
                continue;
            }
            if name == "wayland-shm-probe"
                && env::var_os("CARGO_FEATURE_WAYLAND_SHM_PROBE").is_none()
            {
                continue;
            }
            if name == "glib-spawn-probe" && env::var_os("CARGO_FEATURE_SPAWN_TEST").is_none() {
                continue;
            }
            if name == "gtk-probe" && env::var_os("CARGO_FEATURE_GTK").is_none() {
                continue;
            }
            if name == "pcmanfm" && env::var_os("CARGO_FEATURE_PCMANFM").is_none() {
                continue;
            }
            if name == "lxpanel" && env::var_os("CARGO_FEATURE_LXPANEL").is_none() {
                continue;
            }
            if (name == "twm" && openbox) || (name == "openbox" && !openbox) {
                continue;
            }
            let image = if wayland_program
                || matches!(
                    name,
                    "bash"
                        | "bash-probe"
                        | "sshd"
                        | "sshd-session"
                        | "sshd-auth"
                        | "ssh-keygen"
                        | "sftp-server"
                        | "openssh-probe"
                ) {
                let variable = format!("CYXIA_{}_ELF", name.replace('-', "_").to_uppercase());
                println!("cargo:rerun-if-env-changed={variable}");
                let selected = env::var_os(variable);
                if let (true, Some(path)) = (wayland_program, selected.as_ref()) {
                    assert!(
                        PathBuf::from(path).is_file(),
                        "requested Wayland ELF is missing: {name}"
                    );
                }
                selected
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join(format!("{name}.elf")))
            } else if name == "wayland-shm-probe" {
                env::var_os("CYXIA_WAYLAND_SHM_PROBE_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("wayland-shm-probe.elf"))
            } else if name == "smithay-wayland-probe" {
                env::var_os("CYXIA_SMITHAY_WAYLAND_PROBE_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("smithay-wayland-probe.elf"))
            } else if name == "smithay-wayland-client" {
                env::var_os("CYXIA_SMITHAY_WAYLAND_CLIENT_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("smithay-wayland-client.elf"))
            } else if name == "smithay-xdg-probe" {
                env::var_os("CYXIA_SMITHAY_XDG_PROBE_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("smithay-xdg-probe.elf"))
            } else if name == "smithay-xdg-client" {
                env::var_os("CYXIA_SMITHAY_XDG_CLIENT_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("smithay-xdg-client.elf"))
            } else if name == "smithay-multi-probe" {
                env::var_os("CYXIA_SMITHAY_MULTI_PROBE_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("smithay-multi-probe.elf"))
            } else if name == "smithay-multi-client" {
                env::var_os("CYXIA_SMITHAY_MULTI_CLIENT_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("smithay-multi-client.elf"))
            } else if name == "smithay-probe" {
                env::var_os("CYXIA_SMITHAY_PROBE_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("smithay-probe.elf"))
            } else if name == "smithay-dynamic-probe" {
                env::var_os("CYXIA_SMITHAY_DYNAMIC_PROBE_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("smithay-dynamic-probe.elf"))
            } else if name == "smithay-dynamic-client" {
                env::var_os("CYXIA_SMITHAY_DYNAMIC_CLIENT_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("smithay-dynamic-client.elf"))
            } else if name == "smithay-resize-probe" {
                env::var_os("CYXIA_SMITHAY_RESIZE_PROBE_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("smithay-resize-probe.elf"))
            } else if name == "smithay-resize-client" {
                env::var_os("CYXIA_SMITHAY_RESIZE_CLIENT_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("smithay-resize-client.elf"))
            } else if name == "smithay-interactive-probe" {
                env::var_os("CYXIA_SMITHAY_INTERACTIVE_PROBE_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("smithay-interactive-probe.elf"))
            } else if name == "smithay-interactive-client" {
                env::var_os("CYXIA_SMITHAY_INTERACTIVE_CLIENT_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("smithay-interactive-client.elf"))
            } else if name == "rust-reactor-probe" {
                env::var_os("CYXIA_RUST_REACTOR_PROBE_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("rust-reactor-probe.elf"))
            } else if name == "rust-egl-probe" {
                env::var_os("CYXIA_RUST_EGL_PROBE_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("rust-egl-probe.elf"))
            } else if name == "egl-probe" {
                env::var_os("CYXIA_EGL_PROBE_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("egl-probe.elf"))
            } else if name == "probe" {
                env::var_os("CYXIA_PORTED_ELF")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| directory.join("probe.elf"))
            } else {
                directory.join(if name == "xorg" {
                    "Xcyxia.elf".to_owned()
                } else {
                    format!("{name}.elf")
                })
            };
            println!("cargo:rerun-if-changed={}", image.display());
            assert!(
                !matches!(
                    name,
                    "openbox"
                        | "gtk-probe"
                        | "pcmanfm"
                        | "lxpanel"
                        | "glib-spawn-probe"
                        | "egl-probe"
                        | "rust-egl-probe"
                        | "rust-reactor-probe"
                        | "smithay-probe"
                        | "smithay-wayland-probe"
                        | "smithay-wayland-client"
                        | "smithay-xdg-probe"
                        | "smithay-xdg-client"
                        | "smithay-multi-probe"
                        | "smithay-multi-client"
                        | "smithay-interactive-probe"
                        | "smithay-interactive-client"
                        | "smithay-resize-probe"
                        | "smithay-resize-client"
                        | "smithay-dynamic-probe"
                        | "smithay-dynamic-client"
                        | "wayland-shm-probe"
                ) || image.is_file(),
                "requested desktop feature requires its target ELF: use tools/build_openbox.py, tools/build_gtk_foundation.py, tools/build_pcmanfm.py or tools/build_lxpanel.py first"
            );
            if name != "probe" && !image.exists() {
                continue;
            }
            let bytes = std::fs::read(&image)
                .expect("build the target sysroot/probe first: tools/build_sysroot.py");
            if wayland {
                assert!(
                    bytes.get(..7) == Some(b"\x7fELF\x02\x01\x01")
                        && bytes.get(16..20) == Some(&[2, 0, 183, 0]),
                    "Wayland trial requires a native AArch64 ELF64 ET_EXEC: {name}"
                );
            }
            total = total.checked_add(bytes.len()).expect("catalog overflow");
            assert!(
                total <= catalog_budget(),
                "ported catalog exceeds selected boot budget"
            );
            std::fs::write(out.join(format!("{name}.elf")), bytes).expect("copy ported ELF");
            catalog.push_str(&format!("({name:?}, \"/bin/{name}\", include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{name}.elf\"))),\n"));
            executable_paths.push(format!("/bin/{name}"));
        }
        catalog.push_str("];\n");
        catalog.push_str("const ROOT_FILES: &[(&str, &[u8])] = &[\n");
        // Publish the very same immutable executable bytes through the VFS.
        // PATH lookup and directory enumeration see real stat/access entries;
        // no second ELF image or mutable shadow file is embedded.
        for (index, path) in executable_paths.iter().enumerate() {
            catalog.push_str(&format!("({path:?}, PORTED[{index}].2),\n"));
        }
        let rootfs = directory.join("rootfs");
        println!("cargo:rerun-if-changed={}", rootfs.display());
        let mut files = Vec::new();
        assets(&rootfs, &mut files);
        files.sort();
        assert!(
            files.len() + executable_paths.len() <= if desktop_trial() { 256 } else { 128 },
            "boot rootfs catalog capacity exceeded"
        );
        for (i, path) in files.iter().enumerate() {
            let name = format!("/{}", path.strip_prefix(&rootfs).unwrap().to_str().unwrap());
            assert!(name.len() < 96, "rootfs path exceeds guest path capacity");
            let bytes = std::fs::read(path).expect("read rootfs asset");
            total = total.checked_add(bytes.len()).expect("rootfs overflow");
            assert!(
                total <= catalog_budget(),
                "combined boot catalog exceeds selected budget"
            );
            std::fs::write(out.join(format!("asset-{i}")), bytes).expect("copy rootfs asset");
            catalog.push_str(&format!(
                "({name:?}, include_bytes!(concat!(env!(\"OUT_DIR\"), \"/asset-{i}\"))),\n"
            ));
        }
        catalog.push_str("];\n");
        std::fs::write(out.join("ported_catalog.rs"), catalog).expect("write ported catalog");
    }
    let cc = env::var("CYXIA_CC").unwrap_or_else(|_| "clang".into());
    let file_bytes = if env::var_os("CARGO_FEATURE_FULL_OS").is_some() {
        8192
    } else {
        4096
    };
    let mut objects = Vec::new();
    for src in ["start.S", "libc.c", "demo.c"] {
        let obj = out.join(format!("{src}.o"));
        checked(
            Command::new(&cc)
                .args([
                    "--target=aarch64-none-elf",
                    "-ffreestanding",
                    "-fno-builtin",
                    "-fno-stack-protector",
                    "-mgeneral-regs-only",
                    "-fno-pic",
                    "-O2",
                    "-g",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-c",
                ])
                .arg(format!("-DCYXIA_FILE_BYTES={file_bytes}"))
                .arg("-I")
                .arg(root.join("include"))
                .arg(root.join("src").join(src))
                .arg("-o")
                .arg(&obj),
        );
        objects.push(obj);
    }
    let rustc = env::var("RUSTC").unwrap();
    let sysroot = Command::new(&rustc)
        .args(["--print", "sysroot"])
        .output()
        .unwrap();
    assert!(sysroot.status.success());
    let lld = PathBuf::from(String::from_utf8(sysroot.stdout).unwrap().trim())
        .join("lib/rustlib")
        .join(env::var("HOST").unwrap())
        .join("bin/rust-lld");
    if env::var_os("CARGO_FEATURE_FUSION_SESSION").is_some() {
        let obj = out.join("session.o");
        checked(
            Command::new(&cc)
                .args([
                    "--target=aarch64-none-elf",
                    "-ffreestanding",
                    "-fno-builtin",
                    "-fno-stack-protector",
                    "-mgeneral-regs-only",
                    "-fno-pic",
                    "-Os",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-c",
                ])
                .arg(root.join("fusion/session.c"))
                .arg("-o")
                .arg(&obj),
        );
        checked(
            Command::new(&lld)
                .args([
                    "-flavor",
                    "gnu",
                    "-m",
                    "aarch64elf",
                    "--oformat=binary",
                    "-T",
                ])
                .arg(root.join("fusion/session.ld"))
                .arg(obj)
                .arg("-o")
                .arg(out.join("session.bin")),
        );
    }
    checked(
        Command::new(lld)
            .args([
                "-flavor",
                "gnu",
                "-m",
                "aarch64elf",
                "-z",
                "max-page-size=4096",
                "-T",
            ])
            .arg(root.join("linker.ld"))
            .args(objects)
            .arg("-o")
            .arg(out.join("posix-demo.elf")),
    );
    checked(
        Command::new(rustc)
            .arg(root.join("rust/services.rs"))
            .args(if env::var_os("CARGO_FEATURE_LARGE_MEMORY").is_some() {
                vec!["--cfg", "cyxia_large_memory"]
            } else {
                vec![]
            })
            .args([
                "--edition=2024",
                "--target=aarch64-unknown-none-softfloat",
                "-C",
                "panic=abort",
                "-C",
                "opt-level=s",
                "-C",
                "relocation-model=static",
                "-C",
                "link-arg=-zmax-page-size=4096",
                "-D",
                "warnings",
            ])
            .arg("-C")
            .arg(format!("link-arg=-T{}", root.join("linker.ld").display()))
            .arg("-o")
            .arg(out.join("native-services.elf")),
    );
}
