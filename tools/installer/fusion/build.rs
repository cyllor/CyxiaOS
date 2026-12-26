use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=firmware.c");
    println!("cargo:rerun-if-changed=mouse.h");
    println!("cargo:rerun-if-changed=../efi.h");
    println!("cargo:rerun-if-changed=artwork.c");
    println!("cargo:rerun-if-changed=src/desktop.rs");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let painter = out.join("artwork");
    assert!(
        Command::new("cc")
            .args([
                "artwork.c",
                "-O2",
                "-framework",
                "CoreText",
                "-framework",
                "CoreGraphics",
                "-framework",
                "CoreFoundation",
                "-o"
            ])
            .arg(&painter)
            .status()
            .unwrap()
            .success()
    );
    let mut alphabet: String = (' '..='~').collect();
    for ch in std::fs::read_to_string("src/desktop.rs").unwrap().chars() {
        if !ch.is_ascii() && !alphabet.contains(ch) {
            alphabet.push(ch);
        }
    }
    std::fs::write(out.join("alphabet"), &alphabet).unwrap();
    assert!(
        Command::new(&painter)
            .arg(out.join("desktop.bin"))
            .arg(&alphabet)
            .status()
            .unwrap()
            .success()
    );
    let obj = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("firmware.obj");
    assert!(
        Command::new("clang")
            .args([
                "--target=aarch64-pc-windows-msvc",
                "-Os",
                "-ffreestanding",
                "-fno-stack-protector",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                "firmware.c",
                "-o"
            ])
            .arg(&obj)
            .status()
            .expect("compile Fusion console")
            .success()
    );
    println!("cargo:rustc-link-arg={}", obj.display());
}
