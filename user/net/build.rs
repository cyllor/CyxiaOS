use std::env;
fn main() {
    if env::var_os("CARGO_FEATURE_GUEST").is_none() {
        return;
    }
    assert_eq!(
        env::var("TARGET").as_deref(),
        Ok("aarch64-unknown-none"),
        "the app-net guest is an EL0 AArch64 image"
    );
    let dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rerun-if-changed={dir}/linker.ld");
    println!("cargo:rustc-link-arg-bin=netconfig=-T{dir}/linker.ld");
    println!("cargo:rustc-link-arg-bin=netconfig=-zmax-page-size=4096");
}
