//! Immutable optional RT task policy inputs for the normal production path.
//! Presence is never silently ignored when the capability or path is absent.

use super::super::startup_catalog::load;
use std::{env, fs, path::Path};

const MANIFEST: &str = "business-realtime.bin";
const SIGNATURE: &str = "business-realtime.sig";
// Only the signed envelope size and version are selected at build time.
// The guest independently verifies every binding and the actual signature.
const V1_BYTES: usize = 32 + 3 * 96;
const V2_BYTES: usize = 32 + 4 * 96;

pub(super) fn discover(default_catalog: bool) -> bool {
    println!("cargo:rustc-check-cfg=cfg(cyxia_business_realtime)");
    let Some(directory) = env::var_os("CYXIA_STARTUP_CATALOG_DIR") else {
        return false;
    };
    let input = Path::new(&directory);
    let present = input
        .join(MANIFEST)
        .try_exists()
        .expect("realtime input metadata");
    let signed = input
        .join(SIGNATURE)
        .try_exists()
        .expect("realtime signature metadata");
    assert_eq!(
        present, signed,
        "business-realtime.bin and business-realtime.sig must be supplied together"
    );
    // Adding either optional input must invalidate a previous GENERAL build.
    println!("cargo:rerun-if-changed={}", input.display());
    if present {
        assert!(
            default_catalog,
            "realtime task assets require the normal signed startup catalog"
        );
        assert!(
            env::var_os("CARGO_FEATURE_V0303_REALTIME").is_some(),
            "realtime task assets require v0303-realtime; an RT policy cannot be silently ignored"
        );
    }
    present
}

pub(super) fn stage(input: &Path, output: &Path) {
    let manifest = load(input, MANIFEST, V1_BYTES, V2_BYTES);
    assert!(
        (manifest.len() == V1_BYTES && manifest.starts_with(b"CYXRTS01\x01\0"))
            || (manifest.len() == V2_BYTES && manifest.starts_with(b"CYXRTS02\x02\0")),
        "unsupported realtime task manifest version or length"
    );
    let signature = load(input, SIGNATURE, 64, 64);
    fs::write(output.join(MANIFEST), manifest).expect("copy realtime task policy");
    fs::write(output.join(SIGNATURE), signature).expect("copy realtime task signature");
    println!("cargo:rustc-cfg=cyxia_business_realtime");
}
