//! Immutable optional RT task policy inputs for the normal production path.
//! Presence is never silently ignored when the capability or path is absent.

use super::super::startup_catalog::load;
use std::{env, fs, path::Path};

const MANIFEST: &str = "business-realtime.bin";
const SIGNATURE: &str = "business-realtime.sig";
// Bounded copy only. The guest independently verifies the entire versioned
// 32 + 3*96 byte schema and its actual signature before task admission.
const BYTES: usize = 320;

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
    for (name, bytes) in [(MANIFEST, BYTES), (SIGNATURE, 64)] {
        fs::write(output.join(name), load(input, name, bytes, bytes))
            .expect("copy realtime task catalog input");
    }
    println!("cargo:rustc-cfg=cyxia_business_realtime");
}
