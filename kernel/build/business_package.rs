use super::startup_catalog::load;
use std::{env, fs, path::Path};

const MAX_ELF_BYTES: usize = 128 * 1024;

pub(super) fn build(default_catalog: bool) {
    println!("cargo:rustc-check-cfg=cfg(cyxia_business_package)");
    println!("cargo:rustc-check-cfg=cfg(cyxia_business_task_services)");
    println!("cargo:rustc-check-cfg=cfg(cyxia_group_grants)");
    println!("cargo:rustc-check-cfg=cfg(cyxia_file_owner_package)");
    println!("cargo:rustc-check-cfg=cfg(cyxia_file_read_client)");
    if !default_catalog {
        return;
    }
    let input = env::var_os("CYXIA_STARTUP_CATALOG_DIR").expect("startup catalog directory");
    let input = Path::new(&input);
    let group_grants = env::var_os("CARGO_FEATURE_V0301_SIGNED_GROUP_GRANTS").is_some() && {
        let wire = input
            .join("group-grants.bin")
            .try_exists()
            .expect("group grants");
        let sig = input
            .join("group-grants.sig")
            .try_exists()
            .expect("group signature");
        assert_eq!(wire, sig, "incomplete group-grants signature pair");
        wire
    };
    let package = input.join("business-package.elf");
    let signature = input.join("business-package.sig");
    let grants = input.join("business-task-services.bin");
    let grant_signature = input.join("business-task-services.sig");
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
    match (package.try_exists(), signature.try_exists()) {
        (Ok(false), Ok(false)) if !has_grants && !group_grants && owner_inputs == 0 => return,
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
    if group_grants {
        assert!(
            input.join("role-services.sig").is_file()
                && input.join("lifecycle-packages.sig").is_file(),
            "group grants require signed role services and lifecycle packages"
        );
        for (name, min, max) in [("group-grants.bin", 72, 792), ("group-grants.sig", 64, 64)] {
            fs::write(out.join(name), load(input, name, min, max)).expect(name);
        }
        println!("cargo:rustc-cfg=cyxia_group_grants");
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
        for (name, len) in [("file-client.bin", 64), ("file-client.sig", 64)] {
            fs::write(out.join(name), load(input, name, len, len)).expect(name);
        }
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
