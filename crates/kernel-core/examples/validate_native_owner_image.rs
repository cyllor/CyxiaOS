//! Validate and stage an actual signed-static ELF input on the host.
//! This checks production parser/stager behavior; it never claims EL0 execution.
#[cfg(feature = "v0303-native-owner-trial")]
fn main() {
    use cyxia_kernel_core::control_plane::pie_image_v0199::PieImage;
    use sha2::{Digest, Sha256};
    let path = std::env::args()
        .nth(1)
        .expect("supply the actual model-2 ELF path");
    let input = std::fs::read(path).unwrap();
    let image =
        PieImage::parse_verified_native_owner(&input, Sha256::digest(&input).into(), 2).unwrap();
    for base in [0x4000_0000u64, 0x5000_0000] {
        let mut memory = vec![0xa5; 64 * 1024];
        image
            .stage_native_owner_image(&mut memory, base, base, base + 65536)
            .unwrap();
        for offset in (0..memory.len()).step_by(4096) {
            let mut page = [0x55; 4096];
            image
                .restore_native_owner_page(offset, base, &mut page)
                .unwrap();
            assert_eq!(&memory[offset..offset + 4096], &page);
        }
        let mut tls = [0xa5; 4096];
        assert_eq!(
            image
                .initialize_native_tls(&mut tls, base + 0x20000)
                .unwrap(),
            base + 0x20000
        );
        assert!(tls[..16].iter().all(|byte| *byte == 0));
    }
    println!("actual native-owner model-2 ELF parser, TLS and relocation restoration: PASS");
}
#[cfg(not(feature = "v0303-native-owner-trial"))]
fn main() {
    eprintln!("enable v0303-native-owner-trial to validate this separate execution model");
    std::process::exit(2);
}
