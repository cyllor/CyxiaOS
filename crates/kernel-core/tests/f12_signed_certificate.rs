//! Synthetic owner signatures exercise only the deployment parser and scope.
#[path = "../../../kernel/src/arch/aarch64/production/signed_business/window_certificate.rs"]
mod window_certificate;

use ed25519_dalek::{Signer, SigningKey};
use window_certificate::{Binding, Certificate};

const CURRENT: Binding = Binding {
    epoch: 9,
    cpu_mask: 15,
    wall_hz: 62_500_000,
    execution_hz: 1_000_000_000,
    modes: 6,
    width: 1_000,
};

fn fixture(quality: u64, floor: u64) -> (String, [u8; 32]) {
    let key = SigningKey::from_bytes(&[0x73; 32]);
    let mut bytes = b"CYXF12B1".to_vec();
    bytes.extend([1; 32]);
    bytes.extend([2; 32]);
    bytes.extend([3; 32]);
    for word in [
        9,
        15,
        62_500_000,
        1_000_000_000,
        6,
        1_000,
        2_000,
        4_000,
        100,
        floor,
        2,
        quality,
    ] {
        bytes.extend(word.to_le_bytes());
    }
    bytes.extend(key.sign(&bytes).to_bytes());
    (
        bytes.iter().map(|b| format!("{b:02x}")).collect(),
        key.verifying_key().to_bytes(),
    )
}

#[test]
fn require_intact_signature_qualified_evidence_quality_and_image() {
    let (mut record, key) = fixture(1, 900);
    let pin = "03".repeat(32);
    let verify = |r: &str| Certificate::verify(r, &pin, &key, [1; 32], [2; 32]);
    assert!(verify(&record).is_some());
    assert!(verify("").is_none());
    assert!(verify(&record[..510]).is_none());
    assert!(verify(&fixture(0, 900).0).is_none());
    assert!(verify(&fixture(1, 901).0).is_none());
    assert!(Certificate::verify(&record, &pin, &key, [4; 32], [2; 32]).is_none());
    assert!(Certificate::verify(&record, &pin, &key, [1; 32], [4; 32]).is_none());
    assert!(Certificate::verify(&record, &"04".repeat(32), &key, [1; 32], [2; 32]).is_none());
    assert!(Certificate::verify(&record, &pin, &[7; 32], [1; 32], [2; 32]).is_none());
    record.replace_range(352..354, "83"); // change only signed floor 900 -> 899
    assert!(verify(&record).is_none());
}

#[test]
fn exact_scope_clock_validity_and_bounded_opening() {
    let (record, key) = fixture(1, 900);
    let proof = Certificate::verify(&record, &"03".repeat(32), &key, [1; 32], [2; 32]).unwrap();
    for wrong in [
        Binding {
            epoch: 10,
            ..CURRENT
        },
        Binding {
            cpu_mask: 7,
            ..CURRENT
        },
        Binding {
            wall_hz: 1,
            ..CURRENT
        },
        Binding {
            execution_hz: 1,
            ..CURRENT
        },
        Binding {
            modes: 7,
            ..CURRENT
        },
        Binding {
            width: 2_000,
            ..CURRENT
        },
    ] {
        assert_eq!(proof.supply(wrong, 2_002, false), None);
    }
    assert_eq!(proof.supply(CURRENT, 1_999, true), None);
    assert_eq!(proof.supply(CURRENT, 2_001, true), None);
    assert_eq!(proof.supply(CURRENT, 3_998, false), None);
    assert_eq!(proof.supply(CURRENT, 2_098, true), Some(3_600));
    assert_eq!(proof.supply(CURRENT, 2_099, true), None);
    assert_eq!(proof.supply(CURRENT, 3_997, false), Some(3_600));
    assert_eq!(proof.supply(CURRENT, 4_000, false), None);
}
