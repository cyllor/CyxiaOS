use super::*;

fn put(bytes: &mut [u8; WIRE_LEN], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

#[test]
fn reference_roundtrip() {
    let reference = NetworkProfile::reference();
    let wire = reference.to_wire();
    assert_eq!(NetworkProfile::parse(&wire), Ok(reference));
    assert_eq!(&wire[0..8], b"CYXNP01C");
    assert_eq!(&wire[8..16], &1u64.to_le_bytes());
    assert_eq!(&wire[16..20], &[10, 0, 2, 15]);
    assert_eq!(wire[20], 24);
    assert_eq!(&wire[21..24], &[0; 3]);
    assert_eq!(&wire[24..28], &[10, 0, 2, 2]);
    assert_eq!(&wire[28..30], &16u16.to_le_bytes());
    assert_eq!(&wire[30..32], &4u16.to_le_bytes());
    assert_eq!(&wire[32..34], &32u16.to_le_bytes());
    assert_eq!(&wire[34..36], &[0; 2]);
    assert_eq!(&wire[36..40], &16384u32.to_le_bytes());
    assert_eq!(&wire[40..44], &[10, 0, 2, 2]);
    assert_eq!(&wire[44..46], &7u16.to_le_bytes());
    assert_eq!(wire[46], 0);
    assert_eq!(&wire[47..64], &[0; 17]);
}

#[test]
fn dhcp_reference_roundtrip() {
    let dhcp = NetworkProfile::reference_dhcp();
    let wire = dhcp.to_wire();
    assert_eq!(NetworkProfile::parse(&wire), Ok(dhcp));
    assert_eq!(wire[46], ADDRESS_MODE_DHCP);
    assert_eq!(&wire[16..28], &[0; 12]);
    assert_eq!(dhcp.egress_ip, [10, 0, 2, 2]);
    assert_eq!(dhcp.egress_port, 7);
}

#[test]
fn rejects_bad_magic_length_reserved() {
    let good = NetworkProfile::reference().to_wire();
    assert_eq!(NetworkProfile::parse(&good[..63]), Err(Error::Invalid));
    let mut long = [0u8; 65];
    long[..64].copy_from_slice(&good);
    assert_eq!(NetworkProfile::parse(&long), Err(Error::Invalid));
    for at in [0usize, 7, 21, 23, 34, 35, 47, 63] {
        let mut bad = good;
        bad[at] ^= 0x40;
        assert_eq!(
            NetworkProfile::parse(&bad),
            Err(Error::Invalid),
            "byte {at}"
        );
    }
    let mut zero_epoch = good;
    put(&mut zero_epoch, 8, &0u64.to_le_bytes());
    assert_eq!(NetworkProfile::parse(&zero_epoch), Err(Error::Invalid));
}

#[test]
fn rejects_over_reference_capacity() {
    let good = NetworkProfile::reference().to_wire();
    for (at, value) in [
        (28usize, 17u16.to_le_bytes().to_vec()),
        (28, 0u16.to_le_bytes().to_vec()),
        (30, 5u16.to_le_bytes().to_vec()),
        (32, 33u16.to_le_bytes().to_vec()),
        (32, 0u16.to_le_bytes().to_vec()),
        (36, 16385u32.to_le_bytes().to_vec()),
        (36, 0u32.to_le_bytes().to_vec()),
    ] {
        let mut bad = good;
        put(&mut bad, at, &value);
        assert_eq!(
            NetworkProfile::parse(&bad),
            Err(Error::Capacity),
            "offset {at}"
        );
    }
}

#[test]
fn application_slice_preserves_smaller_d12_source_and_buffer_limits() {
    let profile = NetworkProfile {
        source_limit: 1,
        conn_buffer_bytes: 64,
        ..NetworkProfile::reference()
    };
    assert_eq!(NetworkProfile::parse(&profile.to_wire()), Ok(profile));
}

#[test]
fn rejects_bad_ipv4() {
    let good = NetworkProfile::reference().to_wire();
    for (at, value) in [
        (16usize, [255u8, 255, 255, 255].to_vec()),
        (16, [0, 0, 0, 0].to_vec()),
        (16, [127, 0, 0, 1].to_vec()),
        (16, [10, 0, 2, 255].to_vec()),
        (20, [31].to_vec()),
        (20, [0].to_vec()),
        (24, [10, 0, 3, 2].to_vec()),
        (24, [10, 0, 2, 15].to_vec()),
        (40, [224, 0, 0, 1].to_vec()),
        (44, 0u16.to_le_bytes().to_vec()),
    ] {
        let mut bad = good;
        put(&mut bad, at, &value);
        assert_eq!(
            NetworkProfile::parse(&bad),
            Err(Error::Invalid),
            "offset {at}"
        );
    }
}

#[test]
fn rejects_unknown_address_mode() {
    let mut bad = NetworkProfile::reference().to_wire();
    bad[46] = 2;
    assert_eq!(NetworkProfile::parse(&bad), Err(Error::Invalid));
}

#[test]
fn rejects_dhcp_with_static_fields() {
    let good = NetworkProfile::reference_dhcp().to_wire();
    for (at, value) in [(16usize, 10u8), (20, 24), (24, 10)] {
        let mut bad = good;
        bad[at] = value;
        assert_eq!(
            NetworkProfile::parse(&bad),
            Err(Error::Invalid),
            "offset {at}"
        );
    }
}

#[test]
fn zero_egress_means_deny_all() {
    let profile = NetworkProfile {
        egress_ip: [0; 4],
        egress_port: 0,
        ..NetworkProfile::reference()
    };
    let parsed = NetworkProfile::parse(&profile.to_wire()).unwrap();
    assert!(!parsed.egress_allows([0, 0, 0, 0], 0));
    assert!(!parsed.egress_allows([10, 0, 2, 2], 7));
    let reference = NetworkProfile::reference();
    assert!(reference.egress_allows([10, 0, 2, 2], 7));
    assert!(!reference.egress_allows([10, 0, 2, 2], 8));
    assert!(!reference.egress_allows([10, 0, 2, 3], 7));
}
