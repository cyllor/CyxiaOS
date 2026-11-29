//! Host cross-check of the read-only Echo view against both the protected
//! broker's actual constants and the historical v4 byte layout. Reserved
//! compatibility bytes do not confer any legacy service permissions.
use core::mem::{align_of, offset_of, size_of};
use cyxia_local_echo::abi as limited;

const BROKER: &str = include_str!("../../../kernel/src/arch/aarch64/sec_n_broker.rs");

// Deliberately accept only a unique literal declaration. A missing, duplicate,
// or computed constant needs explicit review rather than a guessed value.
fn broker_constant(source: &str, name: &str) -> Result<u64, String> {
    let prefix = format!("const {name}:");
    let mut values = source.lines().filter_map(|line| {
        let line = line.split("//").next()?.trim();
        line.strip_prefix(&prefix)
    });
    let declaration = values.next().ok_or_else(|| format!("missing {name}"))?;
    if values.next().is_some() {
        return Err(format!("duplicate {name}"));
    }
    let (_, value) = declaration
        .split_once('=')
        .ok_or_else(|| format!("missing value for {name}"))?;
    let literal = value
        .trim()
        .strip_suffix(';')
        .ok_or_else(|| format!("nonliteral {name}"))?
        .replace('_', "");
    let parsed = match literal.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => literal.parse::<u64>(),
    };
    parsed.map_err(|_| format!("nonliteral {name}"))
}

fn check_broker(source: &str) -> Result<(), String> {
    let fields = [
        ("SHARED_VA", limited::SHARED_VA),
        ("SVC_MAGIC", limited::MAGIC),
        ("SVC_VERSION", limited::VERSION),
        ("PAYLOAD", limited::PAYLOAD as u64),
        ("OFF_MAGIC", offset_of!(limited::Shared, magic) as u64),
        ("OFF_VERSION", offset_of!(limited::Shared, version) as u64),
        ("OFF_OP", offset_of!(limited::Shared, op) as u64),
        ("OFF_STATUS", offset_of!(limited::Shared, status) as u64),
        ("OFF_LEN", offset_of!(limited::Shared, len) as u64),
        ("OFF_ARG0", offset_of!(limited::Shared, arg0) as u64),
        (
            "OFF_MONOTONIC_MS",
            offset_of!(limited::Shared, monotonic_ms) as u64,
        ),
        (
            "OFF_UNIX_SECONDS",
            offset_of!(limited::Shared, unix_seconds) as u64,
        ),
        (
            "OFF_BOOT_EPOCH",
            offset_of!(limited::Shared, boot_epoch) as u64,
        ),
        (
            "OFF_SERVICE_GEN",
            offset_of!(limited::Shared, service_generation) as u64,
        ),
        (
            "OFF_CONN_EPOCH",
            offset_of!(limited::Shared, connection_epoch) as u64,
        ),
        (
            "OFF_LOCAL_NODE",
            offset_of!(limited::Shared, local_node) as u64,
        ),
        (
            "OFF_PEER_NODE",
            offset_of!(limited::Shared, peer_node) as u64,
        ),
        (
            "OFF_PEER_IPV4",
            (offset_of!(limited::Shared, domains)
                + offset_of!(limited::DomainSourceView, peer_ipv4)) as u64,
        ),
        ("OFF_PAYLOAD", offset_of!(limited::Shared, payload) as u64),
        (
            "OFF_MONOTONIC_NS",
            offset_of!(limited::Shared, monotonic_ns) as u64,
        ),
        ("ST_OK", limited::OK),
        ("ST_AGAIN", limited::AGAIN),
        ("ST_EOF", limited::EOF),
        ("ST_FAILED", limited::FAILED),
    ];
    for (name, expected) in fields {
        let actual = broker_constant(source, name)?;
        if actual != expected {
            return Err(format!("{name}: broker {actual}, guest {expected}"));
        }
    }
    let bytes = broker_constant(source, "SHARED_PAGES")?
        .checked_mul(broker_constant(source, "PAGE")?)
        .ok_or_else(|| "broker shared region overflow".to_string())?;
    if bytes != limited::SHARED_BYTES as u64 {
        return Err(format!(
            "broker shared region {bytes}, guest {}",
            limited::SHARED_BYTES
        ));
    }
    Ok(())
}

#[test]
fn native_local_echo_shared_page_matches_kernel_broker_offsets() {
    check_broker(BROKER).unwrap();
}

#[test]
fn historical_v4_layout_stays_byte_exact() {
    // Fixed values independently checked against the original repr(C) ABI at
    // R13 (including sequence and domains, which lack broker constants).
    assert_eq!(size_of::<limited::Shared>(), 8192);
    assert_eq!(align_of::<limited::Shared>(), 4096);
    assert_eq!(size_of::<limited::DomainSourceView>(), 384);
    assert_eq!(align_of::<limited::DomainSourceView>(), 8);
    assert_eq!(offset_of!(limited::DomainSourceView, peer_ipv4), 240);
    macro_rules! offsets {
        ($($field:ident = $offset:expr),+ $(,)?) => {
            $(assert_eq!(offset_of!(limited::Shared, $field), $offset, stringify!($field));)+
        };
    }
    offsets!(
        magic = 0,
        version = 8,
        sequence = 16,
        op = 24,
        status = 32,
        len = 40,
        offset = 48,
        arg0 = 56,
        arg1 = 64,
        arg2 = 72,
        monotonic_ms = 80,
        unix_seconds = 88,
        boot_epoch = 96,
        service_generation = 104,
        connection_epoch = 112,
        uuid = 120,
        local_node = 136,
        peer_node = 168,
        domains = 200,
        payload = 2696,
        monotonic_ns = 6792,
    );
    assert_eq!(limited::FEEDBACK_WORDS * size_of::<u64>(), 2112);
    assert_eq!(limited::MAGIC, 0x4359_5843_4c53_3031);
    assert_eq!(limited::VERSION, 4);
    assert_eq!(limited::SHARED_VA, 0x0200_0000);
    assert_eq!(limited::SHARED_BYTES, 16384);
    assert_eq!(limited::PAYLOAD, 4096);
    assert_eq!(limited::SVC, 0x43);
}

#[test]
fn broker_drift_and_unreviewed_declarations_are_rejected() {
    assert_eq!(
        broker_constant("const X: u64 = 0x1_00; // note", "X"),
        Ok(256)
    );
    for source in [
        "// const X: u64 = 1;",
        "const X: u64 = 1 + 1;",
        "const X: u64 = 1;\nconst X: u64 = 2;",
    ] {
        assert!(broker_constant(source, "X").is_err());
    }
    let drift = BROKER.replace(
        "const OFF_PAYLOAD: u64 = 2696;",
        "const OFF_PAYLOAD: u64 = 2704;",
    );
    assert_ne!(drift, BROKER);
    assert!(
        check_broker(&drift)
            .unwrap_err()
            .starts_with("OFF_PAYLOAD:")
    );
    let drift = BROKER.replace(
        "const SHARED_PAGES: usize = 4;",
        "const SHARED_PAGES: usize = 3;",
    );
    assert_ne!(drift, BROKER);
    assert!(
        check_broker(&drift)
            .unwrap_err()
            .starts_with("broker shared region")
    );
}

// Retain protected broker receipt decoder tests independently of layout checks.
#[path = "../../../kernel/src/arch/aarch64/sec_n_broker/receipt.rs"]
mod admission_receipt;
