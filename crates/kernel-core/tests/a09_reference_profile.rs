#![cfg(feature = "unified-cpu-pool")]

//! Host-model tests for the finite REF-A53-QEMU-4 `DeploymentProfile`
//! candidate. These are pure model tests: they do not run QEMU, native
//! scheduling or an independent G1 oracle, and they do not promote the
//! candidate to a signed, deployed or formally frozen profile.
//!
//! The candidate artifact lives outside the design contract:
//! `docs/design/v0.30.3/contracts/g1/profile_candidate.json` must keep its
//! 14 `UNBOUND` values and its `G1: NOT_READY` state.

use core::num::NonZeroU64;
use cyxia_contracts::TimeNs;
use cyxia_kernel_core::{
    control_plane::Identity,
    v0302::{
        budget::{
            GrantKey, GrantRegistry, Limit,
            reference_profile::{
                REF_A53_ACCOUNTING_PERIOD_NS, REF_A53_ADMISSION_CAPACITY,
                REF_A53_ADVICE_ACTIVE_CAPACITY, REF_A53_ADVICE_STREAM_CAPACITY,
                REF_A53_AGGREGATE_CPU_SUPPLY_NS, REF_A53_AUDIT_SEGMENT_CAPACITY,
                REF_A53_COMPLETION_CAPACITY, REF_A53_COUNTER_BIT_WIDTH,
                REF_A53_CPU_BUDGET_TOTAL_NS, REF_A53_CPU_GENERATION, REF_A53_CPU_IDS,
                REF_A53_DMA_DESCRIPTOR_CAPACITY, REF_A53_ELIGIBLE_CPU_COUNT,
                REF_A53_IRQ_DISABLED_BUDGET_NS, REF_A53_OWNER_EPOCH_ID,
                REF_A53_PER_CPU_ALLOCATED_NS, REF_A53_PER_CPU_SUPPLY_NS,
                REF_A53_PER_CPU_SYSTEM_RESERVE_NS, REF_A53_PROFILE_CANONICAL_JSON,
                REF_A53_PROFILE_DIGEST, REF_A53_PROFILE_DIGEST_HEX, REF_A53_PROFILE_ID,
                REF_A53_RECOVERY_CPU_RESERVE_NS, REF_A53_RECOVERY_RECORD_CAPACITY,
                REF_A53_RESULT_RETENTION_NS, REF_A53_SUBJECT, REF_A53_SUBJECT_PARALLEL,
                REF_A53_SUBJECT_QUOTA_NS, REF_A53_TIMEBASE_ID, REF_A53_TOTAL_PARALLEL,
                reference_a53_qemu4, reference_a53_qemu4_checked,
            },
        },
        time::Instant,
    },
};
use sha2::{Digest, Sha256};

const EPOCH: NonZeroU64 = NonZeroU64::MIN;

const PARAMETER_NAMES: [&str; 14] = [
    "eligible_cpu_count",
    "accounting_period_ns",
    "cpu_budget_total_ns",
    "recovery_cpu_reserve_ns",
    "admission_capacity",
    "completion_capacity",
    "recovery_record_capacity",
    "advice_active_capacity",
    "advice_stream_capacity",
    "audit_segment_capacity",
    "dma_descriptor_capacity",
    "irq_disabled_budget_ns",
    "result_retention_ns",
    "counter_bit_width",
];

fn lower_hex(bytes: &[u8; 32]) -> String {
    use core::fmt::Write;
    let mut text = String::new();
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

/// Read the scalar `"value"` of one `parameters.<name>` object from the
/// already canonical JSON text. The generated file is ASCII and every
/// parameter object holds a single numeric `value`.
fn json_parameter_value(text: &str, name: &str) -> u64 {
    let key = format!("\"{name}\": {{");
    let start = text.find(&key).unwrap_or_else(|| panic!("missing {name}")) + key.len();
    let rest = &text[start..];
    let marker = "\"value\":";
    let value_start = rest
        .find(marker)
        .unwrap_or_else(|| panic!("missing value for {name}"))
        + marker.len();
    let digits: String = rest[value_start..]
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits
        .parse()
        .unwrap_or_else(|_| panic!("non-numeric value for {name}"))
}

#[test]
fn reference_profile_constants_are_finite_and_fixed() {
    assert_eq!(REF_A53_ELIGIBLE_CPU_COUNT, 4);
    assert_eq!(REF_A53_ACCOUNTING_PERIOD_NS, 100_000_000);
    assert_eq!(REF_A53_CPU_BUDGET_TOTAL_NS, 70_000_000);
    assert_eq!(REF_A53_RECOVERY_CPU_RESERVE_NS, 8_000_000);
    assert_eq!(REF_A53_ADMISSION_CAPACITY, 64);
    assert_eq!(REF_A53_COMPLETION_CAPACITY, 64);
    assert_eq!(REF_A53_RECOVERY_RECORD_CAPACITY, 64);
    assert_eq!(REF_A53_ADVICE_ACTIVE_CAPACITY, 64);
    assert_eq!(REF_A53_ADVICE_STREAM_CAPACITY, 16);
    assert_eq!(REF_A53_AUDIT_SEGMENT_CAPACITY, 64);
    assert_eq!(REF_A53_DMA_DESCRIPTOR_CAPACITY, 256);
    assert_eq!(REF_A53_IRQ_DISABLED_BUDGET_NS, 50_000);
    assert_eq!(REF_A53_RESULT_RETENTION_NS, 10_000_000_000);
    assert_eq!(REF_A53_COUNTER_BIT_WIDTH, 64);

    assert_eq!(REF_A53_PER_CPU_SUPPLY_NS, 17_500_000);
    assert_eq!(REF_A53_PER_CPU_SYSTEM_RESERVE_NS, 10_000_000);
    assert_eq!(REF_A53_AGGREGATE_CPU_SUPPLY_NS, 70_000_000);
    assert_eq!(REF_A53_PER_CPU_ALLOCATED_NS, 27_500_000);
    assert_eq!(REF_A53_SUBJECT_QUOTA_NS, 70_000_000);
    assert_eq!(REF_A53_TOTAL_PARALLEL, 4);
    assert_eq!(REF_A53_SUBJECT_PARALLEL, 4);
    assert_eq!(REF_A53_CPU_IDS, [0, 1, 2, 3]);
    assert_eq!(REF_A53_CPU_GENERATION, 1);
    assert_eq!(REF_A53_TIMEBASE_ID, 1);
    assert_eq!(REF_A53_OWNER_EPOCH_ID, 1);
    assert_eq!(
        REF_A53_SUBJECT,
        Identity {
            id: 1,
            generation: 1,
        }
    );
    assert_eq!(REF_A53_PROFILE_ID, "REF-A53-QEMU-4-CANDIDATE-20261220");
}

#[test]
fn reference_profile_constructs_and_fields_are_fixed() {
    let profile = reference_a53_qemu4();
    let checked = reference_a53_qemu4_checked().expect("candidate constants must validate");
    assert_eq!(profile, checked);

    assert_eq!(profile.cadence().timebase.get(), REF_A53_TIMEBASE_ID);
    assert_eq!(profile.cadence().anchor_ns, 0);
    assert_eq!(
        profile.cadence().period_ns.get(),
        REF_A53_ACCOUNTING_PERIOD_NS
    );
    assert_eq!(
        profile.total(),
        Limit {
            cpu_ns: REF_A53_CPU_BUDGET_TOTAL_NS,
            parallel: REF_A53_TOTAL_PARALLEL,
        }
    );
    assert_eq!(profile.owner_epoch().get(), REF_A53_OWNER_EPOCH_ID);
    assert_eq!(profile.profile_digest(), REF_A53_PROFILE_DIGEST);
    assert!(
        profile.profile_digest().iter().any(|byte| *byte != 0),
        "profile_digest must be non-zero"
    );

    let cpus = profile.cpus();
    assert_eq!(cpus.len(), REF_A53_ELIGIBLE_CPU_COUNT);
    for (index, supply) in cpus.iter().enumerate() {
        assert_eq!(supply.cpu.id(), REF_A53_CPU_IDS[index]);
        assert_eq!(supply.cpu.generation().get(), REF_A53_CPU_GENERATION);
        assert_eq!(supply.supply_ns, REF_A53_PER_CPU_SUPPLY_NS);
        assert_eq!(supply.system_reserve_ns, REF_A53_PER_CPU_SYSTEM_RESERVE_NS);
        assert_eq!(
            supply.supply_ns.checked_add(supply.system_reserve_ns),
            Some(REF_A53_PER_CPU_ALLOCATED_NS)
        );
        const { assert!(REF_A53_PER_CPU_ALLOCATED_NS <= REF_A53_ACCOUNTING_PERIOD_NS) };
    }

    let subjects = profile.subjects();
    assert_eq!(subjects.len(), 1);
    assert_eq!(subjects[0].subject, REF_A53_SUBJECT);
    assert_eq!(
        subjects[0].limit,
        Limit {
            cpu_ns: REF_A53_SUBJECT_QUOTA_NS,
            parallel: REF_A53_SUBJECT_PARALLEL,
        }
    );

    // Checked capacity relations, all of which are necessary only and do not
    // prove schedulability, supply or deployment readiness.
    let cpu_count = u64::try_from(REF_A53_ELIGIBLE_CPU_COUNT).unwrap();
    let aggregate_supply = REF_A53_PER_CPU_SUPPLY_NS
        .checked_mul(cpu_count)
        .expect("aggregate supply must not overflow");
    assert_eq!(aggregate_supply, REF_A53_AGGREGATE_CPU_SUPPLY_NS);
    assert!(aggregate_supply >= REF_A53_CPU_BUDGET_TOTAL_NS);
    const { assert!(REF_A53_RECOVERY_CPU_RESERVE_NS <= REF_A53_CPU_BUDGET_TOTAL_NS) };
    assert_eq!(REF_A53_SUBJECT_QUOTA_NS, REF_A53_CPU_BUDGET_TOTAL_NS);
    const { assert!(REF_A53_TOTAL_PARALLEL <= REF_A53_ELIGIBLE_CPU_COUNT) };
    const { assert!(REF_A53_COUNTER_BIT_WIDTH > 0 && REF_A53_COUNTER_BIT_WIDTH <= 64) };
}

#[test]
fn reference_profile_digest_binds_canonical_json_and_constants() {
    let actual = Sha256::digest(REF_A53_PROFILE_CANONICAL_JSON.as_bytes());
    assert_eq!(actual.as_slice(), REF_A53_PROFILE_DIGEST.as_slice());
    assert_eq!(
        lower_hex(&REF_A53_PROFILE_DIGEST),
        REF_A53_PROFILE_DIGEST_HEX
    );
    assert!(REF_A53_PROFILE_DIGEST.iter().any(|byte| *byte != 0));

    let file_bytes = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/implementation/f02-ref-a53-profile-v1.json"
    ));
    assert_eq!(REF_A53_PROFILE_CANONICAL_JSON.as_bytes(), file_bytes);

    for name in PARAMETER_NAMES {
        assert!(
            REF_A53_PROFILE_CANONICAL_JSON.contains(&format!("\"{name}\": {{")),
            "canonical JSON is missing parameter {name}"
        );
    }
    let expected = [
        REF_A53_ELIGIBLE_CPU_COUNT as u64,
        REF_A53_ACCOUNTING_PERIOD_NS,
        REF_A53_CPU_BUDGET_TOTAL_NS,
        REF_A53_RECOVERY_CPU_RESERVE_NS,
        u64::from(REF_A53_ADMISSION_CAPACITY),
        u64::from(REF_A53_COMPLETION_CAPACITY),
        u64::from(REF_A53_RECOVERY_RECORD_CAPACITY),
        u64::from(REF_A53_ADVICE_ACTIVE_CAPACITY),
        u64::from(REF_A53_ADVICE_STREAM_CAPACITY),
        u64::from(REF_A53_AUDIT_SEGMENT_CAPACITY),
        u64::from(REF_A53_DMA_DESCRIPTOR_CAPACITY),
        REF_A53_IRQ_DISABLED_BUDGET_NS,
        REF_A53_RESULT_RETENTION_NS,
        u64::from(REF_A53_COUNTER_BIT_WIDTH),
    ];
    for (name, value) in PARAMETER_NAMES.into_iter().zip(expected) {
        assert_eq!(
            json_parameter_value(REF_A53_PROFILE_CANONICAL_JSON, name),
            value,
            "Rust constant and JSON disagree for {name}"
        );
    }
    for cpu in 0..4 {
        assert!(REF_A53_PROFILE_CANONICAL_JSON.contains(&format!("\"cpu_id\": {cpu}")));
    }
    assert!(REF_A53_PROFILE_CANONICAL_JSON.contains("\"system_reserve_ns\": 10000000"));

    // The candidate artifact must remain honest about its status.
    for expected in [
        "\"status\": \"REF_A53_QEMU_4_REFERENCE_CANDIDATE_ONLY\"",
        "\"signed\": false",
        "\"deployed\": false",
        "\"frozen\": false",
        "\"formal_gate_changed\": false",
        "\"g1\": \"NOT_READY\"",
    ] {
        assert!(
            REF_A53_PROFILE_CANONICAL_JSON.contains(expected),
            "candidate JSON lost status marker {expected}"
        );
    }

    // The 70 ms / 8 ms source quote is recorded verbatim and the single-root
    // recovery-pool limitation is explicit.
    assert!(REF_A53_PROFILE_CANONICAL_JSON.contains("\"verbatim_source\""));
    assert!(REF_A53_PROFILE_CANONICAL_JSON.contains(
        "REF-A53-QEMU-4 可采用 100 ms 周期、逻辑控制合计 70 ms CPU 时间及其中 8 ms 恢复参考子预算；不预留任何长期专用核，也不把旧每业务核 90+10 ms 直接叠加为新硬承诺。"
    ));
    assert!(REF_A53_PROFILE_CANONICAL_JSON.contains("no independent recovery pool"));
    assert!(REF_A53_PROFILE_CANONICAL_JSON.contains("\"recovery_pool_limitation\""));

    // The original G1 contract stays UNBOUND; this candidate did not bind it.
    let contract = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/design/v0.30.3/contracts/g1/profile_candidate.json"
    ));
    assert_eq!(contract.matches("\"status\": \"UNBOUND\"").count(), 14);
    assert!(contract.contains("\"deployment_profile_id\": null"));
    assert!(contract.contains("\"deployment_profile_sha256\": null"));
    assert!(contract.contains("\"G1\": \"NOT_READY\""));
}

#[test]
fn reference_profile_registers_in_the_default_off_domain_budget() {
    let profile = reference_a53_qemu4();
    let mut grants = GrantRegistry::<1>::new(EPOCH);
    let key = GrantKey {
        boot_epoch: EPOCH,
        grant: Identity {
            id: 99,
            generation: 1,
        },
        config_epoch: EPOCH,
        authority_epoch: EPOCH,
    };
    let now = Instant {
        timebase: NonZeroU64::new(REF_A53_TIMEBASE_ID).unwrap(),
        time: TimeNs(0),
    };
    let ledger = grants
        .register_domain_profile::<4, 1, 4>(key, &profile, now)
        .expect("candidate profile must register completely");

    assert_eq!(ledger.profile_digest(), Some(REF_A53_PROFILE_DIGEST));
    assert_eq!(ledger.cadence(), profile.cadence());
    assert_eq!(ledger.total_limit(), profile.total());
    assert_eq!(ledger.owner_epoch(), profile.owner_epoch());
    assert_eq!(ledger.outstanding_turns(), 0);
    for cpu_id in REF_A53_CPU_IDS {
        let account = ledger
            .cpu_account(cyxia_kernel_core::v0302::topology::CpuRef::new(
                cpu_id,
                NonZeroU64::new(REF_A53_CPU_GENERATION).unwrap(),
            ))
            .expect("registered CPU account");
        assert_eq!(account.supply_ns, REF_A53_PER_CPU_SUPPLY_NS);
        assert_eq!(account.system_reserve_ns, REF_A53_PER_CPU_SYSTEM_RESERVE_NS);
    }
    let subject = ledger
        .subject_account(REF_A53_SUBJECT)
        .expect("registered subject account");
    assert_eq!(
        subject.limit,
        Limit {
            cpu_ns: REF_A53_SUBJECT_QUOTA_NS,
            parallel: REF_A53_SUBJECT_PARALLEL,
        }
    );
    assert!(ledger.audit().is_ok());
}
