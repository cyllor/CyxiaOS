//! Validated D02 profile: legacy defaults, zero/ceiling checks, cross-capacity
//! consistency and profile-derived history metadata accounting.
use cyxia_kernel_core::control_plane::{
    Error,
    d02_owner_v0199::{
        CALLER_HISTORY_ROW_BYTES, D02Limits, D02Profile, HISTORY_METADATA_BYTES, MAX_GROUP_THREADS,
        MAX_GROUPS, MAX_HISTORY_CALLERS, MAX_PENDING, MAX_RETAINED_RECEIPTS,
        MAX_RETIRED_TASK_IDENTITIES, MAX_THREADS, Owner, RETIRED_TASK_FENCE_ROW_BYTES, WINDOW_NS,
    },
    d02_profile::MAX_WINDOW_NS,
};

fn invalid(limits: D02Limits) {
    assert_eq!(limits.validate(), Err(Error::Invalid));
    assert_eq!(D02Profile::new(limits), Err(Error::Invalid));
    assert!(matches!(Owner::with_limits(limits), Err(Error::Invalid)));
}

#[test]
fn legacy_profile_equals_the_exported_d02_limits_and_owner_default() {
    use cyxia_contracts::task_capacity::TaskCapacity;
    let storage = TaskCapacity::STORAGE;
    let base = D02Profile::for_capacity(TaskCapacity::BASELINE).limits();
    assert_eq!(
        (
            base.max_threads,
            base.max_pending,
            base.max_groups,
            base.max_group_threads,
            base.max_retained_receipts,
            base.max_history_callers,
            base.max_retired_task_identities
        ),
        (64, 64, 16, 8, 128, 16, 64)
    );
    assert_eq!(
        (
            MAX_THREADS,
            MAX_PENDING,
            MAX_GROUPS,
            MAX_GROUP_THREADS,
            MAX_RETAINED_RECEIPTS,
            MAX_HISTORY_CALLERS,
            MAX_RETIRED_TASK_IDENTITIES,
        ),
        (
            storage.threads(),
            storage.pending(),
            storage.groups(),
            8,
            storage.retained_receipts(),
            storage.groups(),
            storage.threads()
        )
    );
    let legacy = D02Limits::LEGACY;
    assert_eq!(legacy.window_ns, WINDOW_NS);
    assert_eq!(legacy.window_ns, 100_000_000);
    assert_eq!(legacy.max_threads, MAX_THREADS);
    assert_eq!(legacy.max_pending, MAX_PENDING);
    assert_eq!(legacy.max_groups, MAX_GROUPS);
    assert_eq!(legacy.max_group_threads, MAX_GROUP_THREADS);
    assert_eq!(legacy.max_retained_receipts, MAX_RETAINED_RECEIPTS);
    assert_eq!(legacy.max_history_callers, MAX_HISTORY_CALLERS);
    assert_eq!(
        legacy.max_retired_task_identities,
        MAX_RETIRED_TASK_IDENTITIES
    );
    assert_eq!(legacy.default_group_tokens, 2);
    assert_eq!(legacy.validate(), Ok(()));
    assert_eq!(D02Profile::new(legacy).unwrap().limits(), legacy);
    assert_eq!(D02Profile::try_from(legacy).unwrap(), D02Profile::LEGACY);
    assert_eq!(
        D02Profile::LEGACY.history_metadata_bytes(),
        HISTORY_METADATA_BYTES
    );

    let owner = Owner::empty();
    assert_eq!(owner.limits(), legacy);
    assert_eq!(owner.profile(), D02Profile::LEGACY);
    assert_eq!(
        owner.history_metadata_bytes(),
        MAX_HISTORY_CALLERS * CALLER_HISTORY_ROW_BYTES
            + MAX_RETIRED_TASK_IDENTITIES * RETIRED_TASK_FENCE_ROW_BYTES
    );
    assert_eq!(owner.history_metadata_bytes(), HISTORY_METADATA_BYTES);
    assert_eq!(owner.receipt_capacity().available, MAX_RETAINED_RECEIPTS);
    assert_eq!(
        owner.history_capacity().available_caller_fences,
        MAX_HISTORY_CALLERS
    );
    assert_eq!(
        owner.history_capacity().available_retired_task_fences,
        MAX_RETIRED_TASK_IDENTITIES
    );

    let explicit = Owner::with_profile(D02Profile::new(legacy).unwrap());
    assert_eq!(explicit.limits(), owner.limits());
    assert_eq!(explicit.profile(), owner.profile());
    assert_eq!(explicit.receipt_capacity(), owner.receipt_capacity());
    assert_eq!(explicit.history_capacity(), owner.history_capacity());
}

#[test]
fn zero_window_and_zero_capacities_are_rejected() {
    let legacy = D02Limits::LEGACY;
    invalid(D02Limits {
        window_ns: 0,
        ..legacy
    });
    invalid(D02Limits {
        max_threads: 0,
        ..legacy
    });
    invalid(D02Limits {
        max_pending: 0,
        ..legacy
    });
    invalid(D02Limits {
        max_groups: 0,
        ..legacy
    });
    invalid(D02Limits {
        max_group_threads: 0,
        ..legacy
    });
    invalid(D02Limits {
        max_retained_receipts: 0,
        ..legacy
    });
    invalid(D02Limits {
        max_history_callers: 0,
        ..legacy
    });
    invalid(D02Limits {
        max_retired_task_identities: 0,
        ..legacy
    });
    invalid(D02Limits {
        default_group_tokens: 0,
        ..legacy
    });
}

#[test]
fn limits_above_the_fixed_storage_ceiling_are_rejected() {
    let legacy = D02Limits::LEGACY;
    let max = D02Limits::MAX;
    invalid(D02Limits {
        window_ns: MAX_WINDOW_NS + 1,
        ..legacy
    });
    invalid(D02Limits {
        max_threads: max.max_threads + 1,
        ..legacy
    });
    invalid(D02Limits {
        max_pending: max.max_pending + 1,
        ..legacy
    });
    invalid(D02Limits {
        max_groups: max.max_groups + 1,
        ..legacy
    });
    invalid(D02Limits {
        max_group_threads: max.max_group_threads + 1,
        ..legacy
    });
    invalid(D02Limits {
        max_retained_receipts: max.max_retained_receipts + 1,
        ..legacy
    });
    invalid(D02Limits {
        max_history_callers: max.max_history_callers + 1,
        ..legacy
    });
    invalid(D02Limits {
        max_retired_task_identities: max.max_retired_task_identities + 1,
        ..legacy
    });
    // The default token budget must be a value SpawnTokens accepts.
    invalid(D02Limits {
        default_group_tokens: 3,
        ..legacy
    });
}

#[test]
fn thread_pending_and_group_caps_may_grow_to_the_receipt_storage_ceiling() {
    let max = D02Limits::MAX;
    assert_eq!(max.validate(), Ok(()));
    assert_eq!(max.max_threads, MAX_RETAINED_RECEIPTS);
    assert_eq!(max.max_pending, MAX_RETAINED_RECEIPTS);
    assert_eq!(max.max_group_threads, MAX_RETAINED_RECEIPTS);
    assert!(max.max_threads > MAX_THREADS);
    assert!(max.max_pending > MAX_PENDING);
    assert!(max.max_group_threads > MAX_GROUP_THREADS);
    assert_eq!(D02Profile::new(max).unwrap().limits(), max);
    let owner = Owner::with_limits(max).unwrap();
    assert_eq!(owner.limits(), max);
    assert_eq!(owner.receipt_capacity().available, MAX_RETAINED_RECEIPTS);
    assert_eq!(
        owner.history_capacity().available_retired_task_fences,
        MAX_RETIRED_TASK_IDENTITIES
    );
    // The default owner still uses the legacy reference values.
    assert_eq!(Owner::empty().limits(), D02Limits::LEGACY);
}

#[test]
fn inconsistent_cross_capacity_limits_are_rejected() {
    let legacy = D02Limits::LEGACY;
    // Each field is inside its own ceiling but cannot be backed by the rows.
    invalid(D02Limits {
        max_threads: 33,
        max_retained_receipts: 32,
        ..legacy
    });
    invalid(D02Limits {
        max_pending: 33,
        max_retained_receipts: 32,
        ..legacy
    });
    invalid(D02Limits {
        max_threads: 4,
        max_group_threads: 8,
        ..legacy
    });

    // Exact consistency boundaries remain valid.
    let exact = D02Limits {
        window_ns: 50_000_000,
        max_threads: 32,
        max_pending: 32,
        max_groups: 16,
        max_group_threads: 8,
        max_retained_receipts: 32,
        max_history_callers: 16,
        max_retired_task_identities: 64,
        default_group_tokens: 8,
    };
    assert_eq!(exact.validate(), Ok(()));
    assert_eq!(D02Profile::new(exact).unwrap().limits(), exact);
    let owner = Owner::with_limits(exact).unwrap();
    assert_eq!(owner.receipt_capacity().available, 32);
    assert_eq!(owner.history_capacity().available_retired_task_fences, 64);
}

#[test]
fn history_metadata_bytes_follow_the_configured_history_capacities() {
    let legacy = D02Limits::LEGACY;
    let small = D02Limits {
        max_history_callers: 4,
        max_retired_task_identities: 9,
        ..legacy
    };
    let expected = 4 * CALLER_HISTORY_ROW_BYTES + 9 * RETIRED_TASK_FENCE_ROW_BYTES;
    assert_eq!(small.validate(), Ok(()));
    assert_eq!(small.history_metadata_bytes(), expected);
    assert!(expected < HISTORY_METADATA_BYTES);
    let profile = D02Profile::new(small).unwrap();
    assert_eq!(profile.history_metadata_bytes(), expected);
    let owner = Owner::with_profile(profile);
    assert_eq!(owner.history_metadata_bytes(), expected);
    assert_eq!(owner.history_capacity().available_caller_fences, 4);
    assert_eq!(owner.history_capacity().available_retired_task_fences, 9);
    // Receipts stay at their own independent configured capacity.
    assert_eq!(owner.receipt_capacity().available, MAX_RETAINED_RECEIPTS);

    // Changing only the history capacities changes only the reported bytes.
    let other = D02Limits {
        max_history_callers: 2,
        max_retired_task_identities: 3,
        ..legacy
    };
    assert_eq!(
        other.history_metadata_bytes(),
        2 * CALLER_HISTORY_ROW_BYTES + 3 * RETIRED_TASK_FENCE_ROW_BYTES
    );
    assert_eq!(
        D02Profile::new(legacy).unwrap().history_metadata_bytes(),
        HISTORY_METADATA_BYTES
    );

    // A profile can lower the history budget without touching receipts or
    // groups; the capacity view reports the configured prefix, not legacy.
    let owner = Owner::with_limits(D02Limits {
        max_history_callers: 2,
        max_retired_task_identities: 3,
        ..legacy
    })
    .unwrap();
    assert_eq!(owner.history_capacity().available_caller_fences, 2);
    assert_eq!(owner.history_capacity().available_retired_task_fences, 3);
    assert_eq!(owner.receipt_capacity().available, MAX_RETAINED_RECEIPTS);
}
