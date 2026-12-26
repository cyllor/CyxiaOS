//! R-12 host contract guard for the control CPU membership default.
//!
//! This is source-structure plus public-API host evidence, not native proof.
//! Owner decision D5 (round 16): the default manifest/lifecycle entry points
//! derive their membership from the manifest's confirmed `online_mask`, not
//! from a permanent CPU0. The boot manifest and the signed-control dispatch
//! still use the legacy CPU0 mask and CPU0 gates; that remaining blocker is
//! pinned below. Round 17 adds a default-off `unified-cpu-pool` candidate that
//! places a validated member by its own `cpu_mask` against the executing CPU;
//! the signed role-handoff profile now uses the same coarse placement check.
//! Both retain CPU0 ownership of mutable tables; the legacy profile keeps its
//! exact CPU0 mask. This host contract is not R7.12 runtime acceptance.

use cyxia_kernel_core::control_plane::{
    Error, Identity,
    role_manifest_v0199::{
        CONTROL_CPU, CONTROL_MASK, ControlCpuMembership, NativeRole, NativeRoleManifest, PAGE_SIZE,
        PrivateRegion, REQUIRED_ONLINE_MASK, ROLES, Role, SnapshotView,
    },
};

const ROLE_MANIFEST: &str = include_str!("../src/control_plane/role_manifest_v0199.rs");
const ROLE_LOADER: &str =
    include_str!("../../../kernel/src/arch/aarch64/production/role_loader.rs");
const SIGNED_CONTROL: &str =
    include_str!("../../../kernel/src/arch/aarch64/production/signed_control.rs");
const SIGNED_RESIDENT: &str =
    include_str!("../../../kernel/src/arch/aarch64/production/signed_resident.rs");
const PRODUCTION: &str = include_str!("../../../kernel/src/arch/aarch64/production.rs");

fn manifest() -> NativeRoleManifest {
    let members = core::array::from_fn(|i| NativeRole {
        role: ROLES[i],
        actor: Identity {
            id: i as u64 + 1,
            generation: 1,
        },
        ttbr0_root: 0x100000 + i as u64 * PAGE_SIZE,
        private_rw: PrivateRegion {
            base: 0x200000 + i as u64 * PAGE_SIZE * 16,
            bytes: PAGE_SIZE * 16,
        },
        caps: ROLES[i].allowed_caps(),
        control_ns_per_100ms: 2_000_000,
        cpu_mask: CONTROL_MASK,
        thread_count: 1,
        endpoint_id: i as u64 + 10,
    });
    NativeRoleManifest {
        online_mask: REQUIRED_ONLINE_MASK,
        members,
        other_protected_pool_bytes: 5 * 1024 * 1024,
        other_control_ns_per_100ms: 45_000_000,
    }
}

#[test]
fn membership_candidate_is_not_wired_into_boot_or_control_paths() {
    for (name, source) in [
        ("role_loader.rs", ROLE_LOADER),
        ("signed_control.rs", SIGNED_CONTROL),
        ("signed_resident.rs", SIGNED_RESIDENT),
        ("production.rs", PRODUCTION),
    ] {
        assert!(
            !source.contains("with_control_membership"),
            "{name} must not use the unwired control CPU membership candidate"
        );
        assert!(
            !source.contains("with_control_cpu"),
            "{name} must not use the unwired single control CPU candidate"
        );
    }
    // The boot and legacy control gates stay CPU0-only, as the remaining blockers
    // recorded in docs/implementation/v040-r12-membership-round16-20261226.md.
    assert!(ROLE_LOADER.contains("cpu_mask: profile::CONTROL_MASK"));
    assert!(ROLE_LOADER.contains("LifecycleBinding::new(member, asid, syscall_abi)"));
    assert!(SIGNED_CONTROL.contains("member.cpu_mask == CONTROL_MASK"));
    // Signed boot selects the inventory once. ON must still pass the
    // complete roster validator and OFF checks its own confirmed membership.
    assert!(SIGNED_RESIDENT.contains("manifest.validated_boot_lifecycle(!COLD_OFF)"));
    assert!(SIGNED_RESIDENT.contains("next.validated_boot_lifecycle(!COLD_OFF)"));
    let boot = ROLE_MANIFEST
        .split_once("pub fn validated_boot_lifecycle(")
        .unwrap()
        .1
        .split_once("pub fn validate(")
        .unwrap()
        .0;
    assert!(boot.contains("if enabled {\n            return self.validated_lifecycle();"));
    assert!(boot.contains("ControlCpuMembership::from_online_mask(self.online_mask)?"));
    assert!(boot.contains("self.validate_members(false, membership, true)?"));
    // The boot manifest is still constructed with the legacy single-CPU mask
    // and checked through the default validate() entry point.
    assert_eq!((CONTROL_CPU, CONTROL_MASK), (0, 1));
    assert!(PRODUCTION.contains("cpu_mask: profile::CONTROL_MASK,"));
    assert!(PRODUCTION.contains("\n        .validate()"));
    // D5: the default validator derives membership from the manifest's own
    // confirmed online_mask (not a preset CPU0 constant). The explicit
    // membership API remains available for a caller-chosen narrower set.
    assert!(ROLE_MANIFEST.contains("pub struct ControlCpuMembership"));
    assert!(ROLE_MANIFEST.contains("pub fn validate_with_control_membership"));
    assert!(ROLE_MANIFEST.contains("ControlCpuMembership::from_online_mask(self.online_mask)"));
}

#[test]
fn round17_candidate_uses_membership_mask_while_default_cpu0_gates_stay() {
    assert!(ROLE_LOADER.contains("#[cfg(feature = \"unified-cpu-pool\")]"));
    assert!(
        ROLE_LOADER
            .contains("ControlCpuMembership::REQUIRED_ONLINE.admits_cpu(member.cpu_mask, cpu)")
    );
    // The signed role-handoff profile shares the existing membership gate.
    // Neither feature transfers the resident's mutable control tables.
    assert!(SIGNED_CONTROL.contains(concat!(
        "#[cfg(any(feature = \"unified-cpu-pool\", all(feature = \"v040-role-handoff\", ",
        "cyxia_business_package, cyxia_startup_catalog)))]\n",
        "fn control_cpu_admitted(member: &NativeRole) -> bool {\n",
        "    cpu::registered_slot().is_some_and(|cpu| {\n",
        "        cpu == CONTROL_CPU && ControlCpuMembership::REQUIRED_ONLINE",
        ".admits_cpu(member.cpu_mask, cpu)"
    )));
    // The complementary legacy profile still compiles the exact CPU0 gate.
    assert!(SIGNED_CONTROL.contains(concat!(
        "#[cfg(not(any(feature = \"unified-cpu-pool\", all(feature = \"v040-role-handoff\", ",
        "cyxia_business_package, cyxia_startup_catalog))))]\n",
        "fn control_cpu_admitted(member: &NativeRole) -> bool {\n",
        "    cpu::registered_slot() == Some(CONTROL_CPU) && member.cpu_mask == CONTROL_MASK"
    )));
    let authorized = SIGNED_CONTROL
        .split_once("fn authorized(")
        .unwrap()
        .1
        .split_once("match operation")
        .unwrap()
        .0;
    assert!(authorized.contains("|| !control_cpu_admitted(member)"));
    assert!(ROLE_LOADER.contains(
        "    if cpu != profile::CONTROL_CPU || ROLES.get(index) != Some(&member.role) {"
    ));
    // Pin each table guard to its consumer. A legal placement alone never
    // transfers the resident's non-atomic tables to a second writer.
    let body = |name| {
        SIGNED_CONTROL
            .split_once(name)
            .unwrap()
            .1
            .split_once("\n}")
            .unwrap()
            .0
    };
    let owner = "cpu::registered_slot() != Some(CONTROL_CPU)";
    for (name, access) in [
        ("fn with_rpc<", "addr_of_mut!(CONTROL_RPC)"),
        ("fn retire_role(", "addr_of_mut!(AUDIT_TRANSPORT)"),
    ] {
        let before_access = body(name).split_once(access).unwrap().0;
        assert!(before_access.contains(owner), "{name}");
    }
    let audit = body("fn bind_audit(");
    assert!(
        audit
            .split_once("recovery::audit_transport_online(")
            .unwrap()
            .0
            .contains("!control_cpu_admitted(&member)")
    );
    assert!(
        audit
            .split_once("addr_of_mut!(AUDIT_TRANSPORT)")
            .unwrap()
            .0
            .contains("!authorized(")
    );
    let restore = body("fn restore_role(");
    assert!(
        restore
            .split_once("restore_audit(")
            .unwrap()
            .0
            .contains("!control_cpu_admitted(&next)")
    );
    for entry in [
        "load_role_with_identity",
        "detached_role",
        "admit_linux_runtime_candidate",
        "role_stop_verified",
    ] {
        let (_, tail) = ROLE_LOADER.split_once(&format!("fn {entry}(")).unwrap();
        let body = tail.split_once("\n}").unwrap().0;
        assert!(
            body.contains("registered_slot() != Some(profile::CONTROL_CPU)"),
            "{entry} must run on the registered control CPU"
        );
    }
    assert!(ROLE_LOADER.contains("cpu_mask: profile::CONTROL_MASK,"));
    assert!(ROLE_MANIFEST.contains("pub const fn admits_cpu"));
    assert!(ROLE_MANIFEST.contains("pub const REQUIRED_ONLINE"));
}

#[test]
fn default_membership_covers_every_online_cpu_while_explicit_narrowing_still_denies() {
    for cpu in 1..4usize {
        let mut m = manifest();
        for member in &mut m.members {
            member.cpu_mask = 1u64 << cpu;
        }
        let membership =
            ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, 1u64 << cpu).unwrap();
        assert_eq!(m.validate(), Ok(()));
        assert_eq!(
            m.validated().unwrap().control_cpu_membership(),
            Ok(membership)
        );
        assert_eq!(m.validate_with_control_membership(membership), Ok(()));
        let checked = m.validated_with_control_membership(membership).unwrap();
        assert_eq!(checked.control_cpu_membership(), Ok(membership));
        let operations = m.members[0];
        let cap = operations.caps & (!operations.caps + 1);
        assert_eq!(
            checked.can_act(Role::Operations, operations.actor, cap, cpu),
            Ok(())
        );
        assert_eq!(
            checked.can_act(Role::Operations, operations.actor, cap, 0),
            Err(Error::Denied)
        );
    }
    assert_eq!(
        ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, 1 << 4),
        Err(Error::Denied)
    );
    assert_eq!(
        manifest().validate_with_control_membership(
            ControlCpuMembership::from_mask(REQUIRED_ONLINE_MASK, 0b10).unwrap()
        ),
        Err(Error::Denied)
    );
    let m = manifest();
    let controller = m.members[2];
    let checked = m.validated().unwrap();
    assert_eq!(
        checked.check_snapshot_view(
            controller.actor,
            controller.endpoint_id,
            0,
            SnapshotView::ControllerRawEvidence
        ),
        Ok(())
    );
    assert_eq!(
        checked.check_snapshot_view(
            controller.actor,
            controller.endpoint_id,
            1,
            SnapshotView::ControllerRawEvidence
        ),
        Err(Error::Denied)
    );
}

#[test]
fn loader_checks_current_owner_placement_before_both_live_writes_and_registry_reads() {
    // The boot membership check allows CPU1-only roles. The resident owner
    // must still authenticate that binding on the CPU publishing it.
    use cyxia_kernel_core::control_plane::role_manifest_v0199::LifecycleBinding;
    let mut member = manifest().members[0];
    member.actor.id = u64::from(member.role.id());
    member.caps = 0;
    member.endpoint_id = 0;
    let root = member.ttbr0_root | (0xa0u64 << 48);
    for mask in [0b0001, 0b0010, 0b0110, 0b1001, 0b1111] {
        member.cpu_mask = mask;
        let binding = LifecycleBinding::new(member, 0xa0, 3).unwrap();
        for cpu in 0..4 {
            assert_eq!(
                binding.authenticate_binding(member, root, cpu).is_some(),
                mask & (1 << cpu) != 0
            );
        }
        assert!(binding.authenticate_binding(member, root, 64).is_none());
        assert!(
            binding
                .authenticate_binding(member, root ^ (1 << 48), CONTROL_CPU)
                .is_none()
        );
    }

    let publish = ROLE_LOADER
        .split_once("fn publish_lifecycle_registration(")
        .unwrap()
        .1
        .split_once("\n}")
        .unwrap()
        .0;
    let write = "registration(index).write(Registration::Live(binding))";
    assert_eq!(ROLE_LOADER.matches(write).count(), 1);
    assert_eq!(
        ROLE_LOADER
            .matches("publish_lifecycle_registration(index, member, asid, binding)?;")
            .count(),
        2
    );
    let before_write = publish.split_once(write).unwrap().0;
    assert!(before_write.contains("super::cpu::registered_slot().ok_or(Error::Denied)?"));
    assert!(before_write.contains("cpu != profile::CONTROL_CPU"));
    assert!(before_write.contains("binding.authenticate_binding(member, ttbr0, cpu).is_none()"));

    let linux = ROLE_LOADER
        .split_once("pub(super) fn admit_linux_runtime_candidate(")
        .unwrap()
        .1;
    let before_install = linux
        .split_once("publish_lifecycle_registration(")
        .unwrap()
        .0;
    assert!(before_install.contains("registration(index).read() }, Registration::Vacant"));

    let lookup = ROLE_LOADER
        .split_once("pub(super) fn registered_role_binding(")
        .unwrap()
        .1
        .split_once("&*registration(index)")
        .unwrap()
        .0;
    let (_, placement_check) = lookup
        .split_once("if cpu != profile::CONTROL_CPU || ROLES.get(index)")
        .unwrap();
    assert!(placement_check.contains("#[cfg(feature = \"unified-cpu-pool\")]"));
    assert!(!lookup.contains("#[cfg(not(feature = \"unified-cpu-pool\"))]"));
}
