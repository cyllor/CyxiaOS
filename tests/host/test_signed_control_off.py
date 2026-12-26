"""Exercise native admission and the UART labels with the signed-role ABI."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_signed_startup_wait import RESIDENT, ROOT, default_control_authorization, function
from tests.host.test_v0303_realtime_default import rows, uart
from tools.verify_v0303_realtime_default import check, decode, payload_row


class SignedControlOff(unittest.TestCase):
    def test_local_service_admission(self):
        resident = RESIDENT.read_text()
        native = RESIDENT.with_name("signed_control.rs").read_text()
        body = r"""
const CONTROL_PLANE_ENABLED: bool = cfg!(enable_optional);
mod role_loader {
    use cyxia_kernel_core::control_plane::{
        Error, Identity, role_manifest_v0199::{NativeRole, Role, ROLES, ROLE_COUNT},
    };
    use std::sync::atomic::{AtomicU8, AtomicU16, Ordering};
    struct Package { role_id: u16, bytes: &'static [u8], relative: &'static [u8] }
    static CATALOG: std::sync::LazyLock<[Package; ROLE_COUNT]> = std::sync::LazyLock::new(||
        ROLES.map(|role| Package {
            role_id: role.id(),
            bytes: if crate::CONTROL_PLANE_ENABLED || matches!(role.id(), 2 | 8 | 11) {
                &[1]
            } else { &[] },
            relative: &[],
        }));
    static PIE_ASID: [AtomicU8; ROLE_COUNT] = [const { AtomicU8::new(0) }; ROLE_COUNT];
    static PIE_SYSCALL_ABI: [AtomicU16; ROLE_COUNT] = [const { AtomicU16::new(0) }; ROLE_COUNT];
    mod profile { pub const CONTROL_CPU: usize = 0; }
    #[derive(Clone,Copy)] enum Registration { Vacant }
    fn registration(_: usize) -> *const Registration { &Registration::Vacant }
    std::thread_local! {
        pub static STOPPED: std::cell::Cell<Option<(usize, Identity)>> = const { std::cell::Cell::new(None) };
    }
    pub fn role_stop_verified(index: usize, actor: Identity) -> bool {
        STOPPED.get() == Some((index, actor))
    }
    // DETACHED
}
mod cpu { pub fn registered_slot() -> Option<usize> { Some(0) } }
mod resident {
    use cyxia_kernel_core::{
        control_plane::{Error, Identity, attachment::Attachment, role_manifest_v0199::*},
        security::syscall::Syscall,
    };
    // Supply post-verification grant rows and inert storage for unused services.
    #[derive(Clone,Copy)]
    struct RoleServices([u64; ROLE_COUNT]);
    impl RoleServices {
        fn control_caps(&self, index: usize) -> u64 { self.0[index] }
    }
    use cyxia_kernel_core::control_plane::{attachment::Session, security_finding::FindingCustody};
    use cyxia_kernel_core::security::Error as SvcError;
    fn report_recovery(_: &str, _: u64, _: u64, _: u64) {}
    fn with_finding_custody<T>(f: impl FnOnce(&mut FindingCustody) -> T) -> T {
        std::thread_local! {
            static CUSTODY: std::cell::RefCell<FindingCustody> = std::cell::RefCell::new(
                FindingCustody::new(member(Role::Security).actor, member(Role::Supervisor).actor, 1, 1).unwrap());
        }
        CUSTODY.with(|c| f(&mut c.borrow_mut()))
    }
    struct Objects;
    impl Objects {
        fn retire(&mut self, _: usize) -> Result<(), Error> { Ok(()) }
    }
    mod signed_control {
        use super::*;
        pub use cyxia_kernel_core::control_plane::attachment::optional_source;
        pub fn retire_role(_: usize, _: NativeRole, _: u64) -> Result<(), SvcError> { Ok(()) }
        pub fn restore_role(_: usize, _: NativeRole, _: NativeRole, _: u64, _: u64,
                            _: &ConfirmedBootPolicy<'_>) -> Result<(), SvcError> {
            assert!(super::super::role_loader::STOPPED.get().is_some());
            Ok(())
        }
        pub struct DecisionServiceInput;
        impl DecisionServiceInput { pub const fn empty() -> Self { Self } }
        pub type PublisherReply = DecisionServiceInput;
    }
    #[allow(dead_code)]
    struct Services {
        grants: RoleServices,
        selectors: [u64; ROLE_COUNT],
        next_selector: u32,
        attachments: [Option<Attachment>; ROLE_COUNT],
        objects: Option<Objects>,
        snapshots: Option<()>,
        decision_inputs: [signed_control::DecisionServiceInput; 2],
        publisher_reply: signed_control::PublisherReply,
    }
    impl Services {
        // SERVICES
        fn install(&mut self, members: &[NativeRole; ROLE_COUNT],
                   _: &ConfirmedBootPolicy<'_>) -> Result<(), Error> {
            assert_eq!(members.iter().filter(|m| m.thread_count != 0).count(),
                       if crate::CONTROL_PLANE_ENABLED { 8 } else { 3 });
            Ok(())
        }
        fn snapshot_startup_arg(&self, _: usize, _: u64) -> u64 { 0 }
    }
    impl RoleServices {
        fn uses_objects(&self, _: usize) -> bool { false }
    }
    struct ConfirmedBootPolicy<'a>(&'a u64);
    impl ConfirmedBootPolicy<'_> {
        fn boot_epoch(&self) -> u64 { *self.0 }
        fn service_generation(&self, _: Role) -> Result<u64, SvcError> { Ok(2) }
    }
    type Budget = Vec<u64>;
    type Fault = Error;
    const COLD_OFF: bool = !crate::CONTROL_PLANE_ENABLED;
    struct Execution;
    impl Execution { fn configure() -> Option<Self> { Some(Self) } }
    mod frames { pub fn role_storage_registered() -> bool { true } }
    mod recovery {
        pub fn init_signed(_: &super::ConfirmedBootPolicy<'_>) -> Result<(), ()> { Ok(()) }
    }
    fn startup_work<T>(budget: &mut Budget, step: u64, work: impl FnOnce() -> T) -> Result<T, Fault> {
        budget.push(step);
        Ok(work())
    }
    enum RoleLaunch {
        Lifecycle { cap_selector: u64, snapshot_endpoint: u64, object_epoch: Option<u64> }
    }
    fn load_role_with_identity(index: usize, generation: u64, _: RoleLaunch) -> Result<NativeRole, Error> {
        let mut loaded = member(ROLES[index]);
        assert!(crate::CONTROL_PLANE_ENABLED || matches!(loaded.role.id(), 2 | 8 | 11));
        loaded.actor.generation = generation;
        loaded.ttbr0_root += 4096 * index as u64;
        loaded.private_rw.base += 4096 * (ROLE_COUNT + index) as u64;
        Ok(loaded)
    }
    // LOAD
    #[test]
    fn real_staging_loop_charges_and_loads_only_selected_images() {
        let mut steps = vec![];
        let actors = ROLES.map(|role| Identity { id: role.id() as u64, generation: 23 });
        let mut services = Services::new(RoleServices(ROLES.map(Role::allowed_caps)), 5).unwrap();
        let (members, _) = load_signed_roles(
            &mut steps, &ConfirmedBootPolicy(&5), &actors, &mut services).unwrap();
        assert_eq!(steps, if crate::CONTROL_PLANE_ENABLED {
            (2..=10).collect::<Vec<_>>()
        } else { vec![2, 5, 6, 10] });
        assert_eq!(members.map(|m| m.actor), actors);
        let manifest = NativeRoleManifest {
            members, online_mask: REQUIRED_ONLINE_MASK, other_control_ns_per_100ms: 0,
            other_protected_pool_bytes: 0,
        };
        manifest.validated_boot_lifecycle(crate::CONTROL_PLANE_ENABLED).unwrap();
        assert!(super::role_loader::detached_role(2, actors[2]).is_err());
    }
    const AUDIT_RIGHTS: u64 = AUDIT_READ | AUDIT_ACK;
    fn publications_fenced() -> bool { false }
    // OPERATIONS
    fn member(role: Role) -> NativeRole {
        NativeRole {
            role, actor: Identity { id: role.id() as u64, generation: 1 },
            ttbr0_root: 4096, private_rw: PrivateRegion { base: 8192, bytes: 4096 },
            caps: 0, control_ns_per_100ms: 1, cpu_mask: CONTROL_MASK, thread_count: 1,
            endpoint_id: 0,
        }
    }
    #[test]
    fn local_snapshot_requires_resident_owner_and_profile_placement() {
        let mut controller = member(Role::DeterministicController);
        let cap = 0x1c000;
        for slot in [Some(0), Some(1), Some(2), Some(3), None] {
            cpu::SLOT.set(slot);
            for mask in 0..32 {
                controller.cpu_mask = mask;
                let placed = if cfg!(feature = "unified-cpu-pool") {
                    mask & CONTROL_MASK != 0 && mask & !REQUIRED_ONLINE_MASK == 0
                } else {
                    mask == CONTROL_MASK
                };
                assert_eq!(authorized(&controller, SNAPSHOT, cap, Syscall::ReadSnapshot, cap),
                           slot == Some(CONTROL_CPU) && placed, "slot={slot:?} mask={mask}");
            }
        }
    }
    #[test]
    fn real_optional_grants_cannot_publish_or_replay_a_detached_source() {
        for role in [Role::Operations, Role::Security] {
            let m = member(role);
            let selector = 0x1c000;
            let mut gate = Attachment::bind(1, m.actor, selector).unwrap();
            let first = gate.capture(m.actor, selector).unwrap();
            for operation in [Syscall::ServiceCall, Syscall::SubmitPlan, Syscall::QueryPlan] {
                assert!(!authorized(&m, role.allowed_caps(), selector, operation, selector));
            }
            gate.detach(m.actor, selector).unwrap();
            let mut next = m.actor;
            next.generation += 1;
            gate.restore(1, m.actor, next, selector + 1).unwrap();
            assert!(gate.validate(first).is_err());
            assert!(gate.capture(m.actor, selector).is_err());
            assert!(gate.capture(next, selector + 1).is_ok());
        }
    }
    #[cfg(enable_optional)]
    #[test]
    fn resident_defers_replacement_until_verified_stop_for_both_sources() {
        for i in 0..2 {
            let old = member(ROLES[i]);
            let mut next = old;
            next.actor.generation = 2;
            let mut services = Services::new(RoleServices(ROLES.map(Role::allowed_caps)), 1).unwrap();
            let initial = services.selector(i);
            services.attachments[i] = Some(Attachment::bind(1, old.actor, initial).unwrap());
            let current = services.attachments[i].as_ref().unwrap().current().unwrap();
            if i == 0 { assert_eq!(services.advice_session(), Some(current)); }
            services.retire(i, old).unwrap();
            assert_eq!(services.advice_session(), None);
            let selector = services.allocate_selector(i).unwrap();
            let policy = ConfirmedBootPolicy(&1);
            assert_eq!(services.restore(i, old, next, selector, &policy), Err(SvcError::Stale));
            assert_eq!(services.finish_source_retirement(i, old), Err(Error::Denied));
            assert_eq!(services.selector(i), initial);
            super::role_loader::STOPPED.set(Some((i, old.actor)));
            services.finish_source_retirement(i, old).unwrap();
            assert_eq!(services.restore(i, old, next, initial, &policy), Err(SvcError::Stale));
            services.restore(i, old, next, selector, &policy).unwrap();
            let gate = services.attachments[i].as_ref().unwrap();
            assert_eq!(gate.validate(current), Err(Error::Stale));
            assert!(gate.capture(next.actor, selector).is_ok());
            assert_ne!(selector, initial);
            if i == 0 { assert_eq!(services.advice_session(), gate.current()); }
            super::role_loader::STOPPED.set(None);
        }
    }
    #[test]
    fn actual_startup_selectors_and_live_optional_sessions_are_distinct() {
        let members = ROLES.map(member);
        let empty = Services::new(RoleServices([0; ROLE_COUNT]), 1).unwrap();
        assert_eq!(empty.selectors, [0; ROLE_COUNT]);
        let mut grants = RoleServices(ROLES.map(Role::allowed_caps));
        let mut services = Services::new(grants, 1).unwrap();
        assert_eq!(services.optional_session_mask(&members), 0);
        for (i, m) in members.iter().enumerate() {
            let selector = services.selector(i);
            let local = matches!(m.role.id(), 2 | 8 | 11);
            assert_eq!(selector != 0, local || crate::CONTROL_PLANE_ENABLED);
            if !local && selector != 0 {
                services.attachments[i] = Some(Attachment::bind(1, m.actor, selector).unwrap());
            }
        }
        if crate::CONTROL_PLANE_ENABLED {
            assert_eq!(services.optional_session_mask(&members), 0x73);
            let selector = services.selector(0);
            services.attachments[0].as_mut().unwrap().detach(members[0].actor, selector).unwrap();
            assert_eq!(services.optional_session_mask(&members), 0x72);
            let mut stale = members;
            stale[1].actor.generation += 1;
            assert_eq!(services.optional_session_mask(&stale), 0x70);
        } else {
            assert_eq!(services.optional_session_mask(&members), 0);
            grants.0[3] &= !PUBLISH_PLAN;
            let partial = Services::new(grants, 1).unwrap();
            assert_eq!(partial.selectors[..7], [0; 7]);
            assert_ne!(partial.selector(7), 0);
        }
    }
    #[cfg(not(enable_optional))]
    #[test]
    fn off_allows_only_protected_local_work() {
        for role in ROLES {
            let member = member(role);
            let cap = 0x1c000;
            let call = |op| authorized(&member, role.allowed_caps(), cap, op, cap);
            assert!(!authorized(&member, 0, cap, Syscall::ServiceCall, cap));
            assert!(!authorized(&member, role.allowed_caps(), 0, Syscall::ServiceCall, 0));
            assert!(!authorized(&member, role.allowed_caps(), cap, Syscall::ServiceCall, cap+1));
            let local = matches!(role, Role::DeterministicController | Role::Publisher
                                 | Role::Supervisor);
            assert_eq!(call(Syscall::ReadSnapshot), role == Role::DeterministicController);
            assert_eq!(call(Syscall::ServiceCall), local);
            assert_eq!(call(Syscall::QueryPlan), local);
            assert_eq!(call(Syscall::SubmitPlan), role == Role::Publisher);
        }
    }
}
"""
        loader = RESIDENT.with_name("role_loader.rs").read_text()
        body = body.replace("// DETACHED", function(loader, "pub(super) fn detached_role("))
        body = body.replace("// LOAD", function(resident, "fn load_signed_roles("))
        body = body.replace("// SERVICES", "\n".join((
            function(resident, "fn new(grants: RoleServices"),
            function(resident, "fn selector(&self, index: usize)"),
            function(resident, "fn optional_session_mask("),
            function(resident, "fn advice_session("),
            function(resident, "fn allocate_selector("),
            function(resident, "fn retire(&mut self, index: usize, old: NativeRole)"),
            function(resident, "fn finish_source_retirement("),
            function(resident, "fn restore("),
        )))
        body = body.replace("// OPERATIONS", "\n".join((
            function(resident, "fn suspend_finding_role("),
            function(resident, "pub(super) const fn role_dispatch_enabled"),
            default_control_authorization(native, both_profiles=True),
        )))
        with tempfile.TemporaryDirectory(prefix="cyx-local-off-") as directory:
            work = Path(directory)
            (work / "Cargo.toml").write_text(
                '[package]\nname="signed-control-off-host"\nversion="0.1.0"\n'
                'edition="2024"\n[lib]\npath="harness.rs"\n[dependencies]\n'
                f'cyxia-kernel-core={{path={json.dumps(str(ROOT / "crates/kernel-core"))}}}\n'
                '[features]\nunified-cpu-pool=["cyxia-kernel-core/unified-cpu-pool"]\n'
                '[workspace]\n'
            )
            (work / "harness.rs").write_text(body)
            (work / "build.rs").write_text(
                'fn main() {'
                ' for key in ["cyxia_business_package","cyxia_startup_catalog","enable_optional"] {'
                '   println!("cargo:rustc-check-cfg=cfg({key})");'
                '   if key != "enable_optional" || std::env::var("MODE").unwrap() == "on" {'
                '      println!("cargo:rustc-cfg={key}");'
                '   }'
                ' }'
                ' println!("cargo:rerun-if-env-changed=MODE");'
                '}'
            )
            for features in ([], ["--features", "unified-cpu-pool"]):
                for mode in ("off", "on"):
                    with self.subTest(mode=mode, features=features):
                        result = subprocess.run(
                            [os.environ.get("CARGO", "cargo"), "test", "--offline",
                             "--manifest-path", str(work / "Cargo.toml"), "--lib", *features],
                            cwd=ROOT, env=dict(os.environ, MODE=mode), capture_output=True,
                            text=True, timeout=600,
                        )
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_attachment_records_fit_and_preserve_realtime_history(self):
        resident = RESIDENT.read_text()
        number = (1 << 64) - 1
        for label in ("V0303_SIGNED_ATTACHMENT", "V0303_SIGNED_LOCAL_READY"):
            self.assertTrue('"' + label + '"' in resident, label)
            line = f"{label} a={number} b={number} c={number}\n".encode()
            self.assertLessEqual(len(line), 128)
            self.assertIsNone(payload_row(line))
        for case, mode in (("periodic", "off"), ("budget", "off"), ("periodic", "on")):
            events = rows(case)
            enabled = int(mode == "on")
            events[1] = ("CYXIA_CONTROL_PLANE", enabled, enabled, 13)
            if enabled:
                events.insert(1, ("V020_SIGNED_CONTROL_READY", 13, 1, 1))
            extended = events.copy()
            extended.insert(1, ("V0303_SIGNED_ATTACHMENT", enabled, 0, 13))
            if not enabled:
                extended.insert(1, ("V0303_SIGNED_LOCAL_READY", 13, 1, 1))
            self.assertEqual(decode(uart(extended)), decode(uart(events)))
            self.assertEqual(check(decode(uart(extended)), case, mode),
                             check(decode(uart(events)), case, mode))
