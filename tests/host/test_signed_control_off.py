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
    mod signed_control {
        pub use cyxia_kernel_core::control_plane::attachment::optional_source;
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
        objects: Option<()>,
        snapshots: Option<()>,
        decision_inputs: [signed_control::DecisionServiceInput; 2],
        publisher_reply: signed_control::PublisherReply,
    }
    impl Services {
        // SERVICES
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
        body = body.replace("// SERVICES", "\n".join((
            function(resident, "fn new(grants: RoleServices"),
            function(resident, "fn selector(&self, index: usize)"),
            function(resident, "fn optional_session_mask("),
        )))
        body = body.replace("// OPERATIONS", "\n".join((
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
