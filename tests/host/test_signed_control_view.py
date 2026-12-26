"""Run native snapshot bind/withdraw code against the protected store.

The host supplies the signed role, CPU placement and boot setup. No guest
entry, user page access or timing properties are exercised.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_signed_startup_wait import (
    RESIDENT, ROOT, default_control_authorization, function,
)


def program():
    native = (RESIDENT.parent / "signed_control/native.rs").read_text()
    control = RESIDENT.with_name("signed_control.rs").read_text()
    d01 = RESIDENT.with_name("signed_d01.rs").read_text()
    return "\n".join((
        HEADER,
        function(RESIDENT.read_text(), "pub(super) const fn role_dispatch_enabled("),
        default_control_authorization(control),
        "mod signed_d01 { use super::*; const DOMAIN: u16 = 1;",
        function(d01, "pub(super) const fn target("),
        function(d01, "pub(super) const fn default_target("), "}",
        function(native, "fn capability_error("),
        function(native, "fn snapshot_view("),
        function(native, "fn snapshot_grant("),
        '#[cfg(feature = "v040-cap-validate-native-gate-trial")]',
        function(native, "fn snapshot_label("),
        "impl NativeControl {",
        function(native, "fn bind_view("),
        function(native, "fn withdraw_view("),
        "}", CASES, "}",
    ))


HEADER = r'''
const CONTROL_PLANE_ENABLED: bool = true;
mod control {
use cyxia_kernel_core::{
    control_plane::{
        Error, Identity, cpu0_v0199::BUSINESS_THREAD_ID_BASE,
        role_manifest_v0199::*, snapshot_store_v3::{SnapshotStore, Target, ViewGrant},
    },
    security::{Error as SecurityError, cap_record_v3::{CapRecordV3, SNAPSHOT_READ}, syscall::Syscall},
};
#[cfg(feature = "v040-cap-validate-native-gate-trial")]
use cyxia_kernel_core::security::{
    cap_record_v3::Label, cap_validate_bridge_v040::NativeViewCandidateGate,
};
const AUDIT_RIGHTS: u64 = AUDIT_READ | AUDIT_ACK;
#[derive(Clone, Copy)]
struct Setup { boot_epoch: u64, target: Target }
struct NativeControl {
    setup: Option<Setup>,
    views: [Option<CapRecordV3>; ROLE_COUNT],
    #[cfg(feature = "v040-cap-validate-native-gate-trial")]
    view_gates: [Option<NativeViewCandidateGate>; ROLE_COUNT],
    snapshots: SnapshotStore,
}
'''


CASES = r'''
const BOOT: u64 = 7;
const SELECTOR: u64 = 0x7c001;
const TARGET: Target = signed_d01::default_target(BOOT);
fn installed() -> (NativeControl, usize, NativeRole) {
    let role = Role::Security;
    let index = ROLES.iter().position(|r| *r == role).unwrap();
    let member = NativeRole {
        role, actor: Identity { id: role.id().into(), generation: 4 },
        ttbr0_root: 0x1000, private_rw: PrivateRegion { base: 0x2000, bytes: 0x1000 },
        caps: 0, control_ns_per_100ms: 1, cpu_mask: CONTROL_MASK, thread_count: 1, endpoint_id: 0,
    };
    let mut state = NativeControl {
        setup: None, views: [None; ROLE_COUNT],
        #[cfg(feature = "v040-cap-validate-native-gate-trial")]
        view_gates: [None; ROLE_COUNT],
        snapshots: SnapshotStore::new(BOOT).unwrap(),
    };
    state.snapshots.register_target(TARGET, |_| Ok(())).unwrap();
    state.bind_view(index, member, SNAPSHOT, SELECTOR, BOOT, TARGET).unwrap();
    state.setup = Some(Setup { boot_epoch: BOOT, target: TARGET });
    (state, index, member)
}

#[test]
fn exact_retry_and_retirement_rebind_only_the_successor() {
    let (mut state, i, mut role) = installed();
    state.bind_view(i, role, SNAPSHOT, SELECTOR, BOOT, TARGET).unwrap();
    let cap = state.views[i].unwrap();
    state.withdraw_view(i, role, cap).unwrap();
    assert!(state.views[i].is_none());
    let old = snapshot_grant(role, SELECTOR, TARGET).unwrap();
    assert_eq!(state.snapshots.confirm_protected_view(BOOT, TARGET, old), Err(Error::Denied));
    role.actor.generation += 1;
    state.bind_view(i, role, SNAPSHOT, SELECTOR + 1, BOOT, TARGET).unwrap();
    assert_eq!(state.views[i].unwrap().holder, role.actor);
    assert_eq!(state.snapshots.confirm_protected_view(BOOT, TARGET, old), Err(Error::Denied));
}

#[test]
fn missing_or_changed_store_row_permanently_fences_the_local_record() {
    for changed in [false, true] {
        let (mut state, i, mut role) = installed();
        let cap = state.views[i].unwrap();
        state.snapshots.revoke_view(role.actor, SELECTOR).unwrap();
        let mut other = snapshot_grant(role, SELECTOR, TARGET).unwrap();
        other.allowed_fields = 1;
        if changed { state.snapshots.register_protected_view(other, |_| Ok(())).unwrap(); }
        assert_eq!(state.bind_view(i, role, SNAPSHOT, SELECTOR, BOOT, TARGET), Err(Error::Denied));
        assert_eq!(state.withdraw_view(i, role, cap), Err(SecurityError::Unauthorized));
        assert_eq!(state.snapshots.confirm_protected_view(BOOT, TARGET, other), Err(Error::Denied));
        let fenced = state.views[i].unwrap();
        assert_eq!(fenced.check_snapshot_view(role.actor, TARGET.object, BOOT, role.role),
            Err(SecurityError::Stale));
        assert_eq!(state.withdraw_view(i, role, fenced), Err(SecurityError::Unauthorized));
        role.actor.generation += 1;
        assert_eq!(state.bind_view(i, role, SNAPSHOT, SELECTOR + 1, BOOT, TARGET), Err(Error::Denied));
    }
}

#[cfg(feature = "v040-cap-validate-native-gate-trial")]
#[test]
fn missing_candidate_still_withdraws_the_actual_grant() {
    let (mut state, i, role) = installed();
    let cap = state.views[i].unwrap();
    state.view_gates[i] = None;
    assert_eq!(state.withdraw_view(i, role, cap), Err(SecurityError::Unauthorized));
    let old = snapshot_grant(role, SELECTOR, TARGET).unwrap();
    assert_eq!(state.snapshots.confirm_protected_view(BOOT, TARGET, old), Err(Error::Denied));
}
'''


class SignedControlView(unittest.TestCase):
    def test_actual_restore_and_retirement(self):
        with tempfile.TemporaryDirectory(prefix="cyx-snapshot-view-") as directory:
            work = Path(directory)
            core = json.dumps(str(ROOT / "crates/kernel-core"))
            (work / "Cargo.toml").write_text(
                '[workspace]\n[package]\nname="native-view-host"\nversion="0.1.0"\n'
                'edition="2024"\n[lib]\npath="test.rs"\n[dependencies]\n'
                f'cyxia-kernel-core={{path={core}}}\n[features]\n'
                'v040-cap-validate-native-gate-trial=["cyxia-kernel-core/v040-cap-validate-bridge-trial"]\n'
            )
            (work / "test.rs").write_text(program())
            for enabled in (False, True):
                command = [os.environ.get("CARGO", "cargo"), "test", "--offline", "-j1",
                           "--lib", "--manifest-path", str(work / "Cargo.toml")]
                if enabled:
                    command += ["--locked", "--features", "v040-cap-validate-native-gate-trial"]
                result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=180)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"{3 if enabled else 2} passed; 0 failed", result.stdout)
                print(result.stdout)
