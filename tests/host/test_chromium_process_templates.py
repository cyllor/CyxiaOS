"""Compile the actual bounded sandbox template / inheritance / ABI-bridge candidates.

WP-07 host negatives for BA-03/BA-04 (port plan §5.1.1, §6.1; BR-18/19/21).
The Rust tests execute the production no_std modules with only Identity/Error
type seams, exactly like test_chromium_browser_vm. They prove the candidate
contract rules: out-of-template FD/mapping/capability rejection, the §5.1.1
machine-readable inheritance whitelist and privilege-reduction commit point,
the §6.1 entry matrix (transport/encoding/failure semantics), and the
forged-role/ABI/collision/install-failure-no-pass negatives.

This installs no real sandbox (that needs a verified Linux loader), defines no
syscall number/wire/reserved semantics, and is not target EL1 enforcement or a
gate result. AbiBinding's Linux branch keeps its internal ENOSYS refusal; the
cross-check against the live binding runs under cargo test in
security::syscall_binding::tests.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from doctor import RUST_BIN, env

SECURITY = ROOT / "crates/kernel-core/src/security"

HARNESS = '''
#![allow(dead_code)]
mod control_plane {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Identity { pub id: u64, pub generation: u64 }
    impl Identity { pub const fn valid(self) -> bool { self.id != 0 && self.generation != 0 } }
}
mod security {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Error { Invalid, Unauthorized, Stale, Conflict, Capacity, Busy, Unknown, Exhausted }
    #[path = "TEMPLATES"] pub mod process_templates;
    #[path = "INHERITANCE"] pub mod inheritance_matrix;
    #[path = "BRIDGE"] pub mod abi_bridge_matrix;
}

use control_plane::Identity;
use security::Error;
use security::abi_bridge_matrix::{self, AbiKind, BridgeRequest, EntryClass};
use security::inheritance_matrix::{
    self, CapabilityView, DisplayView, FdView, Generations, InheritanceView, MappingView,
    MojoView, QuotaView, RuntimeView,
};
use security::process_templates::{
    Access, CapGrant, FdGrant, InstallStep, MappingGrant, ProcessTemplate, Role, SandboxInstall,
};

const OWNER: Identity = Identity { id: 7, generation: 3 };
const PARENT: Identity = Identity { id: 20, generation: 4 };
const STEPS: [InstallStep; 4] = [
    InstallStep::PolicyValidated,
    InstallStep::SupplyReserved,
    InstallStep::ChildRestricted,
    InstallStep::InheritanceSanitized,
];

fn renderer_template() -> ProcessTemplate<2, 2, 2> {
    ProcessTemplate::new(
        Role::Renderer,
        &[
            FdGrant { object: 10, generation: 5, access: Access::Read },
            FdGrant { object: 11, generation: 5, access: Access::Read },
        ],
        &[
            MappingGrant { owner: OWNER, start: 0x1000, end: 0x3000, write: false, execute: false, shared: true },
            MappingGrant { owner: OWNER, start: 0x4000, end: 0x5000, write: false, execute: false, shared: true },
        ],
        &[
            CapGrant { kind: 1, generation: 9 },
            CapGrant { kind: 2, generation: 9 },
        ],
    ).unwrap()
}

fn clean_view() -> InheritanceView {
    InheritanceView {
        fd: FdView { in_template: true, generation_matches: true, access_preserved: true,
                     fork_without_exec: true, cloexec: false, removed_from_fork_table: false },
        mojo: MojoView { present: true, interface_allowed: true, peer_session_matches: true,
                         admin_endpoint: false, endpoint_live: true },
        mapping: MappingView { in_template: true, owner_matches: true, permissions_within_grant: true,
                               fd_closed: false, truly_invalidated: false },
        capability: CapabilityView { requested: 0b010, current_authorization: 0b110,
                                     parent_delegable: 0b110, package_ceiling: 0b110,
                                     template_mask: 0b110, revocation_generation_matches: true },
        display: DisplayView { credential_requested: false, child_role: Role::Renderer,
                               registered_window_owner: false, session_allowed: false,
                               buffer_transfer_only: false },
        runtime: RuntimeView { parent_generation: 7, child_generation: 7, closure_matches: true,
                               executable_mappings_approved: true },
        quota: QuotaView { child_reservation: 8, ledger_available: 16,
                           shared_pages_double_counted: false, resets_cumulative_budget: false,
                           clears_accepted_obligations: false },
    }
}

fn gens() -> Generations {
    Generations { process: 1, package: 2, policy: 3, revocation: 4 }
}

#[test]
fn candidate_launch_sequence_releases_only_after_protected_commit() {
    let template = renderer_template();
    assert_eq!(template.role(), Role::Renderer);
    assert!(template.check_fd(10, 5, Access::Read).is_ok());
    assert_eq!(template.check_fd(99, 5, Access::Read), Err(Error::Unauthorized));
    assert_eq!(template.check_cap(3, 9, 0b1110, 0b1110, 0b1110), Err(Error::Unauthorized));
    let allowed = inheritance_matrix::derivation_classes(Role::Zygote, Role::Renderer).unwrap();
    let retained = inheritance_matrix::sanitize_view(&clean_view()).unwrap();
    assert_eq!(retained & !allowed, 0);
    let mut install = SandboxInstall::new(Role::Renderer, 1).unwrap();
    for step in STEPS { install.advance(step).unwrap(); }
    // Every step done but not committed: still no release.
    assert!(!install.may_release());
    assert_eq!(
        inheritance_matrix::commit_release(install.may_release(), true, retained, allowed, gens(), gens()),
        Err(Error::Unauthorized)
    );
    install.complete(1).unwrap();
    assert!(install.may_release());
    assert_eq!(
        inheritance_matrix::commit_release(install.may_release(), true, retained, allowed, gens(), gens()),
        Ok(())
    );
}

#[test]
fn mid_install_failure_blocks_release_even_with_clean_objects() {
    let allowed = inheritance_matrix::derivation_classes(Role::Zygote, Role::Renderer).unwrap();
    let retained = inheritance_matrix::sanitize_view(&clean_view()).unwrap();
    let mut install = SandboxInstall::new(Role::Renderer, 1).unwrap();
    install.advance(STEPS[0]).unwrap();
    install.advance(STEPS[1]).unwrap();
    install.fail();
    assert!(!install.may_release());
    assert_eq!(
        inheritance_matrix::commit_release(install.may_release(), true, retained, allowed, gens(), gens()),
        Err(Error::Unauthorized)
    );
    // Terminal: no completion or further step resurrects a failed install.
    assert!(install.complete(1).is_err());
    assert!(install.advance(STEPS[2]).is_err());
    assert!(!install.may_release());
}

#[test]
fn forged_role_and_policy_mismatch_block_the_sequence() {
    // argv claims renderer but the installed template is network: forged role.
    assert_eq!(
        inheritance_matrix::validate_derivation(PARENT, Role::Zygote, Role::Renderer, Role::Network),
        Err(Error::Unauthorized)
    );
    // An unlisted derivation relation fails closed.
    assert_eq!(
        inheritance_matrix::derivation_classes(Role::Renderer, Role::Renderer),
        Err(Error::Unauthorized)
    );
    // Unknown/stale policy version at completion fails the install closed.
    let mut install = SandboxInstall::new(Role::Renderer, 1).unwrap();
    for step in STEPS { install.advance(step).unwrap(); }
    assert_eq!(install.complete(2), Err(Error::Stale));
    assert!(!install.may_release());
    assert!(install.complete(1).is_err());
}

#[test]
fn out_of_template_fd_and_cloexec_without_exec_block_release() {
    let mut view = clean_view();
    view.fd.in_template = false;
    view.fd.cloexec = true;
    view.fd.removed_from_fork_table = false;
    // CLOEXEC purifies nothing on fork-without-exec; the FD must be removed.
    assert_eq!(inheritance_matrix::sanitize_view(&view), Err(Error::Unauthorized));
    view.fd.removed_from_fork_table = true;
    assert!(inheritance_matrix::sanitize_view(&view).is_ok());
    // FD close is not mapping revocation.
    let mut view = clean_view();
    view.mapping.in_template = false;
    view.mapping.fd_closed = true;
    view.mapping.truly_invalidated = false;
    assert_eq!(inheritance_matrix::sanitize_view(&view), Err(Error::Unauthorized));
}

#[test]
fn bridge_matrix_linux_entries_record_enosys_and_reject_collisions() {
    for entry in abi_bridge_matrix::MATRIX.iter() {
        if entry.caller_abi == AbiKind::LinuxAarch64 {
            assert_eq!(abi_bridge_matrix::linux_missing_result(entry), Some(-38));
        }
        assert!(!entry.linux_backend_enrolled);
    }
    for class in EntryClass::ALL {
        let e = abi_bridge_matrix::entry(class).unwrap();
        for number in [0x40u64, 0x50, 0x4359_5810, 0, 5, u64::MAX] {
            let req = BridgeRequest {
                class, claimed_abi: e.caller_abi, claimed_role: e.caller_roles[0],
                request_version: e.request_version, request_bytes: 64, attachments: 1,
                raw_syscall_number: Some(number),
            };
            assert_eq!(abi_bridge_matrix::validate_request(req), Err(Error::Unauthorized));
        }
        // A forged ABI claim cannot select the entry.
        let mut req = BridgeRequest {
            class, claimed_abi: e.caller_abi, claimed_role: e.caller_roles[0],
            request_version: e.request_version, request_bytes: 64, attachments: 1,
            raw_syscall_number: None,
        };
        req.claimed_abi = match e.caller_abi { AbiKind::NativeV3 => AbiKind::LinuxAarch64, AbiKind::LinuxAarch64 => AbiKind::NativeV3 };
        assert_eq!(abi_bridge_matrix::validate_request(req), Err(Error::Unauthorized));
    }
}
'''


class ProcessTemplateCoreTests(unittest.TestCase):
    def test_actual_candidate_modules_and_cross_module_sequence(self):
        for name in ("process_templates.rs", "inheritance_matrix.rs", "abi_bridge_matrix.rs"):
            self.assertTrue((SECURITY / name).is_file(), f"{name} is missing")
        source = (
            HARNESS.replace("TEMPLATES", str(SECURITY / "process_templates.rs"))
            .replace("INHERITANCE", str(SECURITY / "inheritance_matrix.rs"))
            .replace("BRIDGE", str(SECURITY / "abi_bridge_matrix.rs"))
        )
        rustc = os.environ.get("RUSTC", str(RUST_BIN / "rustc"))
        with tempfile.TemporaryDirectory(prefix="cyx-process-templates-") as folder:
            path = Path(folder)
            (path / "test.rs").write_text(source)
            built = subprocess.run(
                [rustc, "--edition=2024", "--test", str(path / "test.rs"), "-o", str(path / "tests")],
                cwd=ROOT, env=env(), capture_output=True, text=True, timeout=180,
            )
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            run = subprocess.run(
                [str(path / "tests"), "--test-threads=1"],
                cwd=ROOT, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("test result: ok", run.stdout)
            # Cross-module integration negatives produced by this harness.
            for name in (
                "candidate_launch_sequence_releases_only_after_protected_commit",
                "mid_install_failure_blocks_release_even_with_clean_objects",
                "forged_role_and_policy_mismatch_block_the_sequence",
                "out_of_template_fd_and_cloexec_without_exec_block_release",
                "bridge_matrix_linux_entries_record_enosys_and_reject_collisions",
            ):
                self.assertIn(name + " ... ok", run.stdout)
            # The modules' own unit negatives also execute in this harness.
            for name in (
                "out_of_template_fd_mapping_and_capability_are_rejected",
                "mid_install_failure_and_policy_mismatch_never_release",
                "whitelist_covers_every_class_and_denies_unlisted_derivations",
                "commit_point_consumes_one_generation_and_never_passes_failure",
                "collision_and_reserved_numbers_never_select_a_bridge_entry",
                "forged_abi_and_role_claims_are_rejected",
            ):
                self.assertIn(name + " ... ok", run.stdout)


if __name__ == "__main__":
    unittest.main()
