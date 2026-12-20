"""Execute the actual Linux process owner and ABI/registration implementations.

The native Process module, Registration, AbiBinding, Linux decoder and complete
Context layout are read from production sources for every run. The qualified
package token is a fixture boundary: real signature/catalog verification is
covered by kernel-core's startup_catalog_v0199::linux_process_tests. The native
VM, scheduler/epoch and fatal-stop effects are scripted host seams. These tests
prove continuation custody and caller wiring, not EL0 execution, actual page
reclamation, PTE/TLB instructions, or formal MODEL_CHECK.
"""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from doctor import RUST_BIN, env

CORE = ROOT / "crates/kernel-core/src"
OWNER = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/linux_process.rs"
REGISTRATION = CORE / "security/linux_process.rs"
BINDING = CORE / "security/syscall_binding.rs"
LINUX_VM = CORE / "security/linux_vm.rs"
PACKAGE = CORE / "security/startup_catalog_v0199/linux_process.rs"
CONTEXT = ROOT / "crates/arch-aarch64/src/user.rs"
VM_OWNER = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_vm/linux.rs"
TEMPLATE = Path(__file__).with_name("linux_process_owner_harness.rs.in")


def item(source, signature, attributes=False):
    """Extract one complete production item without modifying its body."""
    start = source.index(signature)
    if attributes:
        line = source.rfind("\n", 0, start) + 1
        while line > 0:
            previous = source.rfind("\n", 0, line - 1) + 1
            if not source[previous:line].strip().startswith("#["):
                break
            line = previous
        start = line
    opening = source.index("{", start)
    depth = 1
    for position in range(opening + 1, len(source)):
        depth += (source[position] == "{") - (source[position] == "}")
        if depth == 0:
            return source[start:position + 1]
    raise ValueError(f"unterminated production item: {signature}")


def harness_source(owner_source=None):
    identity = (CORE / "control_plane/mod.rs").read_text()
    package = PACKAGE.read_text()
    context = CONTEXT.read_text()
    # Only unrelated unit-test declarations are excluded. All production
    # constructors, authentication and decoder bodies execute unmodified.
    binding = BINDING.read_text().split("\n#[cfg(test)]\nmod tests;", 1)[0]
    linux_vm = LINUX_VM.read_text().split("\n#[cfg(test)]\nmod tests {", 1)[0]
    replacements = {
        "// ACTUAL_IDENTITY": "\n".join(item(identity, signature, True)
            for signature in ("pub struct Identity {", "impl Identity {")),
        "// ACTUAL_SECURITY_ERROR": item(
            (CORE / "security/mod.rs").read_text(), "pub enum Error {", True),
        "// ACTUAL_PACKAGE_TOKEN": "\n".join(item(package, signature, True)
            for signature in ("pub struct VerifiedLinuxPackage {", "impl VerifiedLinuxPackage {")),
        "// ACTUAL_REGISTRATION": REGISTRATION.read_text(),
        "// ACTUAL_ABI_BINDING": binding,
        "// ACTUAL_LINUX_DECODER": linux_vm,
        "// ACTUAL_CONTEXT": "\n".join(item(context, signature, True)
            for signature in ("pub struct Context {", "impl Context {")),
        "// ACTUAL_OWNER": OWNER.read_text() if owner_source is None else owner_source,
        "// ACTUAL_VM_OUTCOME": item(VM_OWNER.read_text(), "pub(in super::super) enum Outcome {", True),
    }
    result = TEMPLATE.read_text()
    for marker, replacement in replacements.items():
        if result.count(marker) != 1:
            raise ValueError(f"expected one template marker: {marker}")
        result = result.replace(marker, replacement)
    return result


def execute(source, name, case=None, features=(), extra_inputs=()):
    rustc = Path(os.environ.get("RUSTC", str(RUST_BIN / "rustc")))
    if not rustc.is_absolute():
        raise ValueError("RUSTC must be one absolute executable path")
    evidence = os.environ.get("CYX_LINUX_PROCESS_OWNER_EVIDENCE_DIR")
    with tempfile.TemporaryDirectory(prefix="cyx-linux-process-owner-") as temporary:
        directory = Path(evidence) / name if evidence else Path(temporary)
        directory.mkdir(parents=True, exist_ok=True)
        source_path = directory / "harness.rs"
        binary = directory / "harness"
        source_path.write_text(source)
        command = [str(rustc), "--edition=2024", "--cfg",
                   'feature="v0303-linux-process-trial"', "--cfg", "cyxia_linux_process", "--test",
                   str(source_path), "-o", str(binary)]
        for feature in features:
            command.extend(["--cfg", f'feature="{feature}"'])
        compiled = subprocess.run(command, cwd=ROOT, env=env(), capture_output=True,
                                  text=True, timeout=120)
        run_command = [str(binary), "--test-threads=1"]
        if case is not None:
            run_command.extend(("--exact", f"owner::linux_process::tests::{case}"))
        result = None if compiled.returncode else subprocess.run(
            run_command, cwd=ROOT, env=env(), capture_output=True, text=True, timeout=30)
        if evidence:
            version = subprocess.run([str(rustc), "-vV"], cwd=ROOT, env=env(),
                                     capture_output=True, text=True, timeout=30)
            inputs = (OWNER, REGISTRATION, BINDING, LINUX_VM, PACKAGE, CONTEXT, VM_OWNER,
                      CORE / "security/mod.rs", CORE / "control_plane/mod.rs",
                      TEMPLATE, Path(__file__), ROOT / "tools/doctor.py") + tuple(extra_inputs)
            (directory / "compile.log").write_text(compiled.stdout + compiled.stderr)
            if result is not None:
                (directory / "run.log").write_text(result.stdout + result.stderr)
            receipt = {
                "kind": "HOST_ACTUAL_LINUX_PROCESS_OWNER_WITH_SCRIPTED_VM",
                "production_process_methods": True,
                "production_registration_and_abi_decoder": True,
                "production_context_layout": True,
                "qualified_package_token_is_fixture": True,
                "signature_verification_executed": False,
                "actual_vm_reclamation_executed": False,
                "actual_scheduler_executed": False,
                "actual_stop_root_capture_executed": False,
                "guest_execution": False,
                "formal_model_check": False,
                "negative_control": case is not None,
                "input_sha256": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                                 for path in inputs},
                "harness_sha256": hashlib.sha256(source.encode()).hexdigest(),
                "rustc_vV": version.stdout + version.stderr,
                "rustc_vV_exit": version.returncode,
                "compile_command": command,
                "compile_exit": compiled.returncode,
                "run_command": None if result is None else run_command,
                "run_exit": None if result is None else result.returncode,
            }
            (directory / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        if compiled.returncode:
            raise AssertionError(compiled.stdout + compiled.stderr)
        return result


class LinuxProcessOwnerTests(unittest.TestCase):
    def test_actual_owner_continuation_and_retirement(self):
        result = execute(harness_source(), "actual")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        cases = (
            "every_decoded_vm_call_is_captured_before_vm_work",
            "fresh_dispatch_revalidates_saved_binding_and_root_before_vm",
            "first_resumed_vm_refusal_restores_errno_without_acceptance",
            "complete_call_changes_only_x0_and_records_one_key",
            "linux_collision_numbers_never_reach_native_or_vm",
            "pending_moves_full_context_and_refuses_a_later_syscall",
            "resume_reuses_original_key_call_root_and_restores_full_context",
            "unaccepted_retry_can_return_error_without_closing_registration",
            "accepted_pending_error_keeps_context_and_native_obligations",
            "admission_fence_preserves_pending_without_new_vm_admission",
            "wrong_captured_root_or_holder_closes_before_decoder_and_vm",
            "close_retains_custody_until_native_retirement_is_observed",
            "each_physical_retirement_counter_blocks_final_publication",
            "request_ids_increase_for_new_calls_and_never_wrap",
            "thread_identity_is_bound_to_the_live_single_context",
            "clear_tid_retries_the_original_fragment_before_retirement",
            "clear_tid_never_writes_after_an_identity_or_epoch_change",
            "inaccessible_clear_tid_is_best_effort_without_privileged_writes",
            "stale_pin_after_partial_clear_cannot_publish_success",
            "linux_exit_and_exit_group_close_abi_before_retirement",
            "invalid_registration_geometry_is_rejected_before_use",
        )
        for case in cases:
            self.assertIn(f"::{case} ... ok", result.stdout)

    def negative(self, old, new, name, case, diagnostic):
        source = OWNER.read_text()
        self.assertEqual(source.count(old), 1, "negative-control anchor changed")
        result = execute(harness_source(source.replace(old, new)), name, case)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(diagnostic, result.stdout + result.stderr)

    def test_negative_control_vm_work_in_capture_is_detected(self):
        capture = "\n                self.pending = Some(PendingCall {"
        self.negative(
            capture,
            "\n                let _ = _vm.linux_vm(space, _deadline_ns, request_id, call);" + capture,
            "negative-vm-before-fresh-turn",
            "every_decoded_vm_call_is_captured_before_vm_work",
            "captured VM syscall must wait for its next paid dispatch")

    def test_negative_control_capture_is_not_acceptance(self):
        self.negative(
            "accepted: false,", "accepted: true,", "negative-capture-accepted",
            "every_decoded_vm_call_is_captured_before_vm_work",
            "capturing a call is not native VM acceptance")

    def test_negative_control_changed_space_on_exit_is_detected(self):
        self.negative(
            "&& captured_root == (space.root() | u64::from(space.asid) << 48)", "",
            "negative-changed-space-at-exit",
            "clear_tid_never_writes_after_an_identity_or_epoch_change",
            "clear_tid copied through a different root or ASID")

    def test_negative_control_stale_pin_is_not_an_invalid_user_pointer(self):
        self.negative(
            "Err(Errno::Fault) => break,", "Err(Errno::Fault | Errno::Stale) => break,",
            "negative-stale-pin-at-exit", "stale_pin_after_partial_clear_cannot_publish_success",
            "stale pin must close conservatively")

    def test_negative_control_context_not_moved_is_detected(self):
        self.negative(
            "\n                    context: core::mem::replace(context, user::Context::empty())",
            "\n                    context: user::Context::empty()", "negative-lost-context",
            "pending_moves_full_context_and_refuses_a_later_syscall",
            "pending must remove the runnable context")

    def test_negative_control_replaced_request_key_is_detected(self):
        self.negative(
            "pending.request_id, pending.call",
            "pending.request_id.wrapping_add(1), pending.call", "negative-new-key",
            "resume_reuses_original_key_call_root_and_restores_full_context",
            "continuation changed its original request key")

    def test_negative_control_accepted_error_return_is_detected(self):
        self.negative(
            "Err(error) if !pending.accepted =>", "Err(error) =>",
            "negative-accepted-errno",
            "accepted_pending_error_keeps_context_and_native_obligations",
            "accepted native work must not become a retryable user return")


if __name__ == "__main__":
    unittest.main()
