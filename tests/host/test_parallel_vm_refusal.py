"""Execute actual VM wrapper/mutation_resume and actual Linux Process together.

The inner operation, tables, stop delivery/cancellation and execution state are
explicit seams for precise cleanup failures. The independent parallel_vm_stop
suite executes the actual JIT exclusion producer and native stop/fence methods.
These tests qualify host caller/custody behavior, not SGIs, native concurrency,
PTE/TLB hardware, package signature verification or a guest workload.
"""
from pathlib import Path
import unittest
import re

from tests.host.test_linux_process_owner import (
    CORE, OWNER, VM_OWNER,
    execute, harness_source as owner_source, item,
)

NATIVE = VM_OWNER.parent.parent / "task_vm.rs"
TEMPLATE = Path(__file__).with_name("parallel_vm_refusal_harness.rs.in")

CASES = r'''
            fn protected_context() -> user::Context {
                let mut result = context(226);
                result.regs[0] = 0x1000_0000;
                result
            }
            fn protected_call() -> Call {
                Call::Mprotect { address: 0x1000_0000, length: 4096,
                                 protection: Protection::ReadWrite }
            }
            fn access_refusal() -> Result<vm::linux::Outcome, LinuxError> {
                Ok(vm::linux::Outcome::Refused(LinuxError::Access))
            }
            fn assert_custody(process: &Process, context: &user::Context, original: &[u64]) {
                let pending = process.pending.as_ref().expect("original request must remain owned");
                let request = vm_request(pending);
                assert!(request.accepted);
                assert_eq!(request.request_id, 1);
                assert_eq!(request.call, protected_call());
                assert_eq!(snapshot(&pending.context), original);
                assert_eq!(snapshot(context), snapshot(&user::Context::empty()));
            }
            fn capture(process: &mut Process, context: &mut user::Context,
                       vm: &mut vm::Vm, original: &[u64]) {
                assert_eq!(process.syscall(SPACE, SPACE.root_asid(), context, vm, 30),
                           RunState::Blocked, "capture must wait for a fresh paid VM dispatch");
                let pending = process.pending.as_ref().expect("capture must retain the request");
                let request = vm_request(pending);
                assert!(!request.accepted, "capture is not native VM acceptance");
                assert_eq!(pending.binding, process.binding);
                assert_eq!(pending.root_asid, SPACE.root_asid());
                assert_eq!(request.request_id, 1);
                assert_eq!(request.call, protected_call());
                assert_eq!(snapshot(&pending.context), original);
                assert_eq!(snapshot(context), snapshot(&user::Context::empty()));
                assert!(vm.calls.is_empty(), "capture must not invoke the inner VM");
                assert!(vm.pending_vm_stop.is_none(), "capture must not acquire a VM stop");
                assert!(vm.execution_stop.is_none());
                assert!(vm.execution.stopping.is_none());
                assert!(vm.execution.frozen.is_none());
                assert_eq!(vm.cleanup_calls, 0);
            }
            fn capture_then_begin_stop(process: &mut Process, context: &mut user::Context,
                                       vm: &mut vm::Vm, original: &[u64]) {
                capture(process, context, vm, original);
                assert_eq!(process.resume(SPACE, context, vm, 35), Some(RunState::Blocked),
                           "the fresh VM dispatch must retain its pending peer stop");
                assert_custody(process, context, original);
                assert_eq!(vm.pending_vm_stop, Some((1, protected_call())));
                assert!(vm.execution_stop.is_some());
                assert!(vm.calls.is_empty(), "no inner VM mutation may precede peer return");
            }

            #[test]
            fn parallel_refusal_eacces_restores_full_context_after_exact_stop_return() {
                let mut process = process();
                let mut context = protected_context();
                let original = snapshot(&context);
                let mut vm = vm::Vm::scripted([access_refusal()]);
                capture_then_begin_stop(&mut process, &mut context, &mut vm, &original);
                assert_custody(&process, &context, &original);
                assert_eq!(vm.pending_vm_stop, Some((1, protected_call())));
                let stop = vm.execution_stop;
                assert_eq!(process.resume(SPACE, &mut context, &mut vm, 40),
                           Some(RunState::Blocked));
                assert_custody(&process, &context, &original);
                assert!(vm.calls.is_empty(), "no inner VM mutation may precede peer return");
                assert_eq!(vm.linux_vm(SPACE, 41, 2, protected_call()), Err(LinuxError::Again));
                let changed = Call::Mprotect { address: 0x1000_0000, length: 8192,
                                               protection: Protection::ReadWrite };
                assert_eq!(vm.linux_vm(SPACE, 42, 1, changed), Err(LinuxError::Invalid));
                assert_eq!(vm.pending_vm_stop, Some((1, protected_call())));
                assert_eq!(vm.execution_stop, stop);
                vm.stop_ready = true;
                assert_eq!(process.resume(SPACE, &mut context, &mut vm, 50),
                           Some(RunState::Runnable),
                           "terminal JIT refusal must return EACCES instead of closing the process");
                assert_result_context(&context, original, LinuxError::Access as i64 as u64);
                assert!(process.authenticate_stop(SPACE, SPACE.root_asid()));
                assert!(!process.pending());
                assert!(vm.pending_vm_stop.is_none());
                assert!(vm.execution_stop.is_none());
                assert!(vm.execution.stopping.is_none());
                assert!(vm.execution.frozen.is_none());
                assert_eq!(vm.cleanup_calls, 1);
                assert_eq!(vm.calls, [vm::Invocation { space: SPACE, deadline: 50,
                    key: 1, call: protected_call() }]);
                assert_eq!(DIAGNOSTIC[0].load(Ordering::Acquire), 2);
                assert_eq!(DIAGNOSTIC[1].load(Ordering::Acquire), LinuxError::Access as i64 as u64);
            }

            #[test]
            fn parallel_refusal_cleanup_delay_keeps_context_and_exact_pending_key() {
                let mut process = process();
                let mut context = protected_context();
                let original = snapshot(&context);
                let mut vm = vm::Vm::scripted([access_refusal(), access_refusal()]);
                capture_then_begin_stop(&mut process, &mut context, &mut vm, &original);
                let stop = vm.execution_stop;
                vm.stop_ready = true;
                vm.cleanup_error = Some(crate::security::Error::Busy);
                assert_eq!(process.resume(SPACE, &mut context, &mut vm, 40),
                           Some(RunState::Blocked), "cleanup delay is not terminal completion");
                assert_custody(&process, &context, &original);
                assert_eq!(vm.execution_stop, stop);
                assert_eq!(vm.pending_vm_stop, Some((1, protected_call())));
                vm.cleanup_error = None;
                assert_eq!(process.resume(SPACE, &mut context, &mut vm, 50),
                           Some(RunState::Runnable));
                assert_result_context(&context, original, LinuxError::Access as i64 as u64);
                assert_eq!(vm.cleanup_calls, 2);
                assert!(vm.calls.iter().all(|call| call.key == 1 && call.call == protected_call()));
            }

            #[test]
            fn parallel_refusal_cleanup_failure_keeps_original_fail_closed_custody() {
                for error in [crate::security::Error::Unauthorized, crate::security::Error::Stale] {
                    let mut process = process();
                    let mut context = protected_context();
                    let original = snapshot(&context);
                    let mut vm = vm::Vm::scripted([access_refusal()]);
                    capture_then_begin_stop(&mut process, &mut context, &mut vm, &original);
                    let stop = vm.execution_stop;
                    vm.stop_ready = true;
                    vm.cleanup_error = Some(error);
                    assert_eq!(process.resume(SPACE, &mut context, &mut vm, 40),
                               Some(RunState::Exited), "cleanup failure must not become a user return");
                    assert_custody(&process, &context, &original);
                    assert_eq!(vm.execution_stop, stop);
                    assert_eq!(vm.pending_vm_stop, Some((1, protected_call())));
                    assert!(!process.authenticate_stop(SPACE, SPACE.root_asid()));
                    assert_eq!(report(8), 125);
                }
            }

            #[test]
            fn parallel_refusal_existing_unmap_or_protect_obligation_blocks_delivery() {
                for unmap in [false, true] {
                    let mut process = process();
                    let mut context = protected_context();
                    let original = snapshot(&context);
                    let mut vm = vm::Vm::scripted([access_refusal(), access_refusal()]);
                    capture_then_begin_stop(&mut process, &mut context, &mut vm, &original);
                    vm.stop_ready = true;
                    if unmap { vm.pending_unmap = Some(()); }
                    else { vm.pending_protect = Some(()); }
                    assert_eq!(process.resume(SPACE, &mut context, &mut vm, 40),
                               Some(RunState::Blocked));
                    assert_custody(&process, &context, &original);
                    assert!(vm.execution_stop.is_some());
                    assert_eq!(vm.cleanup_calls, 0);
                    vm.pending_unmap = None;
                    vm.pending_protect = None;
                    assert_eq!(process.resume(SPACE, &mut context, &mut vm, 50),
                               Some(RunState::Runnable));
                    assert_result_context(&context, original, LinuxError::Access as i64 as u64);
                }
            }

            #[test]
            fn parallel_refusal_remaining_stop_or_fence_blocks_delivery_after_cleanup_ok() {
                for frozen in [false, true] {
                    let mut process = process();
                    let mut context = protected_context();
                    let original = snapshot(&context);
                    let mut vm = vm::Vm::scripted([access_refusal(), access_refusal()]);
                    capture_then_begin_stop(&mut process, &mut context, &mut vm, &original);
                    vm.stop_ready = true;
                    vm.leave_stopping = !frozen;
                    vm.leave_frozen = frozen;
                    assert_eq!(process.resume(SPACE, &mut context, &mut vm, 40),
                               Some(RunState::Blocked), "an uncleared execution fence is not a refusal receipt");
                    assert_custody(&process, &context, &original);
                    assert_eq!(vm.pending_vm_stop, Some((1, protected_call())));
                    assert!(vm.execution_stop.is_none());
                    assert!(vm.execution.stopping.is_some() || vm.execution.frozen.is_some());
                    vm.execution.stopping = None;
                    vm.execution.frozen = None;
                    vm.leave_stopping = false;
                    vm.leave_frozen = false;
                    assert_eq!(process.resume(SPACE, &mut context, &mut vm, 50),
                               Some(RunState::Runnable));
                    assert_result_context(&context, original, LinuxError::Access as i64 as u64);
                }
            }

            #[test]
            fn parallel_refusal_partial_protect_error_is_never_reclassified_as_no_effects() {
                for completes_continuation in [false, true] {
                    let mut process = process();
                    let mut context = protected_context();
                    let original = snapshot(&context);
                    let mut vm = vm::Vm::scripted([Err(LinuxError::NoMemory)]);
                    capture_then_begin_stop(&mut process, &mut context, &mut vm, &original);
                    vm.stop_ready = true;
                    vm.pending_protect = Some(());
                    vm.physical = 1;
                    vm.clear_partial_protect = completes_continuation;
                    assert_eq!(process.resume(SPACE, &mut context, &mut vm, 40),
                               Some(RunState::Exited),
                               "accepted partial protect error must remain fail closed");
                    assert_custody(&process, &context, &original);
                    assert_eq!(vm.physical, 1, "an error must not pretend committed pages disappeared");
                    assert_eq!(vm.pending_protect.is_none(), completes_continuation);
                    assert_eq!(vm.execution_stop.is_none(), completes_continuation);
                    assert_eq!(DIAGNOSTIC[1].load(Ordering::Acquire), LinuxError::NoMemory as i64 as u64);
                    assert!(!process.authenticate_stop(SPACE, SPACE.root_asid()));
                    assert_eq!(report(8), 125);
                }
            }

            #[test]
            fn parallel_refusal_immediate_completed_stop_returns_errno_without_pending() {
                let mut process = process();
                let mut context = protected_context();
                let original = snapshot(&context);
                let mut vm = vm::Vm::scripted([access_refusal()]);
                vm.stop_ready = true;
                capture(&mut process, &mut context, &mut vm, &original);
                assert_eq!(process.resume(SPACE, &mut context, &mut vm, 40),
                           Some(RunState::Runnable));
                assert_result_context(&context, original, LinuxError::Access as i64 as u64);
                assert!(!process.pending());
                assert!(vm.pending_vm_stop.is_none());
                assert_eq!(vm.calls, [vm::Invocation { space: SPACE, deadline: 40,
                    key: 1, call: protected_call() }]);
                assert_eq!(DIAGNOSTIC[1].load(Ordering::Acquire), LinuxError::Access as i64 as u64);
                assert!(process.authenticate_stop(SPACE, SPACE.root_asid()));
            }
'''


def source(owner=None, wrapper=None):
    actual = owner_source(owner)
    native = NATIVE.read_text()
    linux = VM_OWNER.read_text() if wrapper is None else wrapper
    replacements = {
        "// ACTUAL_RPC_ERROR": item((CORE / "control_plane/control_rpc_v1.rs").read_text(),
                                    "pub enum Error {", True),
        "// ACTUAL_MANAGED": item(native, "fn managed<"),
        "// ACTUAL_MUTATION_RESUME": item(native, "pub(super) fn mutation_resume("),
        "// ACTUAL_OUTCOME": item(linux, "pub(in super::super) enum Outcome {", True),
        "// ACTUAL_ERRNO": item(linux, "fn errno("),
        "// ACTUAL_LINUX_VM": item(linux, "pub(in super::super) fn linux_vm("),
    }
    facade = TEMPLATE.read_text()
    for marker, value in replacements.items():
        if facade.count(marker) != 1:
            raise ValueError(f"expected one template marker: {marker}")
        facade = facade.replace(marker, value)
    actual = actual.replace(item(actual, "mod vm {"), facade, 1)
    tests = item(actual, "mod tests {")
    helpers = tests[:tests.index("            #[test]")]
    return actual.replace(tests, helpers + re.sub(r"\bvm\.(pending_vm_stop|pending_unmap|pending_protect|execution_stop|execution|retiring|base)\b", r"vm.header.\1", CASES) + "\n        }", 1)


def run_harness(harness, name, case=None):
    return execute(harness, name, case,
                   features=("v0303-group-parallel-trial",),
                   extra_inputs=(NATIVE, TEMPLATE, Path(__file__),
                                 CORE / "control_plane/control_rpc_v1.rs"))


class ParallelVmRefusalTests(unittest.TestCase):
    def test_actual_wrapper_and_process_refusal_custody(self):
        result = run_harness(source(), "parallel-refusal")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("7 passed", result.stdout)

    def test_negative_control_old_accepted_error_is_detected(self):
        old = "Ok(vm::linux::Outcome::Refused(error)) => error as i64 as u64,"
        owner = OWNER.read_text()
        self.assertEqual(owner.count(old), 1)
        changed = owner.replace(old,
            "Ok(vm::linux::Outcome::Refused(_)) => { self.close(); return Some(RunState::Exited); },")
        result = run_harness(source(owner=changed), "parallel-refusal-negative-old-error",
            "parallel_refusal_eacces_restores_full_context_after_exact_stop_return")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("terminal JIT refusal must return EACCES", result.stdout + result.stderr)

    def test_negative_control_skipped_cleanup_is_detected(self):
        old = "self.mutation_resume().map_err(errno)?;"
        linux = VM_OWNER.read_text()
        self.assertEqual(linux.count(old), 1)
        result = run_harness(source(wrapper=linux.replace(old, "self.header.execution_stop = None; self.header.execution.stopping = None;")),
            "parallel-refusal-negative-skipped-cleanup",
            "parallel_refusal_cleanup_delay_keeps_context_and_exact_pending_key")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("cleanup delay is not terminal completion", result.stdout + result.stderr)

    def test_negative_control_general_accepted_error_conversion_is_detected(self):
        old = "Err(error) if !pending.accepted =>"
        owner = OWNER.read_text()
        self.assertEqual(owner.count(old), 1)
        result = run_harness(source(owner=owner.replace(old, "Err(error) =>")),
            "parallel-refusal-negative-accepted-error",
            "parallel_refusal_partial_protect_error_is_never_reclassified_as_no_effects")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("accepted partial protect error must remain fail closed", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
