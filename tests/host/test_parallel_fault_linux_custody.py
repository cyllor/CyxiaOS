"""Execute the real Group fault continuation together with the real VM owner.

Linux pending-call storage, runtime authentication and diagnostics are explicit
facades; the existing Linux Process suite separately executes its Again-to-
pending custody. CPU returns, PTEs, allocation and ledger effects use the VM
suite's counted host seams. No native concurrency or hardware ACK is claimed.
"""
from pathlib import Path
import unittest

from tests.host.test_chromium_native_vm import NATIVE, block, execute, adapt_vm_fixture_source
from tests.host.test_parallel_vm_stop import source as vm_source


PARALLEL = NATIVE.parent / "task_services/parallel.rs"
PROCESS = NATIVE.parent / "task_services/linux_process.rs"
FEATURES = ("v0303-browser-vm-trial", "v0303-native-owner-trial",
            "v0303-group-parallel-trial")

CASES = r'''
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum RunState { Runnable, Blocked, Exited }

        // A Process can retain an unaccepted Linux call after Again. The
        // production pending() predicate is included unchanged below.
        struct LinuxPending {
            pending: Option<(u64, linux_vm::Call)>,
            faults: usize,
        }
        impl LinuxPending {
            // ACTUAL_PROCESS_PENDING
            fn fault(&mut self) { self.faults += 1; }
        }
        // One-space selector seam; actual pool namespaces are tested separately.
        struct FaultPool { inner: Vm<'static> }
        impl FaultPool {
            fn key_for_space(&self, space: Space) -> Result<u8, Errno> {
                if space.actor == SPACE.actor && space.base == SPACE.base { Ok(0) }
                else { Err(Errno::Stale) }
            }
            fn with_space<T>(&mut self, key: u8, operation: impl FnOnce(&mut Vm<'_>) -> Result<T, Errno>) -> Result<T, Errno> {
                if key != 0 { return Err(Errno::Stale); }
                operation(&mut self.inner)
            }
        }
        struct Group {
            vm: FaultPool,
            owner: Space,
            linux: LinuxPending,
            parallel_faults: [Option<u64>; 2],
            actor: Identity,
        }
        const CAPTURED_ROOT: u64 = 0xb2_0000_0040_1000;
        impl Group {
            fn runtime_current_actor(&self) -> Identity { self.actor }
            fn runtime_current_space(&self) -> Space { self.owner }
            fn runtime_authenticate(&self, root: u64) -> bool { root == CAPTURED_ROOT }
            fn runtime_child_shared(&self) -> bool { true }
            // ACTUAL_GROUP_FAULT
        }
        fn fault_group() -> (Group, user::Context) {
            fault_group_geometry(placement::AnonymousGeometry::Legacy2MiB)
        }
        fn fault_group_geometry(geometry: placement::AnonymousGeometry) -> (Group, user::Context) {
            let mut v = vm_with_geometry(geometry);
            let address = complete(v.linux_vm(SPACE, 123, 1,
                linux_mmap(0, 1, Protection::ReadWrite, false)));
            let context = current_fault(&v, address, true);
            (Group {
                vm: FaultPool { inner: v }, owner: SPACE,
                linux: LinuxPending { pending: None, faults: 0 },
                parallel_faults: [None; 2],
                actor: Identity { id: SPACE.actor.id + 1, generation: SPACE.actor.generation },
            }, context)
        }
        fn service_idle_peer() {
            OWNER_CONTEXT.with(|c| {
                let (binding, _, generation) = c.borrow().unwrap();
                *c.borrow_mut() = Some((binding, 0, generation));
            });
            stop_requests::service_current();
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| {
                let (binding, _, generation) = c.borrow().unwrap();
                *c.borrow_mut() = Some((binding, 2, generation));
            });
        }

        #[test]
        fn parallel_fault_linux_unaccepted_call_cannot_block_its_fault_stop_owner() {
            let (mut group, fault) = fault_group();
            parallel_peer_enter(&mut group.vm);
            assert!(group.parallel_fault(&fault, CAPTURED_ROOT));
            let fault_stop = group.vm.execution_stop.unwrap();
            assert_eq!(group.parallel_faults[1], Some(CAPTURED_ROOT));
            assert_eq!(group.linux.faults, 0);
            let original = linux_mmap(0, 1, Protection::ReadWrite, false);
            assert_eq!(group.vm.linux_vm(SPACE, 123, 2, original), Err(linux_vm::Error::Again));
            assert!(!group.vm.linux_request_retained(2));
            group.linux.pending = Some((2, original));
            assert!(group.linux.pending());
            parallel_peer_return(&mut group.vm);
            assert_eq!(group.vm.execution_stop, Some(fault_stop));
            assert_eq!(group.resume_parallel_fault(&fault), Some(RunState::Runnable));
            assert_eq!(group.linux.faults, 1,
                "unaccepted Linux continuation must let original fault finish");
            assert!(group.parallel_faults[1].is_none());
            assert!(group.vm.execution_stop.is_none());
            assert_eq!(group.vm.states.len(), 1);
            // The same original Linux request now progresses after the fault
            // owner released its stop. No replacement key or context is used.
            let (id, call) = group.linux.pending.unwrap();
            assert_eq!((id, call), (2, original));
            let mut result = group.vm.linux_vm(SPACE, 123, id, call);
            for _ in 0..4 {
                if result != Ok(linux::Outcome::Pending) { break; }
                service_idle_peer();
                result = group.vm.linux_vm(SPACE, 123, id, call);
            }
            assert!(matches!(result, Ok(linux::Outcome::Complete(_))));
            assert_eq!((group.vm.used, group.vm.active_pages()), (2, 2));
            assert!(group.vm.execution_stop.is_none());
        }

        #[test]
        fn parallel_fault_linux_accepted_vm_stop_excludes_fault_until_completion() {
            let (mut group, fault) = fault_group();
            parallel_peer_enter(&mut group.vm);
            let original = linux_mmap(0, 1, Protection::ReadWrite, false);
            assert_eq!(group.vm.linux_vm(SPACE, 123, 2, original), Ok(linux::Outcome::Pending));
            let linux_stop = group.vm.execution_stop.unwrap();
            assert!(group.vm.linux_request_retained(2));
            group.linux.pending = Some((2, original));
            assert!(group.parallel_fault(&fault, CAPTURED_ROOT));
            assert_eq!(group.vm.execution_stop, Some(linux_stop));
            assert!(group.vm.states.is_empty());
            parallel_peer_return(&mut group.vm);
            assert_eq!(group.resume_parallel_fault(&fault), Some(RunState::Runnable));
            assert_eq!(group.linux.faults, 0,
                "fault must not borrow an accepted Linux stop");
            assert!(group.vm.states.is_empty());
            assert_eq!(group.vm.execution_stop, Some(linux_stop));
            assert_eq!(group.parallel_faults[1], Some(CAPTURED_ROOT));
            assert!(matches!(group.vm.linux_vm(SPACE, 123, 2, original),
                Ok(linux::Outcome::Complete(_))));
            group.linux.pending = None;
            for _ in 0..4 {
                assert_eq!(group.resume_parallel_fault(&fault), Some(RunState::Runnable));
                if group.parallel_faults[1].is_none() { break; }
                service_idle_peer();
            }
            assert_eq!(group.linux.faults, 1);
            assert_eq!(group.vm.states.len(), 1);
            assert!(group.vm.execution_stop.is_none());
        }

        #[test]
        fn parallel_fault_linux_wrong_captured_root_has_no_stop_or_mapping_effect() {
            let (mut group, fault) = fault_group();
            assert!(!group.parallel_fault(&fault, CAPTURED_ROOT ^ 0x1000));
            assert!(group.parallel_faults.iter().all(Option::is_none));
            assert!(group.vm.execution_stop.is_none());
            assert!(group.vm.states.is_empty());
            assert_eq!(group.linux.faults, 0);
        }

        #[test]
        fn parallel_fault_linux_browser_reservation_reenters_with_a_fresh_fault() {
            let (mut group, fault) = fault_group_geometry(placement::AnonymousGeometry::BrowserTrial256GiBV1);
            let binding = group.vm.owner_binding;
            assert!(group.parallel_fault(&fault, CAPTURED_ROOT));
            assert_eq!(group.linux.faults, 1);
            assert!(group.parallel_faults[1].is_none());
            assert!(group.vm.execution_stop.is_none());
            assert_eq!(group.resume_parallel_fault(&fault), None,
                "completed stop must not keep replaying its old parent-level ESR");
            let saved = group.vm.states.get(0, 0).unwrap().reserved.unwrap();
            assert!(group.vm.states.get(0, 0).unwrap().mapping().is_none());
            EFFECTS.with(|e| { assert!(e.borrow().commits.is_empty()); assert_eq!(e.borrow().publications, 0); });

            // A later paid EL0 entry retries the unchanged instruction and
            // hardware supplies the new missing L3 level. This host seam
            // derives it from the table walk, never from a saved old ESR.
            let fresh = current_fault(&group.vm.inner, fault.far, true);
            assert_eq!((fault.esr & 0x3f, fresh.esr & 0x3f), (5, 7));
            assert_eq!(fault.far, fresh.far);
            assert!(group.parallel_fault(&fresh, CAPTURED_ROOT));
            assert_eq!(group.linux.faults, 2);
            assert!(group.parallel_faults[1].is_none());
            assert!(group.vm.execution_stop.is_none());
            assert_eq!(group.vm.owner_binding, binding);
            assert_eq!(group.vm.states.get(0, 0).unwrap().mapping().unwrap().frame.handle, saved.handle);
            EFFECTS.with(|e| { assert_eq!(e.borrow().commits, [saved.handle]); assert_eq!(e.borrow().publications, 1); });
        }
'''


def source():
    fault = PARALLEL.read_text()
    cases = CASES.replace("&mut group.vm)", "&mut group.vm.inner)").replace("group.vm.", "vm.")
    cases = adapt_vm_fixture_source(cases).replace("vm.", "group.vm.inner.").replace("group.vm.inner.inner", "group.vm.inner")
    cases = cases.replace("// ACTUAL_GROUP_FAULT", "\n".join(
        block(fault, signature) for signature in (
            "pub(super) fn parallel_fault(", "fn resume_parallel_fault(")))
    cases = cases.replace("// ACTUAL_PROCESS_PENDING", block(
        PROCESS.read_text(), "pub(super) fn pending("))
    actual = vm_source()
    end = actual.rfind("    }\n}")
    return actual[:end] + cases + actual[end:]


class ParallelFaultLinuxCustodyTests(unittest.TestCase):
    def run_case(self, actual, name, selected="parallel_fault_linux_"):
        return execute(actual, name, filters=(selected,), features=FEATURES,
            extra_inputs=(Path(__file__), PARALLEL, PROCESS))

    def test_actual_group_fault_and_vm_stop_orderings(self):
        result = self.run_case(source(), "parallel-fault-linux-custody")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("4 passed", result.stdout)

    def test_negative_control_generic_process_pending_deadlock_is_detected(self):
        actual = source()
        old = "let result = self.vm.with_space(as_key, |view| {"
        new = "if self.linux.pending() { return Some(RunState::Runnable); } " + old
        self.assertEqual(actual.count(old), 1)
        result = self.run_case(actual.replace(old, new), "parallel-fault-linux-broad-pending",
            "parallel_fault_linux_unaccepted_call_")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("unaccepted Linux continuation must let original fault finish", result.stdout)

    def test_negative_control_linux_stop_theft_is_detected(self):
        actual = source()
        original = block(NATIVE.read_text(), "pub(super) fn mutation_stop(")
        changed = original.replace("if self.header.pending_vm_stop.is_some() {", "if false {")
        self.assertNotEqual(original, changed)
        self.assertEqual(actual.count(original), 1)
        result = self.run_case(actual.replace(original, changed), "parallel-fault-linux-stop-theft",
            "parallel_fault_linux_accepted_vm_stop_")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("fault must not borrow an accepted Linux stop", result.stdout)


if __name__ == "__main__":
    unittest.main()
