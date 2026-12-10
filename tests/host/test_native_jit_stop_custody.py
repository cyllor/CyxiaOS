"""Actual native JIT/VM methods retain separate fault and request stop owners.

CPU return and TLB transport are explicit host seams. These tests do not
substitute for native multi-CPU or browser execution.
"""
from pathlib import Path
import unittest

from tests.host.test_parallel_vm_stop import source, execute
from tests.host.test_chromium_native_vm import adapt_vm_fixture_source


CASES = r'''
        #[test]
        fn jit_stop_custody_new_request_cannot_consume_a_fault_gate() {
            let mut v = vm();
            assert_eq!(v.mutation_stop(), Ok(true));
            let fault_stop = v.execution_stop.unwrap();
            let request = jit_request(1, jit::Command::BeginWrite, jit::Ticket::default(), 0, 0);
            assert_eq!(v.jit(SPACE, 123, request), Err(Errno::Again));
            assert_eq!(v.execution_stop, Some(fault_stop));
            assert!(v.execution.frozen_request().is_none());
            assert!(!v.jit_request_retained(1));
            no_allocations_or_publications();
            v.mutation_resume().unwrap();
            let ticket = jit_ticket(&mut v, 123, request);
            assert_eq!(ticket.request_id, 1);
        }

        #[test]
        fn jit_stop_custody_matching_jit_stop_and_pending_fence_keep_progress() {
            let mut v = vm();
            parallel_peer_enter(&mut v);
            let request = jit_request(1, jit::Command::BeginWrite, jit::Ticket::default(), 0, 0);
            assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
            let stop = v.execution_stop.unwrap();
            assert!(v.jit_request_retained(1));
            assert_eq!(v.jit(SPACE, 123, jit_request(2, jit::Command::BeginWrite,
                jit::Ticket::default(), 0, 0)), Err(Errno::Again));
            parallel_peer_return(&mut v);
            assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
            assert_eq!(v.execution_stop, Some(stop));
            assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((v.owner_binding, 0, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((v.owner_binding, 2, 7)));
            jit_ticket(&mut v, 123, request);
            assert!(v.execution_stop.is_none());
            assert!(v.jit_allows_entry(SPACE.actor));
        }

        #[test]
        fn jit_stop_custody_page_retirement_and_old_receipt_do_not_steal_fault_gate() {
            let (mut v, address, ticket) = jit_page();
            jit_ticket(&mut v, 123, jit_request(3, jit::Command::EndWrite, ticket, 0, 0));
            let retire = jit_request(4, jit::Command::RetireRange, jit::Ticket::default(), address, PAGE as u64);
            assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending));
            assert!(v.jit_request_retained(4));
            jit_ticket(&mut v, 123, retire);
            assert!(v.states.is_empty());
            assert_eq!(v.mutation_stop(), Ok(true));
            let fault_stop = v.execution_stop.unwrap();
            assert!(matches!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Complete(_))));
            assert_eq!(v.execution_stop, Some(fault_stop));
            v.mutation_resume().unwrap();
        }
'''


class NativeJitStopCustodyTests(unittest.TestCase):
    def test_actual_jit_admission_and_existing_continuations_have_distinct_stop_owners(self):
        actual = source()
        end = actual.rfind("    }\n}")
        actual = actual[:end] + adapt_vm_fixture_source(CASES) + actual[end:]
        result = execute(actual, "jit-stop-custody", filters=("jit_stop_custody_",), features=(
            "v0303-browser-vm-trial", "v0303-native-owner-trial", "v0303-group-parallel-trial",
            "v0303-jit-tombstone-trial", "v0303-browser-capacity-trial"),
            extra_inputs=(Path(__file__),))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("3 passed", result.stdout)


if __name__ == "__main__":
    unittest.main()
