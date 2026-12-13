"""Run the native JIT owner against untouched V8 pages using the VM host seams."""
from pathlib import Path
import unittest

from tests.host.test_browser_runtime_vm import JIT, adapt_vm_fixture_source, execute, process_source


CASES = r'''
        fn lazy_object() -> (Vm, u64, jit::Request) {
            let mut v = browser_vm(2);
            let page = PAGE as u64;
            let ticket = jit_ticket(&mut v, 123, jit_request(1, jit::Command::BeginWrite,
                jit::Ticket::default(), 0, 0));
            let base = complete(v.linux_vm(SPACE, 123, 1,
                owner_alloc(2 * page, page, true, Protection::ReadWrite)));
            let request = jit_request(2, jit::Command::RegisterObject, ticket, base + page - 32, 64);
            assert!(v.states.is_empty());
            (v, base, request)
        }

        #[test]
        fn jit_lazy_registration_precedes_first_write_and_requires_both_remote_acks() {
            let (mut v, base, request) = lazy_object();
            let first = (base - v.base) / PAGE as u64;
            for turn in 0..4 {
                assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
                assert!(v.jit_request_retained(request.request_id));
                assert!(!v.jit_allows_entry(SPACE.actor));
                assert!(!jit::review_receipted(&v, request));
                JIT_CLAIMS.with(|c| assert!(c.borrow().is_empty()));
                assert_eq!(v.states.len(), turn / 2 + 1);
                assert_eq!(v.jit(SPACE, 123, jit::Request { length: 32, ..request }), Err(Errno::Again));
                for page in first..=first + 1 {
                    if let Some(m) = v.mapping(page) { assert!(m.write && !m.execute); }
                }
            }
            assert_eq!(jit_ticket(&mut v, 123, request), request.ticket);
            assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Complete(request.ticket)));
            assert!(v.jit_allows_entry(SPACE.actor));
            JIT_CLAIMS.with(|c| assert_eq!(c.borrow().len(), 2));
            let binding = v.owner_binding;
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            v.observe_enter(0, 7).unwrap();
            jit_stopped(&mut v, 0, 7);
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            let end = jit_request(3, jit::Command::EndWrite, request.ticket, 0, 0);
            assert_eq!(dual_cpu(&mut v, end), (request.ticket, 2));
            for page in first..=first + 1 {
                let m = v.mapping(page).unwrap();
                assert!(m.execute && !m.write);
            }
            assert_eq!(CLEAN_CALLS.with(|c| c.get()), 2);
        }

        #[test]
        fn jit_lazy_preflights_the_entire_object_before_reserving_any_frame() {
            for denial in 0..7 {
                let (mut v, base, mut request) = lazy_object();
                let page = PAGE as u64;
                match denial {
                    0 | 1 => {
                        let protection = if denial == 0 { Protection::None } else { Protection::Read };
                        complete(v.linux_vm(SPACE, 123, 2, linux_vm::Call::Mprotect {
                            address: base + page, length: page, protection,
                        }));
                    }
                    2 => request.ticket.content_generation += 1,
                    3 => request.length += page,
                    4 => {
                        let mut limits = v.budget.limits();
                        limits.committed_pages = v.usage().unwrap().committed_pages + 1;
                        v.budget = VmBudget::new(SPACE.actor, limits).unwrap();
                    }
                    5 => LEDGER.with(|l| l.borrow_mut().capacity = MAX_PAGES),
                    _ => EFFECTS.with(|e| e.borrow_mut().admission_error = Some(SvcError::Unauthorized)),
                }
                assert!(v.jit(SPACE, 123, request).is_err(), "denial {denial}");
                assert!(!v.jit_request_retained(request.request_id));
                assert!(!jit::review_receipted(&v, request));
                assert!(v.jit_allows_entry(SPACE.actor));
                assert!(v.states.is_empty());
                LEDGER.with(|l| assert!(l.borrow().reserved.is_empty()));
                JIT_CLAIMS.with(|c| assert!(c.borrow().is_empty()));
                EFFECTS.with(|e| assert_eq!(e.borrow().publications, 0));
            }
        }

        #[test]
        fn jit_lazy_separate_registrations_keep_the_original_ticket_across_retries() {
            let (mut v, base, request) = lazy_object();
            let page = PAGE as u64;
            for i in 0..2 {
                let address = base + i * page;
                let current = jit::Request { request_id: 2 + i, address, length: 8, ..request };
                assert_eq!(v.jit(SPACE, 0, current), Err(Errno::Again));
                assert_eq!(v.jit(SPACE, 123, current), Ok(jit::Outcome::Pending));
                let (rows, usage) = (v.states.len(), v.usage().unwrap());
                assert_eq!(v.jit(SPACE, 0, current), Ok(jit::Outcome::Pending));
                EFFECTS.with(|e| e.borrow_mut().ledger_error_once = Some(SvcError::Busy));
                assert_eq!(v.jit(SPACE, 123, current), Ok(jit::Outcome::Pending));
                assert_eq!((v.states.len(), v.usage().unwrap()), (rows, usage));
                assert!(v.mapping((address - v.base) / page).is_none());
                assert!(v.jit_overlaps(address, page));
                assert_eq!(v.linux_vm(SPACE, 123, 2 + i, linux_vm::Call::Mprotect {
                    address, length: page, protection: Protection::None,
                }), Ok(linux::Outcome::Refused(linux_vm::Error::Access)));
                assert_eq!(jit_ticket(&mut v, 123, current), request.ticket);
                assert_eq!(v.usage().unwrap(), usage);
                assert!(v.jit_allows_entry(SPACE.actor));
                let m = v.mapping((address - v.base) / page).unwrap();
                assert!(m.write && !m.execute);
                assert_eq!(v.tables.leaf(SPACE, address), Ok(m.descriptor().unwrap()));
            }
            EFFECTS.with(|e| {
                let e = e.borrow();
                assert_eq!(e.commits.len(), 2);
                assert!(e.admissions.iter().all(|(_, deadline)| *deadline == Some(123)));
            });
            assert_eq!(jit_ticket(&mut v, 123, jit_request(4, jit::Command::EndWrite,
                request.ticket, 0, 0)), request.ticket);
            assert_eq!(CLEAN_CALLS.with(|c| c.get()), 2);
        }

        #[test]
        fn jit_lazy_checks_the_actual_leaf_before_claiming_a_resident_frame() {
            let (mut v, base, request) = lazy_object();
            finish_anonymous_fault(&mut v, base, true);
            let first = (base - v.base) / PAGE as u64;
            let mapping = v.mapping(first).unwrap();
            LEAVES.with(|leaves| **leaves.borrow_mut().get_mut(&first).unwrap() = 0);
            assert_eq!(v.jit(SPACE, 123, request), Err(Errno::Conflict));
            assert!(!v.jit_request_retained(request.request_id));
            assert!(!jit::review_receipted(&v, request));
            assert!(v.mapping(first + 1).is_none());
            JIT_CLAIMS.with(|c| assert!(c.borrow().is_empty()));
            LEAVES.with(|leaves| **leaves.borrow_mut().get_mut(&first).unwrap() = mapping.descriptor().unwrap());
            assert_eq!(jit_ticket(&mut v, 123, request), request.ticket);
        }

        #[test]
        fn jit_lazy_interrupted_reservations_cannot_reopen_or_publish_code() {
            for interruption in 0..3 {
                let (mut v, base, request) = lazy_object();
                let first = (base - v.base) / PAGE as u64;
                for _ in 0..3 {
                    assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
                }
                if interruption != 0 {
                    EFFECTS.with(|e| {
                        if interruption == 1 { e.borrow_mut().admission_error = Some(SvcError::Unauthorized); }
                        else { e.borrow_mut().commit_error = Some(SvcError::Capacity); }
                    });
                    assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
                    EFFECTS.with(|e| {
                        e.borrow_mut().admission_error = None;
                        e.borrow_mut().commit_error = None;
                    });
                    assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
                }
                assert!(v.jit_request_retained(request.request_id));
                assert!(!jit::review_receipted(&v, request));
                assert!(!v.jit_allows_entry(SPACE.actor));
                assert!(!v.mapping(first).unwrap().execute);
                assert!(v.mapping(first + 1).is_none());
                JIT_CLAIMS.with(|c| assert!(c.borrow().is_empty()));
                v.try_retire().unwrap();
                assert!(v.retired && v.states.is_empty());
                LEDGER.with(|l| {
                    assert!(l.borrow().reserved.is_empty());
                    assert!(l.borrow().retained.is_empty());
                });
            }
        }
'''


class NativeJitLazyTests(unittest.TestCase):
    def test_registration_before_the_first_write(self):
        actual = process_source()
        end = actual.rfind("    }\n}")
        actual = actual[:end] + adapt_vm_fixture_source(CASES) + actual[end:]
        result = execute(actual, "jit-lazy", ("jit_lazy_",), (
            "v0303-native-owner-trial", "v0303-jit-tombstone-trial",
            "v0303-browser-capacity-trial", "v0303-dynamic-runtime-trial",
            "v0303-browser-runtime-trial", "v0303-segmented-runtime-trial",
            "v0303-browser-image-trial"), (JIT, Path(__file__)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("5 passed", result.stdout)


if __name__ == "__main__":
    unittest.main()
