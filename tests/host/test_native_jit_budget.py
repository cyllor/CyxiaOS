"""Execute actual JIT continuations with bounded, counted hardware seams.

The clock cost is synthetic and establishes a work bound, not native latency.
Actual cache/TLB instructions and D01 accounting require separate Guest runs.
"""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_native_jit_owner import JIT, source, execute
from test_chromium_native_vm import ROOT, adapt_vm_fixture_source, block, declaration

OWNER = JIT.parent.parent / "task_services/native_owner.rs"
USER_CONTEXT = ROOT / "crates/arch-aarch64/src/user.rs"


def budget_source():
    actual = source()
    # Extend only the explicit hardware/clock seam; keep jit.rs bodies intact.
    marker = '        EFFECTS.with(|e| e.borrow_mut().timeline.push("dc-cvau"));'
    assert actual.count(marker) == 1
    actual = actual.replace(marker, '''        EFFECTS.with(|e| e.borrow_mut().now_ns += CLEAN_COST_NS.with(|c| c.get()));
        EFFECTS.with(|e| e.borrow_mut().timeline.push("dc-cvau"));''', 1)
    marker = "        static CLEAN_CALLS: core::cell::Cell<usize>"
    assert actual.count(marker) == 1
    actual = actual.replace(marker, '''        static CLEAN_COST_NS: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
        static CLEAN_CALLS: core::cell::Cell<usize>''', 1)
    actual = actual.replace("pub(super) fn review_phase", r'''
pub(super) fn budget_snapshot(vm: &super::Vm)
    -> Option<(Request, u64, u8, bool, usize, usize, [Option<TransitionKey>; MAX_PAGES])> {
    vm.header.jit.pending.map(|p| (p.request, p.fence, p.cursor, p.refused,
        p.next_slot, p.remaining, core::array::from_fn(|i| p.pages[i].and_then(|page| page.transition))))
}
pub(super) fn budget_sizes() -> [usize; 2] {
    [core::mem::size_of::<Pending>(), core::mem::size_of::<State>()]
}
pub(super) fn review_phase''', 1)
    actual = actual.replace("    // Explicit test seams.",
                            "    type AddressSpaceKey = pool::AddressSpaceKey;\n    // Explicit test seams.", 1)
    endpoint = ENDPOINT
    owner = OWNER.read_text()
    user = USER_CONTEXT.read_text()
    replacements = {
        "// ACTUAL_CONSTANTS": "\n".join(declaration(owner, name) for name in ("MAGIC", "WORDS", "BYTES")),
        "// ACTUAL_CONTEXT": block(user, "pub struct Context {", True) + "\n" + block(user, "impl Context {"),
        "// ACTUAL_CUSTODY": "\n".join(block(owner, item) for item in (
            "struct Pending {", "pub(super) struct State {", "impl State {", "fn errno(", "fn failure(")),
        "// ACTUAL_ENDPOINT_METHODS": "\n".join(block(owner, item) for item in (
            "pub(super) fn resume_native_owner(", "fn owner_execute(", "fn owner_jit_reply_delivered(")),
    }
    for marker, replacement in replacements.items():
        assert endpoint.count(marker) == 1
        endpoint = endpoint.replace(marker, replacement)
    end = actual.rfind("    }\n}")
    return actual[:end] + adapt_vm_fixture_source(TESTS) + endpoint + actual[end:]


ENDPOINT = r'''
        mod budget_endpoint {
            use super::*;
            use super::super as vm;
            mod user { // ACTUAL_CONTEXT
            }
            // ACTUAL_CONSTANTS
            const LANES: usize = 2;
            type Message = [u64; WORDS];
            #[derive(Debug, Eq, PartialEq)]
            enum RunState { Runnable, Blocked, Exited }
            enum RuntimeError { Retained, Rejected(i64) }
            // ACTUAL_CUSTODY

            // Explicit policy, authenticated pool and user-copy seams. The
            // endpoint resume/execute/reply-delivery bodies and Vm::jit are
            // actual production code; no native Context switch is claimed.
            struct Group { vm: Vm<'static>, native_owner: State, copied: Option<Message>, copies: usize }
            impl Group {
                fn runtime_current_actor(&self) -> Identity { SPACE.actor }
                fn runtime_current_space(&self) -> Space { SPACE }
                fn runtime_session_id(&self) -> u64 { 17 }
                fn runtime_authenticate(&self, root: u64) -> bool { root == 0x1234 }
                fn runtime_endpoint_space(&self, space: Space) -> Result<Option<vm::AddressSpaceKey>, RuntimeError> {
                    assert_eq!(space.actor, SPACE.actor); Ok(None)
                }
                fn runtime_is_installed(&self) -> bool { true }
                fn runtime_memory_owner(&self) -> bool { true }
                fn runtime_role(&self) -> u8 { 0 }
                fn runtime_is_child(&self) -> bool { false }
                fn runtime_vm_call<T>(&mut self, space: Space, call: impl FnOnce(&mut Vm) -> Result<T, Errno>) -> Result<T, Errno> {
                    assert_eq!(space.actor, SPACE.actor); call(&mut self.vm)
                }
                fn owner_message_session(&self, message: &mut Message) { message[6] = 17; }
                fn owner_copy_out(&mut self, address: u64, message: &Message) -> Result<(), RuntimeError> {
                    assert_eq!(address, 0x4567); self.copies += 1; self.copied = Some(*message); Ok(())
                }
                fn runtime_validate_write(&self, _: Space, _: u64, _: usize) -> Result<(), RuntimeError> { panic!("unaccepted input outside seam") }
                fn owner_accept_message(&mut self, _: &mut user::Context, _: u64, _: u64, _: &mut Message) -> Option<RunState> { panic!("unaccepted input outside seam") }
                fn native_owner_call(&mut self, _: &mut user::Context, _: u64, _: u64) -> Option<RunState> { panic!("unaccepted input outside seam") }
                fn owner_launch(&mut self, _: &mut Message, _: &user::Context) -> Result<bool, (bool, i64)> { panic!("launch outside seam") }
                fn owner_memory(&mut self, _: &mut Message, _: u64, _: u64) -> Result<bool, (bool, i64)> { panic!("memory endpoint outside seam") }
                fn runtime_release_child(&mut self, _: u64) -> Result<(), RuntimeError> { panic!("child outside seam") }
                // ACTUAL_ENDPOINT_METHODS
            }

            #[test]
            fn jit_budget_endpoint_keeps_original_message_context_and_resumes_fresh_deadline() {
                let (vm, request) = super::budget_endwrite(8);
                let mut message = [0; WORDS];
                message[0] = MAGIC; message[1] = 1; message[2] = 5;
                message[3] = request.request_id; message[6] = request.session_id;
                message[16] = request.ticket.request_id; message[17] = request.ticket.content_generation;
                message[18] = request.ticket.session_id;
                let mut saved = user::Context::empty();
                saved.regs[2] = 0x4567; saved.regs[12] = 0xabcdef;
                saved.pc = 0x7788; saved.sp = 0x9900; saved.tpidr_el0 = 0x1234;
                saved.simd[0] = [0x2233, 0x4455];
                let original = (saved.pc, saved.sp, saved.regs[12], saved.tpidr_el0, saved.simd[0]);
                let mut group = Group { vm, native_owner: State::new(), copied: None, copies: 0 };
                group.native_owner.pending = Some(Pending { message, context: saved,
                    actor: SPACE.actor, root: 0x1234, vm_key: 37, space: None, session: 17,
                    accepted: true, input_copied: true, completed: false });
                let mut stopped = user::Context::empty();
                let snapshot = jit::budget_snapshot(&group.vm);
                EFFECTS.with(|e| e.borrow_mut().now_ns = 2_000_000);
                for deadline in [0, 1_999_999, 2_000_000] {
                    assert_eq!(group.resume_native_owner(&mut stopped, deadline), Some(RunState::Blocked));
                    let pending = group.native_owner.pending.as_ref().unwrap();
                    assert_eq!(pending.message, message);
                    assert_eq!((pending.root, pending.vm_key, pending.space, pending.session), (0x1234, 37, None, 17));
                    assert_eq!((pending.context.pc, pending.context.sp, pending.context.regs[12], pending.context.tpidr_el0),
                        (original.0, original.1, original.2, original.3));
                    assert_eq!(pending.context.simd[0], original.4);
                    assert!(pending.accepted && pending.input_copied && !pending.completed);
                    assert_eq!(jit::budget_snapshot(&group.vm), snapshot);
                    assert_eq!(group.copies, 0);
                    assert_eq!(CLEAN_CALLS.with(|c| c.get()), 0);
                }
                for _ in 0..(MAX_PAGES * 2 + 8) {
                    let cleans = CLEAN_CALLS.with(|c| c.get());
                    let makes = EFFECTS.with(|e| e.borrow().publications);
                    let state = group.resume_native_owner(&mut stopped, now_ns() + 2_000_000);
                    assert!(CLEAN_CALLS.with(|c| c.get()) - cleans <= 1);
                    assert!(EFFECTS.with(|e| e.borrow().publications) - makes <= 1);
                    if state == Some(RunState::Runnable) { break; }
                    assert_eq!(state, Some(RunState::Blocked));
                    assert_eq!(group.native_owner.pending.as_ref().unwrap().message, message);
                    assert!(!group.vm.jit_allows_entry(SPACE.actor));
                }
                assert!(group.native_owner.pending.is_none());
                assert_eq!(group.copies, 1);
                assert_eq!(CLEAN_CALLS.with(|c| c.get()), 8);
                assert_eq!((stopped.regs[0], stopped.pc, stopped.regs[12]), (0, original.0, original.2));
                assert_eq!(group.copied.unwrap()[3], request.request_id);
                assert!(group.vm.jit_allows_entry(SPACE.actor));
                assert!(!jit::review_receipted(&group.vm, request), "actual reply delivery recycles the receipt once");
            }
        }
'''


TESTS = r'''
        fn budget_map_page(v: &mut Vm, at: u64) {
            let (commits, publications) = EFFECTS.with(|e| {
                let e = e.borrow(); (e.commits.len(), e.publications)
            });
            // Browser anonymous setup needs at most one reservation turn and
            // one continuation with the root's fresh L3 fault status.
            finish_anonymous_fault(v, at, true);
            let mapping = v.mapping((at - v.base) / PAGE as u64)
                .expect("JIT setup requires a mapped data page, not a retained reservation");
            assert!(mapping.present && mapping.write && !mapping.execute);
            assert_eq!(v.tables.leaf(SPACE, at), Ok(mapping.descriptor().unwrap()),
                "JIT setup leaf must match its mapped data page");
            EFFECTS.with(|e| {
                let e = e.borrow();
                assert_eq!(&e.commits[commits..], &[mapping.frame.handle]);
                assert_eq!(e.publications - publications, 1);
            });
        }

        fn budget_endwrite(pages: u64) -> (Vm, jit::Request) {
            let mut v = vm_with_geometry(placement::AnonymousGeometry::BrowserTrial256GiBV1);
            CLEAN_COST_NS.with(|c| c.set(0));
            v.budget = VmBudget::new(SPACE.actor, VmLimits {
                virtual_pages: v.region.pages(), committed_pages: SPARSE_PAGE_SLOTS as u64 + MAX_PAGES as u64,
                page_table_pages: 123, metadata_bytes: VM_METADATA_LIMIT_BYTES,
            }).unwrap();
            v.quota = SPARSE_PAGE_SLOTS;
            let ticket = jit_ticket(&mut v, 2_000_000,
                jit_request(1, jit::Command::BeginWrite, jit::Ticket::default(), 0, 0));
            let address = complete(v.linux_vm(SPACE, 2_000_000, 1,
                linux_mmap(0, pages, Protection::ReadWrite, false)));
            for page in 0..pages {
                let at = address + page * PAGE as u64;
                budget_map_page(&mut v, at);
                jit_ticket(&mut v, 2_000_000,
                    jit_request(page + 2, jit::Command::RegisterObject, ticket, at, 64));
            }
            let request = jit_request(pages + 2, jit::Command::EndWrite, ticket, 0, 0);
            assert_eq!(v.jit(SPACE, 2_000_000, request), Ok(jit::Outcome::Pending));
            (v, request)
        }

        fn budget_finish(v: &mut Vm, request: jit::Request) {
            for _ in 0..(SPARSE_PAGE_SLOTS * 4 + 16) {
                let before = CLEAN_CALLS.with(|c| c.get());
                let publications = EFFECTS.with(|e| e.borrow().publications);
                let deadline = now_ns().checked_add(2_000_000).unwrap();
                let result = v.jit(SPACE, deadline, request).unwrap();
                assert!(CLEAN_CALLS.with(|c| c.get()) - before <= 1,
                    "one resumed owner turn may clean at most one physical page");
                assert!(EFFECTS.with(|e| e.borrow().publications) - publications <= 1,
                    "one resumed owner turn may make at most one physical leaf");
                if matches!(result, jit::Outcome::Complete(_)) { return; }
                assert!(v.jit_request_retained(request.request_id));
                assert!(!v.jit_allows_entry(SPACE.actor));
            }
            panic!("original JIT request made no finite progress");
        }

        fn budget_phase(v: &mut Vm, request: jit::Request, wanted: u8) {
            for _ in 0..(SPARSE_PAGE_SLOTS * 4 + 16) {
                if jit::review_phase(v) == wanted { return; }
                assert_eq!(v.jit(SPACE, now_ns() + 2_000_000, request), Ok(jit::Outcome::Pending));
                assert!(!v.jit_allows_entry(SPACE.actor));
            }
            panic!("expected pending phase without a completion");
        }

        fn budget_retire(v: &mut Vm, request: jit::Request) {
            CLEAN_COST_NS.with(|c| c.set(0));
            EFFECTS.with(|e| e.borrow_mut().now_ns = u64::MAX);
            for _ in 0..(SPARSE_PAGE_SLOTS * 4 + 16) {
                match v.try_retire() {
                    Ok(()) => break,
                    Err(Errno::Again) => {
                        assert!(!v.jit_allows_entry(SPACE.actor));
                        assert!(!jit::review_receipted(v, request));
                    }
                    error => panic!("retirement failed: {error:?}"),
                }
            }
            assert!(v.retired && v.states.is_empty());
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert!(!jit::review_receipted(v, request));
            LEDGER.with(|l| {
                assert!(l.borrow().pins.is_empty());
                assert!(l.borrow().retained.is_empty());
            });
        }

        #[test]
        fn jit_budget_expired_accepted_break_keeps_exact_custody_without_work() {
            let (mut v, request) = budget_endwrite(8);
            let key = v.execution.frozen_request();
            let targets = v.execution.generations();
            let pins = LEDGER.with(|l| l.borrow().pins.clone());
            let timeline = EFFECTS.with(|e| e.borrow().timeline.clone());
            let publications = EFFECTS.with(|e| e.borrow().publications);
            EFFECTS.with(|e| e.borrow_mut().now_ns = 2_000_000);
            assert_eq!(v.jit(SPACE, 2_000_000, request), Ok(jit::Outcome::Pending));
            assert_eq!(CLEAN_CALLS.with(|c| c.get()), 0);
            assert_eq!(EFFECTS.with(|e| e.borrow().publications), publications);
            assert_eq!(EFFECTS.with(|e| e.borrow().timeline.clone()), timeline);
            assert_eq!(v.execution.frozen_request(), key);
            assert_eq!(v.execution.generations(), targets);
            assert_eq!(LEDGER.with(|l| l.borrow().pins.clone()), pins);
            assert!(v.jit_request_retained(request.request_id));
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert!(!jit::review_receipted(&v, request));
            budget_finish(&mut v, request);
            assert_eq!(CLEAN_CALLS.with(|c| c.get()), 8);
        }

        #[test]
        fn jit_budget_one_clean_or_make_per_turn_preserves_all_clean_before_rx() {
            let (mut v, request) = budget_endwrite(8);
            CLEAN_COST_NS.with(|c| c.set(400_000));
            EFFECTS.with(|e| e.borrow_mut().timeline.clear());
            budget_finish(&mut v, request);
            assert_eq!(CLEAN_CALLS.with(|c| c.get()), 8,
                "yielding must retain completed cleans instead of repeating them");
            assert_eq!(now_ns(), 3_200_000,
                "synthetic total cost is conserved across the fresh dispatches");
            let timeline = EFFECTS.with(|e| e.borrow().timeline.clone());
            let first_make = timeline.iter().position(|step| *step == "publish").unwrap();
            assert_eq!(timeline[..first_make].iter().filter(|step| **step == "dc-cvau").count(), 8);
            assert!(v.states.iter().all(|(_, _, state)| {
                let map = state.mapping().unwrap(); map.present && map.execute && !map.write
            }));
            assert!(v.jit_allows_entry(SPACE.actor));
            assert!(jit::review_receipted(&v, request));
            LEDGER.with(|l| assert!(l.borrow().pins.is_empty()));
        }

        #[test]
        fn jit_budget_multiple_batches_complete_one_original_request() {
            let (mut v, request) = budget_endwrite(10);
            budget_finish(&mut v, request);
            assert_eq!(CLEAN_CALLS.with(|c| c.get()), 10);
            assert_eq!(v.jit(SPACE, 0, request),
                Ok(jit::Outcome::Complete(request.ticket)),
                "completed receipt lookup is not new physical work");
            assert!(v.jit_allows_entry(SPACE.actor));
            LEDGER.with(|l| assert!(l.borrow().pins.is_empty()));
        }

        #[test]
        fn jit_budget_expired_deadline_preserves_every_accepted_phase() {
            for phase in [1, 6, 2, 3, 4, 5] {
                let (mut v, request) = budget_endwrite(10);
                budget_phase(&mut v, request, phase);
                let snapshot = jit::budget_snapshot(&v);
                let targets = v.execution.generations();
                let pins = LEDGER.with(|l| l.borrow().pins.clone());
                let timeline = EFFECTS.with(|e| e.borrow().timeline.clone());
                EFFECTS.with(|e| e.borrow_mut().now_ns = 2_000_000);
                assert_eq!(v.jit(SPACE, 2_000_000, request), Ok(jit::Outcome::Pending));
                assert_eq!(jit::review_phase(&v), phase);
                assert_eq!(jit::budget_snapshot(&v), snapshot);
                assert_eq!(v.execution.generations(), targets);
                assert_eq!(LEDGER.with(|l| l.borrow().pins.clone()), pins);
                assert_eq!(EFFECTS.with(|e| e.borrow().timeline.clone()), timeline);
                budget_finish(&mut v, request);
                assert_eq!(CLEAN_CALLS.with(|c| c.get()), 10);
            }
        }

        #[test]
        fn jit_budget_ack_consuming_deadline_defers_clean_with_original_targets() {
            let (mut v, request) = budget_endwrite(8);
            let snapshot = jit::budget_snapshot(&v);
            let targets = v.execution.generations();
            EFFECTS.with(|e| e.borrow_mut().clock_after_tlbi = Some(2_000_000));
            assert_eq!(v.jit(SPACE, 2_000_000, request), Ok(jit::Outcome::Pending));
            assert_eq!(CLEAN_CALLS.with(|c| c.get()), 0);
            assert_eq!(v.execution.pending_mask(), 0);
            assert_eq!(v.execution.generations(), targets);
            assert_eq!(jit::budget_snapshot(&v), snapshot);
            budget_finish(&mut v, request);
            assert_eq!(CLEAN_CALLS.with(|c| c.get()), 8);
        }

        #[test]
        fn jit_budget_later_clean_refusal_preserves_cursor_and_invalid_batch() {
            let (mut v, request) = budget_endwrite(8);
            let publications = EFFECTS.with(|e| e.borrow().publications);
            assert_eq!(v.jit(SPACE, 2_000_000, request), Ok(jit::Outcome::Pending));
            assert_eq!(CLEAN_CALLS.with(|c| c.get()), 1);
            let snapshot = jit::budget_snapshot(&v);
            CLEAN_FAIL_AT.with(|c| c.set(Some(2)));
            assert_eq!(v.jit(SPACE, 2_000_000, request), Err(Errno::Again));
            assert_eq!(jit::budget_snapshot(&v), snapshot);
            assert_eq!(EFFECTS.with(|e| e.borrow().publications), publications);
            for page in 0..8 { assert_eq!(v.tables.read_leaf(page), Ok(0)); }
            CLEAN_FAIL_AT.with(|c| c.set(None));
            budget_finish(&mut v, request);
            assert_eq!(CLEAN_CALLS.with(|c| c.get()), 9,
                "only the refused clean is retried; an earlier successful clean stays complete");
        }

        #[test]
        fn jit_budget_auth_loss_after_first_make_latches_through_busy_and_retirement() {
            let (mut v, request) = budget_endwrite(8);
            budget_phase(&mut v, request, 6);
            assert_eq!(CLEAN_CALLS.with(|c| c.get()), 8);
            assert_eq!(v.jit(SPACE, 2_000_000, request), Ok(jit::Outcome::Pending));
            assert_eq!(v.states.iter().filter(|(_, _, state)| state.mapping().unwrap().execute).count(), 1);
            let snapshot = jit::budget_snapshot(&v).unwrap();
            EFFECTS.with(|e| {
                let mut e = e.borrow_mut();
                e.admission_error = Some(SvcError::Unauthorized);
                e.ledger_error_once = Some(SvcError::Busy);
            });
            assert_eq!(v.jit(SPACE, 2_000_000, request), Err(Errno::Again));
            let refused = jit::budget_snapshot(&v).unwrap();
            assert!(refused.3);
            assert_eq!((refused.0, refused.1, refused.2, refused.6),
                (snapshot.0, snapshot.1, snapshot.2, snapshot.6));
            EFFECTS.with(|e| e.borrow_mut().admission_error = None);
            for _ in 0..(MAX_PAGES + 4) {
                if jit::review_phase(&v) == 0 { break; }
                assert_eq!(v.jit(SPACE, 2_000_000, request), Ok(jit::Outcome::Pending));
                assert!(!v.jit_allows_entry(SPACE.actor));
                assert!(!jit::review_receipted(&v, request));
            }
            assert_eq!(jit::review_phase(&v), 0);
            assert!(v.jit_request_retained(request.request_id));
            assert_eq!(v.states.iter().filter(|(_, _, state)| state.mapping().unwrap().execute).count(), 1,
                "the already-made RX leaf remains accounted for until VM retirement");
            assert_eq!(v.states.iter().filter(|(_, _, state)| !state.mapping().unwrap().present).count(), 7);
            budget_retire(&mut v, request);
        }

        #[test]
        fn jit_budget_none_retirement_drains_all_phases_with_ordinary_clock_expired() {
            for phase in [1, 6, 2, 3, 4, 5] {
                let (mut v, request) = budget_endwrite(10);
                budget_phase(&mut v, request, phase);
                budget_retire(&mut v, request);
            }
        }

        #[test]
        fn jit_budget_cursor_fits_existing_protected_storage() {
            // Measured from the unmodified production types at 3a5e12a2 with
            // the same cfgs and pinned host compiler. Target build separately
            // checks the complete 512 KiB owner metadata contract.
            assert_eq!(jit::budget_sizes(), [1712, 7816]);
        }
'''


class NativeJitBudgetTests(unittest.TestCase):
    def test_actual_jit_deadlines_and_physical_work_bound(self):
        result = execute(budget_source(), "jit-budget", ("jit_budget_",),
                         ("v0303-native-owner-trial", "v0303-jit-tombstone-trial",
                          "v0303-browser-capacity-trial"), (JIT, OWNER, USER_CONTEXT, Path(__file__)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("10 passed", result.stdout)

    def test_negative_control_retained_reservation_is_not_a_ready_jit_page(self):
        actual = budget_source()
        original = "finish_anonymous_fault(v, at, true);"
        self.assertEqual(actual.count(original), 1)
        mutant = actual.replace(original,
            "assert!(v.fault(SPACE, &current_fault(v, at, true)));", 1)
        result = execute(mutant, "jit-budget-reservation-only", (
            "--exact", "production::tests::jit_budget_expired_accepted_break_keeps_exact_custody_without_work"),
            ("v0303-native-owner-trial", "v0303-jit-tombstone-trial",
             "v0303-browser-capacity-trial"), (JIT, OWNER, USER_CONTEXT, Path(__file__)))
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("JIT setup requires a mapped data page, not a retained reservation",
                      result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
