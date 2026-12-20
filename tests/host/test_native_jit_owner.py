"""Execute actual native JIT methods with explicit bounded hardware seams.

The real canonical FrameMeta guard is tested independently in kernel-core.
This suite exercises actual native transition/control code, not real cache/TLB
instructions or V8. The mailbox suite separately executes actual IRQ protocol.
"""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, NATIVE, block, harness_source, execute, adapt_vm_fixture_source

JIT = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_vm/jit.rs"


def source():
    actual = harness_source()
    # A harness nesting difference requires only narrower Rust visibility;
    # every method body, request, object and transition record remains actual.
    jit = JIT.read_text().replace("pub(in super::super::super)", "pub(super)")
    jit = jit.replace("pub(in super::super)", "pub(super)")
    # Read-only test observations; no production method is replaced.
    jit += r"""
pub(super) fn review_phase(vm: &super::Vm) -> u8 {
    vm.header.jit.pending.map_or(0, |p| match p.phase {
        Phase::Break=>1, Phase::ReadyPublish=>2, Phase::Publish=>3, Phase::Commit=>4, Phase::NextBatch=>5,
        Phase::Make=>6,
        #[cfg(feature = "v0303-browser-runtime-trial")]
        Phase::Populate=>7 })
}
pub(super) fn review_receipted(vm: &super::Vm, req: Request)->bool {
    vm.jit_receipts.completed().any(|r|r.request==req)
}
pub(super) fn diagnostic() -> [u64; 9] {
    core::array::from_fn(|i| DIAGNOSTIC[i].load(Ordering::Acquire))
}
"""
    actual = actual.replace("    mod protect {", "    mod jit {\n" + jit + "\n}\n    mod protect {", 1)
    actual = actual.replace("                retiring: false,", "                jit: jit::State::new(),\n                execution_stop: None,\n                retiring: false,", 1)
    stop_methods = ("fn execution_stop_key(", "fn begin_execution_stop(",
                    "fn poll_execution_stop(", "fn begin_stopped_execution_fence(",
                    "fn cancel_execution_stop(", "fn cancel_stopped_execution_fence(")
    actual = actual.replace("    impl Vm<'_> {", "    impl Vm<'_> {\n" + "\n".join(
        block(NATIVE.read_text(), signature) for signature in stop_methods), 1)
    actual = actual.replace("    mod tlb_requests {", STOP_TRANSPORT + "\n    mod tlb_requests {", 1)
    actual = actual.replace("            assert!(!execute);", "            assert!(!(write && execute));")
    actual = actual.replace("Ok((index + 1) * 4 + u64::from(write) * 2 + 1)",
                            "Ok((index + 1) * 4 + u64::from(write) * 2 + 1 + (u64::from(execute) << 48))")
    actual = actual.replace("mapping.write, false).unwrap()", "mapping.write, mapping.execute).unwrap()")
    actual = actual.replace("    pub mod copy_window {", """    pub mod copy_window {
        pub unsafe fn clean_code(_: u64, _: crate::control_plane::Identity,
            _: u8) -> Result<(), crate::security::Error> {
            crate::production::host_clean_code()
        }
""", 1)
    actual = actual.replace("    // Explicit test seams.", """    pub(super) fn host_clean_code() -> Result<(), SvcError> {
        EFFECTS.with(|e| e.borrow_mut().timeline.push("dc-cvau"));
        let call = CLEAN_CALLS.with(|c| { let next = c.get() + 1; c.set(next); next });
        if CLEAN_FAIL_AT.with(|c| c.get()) == Some(call) { Err(SvcError::Busy) } else { Ok(()) }
    }
    // Explicit test seams.""", 1)
    actual = actual.replace("    mod tlb_requests {", """    mod tlb_requests {
        pub(super) fn start_code(binding: super::OwnerBinding, fence: u64,
            generations: [u64; 8]) -> Result<(), super::SvcError> {
            super::EFFECTS.with(|e| e.borrow_mut().timeline.push("code-publication-round"));
            start(binding, fence, generations)
        }
""", 1)
    actual = actual.replace("    thread_local! {", """    impl Ledger<'_> {
        fn can_claim_jit(&mut self, h: Handle) -> Result<(), SvcError> {
            if self.retained.iter().filter(|&&f| f == h).count() != 1
                || self.shares.contains(&h) || self.pins.contains(&h) { return Err(SvcError::Busy); }
            Ok(())
        }
        fn claim_jit(&mut self, h: Handle) -> Result<(), SvcError> {
            self.can_claim_jit(h)?;
            JIT_CLAIMS.with(|c| { if !c.borrow().contains(&h) { c.borrow_mut().push(h); } });
            Ok(())
        }
        fn check_jit(&mut self, h: Handle, pins: u32) -> Result<(), SvcError> {
            if !JIT_CLAIMS.with(|c| c.borrow().contains(&h))
                || self.retained.iter().filter(|&&f| f == h).count() != 1
                || self.pins.iter().filter(|&&f| f == h).count() != pins as usize
                || self.shares.contains(&h) { return Err(SvcError::Busy); }
            Ok(())
        }
        fn release_jit(&mut self, h: Handle) -> Result<(), SvcError> {
            self.check_jit(h, 0)?;
            JIT_CLAIMS.with(|c| c.borrow_mut().retain(|f| *f != h)); Ok(())
        }
    }
    thread_local! {
        static JIT_CLAIMS: RefCell<Vec<Handle>> = const { RefCell::new(Vec::new()) };
        static CLEAN_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
        static CLEAN_FAIL_AT: core::cell::Cell<Option<usize>> = const { core::cell::Cell::new(None) };
""", 1)
    actual = actual.replace("            tlb_requests::reset();", "            tlb_requests::reset();\n            stop_requests::reset();\n            JIT_CLAIMS.with(|c| c.borrow_mut().clear());\n            CLEAN_CALLS.with(|c| c.set(0));\n            CLEAN_FAIL_AT.with(|c| c.set(None));")
    end = actual.rfind("    }\n}")
    actual = actual[:end] + adapt_vm_fixture_source(TESTS) + actual[end:]
    return actual


STOP_TRANSPORT = r'''
    // Explicit deterministic transport seam. The real native mailbox and IRQ
    // path are separately source-executed by test_native_owner_stop.py.
    // A selected simulated CPU must return before its own stop ACK is visible;
    // this receipt is independent of the TLB/code-publication transport.
    mod stop_requests {
        use super::*;
        #[derive(Clone, Copy)]
        struct Request { binding: OwnerBinding, key: u64, generations: [u64; 8], ack: u64 }
        thread_local! {
            static REQUEST: RefCell<Option<Request>> = const { RefCell::new(None) };
            static RUNNING: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
        }
        pub(super) fn reset() {
            REQUEST.with(|r| *r.borrow_mut() = None);
            RUNNING.with(|r| r.set(0));
        }
        pub(super) fn enter(binding: OwnerBinding, generation: u64) -> Result<(), SvcError> {
            let (current, cpu, incarnation) = owner_context::authorize(binding.subject())?;
            if current != binding || incarnation != generation { return Err(SvcError::Stale); }
            if REQUEST.with(|r| r.borrow().is_some()) { return Err(SvcError::Busy); }
            RUNNING.with(|r| r.set(r.get() | (1 << cpu)));
            Ok(())
        }
        pub(super) fn simulated_complete_user_return(binding: OwnerBinding, generation: u64) {
            let (current, cpu, incarnation) = owner_context::authorize(binding.subject()).unwrap();
            assert_eq!(current, binding);
            assert_eq!(incarnation, generation);
            RUNNING.with(|r| r.set(r.get() & !(1 << cpu)));
            service_current();
        }
        pub(super) fn start(binding: OwnerBinding, key: u64, generations: [u64; 8]) -> Result<(), SvcError> {
            REQUEST.with(|r| {
                let mut request = r.borrow_mut();
                if let Some(old) = *request {
                    if old.binding != binding || old.key != key || old.generations != generations {
                        return Err(SvcError::Busy);
                    }
                } else { *request = Some(Request { binding, key, generations, ack: 0 }); }
                Ok(())
            })
        }
        pub(super) fn service_current() {
            let Some((binding, cpu, generation)) = OWNER_CONTEXT.with(|c| *c.borrow()) else { return; };
            if RUNNING.with(|r| r.get()) & (1 << cpu) != 0 { return; }
            REQUEST.with(|r| {
                if let Some(request) = r.borrow_mut().as_mut() {
                    if request.binding == binding && generation != 0 && request.generations[cpu] == generation {
                        request.ack |= 1 << cpu;
                    }
                }
            });
        }
        pub(super) fn completed(binding: OwnerBinding, key: u64, generations: [u64; 8]) -> Result<u64, SvcError> {
            REQUEST.with(|r| r.borrow().filter(|q| q.binding == binding && q.key == key && q.generations == generations)
                .map(|q| q.ack).ok_or(SvcError::Stale))
        }
        pub(super) fn finish(binding: OwnerBinding, key: u64) -> Result<(), SvcError> {
            REQUEST.with(|r| {
                let mut current = r.borrow_mut();
                let request = current.as_ref().ok_or(SvcError::Stale)?;
                if request.binding != binding || request.key != key { return Err(SvcError::Stale); }
                let mask = request.generations.iter().enumerate().fold(0, |m, (i, g)| m | if *g == 0 { 0 } else { 1 << i });
                if request.ack != mask { return Err(SvcError::Busy); }
                *current = None; Ok(())
            })
        }
    }
'''


TESTS = r'''
        fn jit_stopped(v: &mut Vm, cpu: usize, generation: u64) {
            stop_requests::simulated_complete_user_return(v.owner_binding, generation);
            v.observe_stopped(cpu, generation).unwrap();
        }
        fn jit_request(id: u64, command: jit::Command, ticket: jit::Ticket, address: u64, length: u64) -> jit::Request {
            jit::Request { request_id: id, session_id: 17, writer: SPACE.actor,
                command, ticket, address, length }
        }
        fn jit_ticket(v: &mut Vm, deadline: u64, request: jit::Request) -> jit::Ticket {
            // Advance only the current target; tests must explicitly service
            // every remote CPU before calling this bounded completion helper.
            for _ in 0..(SPARSE_PAGE_SLOTS * 4 + 16) {
                match v.jit(SPACE, deadline, request).unwrap() {
                    jit::Outcome::Complete(ticket) => return ticket,
                    jit::Outcome::Pending => assert!(!v.jit_allows_entry(SPACE.actor)),
                }
            }
            panic!("expected definite completion within the bounded phases")
        }
        fn jit_advance_to(v: &mut Vm, request: jit::Request, phase: u8) {
            for _ in 0..(MAX_PAGES * 2 + 8) {
                if jit::review_phase(v) == phase { return; }
                assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
                assert!(!v.jit_allows_entry(SPACE.actor));
                assert!(!jit::review_receipted(v, request));
            }
            panic!("expected requested phase without an early receipt");
        }
        fn jit_page() -> (Vm, u64, jit::Ticket) {
            let mut v = vm();
            let ticket = jit_ticket(&mut v, 123, jit_request(1, jit::Command::BeginWrite, jit::Ticket::default(), 0, 0));
            let address = complete(v.linux_vm(SPACE, 123, 1, linux_mmap(0, 1, Protection::ReadWrite, false)));
            assert!(v.fault(SPACE, &current_fault(&v, address, true)));
            jit_ticket(&mut v, 123, jit_request(2, jit::Command::RegisterObject, ticket, address, 64));
            (v, address, ticket)
        }
        #[test]
        fn jit_native_publish_and_rewrite_use_real_vm_transitions() {
            let mut v = vm();
            let ticket = jit_ticket(&mut v, 123, jit_request(1, jit::Command::BeginWrite,
                jit::Ticket::default(), 0, 0));
            let address = complete(v.linux_vm(SPACE, 123, 1, linux_mmap(0, 1, Protection::ReadWrite, false)));
            assert!(v.fault(SPACE, &current_fault(&v, address, true)));
            let old_protect = linux_vm::Call::Mprotect { address, length: PAGE as u64,
                protection: Protection::ReadWrite };
            complete(v.linux_vm(SPACE, 123, 2, old_protect));
            jit_ticket(&mut v, 123, jit_request(2, jit::Command::RegisterObject, ticket, address, 64));
            let end = jit_request(3, jit::Command::EndWrite, ticket, 0, 0);
            assert!(v.jit_allows_entry(SPACE.actor));
            assert!(!v.jit_allows_entry(Identity { id: 11, generation: 7 }));
            jit_ticket(&mut v, 123, end);
            let published = v.states.get(0, 0).unwrap().mapping().unwrap();
            assert!(!published.write && published.execute);
            assert!(v.jit_allows_entry(Identity { id: 11, generation: 7 }));
            assert_eq!(v.linux_vm(SPACE, 123, 2, old_protect), Ok(linux::Outcome::Complete(0)));
            assert!(v.states.get(0, 0).unwrap().mapping().unwrap().execute,
                "an old receipt query must neither change permissions nor acquire a new JIT effect");
            assert_eq!(v.unmap(SPACE.actor, 123, [selector(v.owner.generation, REGION_CAP),
                0, PAGE as u64, 3, 0, 0]), Err(Errno::Auth));
            assert_eq!(v.protect_owned(SPACE.actor, 123, 3,
                Operation::Linux(linux_vm::Call::Mprotect { address, length: PAGE as u64,
                    protection: Protection::ReadWrite }), 0, 0, 1, Protection::ReadWrite,
                v.permissions[0].unwrap()), Err(Errno::Auth));
            let timeline = EFFECTS.with(|e| e.borrow().timeline.clone());
            let clean = timeline.iter().position(|e| *e == "dc-cvau").unwrap();
            let publish = timeline.iter().rposition(|e| *e == "publish").unwrap();
            let round = timeline.iter().position(|e| *e == "code-publication-round").unwrap();
            assert!(clean < publish && publish < round);
            let rewrite = jit_ticket(&mut v, 123, jit_request(4, jit::Command::BeginWrite, jit::Ticket::default(), 0, 0));
            let writing = v.states.get(0, 0).unwrap().mapping().unwrap();
            assert!(writing.write && !writing.execute);
            assert_eq!(writing.frame.handle, published.frame.handle);
            assert!(rewrite.content_generation > ticket.content_generation);
            assert_eq!(v.linux_vm(SPACE, 123, 3, linux_vm::Call::Mprotect { address, length: PAGE as u64,
                protection: Protection::ReadWrite }), Ok(linux::Outcome::Refused(linux_vm::Error::Access)));
            jit_ticket(&mut v, 123, jit_request(5, jit::Command::EndWrite, rewrite, 0, 0));
        }
        #[test]
        fn jit_native_missing_remote_code_ack_keeps_entry_closed() {
            let (mut v, _, ticket) = jit_page();
            let binding = v.owner_binding;
            for cpu in [0, 2] {
                OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, cpu, 7)));
                v.observe_enter(cpu, 7).unwrap();
                jit_stopped(&mut v, cpu, 7);
            }
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            let end = jit_request(3, jit::Command::EndWrite, ticket, 0, 0);
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert_eq!(v.tables.read_leaf(0), Ok(0));
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending)); // start the BBM target round
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            jit_advance_to(&mut v, end, 2);
            assert!(!v.jit_allows_entry(SPACE.actor));
            let map = v.states.get(0, 0).unwrap().mapping().unwrap();
            assert!(map.execute && !map.write, "RX PTE does not itself release the native execution gate");
            assert_eq!(v.jit(SPACE, 123, jit_request(4, jit::Command::BeginWrite, ticket, 0, 0)), Err(Errno::Again));
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending)); // new publication key
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending)); // target notification
            assert_eq!(v.execution.pending_mask(), 4);
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            jit_ticket(&mut v, 123, end);
            assert!(v.jit_allows_entry(SPACE.actor));
        }
        #[test]
        fn jit_native_running_context_is_not_a_tlb_ack() {
            let mut v = vm();
            v.observe_enter(2, 7).unwrap();
            let begin = jit_request(1, jit::Command::BeginWrite, jit::Ticket::default(), 0, 0);
            assert_eq!(v.jit(SPACE, 123, begin), Ok(jit::Outcome::Pending));
            assert!(v.jit_request_retained(begin.request_id));
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert_eq!(v.execution.running_mask(), 1 << 2);
            jit_stopped(&mut v, 2, 7);
            jit_ticket(&mut v, 123, begin);
        }
        #[test]
        fn jit_native_two_running_targets_need_distinct_stop_tlb_and_publication_receipts() {
            let (mut v, _, ticket) = jit_page();
            let binding = v.owner_binding;
            for cpu in [0, 2] {
                OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, cpu, 7)));
                v.observe_enter(cpu, 7).unwrap();
            }
            let end = jit_request(3, jit::Command::EndWrite, ticket, 0, 0);
            let old_leaf = v.tables.read_leaf(0).unwrap();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.execution.running_mask(), 5);
            assert_eq!(v.tables.read_leaf(0), Ok(old_leaf));
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert_eq!(v.jit(SPACE, 123, jit::Request { length: 4, ..end }), Err(Errno::Again));
            stop_requests::service_current();
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.tables.read_leaf(0), Ok(old_leaf), "IRQ delivery alone cannot break a PTE");
            jit_stopped(&mut v, 0, 7);
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.execution.running_mask(), 4);
            assert_eq!(v.tables.read_leaf(0), Ok(old_leaf), "one target cannot acknowledge the other");
            assert_eq!(CLEAN_CALLS.with(|c| c.get()), 0);
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            jit_stopped(&mut v, 2, 7);
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.tables.read_leaf(0), Ok(0));
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.execution.pending_mask(), 4, "stop receipts are not TLB receipts");
            assert!(!v.jit_allows_entry(SPACE.actor));
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.execution.pending_mask(), 0, "completed BBM remains separate from a later publication key");
            jit_advance_to(&mut v, end, 2);
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.execution.pending_mask(), 4, "BBM receipts are not code-publication receipts");
            assert!(v.states.get(0, 0).unwrap().mapping().unwrap().execute);
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert!(v.execution_stop_key().is_some(), "native gate stays closed through code publication");
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            jit_ticket(&mut v, 123, end);
            assert!(v.jit_allows_entry(SPACE.actor));
            assert!(v.execution_stop_key().is_none());
        }
        #[test]
        fn jit_native_exit_retains_stop_until_final_vm_retirement_receipt() {
            let (mut v, _, ticket) = jit_page();
            let binding = v.owner_binding;
            for cpu in [0, 2] {
                OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, cpu, 7)));
                v.observe_enter(cpu, 7).unwrap();
            }
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            let end = jit_request(3, jit::Command::EndWrite, ticket, 0, 0);
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.try_retire(), Err(Errno::Again));
            assert!(v.jit_request_retained(3));
            assert!(!v.retired && !v.states.is_empty());
            for cpu in [0, 2] {
                OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, cpu, 7)));
                jit_stopped(&mut v, cpu, 7);
            }
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            assert_eq!(v.try_retire(), Err(Errno::Again));
            assert!(v.execution_stop_key().is_some());
            assert!(v.jit_request_retained(3));
            assert!(!v.retired && !v.states.is_empty());
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            v.try_retire().unwrap();
            assert!(v.retired && v.states.is_empty());
            assert!(v.execution_stop_key().is_none());
            assert!(!v.jit_allows_entry(SPACE.actor));
        }
        #[test]
        fn jit_native_admission_again_retains_no_effect_and_retries_the_original_key() {
            let mut v = vm();
            let begin = jit_request(1, jit::Command::BeginWrite, jit::Ticket::default(), 0, 0);
            EFFECTS.with(|e| {
                let mut e = e.borrow_mut();
                e.now_ns = 10;
                e.metadata_error = Some(Errno::Again);
            });
            assert_eq!(v.jit(SPACE, 123, begin), Err(Errno::Again));
            assert!(!v.jit_request_retained(1));
            assert!(v.jit_allows_exec());
            assert_eq!(v.fence_sequence, 0);
            let diagnostic = jit::diagnostic();
            assert_eq!(diagnostic, [0x4359_584a_4447_3131, 1, 17, 4, 4,
                Errno::Again as i64 as u64, 10, 10, 123]);
            EFFECTS.with(|e| {
                let mut e = e.borrow_mut();
                e.now_ns = 123;
                e.metadata_error = None;
            });
            assert_eq!(v.jit(SPACE, 123, begin), Err(Errno::Again));
            assert!(!v.jit_request_retained(1));
            assert!(v.jit_allows_exec());
            assert_eq!(v.fence_sequence, 0);
            let ticket = jit_ticket(&mut v, 300, begin);
            assert_eq!((ticket.request_id, ticket.content_generation, ticket.session_id), (1, 1, 17));
            assert_eq!(v.fence_sequence, 1);
            assert_eq!(jit::diagnostic()[4], 4);
            assert_eq!(jit::diagnostic()[6..], [123, 123, 123]);
        }
        #[test]
        fn jit_native_exec_session_preserves_old_receipts_without_key_collision() {
            let mut v = vm();
            assert!(v.jit_allows_exec());
            let begin = jit_request(1, jit::Command::BeginWrite, jit::Ticket::default(), 0, 0);
            let first = jit_ticket(&mut v, 123, begin);
            assert!(!v.jit_allows_exec());
            jit_ticket(&mut v, 123, jit_request(2, jit::Command::EndWrite, first, 0, 0));
            assert!(v.jit_allows_exec());
            let after_exec = jit::Request { session_id: 18, ..begin };
            let second = jit_ticket(&mut v, 123, after_exec);
            assert_eq!(second.session_id, 18);
            assert!(second.content_generation > first.content_generation);
            assert_eq!(v.jit(SPACE, 123, begin), Ok(jit::Outcome::Complete(first)));
            assert!(!v.jit_allows_exec());
        }
        #[test]
        fn jit_native_later_clean_refusal_does_not_leave_a_partial_make() {
            let mut v = vm();
            let ticket = jit_ticket(&mut v, 123, jit_request(1, jit::Command::BeginWrite,
                jit::Ticket::default(), 0, 0));
            let address = complete(v.linux_vm(SPACE, 123, 1, linux_mmap(0, 2, Protection::ReadWrite, false)));
            for page in 0..2 {
                assert!(v.fault(SPACE, &current_fault(&v, address + page * PAGE as u64, true)));
            }
            jit_ticket(&mut v, 123, jit_request(2, jit::Command::RegisterObject, ticket,
                address, 2 * PAGE as u64));
            CLEAN_FAIL_AT.with(|c| c.set(Some(2)));
            let end = jit_request(3, jit::Command::EndWrite, ticket, 0, 0);
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.jit(SPACE, 123, end), Err(Errno::Again));
            assert!(v.jit_request_retained(end.request_id));
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert_eq!(v.tables.read_leaf(0), Ok(0));
            assert_eq!(v.tables.read_leaf(1), Ok(0));
            CLEAN_FAIL_AT.with(|c| c.set(None));
            jit_ticket(&mut v, 123, end);
            for page in 0..2 {
                let mapping = v.states.get(0, page).unwrap().mapping().unwrap();
                assert!(mapping.execute && !mapping.write);
            }
        }
        #[test]
        fn jit_native_exit_drains_original_transition_and_separate_retirement_pins() {
            let (mut v, _, ticket) = jit_page();
            let binding = v.owner_binding;
            for cpu in [0, 2] {
                OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, cpu, 7)));
                v.observe_enter(cpu, 7).unwrap();
                v.observe_stopped(cpu, 7).unwrap();
            }
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            let end = jit_request(3, jit::Command::EndWrite, ticket, 0, 0);
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.try_retire(), Err(Errno::Again));
            LEDGER.with(|l| assert_eq!(l.borrow().pins.len(), 1));
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            assert_eq!(v.try_retire(), Err(Errno::Again));
            assert!(v.jit_request_retained(end.request_id));
            assert_eq!(v.tables.read_leaf(0), Ok(0));
            LEDGER.with(|l| assert_eq!(l.borrow().pins.len(), 1));
            assert_eq!(jit::review_phase(&v), 6);
            assert_eq!(v.try_retire(), Err(Errno::Again)); // finish the bounded make/refusal step
            assert_eq!(jit::review_phase(&v), 4);
            LEDGER.with(|l| assert_eq!(l.borrow().pins.len(), 1));
            assert_eq!(v.try_retire(), Err(Errno::Again)); // finish JIT custody, start final VM fence
            LEDGER.with(|l| assert_eq!(l.borrow().pins.len(), 1));
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            v.try_retire().unwrap();
            assert!(v.retired && v.states.is_empty());
            LEDGER.with(|l| {
                assert!(l.borrow().pins.is_empty());
                assert!(l.borrow().retained.is_empty());
            });
        }
        #[test]
        fn jit_native_published_references_and_partial_cuts_cannot_retire() {
            let (mut v, address, ticket) = jit_page();
            let partial = jit_request(3, jit::Command::RetireRange, ticket, address + 1, 63);
            assert_eq!(v.jit(SPACE, 123, partial), Err(Errno::Conflict));
            jit_ticket(&mut v, 123, jit_request(3, jit::Command::EndWrite, ticket, 0, 0));
            let retire = jit_request(4, jit::Command::RetireObject, ticket, address, 64);
            assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending));
            assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending));
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert_eq!(v.linux_vm(SPACE, 123, 2, linux_vm::Call::Munmap { address, length: PAGE as u64 }),
                Ok(linux::Outcome::Refused(linux_vm::Error::Access)));
            assert!(v.states.get(0, 0).unwrap().mapping().is_some());
            let native_reference = v.jit_hold_reference(address).unwrap();
            assert_eq!(v.try_retire(), Err(Errno::Again));
            v.jit_release_reference(native_reference).unwrap();
            v.try_retire().unwrap();
            assert!(v.retired && v.states.is_empty());
            LEDGER.with(|l| assert!(l.borrow().pins.is_empty()));
        }
        #[test]
        fn jit_native_unpublished_objects_can_retire_without_reclaiming_pages() {
            let (mut v, address, ticket) = jit_page();
            let frame = v.states.get(0, 0).unwrap().mapping().unwrap().frame.handle;
            let first = v.jit_hold_reference(address).unwrap();
            let second = v.jit_hold_reference(address).unwrap();
            let retire = jit_request(3, jit::Command::RetireObject, ticket, address, 64);
            assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending));
            v.jit_release_reference(first).unwrap();
            assert_eq!(v.jit_release_reference(first), Err(Errno::Stale));
            assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending));
            v.jit_release_reference(second).unwrap();
            jit_ticket(&mut v, 123, retire);
            assert!(!v.jit_overlaps(address, 64));
            assert_eq!(v.states.get(0, 0).unwrap().mapping().unwrap().frame.handle, frame);
            assert!(!JIT_CLAIMS.with(|c| c.borrow().contains(&frame)));
        }
        #[test]
        fn jit_native_retirement_after_bbm_keeps_original_native_stop_gate() {
            let (mut v, _, ticket) = jit_page();
            let binding = v.owner_binding;
            for cpu in [0, 2] {
                OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, cpu, 7)));
                v.observe_enter(cpu, 7).unwrap();
            }
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            let end = jit_request(3, jit::Command::EndWrite, ticket, 0, 0);
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            for cpu in [0, 2] {
                OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, cpu, 7)));
                jit_stopped(&mut v, cpu, 7);
            }
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.tables.read_leaf(0), Ok(0));
            assert!(v.execution_stop_key().is_some());
            assert_eq!(v.try_retire(), Err(Errno::Again));
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            assert_eq!(v.try_retire(), Err(Errno::Again));
            assert!(!v.retired && !v.states.is_empty());
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert!(v.execution_stop_key().is_some(), "JIT completion during exit must not drop the native gate before the final VM fence receipt");
            assert_eq!(jit::review_phase(&v), 6);
            assert_eq!(v.try_retire(), Err(Errno::Again)); // finish the bounded make/refusal step
            assert_eq!(jit::review_phase(&v), 4);
            assert!(v.execution_stop_key().is_some());
            assert_eq!(v.try_retire(), Err(Errno::Again)); // commit refusal precedes final VM ACK
            assert!(v.execution_stop_key().is_some());
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            v.try_retire().unwrap();
            assert!(v.retired && v.states.is_empty());
            assert!(v.execution_stop_key().is_none());
        }
        fn review_end_at(wanted:u8)->(Vm,jit::Request){
            let(mut v,_address,ticket)=jit_page();
            v.observe_enter(2,7).unwrap();
            let end=jit_request(3,jit::Command::EndWrite,ticket,0,0);
            assert_eq!(v.jit(SPACE,123,end),Ok(jit::Outcome::Pending));
            jit_stopped(&mut v,2,7);
            for _ in 0..8 {
                if jit::review_phase(&v)==wanted {break;}
                assert_eq!(v.jit(SPACE,123,end),Ok(jit::Outcome::Pending));
            }
            assert_eq!(jit::review_phase(&v),wanted);
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert!(v.execution_stop_key().is_some());
            assert!(!jit::review_receipted(&v,end));
            LEDGER.with(|l|assert_eq!(l.borrow().pins.len(),1));
            (v,end)
        }
        fn review_exit_at(wanted:u8){
            let(mut v,end)=review_end_at(wanted);
            for _ in 0..12 {
                match v.try_retire(){
                    Ok(())=>break,
                    Err(Errno::Again)=>{
                        assert!(!v.jit_allows_entry(SPACE.actor));
                        assert!(v.execution_stop_key().is_some());
                        assert!(!jit::review_receipted(&v,end));
                    },
                    other=>panic!("retire failed {other:?}"),
                }
            }
            assert!(v.retired && v.states.is_empty());
            assert!(v.execution_stop_key().is_none());
            assert!(!jit::review_receipted(&v,end));
            LEDGER.with(|l|assert!(l.borrow().pins.is_empty()));
        }
        #[test] fn jit_native_exit_ready_publish(){review_exit_at(2);}
        #[test] fn jit_native_exit_publish(){review_exit_at(3);}
        #[test] fn jit_native_exit_commit(){review_exit_at(4);}
        #[test] fn jit_native_commit_revalidates_revoked_admission(){
            let(mut v,end)=review_end_at(4);
            EFFECTS.with(|e|e.borrow_mut().admission_error=Some(SvcError::Unauthorized));
            assert_eq!(v.jit(SPACE,123,end),Ok(jit::Outcome::Pending));
            assert!(!jit::review_receipted(&v,end));
            assert!(v.jit_request_retained(end.request_id));
            assert!(v.execution_stop_key().is_some());
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert!(!v.retired && !v.states.is_empty());
        }

        #[test]
        fn jit_native_register_rechecks_admission_before_frame_custody() {
            let mut v = vm();
            let ticket = jit_ticket(&mut v, 123, jit_request(1, jit::Command::BeginWrite, jit::Ticket::default(), 0, 0));
            let address = complete(v.linux_vm(SPACE, 123, 1, linux_mmap(0, 1, Protection::ReadWrite, false)));
            let request = jit_request(2, jit::Command::RegisterObject, ticket, address, 64);
            assert_eq!(v.jit(SPACE, 123, request), Err(Errno::Fault),
                "legacy geometry still requires a resident mapping");
            assert!(!v.jit_request_retained(request.request_id));
            assert!(v.states.is_empty());
            assert!(v.fault(SPACE, &current_fault(&v, address, true)));
            EFFECTS.with(|e| e.borrow_mut().admission_error = Some(SvcError::Unauthorized));
            assert_eq!(v.jit(SPACE, 123, request), Err(Errno::Auth));
            assert!(!jit::review_receipted(&v, request));
            assert!(!v.jit_overlaps(address, 64));
            JIT_CLAIMS.with(|c| assert!(c.borrow().is_empty()));
            EFFECTS.with(|e| e.borrow_mut().admission_error = None);
            assert_eq!(v.jit(SPACE, 0, request), Err(Errno::Again));
            assert!(!v.jit_request_retained(request.request_id));
            JIT_CLAIMS.with(|c| assert!(c.borrow().is_empty()));
            assert_eq!(jit_ticket(&mut v, 123, request), ticket);
        }

        #[test]
        fn jit_native_commit_refusal_survives_busy_settlement() {
            let (mut v, end) = review_end_at(4);
            let stop = v.execution_stop_key();
            EFFECTS.with(|e| {
                let mut e = e.borrow_mut();
                e.admission_error = Some(SvcError::Unauthorized);
                e.ledger_error_once = Some(SvcError::Busy);
            });
            assert_eq!(v.jit(SPACE, 123, end), Err(Errno::Again));
            LEDGER.with(|l| assert_eq!(l.borrow().pins.len(), 1));
            assert_eq!(v.execution_stop_key(), stop);
            assert!(!v.jit_allows_entry(SPACE.actor));
            EFFECTS.with(|e| e.borrow_mut().admission_error = None);
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending),
                "retrying pin release cannot reverse a publication refusal");
            assert_eq!(v.execution_stop_key(), stop);
            assert!(v.jit_request_retained(end.request_id));
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert!(!jit::review_receipted(&v, end));
            v.try_retire().unwrap();
            assert!(v.retired && v.execution_stop_key().is_none());
            LEDGER.with(|l| assert!(l.borrow().pins.is_empty()));
        }

        #[test]
        fn jit_native_late_code_ack_cannot_reverse_revocation() {
            let (mut v, end) = review_end_at(3);
            let binding = v.owner_binding;
            let key = v.execution.frozen_request();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            EFFECTS.with(|e| e.borrow_mut().admission_error = Some(SvcError::Unauthorized));
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.execution.pending_mask(), 1 << 2);
            assert_eq!(v.execution.frozen_request(), key);
            assert!(!v.jit_allows_entry(SPACE.actor));
            LEDGER.with(|l| assert_eq!(l.borrow().pins.len(), 1));
            EFFECTS.with(|e| e.borrow_mut().admission_error = None);
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending));
            assert_eq!(v.execution.pending_mask(), 0);
            assert_eq!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Pending),
                "the last target ACK cannot grant a revoked writer execution");
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert!(!jit::review_receipted(&v, end));
            assert!(v.jit_request_retained(end.request_id));
            v.try_retire().unwrap();
            assert!(v.retired && v.execution_stop_key().is_none());
        }

        #[test]
        fn jit_native_publication_phases_use_distinct_turns_without_early_entry() {
            let (mut v,end)=review_end_at(1);
            for expected in [6,2,3,4] {
                assert_eq!(v.jit(SPACE,123,end),Ok(jit::Outcome::Pending));
                assert_eq!(jit::review_phase(&v),expected);
                assert!(!v.jit_allows_entry(SPACE.actor));
                assert!(!jit::review_receipted(&v,end));
                assert!(v.execution_stop_key().is_some());
                LEDGER.with(|l|assert_eq!(l.borrow().pins.len(),1));
            }
            assert_eq!(CLEAN_CALLS.with(|c|c.get()),1);
            assert_eq!(v.execution.pending_mask(),0);
            let ticket=jit_ticket(&mut v,123,end);
            assert!(jit::review_receipted(&v,end));
            assert!(v.jit_allows_entry(SPACE.actor));
            assert!(v.execution_stop_key().is_none());
            assert_eq!(v.jit(SPACE,123,end),Ok(jit::Outcome::Complete(ticket)));
            LEDGER.with(|l|assert!(l.borrow().pins.is_empty()));
        }
'''


class NativeJitOwnerTests(unittest.TestCase):
    def test_native_owner_effect_order_and_retained_failures(self):
        result = execute(source(), "jit-owner", ("jit_native_",), ("v0303-native-owner-trial",),
                         (JIT, Path(__file__)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("20 passed", result.stdout)


if __name__ == "__main__":
    unittest.main()
