"""Exercise Chromium Memory and AArch64 MADV_DONTNEED through the signed VM.

The endpoint's owner_memory body and the VM methods are the actual sources.
Session selection, the ledger, page tables and CPU acknowledgements use the
counted seams from test_browser_runtime_vm. These are host tests only.
"""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_browser_runtime_vm import JIT, process_source
from test_chromium_native_vm import block, declaration, execute

OWNER = JIT.parent.parent / "task_services/native_owner.rs"
RUNTIME = OWNER.with_name("native_runtime.rs")
FEATURES = ("v0303-native-owner-trial", "v0303-jit-tombstone-trial",
            "v0303-browser-capacity-trial", "v0303-dynamic-runtime-trial",
            "v0303-browser-runtime-trial", "v0303-segmented-runtime-trial",
            "v0303-browser-image-trial")

ENDPOINT = r"""
        mod vm_reclaim {
            use super::*;
            use super::super as vm;
            use linux_vm::{Backing as LinuxBacking, Call};
            // WORDS
            type Message = [u64; WORDS];
            const SIZE: u64 = PAGE as u64;
            const DISCARD: u64 = 4;
            const DECOMMIT: u64 = 5;

            struct StaticSandbox { role: u8, memory_owner: bool, may_derive: bool }
            impl StaticSandbox {
                // ALLOWS
            }
            #[test]
            fn madvise_only_for_signed_browser_memory_roles() {
                for role in 0..=4 {
                    for memory_owner in [false, true] {
                        let sandbox = StaticSandbox { role, memory_owner, may_derive: true };
                        assert_eq!(sandbox.allows(233), memory_owner && role <= 2);
                    }
                }
            }

            fn madvise(address: u64, length: u64, advice: u64) -> Result<Call, linux_vm::Error> {
                let mut regs = [0; 31];
                regs[8] = 233;
                regs[..3].copy_from_slice(&[address, length, advice]);
                linux_vm::decode_aarch64(0x5600_0000, &regs)
            }

            #[test]
            fn madvise_discards_dirty_private_pages_without_losing_the_reservation() {
                use linux_vm::Error;
                let mut vm = browser_vm(2);
                let start = complete(vm.linux_vm(SPACE, 123, 1, linux_mmap(0, 3, Protection::ReadWrite, false)));
                let shared = complete(vm.linux_vm(SPACE, 123, 2, Call::Mmap {
                    hint: 0, length: SIZE, protection: Protection::ReadWrite,
                    fixed_noreplace: false, backing: LinuxBacking::AnonymousShared,
                }));
                for i in 0..3 { finish_anonymous_fault(&mut vm, start + i * SIZE, true); }
                let adjacent = vm.tables.leaf(SPACE, start + 2 * SIZE);
                let discard = madvise(start, SIZE + 1, 4).unwrap();
                assert_eq!(discard, Call::ReclaimPrivate { address: start, length: 2 * SIZE, decommit: false });
                for advice in [0, 5, 8, 24, (1u64 << 32) | 4, u64::MAX] {
                    assert_eq!(madvise(start, SIZE, advice), Err(Error::Invalid));
                }
                assert_eq!(madvise(start + 1, SIZE, 4), Err(Error::Invalid));
                assert_eq!(madvise(start, 0, 4), Err(Error::Invalid));
                assert_eq!(madvise(start, u64::MAX, 4), Err(Error::NoMemory));
                assert_eq!(madvise(u64::MAX - SIZE + 1, SIZE, 4), Err(Error::Invalid));
                assert_eq!(vm.linux_vm(SPACE, 123, 3, madvise(shared, SIZE, 4).unwrap()),
                    Ok(linux::Outcome::Refused(Error::Access)));
                EFFECTS.with(|e| e.borrow_mut().admission_error = Some(SvcError::Unauthorized));
                assert_eq!(vm.linux_vm(SPACE, 123, 3, discard), Ok(linux::Outcome::Refused(Error::Access)));
                EFFECTS.with(|e| {
                    assert!(e.borrow().reclaimed.is_empty());
                    e.borrow_mut().admission_error = None;
                });
                let mut result = vm.linux_vm(SPACE, 123, 3, discard);
                for _ in 0..8 {
                    if result != Ok(linux::Outcome::Pending) { break; }
                    assert!(vm.linux_request_retained(3));
                    result = vm.linux_vm(SPACE, 123, 3, discard);
                }
                assert_eq!(result, Ok(linux::Outcome::Complete(0)));
                assert!(!vm.linux_request_retained(3));
                assert_eq!(vm.tables.leaf(SPACE, start + 2 * SIZE), adjacent);
                assert_eq!(vm.active_pages(), 4);
                assert_eq!(vm.states.len(), 1);
                finish_anonymous_fault(&mut vm, start, true);
                let new = vm.tables.leaf(SPACE, start);
                assert_eq!(complete(vm.linux_vm(SPACE, 123, 3, discard)), 0);
                assert_eq!(vm.tables.leaf(SPACE, start), new);
                EFFECTS.with(|e| assert_eq!(e.borrow().reclaimed.len(), 2));
            }

            // The selected session and VM are provided by the test.
            struct Group { vm: Vm<'static>, authorized: bool }
            impl Group {
                fn runtime_memory_owner(&self) -> bool { self.authorized }
                fn runtime_current_space(&self) -> Space { SPACE }
                fn runtime_vm_call<T>(&mut self, space: Space, f: impl FnOnce(&mut Vm) -> Result<T, Errno>)
                    -> Result<T, Errno> {
                    assert_eq!(space.actor, SPACE.actor);
                    f(&mut self.vm)
                }
                // OWNER_MEMORY
                fn finish(&mut self, message: &mut Message, key: u64) {
                    let original = *message;
                    let pages = self.vm.active_pages();
                    for _ in 0..32 {
                        let before = self.vm.states.len();
                        let pending = self.owner_memory(message, key, 123).unwrap();
                        assert_eq!(self.vm.active_pages(), pages);
                        assert!(before - self.vm.states.len() <= 1, "unbounded data reclamation");
                        if !pending {
                            assert!(!self.vm.linux_request_retained(key));
                            assert_eq!(message[21], original[19]);
                            self.vm.validate_leaves().unwrap();
                            return;
                        }
                        assert_eq!(*message, original);
                        assert_eq!(self.vm.header.pending_unmap.unwrap().receipt.id, key);
                        assert!(self.vm.header.execution.frozen_request().is_some());
                    }
                    panic!("reclamation did not converge");
                }
            }
            fn request(op: u64, address: u64, length: u64) -> Message {
                let mut message = [0; WORDS];
                message[2] = 10;
                message[19] = address;
                message[20] = length;
                message[22] = op;
                message[25] = SIZE;
                message[26] = u64::MAX;
                message
            }

            #[test]
            fn decommit_keeps_v8_reservation_and_drops_only_selected_backing() {
                let mut vm = browser_vm(2);
                let base = complete(vm.linux_vm(SPACE, 123, 1, v8_call()));
                let start = vm.process_layout().unwrap().v8().unwrap().sandbox.start;
                let mut enable = request(3, start, 12 * SIZE);
                enable[23] = 2;
                let mut group = Group { vm, authorized: true };
                assert_eq!(group.owner_memory(&mut enable, 2, 123), Ok(false));
                for i in 0..12 { finish_anonymous_fault(&mut group.vm, start + i * SIZE, true); }
                let before = group.vm.usage().unwrap();
                let adjacent = group.vm.tables.leaf(SPACE, start).unwrap();
                let address = start + SIZE;
                let old = group.vm.tables.leaf(SPACE, address).unwrap();
                let decommit = request(DECOMMIT, address, 10 * SIZE);
                group.finish(&mut decommit.clone(), 3);
                assert_eq!(group.vm.usage().unwrap().committed_pages, before.committed_pages - 10);
                assert_eq!(group.vm.tables.leaf(SPACE, start), Ok(adjacent));
                assert_ne!(group.vm.tables.leaf(SPACE, start + 11 * SIZE), Ok(0));
                for i in 1..11 {
                    let fault = current_fault(&group.vm, start + i * SIZE, false);
                    assert!(!group.vm.fault(SPACE, &fault));
                }
                let mut recommit = request(3, address, SIZE);
                recommit[23] = 2;
                assert_eq!(group.owner_memory(&mut recommit, 4, 123), Ok(false));
                finish_anonymous_fault(&mut group.vm, address, true);
                let new = group.vm.tables.leaf(SPACE, address).unwrap();
                assert_ne!(old, new, "recommit retained the previous physical mapping");
                group.finish(&mut decommit.clone(), 3);
                assert_eq!(group.vm.tables.leaf(SPACE, address), Ok(new), "old receipt re-executed");
                EFFECTS.with(|e| assert_eq!(e.borrow().reclaimed.len(), 10));
                let release = Call::Munmap { address: base, length: 256 * G };
                assert_eq!(finish_unmap(&mut group.vm, 5, release), 0);
                assert_eq!(group.vm.active_pages(), 0);
            }

            #[test]
            fn discard_preserves_read_only_and_waits_for_remote_ack() {
                let mut vm = browser_vm(0);
                let address = complete(vm.linux_vm(SPACE, 123, 1, linux_mmap(0, 1, Protection::Read, false)));
                finish_anonymous_fault(&mut vm, address, false);
                let binding = vm.header.owner_binding;
                OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
                vm.observe_enter(0, 7).unwrap();
                jit_stopped(&mut vm, 0, 7);
                OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
                let mut group = Group { vm, authorized: true };
                let mut call = request(DISCARD, address, SIZE);
                assert_eq!(group.owner_memory(&mut call, 2, 123), Ok(true));
                assert_eq!(group.vm.header.execution.pending_mask(), 1);
                let mut changed = request(DECOMMIT, address, SIZE);
                assert_eq!(group.owner_memory(&mut changed, 2, 123), Err((true, -22)));
                for generation in [6, 7] {
                    OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, generation)));
                    tlb_requests::service_current();
                    OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
                    if generation == 6 {
                        assert_eq!(group.owner_memory(&mut call, 2, 123), Ok(true));
                        EFFECTS.with(|e| assert!(e.borrow().reclaimed.is_empty()));
                        LEDGER.with(|l| assert_eq!(l.borrow().pins.len(), 1));
                    }
                }
                group.finish(&mut call, 2);
                assert!(group.vm.states.is_empty());
                let denied = current_fault(&group.vm, address, true);
                assert!(!group.vm.fault(SPACE, &denied));
                finish_anonymous_fault(&mut group.vm, address, false);
                assert_eq!(group.vm.tables.leaf(SPACE, address).unwrap() & 2, 0);
            }

            #[test]
            fn interrupted_decommit_retains_previous_and_next_batch() {
                let mut vm = browser_vm(0);
                let address = complete(vm.linux_vm(SPACE, 123, 1, linux_mmap(0, 10, Protection::ReadWrite, false)));
                for i in 0..10 { finish_anonymous_fault(&mut vm, address + i * SIZE, true); }
                let mut group = Group { vm, authorized: true };
                let mut call = request(DECOMMIT, address, 10 * SIZE);
                for _ in 0..MAX_PAGES {
                    assert_eq!(group.owner_memory(&mut call, 2, 123), Ok(true));
                }
                let batch = group.vm.header.pending_unmap.unwrap();
                assert_eq!(group.vm.states.len(), 2);
                assert_eq!(group.owner_memory(&mut call, 2, 0), Ok(true));
                EFFECTS.with(|e| e.borrow_mut().metadata_error = Some(Errno::NoMemory));
                assert_eq!(group.owner_memory(&mut call, 2, 123), Err((true, -12)));
                let paused = group.vm.header.pending_unmap.unwrap();
                assert_eq!(paused.fence, batch.fence);
                assert_eq!(paused.receipt.id, 2);
                assert_eq!(group.vm.active_pages(), 10);
                assert_eq!(group.vm.header.execution.frozen_request(), Some(batch.fence));
                assert_eq!(group.vm.states.len(), 2);
                EFFECTS.with(|e| {
                    let mut e = e.borrow_mut();
                    e.metadata_error = None;
                    e.admission_error = Some(SvcError::Unauthorized);
                });
                // Closing new admission cannot cancel accepted completion work.
                group.finish(&mut call, 2);
                assert!(group.vm.states.is_empty());
                assert_eq!(group.vm.active_pages(), 10);
                EFFECTS.with(|e| assert_eq!(e.borrow().reclaimed.len(), 10));
            }

            #[test]
            fn exhausted_permission_intervals_refuse_before_break() {
                let mut vm = browser_vm(0);
                let address = complete(vm.linux_vm(SPACE, 123, 1, linux_mmap(0, 10, Protection::ReadWrite, false)));
                for (id, offset) in [(2, 1), (3, 3), (4, 5)] {
                    let call = Call::Mprotect {
                        address: address + offset * SIZE, length: SIZE, protection: Protection::Read,
                    };
                    assert_eq!(complete(vm.linux_vm(SPACE, 123, id, call)), 0);
                }
                let at = address + 7 * SIZE;
                finish_anonymous_fault(&mut vm, at, true);
                let before = vm.tables.leaf(SPACE, at);
                let mut group = Group { vm, authorized: true };
                let mut call = request(DECOMMIT, at, SIZE);
                assert_eq!(group.owner_memory(&mut call, 5, 123), Err((false, -12)));
                assert_eq!(group.vm.tables.leaf(SPACE, at), before);
                assert!(group.vm.header.pending_unmap.is_none());
                assert_eq!(group.vm.receipts.allocated(), 4);
                EFFECTS.with(|e| assert!(e.borrow().reclaimed.is_empty()));
            }

            #[test]
            fn reclaim_rejects_guards_code_shared_and_untrusted_intents() {
                let mut vm = browser_vm(0);
                let base = complete(vm.linux_vm(SPACE, 123, 1, v8_call()));
                let code = complete(vm.linux_vm(SPACE, 123, 2, owner_alloc(SIZE, SIZE, true, Protection::ReadWrite)));
                let shared = complete(vm.linux_vm(SPACE, 123, 3, Call::Mmap {
                    hint: 0, length: SIZE, protection: Protection::ReadWrite,
                    fixed_noreplace: false, backing: LinuxBacking::AnonymousShared,
                }));
                let data = complete(vm.linux_vm(SPACE, 123, 4, linux_mmap(0, 1, Protection::ReadWrite, false)));
                finish_anonymous_fault(&mut vm, data, true);
                let before = vm.usage().unwrap();
                let mut group = Group { vm, authorized: true };
                for operation in [DISCARD, DECOMMIT] {
                    for address in [base, base + 256 * G - SIZE, code, shared, data + SIZE] {
                        let mut call = request(operation, address, SIZE);
                        assert!(matches!(group.owner_memory(&mut call, 5, 123), Err((false, _))));
                    }
                    for (field, forged) in [(23, 2), (24, SIZE), (25, 0), (26, 3), (27, SIZE), (28, 1)] {
                        let mut call = request(operation, data, SIZE);
                        call[field] = forged;
                        assert!(matches!(group.owner_memory(&mut call, 5, 123), Err((false, _))));
                    }
                    EFFECTS.with(|e| e.borrow_mut().admission_error = Some(SvcError::Unauthorized));
                    let mut call = request(operation, data, SIZE);
                    assert_eq!(group.owner_memory(&mut call, 5, 123), Err((false, -13)));
                    EFFECTS.with(|e| e.borrow_mut().admission_error = None);
                }
                assert_eq!(group.vm.usage().unwrap(), before);
                assert_eq!(group.vm.receipts.allocated(), 4);
                assert!(!group.vm.linux_request_retained(5));
                EFFECTS.with(|e| assert!(e.borrow().reclaimed.is_empty()));
                group.vm.validate_leaves().unwrap();
            }
        }
"""


class ChromiumVmReclaimTests(unittest.TestCase):
    def test_chromium_memory_endpoint_and_real_vm(self):
        source = process_source()
        owner = OWNER.read_text()
        cases = ENDPOINT.replace("// WORDS", declaration(owner, "WORDS"))
        cases = cases.replace("// ALLOWS", block(RUNTIME.read_text(), "fn allows("))
        cases = cases.replace("// OWNER_MEMORY", block(owner, "fn owner_memory("))
        end = source.rindex("    }\n}")
        result = execute(source[:end] + cases + source[end:], "chromium-vm-reclaim",
                         ("vm_reclaim::",), FEATURES, (JIT, OWNER, RUNTIME, Path(__file__)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("7 passed", result.stdout)


if __name__ == "__main__":
    unittest.main()
