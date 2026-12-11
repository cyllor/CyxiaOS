"""Run actual launch/endpoint guards and continuations across an audit pause.

The production runtime_launch prefix includes validation, digest binding and
the existing-child fast path. Its later constructor is a counted seam. The
production owner_launch and resume_native_owner bodies run unchanged, while
native_owner_call is included through its pending-request refusal. Admission,
policy, digest and user-copy are explicit seams. Actual D02 rejection/drain
has separate state-machine coverage; this is not native execution evidence.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block, declaration

RUNTIME = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs"
OWNER = RUNTIME.with_name("native_owner.rs")


def source(runtime=None):
    runtime = RUNTIME.read_text() if runtime is None else runtime
    owner = OWNER.read_text()
    context = (ROOT / "crates/arch-aarch64/src/user.rs").read_text()
    pool = (RUNTIME.parent.parent / "task_vm/pool.rs").read_text()
    launch = block(runtime, "pub(super) fn runtime_launch(")
    launch = launch[:launch.index("        if self.receipt.is_some() || self.pending.is_some() || self.child.tables.is_none()")]
    launch += "        self.construct_private(request_id, digest, parent_context)\n    }"
    call = block(owner, "pub(super) fn native_owner_call(")
    call = call[:call.index("        let mut message = [0u64; WORDS];")]
    call += '        panic!("fresh ioctl is outside the pending-request seam");\n    }'
    methods = "\n".join(block(owner, signature) for signature in (
        "pub(super) fn resume_native_owner(", "fn owner_launch(",
    )) + "\n" + launch + "\n" + call
    replacements = {
        "// ACTUAL_METHODS": methods,
        "// ACTUAL_PENDING": block(owner, "struct Pending {"),
        "// ACTUAL_PENDING_FOR": block(owner, "pub(super) fn pending_for("),
        "// ACTUAL_AS_KEY": block(pool, "pub(in super::super) struct AddressSpaceKey {", True)
            .replace("pub(in super::super)", "pub"),
        "// ACTUAL_DESCRIPTOR": block(runtime, "pub(super) struct Descriptor {", True),
        "// ACTUAL_CONSTANTS": "\n".join(declaration(owner, name) for name in (
            "MAGIC", "ENDPOINT", "IOCTL", "WORDS", "PAYLOAD", "BYTES"))
            + "\n" + "\n".join(declaration(runtime, name) for name in ("MAX_ARGUMENTS", "MAX_DESCRIPTORS")),
        "// ACTUAL_MESSAGE_HELPERS": "\n".join(block(owner, signature) for signature in (
            "fn bytes(", "fn bytes_mut(", "fn failure(")),
        "// ACTUAL_USER_CONTEXT": block(context, "pub struct Context {", True)
            + "\n" + block(context, "impl Context {"),
        "// ACTUAL_CLONE_CONTEXT": block(runtime, "fn clone_context("),
    }
    result = HARNESS
    for marker in sorted(replacements, key=len, reverse=True):
        result = result.replace(marker, replacements[marker].replace("pub(super)", "pub"))
    return result


HARNESS = r'''
#![allow(dead_code)]
use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
static LIVE: AtomicBool = AtomicBool::new(true);
static AUDIT: AtomicBool = AtomicBool::new(false);
fn is_live_epoch(_: u64) -> bool { LIVE.load(Ordering::Relaxed) }
mod recovery { pub fn audit_degraded() -> bool { super::AUDIT.load(super::Ordering::Relaxed) } }
// ACTUAL_CONSTANTS
type Message = [u64; WORDS];
// ACTUAL_MESSAGE_HELPERS
mod user {
    // ACTUAL_USER_CONTEXT
}
// ACTUAL_CLONE_CONTEXT
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity { id: u64, generation: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RuntimeError { Rejected(i64), Retained }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RunState { Runnable, Blocked, Exited }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Errno { Fault }
#[derive(Clone, Copy)]
struct Profile;
impl Profile {
    fn role(self) -> u8 { 0 }
    fn allowed_child_roles(self) -> u8 { 0x1f }
    fn max_processes(self) -> u8 { 2 }
    fn max_contexts(self) -> u8 { 2 }
    fn max_fds(self) -> u16 { 16 }
}
// Deterministic identity seam; these tests make no cryptographic claim.
struct Sha256([u8; 32], usize);
impl Sha256 {
    fn new() -> Self { Self([0; 32], 0) }
    fn update(&mut self, bytes: impl AsRef<[u8]>) {
        for byte in bytes.as_ref() { let at = self.1 % 32;
            self.0[at] = self.0[at].wrapping_mul(31).wrapping_add(*byte); self.1 += 1; }
    }
    fn finalize(self) -> [u8; 32] { self.0 }
}
#[derive(Clone, Copy)]
struct Mapping { source: i32, destination: i32, description: u64 }
struct Descriptors;
impl Descriptors {
    fn identity(&self, fd: i32) -> Result<u64, RuntimeError> { assert_eq!(fd, 4); Ok(0x44) }
}
#[derive(Clone, Copy)]
struct Space { actor: Identity, asid: u8, root: u64 }
impl Space { fn root(self) -> u64 { self.root } }
mod vm {
    // ACTUAL_AS_KEY
    pub fn enrolled_key() -> AddressSpaceKey { AddressSpaceKey { slot: 0, generation: 7 } }
}
// Explicit authenticated pool lookup seam; no physical page or capacity claim.
struct Pool;
impl Pool {
    fn key_for_space(&self, space: Space) -> Result<vm::AddressSpaceKey, Errno> {
        if space.actor != (Identity { id: 0x102, generation: 7 }) || space.root != 0x1000 || space.asid != 0xb2 {
            return Err(Errno::Fault);
        }
        Ok(vm::enrolled_key())
    }
}
// ACTUAL_DESCRIPTOR
// ACTUAL_PENDING
mod native_runtime { pub const MAX_ARGUMENTS: usize = super::MAX_ARGUMENTS;
    pub const MAX_DESCRIPTORS: usize = super::MAX_DESCRIPTORS; }
struct OwnerState { pending: Option<Pending> }
impl OwnerState {
    // ACTUAL_PENDING_FOR
}
struct Child { request: u64, digest: [u8; 32], released: bool }
struct ProcessRuntime { descriptors: Option<Descriptors> }
struct Runtime { current: usize, processes: [ProcessRuntime; 2], child: Option<Child>,
    launch: Option<u8>, admission: Option<u8> }
#[derive(Clone, Copy)]
struct Receipt { request: u64, digest: [u8; 32] }
struct Linux;
impl Linux {
    fn authenticate_stop(&self, space: Space, root: u64) -> bool { root == space.root() | u64::from(space.asid) << 48 }
    fn observe_native_runtime(&self,stage:u64,syscall:u64){assert!((0x120..=0x124).contains(&stage));assert_eq!(syscall,29);}
}
#[derive(Clone, Copy)]
enum Admission { Retain, Accept, Reject }
struct Group {
    owner: Space, child: Space, child_context: user::Context, runtime: Runtime,
    linux: Linux, vm: Pool, native_owner: OwnerState, pending: Option<u8>, receipt: Option<Receipt>,
    admission: Admission, admissions: Vec<u64>, releases: Vec<u64>, constructions: usize,
    closed: usize, output: RefCell<Option<(u64, Message)>>,
}
impl Group {
    fn runtime_profile(&self) -> Profile { Profile }
    fn runtime_current_actor(&self) -> Identity { self.owner.actor }
    fn runtime_current_space(&self) -> Space { self.owner }
    fn runtime_endpoint_space(&self,space:Space)->Result<Option<vm::AddressSpaceKey>,RuntimeError>{
        self.vm.key_for_space(space).map(Some).map_err(|_|RuntimeError::Rejected(-116))
    }
    fn runtime_session_id(&self) -> u64 { 17 }
    fn runtime_child_session_id(&self) -> u64 { 18 }
    fn runtime_child_session(&self) -> Option<(Identity,u64,u8)> {
        self.runtime.child.as_ref().map(|_| (self.child.actor,self.runtime_child_session_id(),1))
    }
    fn runtime_authenticate(&self, root: u64) -> bool { self.linux.authenticate_stop(self.owner, root) }
    fn runtime_validate_write(&self, _:Space, _:u64, _:usize)->Result<(),RuntimeError>{
        panic!("unaccepted input is outside this accepted-launch seam")
    }
    fn owner_accept_message(&mut self,_:&mut user::Context,_:u64,_:u64,_:&mut Message)->Option<RunState>{
        panic!("unaccepted input is outside this accepted-launch seam")
    }
    fn owner_copy_out(&self, address: u64, message: &Message) -> Result<(), Errno> {
        *self.output.borrow_mut() = Some((address, *message)); Ok(())
    }
    fn owner_message_session(&self, _: &mut Message) {}
    fn owner_message_identity(&self, _: &mut Message, _: Identity, _: u64) { panic!("fork outside this test") }
    fn owner_jit_reply_delivered(&mut self, message: &Message, _: &Result<(), Errno>) { assert_eq!(message[2], 3); }
    fn runtime_write_child_reply(&mut self, _: u64, _: &[u8]) -> Result<(), RuntimeError> { panic!("fork outside this test") }
    fn owner_execute(&mut self, message: &mut Message, context: &user::Context, _: u64, _: u64)
        -> Result<bool, (bool, i64)> { assert_eq!(message[2], 3); self.owner_launch(message, context) }
    // This replaces only the later constructor, after the production guard
    // and existing-child path. Any mistaken fallback is visible as a second
    // construction, a replaced Context, and another descriptor obligation.
    fn construct_private(&mut self, request: u64, digest: [u8; 32], context: &user::Context) -> Result<u64, RuntimeError> {
        self.constructions += 1; self.child_context = clone_context(context);
        self.runtime.processes[1].descriptors = Some(Descriptors);
        self.runtime.child = Some(Child { request, digest, released: false });
        self.runtime_admit(request, digest)?; Ok(self.child.actor.id)
    }
    // Real D02 rejection/drain is exercised by test_native_owner_admission_state.
    fn runtime_admit(&mut self, request: u64, digest: [u8; 32]) -> Result<(), RuntimeError> {
        let child = self.runtime.child.as_ref().unwrap();
        assert_eq!((child.request, child.digest), (request, digest)); self.admissions.push(request);
        match self.admission {
            Admission::Retain => Err(RuntimeError::Retained),
            Admission::Accept => { self.receipt = Some(Receipt { request, digest }); Ok(()) }
            Admission::Reject => { self.closed += usize::from(self.runtime.processes[1].descriptors.take().is_some());
                self.runtime.child = None; Err(RuntimeError::Rejected(-11)) }
        }
    }
    fn runtime_release_child(&mut self, request: u64) -> Result<(), RuntimeError> {
        let receipt = self.receipt.unwrap(); let child = self.runtime.child.as_mut().unwrap();
        assert_eq!((request, receipt.request, receipt.digest), (child.request, child.request, child.digest));
        assert!(!AUDIT.load(Ordering::Relaxed) && LIVE.load(Ordering::Relaxed));
        child.released = true; self.releases.push(request); Ok(())
    }
    // ACTUAL_METHODS
}
fn context() -> user::Context {
    let mut context = user::Context::empty();
    context.pc = 0x7788; context.sp = 0x9900; context.tpidr_el0 = 0x1234;
    context.regs[8] = 29; context.regs[0] = ENDPOINT; context.regs[1] = IOCTL;
    context.regs[2] = 0x2000; context.regs[12] = 0xabcdef; context.simd[0] = [0x2233, 0x4455];
    context.esr = 0x5600_0000; context
}
fn message() -> Message {
    let mut message = [0; WORDS]; message[0] = MAGIC; message[1] = 1; message[2] = 3; message[3] = 9;
    message[15] = 43; message[22] = 1; message[23] = 1; message[24] = 1;
    for (offset, word) in [(0, 4u32), (4, 4), (8, 1), (12, 1)] {
        bytes_mut(&mut message)[PAYLOAD + offset..PAYLOAD + offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    bytes_mut(&mut message)[PAYLOAD + 32..PAYLOAD + 43].copy_from_slice(b"/bin/child\0"); message
}
fn setup() -> Group {
    LIVE.store(true, Ordering::Relaxed); AUDIT.store(false, Ordering::Relaxed);
    Group {
        owner: Space { actor: Identity { id: 0x102, generation: 7 }, asid: 0xb2, root: 0x1000 },
        child: Space { actor: Identity { id: 0x120, generation: 7 }, asid: 0xb4, root: 0x3000 },
        child_context: user::Context::empty(), runtime: Runtime { current: 0,
            processes: [ProcessRuntime { descriptors: Some(Descriptors) }, ProcessRuntime { descriptors: None }], child: None, launch: None, admission: None },
        linux: Linux, vm: Pool, native_owner: OwnerState { pending: None }, pending: None, receipt: None,
        admission: Admission::Retain, admissions: vec![], releases: vec![], constructions: 0,
        closed: 0, output: RefCell::new(None),
    }
}
fn start_private(group: &mut Group) -> user::Context {
    let mut message = message(); let saved = context();
    assert_eq!(group.owner_launch(&mut message, &saved), Ok(true));
    let root = group.owner.root() | u64::from(group.owner.asid) << 48;
    group.native_owner.pending = Some(Pending { message, context: saved, actor: group.owner.actor,
        root, vm_key: 0, space: Some(vm::enrolled_key()), session: group.runtime_session_id(),
        accepted: true, input_copied: true, completed: false });
    assert_eq!(group.admissions, [9]); assert!(group.receipt.is_none()); user::Context::empty()
}
#[test]
fn audit_pause_keeps_exact_endpoint_context_and_one_construction_then_resumes() {
    let mut group = setup(); let mut stopped = start_private(&mut group);
    let digest = group.runtime.child.as_ref().unwrap().digest;
    AUDIT.store(true, Ordering::Relaxed);
    for deadline in [300, 400, 500] {
        assert_eq!(group.resume_native_owner(&mut stopped, deadline), Some(RunState::Blocked));
        let pending = group.native_owner.pending.as_ref().unwrap();
        assert_eq!((pending.message[3], pending.context.pc, pending.context.regs[12]), (9, 0x7788, 0xabcdef));
        assert_eq!(pending.context.simd[0], [0x2233, 0x4455]); assert_eq!(pending.context.tpidr_el0, 0x1234);
        assert_eq!(group.runtime.child.as_ref().unwrap().digest, digest);
        assert!(!group.runtime.child.as_ref().unwrap().released);
        assert!(group.runtime.processes[1].descriptors.is_some()); assert!(group.output.borrow().is_none());
        assert_eq!(group.admissions, [9]); assert!(group.releases.is_empty());
        assert_eq!((group.child_context.pc, group.child_context.regs[12]), (0x7788, 0xabcdef));
    }
    let mut newcomer = context(); newcomer.regs[2] = 0x4444;
    let root = group.owner.root() | u64::from(group.owner.asid) << 48;
    assert_eq!(group.native_owner_call(&mut newcomer, root, 550), Some(RunState::Runnable));
    assert_eq!(newcomer.regs[0] as i64, -11);
    assert_eq!(group.native_owner.pending.as_ref().unwrap().message[3], 9);
    AUDIT.store(false, Ordering::Relaxed); group.admission = Admission::Accept;
    assert_eq!(group.resume_native_owner(&mut stopped, 600), Some(RunState::Runnable));
    assert!(group.native_owner.pending.is_none()); assert_eq!(group.admissions, [9, 9]);
    assert_eq!(group.releases, [9]); assert_eq!((stopped.pc, stopped.regs[12], stopped.regs[0]), (0x7788, 0xabcdef, 0));
    assert_eq!((group.constructions, group.closed), (1, 0));
    let output = group.output.borrow().as_ref().copied().unwrap();
    assert_eq!((output.0, output.1[3], output.1[13], output.1[21]), (0x2000, 9, 0, 0x120));
    assert_eq!(group.runtime_launch(1, false, 10, &[b"/bin/child"], &[], &context()), Err(RuntimeError::Rejected(-11)));
    assert_eq!(group.admissions, [9, 9]); assert_eq!(group.constructions, 1);
}
#[test]
fn audit_pause_without_construction_rejects_without_retaining_or_allocating() {
    let mut group = setup(); AUDIT.store(true, Ordering::Relaxed);
    assert_eq!(group.owner_launch(&mut message(), &context()), Err((false, -1)));
    assert!(group.native_owner.pending.is_none()); assert!(group.runtime.child.is_none());
    assert!(group.runtime.processes[1].descriptors.is_none()); assert!(group.admissions.is_empty());
    assert_eq!(group.constructions, 0);
}
#[test]
fn every_existing_custody_keeps_audit_and_epoch_refusal_retained() {
    for epoch_closed in [false, true] { for custody in 0..5 {
        let mut group = setup();
        match custody {
            0 => group.runtime.launch = Some(1), 1 => { let _ = start_private(&mut group); },
            2 => group.pending = Some(1), 3 => group.runtime.admission = Some(1),
            4 => group.receipt = Some(Receipt { request: 9, digest: [1; 32] }), _ => unreachable!(),
        }
        LIVE.store(!epoch_closed, Ordering::Relaxed); AUDIT.store(!epoch_closed, Ordering::Relaxed);
        let attempts = group.admissions.len();
        assert_eq!(group.runtime_launch(1, false, 9, &[b"/bin/child"], &[], &context()), Err(RuntimeError::Retained));
        assert_eq!(group.admissions.len(), attempts); assert!(group.releases.is_empty());
    } }
}
#[test]
fn epoch_close_preserves_the_pending_context_for_owner_retirement() {
    let mut group = setup(); let mut stopped = start_private(&mut group);
    LIVE.store(false, Ordering::Relaxed);
    assert_eq!(group.resume_native_owner(&mut stopped, 300), Some(RunState::Exited));
    assert_eq!(group.native_owner.pending.as_ref().unwrap().message[3], 9);
    assert_eq!(group.native_owner.pending.as_ref().unwrap().context.pc, 0x7788);
    assert!(group.runtime.processes[1].descriptors.is_some()); assert!(!group.runtime.child.as_ref().unwrap().released);
    assert_eq!(group.admissions, [9]); assert!(group.releases.is_empty());
}
#[test]
fn terminal_admission_refusal_reaches_the_caller_and_releases_custody() {
    let mut group = setup(); let mut stopped = start_private(&mut group);
    group.admission = Admission::Reject;
    assert_eq!(group.resume_native_owner(&mut stopped, 300), Some(RunState::Runnable));
    assert!(group.native_owner.pending.is_none()); assert!(group.runtime.child.is_none());
    assert!(group.runtime.processes[1].descriptors.is_none()); assert_eq!(group.closed, 1);
    assert!(group.releases.is_empty()); assert_eq!(group.admissions, [9, 9]);
    let output = group.output.borrow().as_ref().copied().unwrap();
    assert_eq!((output.1[3], output.1[13], output.1[14] as i64), (9, 1, -11));
}
'''


class NativeOwnerLaunchCustodyTests(unittest.TestCase):
    def test_actual_endpoint_retains_launch_across_audit_pause(self):
        with tempfile.TemporaryDirectory(prefix="cyx-native-launch-") as directory:
            path, binary = Path(directory) / "launch.rs", Path(directory) / "launch"
            path.write_text(source())
            compiled = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                       str(path), "-o", str(binary)], text=True,
                                      capture_output=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                 capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("5 passed", ran.stdout)


if __name__ == "__main__":
    unittest.main()
