"""Execute actual native thread-slot lifecycle methods with explicit owner seams.

Scheduler removal, D02 exit, ABI registration and the endpoint reset are seams
here; the native continuation fixture proves their real integrated ordering.
No host result is a target execution or simultaneous-context capacity claim.
Wake regressions use the actual current Scheduler and production wake methods;
the lock, clock, VM completion and POSIX resource probes are explicit seams.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import block, declaration, cfg_declaration, ROOT

RUNTIME = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs"
SERVICES = RUNTIME.parent.parent / "task_services.rs"


def source():
    runtime = RUNTIME.read_text()
    methods = "\n".join(block(runtime, signature) for signature in (
        "pub(super) fn runtime_child_retirement_complete(",
        "fn runtime_recycle_thread_slot(",
    ))
    # Only visibility changes for this one-level standalone harness; method
    # bodies and their guard/order remain byte-for-byte production text.
    return HARNESS.replace("// ACTUAL_METHODS", methods.replace("pub(super)", "pub"))


def clone_source():
    runtime = RUNTIME.read_text()
    context = (ROOT / "crates/arch-aarch64/src/user.rs").read_text()
    constants = ("CLONE_VM", "CLONE_FS", "CLONE_FILES", "CLONE_SIGHAND", "CLONE_THREAD",
                 "CLONE_SYSVSEM", "CLONE_SETTLS", "CLONE_PARENT_SETTID",
                 "CLONE_CHILD_CLEARTID", "CLONE_CHILD_SETTID", "THREAD_REQUIRED", "THREAD_OPTIONAL")
    template = Path(__file__).with_name("native_owner_clone_harness.rs.in").read_text()
    replacements = {
        "// ACTUAL_CLONE_CONSTANTS": "\n".join(declaration(runtime, name) for name in constants)
            + "\nmod cyxia_posix { pub mod process_identity { "
            + declaration((ROOT / "crates/posix/src/process_identity.rs").read_text(), "CLONE_DETACHED") + " }}",
        "// ACTUAL_USER_CONTEXT": block(context, "pub struct Context {", True)
            + "\n" + block(context, "impl Context {"),
        "// ACTUAL_CLONE_CONTEXT": block(runtime, "fn clone_context("),
        "// ACTUAL_CHILD_RECORD": block(runtime, "struct Child {"),
        "// ACTUAL_CLONE_METHOD": block(runtime, "fn runtime_clone("),
        "// ACTUAL_DISCONNECT": block(SERVICES.read_text(), "fn disconnect_child("),
    }
    for marker, actual in replacements.items():
        template = template.replace(marker, actual)
    return template


def child_cpu_source(runtime=None):
    """Keep the real feature gates and key lookup; registration is a value seam.

    In particular, the one-space profiles must not expose legacy_child_key.
    This slice proves availability and CPU selection, not registry authority.
    """
    runtime = RUNTIME.read_text() if runtime is None else runtime
    pool = (SERVICES.parent / "task_vm/pool.rs").read_text()
    group_header = block(runtime, "impl Group {", True).split("{", 1)[0] + "{"
    fork_header = block(pool, '#[cfg(feature = "v0303-native-fork-vm-trial")]\nimpl VmPool {')
    fork_header = fork_header.split("{", 1)[0] + "{"
    actual = "\n".join((
        declaration(pool, "ADDRESS_SPACES"),
        block(pool, "pub(in super::super) struct AddressSpaceKey {", True),
        "impl AddressSpaceKey {", block(pool, "pub(in super::super) const fn slot("), "}",
        "impl VmPool {",
        *(block(pool, signature) for signature in (
            "fn index(&self, key: AddressSpaceKey,", "fn header(",
            "pub(in super::super) fn registration(")), "}",
        fork_header, block(pool, "pub(in super::super) fn legacy_child_key("), "}",
        "impl Group {", block(runtime, "fn runtime_legacy_fork_registration(", True), "}",
        group_header, block(runtime, "pub(super) fn runtime_child_shared("),
        block(runtime, "fn runtime_child_cpu("), "}",
    )).replace("pub(in super::super)", "pub").replace("pub(super)", "pub")
    return CHILD_CPU_HARNESS.replace("// ACTUAL_METHODS", actual)


def wake_source():
    runtime, services = RUNTIME.read_text(), SERVICES.read_text()
    native_owner = (RUNTIME.parent / "native_owner.rs").read_text()
    tasks = (ROOT / "crates/prototype/src/domains/tasks.rs").read_text()
    scheduler = (ROOT / "crates/prototype/src/domains/tasks/scheduler.rs").read_text()
    # Optional validated scheduler profile; historical trees do not have it.
    profile = ROOT / "crates/prototype/src/domains/tasks/scheduler/profile.rs"
    if profile.is_file():
        scheduler = scheduler.replace("mod profile;", '#[path = "'
            + str(profile) + '"] mod profile;', 1)
    scheduler = scheduler.replace("mod completion_supply;", '#[path = "'
        + str(ROOT / "crates/prototype/src/domains/tasks/scheduler/completion_supply.rs")
        + '"] mod completion_supply;', 1)
    scheduler = scheduler.replace("mod realtime;", '#[path = "'
        + str(ROOT / "crates/prototype/src/domains/tasks/scheduler/realtime.rs")
        + '"] mod realtime;', 1)
    scheduler = scheduler.replace("mod observation;", '#[path = "'
        + str(ROOT / "crates/prototype/src/domains/tasks/scheduler/observation.rs")
        + '"] mod observation;', 1)
    scheduler = scheduler.replace("mod telemetry;", '#[path = "'
        + str(ROOT / "crates/prototype/src/domains/tasks/scheduler/telemetry.rs")
        + '"] mod telemetry;', 1)
    context = (ROOT / "crates/arch-aarch64/src/user.rs").read_text()
    business = (SERVICES.parent.parent / "signed_business.rs").read_text()
    pool = (SERVICES.parent / "task_vm/pool.rs").read_text()
    template = Path(__file__).with_name("native_owner_wake_harness.rs.in").read_text()
    replacements = {
        "// ACTUAL_WINDOW": declaration((ROOT / "crates/contracts/src/resource.rs").read_text(),
                                        "CPU_ACCOUNTING_WINDOW_NS")
            + '\n#[path = "' + str(ROOT / "crates/contracts/src/task_capacity.rs") + '"] pub mod task_capacity;'
            + '\n#[path = "' + str(ROOT / "crates/contracts/src/realtime.rs") + '"] pub mod realtime;',
        "// ACTUAL_DOMAIN_TYPES": (ROOT / "crates/prototype/src/domains/types.rs").read_text(),
        "// ACTUAL_SCHEDULER_SUPPORT": "\n".join(declaration(tasks, name) for name in
            ("MAX_GROUPS", "MAX_THREADS", "UNSET", "EMPTY_KEY")) + "\n" + block(tasks, "fn valid_key("),
        "// ACTUAL_BATCH": '#[path = "' + str(ROOT / "crates/prototype/src/domains/tasks/compute_result_v040/retained_batch.rs")
            + '"] pub mod compute_result_v040;',
        "// ACTUAL_SCHEDULER": scheduler.split("#[cfg(test)]\nmod tests {", 1)[0],
        "// ACTUAL_UNIFIED_SLOTS": (
            '#[path = "'
            + str(ROOT / "kernel/src/arch/aarch64/production/signed_business/unified_slots.rs")
            + '"]\nmod unified_slots;'
        ),
        "// ACTUAL_THREAD": declaration((ROOT / "crates/kernel-core/src/control_plane/cpu0_v0199.rs").read_text(),
                                       "BUSINESS_THREAD_ID_BASE")
            + "\n" + block(business, "fn thread("),
        "// ACTUAL_CONTEXT": block(context, "pub struct Context {", True)
            + "\n" + block(context, "impl Context {"),
        "// ACTUAL_AS_KEY": "\n".join((
            block(pool, "pub(in super::super) struct AddressSpaceKey {", True),
            "impl AddressSpaceKey {", block(pool, "pub(in super::super) const fn slot("),
            block(pool, "pub(in super::super) const fn generation("), "}",
        )).replace("pub(in super::super)", "pub"),
        "// ACTUAL_NATIVE_PENDING": "\n".join((
            cfg_declaration(native_owner, "LANES", 'not(feature="v0303-group-arena-trial")'),
            *(block(native_owner, item) for item in
              ("struct Pending {", "pub(super) struct State {", "impl State {")),
        )),
        "// ACTUAL_RECORDS": "\n".join((block(runtime, "enum Mode {", True),
            block(runtime, "pub(super) enum RuntimeError {", True).replace("pub(super)", "pub"),
            block(runtime, "mod wait_diagnostic {"),
            block(runtime, "enum Wait {", True), block(services, "struct Join {", True),
            block(services, "struct ChildReceipt {", True))),
        "// ACTUAL_METHODS": "\n".join((block(services, "fn wake_retained("),
            block(services, "fn publish_wakes("),
            block(services, "pub(super) fn wake("), block(services, "pub(super) fn child_key("),
            block(services, "pub(super) fn has_child("),
            block(services, "fn join("), block(services, "fn query("),
            block(services, "pub(super) fn finish_owner_work("),
            block(runtime, "fn runtime_futex_wait_result("),
            block(runtime, "fn runtime_pipe_wait_result("),
            block(runtime, "fn runtime_wait_word("),
            block(runtime, "fn runtime_publish_wait("),
            block(runtime, "pub(super) fn runtime_wake("),
            block(native_owner, "pub(super) fn native_owner_pending("))).replace("pub(super)", "pub"),
        "// ACTUAL_LINUX_PENDING": block((RUNTIME.parent / "linux_process.rs").read_text(),
                                        "pub(super) fn pending(").replace("pub(super)", "pub"),
    }
    for marker, actual in replacements.items():
        template = template.replace(marker, actual)
    return template


CHILD_CPU_HARNESS = r'''
#![allow(dead_code)]
use std::mem::MaybeUninit;
const GROUP_CPU:usize=2;
#[derive(Debug,Eq,PartialEq)] enum Errno{Auth,Stale}
mod owner_context {
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] pub struct Registration(pub u64);
}
struct VmState{registration:Option<owner_context::Registration>}
struct VmHeader{state:VmState}
struct VmPool{
    headers:[MaybeUninit<VmHeader>;ADDRESS_SPACES],
    keys:[Option<AddressSpaceKey>;ADDRESS_SPACES],initialized:[bool;ADDRESS_SPACES],
}
#[derive(Clone,Copy,Eq,PartialEq)] enum Mode{Fork,Thread}
struct Child{mode:Mode}
struct Runtime{child:Option<Child>}
struct Group{vm:VmPool,runtime:Runtime}
// ACTUAL_METHODS
fn group()->Group{
    Group{vm:VmPool{
        headers:std::array::from_fn(|_|MaybeUninit::uninit()),
        keys:[None;ADDRESS_SPACES],initialized:[false;ADDRESS_SPACES],
    },runtime:Runtime{child:Some(Child{mode:Mode::Fork})}}
}
fn install(g:&mut Group,key:AddressSpaceKey,registration:Option<owner_context::Registration>){
    g.vm.keys[key.slot()]=Some(key);
    g.vm.headers[key.slot()].write(VmHeader{state:VmState{registration}});
    g.vm.initialized[key.slot()]=true;
}
#[test]
fn exact_key_lookup_preserves_profile_capacity(){
    let mut g=group();
    let root=AddressSpaceKey{slot:0,generation:31};
    install(&mut g,root,Some(owner_context::Registration(99)));
    assert_eq!(g.vm.registration(root),Ok(owner_context::Registration(99)));
    assert_eq!(g.vm.registration(AddressSpaceKey{slot:0,generation:30}),Err(Errno::Stale));
    assert_eq!(ADDRESS_SPACES,if cfg!(feature="v0303-group-arena-trial"){3}
        else if cfg!(feature="v0303-native-fork-vm-trial"){2}else{1});
}
#[cfg(feature="v0303-group-parallel-trial")]
#[test]
fn fixed_process_and_shared_thread_keep_their_original_cpu(){
    let mut g=group();
    assert_eq!(g.runtime_child_cpu(),GROUP_CPU);
    g.runtime.child=Some(Child{mode:Mode::Thread});
    assert_eq!(g.runtime_child_cpu(),GROUP_CPU+1);
    g.runtime.child=None;
    assert_eq!(g.runtime_child_cpu(),GROUP_CPU);
}
#[cfg(feature="v0303-native-fork-vm-trial")]
#[test]
fn only_an_initialized_registered_fork_root_selects_the_other_cpu(){
    let mut g=group();
    let child=AddressSpaceKey{slot:1,generation:48};
    g.vm.keys[1]=Some(child);
    assert_eq!(g.runtime_legacy_fork_registration(),None);
    assert_eq!(g.runtime_child_cpu(),GROUP_CPU);
    install(&mut g,child,None);
    assert_eq!(g.runtime_legacy_fork_registration(),None);
    assert_eq!(g.runtime_child_cpu(),GROUP_CPU);
    install(&mut g,child,Some(owner_context::Registration(101)));
    assert_eq!(g.runtime_legacy_fork_registration(),Some(owner_context::Registration(101)));
    assert_eq!(g.runtime_child_cpu(),GROUP_CPU+1);
    g.vm.initialized[1]=false;
    assert_eq!(g.runtime_legacy_fork_registration(),None);
}
'''


HARNESS = r'''
#![allow(dead_code)]
use std::sync::atomic::{AtomicU64, Ordering};
const CHILD_ID:u64=0x120;
const THREAD_LIFETIMES:u64=224;
const BUSINESS_FAULT:u32=1;
static NATIVE_CHILD_ID:AtomicU64=AtomicU64::new(CHILD_ID);
fn fatal(_:u32)->!{panic!("native lifecycle precondition failed")}
fn continuation_count(_:usize){}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct Identity{id:u64,generation:u64}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum RuntimeError{Rejected(i64),Retained}
#[derive(Clone,Copy,Eq,PartialEq)]
enum Mode{Thread,Fork}
struct Child{mode:Mode,released:bool}
#[derive(Clone,Copy)]
struct Receipt{terminal:Option<(i32,u64)>}
struct Space{actor:Identity,tables:Option<u8>}
struct Grant{group_id:u32}
#[derive(Clone,Copy)]
struct Signals;
impl Signals{fn new()->Self{Self}}
#[derive(Clone,Copy)]
struct AltStack;
impl AltStack{const DISABLED:Self=Self;}
struct ProcessRuntime{descriptors:Option<u8>}
struct ContextRuntime{
    wait:Option<u8>,wake_result:Option<i64>,interrupted_syscall:Option<()>,clear_tid:u64,robust_list:u64,retained:bool,exit_pending:bool,
    signals:Signals,altstack:AltStack,signal_stopped:bool,signal_resume:bool,pipe_operation:Option<u8>,
}
struct State{
    child:Option<Child>, child_retired:Option<Identity>, admission:Option<u8>,
    launch:Option<u8>,exec:Option<u8>,processes:[ProcessRuntime;2],contexts:[ContextRuntime;2],
}
struct Group{
    runtime:State,child:Space,receipt:Option<Receipt>,pending:Option<u8>,
    grant:Grant,endpoint_ready:bool,endpoint_resets:usize,
}
impl Group{
    // Explicit endpoint authority seam; its actual method has separate tests.
    fn native_owner_can_recycle_child(&self,actor:Identity)->bool{
        self.endpoint_ready && actor==self.child.actor
    }
    fn native_owner_recycle_child(&mut self,actor:Identity)->bool{
        if !self.endpoint_ready || actor!=self.child.actor{return false;}
        self.endpoint_resets+=1;true
    }
    // Actual D02/recipient protocol executes in test_native_receipt_retirement.
    fn runtime_retire_thread_receipt(&mut self)->Result<(),RuntimeError>{Ok(())}
    // ACTUAL_METHODS
}
fn retired()->Group{
    Group{
        runtime:State{
            child:Some(Child{mode:Mode::Thread,released:false}),child_retired:None,
            admission:None,launch:None,exec:None,processes:std::array::from_fn(|_|ProcessRuntime{descriptors:None}),
            contexts:std::array::from_fn(|_|ContextRuntime{wait:None,wake_result:None,interrupted_syscall:None,clear_tid:0,robust_list:0,
                retained:false,exit_pending:false,signals:Signals,altstack:AltStack,signal_stopped:false,
                signal_resume:false,pipe_operation:None}),
        },
        child:Space{actor:Identity{id:CHILD_ID,generation:7},tables:None},
        receipt:Some(Receipt{terminal:Some((0,99))}),pending:None,
        grant:Grant{group_id:0x2000},endpoint_ready:true,endpoint_resets:0,
    }
}
#[test]
fn no_reuse_before_actual_terminal_receipt(){
    let mut g=retired();
    assert_eq!(g.runtime_recycle_thread_slot(),Err(RuntimeError::Rejected(-11)));
    assert_eq!(g.child.actor.id,CHILD_ID);
    assert_eq!(g.endpoint_resets,0);
    g.runtime_child_retirement_complete();
    assert_eq!(NATIVE_CHILD_ID.load(Ordering::Acquire),0);
    assert_eq!(g.runtime_recycle_thread_slot(),Ok(()));
    assert_eq!(g.child.actor,Identity{id:CHILD_ID+1,generation:7});
    assert!(g.runtime.child.is_none()&&g.receipt.is_none());
    assert_eq!(g.endpoint_resets,1);
}
#[test]
fn every_pending_obligation_preserves_old_identity_and_receipt(){
    for case in 0..14{
        let mut g=retired();g.runtime_child_retirement_complete();
        match case{
            0=>g.pending=Some(1),1=>g.runtime.admission=Some(1),
            2=>g.runtime.launch=Some(1),3=>g.runtime.exec=Some(1),
            4=>g.runtime.processes[1].descriptors=Some(1),5=>g.runtime.contexts[1].wait=Some(1),
            6=>g.runtime.contexts[1].wake_result=Some(0),7=>g.runtime.contexts[1].clear_tid=4096,
            8=>g.runtime.contexts[1].robust_list=4096,9=>g.runtime.contexts[1].retained=true,
            10=>g.runtime.contexts[1].exit_pending=true,11=>g.child.tables=Some(1),
            12=>g.runtime.contexts[1].pipe_operation=Some(1),13=>g.endpoint_ready=false,_=>unreachable!(),
        }
        assert_eq!(g.runtime_recycle_thread_slot(),Err(RuntimeError::Rejected(-11)),"case {case}");
        assert_eq!(g.child.actor.id,CHILD_ID);
        assert!(g.runtime.child.is_some()&&g.receipt.is_some());
        assert_eq!(g.endpoint_resets,0);
    }
}
#[test]
fn all_lifetimes_have_distinct_ids_and_capacity_exhaustion_is_stable(){
    let mut g=retired();
    for expected in CHILD_ID+1..CHILD_ID+THREAD_LIFETIMES{
        g.runtime_child_retirement_complete();
        assert_eq!(g.runtime_recycle_thread_slot(),Ok(()));
        assert_eq!(g.child.actor.id,expected);
        g.runtime.child=Some(Child{mode:Mode::Thread,released:false});
        g.receipt=Some(Receipt{terminal:Some((0,100))});
    }
    g.runtime_child_retirement_complete();
    assert_eq!(g.runtime_recycle_thread_slot(),Err(RuntimeError::Rejected(-11)));
    assert_eq!(g.runtime_recycle_thread_slot(),Err(RuntimeError::Rejected(-11)));
    assert_eq!(g.child.actor.id,CHILD_ID+THREAD_LIFETIMES-1);
}
#[test]
fn independent_process_and_live_context_cannot_borrow_thread_reuse(){
    let mut g=retired();g.runtime_child_retirement_complete();
    g.runtime.child.as_mut().unwrap().mode=Mode::Fork;
    assert_eq!(g.runtime_recycle_thread_slot(),Err(RuntimeError::Rejected(-11)));
    g.runtime.child.as_mut().unwrap().mode=Mode::Thread;
    g.runtime.child.as_mut().unwrap().released=true;
    assert_eq!(g.runtime_recycle_thread_slot(),Err(RuntimeError::Rejected(-11)));
}
#[test]
fn task_namespace_boundary_is_checked_before_endpoint_reset(){
    let mut g=retired();g.runtime_child_retirement_complete();
    g.grant.group_id=(CHILD_ID+1) as u32;
    assert_eq!(g.runtime_recycle_thread_slot(),Err(RuntimeError::Rejected(-11)));
    assert_eq!(g.endpoint_resets,0);
}
#[test]
#[should_panic(expected="native lifecycle precondition failed")]
fn missing_scheduler_terminal_cannot_mint_a_retirement_ticket(){
    let mut g=retired();g.receipt.as_mut().unwrap().terminal=None;
    g.runtime_child_retirement_complete();
}
'''


class NativeRuntimeLifecycleTests(unittest.TestCase):
    def test_actual_child_registration_feature_profiles(self):
        rustc = os.environ.get("RUSTC", "rustc")
        profiles = (
            ("native-owner", ("v0303-native-owner-trial",), 1),
            ("parallel", ("v0303-native-owner-trial", "v0303-group-parallel-trial"), 2),
            ("fork-vm", ("v0303-native-owner-trial", "v0303-group-parallel-trial",
                         "v0303-native-fork-vm-trial"), 3),
            ("arena", ("v0303-native-owner-trial", "v0303-group-parallel-trial",
                       "v0303-native-fork-vm-trial", "v0303-group-arena-trial"), 3),
        )
        actual = child_cpu_source()
        for name, features, cases in profiles:
            with self.subTest(profile=name), tempfile.TemporaryDirectory(prefix="cyx-child-cpu-") as directory:
                path, binary = Path(directory) / "profile.rs", Path(directory) / "profile"
                path.write_text(actual)
                command = [rustc, "--edition=2024", "--test", str(path), "-o", str(binary)]
                for feature in features:
                    command.extend(("--cfg", f'feature="{feature}"'))
                compiled = subprocess.run(command, text=True, capture_output=True, timeout=60)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                ran = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                     capture_output=True, timeout=30)
                self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                self.assertIn(f"{cases} passed", ran.stdout)

    def test_ungated_child_registration_is_rejected_in_old_profiles(self):
        runtime = RUNTIME.read_text()
        gated = '#[cfg(feature = "v0303-native-fork-vm-trial")]\n    fn runtime_legacy_fork_registration('
        self.assertEqual(runtime.count(gated), 1)
        actual = child_cpu_source(runtime.replace(gated, "fn runtime_legacy_fork_registration("))
        for name, features in (("native-owner", ()), ("parallel", ("v0303-group-parallel-trial",))):
            with self.subTest(profile=name), tempfile.TemporaryDirectory(prefix="cyx-child-cpu-negative-") as directory:
                path, binary = Path(directory) / "profile.rs", Path(directory) / "profile"
                path.write_text(actual)
                command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                           str(path), "-o", str(binary), "--cfg", 'feature="v0303-native-owner-trial"']
                for feature in features:
                    command.extend(("--cfg", f'feature="{feature}"'))
                compiled = subprocess.run(command, text=True, capture_output=True, timeout=60)
                self.assertNotEqual(compiled.returncode, 0)
                self.assertIn("error[E0599]", compiled.stderr)
                self.assertIn("no method named `legacy_child_key`", compiled.stderr)

    def test_actual_wake_waits_for_exact_dispatch_settlement(self):
        rustc = os.environ.get("RUSTC", "rustc")
        with tempfile.TemporaryDirectory(prefix="cyx-native-wake-") as directory:
            path, binary = Path(directory) / "wake.rs", Path(directory) / "wake"
            path.write_text(wake_source())
            compiled = subprocess.run([
                rustc, "--edition=2024", "--test", str(path), "-o", str(binary),
                "--cfg", 'feature="v0303-native-owner-trial"',
                "--cfg", "cyxia_linux_process", "--cfg", 'feature="v0303-linux-process-trial"',
            ], text=True, capture_output=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                 capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            # Twelve wake cases, two shared-contract cases, two owner-telemetry cases.
            self.assertIn("test result: ok. 16 passed; 0 failed; 0 ignored;", ran.stdout)

    def test_actual_clone_discharges_only_an_admitted_unused_root(self):
        rustc = os.environ.get("RUSTC", "rustc")
        actual = clone_source()
        profiles = (
            ("parallel", ("v0303-group-parallel-trial",), 13),
            ("legacy", (), 9),
            ("fork-vm", ("v0303-group-parallel-trial", "v0303-native-fork-vm-trial"), 9),
        )
        for name, features, passed in profiles:
            with self.subTest(profile=name), tempfile.TemporaryDirectory(prefix="cyx-native-clone-") as directory:
                path, binary = Path(directory) / "clone.rs", Path(directory) / "clone"
                path.write_text(actual)
                command = [rustc, "--edition=2024", "--test", str(path), "-o", str(binary)]
                for feature in features:
                    command.extend(("--cfg", f'feature="{feature}"'))
                compiled = subprocess.run(command, text=True, capture_output=True, timeout=60)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                ran = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                     capture_output=True, timeout=30)
                self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                self.assertIn(f"{passed} passed", ran.stdout)

    def test_actual_lifecycle_methods(self):
        rustc = os.environ.get("RUSTC", "rustc")
        with tempfile.TemporaryDirectory(prefix="cyx-native-lifecycle-") as directory:
            path = Path(directory) / "lifecycle.rs"
            binary = Path(directory) / "lifecycle"
            path.write_text(source())
            compiled = subprocess.run([rustc, "--edition=2024", "--test", str(path), "-o", str(binary)],
                                      text=True, capture_output=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                 capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("6 passed", ran.stdout)


if __name__ == "__main__":
    unittest.main()
