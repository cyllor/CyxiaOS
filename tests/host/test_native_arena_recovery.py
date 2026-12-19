"""Actual worker refusal routing and paid closed-arena recovery.

The real D01 scheduler creates and refuses the failed dispatch. Native clocks,
architectural stops, registry activation and VM/FD backends are explicit seams;
these tests do not claim native execution time or physical retirement.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block, declaration


def scheduler_source():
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
    # Round-2 feature-gated scheduler extensions are not part of the host
    # harness: the standalone probe has neither cyxia-kernel-core nor those
    # module files. Remove their cfg'd declarations and re-exports so the
    # explicit --cfg feature run still compiles only the base scheduler.
    scheduler = re.sub(
        r'#\[cfg\(feature = "unified-cpu-pool"\)\]\n'
        r'(?:mod (?:owner_stop|unified_completion_supply);\n|'
        r'pub use (?:owner_stop|unified_completion_supply)::\{[^}]*\};\n)',
        '', scheduler)
    # The owner-wired scheduler additions are also feature-gated. The host
    # probe keeps only the base Scheduler, so strip the import, the candidate
    # metadata constant/field, its initializer and the owner-only preflight
    # helper. The default (non-candidate) metadata constant stays in place.
    scheduler = scheduler.replace(
        '#[cfg(feature = "unified-cpu-pool")]\nuse owner_stop::OwnerState;\n', '')
    scheduler = scheduler.replace(
        '#[cfg(not(feature = "unified-cpu-pool"))]\n', '', 1)
    scheduler = re.sub(
        r'/// The default-off owner candidate stores.*?'
        r'#\[cfg\(feature = "unified-cpu-pool"\)\]\n'
        r'pub const SCHEDULER_METADATA_LIMIT_BYTES: usize = .*?;\n',
        '', scheduler, count=1, flags=re.S)
    scheduler = scheduler.replace(
        '    #[cfg(feature = "unified-cpu-pool")]\n'
        '    owners: [Option<OwnerState>; MAX_THREADS],\n', '')
    scheduler = scheduler.replace(
        '            #[cfg(feature = "unified-cpu-pool")]\n'
        '            owners: [const { None }; MAX_THREADS],\n', '')
    scheduler = re.sub(
        r'    /// Candidate-only accounting snapshot.*?'
        r'    #\[cfg\(feature = "unified-cpu-pool"\)\]\n'
        r'    fn accounting_snapshot\(&self\) -> Self \{.*?\n    \}\n',
        '', scheduler, count=1, flags=re.S)
    return "\n".join((
        "extern crate self as cyxia_contracts; extern crate self as cyxia_prototype;",
        '#[path = "' + str(ROOT / "crates/contracts/src/realtime.rs") + '"] pub mod realtime;',
        declaration((ROOT / "crates/contracts/src/resource.rs").read_text(), "CPU_ACCOUNTING_WINDOW_NS"),
        "mod domains {", (ROOT / "crates/prototype/src/domains/types.rs").read_text(),
        "pub mod tasks { use super::{Error,ObjectKey,PolicyStamp};",
        *(declaration(tasks, name) for name in ("MAX_GROUPS", "MAX_THREADS", "UNSET", "EMPTY_KEY")),
        block(tasks, "fn valid_key("), "mod scheduler {",
        scheduler.split("#[cfg(test)]\nmod tests {", 1)[0],
        "} pub use scheduler::*; } }",
    ))


def recovery_source():
    business_dir = ROOT / "kernel/src/arch/aarch64/production/signed_business"
    business = business_dir.with_suffix(".rs").read_text()
    services = business_dir / "task_services"
    arena = (services / "native_runtime/arena.rs").read_text()
    runtime = (services / "native_runtime.rs").read_text()
    parallel_arena = (services / "parallel/arena.rs").read_text()
    pool = (business_dir / "task_vm/pool.rs").read_text()
    resident = (business_dir.parent / "signed_resident.rs").read_text()
    role_budget = (ROOT / "crates/kernel-core/src/control_plane/role_budget_v0199.rs").read_text()
    linux = (services / "linux_process.rs").read_text()
    limits_at = role_budget.index("pub const CLASS_LIMITS:")
    limits = role_budget[limits_at:role_budget.index("];", limits_at) + 2]
    records = "\n".join((declaration(arena, "SLOTS"),
        block(runtime, "pub(super) enum RuntimeError {", True),
        block(pool, "pub(in super::super) struct AddressSpaceKey {", True),
        *(block(arena, marker, True) for marker in (
            "pub(in super::super) struct ProcessKey {", "impl ProcessKey {",
            "pub(in super::super) struct ContextKey {", "impl ContextKey {",
            "pub(in super::super) enum Phase {", "pub(in super::super) struct ProcessRecord {",
            "impl ProcessRecord {", "pub(in super::super) struct ContextRecord {", "impl ContextRecord {")),
    ))
    lifecycle = "\n".join((block(runtime, "fn runtime_thread_exit("),
        *(block(arena, marker) for marker in (
            "pub(super) fn runtime_arena_finish_exit(", "fn runtime_arena_finish_exit_step(",
            "pub(in super::super) fn runtime_arena_shutdown_step(",
            "fn runtime_reap_orphaned_zombies(", "fn runtime_release_zombies(",
            "pub(in super::super) fn runtime_retire_context(",
            "pub(in super::super) fn runtime_root_retired(")),
    ))
    recovery = "\n".join((declaration(parallel_arena, "RETIREMENT", "static"),
        *(declaration(parallel_arena, name) for name in ("METADATA_BYTES", "REQUESTED", "DRAINED", "SETTLED")),
        *(block(parallel_arena, "pub(in super::super::super) fn " + name + "(") for name in (
            "request_retirement", "retirement_requested", "retirement_settled", "recovery_pending",
            "recover_retirement", "complete_retirement")),
    ))
    source = Path(__file__).with_name("native_arena_recovery_harness.rs.in").read_text()
    replacements = {
        "// ACTUAL_SCHEDULER": scheduler_source(),
        "ACTUAL_GATE_PATH": str(ROOT / "crates/kernel-core/src/control_plane/dispatch.rs"),
        "ACTUAL_CUSTODY_PATH": str(services / "group_custody.rs"),
        "// ACTUAL_RECORDS": records,
        "// ACTUAL_LIFECYCLE": lifecycle,
        "// ACTUAL_RECOVERY": recovery,
        "// ACTUAL_REPORT_ERROR": block(linux, "pub(super) fn retain_arena_exit_error("),
        "// ACTUAL_BUSINESS_RECOVERY": "\n".join(block(business, "pub(super) fn " + name + "(") for name in (
            "arena_recovery_pending", "arena_recovery_step", "arena_recovery_complete")),
        "// ACTUAL_RECOVERY_CONSTANTS": limits + "\n" + block(role_budget, "pub enum Class {", True) + "\n"
            + "\n".join(declaration(resident, name) for name in ("RECOVERY_NS", "MAX_WALL_NS", "STARTUP_OPERATION_MARGIN_NS")),
        "// ACTUAL_RESIDENT_RECOVERY": block(resident, "fn recover_one_role("),
    }
    # Only visibility is adapted for this standalone module arrangement.
    for marker, actual in sorted(replacements.items(), key=lambda item: -len(item[0])):
        source = source.replace(marker, actual.replace("pub(in super::super::super)", "pub")
                                .replace("pub(in super::super)", "pub").replace("pub(super)", "pub"))
    return source


FAILURE_HARNESS = r'''
#![allow(dead_code)]
// ACTUAL_SCHEDULER
use domains::{Error,ObjectKey,tasks::{Scheduler,ThreadSpec,CpuLayout,RunState,Dispatch}};
use std::sync::atomic::{AtomicBool,AtomicU64,Ordering};
static REQUEST:AtomicU64=AtomicU64::new(0);
static EPOCH:AtomicU64=AtomicU64::new(7);
fn placement()->CpuLayout{CpuLayout{business_mask:14,healthy_mask:15,generation:7}}
// ACTUAL_SETTLEMENT_ADAPTER
static CHILD_EXIT:AtomicU64=AtomicU64::new(0);
static SCHEDULER_HELD:AtomicBool=AtomicBool::new(false);
mod task_services{pub mod parallel{
    use super::super::*;
    pub fn request_retirement(epoch:u64){
        assert!(SCHEDULER_HELD.load(Ordering::Acquire),"failure must publish before a peer can remove the settled last child");
        REQUEST.store(epoch,Ordering::Release);
    }
    pub fn retire_child(object:ObjectKey,code:i32){assert_eq!((object.id,code),(288,125));CHILD_EXIT.fetch_add(1,Ordering::AcqRel);}
}}
mod timer{pub fn cpu_elapsed_ns(_:u64)->u64{2_508_827}}
fn now_ns()->u64{3_000_001}
struct Turn{state:RunState,entered:bool}
fn apply_settlement<T>(scheduler:&mut Scheduler,operation:impl FnOnce(&mut Scheduler)->T)->T{operation(scheduler)}
fn worker_settlement(scheduler:&mut Scheduler,dispatch:Dispatch)->Result<(),Error>{
    let epoch=dispatch.thread.generation;let started=0;let turn=Turn{state:RunState::Runnable,entered:true};
    SCHEDULER_HELD.store(true,Ordering::Release);
    let mut request=settlement_adapter::Request::new(dispatch,turn.state,turn.entered);
    request.origin=settlement_adapter::Origin::Parallel;
    request.cost_ns=timer::cpu_elapsed_ns(started);
    let receipt=settlement_adapter::apply(scheduler,request);
    assert_eq!((receipt.request.cost_ns,receipt.finished_ns),(2_508_827,3_000_001));
    SCHEDULER_HELD.store(false,Ordering::Release);
    receipt.result
}
fn worker_refusal(dispatch:Dispatch,settled:Result<(),Error>){
    let epoch=dispatch.thread.generation;
    let mut once=false;
    loop{
        if once{break;} once=true;
        // ACTUAL_FAILED_SETTLEMENT
        break;
    }
}
#[test]
fn failed_child_dispatch_requests_paid_group_cleanup_before_worker_retirement(){
    let mut scheduler=Scheduler::new();
    let epoch=7;let group=ObjectKey{id:900,generation:epoch};let child=ObjectKey{id:288,generation:epoch};
    let layout=CpuLayout{business_mask:14,healthy_mask:15,generation:epoch};
    scheduler.register_group(group).unwrap();
    scheduler.admit(ThreadSpec{key:child,group,cpu:3,allowed_mask:8,minimum_ns:0,budget_ns:20_000_000},layout,1).unwrap();
    let dispatch=scheduler.dispatch(3,layout,1,2_000_000).unwrap().unwrap();
    let result=worker_settlement(&mut scheduler,dispatch);
    assert_eq!(result,Err(Error::Budget));
    assert_eq!(scheduler.quarantine_mask(),8);assert_eq!(scheduler.active(3),None);
    worker_refusal(dispatch,result);
    assert_eq!(REQUEST.load(Ordering::Acquire),epoch,
        "a quarantined child must transfer cleanup to independent paid recovery, not await another CPU3 Dispatch");
    assert_eq!(CHILD_EXIT.load(Ordering::Acquire),0,"the post-settlement handoff does no unmetered cleanup");
    assert_eq!(scheduler.thread_affinity(child),Ok(8));
    assert_eq!(scheduler.dispatch(3,layout,3_000_002,2_000_000),Err(Error::NotReady));
    assert_eq!(scheduler.quarantine_mask(),8,"cleanup request must not recover or forgive the failed CPU");
}
'''


class NativeArenaRecoveryTests(unittest.TestCase):
    def compile_run(self, source, expected=0, cases=None, expected_panic=None):
        with tempfile.TemporaryDirectory(prefix="cyx-arena-recovery-") as folder:
            folder = Path(folder)
            path, binary = folder / "recovery.rs", folder / "recovery"
            path.write_text(source)
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                "--cfg", 'feature="v0303-group-arena-trial"',
                "--cfg", 'feature="v0303-group-parallel-trial"', str(path), "-o", str(binary)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            for case in cases or [None]:
                command = [str(binary), "--test-threads=1", "--nocapture"]
                if case:
                    command += ["--exact", "native::tests::" + case]
                ran = subprocess.run(command, capture_output=True, text=True, timeout=30)
                print(ran.stdout + ran.stderr, flush=True)
                self.assertEqual(ran.returncode, expected, ran.stdout + ran.stderr)
                if expected_panic:
                    self.assertIn(expected_panic, ran.stderr)

    def test_actual_failed_dispatch_routes_to_paid_recovery(self):
        from tests.host.test_signed_worker_dispatch import FINISH, settlement_adapter_source
        parallel = block(FINISH.read_text(), "if request.origin == settlement::Origin::Parallel {")
        observations = list(re.finditer(r"task_services::parallel::observe\(\s*dispatch\.thread,", parallel))
        self.assertEqual(len(observations), 1, "expected one parallel dispatch observation")
        failure = block(parallel[observations[0].end():], "if settled.is_err() {")
        # The moved finalizer returns to its caller; this harness's one-turn
        # loop models the same handoff with continue, without changing its body.
        failure = failure.replace("return;", "continue;")
        adapter = settlement_adapter_source()
        self.compile_run(FAILURE_HARNESS.replace("// ACTUAL_SCHEDULER", scheduler_source())
                         .replace("// ACTUAL_FAILED_SETTLEMENT", failure)
                         .replace("// ACTUAL_SETTLEMENT_ADAPTER", adapter))
        request = "task_services::parallel::request_retirement(request.dispatch.core_generation);"
        self.assertEqual(adapter.count(request), 1)
        late = adapter.replace(request, "let _ = request.dispatch.core_generation;")
        late_failure = failure.replace("continue;", "task_services::parallel::request_retirement(epoch); continue;", 1)
        self.assertNotEqual(late_failure, failure)
        self.compile_run(FAILURE_HARNESS.replace("// ACTUAL_SCHEDULER", scheduler_source())
                         .replace("// ACTUAL_FAILED_SETTLEMENT", late_failure)
                         .replace("// ACTUAL_SETTLEMENT_ADAPTER", late), expected=101,
                         expected_panic="failure must publish before a peer can remove the settled last child")

    def test_actual_paid_recovery_and_parent_child_custody(self):
        self.compile_run(recovery_source(), cases=(
            "in_flight_parent_and_pipe_wait_survive_until_paid_group_cleanup",
            "busy_and_expired_turns_keep_exact_pipe_root_and_finalizer_custody",
            "gate_drain_alone_cannot_forget_an_active_scheduler_grant",
            "closed_gates_cannot_release_an_outstanding_context_loan",
            "root_proof_and_successful_recovery_settlement_both_precede_worker_release",
            "recovery_exhaustion_and_rotation_preserve_pending_without_new_business_credit",
            "only_cpu0_can_spend_recovery_and_state_charge_covers_the_actual_word",
        ))

    def test_negative_controls_reject_missing_proofs_and_early_completion(self):
        actual = recovery_source()
        settlement = block(actual, "let used = match budget.settle(") + ";"
        completion = "if result == Ok(true) { signed_business::arena_recovery_complete(); }"
        paid_order = settlement + "\n        " + completion
        variants = (
            ("missing-active-grant-proof", actual.replace(
                "scheduler.active(GROUP_CPU).is_none() && scheduler.active(GROUP_CPU + 1).is_none()", "true"),
             "gate_drain_alone_cannot_forget_an_active_scheduler_grant"),
            ("missing-context-loan-proof", actual.replace("CUSTODY.outstanding() != 0 || ", ""),
             "closed_gates_cannot_release_an_outstanding_context_loan"),
            ("missing-exact-root-proof", actual.replace("&& group.runtime_root_retired(thread(GROUP_CPU, epoch))", ""),
             "root_proof_and_successful_recovery_settlement_both_precede_worker_release"),
            ("worker-release-before-settlement", actual.replace(paid_order,
                completion + "\n        " + settlement),
             "root_proof_and_successful_recovery_settlement_both_precede_worker_release"),
        )
        for name, mutated, case in variants:
            with self.subTest(variant=name):
                self.assertNotEqual(mutated, actual)
                print("negative-control " + name, flush=True)
                self.compile_run(mutated, expected=101, cases=(case,))

    def test_closing_and_zombie_success_codes_cannot_hide_executor_failure(self):
        from tests.host.test_native_arena_exit import HARNESS, actual_source
        linux = (ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/linux_process.rs").read_text()
        helper = block(linux, "pub(super) fn retain_arena_exit_error(").replace("pub(super)", "pub")
        extra = r'''
#[test]
fn actual_sentinel_accepts_normal_zero_or_failure_then_never_loses_failure(){
    let mut root=Process::new(VerifiedLinuxPackage,space(8)).unwrap();
    assert_eq!(report()[8],u64::MAX);assert_eq!(root.exit_native(0),0);
    root.vm_retired(&vm::Vm{pages:0,promises:0});root.finish_retirement(space(8));
    assert_eq!((report()[2],report()[8]),(4,0));
    let mut root=Process::new(VerifiedLinuxPackage,space(8)).unwrap();
    assert_eq!(report()[8],u64::MAX);retain_arena_exit_error(125);assert_eq!(report()[8],125);
    assert_eq!(root.exit_native(0),0);root.close();
    assert_eq!(root.exit_code,Some(0));assert_eq!(report()[8],125);
}
#[test]
fn already_closing_or_zombie_zero_codes_keep_a_nonzero_aggregate_failure(){
    for zombie in [false,true]{
        let mut root=Process::new(VerifiedLinuxPackage,space(8)).unwrap();
        let mut child=Process::new_child(VerifiedLinuxPackage,space(9)).unwrap();
        assert_eq!(root.exit_native(0),0);assert_eq!(child.exit_native(0),0);
        root.vm_retired(&vm::Vm{pages:0,promises:0});
        if zombie{root.finish_retirement(space(8));}
        retain_arena_exit_error(125);
        // A normal close racing before or after failure must never write0.
        root.close();child.close();root.finish_retirement(space(8));
        assert_eq!((root.exit_code,child.exit_code),(Some(0),Some(0)));
        assert_eq!((report()[2],report()[8]),(4,125));
    }
}
#[test]
fn protected_report_keeps_the_first_nonzero_code_under_concurrent_updates(){
    let mut root=Process::new(VerifiedLinuxPackage,space(8)).unwrap();
    root.exit_native(0);
    std::thread::scope(|scope|{
        scope.spawn(||{for _ in 0..128{retain_arena_exit_error(125);}});
        for _ in 0..128{root.close();}
    });
    assert_eq!(report()[8],125);assert_eq!(root.exit_code,Some(0));
    let mut root=Process::new(VerifiedLinuxPackage,space(8)).unwrap();root.exit_native(9);
    retain_arena_exit_error(125);root.close();assert_eq!(report()[8],9);
}
'''
        actual = actual_source()
        self.compile_run(HARNESS.replace("// ACTUAL_SOURCE", helper + "\n" + actual) + extra)
        old_close = actual.replace("retain_arena_exit_error(code);", "write(8, u64::from(code));")
        self.assertNotEqual(old_close, actual)
        self.compile_run(HARNESS.replace("// ACTUAL_SOURCE", helper + "\n" + old_close) + extra, expected=101)


if __name__ == "__main__":
    unittest.main()
