"""CPU1/CPU3 first-retirement publication over real Scheduler and worker source.

The native clock, CPU identity, base Context, service bodies, entry, FILE cleanup
and terminal park are explicit host seams. The phase harness executes the real
sample sites and turn branches with supplied CPU milestones. This is control-flow
and publication evidence; it does not run IRQs, VM retirement or measure cost.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from tests.host.test_signed_worker_dispatch import (BUSINESS, FILE_OBSERVER, FINISH,
    source as base_source, settlement_closure)
from tests.host.test_chromium_native_vm import block
from tools import file_worker_observation

TEMPLATE = Path(__file__).with_name("native_file_worker_observation_harness.rs.in")


def source(mutation=None):
    business = BUSINESS.read_text()
    finish = FINISH.read_text()
    setup_sample = ('        #[cfg(cyxia_linux_process)]\n'
                    '        let linux_setup_ns = timer::cpu_elapsed_ns(started);\n')
    before_sample = ('        #[cfg(cyxia_linux_process)]\n'
                     '        let linux_before_settle_ns = timer::cpu_elapsed_ns(started);\n')
    if mutation == "swap_timing_fields":
        finish = finish.replace("setup_cpu_ns: linux_setup_ns,", "setup_cpu_ns: linux_before_settle_ns,")
        finish = finish.replace("before_settlement_cpu_ns: linux_before_settle_ns,",
                                    "before_settlement_cpu_ns: linux_setup_ns,")
    elif mutation == "late_setup_sample":
        assert business.count(setup_sample) == business.count(before_sample) == 1
        business = business.replace(setup_sample, "", 1).replace(before_sample, setup_sample + before_sample, 1)
    elif mutation == "early_before_settlement_sample":
        assert business.count(before_sample) == 1
        business = business.replace(before_sample, "", 1).replace("        let next = 'turn: {",
                                    before_sample + "        let next = 'turn: {", 1)
    elif mutation == "timer_mislabeled_syscall":
        old = "signed_exec_trap::Return::Timer => file_worker_observation::TurnPath::Timer"
        assert business.count(old) == 1
        business = business.replace(old, "signed_exec_trap::Return::Timer => file_worker_observation::TurnPath::Syscall", 1)
    code = base_source()
    code = code.replace("mod file_owner {pub const CPU:usize=3;}", """
mod file_owner {
 pub const CPU:usize=3;
 pub static RETIRES:super::AtomicU64=super::AtomicU64::new(0);
 pub fn retire(slot:usize,epoch:u64){assert_eq!((slot,epoch),(3,7));
  RETIRES.fetch_add(1,super::Ordering::AcqRel);}
 pub fn drive<T>(slot:usize,epoch:u64,_exec:&mut T,_deadline:u64,
                 (started,dispatch):(u64,&super::Dispatch))->(super::RunState,bool){
  assert_eq!((started,dispatch.cpu,dispatch.thread.id),(0,3,0xf003));
  assert_eq!((slot,epoch),(3,7));super::CPU_NS.store(1_900_111,super::Ordering::Release);
  (super::RunState::Runnable,true)}
}
""", 1)
    dispatch = block(business[business.index("let dispatched = try_scheduler"):], "|scheduler| {")
    settle = settlement_closure(business, finish)
    sampling = business[business.rindex("let (deadline_ns, deadline) = turn_deadline("):
                        business.index("        let mut request = settlement::Request::new(dispatch, next, entered);")]
    # Activate the same service branches in this nested host module, without
    # changing the older CPU2 harness's cfg/retirement seams. Service bodies
    # are mocked, but no sample statement or branch body is replaced.
    sampling = sampling.replace("#[cfg(cyxia_business_task_services)]",
                                '#[cfg(feature = "host_turn_services")]')
    wake = business[business.index("        file_owner::wake(slot, epoch);"):
                    business.index("        let Ok(permit) = GATES[slot].try_enter(token)")]
    exit_route = block(finish, "if next == RunState::Exited {").replace("return;", "continue;")
    retirement = block(business, "fn retire_common(")
    # Keep the real observation guard and its complete body. The next cleanup
    # branch has configuration-specific gates (arena and static fork), so it
    # cannot delimit this independent FILE/worker observation slice.
    fallback_start = retirement.index("    // Capture entry")
    fallback_body = block(retirement[fallback_start:],
                          "if file_worker_observation::observes(slot) {")
    fallback_end = retirement.index(fallback_body, fallback_start) + len(fallback_body)
    fallback = retirement[fallback_start:fallback_end]
    epochs = {}
    for name in ("AfterTakeEpoch", "LoopEpoch", "AfterPermitEpoch"):
        at = business.index("file_worker_observation::Origin::" + name)
        begin = business.rfind("if file_worker_observation::observes(slot) {", 0, at)
        epochs[name] = block(business[begin:], "if file_worker_observation::observes(slot) {")
    if mutation == "drop_settlement_record":
        settle = settle.replace("if file_worker_observation::observes(slot) {", "if false {", 1)
    elif mutation == "misclassify_owner_exit":
        exit_route = exit_route.replace("if owner_turn {", "if false && owner_turn {", 1)
    harness = TEMPLATE.read_text()
    harness = harness.replace(
        "mod cpu3_cases {\nuse super::*;",
        "mod cpu3_cases {\nuse super::*;\n"
        # The shared retirement body now resolves its record through the
        # explicit helper. This CPU3-only harness keeps the same mapping, and
        # stubs the CPU0-only returning path that is compiled but never taken.
        "fn business_record(slot:usize)->usize{slot.saturating_sub(1)}\n"
        "fn retire_cpu0<T,U>(_:usize,_:ObjectKey,_:*mut T,_:&mut U){unreachable!()}",
        1,
    )
    harness = harness.replace("// ACTUAL_DISPATCH", dispatch.replace("|scheduler|", "|scheduler: &mut Scheduler|", 1))
    harness = harness.replace("// ACTUAL_SETTLEMENT", settle.replace("|scheduler|", "|scheduler: &mut Scheduler|", 1))
    harness = harness.replace("// ACTUAL_TURN_DEADLINE", block(business, "fn turn_deadline("))
    harness = harness.replace("// ACTUAL_SAMPLED_TURN", sampling)
    harness = harness.replace("// ACTUAL_WAKE", wake)
    harness = harness.replace("// ACTUAL_EXIT", exit_route)
    harness = harness.replace("// ACTUAL_FALLBACK", fallback)
    for name, fragment in epochs.items():
        harness = harness.replace("// ACTUAL_" + name, fragment)
    code += harness
    if mutation == "overwrite_first":
        original = FILE_OBSERVER.read_text()
        changed = original.replace("|| report[0]\n            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)\n            .is_err()",
                                   "|| { report[0].store(1, Ordering::Relaxed); false }", 1)
        assert changed != original
        code = code.replace(original, changed, 1)
    elif mutation == "replace_dispatch_actor":
        original = FILE_OBSERVER.read_text()
        changed = original.replace("|dispatch| dispatch.thread.id", "|_dispatch| base_thread.id", 1)
        assert changed != original
        code = code.replace(original, changed, 1)
    elif mutation == "alias_cpu1_to_cpu3":
        original = FILE_OBSERVER.read_text()
        changed = original.replace("Some((&CPU1_REPORT, CPU1_MAGIC))", "Some((&REPORT, CPU1_MAGIC))", 1)
        assert changed != original
        code = code.replace(original, changed, 1)
    elif mutation == "wrong_cpu_guard":
        original = FILE_OBSERVER.read_text()
        changed = original.replace("cpu::registered_slot() != Some(slot)", "false", 1)
        assert changed != original
        code = code.replace(original, changed, 1)
    return code


def execute(mutation=None, selected="cpu3_cases"):
    with tempfile.TemporaryDirectory(prefix="cyx-file-worker-") as temporary:
        directory = Path(temporary)
        path, binary = directory / "worker.rs", directory / "worker"
        path.write_text(source(mutation))
        built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                "--cfg", 'feature="v0303-dynamic-runtime-trial"',
                                "--cfg", 'cyxia_linux_process',
                                "--cfg", 'feature="host_turn_services"',
                                "--cfg", "cyxia_file_owner_package", str(path), "-o", str(binary)],
                               text=True, capture_output=True, timeout=60)
        if built.returncode:
            raise AssertionError(built.stdout + built.stderr)
        result = subprocess.run([str(binary), "--test-threads=1", "--nocapture", selected],
                                text=True, capture_output=True, timeout=30)
        evidence = os.environ.get("CYX_FILE_WORKER_EVIDENCE")
        if evidence:
            output = Path(evidence) / (mutation or "actual")
            output.mkdir(parents=True, exist_ok=True)
            (output / "harness.rs").write_text(path.read_text())
            (output / "stdout.log").write_text(result.stdout)
            (output / "stderr.log").write_text(result.stderr)
            (output / "receipt.json").write_text(json.dumps({
                "kind": "HOST_EXTRACTED_PRODUCTION_CONTROL_FLOW", "mutation": mutation,
                "selected": selected, "returncode": result.returncode,
                "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                "binary_size": binary.stat().st_size,
            }, indent=2) + "\n")
        return result


class FileWorkerObservationWriterTests(unittest.TestCase):
    def test_window_custody_distinguishes_bridge_and_ordinary_peer(self):
        text = (BUSINESS.with_suffix("") / "file_owner_budget.rs").read_text()
        actual = text[text.index("const WINDOW_CAPACITY:"):text.index("/// CPU0 configures")]
        program = r'''
use std::{mem::MaybeUninit,sync::atomic::{AtomicU64,Ordering}};
const WINDOW_NS:u64=100_000_000;
const CPU_BUDGET_NS:u64=90_000_000;
const MAX_SLICE_NS:u64=2_000_000;
const FILE_SERVICE_ROLE:u64=12;
const CPU:usize=3;
const BUSINESS_THREAD_ID_BASE:u64=256;
struct Key { id:u64, generation:u64 }
struct Dispatch {thread:Key,cpu:u8,core_generation:u64,sequence:u64,
                 started_ns:u64,window:u64,reserved_ns:u64}
// SOURCE
fn main() {
    const DYNAMIC:bool=cfg!(feature="v0303-dynamic-runtime-trial");
    let client=if DYNAMIC {12} else {259};
    let mut t=Tracker {epoch:1,owner_generation:7,limits:[12_000_000,78_000_000],
        open:None,closed:0,omitted:0,invalid:0,turns:[0,0],last_dispatch:0,
        last_finish:0,reads:[0;4]};
    let mut seq=0;
    let mut step=|t:&mut Tracker,id,reads,cost| {
        seq+=1;
        t.settle(Dispatch {thread:Key{id,generation:if id==12 {7} else {1}},
            cpu:3,core_generation:1,sequence:seq,started_ns:seq*100,window:0,
            reserved_ns:MAX_SLICE_NS},cost,seq*100+50,true,reads);
    };
    step(&mut t,client,[1,0,0,0],10);
    step(&mut t,12,[1,1,0,0],10);
    step(&mut t,12,[1,1,1,0],10);
    if !DYNAMIC {step(&mut t,client,[1,1,1,1],10);}
    step(&mut t,client,[2,1,1,1],10);
    step(&mut t,12,[2,2,1,1],10);
    step(&mut t,12,[2,2,2,1],10);
    step(&mut t,client,[2,2,2,2],10);
    assert_eq!(t.invalid,0);
    assert_eq!(t.reads,[2;4]);
    t.publish();
    let e=&V020_G1_FILE_OWNER_WINDOWS;
    for cell in e.header.iter().chain(e.rows.iter().flatten()).chain(e.open.iter()) {
        print!("{} ",cell.load(Ordering::Relaxed));
    }
    let other=if DYNAMIC {259} else {12};
    for (id,reads,cost) in [(other,[3,2,2,2],10),(client,[4,2,2,2],10),
        (client,[3,3,2,2],10),(client,[1,2,2,2],10),(12,[2;4],MAX_SLICE_NS+1),
        (client,[3,2,2,3],10)] {
        let old=t.invalid;
        step(&mut t,id,reads,cost);
        assert_eq!(t.invalid,old+1);
        assert_eq!(t.reads,[2;4]);
    }
}
'''.replace("// SOURCE", actual)
        with tempfile.TemporaryDirectory(prefix="file-budget-") as tmp:
            src = Path(tmp) / "settle.rs"
            src.write_text(program)
            for dynamic in (True, False):
                cfg = ["--cfg", 'feature="v0303-dynamic-runtime-trial"'] if dynamic else []
                binary = Path(tmp) / "settle"
                subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "-Adead_code",
                                *cfg, src, "-o", binary], check=True)
                data = subprocess.check_output([binary]).split()
                raw = struct.pack("<305Q", *map(int, data))
                decoded = file_worker_observation.decode_snapshot("file-owner-windows", raw)
                self.assertEqual(decoded["custody_path"], "execution_bridge" if dynamic else "peer")
                self.assertEqual(decoded["open_window"]["read_acks"], 2)
                bad = bytearray(raw)
                struct.pack_into("<Q", bad, 15 * 8, 42)
                with self.assertRaises(ValueError):
                    file_worker_observation.decode_snapshot("file-owner-windows", bad)

    def test_actual_writer_worker_paths_and_real_scheduler(self):
        result = execute()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for cpu, name, actor in ((1, "cpu1-worker-observation", 257), (3, "file-worker-observation", 0xf003)):
            payload = result.stdout.split(f"CPU{cpu}_WRITER_RECORD=", 1)[1].splitlines()[0]
            raw = struct.pack("<37Q", *json.loads(payload))
            row = file_worker_observation.observations({name: raw})[name]
            self.assertEqual((row["cpu"], row["dispatch_thread_id"]), (cpu, actor))
            self.assertEqual(row["raw_error_name"], "Budget")
            self.assertEqual(row["cpu_budget_crossing_phase"], "settlement_phase")
        print(result.stdout)

    def test_first_record_overwrite_negative_control(self):
        result = execute("overwrite_first", "cpu3_first_record_survives_fallback")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("first CPU3 record overwritten", result.stdout + result.stderr)

    def test_dispatch_actor_replacement_negative_control(self):
        result = execute("replace_dispatch_actor", "cpu3_settlement_preserves_owner_actor")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("dispatch actor replaced by base worker", result.stdout + result.stderr)

    def test_wrong_cpu_guard_negative_control(self):
        result = execute("wrong_cpu_guard", "cpu3_wrong_cpu_and_partial_are_not_claimed")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("wrong CPU claimed the CPU3 record", result.stdout + result.stderr)

    def test_missing_settlement_call_negative_control(self):
        result = execute("drop_settlement_record", "cpu3_settlement_preserves_owner_actor")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("missing CPU3 settlement record", result.stdout + result.stderr)

    def test_aliasing_cpu1_and_cpu3_storage_negative_control(self):
        result = execute("alias_cpu1_to_cpu3", "cpu1_first_settlement_survives_fallback_and_cpu3_claim")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("missing CPU1 settlement record", result.stdout + result.stderr)

    def test_owner_exit_false_worker_termination_negative_control(self):
        result = execute("misclassify_owner_exit", "cpu3_owner_exit_does_not_retire_worker")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("owner exit falsely retired whole worker", result.stdout + result.stderr)

    def test_swapped_timing_fields_negative_control(self):
        result = execute("swap_timing_fields", "cpu3_settlement_preserves_owner_actor")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("timing samples misplaced", result.stdout + result.stderr)

    def test_setup_sample_moved_past_turn_negative_control(self):
        result = execute("late_setup_sample", "cpu3_actual_phase_samples_and_return_paths")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("setup sample moved past turn", result.stdout + result.stderr)

    def test_before_settlement_sample_moved_before_turn_negative_control(self):
        result = execute("early_before_settlement_sample", "cpu3_actual_phase_samples_and_return_paths")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("before-settlement sample moved before turn", result.stdout + result.stderr)

    def test_actual_timer_event_mislabeled_negative_control(self):
        result = execute("timer_mislabeled_syscall", "cpu3_actual_phase_samples_and_return_paths")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("actual return path mislabeled", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
