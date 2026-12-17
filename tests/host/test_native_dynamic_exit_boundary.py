"""Execute actual dynamic exit and paid-turn return/continuation bodies.

VM, FILE, authentication and the grant producer are explicit host seams. The
test executes actual thread cleanup, dynamic retirement gates and outer turn
branches; it does not claim native PMU timing or replace those owners' tests.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block
from native_runtime_file_support import library, link_args

BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business"


def source(mutant=None):
    dynamic = (BUSINESS / "task_services/dynamic_runtime.rs").read_text()
    runtime = (BUSINESS / "task_services/native_runtime.rs").read_text()
    services = (BUSINESS / "task_services.rs").read_text()
    business = BUSINESS.with_suffix(".rs").read_text()
    observer = (BUSINESS / "file_worker_observation.rs").read_text()
    context = (ROOT / "crates/arch-aarch64/src/user.rs").read_text()
    dynamic_methods = [
        "pub(super) fn dynamic_retirement_pending_step(",
        "pub(super) fn dynamic_finalizer_step(",
        "pub(super) fn dynamic_exit_step(",
        "pub(super) fn dynamic_finish_retirement(",
        "pub(super) fn dynamic_pending(",
        "pub(super) fn dynamic_wake_ready(",
        "pub(super) fn dynamic_resume(",
        "fn dynamic_report_balances(",
    ]
    if "pub(super) fn dynamic_thread_exit_complete(" in dynamic:
        dynamic_methods.append("pub(super) fn dynamic_thread_exit_complete(")
    if "pub(super) fn dynamic_retirement_snapshot(" in dynamic:
        dynamic_methods.append("pub(super) fn dynamic_retirement_snapshot(")
    methods = "\n".join(block(dynamic, item) for item in dynamic_methods)
    methods += "\n" + block(services, "pub(super) fn finish_linux_retirement(")
    # Up to and including the first irreversible cleanup seam. Running this
    # prefix from the actual serial caller catches a check added too late.
    retire = block(services, "pub(super) fn retire(&mut self)")
    first_effect = "self.runtime_drain_creation();"
    methods += "\n" + retire[:retire.index(first_effect) + len(first_effect)] + "\n}"

    methods += "\n" + "\n".join(block(runtime, item) for item in (
        "fn runtime_finish_exit(", "fn runtime_thread_exit(",
        "fn runtime_exit_store(", "fn runtime_owner_died(",
        "pub(super) fn runtime_resume_wait(", "fn runtime_complete_wait(",
    ))
    child_prefix = block(runtime, "fn runtime_drive_child_context(")
    child_prefix = child_prefix[:child_prefix.index("        if shared &&")] + "(RunState::Runnable,0,false)}"
    methods += "\n" + child_prefix
    methods += "\n" + block(services, "pub(super) fn resume_linux(")
    if mutant == "inline":
        old = "self.dynamic.exit_started = Some(code);\n            return Ok(false);"
        if methods.count(old) != 1:
            raise AssertionError("initial-exit yield control not found exactly once")
        methods = methods.replace(old, "self.dynamic.exit_started = Some(code);", 1)
    elif mutant == "repeat_thread":
        old = "if !thread_exit_done && !self.runtime_thread_exit(index)"
        if methods.count(old) != 1:
            raise AssertionError("completed thread-exit guard not found exactly once")
        methods = methods.replace(old, "if !self.runtime_thread_exit(index)", 1)
    elif mutant == "early_exit":
        old = "Ok(false) | Err(Errno::Again) => {\n                    self.runtime.contexts[index].exit_pending = true;\n                    return RunState::Blocked;"
        if methods.count(old) != 1:
            raise AssertionError("retained dynamic exit branch not found exactly once")
        methods = methods.replace(old, old.replace("RunState::Blocked", "RunState::Exited"), 1)
    elif mutant == "skip_serial_retirement_gate":
        old = "        self.dynamic_retirement_snapshot();\n"
        if methods.count(old) != 1:
            raise AssertionError("serial retirement gate not found exactly once")
        methods = methods.replace(old, "", 1)
    elif mutant == "replace_code":
        old = "self.dynamic.stage != 8 || original != code"
        if methods.count(old) != 1:
            raise AssertionError("retained exit-code guard not found exactly once")
        methods = methods.replace(old, "self.dynamic.stage != 8", 1)
    state_impl = block(dynamic, "impl State {")
    state = block(dynamic, "pub(super) struct State {")
    state += "\nimpl State {\n" + block(state_impl, "const fn empty(")
    state += "\n" + block(state_impl, "fn report_balances(") + "\n}"
    template = Path(__file__).with_name("native_dynamic_exit_boundary_harness.rs.in").read_text()
    replacements = {
        "// ACTUAL_TURN_PATH": block(observer, "pub(super) enum TurnPath {", True),
        "// ACTUAL_CONTEXT": block(context, "pub struct Context {", True) + "\n" + block(context, "impl Context {"),
        "// ACTUAL_DYNAMIC_RECORDS": block(dynamic, "enum Work {", True) + "\n" + block(dynamic, "struct Pending {"),
        "// ACTUAL_DYNAMIC_STATE": state,
        "// ACTUAL_LINUX_FINISH": block((BUSINESS / "task_services/linux_process.rs").read_text(),
                                       "pub(super) fn finish_retirement("),
        "// ACTUAL_METHODS": methods.replace("pub(super)", "pub"),
        "// ACTUAL_SYSCALL_ARM": block(business, "signed_exec_trap::Return::Syscall => {"),
        "// ACTUAL_RESUME_BRANCH": block(business, "if let Some(group) = group.as_mut()\n                && let Some(state) = group.resume_linux(context, now.saturating_add(wall))"),
    }
    for marker, actual in replacements.items():
        template = template.replace(marker, actual)
    template += '\n#[path="' + str(BUSINESS / "task_services/native_runtime/signal_restart.rs") + '"] mod signal_restart;\nuse signal_restart::InterruptedSyscall;\n'
    return template.replace("pub(super)", "pub")


def execute(mutant=None, selected=()):
    with tempfile.TemporaryDirectory(prefix="cyx-dynamic-exit-") as temporary:
        directory = Path(temporary)
        code, binary = directory / "exit.rs", directory / "exit"
        code.write_text(source(mutant))
        command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(code),
                   "--cfg", "cyxia_business_task_services", "-o", str(binary), *link_args(library())]
        for feature in ("v0303-native-owner-trial", "v0303-linux-process-trial",
                        "v0303-browser-capacity-trial", "v0303-dynamic-runtime-trial", "v0303-dynamic-channel-trial"):
            command += ["--cfg", f'feature="{feature}"']
        built = subprocess.run(command, text=True, capture_output=True, timeout=60)
        if built.returncode:
            raise AssertionError(built.stdout + built.stderr)
        # macOS Gatekeeper provenance wedges dyld for freshly linked binaries on
        # the external volumes; re-sign adhoc so the harness can start. This is a
        # host-environment adaptation, not a change to production semantics.
        if sys.platform == "darwin":
            subprocess.run(["/usr/bin/xattr", "-c", str(binary)], capture_output=True)
            subprocess.run(["/usr/bin/codesign", "-f", "-s", "-", str(binary)], capture_output=True)
        result = subprocess.run([str(binary), "--test-threads=1", "--nocapture", *selected],
                                text=True, capture_output=True, timeout=30)
        if evidence := os.environ.get("CYX_DYNAMIC_EXIT_EVIDENCE"):
            target = Path(evidence)
            target.mkdir(parents=True, exist_ok=True)
            label = mutant or "actual"
            (target / (label + ".rs")).write_text(code.read_text())
            (target / (label + ".stdout")).write_text(result.stdout)
            (target / (label + ".stderr")).write_text(result.stderr)
            (target / (label + ".json")).write_text(json.dumps({
                "source_sha256": hashlib.sha256(code.read_bytes()).hexdigest(),
                "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                "binary_bytes": binary.stat().st_size,
                "command": command, "selected": list(selected),
                "compile_exit": built.returncode, "test_exit": result.returncode,
                "binary_removed_after_receipt": True,
            }, indent=2) + "\n")
        return result


class NativeDynamicExitBoundaryTests(unittest.TestCase):
    def test_actual_exit_boundary_and_retirement_gates(self):
        result = execute()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        print(result.stdout)

    def test_inline_old_behavior_fails_before_first_vm_call(self):
        result = execute("inline", ("--exact", "first_exit_turn_retains_context_without_vm_or_file_work"))
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("first exit turn must not invoke VM retirement", result.stderr)
        print("inline old behavior RED: first exit turn invoked VM retirement")

    def test_repeating_completed_thread_cleanup_is_rejected(self):
        result = execute("repeat_thread", ("--exact", "fresh_paid_turns_resume_same_exit_without_el0_or_repeated_thread_cleanup"))
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("completed thread cleanup must not run again", result.stderr)
        print("repeated thread cleanup RED: continuation re-entered completed thread phase")

    def test_pending_cannot_become_terminal_exit(self):
        result = execute("early_exit", ("--exact", "first_exit_turn_retains_context_without_vm_or_file_work"))
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("initial exit must remain blocked", result.stderr)
        print("early terminal exit RED: retained cleanup was falsely reported terminal")

    def test_retained_exit_code_guard_is_required(self):
        result = execute("replace_code", ("--exact", "retained_exit_code_cannot_be_replaced_before_vm_retirement"))
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("retained exit code must reject replacement", result.stderr)
        print("exit-code guard removal RED: a replacement code reached VM retirement")

    def test_serial_stage8_guard_bypass_is_rejected(self):
        result = execute("skip_serial_retirement_gate",
                         ("--exact", "serial_stage8_refusal_preserves_original_zero_exit_and_all_custody"))
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("retirement gate was bypassed", result.stderr)
        print("serial stage-8 custody guard removal RED: retirement gate was bypassed")


if __name__ == "__main__":
    unittest.main()
