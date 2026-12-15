"""Native arena wait/retirement caller linked to the real bounded D02 owner.

Production identity, reply-commit, replay-admission and acknowledgement bodies
execute unchanged. Physical root/VM/FD drain, Scheduler affinity, endpoint
payload and user-copy adapters are named host seams. No EL0, QEMU or physical
retirement measurement is inferred from this suite.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from tests.host import test_native_arena_lifecycle as lifecycle
from tests.host.test_chromium_native_vm import ROOT, block

DIRECTORY = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services"
ARENA = DIRECTORY / "native_runtime/arena.rs"
ENDPOINT = DIRECTORY / "native_owner.rs"
TEMPLATE = Path(__file__).with_name("native_arena_history_harness.rs.in")


def once(text, old, new):
    if text.count(old) != 1:
        raise AssertionError("arena history seam changed: " + old)
    return text.replace(old, new)


def source(mutation=None):
    arena, endpoint = ARENA.read_text(), ENDPOINT.read_text()
    common = Path(__file__).with_name("native_arena_lifecycle_harness.rs.in").read_text().split("#[cfg(test)] mod tests", 1)[0]
    common = once(common, block(common, "struct Identity {", True),
        "use cyxia_kernel_core::control_plane::{Identity,Error,d02_owner_v0199 as d02};\nuse core::ptr::addr_of_mut;")
    common = once(common, block(common, "impl Identity {"), "")
    common = once(common, "busy: bool, attempts: Vec<ObjectKey>, runnable: Vec<ObjectKey>,",
        "busy: bool, attempts: Vec<ObjectKey>, runnable: Vec<ObjectKey>, present: Vec<ObjectKey>,")
    common = once(common, "impl Scheduler {", "impl Scheduler {\n"
        "fn thread_affinity(&self,key:ObjectKey)->Result<u64,cyxia_prototype::domains::Error>{"
        "if self.present.contains(&key){Ok(8)}else{Err(cyxia_prototype::domains::Error::Stale)}}")
    common = once(common, "Some(SCHEDULER.with(|scheduler|run(&mut scheduler.borrow_mut())))",
        "SCHEDULER_AVAILABLE.get().then(||SCHEDULER.with(|scheduler|run(&mut scheduler.borrow_mut())))")
    common = once(common, "fn now_ns()->u64{100}", "fn now_ns()->u64{CLOCK.get()}")
    common = once(common, "birth: Option<()>", "birth: Option<Birth>")
    common = once(common, "constructor:Option<()>",
        "constructor:Option<Construction>,prepared_exec:Option<()>,exec_in_progress:Option<usize>")
    common = once(common, "validate: Result<(),RuntimeError>, writes: Vec<(Identity,u64,Vec<u8>)>,linux:linux_process::Process",
        "validate: Result<(),RuntimeError>, writes: Vec<(Identity,u64,Vec<u8>)>,linux:linux_process::Process,"
        "grant:Grant,native_owner:Endpoint,session:u64")
    common = once(common, block(common, "fn native_owner_quiescent("),
        block(endpoint, "pub(super) fn native_owner_quiescent("))
    common = once(common, block(common, "fn runtime_acknowledge_arena_history("),
        block(arena, "fn runtime_acknowledge_arena_history("))
    linux = (DIRECTORY / "linux_process.rs").read_text()
    common = common.replace("// ACTUAL_LINUX_PENDING", block(linux, "pub(super) fn pending("))
    common = common.replace("// ACTUAL_ITEMS", lifecycle.actual_items())
    methods = "\n".join((block(arena, "fn runtime_arena_replay_or_admit("),
                          block(endpoint, "pub(super) fn native_owner_reset_session(")))
    combined = common + "impl Group {\n" + methods + "\n}\n" + TEMPLATE.read_text() + "\n}\n}\n"
    if mutation == "copied-status-is-commit":
        combined = once(combined, "self.wait_recipient=Some(recipient);self.wait_committed=false;",
            "self.wait_recipient=Some(recipient);self.wait_committed=true;")
    elif mutation == "ignore-original-context":
        combined = once(combined, "||self.runtime.entering!=core::ptr::from_ref(context) as usize", "")
    elif mutation == "ignore-root-finalizer":
        combined = once(combined, "||process.finalizer.is_some()", "")
    elif mutation == "ignore-closed-request-frontier":
        combined = once(combined, "request==0||request<=self.spawn_frontier", "request==0")
    elif mutation is not None:
        raise AssertionError(mutation)
    return combined


def library():
    cargo = os.environ.get("CARGO") or shutil.which("cargo") or "cargo"
    command = [cargo, "build", "--locked", "--offline", "--lib", "-p", "cyxia-kernel-core",
        "--features", "v0303-group-arena-trial", "--config", 'profile.dev.panic="unwind"', "--message-format=json"]
    built = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=180)
    if built.returncode:
        raise AssertionError(built.stdout + built.stderr)
    for line in built.stdout.splitlines():
        row = json.loads(line)
        if row.get("reason") == "compiler-artifact" and row.get("target", {}).get("name") == "cyxia_kernel_core":
            paths = [Path(p) for p in row["filenames"] if p.endswith(".rlib")]
            if len(paths) == 1:
                return paths[0]
    raise AssertionError("current actual D02 artifact missing")


def execute(directory, libraries, mutation=None, case=None):
    directory.mkdir(parents=True, exist_ok=True)
    source_file, binary = directory / "arena-history.rs", directory / "arena-history"
    source_file.write_text(source(mutation))
    dependencies = libraries.parent if libraries.parent.name == "deps" else libraries.parent / "deps"
    command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
        "--cfg", 'feature="v0303-group-arena-trial"', str(source_file),
        "--extern", "cyxia_kernel_core=" + str(libraries), "-L", "dependency=" + str(dependencies), "-o", str(binary)]
    built = subprocess.run(command, text=True, capture_output=True, timeout=60)
    (directory / "compile.log").write_text(built.stdout + built.stderr)
    if built.returncode:
        raise AssertionError(built.stdout + built.stderr)
    command = [str(binary), "--test-threads=1", "--nocapture"]
    if case:
        command += ["--exact", "native::arena::tests::" + case]
    ran = subprocess.run(command, text=True, capture_output=True, timeout=30)
    (directory / "result.log").write_text(ran.stdout + ran.stderr)
    (directory / "source.json").write_text(json.dumps({
        "scope": "ACTUAL_NATIVE_ARENA_WAIT_COMMIT_HISTORY_REAL_D02_HOST_SEAMS", "native_execution": False,
        "arena_sha256": hashlib.sha256(ARENA.read_bytes()).hexdigest(),
        "endpoint_sha256": hashlib.sha256(ENDPOINT.read_bytes()).hexdigest(),
        "d02_rlib_sha256": hashlib.sha256(libraries.read_bytes()).hexdigest(),
        "source_sha256": hashlib.sha256(source_file.read_bytes()).hexdigest(),
        "mutation": mutation, "exit_code": ran.returncode,
    }, indent=2) + "\n")
    return ran


class NativeArenaHistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.libraries = library()
        cls.temp = tempfile.TemporaryDirectory(prefix="cyx-arena-history-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.output = Path(os.environ.get("CYXIA_ARENA_HISTORY_EVIDENCE", cls.temp.name))

    def test_actual_parent_supervisor_and_original_d02_custody(self):
        result = execute(self.output / "actual", self.libraries)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("10 passed", result.stdout)
        print(result.stdout)

    def test_commit_identity_resource_and_frontier_negative_controls(self):
        for mutation, case in (
            ("copied-status-is-commit", "status_copy_is_not_the_original_parent_reply_commit"),
            ("ignore-original-context", "only_the_original_borrowed_context_can_commit_the_wait"),
            ("ignore-root-finalizer", "unsettled_resources_and_pending_requests_preserve_complete_history"),
            ("ignore-closed-request-frontier", "exec_does_not_reset_exact_caller_frontier_and_constructor_replay_survives"),
        ):
            with self.subTest(mutation=mutation):
                result = execute(self.output / mutation, self.libraries, mutation, case)
                self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
                self.assertIn("1 failed", result.stdout)


if __name__ == "__main__":
    unittest.main()
