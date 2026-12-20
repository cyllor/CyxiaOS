"""Regression controls against the real source. No guest verdicts are synthesized."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import check_f02_gap_regressions as gaps
import linux_process_native_ci as ci
from tests.host import test_linux_process_native_ci as fixtures


class Changes(gaps.Audit):
    def __init__(self, path, old, new):
        super().__init__(ROOT)
        self.path, self.old, self.new = path, old, new
        assert old in super().raw(path), (path, old)

    def raw(self, rel):
        raw = super().raw(rel)
        return raw.replace(self.old, self.new) if rel == self.path else raw


class WiringTests(unittest.TestCase):
    def test_process_handlers_require_the_owner_and_authenticated_route(self):
        services = gaps.PRODUCTION_DIR + "/signed_business/task_services"
        identity = "crates/posix/src/process_identity.rs"
        runtime = services + "/native_runtime.rs"
        self.assertEqual(gaps.check_g4(gaps.Audit(ROOT))[-1]["status"], "clear")
        changes = [(identity, "220 => match classify_clone(first)?"),
                   (identity, "CloneClass::Fork => ProcessCall::Fork"),
                   (identity, "64 => ProcessCall::Write"),
                   (services + ".rs", "self.runtime_syscall("),
                   (services + ".rs", "self.linux.syscall("),
                   (runtime, "self.runtime_authenticate(captured_root)"),
                   (runtime, "self.runtime_sandbox().allows(nr)"),
                   (runtime, "self.runtime_pipe_io("),
                   (runtime, "self.runtime_linux_fork(context, false)"),
                   (runtime, "self.runtime_linux_fork(context, true)"),
                   (services + "/native_runtime/linux_fork.rs", ".prepare_linux_fork("),
                   (services + "/native_runtime/linux_fork.rs", "authorize_static_derivation("),
                   (services + "/native_runtime/linux_fork.rs", "view.jit_allows_exec()"),
                   (services + "/native_runtime/linux_fork.rs", "view.fixed_fork_ready()"),
                   (services + "/native_runtime/vfork.rs", "self.runtime_return_vfork_pid()"),
                   (services + ".rs", "self.runtime_release_vfork_exit()"),
                   (runtime, "self.runtime_commit_vfork_exec("),
                   ("crates/kernel-core/src/security/inheritance_matrix.rs", "profile.allows_linux_fork()"),
                   ("crates/kernel-core/src/security/inheritance_matrix.rs", "profile.allows_linux_vfork()"),
                   (runtime, "decode_process_call(nr, regs[0])")]
        changes += [(runtime, "ProcessCall::" + name) for name in
                    ("Clone", "Fork", "Vfork", "Execve", "Wait4", "Kill",
                     "RtSigaction", "Futex", "Read", "Write")]
        for path, text in changes:
            with self.subTest(deleted=text):
                audit = Changes(path, text, "/* " + text + " */")
                self.assertEqual(gaps.check_g4(audit)[-1]["status"], "open")

    def test_splitting_selftests_cannot_hide_deleted_admission_or_default_downgrade(self):
        base = gaps.PRODUCTION_DIR + "/"
        entry = "kernel/src/arch/aarch64/smp/realtime.rs"
        strict = base + "strict_realtime.rs"
        policy = base + "realtime_policy.rs"
        def routes(audit):
            return gaps._realtime_routes(audit, gaps.strip_rust_comments(audit.raw(entry)))
        self.assertEqual(routes(gaps.Audit(ROOT)), (True, True))
        for path, text in [(entry, "use super::realtime_policy as policy;"),
                           (strict, "production::admit("), (strict, "executor.enter("),
                           (strict, "schedule.settle_checked("),
                           ("kernel/src/arch/aarch64/smp.rs", "mod strict_realtime;")]:
            with self.subTest(deleted=text):
                self.assertEqual(routes(Changes(path, text, "")), (False, False))
        for path, text in [(policy, "strict_realtime::install(boot)"),
                           (policy, "root.linux"), (policy, "root.roster.config_digest()"),
                           (base + "signed_business.rs", "Request::Catalog(root)")]:
            with self.subTest(deleted=text):
                self.assertEqual(routes(Changes(path, text, "")), (True, False))


class DefaultBuildTests(unittest.TestCase):
    def test_board_geometry_cannot_enable_an_unrequested_experimental_backend(self):
        sample = fixtures.BuildIdentityTests()
        sample.setUp()
        self.addCleanup(sample.doCleanups)
        messages = sample.root / "cargo.jsonl"
        def check(features):
            sample.rows[1]["features"] = sorted(features)
            messages.write_text("".join(json.dumps(r) + "\n" for r in sample.rows))
            return ci.checked_build(messages, sample.target, signed=False, profile="default-board")
        self.assertEqual(set(check(ci.DEFAULT_BOARD_FEATURES)["features"]), ci.DEFAULT_BOARD_FEATURES)
        for features in (ci.DEFAULT_BOARD_FEATURES - {ci.FEATURE}, ci.REQUIRED_FEATURES,
                         ci.DEFAULT_BOARD_FEATURES | {"v0303-linux-vm-trial"},
                         ci.DEFAULT_BOARD_FEATURES | {"v0302-candidate"}):
            with self.assertRaisesRegex(ValueError, "feature profile"):
                check(features)
        sample.rows[0]["cfgs"].remove("cyxia_linux_process")
        with self.assertRaisesRegex(ValueError, "signature or control-plane"):
            check(ci.DEFAULT_BOARD_FEATURES)

    def test_exec_report_requires_matching_guest_kernel_and_exact_four_byte_clear(self):
        prepared, report, run = fixtures.RunIdentityTests().data()
        run.update(kind="NATIVE_QEMU_PROTECTED_LINUX_EXEC", native_reports={"clear_tid_bytes": 4})
        verified = dict(report, proof_class="REPORT_ONLY", clear_tid_bytes=4)
        def check(record, receipt):
            ci.check_run(record, receipt, kernel_sha="kernel", qemu_sha="qemu",
                         judge_sha="judge", prepared=prepared, workload="exec")
        check(run, verified)
        for change in ({"guest_execution": False}, {"kind": "NATIVE_QEMU_PROTECTED_LINUX_THREAD"},
                       {"kernel": {"sha256": "old"}}, {"native_reports": {"clear_tid_bytes": 8}}):
            with self.assertRaises(ValueError):
                check({**run, **change}, verified)
        stripped = deepcopy(verified)
        del stripped["proof_class"]
        with self.assertRaises(ValueError):
            check(run, stripped)
