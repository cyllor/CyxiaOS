"""Host regressions for the F02 G1-G8 static gap checker.

The checker is read-only and standard-library only.  These tests:

* run it against the real worktree (cwd independence, strict/report exit-code
  semantics, report shape and evidence paths);
* build small synthetic source/design trees that reproduce all 27 legacy
  detections, so detection does not depend on the current worktree's state;
* for each gap independently "fix" only that gap and assert its checks clear
  while the other seven gaps stay OPEN;
* assert that all synthetic fixes together make ``--strict`` exit 0, and that
  removing a design anchor, deleting an input, or reusing a failed CI run id
  keeps the gap OPEN and strict non-zero.

No cargo/QEMU/network is used; fixtures live in TemporaryDirectory.
"""

from __future__ import annotations

import contextlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "check_f02_gap_regressions.py"


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_f02_gap_regressions_l10", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKER = _load_checker()
ALL_GAPS = list(CHECKER.GAP_IDS)
OPEN_ALL = set(ALL_GAPS)

EXPECTED_CHECK_IDS = {
    "g1.signed_business_cores_fixed",
    "g1.fixed_control_business_masks",
    "g1.cpu0_business_rejected",
    "g1.cpu0_guard_in_permits_business",
    "g1.fixed_role_cpus",
    "g2.scheduler_per_core_budget_formula",
    "g2.scheduler_window_100ms_literal",
    "g2.prototype_capacity_constants",
    "g2.d02_literal_capacity_constants",
    "g2.scheduler_profile_not_consumed",
    "g2.d02_profile_not_consumed",
    "g3.completion_api_no_kernel_production_caller",
    "g3.completion_realtime_exclusive",
    "g4.default_features_exclude_linux_process_trial",
    "g4.syscall_binding_default_enosys",
    "g4.posix_linux_elf_opt_in",
    "g4.linux_vm_process_semantics_incomplete",
    "g5.recorded_ci_failures_unsuperseded",
    "g5.native_ci_closure_receipt_missing",
    "g6.strict_selftest_cfg_gate",
    "g6.soft_path_is_default",
    "g6.rt_strict_production_caller_absent",
    "g7.no_production_relocation_calls",
    "g7.max_cpus_fixed_four",
    "g8.signed_control_single_domain",
    "g8.d02_apply_not_dispatched",
    "g8.d01_single_group_target",
}

BASELINE_HEAD = "a58d48a1d9a3de0e92074f1e567804df4a60a16d"
FAILED_RUNS = {
    "dynamic": 50297769878,
    "linux_process": 50297769869,
    "native_owner": 50297769930,
}
GREEN_RUNS = {
    "dynamic": 60000000001,
    "linux_process": 60000000002,
    "native_owner": 60000000003,
}


def run_tool(*args, cwd=None):
    command = [sys.executable, "-B", str(TOOL)]
    command.extend(str(arg) for arg in args)
    return subprocess.run(
        command,
        cwd=str(cwd) if cwd is not None else str(ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


# ---------------------------------------------------------------------------
# Synthetic G1-G8 fixture
# ---------------------------------------------------------------------------


def _design_doc(skip_anchors=()):
    skip_anchors = set(skip_anchors)
    lines = ["# Synthetic F02 design fixture", ""]
    for gap_id, _severity, _title, phrase in CHECKER.GAP_SPECS:
        if gap_id in skip_anchors:
            continue
        lines.append("- %s requirement anchor: %s" % (gap_id, phrase))
    lines.append("")
    return "\n".join(lines)


def _kernel_cargo(open_gaps):
    default = ["v0199-local-native", "v020-production", "v0303-realtime"]
    if "G4" not in open_gaps:
        default.append("v0303-linux-process-trial")
    return "\n".join(
        [
            "[package]",
            'name = "cyxia-kernel"',
            'version = "0.30.3"',
            'edition = "2024"',
            "",
            "[features]",
            "default = [%s]" % ", ".join('"%s"' % item for item in default),
            'v0199-local-native = ["legacy-desktop"]',
            "legacy-desktop = []",
            'v020-production = ["smp-selftest"]',
            'smp-selftest = ["selftest"]',
            "selftest = []",
            'v0303-realtime = ["cyxia-kernel-core/v0303-realtime"]',
            'v0303-realtime-selftest = ["smp-selftest"]',
            'v0303-realtime-strict-selftest = ["v0303-realtime-selftest"]',
            "v0303-linux-vm-trial = []",
            'v0303-linux-process-trial = ["v0303-linux-vm-trial", "v020-production"]',
            "",
        ]
    )


def _posix_cargo(open_gaps):
    lines = [
        "[package]",
        'name = "cyxia-posix"',
        'version = "0.30.3"',
        'edition = "2024"',
        "",
        "[features]",
    ]
    if "G4" not in open_gaps:
        lines.append('default = ["linux-elf"]')
    lines.extend(["large-memory = []", "linux-elf = []", ""])
    return "\n".join(lines)


def _cpu0_v0199(open_gaps):
    if "G1" in open_gaps:
        return "\n".join(
            [
                "pub const ONLINE: u64 = 0b1111;",
                "pub const CONTROL_CPU: usize = 0;",
                "pub const CONTROL_MASK: u64 = 0b0001;",
                "pub const BUSINESS_MASK: u64 = 0b1110;",
                "pub const ALL_BUSINESS_COUNT: u32 = 3;",
                "",
                "pub const fn permits_business(cpu: u16, business: u64, healthy: u64) -> bool {",
                "    if cpu == 0 || cpu > 3 || business & !BUSINESS_MASK != 0 {",
                "        return false;",
                "    }",
                "    (1u64 << cpu) & business & healthy != 0",
                "}",
                "",
            ]
        )
    return "\n".join(
        [
            "pub const fn permits_business(cpu: u16, eligible: u64, healthy: u64) -> bool {",
            "    (1u64 << cpu) & eligible & healthy != 0",
            "}",
            "",
        ]
    )


def _process_rs(open_gaps):
    if "G1" in open_gaps:
        return "\n".join(
            [
                "pub fn authorize_business_core(",
                "    cpu: u16,",
                "    generation: u64,",
                "    business: u64,",
                ") -> Result<(), Error> {",
                "    if cpu == 0 {",
                "        return Err(Error::Unauthorized);",
                "    }",
                "    authorize_business_core_v0199(cpu, generation, business)",
                "}",
                "",
            ]
        )
    return "\n".join(
        [
            "pub fn authorize_business_core(",
            "    cpu: u16,",
            "    generation: u64,",
            "    business: u64,",
            ") -> Result<(), Error> {",
            "    authorize_business_core_v0199(cpu, generation, business)",
            "}",
            "",
        ]
    )


def _signed_business_rs(open_gaps):
    lines = [
        "// The production path does not call dispatch_with_completion_reserve(...),",
        "// CompletionSupply, Mode::Production, strict::production::verify, signed_d02::apply",
        "// or .relocate(/.bind_affinity( yet. Comments must never count as wiring.",
    ]
    if "G1" in open_gaps:
        lines.extend(
            [
                "",
                "pub(super) const BUSINESS_CORES: usize = 3;",
                "",
                "pub(super) fn register(slot: usize) -> bool {",
                "    slot != 0 && slot <= BUSINESS_CORES && (1..=BUSINESS_CORES).contains(&slot)",
                "}",
            ]
        )
    else:
        lines.extend(
            [
                "",
                "pub(super) fn register(slot: usize, eligible: u64) -> bool {",
                "    eligible & (1u64 << slot) != 0",
                "}",
            ]
        )
    lines.append("")
    return "\n".join(lines)


def _network_worker_rs(open_gaps):
    if "G1" in open_gaps:
        return "pub(crate) const CPU: usize = 1;\n"
    return "pub(crate) fn worker_cpu(eligible: u64) -> usize { eligible.trailing_zeros() as usize }\n"


def _task_services_rs(open_gaps):
    if "G1" in open_gaps:
        return "pub(in super::super) const GROUP_CPU: usize = 2;\n"
    return (
        "pub(in super::super) fn group_cpu(eligible: u64) -> usize "
        "{ eligible.trailing_zeros() as usize }\n"
    )


def _execution_bridge_rs(open_gaps):
    if "G1" in open_gaps:
        return "const RUNTIME_CPU: usize = super::super::super::GROUP_CPU;\n"
    return (
        "fn runtime_cpu(eligible: u64) -> usize "
        "{ super::super::super::group_cpu(eligible) }\n"
    )


def _scheduler_rs(open_gaps):
    lines = []
    if "G2" in open_gaps:
        lines.extend(
            [
                "use crate::domains::WINDOW_NS;",
                "",
                "pub const IRQ_MAINTENANCE_RESERVE_NS: u64 = WINDOW_NS / 10;",
                "pub const CPU_BUDGET_NS: u64 = WINDOW_NS - IRQ_MAINTENANCE_RESERVE_NS;",
                "const _: () = assert!(CPU_BUDGET_NS + IRQ_MAINTENANCE_RESERVE_NS == WINDOW_NS);",
                "pub const CONTROL_BUDGET_NS: u64 = WINDOW_NS * 7 / 10;",
            ]
        )
    else:
        lines.append("use super::profile::SchedulingProfile;")
    lines.extend(["", "pub struct Scheduler;", "", "impl Scheduler {"])
    if "G3" in open_gaps:
        lines.append("    fn cpu_has_admitted_realtime(&self, cpu: usize) -> bool { cpu == 0 }")
    if "G2" in open_gaps:
        lines.append(
            "    pub fn dispatch_with_completion_reserve(&mut self, cpu: usize, "
            "completion_ns: u64) -> Result<(), Error> {"
        )
    else:
        lines.append(
            "    pub fn dispatch_with_completion_reserve(&mut self, cpu: usize, "
            "completion_ns: u64, profile: &SchedulingProfile) -> Result<(), Error> {"
        )
        lines.append("        let _budget_ns = profile.cpu_budget_ns;")
    if "G3" in open_gaps:
        lines.extend(
            [
                "        if completion_ns != 0 && self.cpu_has_admitted_realtime(cpu) {",
                "            return Err(Error::Unsupported);",
                "        }",
            ]
        )
    else:
        lines.append("        let _ = (cpu, completion_ns);")
    lines.extend(
        [
            "        Ok(())",
            "    }",
            "",
            "    pub fn confirm_dispatch_stopped(&mut self) -> Result<(), Error> { Ok(()) }",
            "    pub fn begin_completion(&mut self) -> Result<(), Error> { Ok(()) }",
            "    pub fn complete_completion(&mut self) -> Result<(), Error> { Ok(()) }",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def _governance_rs(open_gaps):
    if "G2" in open_gaps:
        return "pub const WINDOW_NS: u64 = 100_000_000;\n"
    return (
        "pub struct WindowProfile { pub window_ns: u64 }\n"
        "pub fn window_ns(profile: &WindowProfile) -> u64 { profile.window_ns }\n"
    )


def _tasks_rs(open_gaps):
    if "G2" in open_gaps:
        return "pub const MAX_GROUPS: usize = 16;\npub const MAX_THREADS: usize = 64;\n"
    return (
        "pub struct TaskCapacityProfile { pub max_groups: usize, pub max_threads: usize }\n"
    )


def _d02_owner_rs(open_gaps):
    if "G2" in open_gaps:
        return "\n".join(
            [
                "pub const MAX_THREADS: usize = 64;",
                "pub const MAX_PENDING: usize = 64;",
                "const WINDOW: u64 = 100_000_000;",
                "const GROUPS: usize = 16;",
                "const MAX_GROUP_THREADS: usize = 8;",
                "pub const MAX_RETAINED_RECEIPTS: usize = 128;",
                "",
                "pub struct Owner;",
                "",
            ]
        )
    return "\n".join(
        [
            "use super::d02_profile::D02Limits;",
            "",
            "pub struct Owner { limits: D02Limits }",
            "",
            "impl Owner {",
            "    pub const fn with_limits(limits: D02Limits) -> Self { Self { limits } }",
            "}",
            "",
        ]
    )


def _signed_control_native_rs(open_gaps):
    if "G8" in open_gaps:
        return "\n".join(
            [
                "pub(super) const DOMAIN: u16 = 1;",
                "",
                "pub fn observe() -> Result<(), Error> {",
                "    let _values = ActionV2::values(DOMAIN)?;",
                "    Ok(())",
                "}",
                "",
            ]
        )
    return "\n".join(
        [
            "pub(super) const DOMAINS: [u16; 2] = [1, 2];",
            "",
            "pub fn observe() -> Result<(), Error> {",
            "    let _values = ActionV2::values(DOMAINS[0])?;",
            "    Ok(())",
            "}",
            "",
        ]
    )


def _signed_control_apply_rs(open_gaps):
    if "G8" in open_gaps:
        return "\n".join(
            [
                "pub fn apply(work: &ApplyWork) -> Result<(), Error> {",
                "    // TODO: signed_d02::apply and D02 accept/verify_report are not dispatched yet.",
                "    self.desired.accept(work, ORIGIN, now, |a| {",
                "        signed_d01::apply(*work, a.prior_target_version, a.until_ns)",
                "    })",
                "}",
                "",
            ]
        )
    return "\n".join(
        [
            "pub fn apply(work: &ApplyWork) -> Result<(), Error> {",
            "    match work.domain {",
            "        1 => self.desired.accept(work, ORIGIN, now, |a| {",
            "            signed_d01::apply(*work, a.prior_target_version, a.until_ns)",
            "        }),",
            "        2 => signed_d02::apply(work, now),",
            "        _ => Err(Error::Denied),",
            "    }",
            "}",
            "",
        ]
    )


def _signed_d01_rs(open_gaps):
    if "G8" in open_gaps:
        return "\n".join(
            [
                "pub(super) const fn target(epoch: u64) -> Target {",
                "    Target {",
                "        domain: 1,",
                "        object: Identity { id: BUSINESS_THREAD_ID_BASE, generation: epoch },",
                "        owner: Identity { id: 1, generation: epoch },",
                "    }",
                "}",
                "",
            ]
        )
    return "\n".join(
        [
            "pub(super) const fn target(epoch: u64, group: u64) -> Target {",
            "    Target {",
            "        domain: group,",
            "        object: Identity { id: group, generation: epoch },",
            "        owner: Identity { id: 1, generation: epoch },",
            "    }",
            "}",
            "",
        ]
    )


def _syscall_binding_rs(open_gaps):
    head = [
        "pub fn dispatch(self, current: Self) -> Result<Dispatch, Error> {",
        "    match self.personality {",
        "        Personality::NativeV3 => Ok(Dispatch::Native(())),",
    ]
    if "G4" in open_gaps:
        head.extend(
            [
                '        #[cfg(not(feature = "v0303-linux-process-trial"))]',
                "        Personality::LinuxAarch64 => Ok(Dispatch::Return(-38)), // ENOSYS",
            ]
        )
    else:
        head.append("        Personality::LinuxAarch64 => Ok(Self::dispatch_linux(())),")
    head.extend(["    }", "}", ""])
    return "\n".join(head)


def _linux_vm_rs(open_gaps):
    if "G4" in open_gaps:
        variants = [
            "    Mmap { hint: u64 },",
            "    Munmap { address: u64, length: u64 },",
            "    Mprotect { address: u64 },",
            "    ReclaimPrivate { address: u64 },",
        ]
    else:
        variants = [
            "    Mmap { hint: u64 },",
            "    Munmap { address: u64, length: u64 },",
            "    Mprotect { address: u64 },",
            "    Clone { flags: u64 },",
            "    Fork { flags: u64 },",
            "    Vfork { flags: u64 },",
            "    Execve { path: u64 },",
            "    Wait4 { pid: u64 },",
            "    Kill { pid: u64 },",
            "    RtSigaction { signum: u64 },",
            "    Futex { uaddr: u64 },",
            "    Read { fd: u32 },",
            "    Write { fd: u32 },",
        ]
    return "\n".join(["pub enum Call {", *variants, "}", ""])


def _memory_rs(open_gaps):
    if "G7" in open_gaps:
        return "pub const MAX_CPUS: u8 = 4;\n"
    return "pub const MAX_CPUS: u8 = capacity::MAX_CPUS;\n"


def _realtime_rs(open_gaps):
    if "G6" in open_gaps:
        return "\n".join(
            [
                '#[cfg(feature = "v0303-realtime-strict-selftest")]',
                '#[path = "realtime/strict.rs"]',
                "mod strict;",
                "",
                "pub(super) fn run(irq: u32) -> ! {",
                '    #[cfg(feature = "v0303-realtime-strict-selftest")]',
                "    strict::run();",
                '    #[cfg(not(feature = "v0303-realtime-strict-selftest"))]',
                "    run_soft()",
                "}",
                "",
                '#[cfg(not(feature = "v0303-realtime-strict-selftest"))]',
                "fn run_soft() -> ! { loop {} }",
                "",
            ]
        )
    return "\n".join(
        [
            '#[path = "realtime/strict.rs"]',
            "mod strict;",
            "",
            "pub(super) fn run(irq: u32) -> ! {",
            "    strict::run();",
            "}",
            "",
            "#[allow(dead_code)]",
            "fn run_soft() -> ! { loop {} }",
            "",
        ]
    )


def _ci_ledger():
    data = {
        "schema": "cyxiaos.parallel-work.fixture.v1",
        "r419_new_l1_dispatch_readback": {
            "public_ci": {
                "development": {"run": 50297769889, "conclusion": "success"},
                "dynamic": {
                    "run": FAILED_RUNS["dynamic"],
                    "conclusion": "failure",
                    "classification": "SDK capture deadline",
                },
                "linux_process": {
                    "run": FAILED_RUNS["linux_process"],
                    "conclusion": "failure",
                    "classification": "Guest SECURE_DEGRADED",
                },
                "native_owner": {
                    "run": FAILED_RUNS["native_owner"],
                    "conclusion": "failure",
                    "classification": "SECURE_DEGRADED / capture deadline",
                },
            }
        },
    }
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def _g5_receipt(run_ids=None):
    run_ids = dict(GREEN_RUNS if run_ids is None else run_ids)
    runs = []
    for workflow in CHECKER.REQUIRED_NATIVE_CI:
        run_id = run_ids[workflow]
        runs.append(
            {
                "workflow": workflow,
                "run_id": run_id,
                "conclusion": "success",
                "url": "https://github.com/cyllor/CyxiaOS/actions/runs/%s" % run_id,
            }
        )
    return json.dumps(
        {"schema": CHECKER.G5_SCHEMA, "head": BASELINE_HEAD, "runs": runs},
        ensure_ascii=False,
        indent=2,
    ) + "\n"


def build_tree(open_gaps=None, skip_anchors=(), g5_run_ids=None):
    """Return {relative path: text} for a synthetic repository fixture."""
    if open_gaps is None:
        open_gaps = set(ALL_GAPS)
    open_gaps = set(open_gaps)
    files = {
        CHECKER.DESIGN_PATH: _design_doc(skip_anchors),
        "kernel/Cargo.toml": _kernel_cargo(open_gaps),
        "crates/posix/Cargo.toml": _posix_cargo(open_gaps),
        "crates/kernel-core/src/control_plane/cpu0_v0199.rs": _cpu0_v0199(open_gaps),
        "crates/kernel-core/src/security/process.rs": _process_rs(open_gaps),
        "crates/kernel-core/src/security/syscall_binding.rs": _syscall_binding_rs(open_gaps),
        "crates/kernel-core/src/security/linux_vm.rs": _linux_vm_rs(open_gaps),
        "crates/kernel-core/src/security/memory.rs": _memory_rs(open_gaps),
        "crates/kernel-core/src/control_plane/d02_owner_v0199.rs": _d02_owner_rs(open_gaps),
        "crates/prototype/src/domains/tasks/scheduler.rs": _scheduler_rs(open_gaps),
        "crates/prototype/src/domains/tasks.rs": _tasks_rs(open_gaps),
        "crates/prototype/src/learning/governance.rs": _governance_rs(open_gaps),
        "kernel/src/arch/aarch64/production/signed_business.rs": _signed_business_rs(open_gaps),
        "kernel/src/arch/aarch64/production/network_worker.rs": _network_worker_rs(open_gaps),
        "kernel/src/arch/aarch64/production/signed_business/task_services.rs": _task_services_rs(
            open_gaps
        ),
        "kernel/src/arch/aarch64/production/signed_business/file_owner/execution_bridge.rs": _execution_bridge_rs(
            open_gaps
        ),
        "kernel/src/arch/aarch64/production/signed_control/native.rs": _signed_control_native_rs(
            open_gaps
        ),
        "kernel/src/arch/aarch64/production/signed_control/native/apply.rs": _signed_control_apply_rs(
            open_gaps
        ),
        "kernel/src/arch/aarch64/production/signed_d01.rs": _signed_d01_rs(open_gaps),
        "kernel/src/arch/aarch64/smp/realtime.rs": _realtime_rs(open_gaps),
        CHECKER.CI_LEDGER: _ci_ledger(),
    }
    if "G3" not in open_gaps:
        files["kernel/src/arch/aarch64/production/completion_supply.rs"] = "\n".join(
            [
                "use cyxia_prototype::domains::tasks::{CompletionSupply, Scheduler};",
                "",
                "pub fn drive_completion(scheduler: &mut Scheduler) -> Result<(), Error> {",
                "    let supply = CompletionSupply::reserve(scheduler, 0, layout, now, max_ns, headroom_ns, completion_ns)?;",
                "    supply.confirm_stop(scheduler, |dispatch| verify_stop(dispatch))?;",
                "    supply.begin_completion(scheduler, now)?;",
                "    Ok(())",
                "}",
                "",
            ]
        )
    if "G2" not in open_gaps:
        files["crates/prototype/src/domains/tasks/scheduler/profile.rs"] = (
            "pub struct SchedulingProfile { pub window_ns: u64, pub cpu_budget_ns: u64 }\n"
        )
        files["crates/kernel-core/src/control_plane/d02_profile.rs"] = (
            "pub struct D02Limits {\n"
            "    pub max_threads: usize,\n"
            "    pub max_pending: usize,\n"
            "    pub window_ns: u64,\n"
            "    pub groups: usize,\n"
            "    pub max_group_threads: usize,\n"
            "    pub max_retained_receipts: usize,\n"
            "}\n"
        )
    if "G6" not in open_gaps:
        files["kernel/src/arch/aarch64/production/rt_strict.rs"] = "\n".join(
            [
                "use cyxia_kernel_core::v0302::scheduling::realtime::strict::production;",
                "",
                "pub fn admit_strict(work: &StrictWork, live: &LiveFacts) -> Result<(), Error> {",
                "    let _approval = production::verify(work, live)?;",
                "    let _mode = Mode::Production;",
                "    Ok(())",
                "}",
                "",
            ]
        )
    if "G7" not in open_gaps:
        files["kernel/src/arch/aarch64/production/migration.rs"] = "\n".join(
            [
                "pub fn migrate(task: &mut Task, scheduler: &mut Scheduler, cpu: usize) -> Result<(), Error> {",
                "    task.relocate(cpu)?;",
                "    task.bind_affinity(cpu)?;",
                "    scheduler.recover_cpu(cpu)?;",
                "    Ok(())",
                "}",
                "",
            ]
        )
    if "G5" not in open_gaps:
        files[CHECKER.G5_RECEIPT] = _g5_receipt(g5_run_ids)
    return files


def write_tree(root: Path, files):
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


class Fixture:
    def __init__(self, open_gaps=None, skip_anchors=(), g5_run_ids=None):
        self._tmp = tempfile.TemporaryDirectory(prefix="f02-gap-fixture-")
        self.root = Path(self._tmp.name)
        write_tree(self.root, build_tree(open_gaps, skip_anchors, g5_run_ids))

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self._tmp.cleanup()
        return False


def audit(root, *extra):
    proc = run_tool("--root", root, "--json", *extra, cwd=tempfile.gettempdir())
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        raise AssertionError(
            "checker did not emit JSON: rc=%r stdout=%r stderr=%r"
            % (proc.returncode, proc.stdout[-500:], proc.stderr[-1000:])
        )
    return proc.returncode, json.loads(proc.stdout)


def checks_by_id(result):
    return {
        item["id"]: item for gap in result["gaps"] for item in gap["checks"]
    }


# ---------------------------------------------------------------------------
# Real worktree tests (state-independent: may be all OPEN today, all CLEAR
# after fixes merge; they assert shape and exit-code consistency)
# ---------------------------------------------------------------------------


class CurrentWorktreeTests(unittest.TestCase):
    def test_report_is_well_formed_and_cwd_independent(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_tool("--json", cwd=tmp)
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        result = json.loads(proc.stdout)
        self.assertEqual(result["schema"], CHECKER.SCHEMA)
        self.assertEqual(Path(result["root"]).resolve(), ROOT.resolve())
        self.assertEqual([gap["id"] for gap in result["gaps"]], ALL_GAPS)
        self.assertEqual(result["summary"]["gaps_total"], len(ALL_GAPS))
        self.assertEqual(result["summary"]["checks_total"], len(EXPECTED_CHECK_IDS))
        self.assertEqual(
            result["summary"]["checks_total"],
            sum(len(gap["checks"]) for gap in result["gaps"]),
        )

        seen = set()
        for gap in result["gaps"]:
            checks = gap["checks"]
            self.assertTrue(checks, gap["id"])
            statuses = {item["status"] for item in checks}
            self.assertTrue(statuses <= {"open", "clear", "unverified"})
            if "open" in statuses:
                expected_gap_status = "OPEN"
            elif "unverified" in statuses:
                expected_gap_status = "UNVERIFIED"
            else:
                expected_gap_status = "STATIC_CLEAR"
            self.assertEqual(gap["status"], expected_gap_status, gap["id"])
            for item in checks:
                self.assertNotIn(item["id"], seen, "duplicate check id")
                seen.add(item["id"])
                self.assertTrue(item["summary"])
                self.assertTrue(item["evidence"])
                for ev in item["evidence"]:
                    if "path" in ev:
                        target = ROOT / ev["path"]
                        self.assertTrue(target.is_file(), ev["path"])
                        self.assertGreaterEqual(ev["line"], 1)
                        self.assertTrue(ev["text"].strip())

        self.assertEqual(seen, EXPECTED_CHECK_IDS)
        self.assertEqual(result["summary"]["design_anchors_missing"], 0)
        self.assertEqual(result["summary"]["design_anchors_total"], len(ALL_GAPS))
        for anchor in result["design_anchors"]:
            self.assertTrue(anchor["found"], anchor)
            self.assertGreaterEqual(anchor["line"], 1)
            target = ROOT / anchor["path"]
            self.assertTrue(target.is_file())
            self.assertIn(anchor["phrase"], target.read_text(encoding="utf-8"))

    def test_signed_p0_patterns_remain_clear_on_the_worktree(self):
        proc = run_tool("--json")
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        groups = {gap["id"]: gap for gap in json.loads(proc.stdout)["gaps"]}
        for name in ("G1", "G2"):
            with self.subTest(group=name):
                checks = groups[name]["checks"]
                self.assertEqual(
                    {row["id"] for row in checks},
                    {key for key in EXPECTED_CHECK_IDS if key.startswith(name.lower() + ".")},
                )
                self.assertEqual([row for row in checks if row["status"] != "clear"], [])

    def test_merged_native_receipt_has_one_output_per_job(self):
        receipt, errors, _ = CHECKER.validate_g5_receipt(ROOT)
        self.assertFalse(errors)
        self.assertFalse(receipt["formal_verdict"])
        # This receipt records the merged push. A green summary job alone
        # cannot replace any of the individual native outputs.
        self.assertEqual(receipt["event"], "push")
        self.assertRegex(receipt["tree"], r"^[0-9a-f]{40}$")
        self.assertEqual(
            {r["workflow"]: (r["jobs_succeeded"], len(r["native_cases"])) for r in receipt["runs"]},
            {"dynamic": (6, 2), "linux_process": (1, 1), "native_owner": (13, 11)},
        )
        jobs, artifacts = set(), set()
        for run in receipt["runs"]:
            self.assertEqual(run["head_sha"], receipt["head"])
            self.assertEqual(len({c["job"] for c in run["native_cases"]}), len(run["native_cases"]))
            for case in run["native_cases"]:
                self.assertNotIn(case["job_id"], jobs)
                self.assertNotIn(case["artifact_id"], artifacts)
                jobs.add(case["job_id"])
                artifacts.add(case["artifact_id"])
                self.assertEqual(case.get("guest_result_status", case.get("driver_status")), "PASS")
                self.assertRegex(case["digest"], r"^sha256:[0-9a-f]{64}$")
                self.assertGreater(case["bytes"], 0)
                self.assertIn(receipt["head"], case["artifact_name"])
                self.assertNotIn("-inputs-", case["artifact_name"])

    def test_strict_exit_code_matches_report_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_tool("--json", cwd=tmp)
            strict = run_tool("--strict", "--json", cwd=tmp)
            text = run_tool(cwd=tmp)
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        result = json.loads(proc.stdout)
        summary = result["summary"]
        expected = (
            1
            if (
                summary["gaps_open"]
                or summary["gaps_unverified"]
                or summary["design_anchors_missing"]
            )
            else 0
        )
        self.assertEqual(strict.returncode, expected, strict.stderr[-2000:])
        self.assertEqual(json.loads(strict.stdout)["summary"], summary)
        self.assertEqual(text.returncode, 0)
        self.assertIn("CyxiaOS F02 gap regression report", text.stdout)
        self.assertIn("SUMMARY: gaps OPEN=", text.stdout)

    def test_tool_and_register_paths_exist(self):
        self.assertTrue(TOOL.is_file())
        self.assertTrue((ROOT / CHECKER.REGISTER_PATH).is_file())
        self.assertTrue((ROOT / CHECKER.DESIGN_PATH).is_file())


# ---------------------------------------------------------------------------
# Synthetic OPEN fixture: every legacy detection must fire
# ---------------------------------------------------------------------------


class OpenFixtureTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.addCleanup(self.fixture.__exit__)

    def _result(self):
        return audit(self.fixture.root, "--strict")

    def test_all_eight_gaps_and_27_checks_are_open(self):
        returncode, result = self._result()
        self.assertEqual(returncode, 1)
        summary = result["summary"]
        self.assertEqual(summary["gaps_total"], 8)
        self.assertEqual(summary["gaps_open"], 8)
        self.assertEqual(summary["gaps_unverified"], 0)
        self.assertEqual(summary["gaps_static_clear"], 0)
        self.assertEqual(summary["open_gaps"], ALL_GAPS)
        self.assertEqual(summary["checks_total"], len(EXPECTED_CHECK_IDS))
        self.assertEqual(summary["checks_open"], len(EXPECTED_CHECK_IDS))
        self.assertEqual(summary["checks_clear"], 0)
        self.assertEqual(summary["checks_unverified"], 0)
        self.assertEqual(summary["design_anchors_missing"], 0)
        self.assertEqual([gap["status"] for gap in result["gaps"]], ["OPEN"] * 8)
        by_id = checks_by_id(result)
        self.assertEqual(set(by_id), EXPECTED_CHECK_IDS)
        for check_id in sorted(EXPECTED_CHECK_IDS):
            self.assertEqual(by_id[check_id]["status"], "open", check_id)

    def test_required_signals_have_concrete_evidence(self):
        _rc, result = self._result()
        by_id = checks_by_id(result)

        def paths(check_id):
            return [ev.get("path", "") for ev in by_id[check_id]["evidence"]]

        self.assertIn(
            "kernel/src/arch/aarch64/production/signed_business.rs",
            paths("g1.signed_business_cores_fixed"),
        )
        self.assertIn(
            "crates/kernel-core/src/control_plane/cpu0_v0199.rs",
            paths("g1.fixed_control_business_masks"),
        )
        self.assertIn(
            "crates/kernel-core/src/security/process.rs",
            paths("g1.cpu0_business_rejected"),
        )
        self.assertIn(
            "crates/prototype/src/domains/tasks/scheduler.rs",
            paths("g2.scheduler_per_core_budget_formula"),
        )
        self.assertIn(
            "crates/prototype/src/learning/governance.rs",
            paths("g2.scheduler_window_100ms_literal"),
        )
        self.assertIn(
            "crates/kernel-core/src/control_plane/d02_owner_v0199.rs",
            paths("g2.d02_literal_capacity_constants"),
        )
        self.assertTrue(
            any("0 处完成供给 API 调用" in ev.get("note", "") for ev in by_id["g3.completion_api_no_kernel_production_caller"]["evidence"])
        )
        self.assertIn(
            "crates/kernel-core/src/security/syscall_binding.rs",
            paths("g4.syscall_binding_default_enosys"),
        )
        self.assertIn("kernel/Cargo.toml", paths("g4.default_features_exclude_linux_process_trial"))
        self.assertTrue(
            any(str(FAILED_RUNS["dynamic"]) in ev.get("note", "") for ev in by_id["g5.recorded_ci_failures_unsuperseded"]["evidence"])
        )
        self.assertIn(
            "kernel/src/arch/aarch64/smp/realtime.rs",
            paths("g6.strict_selftest_cfg_gate"),
        )
        self.assertIn(
            "crates/kernel-core/src/security/memory.rs",
            paths("g7.max_cpus_fixed_four"),
        )
        self.assertIn(
            "kernel/src/arch/aarch64/production/signed_control/native.rs",
            paths("g8.signed_control_single_domain"),
        )

    def test_paired_exchange_is_reported_without_certifying_cpu_recovery(self):
        path = self.fixture.root / CHECKER.PRODUCTION_DIR / "pool.rs"
        path.write_text("// s.exchange_runnable(a, b)\nfn move_pair() { s.exchange_runnable(a, b); }\n")
        rc, result = self._result()
        entry = checks_by_id(result)["g7.no_production_relocation_calls"]
        self.assertEqual(rc, 1)
        self.assertEqual(entry["status"], "open")
        self.assertEqual([row["line"] for row in entry["evidence"]], [2])

    def test_comments_are_stripped_and_do_not_count_as_wiring(self):
        # The fixture deliberately mentions these APIs only in comments; the
        # corresponding production-source checks must remain OPEN.
        _rc, result = self._result()
        by_id = checks_by_id(result)
        for check_id in (
            "g3.completion_api_no_kernel_production_caller",
            "g6.rt_strict_production_caller_absent",
            "g7.no_production_relocation_calls",
            "g8.d02_apply_not_dispatched",
        ):
            self.assertEqual(by_id[check_id]["status"], "open", check_id)

    def test_report_mode_exits_zero_and_strict_mode_nonzero(self):
        report = run_tool("--root", self.fixture.root, cwd=tempfile.gettempdir())
        strict = run_tool("--root", self.fixture.root, "--strict", cwd=tempfile.gettempdir())
        self.assertEqual(report.returncode, 0, report.stderr[-1000:])
        self.assertEqual(strict.returncode, 1, strict.stderr[-1000:])
        self.assertIn("G1 [OPEN]", report.stdout)
        self.assertIn("G8 [OPEN]", report.stdout)
        self.assertIn("MODE: report-only", report.stdout)

    def test_json_text_and_verbose_do_not_crash(self):
        verbose = run_tool("--root", self.fixture.root, "--verbose", cwd=tempfile.gettempdir())
        self.assertEqual(verbose.returncode, 0)
        self.assertIn("CLEAR ", verbose.stdout)
        self.assertIn("g1.signed_business_cores_fixed", verbose.stdout)
        self.assertIn("ADVISORY:", verbose.stdout)

    def test_strip_rust_comments_keeps_attributes_and_drops_comment_apis(self):
        source = "\n".join(
            [
                "// dispatch_with_completion_reserve( in a line comment",
                "/* CompletionSupply::reserve( in a block comment",
                "   signed_d02::apply nested /* depth */ still comment */",
                '#[cfg(feature = "v0303-linux-process-trial")]',
                'let s = "// not a comment";',
                "fn real() { obj.relocate(1); }",
                "",
            ]
        )
        stripped = CHECKER.strip_rust_comments(source)
        self.assertNotIn("dispatch_with_completion_reserve", stripped)
        self.assertNotIn("CompletionSupply", stripped)
        self.assertNotIn("signed_d02", stripped)
        self.assertIn('#[cfg(feature = "v0303-linux-process-trial")]', stripped)
        self.assertIn('"// not a comment"', stripped)
        self.assertIn("obj.relocate(1)", stripped)
        # Newline count must be preserved for evidence line numbers.
        self.assertEqual(source.count("\n"), stripped.count("\n"))


# ---------------------------------------------------------------------------
# Per-gap synthetic fix independence
# ---------------------------------------------------------------------------


class SyntheticFixTests(unittest.TestCase):
    def _audit_with_fix(self, fixed_gap):
        with Fixture(open_gaps=OPEN_ALL - {fixed_gap}) as fixture:
            return audit(fixture.root, "--strict")

    def test_each_gap_fix_only_clears_that_gap(self):
        for fixed_gap in ALL_GAPS:
            with self.subTest(fixed_gap=fixed_gap):
                returncode, result = self._audit_with_fix(fixed_gap)
                self.assertEqual(returncode, 1, "other gaps must stay OPEN")
                gaps = {gap["id"]: gap for gap in result["gaps"]}
                self.assertEqual(gaps[fixed_gap]["status"], "STATIC_CLEAR", fixed_gap)
                for gap_id, gap in gaps.items():
                    if gap_id != fixed_gap:
                        self.assertEqual(gap["status"], "OPEN", gap_id)
                for check in gaps[fixed_gap]["checks"]:
                    self.assertEqual(check["status"], "clear", check["id"])
                self.assertEqual(
                    result["summary"]["gaps_static_clear"], 1, fixed_gap
                )
                self.assertEqual(result["summary"]["gaps_open"], 7, fixed_gap)

    def test_all_fixed_fixture_passes_strict(self):
        with Fixture(open_gaps=set()) as fixture:
            returncode, result = audit(fixture.root, "--strict")
            report = run_tool("--root", fixture.root, cwd=tempfile.gettempdir())
        self.assertEqual(returncode, 0, json.dumps(result["summary"], ensure_ascii=False))
        self.assertEqual(report.returncode, 0)
        summary = result["summary"]
        self.assertEqual(summary["gaps_open"], 0)
        self.assertEqual(summary["gaps_unverified"], 0)
        self.assertEqual(summary["gaps_static_clear"], 8)
        self.assertEqual(summary["checks_open"], 0)
        self.assertEqual(summary["checks_clear"], summary["checks_total"])
        self.assertEqual(summary["checks_unverified"], 0)
        self.assertEqual(summary["design_anchors_missing"], 0)
        for gap in result["gaps"]:
            self.assertEqual(gap["status"], "STATIC_CLEAR", gap["id"])
        self.assertIn("gaps OPEN=0", report.stdout)

    def test_missing_design_anchor_fails_strict_even_when_code_is_fixed(self):
        with Fixture(open_gaps=set(), skip_anchors={"G3"}) as fixture:
            returncode, result = audit(fixture.root, "--strict")
            report = run_tool("--root", fixture.root, cwd=tempfile.gettempdir())
        self.assertEqual(returncode, 1)
        self.assertEqual(report.returncode, 0)
        self.assertEqual(result["summary"]["design_anchors_missing"], 1)
        anchors = {a["gap"]: a for a in result["design_anchors"]}
        self.assertFalse(anchors["G3"]["found"])
        self.assertIsNone(anchors["G3"]["line"])
        self.assertEqual(result["summary"]["gaps_static_clear"], 8)

    def test_reused_failed_run_id_does_not_supersede_red_ci(self):
        with Fixture(open_gaps=set(), g5_run_ids=dict(FAILED_RUNS)) as fixture:
            returncode, result = audit(fixture.root, "--strict")
        self.assertEqual(returncode, 1)
        gap = {g["id"]: g for g in result["gaps"]}["G5"]
        self.assertEqual(gap["status"], "OPEN")
        by_id = {c["id"]: c for c in gap["checks"]}
        self.assertEqual(by_id["g5.recorded_ci_failures_unsuperseded"]["status"], "open")
        self.assertIn("失败 run id", by_id["g5.recorded_ci_failures_unsuperseded"]["summary"])
        self.assertEqual(by_id["g5.native_ci_closure_receipt_missing"]["status"], "clear")

    def test_invalid_receipt_keeps_g5_open(self):
        green = json.loads(_g5_receipt())
        runs = green["runs"]
        invalid_receipts = [
            {**green, "runs": [*runs, {**runs[0], "conclusion": "failure"}]},
            {**green, "runs": [*runs[:-1], {**runs[-1], "run_id": runs[0]["run_id"]}]},
            {**green, "runs": [*runs[:-1], {**runs[-1], "head_sha": "a" * 40}]},
            {**green, "runs": [*runs[:-1], {**runs[-1], "url": runs[0]["url"]}]},
            {"schema": CHECKER.G5_SCHEMA, "head": "abc", "runs": []},
            {
                "schema": "wrong",
                "head": BASELINE_HEAD,
                "runs": [
                    {"workflow": wf, "run_id": 1, "conclusion": "success"}
                    for wf in CHECKER.REQUIRED_NATIVE_CI
                ],
            },
            {
                "schema": CHECKER.G5_SCHEMA,
                "head": BASELINE_HEAD,
                "runs": [
                    {"workflow": "dynamic", "run_id": 1, "conclusion": "success"}
                ],
            },
        ]
        for receipt in invalid_receipts:
            with self.subTest(receipt=receipt):
                with Fixture(open_gaps=set()) as fixture:
                    path = fixture.root / CHECKER.G5_RECEIPT
                    path.write_text(json.dumps(receipt), encoding="utf-8")
                    returncode, result = audit(fixture.root, "--strict")
                self.assertEqual(returncode, 1)
                gap = {g["id"]: g for g in result["gaps"]}["G5"]
                self.assertEqual(gap["status"], "OPEN")
                by_id = {c["id"]: c for c in gap["checks"]}
                self.assertEqual(by_id["g5.native_ci_closure_receipt_missing"]["status"], "open")

    def test_deleted_input_makes_only_that_gap_unverified_and_strict_fails(self):
        with Fixture(open_gaps=set()) as fixture:
            (fixture.root / "kernel/src/arch/aarch64/production/signed_business.rs").unlink()
            returncode, result = audit(fixture.root, "--strict")
        self.assertEqual(returncode, 1)
        gap = {g["id"]: g for g in result["gaps"]}["G1"]
        self.assertEqual(gap["status"], "UNVERIFIED")
        checks = {c["id"]: c for c in gap["checks"]}
        self.assertEqual(checks["g1.signed_business_cores_fixed"]["status"], "unverified")
        self.assertEqual(result["summary"]["gaps_unverified"], 1)
        self.assertEqual(result["summary"]["gaps_static_clear"], 7)

    def test_default_root_uses_script_location_not_cwd(self):
        # Running from an unrelated directory without --root must still scan
        # the repository this script lives in.
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_tool("--json", cwd=tmp)
        self.assertEqual(proc.returncode, 0, proc.stderr[-1000:])
        result = json.loads(proc.stdout)
        self.assertEqual(Path(result["root"]).resolve(), ROOT.resolve())

    def test_missing_root_is_an_error_not_a_report(self):
        missing = Path(tempfile.gettempdir()) / "f02-gap-definitely-missing-root"
        proc = run_tool("--root", missing)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("scan root is not a directory", proc.stderr)

    def test_rules_cover_every_declared_gap(self):
        self.assertEqual(sorted(CHECKER.RULES), sorted(ALL_GAPS))
        self.assertEqual(len(CHECKER.GAP_IDS), 8)
        declared = {
            spec[0] for spec in CHECKER.GAP_SPECS
        }
        self.assertEqual(declared, set(ALL_GAPS))
        rule_ids = set()
        for gap_id in ALL_GAPS:
            for check in CHECKER.RULES[gap_id](CHECKER.Audit(ROOT)):
                self.assertEqual(check["gap"], gap_id)
                rule_ids.add(check["id"])
        self.assertEqual(rule_ids, EXPECTED_CHECK_IDS)


if __name__ == "__main__":
    unittest.main()
