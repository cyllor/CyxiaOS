"""Run the real CPU-incarnation/owner and BBM records on the host.

Only platform-independent records execute here. Native dispatch, TLBI, barriers
and target CPU acknowledgements require separate AArch64 evidence.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "crates/kernel-core/src"


def item(text, signature):
    start = text.index(signature)
    opening = text.index("{", start)
    depth = 1
    for end in range(opening + 1, len(text)):
        depth += (text[end] == "{") - (text[end] == "}")
        if not depth:
            return text[start:end + 1]
    raise ValueError(signature)


def mailbox_host_source(text):
    # Only the architecture instruction block is replaced. Mailbox keys,
    # target sets, phase binding and ACK stores remain verbatim native code.
    return text.replace(item(text, "fn synchronize_instructions() {"),
        "fn synchronize_instructions() { super::host_instruction_sync(); }")


def owner_host_module(owner):
    # The kernel already restricts the ELF section to bare metal. Compile the
    # same owner source unchanged for Mach-O and the other host formats.
    ticket = '#[cfg_attr(target_os = "none", unsafe(link_section = ".bss.sec_n"))]\nstatic mut V020_TASK_VM_LOCK_TICKETS:'
    if owner.read_text().count(ticket) != 1:
        raise ValueError("expected exactly one VM lock-ticket section")
    return f'#[path = "{owner}"] mod owner_context;'


def cpu_contracts(*, already_imported=False):
    source = (ROOT / "crates/contracts/src/platform.rs").read_text()
    return "\n".join([
        "" if already_imported else "extern crate self as cyxia_contracts;",
        *(re.search(rf"pub const {name}: usize = [^;]+;", source).group(0)
          for name in ("BOOT_CPUS", "CPU_CAPACITY")),
    ])


def native_types(include_vm_layout=False):
    identity = (CORE / "control_plane/mod.rs").read_text()
    frame = (CORE / "frame_meta_v0199.rs").read_text()
    security = (CORE / "security/mod.rs").read_text()
    rpc = (CORE / "control_plane/control_rpc_v1.rs").read_text()
    dispatch = (CORE / "control_plane/dispatch.rs").read_text()
    tickets = (CORE / "control_plane/policy_lock_v0199/tickets.rs").read_text().replace(
        "pub mod sharded;", f'#[path = "{CORE / "control_plane/policy_lock_v0199/tickets/sharded.rs"}"] pub mod sharded;')
    pool = (CORE / "control_plane/control_pool_v0199.rs").read_text().split("#[cfg(test)]", 1)[0]
    media = (CORE / "security/file_media_unified_v1.rs").read_text()
    snapshot_charge = re.search(r"pub const SNAP_MGMT_CONTROL_KIB: u32 = \d+;", media).group(0)
    vm_frames = ""
    vm_memory = ""
    vm_linux = ""
    if include_vm_layout:
        from tests.host.test_chromium_native_vm import block
        static = (CORE / "frame_meta_v0199/static_pages.rs").read_text()
        vm_frames = "\n".join((
            block(frame, "pub struct Handle {", True),
            block(frame, "pub enum StaticClass {", True),
            block(static, "pub struct StaticPage {", True),
        ))
        vm_memory = "\n".join(
            f'pub mod {name} {{\n' + (CORE / "security/memory" / (name + ".rs")).read_text().split("#[cfg(test)]", 1)[0] + "\n}"
            for name in ("table_budget", "vm_budget", "vm_capacity", "virtual_ranges", "mapped_backing"))
        vm_linux = f'#[path = "{CORE / "security/linux_vm.rs"}"] pub mod linux_vm;'
    return "\n".join((
        cpu_contracts(already_imported=include_vm_layout),
        "pub mod control_plane {",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        item(identity, "pub struct Identity {"), item(identity, "impl Identity {"),
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]", item(identity, "pub enum Error {"),
        "pub mod control_pool_v0199 {", pool, "}",
        "pub mod dispatch { use super::Error; use core::sync::atomic::{AtomicU64, Ordering};",
        dispatch[dispatch.index("pub struct AdmissionGate("):dispatch.index(";", dispatch.index("pub struct AdmissionGate(")) + 1],
        item(dispatch, "impl AdmissionGate {"), "}",
        "pub mod policy_lock_v0199 { pub use super::{Error, Identity};",
        "pub mod tickets {", tickets, "}}}",
        "pub mod frame_meta_v0199 { #[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        item(frame, "pub struct Owner {"), vm_frames, "}",
        "pub mod security { #[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        item(security, "pub enum Error {"), vm_linux,
        "pub mod file_media_unified_v1 {", snapshot_charge, "}",
        "pub mod memory { pub use super::Error; pub const PAGE_SIZE: u64 = 4096;",
        f'#[path = "{CORE / "security/memory/process_owner.rs"}"] pub mod process_owner;',
        f'#[path = "{CORE / "security/memory/transitions.rs"}"] pub mod transitions;', vm_memory, "}}",
        "pub mod rpc { #[repr(i32)] #[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        item(rpc, "pub enum Error {"), "}",
    ))


def native_vm_layout():
    """Compile production field layouts without substituting host table seams.

    This profile has no native runtime, Linux process or fork. Its disabled
    continuation/fork charges are extracted from their actual cfg branches.
    Every type stored by VmPool, including its per-space headers, shared node
    and receipt rows, fixed roots, Space and backing custody, comes from the
    target source. The short Vm/Tables views are not resident allocations.
    No hardware methods are required to evaluate these actual representations.
    """
    from tests.host.test_chromium_native_vm import block, declaration, cfg_declaration
    directory = ROOT / "kernel/src/arch/aarch64/production/signed_business"
    vm = (directory / "task_vm.rs").read_text()
    business = directory.with_suffix(".rs").read_text()
    services = (directory / "task_services.rs").read_text()
    tables = (directory / "task_vm/tables.rs").read_text()
    pool = (directory / "task_vm/pool.rs").read_text()
    provenance = (directory / "task_services/root_provenance.rs").read_text()
    backing = (directory / "task_vm/backing.rs").read_text()
    fixed = (directory / "fixed_tables.rs").read_text()
    smp = (ROOT / "kernel/src/arch/aarch64/smp.rs").read_text()
    pie = (CORE / "control_plane/pie_image_v0199.rs").read_text()
    placement = (CORE / "control_plane/pie_image_v0199/placement.rs").read_text()
    return "\n".join((
        "mod vm { use super::*;",
        "use crate::frame_meta_v0199::{Handle, Owner, StaticPage};",
        "use crate::security::linux_vm::{self, Permissions, Protection};",
        "use crate::security::memory::process_owner::{ExecutionSet, OwnerBinding};",
        "use crate::security::memory::table_budget::TableBudget;",
        "use crate::security::memory::vm_budget::VmBudget;",
        "use crate::security::memory::vm_capacity::{BoundVmCapacity, DeploymentProfile};",
        "use crate::security::memory::virtual_ranges::{SparsePages, VirtualReservation};",
        "use crate::security::memory::mapped_backing::MappingLease;",
        "use crate::security::memory::transitions::{TransitionKey, TransitionRequest};",
        *(declaration(vm, name) for name in (
            "MAX_PAGES", "CAPACITY_PROFILE", "SPARSE_PAGE_SLOTS", "TABLE_PATH_SLOTS", "REGION_SLOTS", "RECEIPTS",
            "VM_EXECUTION_CPUS", "VM_METADATA_LIMIT_BYTES", "PAGE_STATE_BYTES", "METADATA_BYTES")),
        cfg_declaration(vm, "CONTINUATION_BYTES", 'not(cyxia_linux_process)'),
        cfg_declaration(vm, "FORK_METADATA_BYTES", 'not(feature = "v0303-native-fork-vm-trial")'),
        declaration(business, "IMAGE_BYTES"), declaration(pie, "ROLE_STACK_BYTES"),
        re.search(r"#\[repr\(C, align\(4096\)\)\]\nstruct Page\(\[u64; 512\]\);", smp).group(0),
        block(business, "struct Backing {", True),
        "mod placement {", block(placement, "pub enum AnonymousGeometry {", True),
        block(placement, "pub struct AnonymousRegion {", True), "}",
        block(business, "pub(super) struct Layout {", True),
        block(services, "struct Space {", True),
        "mod fixed_tables { use super::*;", declaration(fixed, "TABLES"),
        block(fixed, "pub(super) struct Binding {", True),
        block(fixed, "pub(super) struct Root {", True), "}",
        block(provenance, "pub(super) enum RootProvenance {", True),
        "mod tables { use super::*; use crate::security::memory::table_budget::{Account, Charge};",
        declaration(tables, "NODES"),
        *(block(tables, signature, True) for signature in (
            "enum State {", "enum Key {", "enum Parent {", "struct Node {",
            "pub(super) struct Header {", "struct NodeRow {", "pub(super) struct Nodes {")),
        "}",
        "mod backing { use super::*; use crate::security::memory::mapped_backing::{ObjectBinding, Registry};",
        *(declaration(backing, name) for name in ("MAX_BACKINGS", "MAX_BACKING_PAGES", "MAX_BACKING_MAPPINGS")),
        *(block(backing, signature, True) for signature in (
            "struct SharedFrame {", "enum Content {", "struct Source {", "pub(super) struct NativeBackings {")),
        "}",
        f'#[path = "{directory / "task_vm/mapping_storage.rs"}"] mod mapping_storage;\nuse mapping_storage::StoredMapping;',
        *(block(vm, signature, True) for signature in (
            "struct Frame {", "struct Mapping {", "struct PageState {", "enum Operation {",
            "struct Receipt {", "struct PendingUnmap {", "struct PendingProtect {",
            "pub(super) struct VmState {", "pub(super) struct VmHeader {")),
        vm[vm.index("// Pending reservations remain"):vm.index("#[derive(Clone, Copy, Default)]\nstruct PageState")],
        declaration(vm, "Region", "type"), declaration(vm, "PageStates", "type"),
        "mod pool { use super::*;",
        *(declaration(pool, name) for name in ("ADDRESS_SPACES", "TABLE_ACCOUNTS")),
        *(block(pool, signature, True) for signature in (
            "pub(in super::super) struct AddressSpaceKey {", "struct RegionRow {",
            "pub(super) struct Regions {", "enum MemoryState {",
            "pub(super) struct MemoryReceipts {", "pub(in super::super) struct VmPool {")),
        "}",
        "use pool::VmPool;",
        "const _: () = assert!(METADATA_BYTES as u64 <= VM_METADATA_LIMIT_BYTES);",
        "}",
    ))


def native_settlement_layout():
    """Use actual receipt layouts, mailbox storage and its charge expression.

    This storage-only profile has no dynamic runtime/network feature. Retain
    production cfg fields unchanged; do not replace settlement with a byte
    estimate or compile its platform execution methods just to obtain a size.
    """
    from tests.host.test_chromium_native_vm import block, declaration
    business = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
    settlement = business.with_suffix("") / "settlement.rs"
    source = settlement.read_text()
    smp = business.parent.parent / "smp.rs"
    inventory = (smp.with_suffix("") / "cpu_inventory.rs").read_text()
    return "\n".join((
        "mod cpu_inventory { use core::sync::atomic::AtomicU64; use cyxia_contracts::CPU_CAPACITY;",
        item(inventory, "pub(crate) struct BootInventory {"),
        "impl BootInventory {", item(inventory, "pub(crate) const fn new() -> Self {"), "} }",
        declaration(smp.read_text(), "CPU_FACTS", "static"),
        "mod settlement { use core::sync::atomic::AtomicUsize;",
        "use cyxia_prototype::domains::{Error as ScheduleError, tasks::{Dispatch, RunState}};",
        f'#[path = "{settlement.with_suffix("") / "mailbox.rs"}"] mod mailbox;',
        "use mailbox::Mailbox;", declaration(source, "CPUS"),
        *(block(source, signature, True) for signature in (
            "pub(super) enum Origin {", "pub(super) struct Request {", "pub(super) struct Receipt {")),
        re.search(r"(?m)^static MAILBOXES:.*;$", source).group(0),
        declaration(source, "NEXT", "static"), declaration(source, "METADATA_BYTES"), "}",
        item(business.read_text(), "pub(super) const SETTLEMENT_METADATA_BYTES: usize = {") + ";",
    ))


def native_d02_layout():
    """Use every stored D02 field, including the original rows and new fences.

    Only layouts are required here. No constructor, replay or recipient
    behavior is replaced or asserted by this storage-only harness.
    """
    from tests.host.test_chromium_native_vm import block, declaration
    source = (CORE / "control_plane/d02_owner_v0199.rs").read_text()
    profile = (CORE / "control_plane/d02_profile.rs").read_text()
    report = (CORE / "control_plane/apply_report_v1.rs").read_text()
    history_start = source.index("pub const CALLER_HISTORY_ROW_BYTES:")
    # Array type syntax contains inner semicolons; retain the whole actual
    # declaration through the following item instead of truncating that type.
    history_charge = source[history_start:source.index("\n#[derive", history_start)]
    return "\n".join((
        "mod d02 { use crate::control_plane::Identity;",
        # Only physical array bounds enter this layout. Activation policy
        # comes from D02Profile and cannot shrink its metadata charge.
        "use cyxia_contracts::task_capacity::TaskCapacity;",
        *(declaration(source, name) for name in (
            "MAX_GROUPS", "MAX_RETAINED_RECEIPTS", "RECEIPTS",
            "MAX_HISTORY_CALLERS", "MAX_RETIRED_TASK_IDENTITIES")),
        block(profile, "pub struct D02Limits {", True),
        declaration(profile, "D02Profile", "struct"),
        *(block(report, signature, True) for signature in (
            "pub struct PlanKey {", "pub enum ActionStatus {")),
        *(block(source, signature, True) for signature in (
            "pub struct Request {", "pub enum State {", "struct Row {",
            "struct CallerHistory {", "struct RetiredTaskFence {", "struct Group {", "struct Work {", "pub struct Owner {")),
        history_charge, "}",
    ))


def activity_storage():
    """Include the actual stopped-guest CPU0 report and charge."""
    path = ROOT / "kernel/src/arch/aarch64/production/signed_resident/activity.rs"
    report = path.read_text()
    return "\n".join((
        "mod activity { use core::sync::atomic::AtomicU64;",
        *(line for line in report.splitlines() if line.startswith((
            "pub(super) static REPORT:", "pub(super) const METADATA_BYTES:"))),
        "}",
    ))


def native_startup_charge_check():
    """Compile real layouts, ledger limits and the resident charge expression.

    Hardware instruction methods are unnecessary for size_of. Their protected
    field layouts and initializer are taken unchanged from production source.
    """
    resident = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
    services = (ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services.rs").read_text()
    irq = (ROOT / "kernel/src/arch/aarch64/smp/irq_timing.rs").read_text()
    denials = (CORE / "security/audit_denials_v2.rs").read_text()
    bindings = (CORE / "control_plane/apply_report_v1.rs").read_text()
    rpc = (CORE / "control_plane/control_rpc_v1.rs").read_text()
    contracts = (ROOT / "crates/contracts/src/platform.rs").read_text()
    boot_cpus = re.search(r"pub const BOOT_CPUS: usize = \d+;", contracts).group(0)
    charge_start = resident.index("    let kernel_metadata_bytes =")
    charge_end = resident.index(";", charge_start) + 1
    owner_charge = re.search(r"pub\(in super::super\) const OWNER_CONTEXT_METADATA_BYTES:[\s\S]*?;", services).group(0)
    # This standalone layout test does not enroll native runtime/EL0 owners.
    # Extract the actual feature-disabled charge, rather than introducing a
    # local shadow value or pretending it covers the separate target build.
    browser_placement_charge = re.search(
        r'#\[cfg\(not\(feature = "v0303-browser-profile"\)\)\]\nconst BROWSER_PLACEMENT_BYTES:[\s\S]*?;',
        services).group(0)
    native_owner_charge = re.search(
        r'#\[cfg\(not\(feature = "v0303-native-owner-trial"\)\)\]\nconst NATIVE_OWNER_METADATA_BYTES:[\s\S]*?;',
        services).group(0)
    irq_charge = re.search(r"pub\(super\) const PROTECTED_BYTES:[\s\S]*?;", irq).group(0)
    irq_array = next(line for line in irq.splitlines() if line.startswith("static V020_IRQ_TIMING:"))
    return "\n".join((
        "mod startup_sizes { use core::sync::atomic::AtomicU64;", boot_cpus,
        "const C: usize = BOOT_CPUS;",
        "mod irq { use core::sync::atomic::AtomicU64;",
        "#[repr(C, align(64))]", item(irq, "struct EvidenceRow {"),
        "impl EvidenceRow {", item(irq, "const EMPTY: Self = {"), ";}",
        irq_array, irq_charge, "}",
        "pub const IRQ_TIMING_BYTES: usize = irq::PROTECTED_BYTES;",
        re.search(r"pub const DENY_REASON_COUNT: usize = \d+;", denials).group(0),
        re.search(r"const GROUP_SLOTS: usize = \d+;", denials).group(0),
        "#[repr(C)]", item(denials, "pub struct DenialRow {"),
        "#[repr(C)]", item(denials, "pub struct DenialCounters {"),
        "#[repr(C)]", item(resident, "struct DecisionTotals {").replace("struct DecisionTotals", "pub struct DecisionTotals"),
        "}",
        "mod protected_contract_sizes {",
        *(re.search(rf"pub const {name}: usize = [^;]+;", bindings).group(0)
          for name in ("BINDING_BYTES", "MAX_BINDINGS")),
        *(re.search(rf"pub const {name}: usize = [^;]+;", rpc).group(0)
          for name in ("NORMAL_SLOTS", "RECOVERY_SLOTS", "CONTROL_RPC_SLOT_BYTES", "CONTROL_RPC_POOL_BYTES")),
        "}",
        "const TRACKED_CPUS: usize = crate::security::memory::transitions::CPU_COUNT;",
        native_vm_layout(), native_settlement_layout(), native_d02_layout(),
        native_owner_charge, browser_placement_charge, owner_charge, activity_storage(),
        "fn actual_kernel_metadata_charge() -> usize {",
        "use startup_sizes::{DenialCounters, DecisionTotals, IRQ_TIMING_BYTES};",
        "mod signed_business { pub const OWNER_CONTEXT_METADATA_BYTES: usize = super::OWNER_CONTEXT_METADATA_BYTES;",
        "pub const SETTLEMENT_METADATA_BYTES: usize = super::SETTLEMENT_METADATA_BYTES;",
        "pub const LOCK_TICKET_PROTECTED_BYTES: usize = crate::control_plane::policy_lock_v0199::tickets::LOCK_TICKET_PAGE_BYTES; }",
        item(resident, "const fn kernel_metadata_charge() -> usize {"),
        resident[charge_start:charge_end], "kernel_metadata_bytes }",
        """
        #[test]
        fn actual_frozen_startup_storage_contracts() {
            use crate::control_plane::control_pool_v0199::{Contract, Row, check_charges};
            use crate::control_plane::Error;
            use crate::security::memory::transitions::{TransitionPage, BBM_TRANSITION_PAGE_BYTES};
            use protected_contract_sizes::{MAX_BINDINGS, BINDING_BYTES, CONTROL_RPC_POOL_BYTES};
            let bbm_bytes = core::mem::size_of::<TransitionPage>();
            let metadata_bytes = actual_kernel_metadata_charge();
            let executor_bytes = MAX_BINDINGS * BINDING_BYTES;
            let rpc_bytes = CONTROL_RPC_POOL_BYTES;
            assert_eq!(Contract::Bbm.limit_bytes(), 8192, "frozen BBM contract");
            assert_eq!(Row::KernelMetadata.limit_bytes(), 576 * 1024, "owner-approved metadata row");
            assert_eq!(bbm_bytes, BBM_TRANSITION_PAGE_BYTES);
            let check = |actual_bbm, actual_metadata| {
                if [(Contract::Bbm, actual_bbm), (Contract::ExecutorBindings, executor_bytes),
                    (Contract::ControlRpc, rpc_bytes)].iter().any(|(contract, bytes)| *bytes > contract.limit_bytes()) {
                    return Err(Error::Exhausted);
                }
                check_charges(&[(Row::ProtectedContracts, actual_bbm + executor_bytes + rpc_bytes),
                               (Row::KernelMetadata, actual_metadata)])
            };
            let d02_bytes = core::mem::size_of::<d02::Owner>();
            let d02_profile_bytes = core::mem::size_of::<d02::D02Profile>();
            assert_eq!(d02::HISTORY_METADATA_BYTES, 3456);
            assert_eq!(core::mem::size_of::<d02::D02Limits>(), d02_profile_bytes);
            assert_eq!(d02_profile_bytes, 72, "validated D02Limits/D02Profile payload");
            assert_eq!(d02_bytes, 24608 + d02_profile_bytes,
                       "complete original owner plus history arrays plus validated D02Profile");
            assert_eq!(OWNER_CONTEXT_METADATA_BYTES - vm::METADATA_BYTES - d02_bytes, 5266);
            assert_eq!(metadata_bytes - vm::METADATA_BYTES
                - core::mem::size_of::<cyxia_prototype::domains::tasks::Scheduler>()
                - SETTLEMENT_METADATA_BYTES - d02_bytes - activity::METADATA_BYTES, 15_634);
            assert_eq!(activity::METADATA_BYTES, 16 * 8);
            assert!(SETTLEMENT_METADATA_BYTES > 0, "actual retained settlement storage is always charged");
            assert!(vm::METADATA_BYTES > 0, "actual preallocated VM storage is always charged");
            println!("actual Vm bytes={} owner bytes={} settlement bytes={} kernel metadata bytes={}",
                     vm::METADATA_BYTES, OWNER_CONTEXT_METADATA_BYTES, SETTLEMENT_METADATA_BYTES, metadata_bytes);
            assert_eq!(8192 + executor_bytes + rpc_bytes, 47_104);
            assert_eq!(check(16_384, metadata_bytes), Err(Error::Exhausted));
            assert_eq!(check(8192, Row::KernelMetadata.limit_bytes() + 1), Err(Error::Exhausted));
            assert_eq!(check(bbm_bytes, metadata_bytes), Ok(()),
                       "actual TransitionPage and complete native KernelMetadata must fit frozen limits");
        }
        """,
    ))


def native_tlb_observer():
    return '''
pub(in super::super) fn host_lane(asid: u16, cpu: usize) -> (u64, u64) {
    for slot in 0..owner_context::OWNER_SLOTS {
        if let Ok(registration) = owner_context::registered_at(slot) {
            let (binding, _) = registration.parts();
            if binding.asid() == asid {
                let lane = &REQUESTS[slot].lanes[cpu];
                return (lane.request.load(Ordering::Acquire), lane.ack.load(Ordering::Acquire));
            }
        }
    }
    panic!("unknown ASID");
}
'''


class ProcessVmOwnerTests(unittest.TestCase):
    def test_actual_frozen_startup_storage_contracts(self):
        from tests.host.test_native_arena_recovery import scheduler_source
        owner = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/owner_context.rs"
        transport = owner.with_name("tlb_requests.rs")
        driver = (ROOT / "crates/driver-gicv2/src/lib.rs").read_text()
        targets = "\n".join((
            driver[driver.index("pub struct CpuTargets("):driver.index(";", driver.index("pub struct CpuTargets(")) + 1],
            item(driver, "impl Default for CpuTargets {"), item(driver, "impl CpuTargets {"),
        ))
        template = Path(__file__).with_name("process_vm_tlb_requests_harness.rs.in").read_text()
        source = template.replace("// ACTUAL_TYPES", scheduler_source() + "\n" + native_types(include_vm_layout=True)).replace(
            "// ACTUAL_CPU_TARGETS", targets).replace(
            "// ACTUAL_NATIVE_OWNER", owner_host_module(owner) + "\n" + native_startup_charge_check())
        rustc = os.environ.get("RUSTC", str(Path.home() / ".cargo/bin/rustc"))
        for variant, expected in (("actual", 0), ("oversized-self-consistent-layout", 101),
                                  ("omitted-settlement-charge", 101), ("omitted-d02-owner-charge", 101),
                                  ("omitted-activity-charge", 101)):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory(prefix="cyx-vm-charges-") as directory:
                path = Path(directory)
                (path / "tlb.rs").write_text(mailbox_host_source(transport.read_text()) + native_tlb_observer())
                selected = source.replace("// ACTUAL_NATIVE_TLB", f'#[path = "{path / "tlb.rs"}"] pub(super) mod tlb_requests;')
                if variant == "oversized-self-consistent-layout":
                    transitions = CORE / "security/memory/transitions.rs"
                    actual = transitions.read_text()
                    changed = actual.replace("BBM_TRANSITION_PAGE_BYTES: usize = 8192;", "BBM_TRANSITION_PAGE_BYTES: usize = 16384;").replace(
                        "#[repr(C, align(4096))]", "#[repr(C, align(16384))]")
                    self.assertNotEqual(changed, actual)
                    (path / "transitions.rs").write_text(changed)
                    selected = selected.replace(str(transitions), str(path / "transitions.rs"))
                elif variant == "omitted-settlement-charge":
                    charge = "+ signed_business::SETTLEMENT_METADATA_BYTES"
                    self.assertEqual(selected.count(charge), 1)
                    selected = selected.replace(charge, "")
                elif variant == "omitted-activity-charge":
                    charge = "+ activity::METADATA_BYTES"
                    self.assertEqual(selected.count(charge), 1)
                    selected = selected.replace(charge, "")
                elif variant == "omitted-d02-owner-charge":
                    charge = "+ core::mem::size_of::<d02::Owner>()"
                    self.assertEqual(selected.count(charge), 1)
                    selected = selected.replace(charge, "")
                (path / "charges.rs").write_text(selected)
                build = subprocess.run([rustc, "--edition=2024", "--test", str(path / "charges.rs"),
                                        "--cfg", "cyxia_business_task_services", "--cfg", "cyxia_business_package",
                                        "-o", str(path / "charges")], capture_output=True, text=True, timeout=120)
                self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
                run = subprocess.run([str(path / "charges"), "--exact", "native::task_services::actual_frozen_startup_storage_contracts", "--nocapture"],
                                     capture_output=True, text=True, timeout=30)
                self.assertEqual(run.returncode, expected, run.stdout + run.stderr)
                self.assertIn("::actual_frozen_startup_storage_contracts ... " + ("ok" if not expected else "FAILED"), run.stdout)

    def test_shared_transition_snapshot_and_owner_key_negative_controls(self):
        transitions = CORE / "security/memory/transitions.rs"
        actual = transitions.read_text()
        source = "#![allow(dead_code)]\n" + native_types()
        rustc = os.environ.get("RUSTC", str(Path.home() / ".cargo/bin/rustc"))
        variants = (
            ("missing-subject", actual.replace("|| record.address_space_id != key.address_space_id", ""),
             "bbm_reused_partition_slot_rejects_another_owners_old_key"),
            ("missing-subject-generation", actual.replace("|| record.address_space_generation != key.address_space_generation", ""),
             "bbm_same_subject_new_generation_cannot_accept_its_old_key"),
            ("replace-still-referenced-snapshot", re.sub(r"record\.state != 0\s*&&\s*usize::from\(record\.target_set\) == index", "false", actual),
             "bbm_full_snapshot_pool_is_atomic_and_empty_batches_have_no_effect"),
        )
        for variant, changed, case in variants:
            with self.subTest(variant=variant), tempfile.TemporaryDirectory(prefix="cyx-vm-bbm-negative-") as directory:
                self.assertNotEqual(changed, actual)
                path = Path(directory)
                (path / "transitions.rs").write_text(changed)
                (path / "test.rs").write_text(source.replace(str(transitions), str(path / "transitions.rs")))
                build = subprocess.run([rustc, "--edition=2024", "--test", str(path / "test.rs"), "-o", str(path / "test")],
                                       capture_output=True, text=True, timeout=120)
                self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
                run = subprocess.run([str(path / "test"), "--exact", f"security::memory::transitions::tests::{case}", "--nocapture"],
                                     capture_output=True, text=True, timeout=30)
                self.assertEqual(run.returncode, 101, run.stdout + run.stderr)
                self.assertIn(f"::{case} ... FAILED", run.stdout)

    def test_actual_native_target_tlb_request_delivery_and_completion(self):
        owner = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/owner_context.rs"
        transport = owner.with_name("tlb_requests.rs")
        driver = (ROOT / "crates/driver-gicv2/src/lib.rs").read_text()
        cpu_targets = "\n".join((
            driver[driver.index("pub struct CpuTargets("):driver.index(";", driver.index("pub struct CpuTargets(")) + 1],
            item(driver, "impl Default for CpuTargets {"), item(driver, "impl CpuTargets {"),
        ))
        template = Path(__file__).with_name("process_vm_tlb_requests_harness.rs.in").read_text()
        observer = native_tlb_observer()
        actual = mailbox_host_source(transport.read_text())
        rustc = os.environ.get("RUSTC", str(Path.home() / ".cargo/bin/rustc"))
        self.assertEqual(actual.count("invalidate_local_user_asid(binding.asid());"), 1)
        for variant, changed, expected in (("actual", actual, 0),
            ("missing-code-sync", actual.replace("            synchronize_instructions();", "            // omitted code synchronization"), 101),
            ("missing-local-invalidation", actual.replace("invalidate_local_user_asid(binding.asid());", "// omitted target invalidation"), 101),
            ("early-ack", actual.replace("invalidate_local_user_asid(binding.asid());", "lane.ack.store(fence, Ordering::Release); invalidate_local_user_asid(binding.asid());"), 101)):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory(prefix="cyx-vm-tlb-") as directory:
                path = Path(directory)
                (path / "tlb.rs").write_text(changed + observer)
                source = template.replace("// ACTUAL_TYPES", native_types()).replace(
                    "// ACTUAL_CPU_TARGETS", cpu_targets).replace(
                    "// ACTUAL_NATIVE_OWNER", owner_host_module(owner)).replace(
                    "// ACTUAL_NATIVE_TLB", f'#[path = "{path / "tlb.rs"}"] pub(super) mod tlb_requests;')
                (path / "test.rs").write_text(source)
                build = subprocess.run([rustc, "--edition=2024", "--test", str(path / "test.rs"), "-o", str(path / "test")],
                                       capture_output=True, text=True, timeout=120)
                self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
                run = subprocess.run([str(path / "test"), "--test-threads=1"], capture_output=True, text=True, timeout=30)
                self.assertEqual(run.returncode, expected, run.stdout + run.stderr)
                self.assertIn("::each_target_cpu_must_execute_its_own_keyed_invalidation ... " + ("ok" if expected == 0 else "FAILED"), run.stdout)

    def test_actual_native_owner_registration_and_tickets(self):
        types = native_types()
        template = Path(__file__).with_name("process_vm_owner_context_harness.rs.in").read_text()
        native = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/owner_context.rs"
        task_services = native.parent.with_suffix(".rs").read_text()
        cleanup = item(native.with_name("parallel.rs").read_text(),
                       "pub(in super::super) fn clear_parent_root(")
        admission = "\n".join((
            "use crate::control_plane::{Error, dispatch::AdmissionGate};",
            "static VM_ADMISSION: AdmissionGate = AdmissionGate::new();",
            item(task_services, "pub(super) fn open_vm_admission("),
            item(task_services, "pub(super) fn fence_vm_admission("),
            item(task_services, "fn revalidate_vm_make("),
        ))
        source = template.replace("// ACTUAL_TYPES", types).replace(
            "// ACTUAL_NATIVE_ADMISSION", admission).replace(
            "// ACTUAL_PARENT_ROOT_CLEANUP", cleanup)
        rustc = os.environ.get("RUSTC", str(Path.home() / ".cargo/bin/rustc"))
        for sharded, omit_cleanup_owner, omit_staging_gate in ((False, False, False), (True, False, False), (False, True, False), (False, False, True)):
            with self.subTest(sharded=sharded, omit_cleanup_owner=omit_cleanup_owner, omit_staging_gate=omit_staging_gate), tempfile.TemporaryDirectory(prefix="cyx-vm-context-") as directory:
                path = Path(directory)
                selected = source
                owner = native
                if omit_cleanup_owner:
                    changed = re.sub(r"let _active = owner_context::activate\(token\)[^;]+;", "", cleanup)
                    self.assertNotEqual(changed, cleanup)
                    selected = source.replace(cleanup, changed)
                if omit_staging_gate:
                    owner_source = native.read_text()
                    changed = owner_source.replace("if !staging() || token.slot >= BOOT_OWNER_SLOTS {",
                                                   "if token.slot >= BOOT_OWNER_SLOTS {")
                    self.assertNotEqual(changed, owner_source)
                    owner = path / "owner_context.rs"
                    owner.write_text(changed)
                selected = selected.replace("// ACTUAL_NATIVE_OWNER", owner_host_module(owner))
                (path / "context.rs").write_text(selected)
                command = [rustc, "--edition=2024", "--test", str(path / "context.rs"), "-o", str(path / "context")]
                command.extend(("--cfg", 'feature="v0303-native-fork-vm-trial"',
                                "--cfg", 'feature="v0303-group-parallel-trial"'))
                if sharded:
                    command.extend(("--cfg", 'feature="v0301-sharded-tickets"'))
                build = subprocess.run(command, capture_output=True, text=True, timeout=120)
                self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
                run = subprocess.run([str(path / "context"), "--test-threads=1"],
                                     capture_output=True, text=True, timeout=30)
                negative = omit_cleanup_owner or omit_staging_gate
                self.assertEqual(run.returncode, 101 if negative else 0, run.stdout + run.stderr)
                self.assertIn("::actual_registration_activates_cpu0_and_migrates_without_cpu_authority ... " +
                              ("FAILED" if negative else "ok"), run.stdout)

    def test_actual_owner_execution_and_bbm_records(self):
        identity = (CORE / "control_plane/mod.rs").read_text()
        frame = (CORE / "frame_meta_v0199.rs").read_text()
        error = (CORE / "security/mod.rs").read_text()
        source = "\n".join((
            "#![allow(dead_code)]",
            cpu_contracts(),
            "mod control_plane {",
            "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
            item(identity, "pub struct Identity {"),
            item(identity, "impl Identity {"), "}",
            "mod frame_meta_v0199 {",
            "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
            item(frame, "pub struct Owner {"), "}",
            "mod security {",
            "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
            item(error, "pub enum Error {"),
            "pub mod memory { pub use super::Error; pub const PAGE_SIZE: u64 = 4096;",
            f'#[path = "{CORE / "security/memory/process_owner.rs"}"] pub mod process_owner;',
            f'#[path = "{CORE / "security/memory/transitions.rs"}"] pub mod transitions;',
            "}}",
        ))
        rustc = os.environ.get("RUSTC", str(Path.home() / ".cargo/bin/rustc"))
        with tempfile.TemporaryDirectory(prefix="cyx-process-vm-owner-") as directory:
            path = Path(directory)
            (path / "owner.rs").write_text(source)
            build = subprocess.run([rustc, "--edition=2024", "--test", str(path / "owner.rs"),
                                    "-o", str(path / "owner")], capture_output=True,
                                   text=True, timeout=120)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run([str(path / "owner"), "--test-threads=1"],
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            for case in ("cpu0_and_migration_preserve_exact_incarnations",
                         "owner_identity_is_not_a_cpu_or_frame_slot",
                         "frozen_targets_block_new_entry_until_each_native_ack",
                         "missing_ack_and_cpu_reuse_cannot_forget_old_obligations",
                         "bbm_multiple_cpu_generations_require_every_target",
                         "bbm_cancelled_make_keeps_invalid_after_all_acks"):
                self.assertIn(f"::{case} ... ok", run.stdout)


if __name__ == "__main__":
    unittest.main()
