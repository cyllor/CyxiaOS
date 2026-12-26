"""Run actual page-table batching and alias ownership algorithms on host memory.

The ordinary host arch build omits runtime alias hooks. This harness explicitly
selects space.rs's runtime branches on the host and the x86 staging type, enables
feature runtime, and records that adaptation. Runtime guard, phase/count core and batch
FFI bodies, PageTable, ProcessSpace.map_pages, and the permission state helper all
come from this checkout. The real bounded entry-error formatter writes to an
explicit host-only byte sink. CPU identity, physical backing/link addresses and
PTE/TLB effects are fixtures. RX pre-publication executes the actual production
wrapper and permission transaction. This is not a guest, TLB/IPI test, or proof
of hardware retirement completion.

The cases check real alias changes, prefixes, failures, ownership and
RX ranges through actual publish_code and permission transaction functions.
Staging mutation tests inspect actual translations and retirement; a private
child-module test observes checked RX ranges before invalid physical metadata
reaches the unchanged publication-address boundary. The
atomic gate fixture forwards operations to a real std::AtomicBool and only adds
observations. A wrong CPU or failed guard cannot clear another owner's gate.

Run with this repository's Rust toolchain on PATH. CYXIA_NATIVE_LOCK may select
the shared native lease; the default matches the notification runtime workflow.
"""
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
from doctor import env
from native_session import idle_native_host, native_lease
from test_governance_billing_priority import function

LOCK = Path(os.environ.get("CYXIA_NATIVE_LOCK", str(
    ROOT / "artifacts/v017-cosmic-completion-20261116/native-session.lock"))).expanduser().resolve()


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def runtime_declaration(source, symbol):
    starts = list(re.finditer(r"(?m)^(?:pub )?(?:const|static) " + re.escape(symbol) + r": ", source))
    if len(starts) != 1:
        raise ValueError("Ambiguous runtime fixture declaration: " + symbol)
    start = starts[0].start()
    depth = 0
    for index in range(start, len(source)):
        char = source[index]
        depth += (char in "([{") - (char in ")]}")
        if char == ";" and depth == 0:
            return source[start:index + 1]
    raise ValueError("Unterminated runtime fixture declaration: " + symbol)


def cpu_capacity_declarations(platform):
    return "\n".join(runtime_declaration(platform, symbol)
                     for symbol in ("BOOT_CPUS", "CPU_CAPACITY"))


def production_files(address_source=None, *, source_root=None):
    """Pure source extraction; no subprocess, compiler, lease or guest access."""
    names = ("crates/arch-x86_64/src/space.rs", "kernel/src/arch/x86_64/runtime.rs",
             "kernel/src/desktop/address_space.rs", "kernel/src/desktop/process_arch.rs",
             "crates/posix/src/usermem.rs", "crates/contracts/src/platform.rs")
    selected_root = Path(source_root) if source_root is not None else ROOT
    sources = {name: (selected_root / name).read_text() for name in names}
    # Private candidates may explicitly select their address_space source;
    # installed portable tests always read the production checkout by default.
    if address_source is not None:
        sources["kernel/src/desktop/address_space.rs"] = Path(address_source).read_text()
    space, runtime, address, arch, usermem, platform = (sources[name] for name in names)
    capacity = cpu_capacity_declarations(platform)
    runtime_cpus = runtime_declaration(runtime, "CPUS")
    limits = usermem[usermem.index('#[cfg(feature = "cosmic-session")]'):
                     usermem.index('pub const POOL_PAGES:')]
    selector = 'all(feature = "runtime", target_arch = "x86_64", target_os = "none")'
    adapted = space.replace(selector, 'feature = "runtime"')
    if adapted == space:
        raise ValueError("Runtime platform selector missing; do not test no-op alias hooks")
    # Count actual epoch read-modify-writes while forwarding the same atomic
    # operations and ordering. Residency and every other atomic stay unchanged.
    adapted = re.sub(r"(epoch: (?:&'a )?)core::sync::atomic::AtomicU64",
                     r"\1crate::runtime_fixture::MappingEpoch", adapted)
    adapted += '\n#[cfg(test)]\n#[path = "cases.rs"]\nmod batch_tests;\n'
    files = {
        "process-limits.rs": limits,
        "space-runtime-enabled.rs": adapted,
        "space-cfg-adaptation.patch": "".join(difflib.unified_diff(
            space.splitlines(True), adapted.splitlines(True),
            fromfile="candidate/space.rs", tofile="host-tests/space-runtime-enabled.rs")),
    }
    guard = runtime[runtime.index("struct AliasGuard;"):runtime.index('unsafe extern "C" {')]
    signatures = [
        "fn code_phase(", 'extern "C" fn x86_runtime_code_sealed(',
        'extern "C" fn x86_runtime_mapping_change(', "fn mapping_change_locked(",
        'extern "C" fn x86_runtime_mapping_batch_begin(', "fn mapping_batch_owned(",
        'extern "C" fn x86_runtime_mapping_batch_change(',
        'extern "C" fn x86_runtime_mapping_batch_end(',
    ]
    if 'extern "C" fn x86_runtime_mapping_batch_run(' in runtime:
        signatures.append('extern "C" fn x86_runtime_mapping_batch_run(')
    parts = [guard]
    extracted = {"alias_guard_and_drop": guard,
                 "cpu_capacity_declarations": capacity, "runtime_cpus": runtime_cpus}
    for signature in signatures:
        body = function(runtime, signature)
        extracted[signature] = body
        parts.append(('#[unsafe(no_mangle)]\n' if signature.startswith("extern") else "") + body)
    code_runtime = []
    for signature in ("pub fn is_user_code_writable(", "impl Backend for CodePermissions {",
                      "pub unsafe fn seal_user_code(", "pub unsafe fn unseal_user_code("):
        body = function(runtime, signature)
        extracted[signature] = body
        code_runtime.append(body)
    code_runtime.insert(1, "struct CodePermissions;")
    wrappers = "\n".join(function(arch, signature) for signature in (
        "pub fn make_writable(", "pub fn publish_code("))
    wrappers = wrappers.replace('target_arch = "aarch64"', 'any()').replace('target_arch = "x86_64"', 'all()')
    extracted["permission_wrappers"] = wrappers
    fixture = (HERE / "page_map_batch_runtime_fixture.rs").read_text()
    fixture_cpus = "const CPUS: usize = crate::CPU_CAPACITY;"
    if fixture.count(fixture_cpus) != 1:
        raise ValueError("Ambiguous fixture CPU capacity alias")
    fixture = fixture.replace(fixture_cpus, runtime_cpus)
    substitutions = {"@PRODUCTION_ALIAS_RUNTIME@": "\n".join(parts),
                     "@PRODUCTION_CODE_RUNTIME@": "\n".join(code_runtime)}
    for symbol in ("RAM", "CODE_PHASES", "USER_ALIASES", "ALIAS_GATE", "ALIAS_BATCH_OWNER"):
        declaration = runtime_declaration(runtime, symbol)
        substitutions["@" + symbol + "@"] = ("pub " if symbol == "RAM" else "") + declaration
    # Use the production pure coverage helper with a synthetic boot map.
    # Publication, actual CR3 and PTE/TLB effects remain host fixtures.
    if "contains_direct_range" in runtime:
        direct_map_path = selected_root / "crates/arch-x86_64/src/direct_map.rs"
        direct_map_source = direct_map_path.read_text()
        sources["crates/arch-x86_64/src/direct_map.rs"] = direct_map_source
        files["direct-map.rs"] = direct_map_source
        substitutions["@DIRECT_MAP_COVERAGE@"] = """        pub fn contains_direct_range(physical: u64, length: u64) -> bool {
            use crate::{MemoryRegion, PhysAddr, RegionKind};
            use crate::direct_map::Coverage;
            static COVERAGE: std::sync::OnceLock<Coverage> = std::sync::OnceLock::new();
            let coverage = COVERAGE.get_or_init(|| {
                // Synthetic full-capacity host map with one explicit hole.
                // Not the captured reference RAM map or an allocation ledger.
                let hole = 0x2000_0000;
                Coverage::from_boot_regions(
                    &[
                        MemoryRegion { start: PhysAddr(0), len: hole, kind: RegionKind::Ram },
                        MemoryRegion { start: PhysAddr(hole + 4096), len: super::super::RAM - hole - 4096, kind: RegionKind::Ram },
                    ],
                    &[],
                    super::super::RAM,
                ).expect("valid fixture RAM coverage")
            });
            coverage.contains(physical, length)
        }
"""
    else:
        substitutions["@DIRECT_MAP_COVERAGE@"] = ""
    for marker, value in substitutions.items():
        if fixture.count(marker) != 1:
            raise ValueError("Ambiguous fixture marker: " + marker)
        fixture = fixture.replace(marker, value)
    files["runtime-fixture.rs"] = fixture + '''
static EPOCH_PUBLICATIONS: AtomicU64 = AtomicU64::new(0);
pub struct MappingEpoch(AtomicU64);
impl MappingEpoch {
    pub const fn new(value: u64) -> Self { Self(AtomicU64::new(value)) }
    pub fn load(&self, order: Ordering) -> u64 { self.0.load(order) }
    pub fn store(&self, value: u64, order: Ordering) { self.0.store(value, order); }
    pub fn fetch_add(&self, value: u64, order: Ordering) -> u64 {
        let before = self.0.fetch_add(value, order);
        EPOCH_PUBLICATIONS.fetch_add(1, Ordering::Relaxed);
        before
    }
}
pub fn take_epoch_publications() -> u64 { EPOCH_PUBLICATIONS.swap(0, Ordering::Relaxed) }
'''
    if 'extern "C" fn x86_runtime_mapping_batch_run(' in runtime:
        files['runtime-fixture.rs'] += '''
pub fn run(owner: u64, physical: u64, pages: u64, old: u64, new: u64) -> u64 {
    x86_runtime_mapping_batch_run(owner, physical, pages, old, new)
}
'''
    table = address[address.index('#[cfg(target_arch = "aarch64")]'):
                    address.index('#[cfg(target_arch = "x86_64")]\npub const TABLE_PAGES_PER_PROCESS')]
    # Exercise x86 staging metadata on ARM/macOS hosts as well as x86/Linux.
    table = table.replace('target_arch = "aarch64"', 'any()').replace('target_arch = "x86_64"', 'all()')
    map_pages = function(address, "    pub fn map_pages(")
    extra_maps = function(address, "    pub fn map_table_run(") if "    pub fn map_table_run(" in address else ""
    diagnostic = function(arch, "pub fn trace_entry_error(")
    owner = address[address.index('#[cfg(target_arch = "x86_64")]\npub const TABLE_PAGES_PER_PROCESS'):]
    owner = owner.replace('target_arch = "x86_64"', 'all()')
    owner = owner.replace('    current: Option<', '    pub current: Option<')
    files["staging.rs"] = (
        "use crate::Errno;\n" + table + owner
        + "\nimpl ProcessSpace { pub fn test_owner(current: Option<crate::space::AddressSpace<'static>>) -> Self {"
        + "let mut owner = Self::new(); owner.current = current; owner.slot = 0; owner.pid = 1; owner } }\n"
        + '#[cfg(test)]\n#[path = "staging-cases.rs"]\nmod staging_tests;\n')
    staging_cases = (HERE / "page_map_staging_cases.rs").read_text()
    selector = "all()" if "static TABLE_SLOTS:" in address else "any()"
    files["staging-cases.rs"] = staging_cases.replace("cfg(boot_pool_plan)", f"cfg({selector})")
    resource = (selected_root / "crates/contracts/src/resource.rs").read_text()
    memory_region = resource[resource.rindex("#[derive", 0, resource.index("pub enum RegionKind")):
                             resource.index("impl MemoryRegion")]
    helper = selected_root / "crates/arch-x86_64/src/code_permissions.rs"
    if not helper.is_file():
        helper = ROOT / "crates/arch-x86_64/src/code_permissions.rs"
    files['code-permissions.rs'] = helper.read_text()
    files['user-layout.rs'] = (ROOT / 'crates/contracts/src/user_layout.rs').read_text()
    files['page_slots.rs'] = (ROOT / 'crates/posix/src/page_slots.rs').read_text()
    files['vm.rs'] = (ROOT / 'crates/posix/src/vm.rs').read_text()
    # The fixture loads vm.rs through #[path], which resolves its child here.
    files['free_ranges.rs'] = (ROOT / 'crates/posix/src/vm/free_ranges.rs').read_text()
    files['cow.rs'] = (ROOT / 'crates/posix/src/vm/cow.rs').read_text()
    files['shared-metadata.rs'] = (ROOT / 'crates/posix/src/shared_memory.rs').read_text()
    heap = (ROOT / 'kernel/src/desktop/memory/user_heap.rs').read_text()
    shared = (ROOT / 'kernel/src/desktop/user/shared_memory.rs').read_text()
    # Keep both production branches, including the Wayland alternative in
    # the larger heap selector. Only full-os is mapped to the host fixture.
    first_limit = heap.index('const ALLOCATIONS:')
    limits_start = heap.rindex('#[cfg(', 0, first_limit)
    heap_limits = heap[limits_start:heap.index('const TABLES:', first_limit)]
    if heap_limits.count('const ALLOCATIONS:') != 2 or heap_limits.count('feature = "full-os"') != 2:
        raise ValueError("Expected complementary full-OS heap allocation limits")
    heap_limits = heap_limits.replace('feature = "full-os"', 'feature = "cosmic-session"')
    # Compile the full-OS frame-release branch even in this host harness. Only
    # frame/grant/object effects are witnesses; VM, unmap, PTE and alias bodies
    # are production code. This does not replace the native memory probes.
    heap_unmap = function(heap, '    pub fn unmap_with_revoke(')
    heap_unmap += '\n' + function(heap, '    fn unmap_slot_with_revoke(')
    for signature in ('    fn free_allocation_slot(', '    fn store_allocation('):
        heap_unmap += '\n' + function(heap, signature)
    heap_unmap = heap_unmap.replace('#[cfg(feature = "full-os")]', '#[cfg(all())]')
    heap_unmap = heap_unmap.replace('#[cfg(not(feature = "full-os"))]', '#[cfg(any())]')
    shared_unmap = function(shared, '    fn unmap_with_revoke(')
    shared_clear_entries = function(shared, '    fn clear_entries(')
    extracted['shared_unmap_with_revoke'] = shared_unmap
    extracted['shared_clear_entries'] = shared_clear_entries
    files['revoke-order.rs'] = ((HERE / 'page_mapping_revoke_cases.rs').read_text()
        .replace('// @HEAP_LIMITS@', heap_limits)
        .replace('// @HEAP_UNMAP@', heap_unmap)
        .replace('// @SHARED_UNMAP@', shared_unmap + '\n' + shared_clear_entries))
    files["transactions.rs"] = '''#![allow(dead_code)]
extern crate self as cyxia_arch_x86_64;
extern crate self as cyxia_posix;
extern crate self as cyxia_contracts;
''' + capacity + '''
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Errno { Inval, Nodev, Io, Fault, Busy, Nomem, Access, Badf, Mfile, Overflow, Perm, Exist, Again }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysAddr(pub u64);
''' + memory_region + '''
#[path = "process-limits.rs"]
pub mod usermem;
#[path = "user-layout.rs"]
pub mod user_layout;
mod page_slots;
#[path = "vm.rs"]
pub mod vm;
#[path = "shared-metadata.rs"]
pub mod shared_metadata;
#[path = "revoke-order.rs"]
mod revoke_order;
mod shared_memory {
    pub static DROPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    pub fn drop_mapping(_: u64, _: bool) -> Result<(), crate::Errno> {
        for pa in [0x400000, 0x401000] {
            assert_eq!(crate::runtime_fixture::count(pa), 0, "shared object freed before PTE revoke");
        }
        DROPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}
mod os {
    pub fn reserve_pool(_: u64) -> Result<crate::PhysAddr, crate::Errno> { Err(crate::Errno::Nodev) }
}
pub const HIGH: u64 = 0xffff800000000000;
// Host-only output capture. This does not emulate UART or AP ownership.
std::thread_local! {
    static HOST_DIAGNOSTICS: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}
fn log(payload: &[u8]) {
    HOST_DIAGNOSTICS.with(|bytes| bytes.borrow_mut().extend_from_slice(payload));
}
#[path = "space-runtime-enabled.rs"]
pub mod space;
#[path = "code-permissions.rs"]
pub mod code_permissions;
#[path = "runtime-fixture.rs"]
mod runtime_fixture;
#[path = "staging.rs"]
mod staging;
mod process_arch {
    pub fn now_ns() -> u64 { 0 }
    pub fn publish_code(address: u64, length: usize) -> Result<(), crate::Errno> {
        crate::runtime_fixture::publish_code_fixture(address, length)
    }
''' + diagnostic + '''
}
mod machine {
    pub mod runtime {
        pub use crate::runtime_fixture::{is_user_code_writable, seal_user_code, unseal_user_code};
        pub fn kernel_mappings() -> &'static crate::space::KernelMappings {
            static KERNEL: std::sync::OnceLock<crate::space::KernelMappings> = std::sync::OnceLock::new();
            KERNEL.get_or_init(|| crate::space::KernelMappings::new([0; 256], crate::runtime_fixture::RAM).unwrap())
        }
    }
}
mod production_process_arch {
    use crate::Errno;
    use crate::process_arch::trace_entry_error;
''' + wrappers + '''
}
'''
    if "contains_direct_range" in runtime:
        files["transactions.rs"] += '\n#[path = "direct-map.rs"]\nmod direct_map;\n'
    files["transactions.rs"] += "\nconst DIRECT_MAP_COVERAGE_ENABLED: bool = " + (
        "true" if "contains_direct_range" in runtime else "false"
    ) + ";\n"
    files["cases.rs"] = (HERE / "page_map_batch_cases.rs").read_text()
    if "contains_direct_range" in runtime:
        files["cases.rs"] += """
#[test]
fn runtime_batch_direct_map_hole_denies_new_admission_without_losing_old_removal() {
    let _lock = runtime::TEST.lock().unwrap();
    runtime::reset();
    let hole = 0x2000_0000;
    let saved_phase = runtime::stored_phase(hole);
    runtime::phase(hole, Phase::StableWritable);
    runtime::set_count(hole, 0);
    assert!(!runtime::is_user_code_writable(0));
    assert!(!runtime::is_user_code_writable(hole));
    assert!(!runtime::single_change(hole, 0, 3));
    assert_eq!(runtime::count(hole), 0);
    runtime::set_count(hole, 1 | (1 << 20));
    assert!(runtime::single_change(hole, 3, 0));
    assert_eq!(runtime::count(hole), 0);
    assert_eq!(runtime::stored_phase(hole), Phase::StableWritable);
    runtime::clear_observations();
    assert_eq!(unsafe { runtime::seal_user_code(hole - 4096, 8192) }, Err(Error::Address));
    assert_eq!(unsafe { runtime::unseal_user_code(hole - 4096, 8192) }, Err(Error::Address));
    assert_eq!(runtime::operations(), (0, 0));
    assert_eq!(runtime::locks(), (0, 0));
    runtime::phase(hole, saved_phase);
}
"""
    if 'pub fn map_table_run(' in space:
        files['cases.rs'] += '\n' + (HERE / 'page_map_run_cases.rs').read_text()
    files['cases.rs'] += '\n' + (HERE / 'page_retire_cases.rs').read_text()
    files['cases.rs'] += '\n' + (HERE / 'page_alias_counter_cases.rs').read_text()
    files['cases.rs'] += '\n' + (HERE / 'page_space_reuse_cases.rs').read_text()
    identity = {
        "source_sha256": {name: digest(text) for name, text in sources.items()},
        "helper_sha256": hashlib.sha256(helper.read_bytes()).hexdigest(),
        "helper_source_path": str(helper),
        "extracted_sha256": {name: digest(text) for name, text in extracted.items()},
        "staging_sha256": {"PageTable": digest(table), "ProcessSpace": digest(owner), "ProcessSpace.map_pages": digest(map_pages)},
        "diagnostic_sha256": digest(diagnostic),
        "diagnostic_sink": "host-only thread-local bytes; no UART or AP ownership emulation",
        "generated_sha256": {name: digest(text) for name, text in files.items()},
        "platform_adaptation": "space.rs runtime selector -> feature runtime; mapping epoch atomic observed; x86 staging cfg selected on host",
        "runtime_branches_enabled": True,
        "hardware_tlb_exercised": False,
        "guest_execution": False,
    }
    return files, identity


def bounded(command, environment):
    process = subprocess.Popen(command, cwd=ROOT, env=environment, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               start_new_session=True)
    try:
        output, _ = process.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        output, _ = process.communicate(timeout=5)
        raise AssertionError("Host harness exceeded 30 seconds: " + output)
    return process.returncode, output


def assert_exact_runtime_batch_result(output, expected):
    """Require one complete libtest run with the exact requested case count."""
    starts = re.findall(r"(?m)^running (\d+) tests?\r?$", output)
    summaries = re.findall(r"(?m)^test result: ([^\r\n]+)\r?$", output)
    if starts != [str(expected)] or len(summaries) != 1:
        raise AssertionError("Unexpected Rust test run count or summary: " + output)
    summary = re.fullmatch(
        r"ok\. (\d+) passed; (\d+) failed; (\d+) ignored; "
        r"(\d+) measured; (\d+) filtered out; finished in [0-9]+(?:\.[0-9]+)?s",
        summaries[0],
    )
    if summary is None or tuple(map(int, summary.groups()[:4])) != (expected, 0, 0, 0):
        raise AssertionError("Unexpected Rust test result: " + output)


class RuntimeBatchResultTests(unittest.TestCase):
    def test_capacity_declarations_follow_production_and_reject_ambiguous_input(self):
        for n in (7, 8, 9):
            source = (f"pub const BOOT_CPUS: usize = {n};\n"
                      "pub const CPU_CAPACITY: usize = BOOT_CPUS;")
            self.assertEqual(cpu_capacity_declarations(source), source)
            with self.assertRaises(ValueError):
                cpu_capacity_declarations(source + "\n" + source)
            with self.assertRaises(ValueError):
                cpu_capacity_declarations(source.splitlines()[0])
        self.assertEqual(runtime_declaration(
            "const CPUS: usize = cyxia_contracts::CPU_CAPACITY;", "CPUS"),
            "const CPUS: usize = cyxia_contracts::CPU_CAPACITY;")

    def test_capacity_projection_binds_actual_source(self):
        files, identity = production_files()
        path = "crates/contracts/src/platform.rs"
        platform = (ROOT / path).read_text()
        capacity = cpu_capacity_declarations(platform)
        runtime = (ROOT / "kernel/src/arch/x86_64/runtime.rs").read_text()
        alias = runtime_declaration(runtime, "CPUS")
        self.assertEqual(identity["source_sha256"][path], digest(platform))
        self.assertEqual(identity["extracted_sha256"]["cpu_capacity_declarations"], digest(capacity))
        self.assertEqual(identity["extracted_sha256"]["runtime_cpus"], digest(alias))
        self.assertIn(capacity, files["transactions.rs"])
        self.assertIn(alias, files["runtime-fixture.rs"])

    def test_shared_revoke_projection_binds_actual_clear_entries(self):
        files, identity = production_files()
        shared = (ROOT / 'kernel/src/desktop/user/shared_memory.rs').read_text()
        generated = files['revoke-order.rs']
        for signature, label in (('    fn unmap_with_revoke(', 'shared_unmap_with_revoke'),
                                 ('    fn clear_entries(', 'shared_clear_entries')):
            body = function(shared, signature)
            self.assertEqual(identity['extracted_sha256'][label], digest(body))
            self.assertEqual(generated.count(body), 1)
        self.assertIn('self.clear_entries(m);', generated)
        self.assertNotIn('// @SHARED_UNMAP@', generated)

    def test_exact_count_rejects_partial_extra_and_ambiguous_results(self):
        good = ("running 72 tests\n"
                "test result: ok. 72 passed; 0 failed; 0 ignored; "
                "0 measured; 9 filtered out; finished in 0.00s\n")
        assert_exact_runtime_batch_result(good, 72)
        for bad in (
            good.replace("72", "172"),
            good.replace("running 72", "running 71"),
            good.replace("72 passed", "71 passed"),
            good.replace("0 ignored", "1 ignored"),
            good.replace("0 failed", "1 failed"),
            good.replace("0 measured", "1 measured"),
            good.replace("ok.", "FAILED."),
            good + good,
            good.splitlines()[0],
            good.splitlines()[1],
        ):
            with self.subTest(output=bad):
                with self.assertRaises(AssertionError):
                    assert_exact_runtime_batch_result(bad, 72)


class PageMapBatchTransactions(unittest.TestCase):
    def test_actual_runtime_alias_batches_and_partial_failures(self):
        files, identity = production_files()
        environment = env()
        compiler = shutil.which("rustc", path=environment["PATH"])
        self.assertIsNotNone(compiler, "Repository Rust toolchain is required on PATH")
        LOCK.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="cyxia-map-batch-") as temporary, native_lease(LOCK):
            idle_native_host()
            temporary = Path(temporary)
            for name, content in files.items():
                (temporary / name).write_text(content)
            (temporary / "source-identity.json").write_text(json.dumps(identity, indent=2) + "\n")
            binary = temporary / "batch-tests"
            expected = sum(files[name].count('fn runtime_batch_') for name in
                           ('cases.rs', 'staging-cases.rs', 'revoke-order.rs'))
            self.assertGreaterEqual(expected, 32)
            for feature in (None, "cosmic-session", "v0303-browser-wayland-selftest"):
                with self.subTest(feature=feature):
                    flags = ["--cfg", f'feature="{feature}"'] if feature else []
                    compiled, output = bounded(
                        [compiler, "--edition=2024", "--test", "--cfg", 'feature="runtime"',
                         *flags, "-Dwarnings", str(temporary / "transactions.rs"), "-o", str(binary)], environment)
                    self.assertEqual(compiled, 0, output)
                    # The helper's nine embedded tests are covered by its own suite.
                    ran, output = bounded([str(binary), "runtime_batch_", "--test-threads=1"], environment)
                    self.assertEqual(ran, 0, output)
                    assert_exact_runtime_batch_result(output, expected)


if __name__ == "__main__":
    unittest.main()
