"""Run actual native Tables/fixed tables with canonical Ledger and TableBudget.

Sparse host mmap backs HIGH+PA bytes, never physical allocation authority. CPU
state, direct-alias descriptors and window/TLBI effects are explicit host seams.
The full Backing layout, real PageAliases read/write methods, shared window
path validation, window predicates and Entry methods execute; native asm does
not. Linker symbols/physical-address translation and for_page remain seams.
Requires the pinned absolute RUSTC and cached Cargo dependencies; no network.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import block, declaration

ROOT = Path(__file__).resolve().parents[2]
TABLES = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_vm/tables.rs"
WINDOW = ROOT / "kernel/src/arch/aarch64/table_window.rs"
WINDOW_PATH = WINDOW.with_name("window_path.rs")
MAINTENANCE = WINDOW.with_name("window_maintenance.rs")
MAINTENANCE_ARCH = WINDOW.with_name("window_maintenance_arch.rs")
MAINTENANCE_ASM = WINDOW.with_name("window_maintenance.S")
COPY_WINDOW = WINDOW.with_name("copy_window.rs")
ALIASES = WINDOW.with_name("kernel_address.rs")
SMP = WINDOW.with_name("smp.rs")
NATIVE = TABLES.parent.with_suffix(".rs")
SERVICES = NATIVE.with_name("task_services.rs")
BUSINESS = NATIVE.parent.with_suffix(".rs")
FIXED = NATIVE.with_name("fixed_tables.rs")
FILE_OWNER = NATIVE.with_name("file_owner.rs")
TRAP = BUSINESS.with_name("signed_exec_trap.rs")
RESIDENT = BUSINESS.with_name("signed_resident.rs")
USER = ROOT / "crates/arch-aarch64/src/user.rs"
TEMPLATE = Path(__file__).with_name("chromium_page_tables_harness.rs.in")
SHARED_PROBE = TEMPLATE.with_name("native_group_shared_memory.rs.in")
NATIVE_BACKING = TABLES.with_name("backing.rs")
OBSERVER = """
// Host-test observer only: the production module above is a verbatim snapshot.
// No state change, allocation, authority check or cleanup is replaced here.
pub(super) fn observe_frames(tables: &Tables) -> Vec<Frame> {
    tables.nodes.iter().flatten().map(|node| node.frame).collect()
}
pub(super) fn observe_nodes(tables: &Tables) -> Vec<(u8, u16, u16, Frame)> {
    tables.nodes.iter().flatten().map(|node| match node.key {
        Key::Middle { root } => (2, root, 0, node.frame),
        Key::Leaf { root, middle } => (3, root, middle, node.frame),
    }).collect()
}
"""
PATH_OBSERVER = """
// Host observer: construct an explicit boot-linker path, then execute the
// unchanged production validator. No check or page read is substituted.
pub(crate) unsafe fn observe_validate(root: u64, middle: u64, leaf: u64)
    -> Result<(), Error>
{
    unsafe { observe_path(root, middle, leaf).validate() }
}
pub(crate) fn observe_entry(root: u64, middle: u64, leaf: u64, index: usize)
    -> Result<usize, Error>
{
    observe_path(root, middle, leaf).entry(index).map(|p| p as usize)
}
fn observe_path(root: u64, middle: u64, leaf: u64) -> Path {
    Path {
        root, middle, leaf,
        bridge: root.wrapping_add(3 * PAGE_SIZE),
        maintenance: root.wrapping_add(4 * PAGE_SIZE),
        maintenance_middle: root.wrapping_add(5 * PAGE_SIZE),
        maintenance_leaf: root.wrapping_add(6 * PAGE_SIZE),
    }
}
"""

# Frozen c486ce3 validator: differential checks below run this and the current
# production validator over the same real Tables/Ledger state. The only added
# instrumentation counts calls; no descriptor read or validation is replaced.
LEGACY_TREE_VALIDATOR = r'''
impl Tables<'_> {
    fn review_legacy_validate_tree(&self) -> Result<(), SvcError> {
        self.active()?;
        if self.nodes.iter().flatten().any(|node| !self.key_valid(node.key)) {
            return Err(SvcError::Conflict);
        }
        let mut reached = 0;
        for root in self.root_slots() {
            let Some(parent) = self.middle(root)? else { continue; };
            reached += 1;
            for middle in 0..ENTRIES as u16 {
                let key = Key::Leaf { root, middle };
                if !self.key_valid(key) {
                    if read_table(parent.address, middle as usize)? != 0 || self.find(key)?.is_some() {
                        return Err(SvcError::Conflict);
                    }
                } else if self.leaf_frame(root, middle, parent)?.is_some() {
                    reached += 1;
                }
            }
        }
        if reached != self.nodes.iter().flatten().count() { return Err(SvcError::Conflict); }
        Ok(())
    }
}
static REVIEW_FIND_CALLS: AtomicUsize = AtomicUsize::new(0);
static REVIEW_ROOT_READS: AtomicUsize = AtomicUsize::new(0);
'''

TREE_VALIDATION_CASES = r'''
#[cfg(test)]
mod tree_validation_regression {
    use super::*;

    fn measured(t: &Tables, legacy: bool) -> (usize, usize) {
        REVIEW_FIND_CALLS.store(0, Ordering::Relaxed);
        REVIEW_ROOT_READS.store(0, Ordering::Relaxed);
        if legacy { t.review_legacy_validate_tree() } else { t.validate_tree() }.unwrap();
        (REVIEW_FIND_CALLS.load(Ordering::Relaxed), REVIEW_ROOT_READS.load(Ordering::Relaxed))
    }
    fn rejected_by_both(t: &Tables, case: &str) {
        let old = t.review_legacy_validate_tree();
        let current = t.validate_tree();
        assert!(old.is_err(), "legacy validator must actually reject {case}");
        assert_eq!(current, old, "same exact refusal for {case}");
        assert_eq!(t.validate_expected_leaves(|_, _| Ok(())), old,
            "table images retain every parent/owner refusal for {case}");
    }
    fn middle_slot(t: &Tables, root: u16) -> usize {
        t.nodes.iter().position(|n| n.as_ref().is_some_and(|n| n.key == Key::Middle { root })).unwrap()
    }
    fn leaf_slot(t: &Tables, root: u16, middle: u16) -> usize {
        t.nodes.iter().position(|n| n.as_ref().is_some_and(|n| n.key == Key::Leaf { root, middle })).unwrap()
    }

    #[test]
    fn empty_browser_tree_bounds_node_lookups() {
        fixture_at(BASE, AnonymousGeometry::BrowserTrial256GiBV1, None, 123, |space, ledger, budget, account| {
            let inventory = ledger.inventory().unwrap();
            let mut t = empty(space, ledger, budget, account);
            let old = measured(&t, true);
            let current = measured(&t, false);
            assert_eq!(old, (256, 256));
            assert_eq!(current, (0, 0), "empty roots use one bounded provenance scan without per-slot owner lookup");
            assert_eq!(ledger.inventory().unwrap(), inventory);
            t.retire(ledger, budget).unwrap();
        });
    }

    #[test]
    fn sparse_browser_tree_bounds_lookups_by_registered_nodes() {
        fixture_at(BASE, AnonymousGeometry::BrowserTrial256GiBV1, None, 123, |space, ledger, budget, account| {
            let inventory = ledger.inventory().unwrap();
            let mut t = empty(space, ledger, budget, account);
            let last = space.layout.anonymous.unwrap().pages() - 1;
            for page in [0, 512, 1 << 18, last] { grow(&mut t, ledger, budget, page, 1).unwrap(); }
            let old = measured(&t, true);
            let current = measured(&t, false);
            assert_eq!(old, (256 + 3 * 512, 256));
            assert_eq!(current, (3 + 2 * 4, 3 + 4),
                "lookup count depends on the three middles/four leaves, not empty slots");
            assert_eq!(t.validate_leaves(|_| Ok(0)), Ok(()));
            t.retire(ledger, budget).unwrap();
            assert_eq!(ledger.inventory().unwrap(), inventory);
        });
    }

    #[test]
    fn old_and_new_reject_exact_invalid_tree_states() {
        fixture_at(BASE, AnonymousGeometry::BrowserTrial256GiBV1, None, 123, |space, ledger, budget, account| {
            let inventory = ledger.inventory().unwrap();
            let mut t = empty(space, ledger, budget, account);
            for page in [0, 512, 1 << 18] { grow(&mut t, ledger, budget, page, 1).unwrap(); }
            let root = (BASE >> 30) as u16;
            let m0 = middle_slot(&t, root); let m1 = middle_slot(&t, root + 1);
            let l0 = leaf_slot(&t, root, 0); let l1 = leaf_slot(&t, root, 1);
            let parent = t.nodes[m0].as_ref().unwrap().frame;
            let other_parent = t.nodes[m1].as_ref().unwrap().frame;
            let leaf = t.nodes[l0].as_ref().unwrap().frame;
            assert_eq!(t.review_legacy_validate_tree(), Ok(()));
            assert_eq!(t.validate_tree(), Ok(()));

            for index in [root as usize + 2, *t.root_slots().end() as usize] {
                set_word(t.root, index, 0x123003);
                rejected_by_both(&t, "unregistered root link, including the last scanned slot");
                set_word(t.root, index, 0);
            }
            let root_word = word(t.root, root as usize);
            for bad in [0, root_word ^ 1, root_word | (1 << 53)] {
                set_word(t.root, root as usize, bad);
                rejected_by_both(&t, "missing or malformed registered root descriptor");
            }
            set_word(t.root, root as usize, root_word);

            set_word(parent.address, 2, leaf.address | 3);
            rejected_by_both(&t, "unregistered nonzero middle link");
            set_word(parent.address, 2, 0);
            let leaf_word = word(parent.address, 0);
            for bad in [0, leaf_word ^ 1, leaf_word | (1 << 53)] {
                set_word(parent.address, 0, bad);
                rejected_by_both(&t, "missing or malformed registered leaf descriptor");
            }
            set_word(parent.address, 0, leaf_word);

            // Preserve the global number of links while moving one across
            // parents. Per-parent coverage and exact link checks must reject.
            set_word(parent.address, 0, 0);
            set_word(other_parent.address, 2, leaf_word);
            rejected_by_both(&t, "same total but wrong parent");
            set_word(other_parent.address, 2, 0);
            set_word(parent.address, 0, leaf_word);

            let middle_key = t.nodes[m1].as_ref().unwrap().key;
            t.nodes[m1].as_mut().unwrap().key = Key::Middle { root };
            rejected_by_both(&t, "duplicate middle key");
            t.nodes[m1].as_mut().unwrap().key = Key::Middle { root: 512 };
            rejected_by_both(&t, "out-of-range middle key");
            t.nodes[m1].as_mut().unwrap().key = middle_key;
            let leaf_key = t.nodes[l1].as_ref().unwrap().key;
            t.nodes[l1].as_mut().unwrap().key = Key::Leaf { root, middle: 0 };
            rejected_by_both(&t, "duplicate leaf key");
            t.nodes[l1].as_mut().unwrap().key = Key::Leaf { root, middle: 512 };
            rejected_by_both(&t, "out-of-range leaf key");
            t.nodes[l1].as_mut().unwrap().key = leaf_key;

            let detached = t.nodes[m0].take();
            rejected_by_both(&t, "orphan leaf without its registered middle");
            t.nodes[m0] = detached;
            let middle_parent = t.nodes[m0].as_ref().unwrap().parent;
            t.nodes[m0].as_mut().unwrap().parent = Parent::Root { root: t.root + PAGE as u64, index: root };
            rejected_by_both(&t, "wrong root parent");
            t.nodes[m0].as_mut().unwrap().parent = middle_parent;
            let leaf_parent = t.nodes[l0].as_ref().unwrap().parent;
            t.nodes[l0].as_mut().unwrap().parent = Parent::Managed { frame: parent, index: 1 };
            rejected_by_both(&t, "wrong parent index");
            t.nodes[l0].as_mut().unwrap().parent = Parent::Root { root: t.root, index: root };
            rejected_by_both(&t, "wrong parent level");
            t.nodes[l0].as_mut().unwrap().parent = Parent::Managed {
                frame: Frame { handle: other_parent.handle, address: parent.address }, index: 0 };
            rejected_by_both(&t, "same parent address with a different canonical handle");
            t.nodes[l0].as_mut().unwrap().parent = leaf_parent;

            t.nodes[l0].as_mut().unwrap().frame = parent;
            set_word(parent.address, 0, parent.address | 3);
            rejected_by_both(&t, "leaf reuses its parent frame");
            t.nodes[l0].as_mut().unwrap().frame = leaf;
            set_word(parent.address, 0, leaf_word);
            for frame in [parent, leaf] {
                set_alias(frame.address, frame.address | DIRECT_FLAGS);
                rejected_by_both(&t, "writable table alias");
                set_alias(frame.address, frame.address | TABLE_RO_FLAGS);
            }
            t.state = State::Retired;
            rejected_by_both(&t, "retired owner");
            t.state = State::Published;
            let binding = t.binding;
            t.binding = OwnerBinding::new(space.actor, OWNER, space.root(), u16::from(space.asid), 56).unwrap();
            rejected_by_both(&t, "owner ASID generation mismatch");
            t.binding = binding;
            assert_eq!(t.validate_leaves(|_| Ok(0)), Ok(()));
            t.retire(ledger, budget).unwrap();
            assert_eq!(ledger.inventory().unwrap(), inventory);
        });
    }
}
'''


LEAF_IMAGE_CASES = r'''
#[cfg(test)]
mod leaf_image_regression {
    use super::*;

    fn validate(t: &Tables, records: &[(u64, u64)]) -> Result<(usize, usize), SvcError> {
        let mut images = 0;
        let mut visits = 0;
        t.validate_expected_leaves(|base, expected| {
            images += 1;
            assert!(expected.iter().all(|word| *word == 0), "each table starts with an empty image");
            for &(page, descriptor) in records {
                visits += 1;
                let address = t.header.region.page_address(page).unwrap();
                if let Some(offset) = address.checked_sub(base).filter(|offset| *offset < (ENTRIES * PAGE) as u64) {
                    expected[(offset / PAGE as u64) as usize] = descriptor;
                }
            }
            Ok(())
        })?;
        Ok((images, visits))
    }

    #[test]
    fn complete_images_preserve_every_leaf_and_tree_check() {
        fixture_at(BASE, AnonymousGeometry::BrowserTrial256GiBV1, None, 123, |space, ledger, budget, account| {
            let inventory = ledger.inventory().unwrap();
            let mut t = empty(space, ledger, budget, account);
            assert_eq!(validate(&t, &[]), Ok((0, 0)));
            // A registered data table is not required to expose a hidden
            // root link. The complete parent validator must still run.
            let unknown_root = (BASE >> 30) as usize + 1;
            set_word(t.header.root, unknown_root, 0x123003);
            assert_eq!(validate(&t, &[]), Err(SvcError::Conflict), "unregistered subtree cannot be hidden by an empty image walk");
            set_word(t.header.root, unknown_root, 0);
            let last = space.layout.anonymous.unwrap().pages() - 1;
            let records = [(0, 0x123003), (510, 0), (511, 0x234003), (512, 0x345003), (last, 0x456003)];
            for &(page, descriptor) in &records {
                grow(&mut t, ledger, budget, page, 1).unwrap();
                if descriptor != 0 {
                    t.with_leaf(ledger, page, |_, entry| entry.compare_replace(0, descriptor)).unwrap();
                }
            }
            assert_eq!(validate(&t, &records), Ok((3, 15)), "one canonical image per retained L3, including first/last slots and distant roots");
            // Missing/mismatched recorded words and extra words are each
            // rejected without allocating or changing canonical custody.
            for &(page, original) in &records {
                let bad = if original == 0 { 0x567003 } else { 0 };
                t.with_leaf(ledger, page, |_, entry| entry.compare_replace(original, bad)).unwrap();
                assert_eq!(validate(&t, &records), Err(SvcError::Conflict), "every zero and nonzero expected descriptor must be compared");
                t.with_leaf(ledger, page, |_, entry| entry.compare_replace(bad, original)).unwrap();
            }
            t.with_leaf(ledger, 511, |_, entry| entry.compare_replace(0x234003, 0x234001)).unwrap();
            assert_eq!(validate(&t, &records), Err(SvcError::Conflict), "descriptor equality is stronger than presence");
            t.with_leaf(ledger, 511, |_, entry| entry.compare_replace(0x234001, 0x234003)).unwrap();
            t.with_leaf(ledger, 509, |_, entry| entry.compare_replace(0, 0x678003)).unwrap();
            assert_eq!(validate(&t, &records), Err(SvcError::Conflict), "untracked nonzero PTE must not escape the image comparison");
            t.with_leaf(ledger, 509, |_, entry| entry.compare_replace(0x678003, 0)).unwrap();
            assert_eq!(t.validate_expected_leaves(|_, _| Err(SvcError::Busy)), Err(SvcError::Busy));
            assert_eq!(validate(&t, &records), Ok((3, 15)));
            for &(page, descriptor) in &records {
                if descriptor != 0 {
                    t.with_leaf(ledger, page, |_, entry| entry.compare_replace(descriptor, 0)).unwrap();
                }
            }
            t.retire(ledger, budget).unwrap();
            assert_eq!(ledger.inventory().unwrap(), inventory);
        });
    }
}
'''


def digest(value):
    return hashlib.sha256(value).hexdigest()


def input_hashes():
    files = [TABLES, WINDOW, WINDOW_PATH, MAINTENANCE, MAINTENANCE_ARCH, MAINTENANCE_ASM,
             COPY_WINDOW, ALIASES, SMP, FIXED, FILE_OWNER, TRAP, RESIDENT,
             NATIVE, TABLES.parent / "pool.rs", NATIVE.parent / "task_services/root_provenance.rs",
             SERVICES, BUSINESS, BUSINESS.with_name("service_placement.rs"),
             TEMPLATE, SHARED_PROBE, NATIVE_BACKING, Path(__file__),
             Path(__file__).with_name("test_chromium_native_vm.py"), ROOT / "Cargo.toml",
             ROOT / "Cargo.lock", ROOT / "rust-toolchain.toml",
             ROOT / "crates/arch-aarch64/src/entry.S", ROOT / "crates/arch-aarch64/src/vectors.S"]
    for name in ("kernel-core", "arch-aarch64", "contracts", "platform-virt", "control-model"):
        folder = ROOT / "crates" / name
        files.extend(folder.rglob("*.rs"))
        files.append(folder / "Cargo.toml")
    return {str(path.relative_to(ROOT)): digest(path.read_bytes()) for path in sorted(set(files))}


def atomic_array_static(source, name):
    """Extract an exact native static, including a rustfmt-wrapped initializer."""
    header = rf"(?m)^static {re.escape(name)}:"
    if len(re.findall(header, source)) != 1:
        raise AssertionError(f"expected exactly one static declaration: {name}")
    pattern = (
        header + r"[ \t]*\[AtomicU64;[ \t]*[A-Z_][A-Z_0-9]*\][ \t]*="
        r"[ \t]*(?:\r?\n[ \t]+)?\[const \{ AtomicU64::new\(0\) \};"
        r"[ \t]*[A-Z_][A-Z_0-9]*\];[ \t]*$"
    )
    matches = re.findall(pattern, source)
    if len(matches) != 1:
        raise AssertionError(f"unsupported static declaration shape: {name}")
    return matches[0]


def harness_source(module_path, fixed_path, window_path, alias_source=None, business_source=None):
    native, business, services, window, aliases, smp, file_owner = (
        p.read_text() for p in (NATIVE, BUSINESS, SERVICES, WINDOW, ALIASES, SMP, FILE_OWNER))
    aliases = aliases if alias_source is None else alias_source
    business = business if business_source is None else business_source
    trap, user = TRAP.read_text(), USER.read_text()
    page = re.search(r"#\[repr\(C, align\(4096\)\)\]\nstruct Page\(\[u64; 512\]\);", smp).group(0)
    replacements = {
        "// ACTUAL_TABLES_PATH": "#[path = " + json.dumps(str(module_path)) + "]",
        "// ACTUAL_FIXED_PATH": "#[path = " + json.dumps(str(fixed_path)) + "]",
        "// ACTUAL_WINDOW_PATH": "#[path = " + json.dumps(str(window_path)) + "]",
        "// ACTUAL_PAGE_ALIASES": block(aliases, "pub(crate) struct PageAliases {", True),
        "// ACTUAL_ALIAS_READ_WRITE": "\n".join(block(aliases, sig) for sig in (
            "pub(crate) unsafe fn read(self)", "pub(crate) unsafe fn write(self,")),
        "// ACTUAL_PARENT_CONSTANTS": "\n".join([
            *(declaration(business, name) for name in (
                "PAGE", "IMAGE_BYTES", "BUSINESS_CORES", "BUSINESS_RECORDS", "CLOSED",
                "BUSINESS_FAULT")),
            block(business, "fn business_record("),
            block(business, "pub(super) fn record_slot("),
            # Only the signed grant bytes and enclosing module depth are fixtures.
            "#[path = " + json.dumps(str(BUSINESS.with_name("service_placement.rs")))
            + "] mod service_placement;",
            "const GRANTS: &[u8; 32] = &{ let mut grant = [0; 32]; grant[24] = 2; grant };",
            declaration(services, "GROUP_SLOT").replace("super::super::service_placement::",
                                                         "service_placement::"),
            *(declaration(services, name).replace("pub(in super::super) ", "")
              for name in ("GROUP_CPU", "OWNER_ASID")),
            *(declaration(native, name) for name in ("DIRECT_FLAGS", "MAX_PAGES")),
            declaration(native, "TABLE_PATH_SLOTS"),
            declaration(native, "CAPACITY_PROFILE"), declaration(native, "REGION_SLOTS"),
            "mod settlement { pub(super) fn slot_occupied(_: usize) -> bool { false } }",
            block(business, "pub(super) fn cpu0_settlement_busy("),
        ]),
        "// ACTUAL_UNIFIED_SLOTS": (
            "#[path = "
            + json.dumps(str(BUSINESS.with_suffix("") / "unified_slots.rs"))
            + "]\n    mod unified_slots;"
        ),
        "// ACTUAL_PARENT_LAYOUTS": "\n".join([
            page, block(smp, "impl Page {"),
            block(business, "struct Backing {", True), block(business, "impl Backing {"),
            block(business, "pub(super) struct Layout {", True),
            block(services, "struct Space {", True),
            "impl Space {\n" + block(services, "fn root(self)") + "\n}",
        ]),
        "// ACTUAL_CHILD_CONSTANTS": "\n".join(declaration(services, name)
                                                  for name in ("CHILD_ID", "CHILD_ASID")),
        "// ACTUAL_FILE_CONSTANTS": "\n".join([
            re.search(r"(?m)^pub\(super\) use .*::CPU;", file_owner).group(0),
            declaration(file_owner, "ASID"),
        ]),
        "// ACTUAL_EXECUTION_ROUTINES": "\n".join([
            atomic_array_static(business, "ACTIVE"),
            atomic_array_static(business, "STOPPED_ROOTS"),
            declaration(business, "CPU0_GENERAL_RECORD"),
            declaration(business, "TRACKED_CPUS"),
            atomic_array_static(business, "TRACKED_ACTIVE"),
            atomic_array_static(business, "TRACKED_STOPPED"),
            block(business, "struct Stopped {"),
            block(business, "pub(super) fn is_live_epoch("),
            block(business, "pub(crate) fn verify_captured_root("),
            block(business, "fn consume_captured_root("),
            block(business, "pub(super) fn tracked_cpu0_stop_pending("),
            block(business, "fn entry_mailboxes("),
            block(business, "pub(in super::super) fn tracked_entry_active(").replace("pub(in super::super)", "pub(crate)"),
            block(business, "pub(in super::super) fn verify_tracked_capture(").replace("pub(in super::super)", "pub(crate)"),
            block(business, "pub(in super::super) fn cpu0_business_entry_active(").replace(
                "pub(in super::super)", "pub(crate)"),
            block(business, "pub(super) fn cpu0_entry_quiescent("),
            block(business, "fn with_fixed_table_ledger<T>("),
            block(business, "fn enter("),
            block(business, "fn entry_fault("),
            block(business, "fn on_signed_cpu("),
            block(business, "fn enter_tracked("),
        ]),
        "// ACTUAL_OWNER_ENTER_STOP": "\n".join([
            block(services, "pub(super) fn observe_owner_enter("),
            block(services, "pub(super) fn observe_owner_enter_diagnosed("),
            block(services, "pub(super) fn observe_owner_stopped("),
        ]),
        "// ACTUAL_ENTRY_ROUTING": block(smp, "fn verify_business_trap(")
            .replace("super::ExceptionFrame", "ExceptionFrame").replace("production::signed_business::", ""),
        "// ACTUAL_ROLE_VERIFY": "\n".join([
            declaration(RESIDENT.read_text(), "CAPTURED"),
            declaration(RESIDENT.read_text(), "FATAL_ROLE_CONTEXT"),
            block(RESIDENT.read_text(), "pub(super) fn role_entry_pending("),
            block(RESIDENT.read_text(), "fn take_role_capture("),
            block(RESIDENT.read_text(), "fn claim_role_entry(").replace("signed_business::", "super::"),
            block(RESIDENT.read_text(), "pub(super) fn verify_captured_role(")
                .replace("signed_business::", "super::"),
        ]),
        "// ACTUAL_USER_CONTEXT": "\n".join([
            block(user, "pub struct Context {", True), block(user, "impl Context {"),
        ]),
        "// ACTUAL_EXECUTION_TYPE": "\n".join([
            block(trap, "pub(super) enum Return {"),
            block(trap, "pub(super) struct Execution {", True),
        ]),
        "// ACTUAL_EXECUTION_RETURN_HANDLER": block(trap, "pub(super) fn handle_return("),
        "// ACTUAL_FRAME": block(native, "struct Frame {", True),
        "// ACTUAL_FRAME_FOR": block(native, "fn frame_for("),
        "// ACTUAL_MANAGED": block(native, "fn managed<"),
        "// ACTUAL_POOL_KEYS": "\n".join([
            declaration((TABLES.parent / "pool.rs").read_text(), "TABLE_ACCOUNTS"),
            block((TABLES.parent / "pool.rs").read_text(), "pub(in super::super) struct AddressSpaceKey", True),
            block((TABLES.parent / "pool.rs").read_text(), "impl AddressSpaceKey"),
            # Slot minting is a host fixture seam; the key type stays exact.
            "pub(super) fn fixture_key_at(slot: u16) -> AddressSpaceKey { AddressSpaceKey { slot, generation: 1 } }",
        ]).replace("pub(in super::super)", "pub(super)"),
        "// ACTUAL_ROOT_PROVENANCE": '#[path = ' + json.dumps(str(NATIVE.parent / "task_services/root_provenance.rs")) + ']\nmod root_provenance;\nuse root_provenance::RootProvenance;',
        "// ACTUAL_VM_SERVICE_ERROR": block(services, "fn vm_service_error("),
        "// ACTUAL_WINDOW_CONSTANTS": "\n".join(
            declaration(window, name) for name in ("PAGE_MASK", "ENTRIES", "NON_GLOBAL", "DAIF_MASK", "TCR_A1")),
        "// ACTUAL_WINDOW_HELPERS_AND_ENTRY": "\n".join([
            *(block(window, sig) for sig in (
                "fn descriptors(", "fn static_descriptors(", "fn validate_context(", "fn validate_alias(")),
            block(window, "pub(crate) struct Entry<'a> {"), block(window, "impl Entry<'_> {"),
        ]),
        "// ACTUAL_WINDOW_FUNCTION_SIGNATURE": block(
            window, "pub(crate) unsafe fn with_entry<R>(").split("{", 1)[0].rstrip(),
        "// ACTUAL_WINDOW_STATIC_FUNCTION_SIGNATURE": block(
            window, "pub(crate) unsafe fn with_static_entry<R>(").split("{", 1)[0].rstrip(),
    }
    source = TEMPLATE.read_text().replace("tables::Tables::prepare(", "prepare_tables(")
    source = source.replace("Some(stage_fixed(", "Some(stage_provenance(")
    source = source.replace("space.tables.unwrap()", "space.tables.unwrap().fixed().unwrap()")
    for marker, body in replacements.items():
        if source.count(marker + "\n") != 1:
            raise AssertionError(f"expected unique marker {marker}")
        source = source.replace(marker + "\n", body + "\n")
    return source


def build_dependencies(directory):
    rustc = Path(os.environ["RUSTC"])
    if not rustc.is_absolute() or not rustc.is_file():
        raise AssertionError("RUSTC must be an absolute executable path")
    cargo = Path(os.environ.get("CARGO", str(rustc.with_name("cargo"))))
    environment = dict(os.environ, RUSTC=str(rustc), PATH=str(rustc.parent) + os.pathsep + os.environ.get("PATH", ""))
    version = subprocess.run([str(rustc), "-vV"], capture_output=True, text=True, env=environment, timeout=30)
    if version.returncode or not version.stdout.startswith("rustc 1.95.0 "):
        raise AssertionError("pinned Rust 1.95.0 unavailable: " + version.stdout + version.stderr)
    # This is a host Rust test binary; the native workspace's panic=abort
    # profile cannot link into libtest's unwind runner. Production is unchanged.
    command = [str(cargo), "build", "--config", 'profile.dev.panic="unwind"',
               "--locked", "--offline", "--lib", "-p", "cyxia-kernel-core",
               "-p", "cyxia-arch-aarch64", "-p", "cyxia-platform-virt", "--features",
               "cyxia-kernel-core/v0302-candidate,cyxia-platform-virt/prototype-memory", "--message-format=json"]
    build = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, text=True, timeout=180)
    (directory / "cargo-build.jsonl").write_text(build.stdout)
    (directory / "cargo-build.log").write_text(build.stderr)
    if build.returncode:
        raise AssertionError(build.stdout + build.stderr)
    targets = {"cyxia_kernel_core", "cyxia_arch_aarch64", "cyxia_platform_virt", "cyxia_contracts"}
    libraries = {}
    for line in build.stdout.splitlines():
        row = json.loads(line)
        if row.get("reason") != "compiler-artifact" or row["target"]["name"] not in targets:
            continue
        # Cargo reports hashed metadata for each exact compiler artifact. Its
        # adjacent rlib is that artifact, not a glob-selected cached variant.
        hashed = [Path(p).with_suffix(".rlib") for p in row["filenames"] if p.endswith(".rmeta")]
        candidates = hashed + [Path(p) for p in row["filenames"] if p.endswith(".rlib")]
        library = next((p for p in candidates if p.is_file()), None)
        if library is None:
            raise AssertionError(f"missing rlib for emitted artifact {row['target']['name']}")
        libraries[row["target"]["name"]] = library
    if set(libraries) != targets:
        raise AssertionError(f"missing exact Cargo artifacts: {targets - set(libraries)}")
    metadata = {"cargo_command": command, "cargo_exit": build.returncode,
                "rustc": str(rustc), "rustc_vV": version.stdout, "rustc_vV_exit": version.returncode,
                "rlibs": {name: {"path": str(path), "sha256": digest(path.read_bytes())}
                          for name, path in libraries.items()}}
    (directory / "dependencies.json").write_text(json.dumps(metadata, indent=2) + "\n")
    return rustc, environment, libraries, metadata


def execute(directory, dependencies, table_source, filters=(), variant="actual", *,
            extra_source="", compile_only=False, fixed_source=None, alias_source=None,
            window_path_source=None, production_extra_source="", business_source=None, features=()):
    directory.mkdir(parents=True, exist_ok=True)
    rustc, environment, libraries, metadata = dependencies
    module = directory / "actual_tables.rs"
    module.write_text(table_source + OBSERVER)
    fixed_source = FIXED.read_text() if fixed_source is None else fixed_source
    fixed_module = directory / "actual_fixed_tables.rs"
    fixed_module.write_text(fixed_source)
    path_source = WINDOW_PATH.read_text() if window_path_source is None else window_path_source
    path_module = directory / "actual_window_path.rs"
    path_module.write_text(path_source + PATH_OBSERVER)
    source = harness_source(module, fixed_module, path_module, alias_source, business_source)
    if production_extra_source:
        # The template ends at the production module brace. Insert only a
        # compile-fail probe in that module; actual modules remain unchanged.
        assert source.rstrip().endswith("}")
        source = source.rstrip()[:-1] + production_extra_source + "\n}\n"
    source += extra_source
    path, binary = directory / "harness.rs", directory / "harness"
    path.write_text(source)
    hashes = input_hashes()
    command = [str(rustc), "--edition=2024", "--test", str(path), "-o", str(binary),
               "--cfg", "cyxia_business_package", "--cfg", "cyxia_business_task_services",
               "--cfg", "cyxia_file_owner_package", "--cfg", 'feature="smp-selftest"',
               "--cfg", 'feature="v020-el1-kaslr"', "--cfg", 'feature="v0303-control-table-trial"']
    for feature in features:
        command += ["--cfg", f'feature="{feature}"']
    for dependency in sorted({p.parent for p in libraries.values()}):
        command += ["-L", "dependency=" + str(dependency)]
    for name, library in sorted(libraries.items()):
        command += ["--extern", name + "=" + str(library)]
    compiled = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, text=True, timeout=120)
    (directory / "compile.log").write_text(compiled.stdout + compiled.stderr)
    run_command = [str(binary), "--test-threads=1", *filters]
    result = None if compiled.returncode or compile_only else subprocess.run(run_command, cwd=ROOT, env=environment,
                capture_output=True, text=True, timeout=60)
    if result is not None:
        (directory / "run.log").write_text(result.stdout + result.stderr)
    selected = tuple(item for item in filters if not item.startswith("--"))
    all_scopes = {"ledger", "dynamic_tables", "budget", "fixed_tables", "static_proofs",
                  "window_predicates", "window_path", "fixed_retry_enter", "aliases", "control"}
    scoped_tests = {
        "production::tables::leaf_image_regression::complete_images_preserve_every_leaf_and_tree_check":
            {"ledger", "dynamic_tables", "budget", "fixed_tables", "static_proofs", "aliases"},
        "production::actual_legacy_registry_":
            {"fixed_tables", "static_proofs", "fixed_retry_enter", "aliases"},
        "production::header_zero_owned_uses_no_allocator_capacity_and_nonzero_still_reserves": {"ledger"},
        "production::tables::shared_node_regression::":
            {"ledger", "dynamic_tables", "budget", "fixed_tables", "static_proofs", "aliases"},
        **{"production::tables::tree_validation_regression::" + name:
           {"ledger", "dynamic_tables", "budget", "fixed_tables", "static_proofs", "aliases"}
           for name in ("empty_browser_tree_bounds_node_lookups",
                        "sparse_browser_tree_bounds_lookups_by_registered_nodes",
                        "old_and_new_reject_exact_invalid_tree_states")},
        "production::group_shared::": {"ledger", "aliases"},
        "production::browser_resident_frames_preserve_bytes_and_refund_once":
            {"ledger", "dynamic_tables", "budget", "fixed_tables", "static_proofs", "aliases"},
        "production::browser_process_352_gib_uses_sparse_canonical_table_paths":
            {"ledger", "dynamic_tables", "budget", "fixed_tables", "static_proofs", "aliases"},
        "production::expanded_tables_keep_real_group_limit_and_bounded_reclamation":
            {"ledger", "dynamic_tables", "budget", "fixed_tables", "static_proofs", "aliases"},
        "production::paid_exit_reclaims_one_canonical_table_per_turn":
            {"ledger", "dynamic_tables", "budget", "fixed_tables", "static_proofs", "aliases"},
        "production::live_prune_yields_after_each_canonical_table_and_retains_eager_paths":
            {"ledger", "dynamic_tables", "budget", "fixed_tables", "static_proofs", "aliases"},
        "production::retire_records_parent_unlink_and_asid_before_each_physical_reclaim":
            all_scopes - {"window_path", "fixed_retry_enter"},
        "production::actual_pin_is_held_inside_window_and_released_after_both_results":
            all_scopes - {"window_path", "fixed_retry_enter"},
        "production::actual_page_aliases_read_and_write_both_pairs_and_single_pool_alias": {"aliases"},
        "production::actual_window_path_requires_all_control_aliases_readonly": {"aliases", "window_path"},
        "production::registered_vm_cannot_fall_back_to_legacy_seal_cpu": all_scopes - {"window_path", "fixed_retry_enter"},
        "production::actual_tracked_entry_observes_enter_and_validated_stop_in_order":
            {"fixed_tables", "static_proofs", "fixed_retry_enter", "aliases"},
        "production::actual_tracked_cpu0_entry_uses_registered_mailbox_and_stable_context":
            {"fixed_tables", "static_proofs", "fixed_retry_enter", "aliases"},
        "production::actual_tracked_entry_keeps_owner_running_when_stop_is_unproved":
            {"fixed_tables", "static_proofs", "fixed_retry_enter", "aliases"},
        "production::control_boot_pages_derive_exact_layout_and_reject_bad_anchors": {"control"},
        "production::control_role_table_pages_geometry_and_bounds": {"control"},
        "production::control_seal_breaks_then_makes_all_aliases_with_two_invalidations": {"control", "aliases"},
        "production::control_seal_is_one_shot_via_rw_preflight": {"control", "aliases"},
        "production::control_seal_preflight_rejects_any_non_rw_alias_without_writes": {"control", "aliases"},
        "production::control_boot_seal_requires_cpu0": {"control", "aliases"},
        "production::control_role_root_edit_uses_protected_static_window":
            {"control", "aliases", "window_predicates"},
        "production::control_ram_mapping_pages_derive_exact_array_and_reject_bad_anchors": {"control"},
        "production::control_ram_mapping_entry_maps_exact_page_and_index": {"control"},
        "production::control_ram_mapping_seal_breaks_then_makes_with_two_invalidations":
            {"control", "aliases"},
        "production::control_ram_mapping_seal_requires_cpu0": {"control", "aliases"},
        "production::control_ram_mapping_seal_is_one_shot_via_rw_preflight": {"control", "aliases"},
        "production::control_ram_mapping_entry_edit_uses_protected_static_window":
            {"control", "aliases", "window_predicates"},
    }
    scopes = set() if result is None else (all_scopes if not selected else
        set().union(*(scoped_tests[name] for name in selected)))
    alias_methods = "\n".join(block(ALIASES.read_text() if alias_source is None else alias_source, sig)
                              for sig in ("pub(crate) unsafe fn read(self)", "pub(crate) unsafe fn write(self,"))
    business_routines = "\n".join(block(BUSINESS.read_text() if business_source is None else business_source, sig) for sig in (
        "struct Stopped {", "pub(super) fn is_live_epoch(",
        "pub(crate) fn verify_captured_root(", "fn with_fixed_table_ledger<T>(", "fn enter(",
        "fn entry_fault(", "fn on_signed_cpu(", "fn enter_tracked("))
    receipt = {
        "kind": "HOST_ACTUAL_FIXED_AND_DYNAMIC_TABLES_CANONICAL_LEDGER_BOUNDED_HARDWARE_SEAMS", "variant": variant,
        "guest_execution": False, "real_pte_tlb_execution": False, "window_asm_executed": False,
        "selected_tests": selected or (["ALL"] if result is not None else []),
        "execution_scopes": sorted(scopes),
        "real_frame_meta_lifecycle": "ledger" in scopes,
        "real_table_owner_executed": "dynamic_tables" in scopes,
        "real_table_budget_executed": "budget" in scopes,
        "actual_window_pure_helpers_executed": "window_predicates" in scopes,
        "parent_backing_layout_is_a_seam": False, "backing_layout_extracted_verbatim": True,
        "fixed_backing_linker_addresses_are_a_seam": True,
        "page_aliases_for_page_is_a_seam": True, "page_aliases_read_write_extracted_verbatim": alias_source is None,
        "page_aliases_both_aliases_enabled": True,
        "physical_bytes_are_sparse_host_mmap_with_child_static_address_translation": True,
        "actual_static_registration_and_proofs_executed": "static_proofs" in scopes,
        "actual_fixed_tables_executed": "fixed_tables" in scopes,
        "actual_control_table_mechanism_executed": "control" in scopes,
        "control_table_seal_hardware_tlb_and_ro_fault_are_seams": True,
        "actual_window_path_executed": "window_path" in scopes,
        "actual_fixed_ledger_retry_and_enter_control_flow_executed": "fixed_retry_enter" in scopes,
        "ledger_gate_availability_and_scoped_static_borrow_are_seams": True,
        "timer_and_user_transition_are_counted_seams": True,
        "group_owner_delegation_is_a_seam_with_actual_core_execution_set": True,
        "business_entry_source_matches_current_tree": business_source is None or business_source == BUSINESS.read_text(),
        "captured_root_hardware_observation_is_a_seam": True,
        "actual_vector_capture_validation_and_stopped_result_extracted_verbatim": True,
        "actual_vector_capture_validation_executed": "fixed_retry_enter" in scopes,
        "actual_user_context_and_trap_return_handler_extracted_verbatim": True,
        "extracted_page_alias_methods_sha256": digest(alias_methods.encode()),
        "extracted_business_retry_and_entry_routines_sha256": digest(business_routines.encode()),
        "executed_fixed_tables_sha256": digest(fixed_source.encode()),
        "fixed_source_matches_current_tree": fixed_source == FIXED.read_text(),
        "executed_window_path_sha256": digest(path_source.encode()),
        "window_path_source_matches_current_tree": path_source == WINDOW_PATH.read_text(),
        "path_observer_sha256": digest(PATH_OBSERVER.encode()),
        "input_sha256": hashes, "executed_tables_source_sha256": digest(table_source.encode()),
        "tables_source_matches_current_tree": table_source == TABLES.read_text(),
        "observer_sha256": digest(OBSERVER.encode()), "harness_sha256": digest(source.encode()),
        "dependencies": metadata, "compile_command": command, "compile_exit": compiled.returncode,
        "run_command": None if result is None else run_command, "run_exit": None if result is None else result.returncode,
        "inputs_unchanged_during_execution": hashes == input_hashes(),
    }
    (directory / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    if compiled.returncode and not compile_only:
        raise AssertionError(compiled.stdout + compiled.stderr)
    return compiled if compile_only else result


class AtomicArrayStaticExtractionTests(unittest.TestCase):
    def test_preserves_single_line_and_wrapped_source(self):
        single = "static ACTIVE: [AtomicU64; BUSINESS_RECORDS] = [const { AtomicU64::new(0) }; BUSINESS_RECORDS];"
        wrapped = single.replace(" = ", " =\n    ").replace("static ACTIVE:", "static STOPPED_ROOTS:")
        source = single + "\n" + wrapped + "\nstatic OTHER: u64 = 0;\n"
        self.assertEqual(atomic_array_static(source, "ACTIVE"), single)
        self.assertEqual(atomic_array_static(source, "STOPPED_ROOTS"), wrapped)

    def test_rejects_missing_duplicate_or_incomplete_definition(self):
        source = "static ACTIVE: [AtomicU64; BUSINESS_RECORDS] = [const { AtomicU64::new(0) }; BUSINESS_RECORDS];"
        for invalid in ("", source + "\n" + source, source[:-1]):
            with self.subTest(source=invalid), self.assertRaises(AssertionError):
                atomic_array_static(invalid, "ACTIVE")


class ChromiumPageTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="cyx-page-tables-")
        cls.folder = Path(os.environ.get("CYX_PAGE_TABLE_EVIDENCE_DIR", cls.temporary.name))
        cls.folder.mkdir(parents=True, exist_ok=True)
        cls.dependencies = build_dependencies(cls.folder)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_actual_legacy_entry_registry_busy_is_unentered_and_retryable(self):
        result = execute(self.folder / "legacy-registry-busy", self.dependencies, TABLES.read_text(),
                         ("production::actual_legacy_registry_",))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("3 passed; 0 failed", result.stdout)

    def test_negative_control_legacy_registry_refusal_is_not_entry_authority(self):
        source = BUSINESS.read_text()
        entry = block(source, "fn enter_tracked(")
        legacy = entry[entry.index("    if legacy {"):entry.index("    if !is_live_epoch(tables.epoch())")]
        for name, original, replacement in (
            ("busy-authorizes", "Err(SvcError::Busy) => return None,", "Err(SvcError::Busy) => {},"),
            ("all-errors-retry", "Err(error) => entry_fault(4, Some(error)),",
             "Err(_) => return None,"),
            ("registered-fallback", "Ok(Some(_)) => entry_fault(4, None),",
             "Ok(Some(_)) => {},"),
        ):
            with self.subTest(name=name):
                self.assertEqual(legacy.count(original), 1)
                mutant = source.replace(legacy, legacy.replace(original, replacement), 1)
                result = execute(self.folder / ("negative-legacy-registry-" + name), self.dependencies,
                    TABLES.read_text(), ("production::actual_legacy_registry_",),
                    "negative-legacy-registry-" + name, business_source=mutant)
                self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
                self.assertIn("FAILED", result.stdout)

    def test_shared_owner_nodes_preserve_foreign_rows_and_staged_custody(self):
        cases = r'''
#[cfg(test)]
mod shared_node_regression {
    use super::*;
    #[derive(Clone, Copy)] enum Failure { None, Capacity, Zero(usize), Window }
    fn rows(nodes: &Nodes, owner: pool::AddressSpaceKey) -> Vec<(usize, Handle)> {
        nodes.rows.iter().enumerate().filter_map(|(slot, row)| {
            (row.owner == Some(owner)).then(|| (slot, row.node.as_ref().unwrap().frame.handle))
        }).collect()
    }
    fn exercise(failure: Failure) { fixture(|space, ledger, _, _| {
        let initial = ledger.inventory().unwrap(); let region = space.layout.anonymous.unwrap();
        let child_actor = Identity { id: BUSINESS_THREAD_ID_BASE + 3, generation: 7 };
        let mut shared_budget = TableBudget::new(GROUP, 128, [
            SubjectLimit { subject: SUBJECT, limit: 123, fixed: 5 },
            SubjectLimit { subject: child_actor, limit: 5, fixed: 5 },
        ]).unwrap();
        let budget = &mut shared_budget; let account = budget.account(SUBJECT).unwrap();
        let parent_binding = vm_binding(space, OWNER); let parent_key = pool::fixture_key(space);
        let mut parent_header = Header::prepare(space, parent_binding, region, budget, account, ledger).unwrap();
        // Both fixed roots use the real HIGH+PA backing seam so production
        // RootProvenance reads exactly the bytes written through the window.
        let mut child_space = Space { actor: child_actor, backing: backing(2), asid: 0xB3, tables: None, ..space };
        let child_fixed = fixed_tables::Binding { actor: child_actor, epoch: 7, slot: 3, asid: 0xB3 };
        child_space.tables = Some(stage_provenance(child_space.backing, child_fixed, ledger));
        let child_owner = Owner { slot: child_actor.id as u32, generation: child_actor.generation };
        let child_binding = vm_binding(child_space, child_owner);
        owner_context::install(child_binding, GROUP_CPU);
        let child_account = budget.account(child_actor).unwrap(); let child_key = pool::fixture_key_at(1);
        let mut child_header = Header::prepare(child_space, child_binding, region, budget, child_account, ledger).unwrap();
        // Move the existing unused allowance exactly as fork_start does.
        budget.ensure_available(child_account, 2, [0; 2]).unwrap();
        let mut storage = Box::<Nodes>::new_uninit();
        unsafe { Nodes::initialize(storage.as_mut_ptr()); }
        let mut nodes = unsafe { storage.assume_init() };
        EPOCH.store(7, Ordering::Relaxed); PUBLISHED.store(7, Ordering::Relaxed);
        SLOT.store(GROUP_CPU, Ordering::Relaxed); owner_context::activate(parent_binding, GROUP_CPU);
        {
            let mut parent = Tables::view(&mut parent_header, &mut nodes, parent_key, [0; 2]);
            let leaves = if matches!(failure, Failure::Capacity) { NODES - 1 } else { 1 };
            for leaf in 0..leaves { grow(&mut parent, ledger, budget, leaf as u64 * 512, 1).unwrap(); }
        }
        let parent_rows = rows(&nodes, parent_key); assert_eq!(parent_rows[0].0, 0);
        let parent_root = root(space, BASE); let before = ledger.inventory().unwrap();
        let parent_usage = budget.snapshot(account).unwrap(); let child_usage = budget.snapshot(child_account).unwrap();
        owner_context::activate(child_binding, GROUP_CPU);
        effects(|e| { e.events.clear(); match failure {
            Failure::Zero(offset) => e.fail_zero = Some(e.zero_calls + offset),
            Failure::Window => e.fail_window = Some(e.window_calls + 1), _ => (),
        }});
        let data = {
            let mut child = Tables::view(&mut child_header, &mut nodes, child_key, [0; 2]);
            let mut admitted = false;
            let first = child.prepare_range(ledger, budget, 0, 1, 1, || { admitted = true; Ok(()) });
            let expected = match failure { Failure::Capacity => Some(SvcError::Capacity),
                Failure::Zero(_) => Some(SvcError::Invalid), Failure::Window => Some(SvcError::Unauthorized),
                Failure::None => None };
            if let Some(error) = expected {
                assert!(matches!(first, Err(actual) if actual == error));
                assert_eq!(ledger.inventory().unwrap(), before, "failed staging must return every data/table frame");
                assert_eq!(budget.snapshot(account).unwrap(), parent_usage);
                assert_eq!(budget.snapshot(child_account).unwrap(), child_usage, "all staged charges must return");
                assert!(child.nodes.iter().all(Option::is_none)); assert_eq!(root(child_space, BASE), 0);
                if matches!(failure, Failure::Capacity) {
                    assert!(!admitted); assert!(events().is_empty()); None
                } else {
                    effects(|e| { e.fail_zero = None; e.fail_window = None; });
                    let retry = child.prepare_range(ledger, budget, 0, 1, 1, || Ok(()));
                    assert!(retry.is_ok(), "shared child retry error={:?}, inventory={:?}, charge={:?}",
                        retry.as_ref().err(), ledger.inventory().unwrap(), budget.snapshot(child_account).unwrap());
                    Some(retry.unwrap()[0].unwrap())
                }
            } else {
                assert!(first.is_ok(), "masked foreign row selected: error={:?}, inventory={:?}, charge={:?}",
                    first.as_ref().err(), ledger.inventory().unwrap(), budget.snapshot(child_account).unwrap());
                Some(first.unwrap()[0].unwrap())
            }
        };
        assert_eq!(rows(&nodes, parent_key), parent_rows); assert_eq!(root(space, BASE), parent_root);
        if let Some(data) = data {
            let child_rows = rows(&nodes, child_key);
            assert_eq!(child_rows.iter().map(|row| row.0).collect::<Vec<_>>(), [2, 3]);
            assert!(child_rows.iter().all(|row| row.1.owner() == child_owner));
            assert_eq!(budget.snapshot(account).unwrap().dynamic, 2);
            assert_eq!(budget.snapshot(child_account).unwrap().dynamic, 2);
            assert_eq!(budget.snapshot(child_account).unwrap().group_dynamic, 4);
            free_data(ledger, data);
        }
        assert_eq!(budget.snapshot(child_account).unwrap().group_limit, 128);
        assert_eq!(budget.snapshot(child_account).unwrap().delegated, 128);
        {
            let mut child = Tables::view(&mut child_header, &mut nodes, child_key, [0; 2]);
            child.retire(ledger, budget).unwrap();
        }
        assert_eq!(rows(&nodes, parent_key), parent_rows, "child retirement must preserve the parent");
        owner_context::activate(parent_binding, GROUP_CPU);
        {
            let mut parent = Tables::view(&mut parent_header, &mut nodes, parent_key, [0; 2]);
            let mut retired = false;
            for _ in 0..=NODES / MAX_PAGES { match parent.retire(ledger, budget) {
                Ok(()) => { retired = true; break; }, Err(SvcError::Busy) => (),
                Err(error) => panic!("unexpected retirement error: {error:?}"),
            }}
            assert!(retired);
        }
        assert!(nodes.rows.iter().all(|row| row.owner.is_none() && row.node.is_none()));
        assert_eq!(ledger.inventory().unwrap(), initial);
        assert_eq!(budget.snapshot(account).unwrap().group_dynamic, 0);
    }); }
    #[test] fn child_preserves_foreign_row_zero_and_uses_global_free_slots() { exercise(Failure::None); }
    #[test] fn full_shared_nodes_refuse_without_allocating_or_charging() { exercise(Failure::Capacity); }
    #[test] fn shared_child_staging_failure_returns_all_frames_and_charges_before_retry() {
        for failure in [Failure::Zero(1), Failure::Zero(2), Failure::Window] { exercise(failure); }
    }
}
'''
        result = execute(self.folder / "shared-nodes", self.dependencies, TABLES.read_text() + cases,
                         filters=("production::tables::shared_node_regression::",), variant="actual-shared-owner-nodes")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("3 passed; 0 failed", result.stdout)

    def test_header_zero_owned_pages_preserves_real_allocator_and_nonzero_reservations(self):
        pool = (TABLES.parent / "pool.rs").read_text()
        start = pool.index("let owned = ", pool.index("fn initialize_header("))
        end = pool.index("for frame in owned.iter()", start)
        statement = pool[start:end].strip()
        probe = r'''
    struct OwnedPageBinding(Owner);
    impl OwnedPageBinding { fn frames(&self) -> Owner { self.0 } }
    fn header_owned_probe(ledger: &mut Ledger<'_>, owned_pages: u16)
        -> Result<[Option<Frame>; MAX_PAGES], SvcError>
    {
        let binding = OwnedPageBinding(OWNER);
        // The complete production reservation expression is inserted here.
        ACTUAL_OWNED_STATEMENT
        Ok(owned)
    }
    #[test]
    fn header_zero_owned_uses_no_allocator_capacity_and_nonzero_still_reserves() {
        let mut rows = vec![FrameMeta::ZERO; frame_meta_v0199::COUNT];
        let mut exhausted = ledger(&mut rows, Some(0));
        let before = exhausted.inventory().unwrap();
        assert_eq!(exhausted.reserve_batch::<MAX_PAGES>(0, OWNER), Err(SvcError::Invalid));
        assert!(header_owned_probe(&mut exhausted, 0).unwrap().iter().all(Option::is_none));
        assert_eq!(exhausted.inventory().unwrap(), before);
        assert!(matches!(header_owned_probe(&mut exhausted, 1), Err(SvcError::Capacity)));
        assert_eq!(exhausted.inventory().unwrap(), before);
        drop(exhausted);
        rows.fill(FrameMeta::ZERO);
        let mut available = ledger(&mut rows, Some(2));
        let first = header_owned_probe(&mut available, 1).unwrap();
        assert_eq!(first.iter().flatten().count(), 1);
        let before = available.inventory().unwrap();
        assert_eq!(before.reserved, 1);
        assert!(header_owned_probe(&mut available, 0).unwrap().iter().all(Option::is_none));
        assert_eq!(available.inventory().unwrap(), before);
        let second = header_owned_probe(&mut available, 1).unwrap();
        assert_eq!(second.iter().flatten().count(), 1);
        assert_ne!(first[0].unwrap().handle, second[0].unwrap().handle);
        assert_eq!(available.inventory().unwrap().reserved, 2);
    }
'''.replace("ACTUAL_OWNED_STATEMENT", statement)
        filters = ("production::header_zero_owned_uses_no_allocator_capacity_and_nonzero_still_reserves",)
        result = execute(self.folder / "zero-owned", self.dependencies, TABLES.read_text(),
                         filters=filters, production_extra_source=probe)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 passed; 0 failed", result.stdout)
        # Restoring the old unconditional allocator call must expose its real
        # Invalid result. This negative control changes no production module.
        negative = probe.replace("if owned_pages == 0", "if false", 1)
        self.assertNotEqual(negative, probe)
        result = execute(self.folder / "zero-owned-old-allocation-control", self.dependencies,
                         TABLES.read_text(), filters=filters, production_extra_source=negative,
                         variant="negative-control-unconditional-zero-batch")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)

    def test_tree_validation_keeps_exact_rejections_and_bounds_sparse_lookups(self):
        source = TABLES.read_text()
        for signature, counter in (
                ("fn find(&self, key: Key) -> Result<Option<&Node>, SvcError> {", "REVIEW_FIND_CALLS"),
                ("fn root_read(&self, index: u16) -> Result<u64, SvcError> {", "REVIEW_ROOT_READS")):
            self.assertEqual(source.count(signature), 1)
            source = source.replace(signature,
                signature + f"\n        {counter}.fetch_add(1, Ordering::Relaxed);", 1)
        cases = re.sub(r"\bt\.(root|state|binding)\b", r"t.header.\1", TREE_VALIDATION_CASES)
        source += LEGACY_TREE_VALIDATOR + cases
        filters = tuple("production::tables::tree_validation_regression::" + name for name in (
            "empty_browser_tree_bounds_node_lookups",
            "sparse_browser_tree_bounds_lookups_by_registered_nodes",
            "old_and_new_reject_exact_invalid_tree_states"))
        result = execute(self.folder / "tree-validation", self.dependencies, source,
                         filters=filters, variant="actual-validator-with-call-counters",
                         features=("v0303-browser-capacity-trial",))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("3 passed; 0 failed", result.stdout)
        # The previous algorithm still rejects all the same corrupt states,
        # but must fail both lookup bounds. This is a regression control,
        # not a timing claim about native execution.
        old = block(LEGACY_TREE_VALIDATOR, "fn review_legacy_validate_tree(")
        legacy = source.replace(block(source, "fn validate_tree("),
                                old.replace("review_legacy_validate_tree", "validate_tree"), 1)
        result = execute(self.folder / "tree-validation-legacy-control", self.dependencies, legacy,
                         filters=filters, variant="negative-control-previous-tree-walk",
                         features=("v0303-browser-capacity-trial",))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 passed; 2 failed", result.stdout)
        self.assertIn("old_and_new_reject_exact_invalid_tree_states ... ok", result.stdout)

    def test_complete_leaf_images_keep_canonical_tree_and_all_descriptor_checks(self):
        source = TABLES.read_text() + LEAF_IMAGE_CASES
        filters = ("production::tables::leaf_image_regression::complete_images_preserve_every_leaf_and_tree_check",)
        result = execute(self.folder / "leaf-images", self.dependencies, source,
                         filters=filters, variant="actual-complete-leaf-images",
                         features=("v0303-browser-capacity-trial",))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 passed; 0 failed", result.stdout)
        current = block(source, "pub(super) fn validate_expected_leaves(")
        for name, old, replacement, message in (
            ("missing-tree", "self.validate_tree()?;", "// negative: skip parent validation",
             "unregistered subtree cannot be hidden"),
            ("missing-pte", "if actual != wanted", "if actual != 0 && actual != wanted",
             "every zero and nonzero expected descriptor must be compared"),
            ("unknown-pte", "if actual != wanted", "if wanted != 0 && actual != wanted",
             "every zero and nonzero expected descriptor must be compared"),
        ):
            with self.subTest(omitted=name):
                self.assertEqual(current.count(old), 1)
                mutant = source.replace(current, current.replace(old, replacement, 1), 1)
                result = execute(self.folder / ("negative-leaf-image-" + name), self.dependencies,
                                 mutant, filters=filters, variant="negative-leaf-image-" + name,
                                 features=("v0303-browser-capacity-trial",))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(message, result.stdout + result.stderr)

    def test_live_prune_yields_after_each_canonical_table(self):
        filters = ("production::live_prune_yields_after_each_canonical_table_and_retains_eager_paths",)
        result = execute(self.folder / "live-prune", self.dependencies, TABLES.read_text(),
                         filters=filters, variant="actual-live-prune-single-canonical-reclaim")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 passed; 0 failed", result.stdout)
        original = "self.prune_empty_inner(ledger, budget, retained_pages, true)"
        self.assertEqual(TABLES.read_text().count(original), 1)
        negative = TABLES.read_text().replace(original,
            "self.prune_empty_inner(ledger, budget, retained_pages, false)", 1)
        result = execute(self.folder / "live-prune-legacy-control", self.dependencies, negative,
                         filters=filters, variant="negative-control-live-prune-legacy-batch")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)

    def test_actual_native_table_owner_and_real_ledger(self):
        result = execute(self.folder / "actual", self.dependencies, TABLES.read_text())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for name in ("empty_prepare_and_reads_allocate_no_dynamic_tables",
                     "same_owner_crosses_l3_l2_and_charges_only_missing_real_tables",
                     "data_and_tables_share_one_atomic_physical_batch_and_only_tables_charge",
                     "every_initial_table_zero_failure_cleans_full_table_and_data_batch",
                     "actual_pin_is_held_inside_window_and_released_after_both_results",
                     "eager_retained_pages_keep_empty_paths_until_real_claim_is_released",
                     "retire_records_parent_unlink_and_asid_before_each_physical_reclaim",
                     "fixed_layout_proofs_and_five_page_alias_batch_use_actual_production",
                     "fixed_prepare_checks_each_member_alias_and_zero_page_before_writes",
                     "fixed_seal_rechecks_last_alias_and_provenance_before_any_bbm",
                     "fixed_whitelist_and_binding_reject_arbitrary_registered_arena_pages",
                     "fixed_prepare_needs_explicit_arena_class_not_permanent_reservation_alone",
                     "r6_rw_root_must_be_refused_before_dynamic_tables_prepare",
                     "r6_root_parent_publication_must_use_protected_window",
                     "static_root_editor_keeps_provenance_and_revokes_on_callback_error",
                     "static_root_revalidates_foreign_ledger_dma_and_either_alias_before_window",
                     "static_clear_uses_two_windows_then_asid_and_copied_token_cannot_enter",
                     "static_clear_failure_keeps_cleanup_debt_and_completes_asid_before_return",
                     "fixed_all_business_cpus_and_file_generation_bind_entry_and_closed_cleanup",
                     "actual_fixed_ledger_gate_retries_only_before_one_operation_runs",
                     "actual_fixed_ledger_callback_busy_is_returned_once_without_replay",
                     "actual_enter_busy_and_closed_leave_active_context_and_el0_untouched",
                     "actual_enter_rejects_wrong_missing_and_lost_vector_capture",
                     "actual_enter_rejects_unconsumed_stopped_root_before_user_entry",
                     "actual_tracked_entry_observes_enter_and_validated_stop_in_order",
                     "actual_tracked_entry_keeps_owner_running_when_stop_is_unproved",
                     "actual_tracked_entry_migrates_seal_cpu2_to_cpu3_without_losing_history",
                     "actual_cpu0_entry_refuses_outstanding_claims_before_owner_and_context_changes",
                     "actual_cpu0_capture_refuses_ambiguous_or_unconsumed_evidence",
                     "actual_cpu0_role_claim_waits_for_tracked_stop_consumption",
                     "actual_tracked_capture_preserves_prior_words_on_rejection",
                     "actual_tracked_cpu0_entry_uses_registered_mailbox_and_stable_context",
                     "failed_static_root_publication_releases_only_temporary_mapping_and_keeps_custody",
                     "actual_page_aliases_read_and_write_both_pairs_and_single_pool_alias",
                     "actual_window_path_requires_all_control_aliases_readonly",
                     "owner_frame_slot_is_independent_of_signed_subject_identity",
                     "registered_vm_uses_bound_asid_and_live_cpu_instead_of_seal_cpu",
                     "changed_registry_asid_generation_cannot_reuse_table_owner",
                     "registered_vm_cannot_fall_back_to_legacy_seal_cpu",
                     "r7_normal_path_must_reject_rw_control_leaf",
                     "r7_normal_path_accepts_fully_ro_control_pages",
                     "actual_window_path_rejects_wrong_parent_links_and_physical_geometry",
                     "control_boot_pages_derive_exact_layout_and_reject_bad_anchors",
                     "control_role_table_pages_geometry_and_bounds",
                     "control_seal_breaks_then_makes_all_aliases_with_two_invalidations",
                     "control_seal_is_one_shot_via_rw_preflight",
                     "control_seal_preflight_rejects_any_non_rw_alias_without_writes",
                     "control_boot_seal_requires_cpu0",
                     "control_role_root_edit_uses_protected_static_window",
                     "control_ram_mapping_pages_derive_exact_array_and_reject_bad_anchors",
                     "control_ram_mapping_entry_maps_exact_page_and_index",
                     "control_ram_mapping_seal_breaks_then_makes_with_two_invalidations",
                     "control_ram_mapping_seal_requires_cpu0",
                     "control_ram_mapping_seal_is_one_shot_via_rw_preflight",
                     "control_ram_mapping_entry_edit_uses_protected_static_window"):
            self.assertIn("::" + name + " ... ok", result.stdout)
        self.assertRegex(result.stdout, r"test result: ok\. [1-9][0-9]* passed; 0 failed")

    def test_native_shared_memory_through_three_role_bindings(self):
        # Exercise backing and canonical FrameMeta custody. The role templates
        # are inputs to this host test, not evidence of guest IPC or launch.
        native = NATIVE.read_text()
        probe = SHARED_PROBE.read_text()
        for signature, marker in (("fn commit_frame(", "// ACTUAL_COMMIT"),
                                  ("fn reclaim(", "// ACTUAL_RECLAIM"),
                                  ("fn subject(", "// ACTUAL_SUBJECT")):
            self.assertEqual(probe.count(marker), 1)
            probe = probe.replace(marker, block(native, signature))
        probe = probe.replace("// ACTUAL_BACKING", "mod backing {\n" + NATIVE_BACKING.read_text() + "\n}")
        result = execute(self.folder / "native-group-shared", self.dependencies, TABLES.read_text(),
                         filters=("production::group_shared::",), production_extra_source=probe,
                         features=("v0303-linux-vm-trial", "v0303-native-ipc-trial"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("three_holders_one_owner_and_last_release_zeroes ... ok", result.stdout)
        self.assertIn("failed_import_unwinds_only_its_own_shares ... ok", result.stdout)
        self.assertIn("ipc_source_requires_live_unsealed_canonical_frame ... ok", result.stdout)

    def test_browser_resident_frame_capacity_and_accounting(self):
        # Exercise the real frame and table owners at the new single-address-
        # space limit. User execution, CPU gates, physical bytes and TLBI are
        # host seams. No signed grant is inferred from this storage test.
        native = NATIVE.read_text()
        probe = block(native, "fn commit_frame(") + "\n" + block(native, "fn reclaim(") + r'''
#[test]
fn browser_resident_frames_preserve_bytes_and_refund_once() {
    for (profile, expected, expected_tables) in [
        (DeploymentProfile::browser_resident_trial_v5(), 2304, 6),
        (DeploymentProfile::browser_image_v6(), 3584, 8),
    ] {
        let count = u64::from(profile.sparse_pages);
        assert_eq!(count, expected);
        assert_eq!(count % MAX_PAGES as u64, 0);
        let tables = 1 + count.div_ceil(512);
        assert_eq!(tables, expected_tables);
        let base = 32 << 30;
        let first = ((128 << 30) - base) / PAGE as u64;
        fixture_at(base, AnonymousGeometry::BrowserProcess352GiBV2, Some(count + tables), 123,
            |space, ledger, budget, account| {
            let before = ledger.inventory().unwrap();
            let initial = budget.snapshot(account).unwrap();
            let mut tree = empty(space, ledger, budget, account);
            assert_eq!(u64::from(before.free), count + tables);
            let mut frames = Vec::with_capacity(count as usize);
            for begin in (0..count).step_by(MAX_PAGES) {
                let batch = tree.prepare_range(ledger, budget, first + begin,
                    MAX_PAGES as u64, MAX_PAGES, || Ok(())).unwrap();
                for current in batch {
                    let frame = current.unwrap();
                    let index = frames.len() as u64;
                    assert_eq!(frame.handle.owner(), OWNER);
                    commit_frame(ledger, frame).unwrap();
                    assert_eq!(alias_value(frame.address), Some(0));
                    let leaf = mmu::encode_user_leaf(PhysAddr(frame.address), true, false).unwrap();
                    tree.with_leaf(ledger, first + index, |l, entry| {
                        l.retain(frame.handle, Reference::Mapping, |pa| {
                            assert_eq!(pa, frame.address);
                            entry.compare_replace(0, leaf)
                        })
                    }).unwrap();
                    for word_index in 0..PAGE / 8 {
                        assert_eq!(word(frame.address, word_index), 0);
                        set_word(frame.address, word_index, ((index + 1) << 32) | word_index as u64);
                    }
                    frames.push((frame, leaf));
                }
            }
            let full = ledger.inventory().unwrap();
            assert_eq!(full.free, 0);
            assert_eq!(u64::from(full.allocated - before.allocated), count + tables);
            assert_eq!(u64::from(budget.snapshot(account).unwrap().dynamic), tables);
            assert!(matches!(tree.prepare_range(ledger, budget, first + count, 1, 1,
                || panic!("admission must follow capacity preflight")), Err(SvcError::Capacity)));
            assert_eq!(ledger.inventory().unwrap(), full);
            assert_eq!(tree.read_leaf(first + count), Ok(0));
            for (index, &(frame, leaf)) in frames.iter().enumerate().rev() {
                let page = first + index as u64;
                assert_eq!(tree.read_leaf(page), Ok(leaf));
                for word_index in 0..PAGE / 8 {
                    assert_eq!(word(frame.address, word_index),
                        (((index + 1) as u64) << 32) | word_index as u64);
                }
                assert_eq!(reclaim(ledger, frame), Err(SvcError::Busy));
                tree.with_leaf(ledger, page, |_, e| e.compare_replace(leaf, 0)).unwrap();
            }
            // The host does not execute on the mapped addresses. Observe the
            // invalidation event before releasing the mapped frame references.
            invalidate_user_asid(space.asid);
            for (frame, _) in frames {
                ledger.release_ref(frame.handle, Reference::Mapping, |pa| {
                    assert_eq!(pa, frame.address);
                    Ok(())
                }).unwrap();
                reclaim(ledger, frame).unwrap();
                assert_eq!(alias_value(frame.address), Some(frame.address | DIRECT_FLAGS));
                assert!((0..PAGE / 8).all(|i| word(frame.address, i) == 0));
                assert_eq!(ledger.check_unreferenced(frame.handle), Err(SvcError::Stale));
            }
            assert_eq!(u64::from(ledger.inventory().unwrap().allocated - before.allocated), tables);
            tree.retire(ledger, budget).unwrap();
            assert_eq!(ledger.inventory().unwrap(), before);
            assert_eq!(budget.snapshot(account).unwrap(), initial);
            println!("resident={count} table_pages={tables} bytes={} restored=true", count * PAGE as u64);
        });
    }
}
'''
        result = execute(self.folder / "resident-capacity", self.dependencies, TABLES.read_text(),
                         filters=("production::browser_resident_frames_preserve_bytes_and_refund_once",),
                         production_extra_source=probe, features=("v0303-browser-capacity-trial",))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 passed; 0 failed", result.stdout)

    def test_process_aperture_uses_sparse_table_paths_across_classes(self):
        probe = r'''
#[test]
fn browser_process_352_gib_uses_sparse_canonical_table_paths() {
    let gib = 1u64 << 30;
    let base = 32 * gib;
    fixture_at(base, AnonymousGeometry::BrowserProcess352GiBV2, None, 123, |space, ledger, budget, account| {
        let before = ledger.inventory().unwrap();
        let mut tables = empty(space, ledger, budget, account);
        assert_eq!(ledger.inventory().unwrap(), before);
        assert_eq!(budget.snapshot(account).unwrap().dynamic, 0);
        let pages = [
            32 * gib, 128 * gib, 256 * gib - PAGE as u64,
            320 * gib, 336 * gib, 352 * gib,
        ].map(|va| (va - base) / PAGE as u64);
        for &page in &pages { grow(&mut tables, ledger, budget, page, 1).unwrap(); }
        assert_eq!(budget.snapshot(account).unwrap().dynamic, 12);
        for root_index in [64, 127, 256, 319] {
            assert_eq!(root(space, root_index * gib), 0, "no path allocated for a V8 guard");
        }
        tables.validate_expected_leaves(|_, _| Ok(())).unwrap();
        tables.prune_empty(ledger, budget, &pages).unwrap();
        assert_eq!(budget.snapshot(account).unwrap().dynamic, 12);
        for _ in 0..14 {
            let old = budget.snapshot(account).unwrap().dynamic;
            let result = tables.retire_step(ledger, budget);
            let new = budget.snapshot(account).unwrap().dynamic;
            assert!(old - new <= 1);
            match result {
                Ok(()) => {
                    assert_eq!(new, 0);
                    assert_eq!(ledger.inventory().unwrap(), before);
                    return;
                }
                Err(SvcError::Busy) => (),
                error => panic!("unexpected retirement result {error:?}"),
            }
        }
        panic!("sparse canonical table cleanup did not finish");
    });
}
'''
        result = execute(self.folder / "browser-process-tables", self.dependencies, TABLES.read_text(),
                         filters=("production::browser_process_352_gib_uses_sparse_canonical_table_paths",),
                         production_extra_source=probe, features=("v0303-browser-capacity-trial",))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 passed; 0 failed", result.stdout)

    def test_expanded_table_storage_keeps_group_budget_and_small_cleanup(self):
        probe = r'''
#[test]
fn expanded_tables_keep_real_group_limit_and_bounded_reclamation() {
    fixture_at(BASE, AnonymousGeometry::BrowserTrial256GiBV1, None, 123, |space, ledger, budget, account| {
        let before = ledger.inventory().unwrap();
        let mut tables = empty(space, ledger, budget, account);
        let retained: Vec<u64> = (0..117).map(|index| index * 512).collect();
        for (index, page) in retained.iter().copied().enumerate() {
            grow(&mut tables, ledger, budget, page, 1).unwrap();
            assert_eq!(budget.snapshot(account).unwrap().dynamic, index as u16 + 2);
        }
        assert_eq!(budget.snapshot(account).unwrap().group_dynamic, 118);
        let full = ledger.inventory().unwrap();
        assert_eq!(grow(&mut tables, ledger, budget, 117 * 512, 1), Err(SvcError::Capacity));
        assert_eq!(ledger.inventory().unwrap(), full);
        tables.prune_empty(ledger, budget, &retained).unwrap();
        assert_eq!(ledger.inventory().unwrap(), full);
        for _ in 0..20 {
            let previous = budget.snapshot(account).unwrap().dynamic;
            let result = tables.retire(ledger, budget);
            let remaining = budget.snapshot(account).unwrap().dynamic;
            assert!(previous - remaining <= MAX_PAGES as u16,
                "aggregate table capacity must not widen one physical cleanup batch");
            match result {
                Ok(()) => {
                    assert_eq!(remaining, 0);
                    assert_eq!(ledger.inventory().unwrap(), before);
                    return;
                }
                Err(SvcError::Busy) => assert!(remaining > 0),
                other => panic!("unexpected table retirement {other:?}"),
            }
        }
        panic!("table cleanup must make finite progress");
    });
}
'''
        result = execute(self.folder / "expanded-tables", self.dependencies, TABLES.read_text(),
                         filters=("production::expanded_tables_keep_real_group_limit_and_bounded_reclamation",),
                         production_extra_source=probe, features=("v0303-browser-capacity-trial",))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_paid_exit_reclaims_one_canonical_table_and_keeps_its_charge_until_done(self):
        probe = r'''
#[test]
fn paid_exit_reclaims_one_canonical_table_per_turn() {
    fixture_at(BASE, AnonymousGeometry::BrowserTrial256GiBV1, None, 123, |space, ledger, budget, account| {
        let before = ledger.inventory().unwrap();
        let mut tables = empty(space, ledger, budget, account);
        for page in [0, 512, 1024] { grow(&mut tables, ledger, budget, page, 1).unwrap(); }
        assert_eq!(budget.snapshot(account).unwrap().dynamic, 4);
        for _ in 0..5 {
            let previous = budget.snapshot(account).unwrap().dynamic;
            let result = tables.retire_step(ledger, budget);
            let remaining = budget.snapshot(account).unwrap().dynamic;
            assert!(previous - remaining <= 1,
                "one paid exit must not reclaim a second canonical table");
            match result {
                Ok(()) => {
                    assert_eq!(previous, 0, "retirement publishes only after the last settled reclaim yielded");
                    assert_eq!(remaining, 0);
                    assert_eq!(ledger.inventory().unwrap(), before);
                    return;
                }
                Err(SvcError::Busy) => assert_eq!(previous - remaining, 1),
                other => panic!("unexpected paid table retirement {other:?}"),
            }
        }
        panic!("finite table retirement did not complete");
    });
}
'''
        source = TABLES.read_text()
        result = execute(self.folder / "paid-exit-tables", self.dependencies, source,
                         filters=("production::paid_exit_reclaims_one_canonical_table_per_turn",),
                         production_extra_source=probe, features=("v0303-browser-capacity-trial",))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        original = "self.retire_inner(ledger, budget, true)"
        self.assertEqual(source.count(original), 1)
        result = execute(self.folder / "negative-exit-table-batch", self.dependencies,
                         source.replace(original, "self.retire_inner(ledger, budget, false)"),
                         filters=("production::paid_exit_reclaims_one_canonical_table_per_turn",),
                         production_extra_source=probe, features=("v0303-browser-capacity-trial",))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("one paid exit must not reclaim a second canonical table", result.stdout + result.stderr)

    def test_control_table_geometry_predicates(self):
        # Pure identity/geometry predicates need no sparse backing, so they run
        # on any host (including the macOS dev box); the seal/edit behavior above
        # additionally requires the Linux-only mmap seam and is CI-gated.
        result = execute(self.folder / "control-geometry", self.dependencies, TABLES.read_text(),
            ("--exact", "production::control_boot_pages_derive_exact_layout_and_reject_bad_anchors",
             "production::control_role_table_pages_geometry_and_bounds",
             "production::control_ram_mapping_pages_derive_exact_array_and_reject_bad_anchors",
             "production::control_ram_mapping_entry_maps_exact_page_and_index"),
            "control-geometry-pure")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("control_boot_pages_derive_exact_layout_and_reject_bad_anchors ... ok", result.stdout)
        self.assertIn("control_role_table_pages_geometry_and_bounds ... ok", result.stdout)
        self.assertIn("control_ram_mapping_pages_derive_exact_array_and_reject_bad_anchors ... ok", result.stdout)
        self.assertIn("control_ram_mapping_entry_maps_exact_page_and_index ... ok", result.stdout)
        self.assertIn("4 passed; 0 failed", result.stdout)

    def test_negative_control_missing_seal_break_invalidation_is_detected(self):
        source = FIXED.read_text()
        original = "        tlbi();\n        for (&page, value) in pages.iter().zip(readonly) {"
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(original, "        for (&page, value) in pages.iter().zip(readonly) {")
        result = execute(self.folder / "negative-seal-missing-break-tlbi", self.dependencies,
                         TABLES.read_text(),
            ("--exact", "production::control_seal_breaks_then_makes_all_aliases_with_two_invalidations"),
            "negative-seal-missing-break-tlbi", fixed_source=mutant)
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("one break and one make broadcast invalidation", result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)

    def test_negative_control_missing_seal_make_invalidation_is_detected(self):
        source = FIXED.read_text()
        original = ("        tlbi();\n        for &page in pages.iter() {\n"
                    "            // SAFETY: bounded read of the just-published RO alias pair.")
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(original, ("        for &page in pages.iter() {\n"
                    "            // SAFETY: bounded read of the just-published RO alias pair."))
        result = execute(self.folder / "negative-seal-missing-make-tlbi", self.dependencies,
                         TABLES.read_text(),
            ("--exact", "production::control_seal_breaks_then_makes_all_aliases_with_two_invalidations"),
            "negative-seal-missing-make-tlbi", fixed_source=mutant)
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("one break and one make broadcast invalidation", result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)

    def test_negative_control_missing_boot_seal_cpu0_gate_is_detected(self):
        source = FIXED.read_text()
        original = ("        if cpu::registered_slot() != Some(0) {\n"
                    "            return Err(SvcError::Unauthorized);\n"
                    "        }\n        let pages = boot_pages(anchors)?;")
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(original, "        let pages = boot_pages(anchors)?;")
        result = execute(self.folder / "negative-seal-missing-cpu0", self.dependencies,
                         TABLES.read_text(),
            ("--exact", "production::control_boot_seal_requires_cpu0"),
            "negative-seal-missing-cpu0", fixed_source=mutant)
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("control_boot_seal_requires_cpu0 ... FAILED", result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)

    def test_negative_control_ram_mapping_geometry_bound_is_detected(self):
        # Pure geometry negative: runs on any host (no sparse backing needed).
        source = FIXED.read_text()
        original = ("        validate_static_pages(&pages)?;\n        Ok(pages)\n    }\n\n"
                    "    /// Exact direct-map L3 page")
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(original, "        Ok(pages)\n    }\n\n    /// Exact direct-map L3 page")
        result = execute(self.folder / "negative-ram-mapping-bound", self.dependencies,
                         TABLES.read_text(),
            ("--exact", "production::control_ram_mapping_pages_derive_exact_array_and_reject_bad_anchors"),
            "negative-ram-mapping-bound", fixed_source=mutant)
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("control_ram_mapping_pages_derive_exact_array_and_reject_bad_anchors ... FAILED",
                      result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)

    def test_negative_control_missing_asid_retirement_is_detected(self):
        source = TABLES.read_text()
        original = "invalidate_user_asid(self.header.space.asid);"
        self.assertGreater(source.count(original), 0)
        mutant = source.replace(original, "// negative: missing completed ASID invalidation")
        result = execute(self.folder / "negative-missing-asid", self.dependencies, mutant,
            ("--exact", "production::retire_records_parent_unlink_and_asid_before_each_physical_reclaim"), "negative-missing-asid")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("ASID retirement must precede physical table reclaim", result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)

    def test_negative_control_registered_owner_cannot_use_seal_cpu_fallback(self):
        source = FIXED.read_text()
        original = "task_services::owner_context::registered_binding(self.binding.actor)?"
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(original,
            "None::<cyxia_kernel_core::security::memory::process_owner::OwnerBinding>")
        result = execute(self.folder / "negative-legacy-seal-fallback", self.dependencies, TABLES.read_text(),
            ("--exact", "production::registered_vm_cannot_fall_back_to_legacy_seal_cpu"),
            "negative-legacy-seal-fallback", fixed_source=mutant)
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)

    def test_negative_control_actual_entry_requires_both_owner_hooks(self):
        source = BUSINESS.read_text()
        for name, original, replacement in (
            ("missing-enter", "match group.observe_owner_enter_diagnosed(tables, context) {",
             "match Ok::<(), (u8, SvcError)>(()) {"),
            ("missing-stop", "group\n            .observe_owner_stopped(context)",
             "Ok::<(), SvcError>(())"),
        ):
            with self.subTest(name=name):
                self.assertEqual(source.count(original), 1)
                result = execute(self.folder / ("negative-owner-" + name), self.dependencies, TABLES.read_text(),
                    ("--exact", "production::actual_tracked_entry_observes_enter_and_validated_stop_in_order"),
                    "negative-owner-" + name, business_source=source.replace(original, replacement))
                self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
                self.assertIn("0 passed; 1 failed", result.stdout)

    def test_negative_control_cpu0_requires_its_route_and_exact_captured_translation(self):
        source = BUSINESS.read_text()
        route = block(source, "pub(in super::super) fn tracked_entry_active(")
        no_route = source.replace(route, route[:route.index("{") + 1] + " false }")
        verify = block(source, "pub(in super::super) fn verify_tracked_capture(")
        self.assertEqual(verify.count("consume_captured_root(active, stopped);"), 1)
        assumed = verify.replace("consume_captured_root(active, stopped);",
            "let assumed = active.swap(0, Ordering::AcqRel); stopped.store(assumed, Ordering::Release);")
        for name, mutated, case in (
            ("missing-cpu0-route", no_route, "actual_tracked_cpu0_entry_uses_registered_mailbox_and_stable_context"),
            ("assumed-cpu0-root", source.replace(verify, assumed), "actual_tracked_entry_keeps_owner_running_when_stop_is_unproved"),
        ):
            with self.subTest(name=name):
                result = execute(self.folder / ("negative-" + name), self.dependencies, TABLES.read_text(),
                    ("--exact", "production::" + case), "negative-" + name, business_source=mutated)
                self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
                self.assertIn("0 passed; 1 failed", result.stdout)

    def test_negative_control_pin_release_before_window_is_detected(self):
        source = TABLES.read_text()
        edit = block(source, "fn edit<R>(")
        window = re.search(r"    let result =\s*unsafe \{.*?\};", edit, re.S).group(0)
        release = re.search(r"    ledger\n        \.release_ref\(.*?\n        \.unwrap_or_else\(.*?;", edit, re.S).group(0)
        self.assertEqual(edit.count(window), 1); self.assertEqual(edit.count(release), 1)
        changed = edit.replace(window, "// negative: defer window until after Pin release").replace(release, release + "\n" + window)
        mutant = source.replace(edit, changed)
        result = execute(self.folder / "negative-early-unpin", self.dependencies, mutant,
            ("--exact", "production::actual_pin_is_held_inside_window_and_released_after_both_results"), "negative-early-unpin")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("actual Pin missing while table window is open", result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)

    def test_actual_entry_borrow_cannot_escape_actual_window_signature(self):
        probe = """
#[test]
fn entry_borrow_must_not_escape() {
    let _escaped = unsafe {
        machine::table_window::with_entry(0x45a0_0000, 0, |entry| Ok(entry))
    };
}
"""
        result = execute(self.folder / "compile-fail-entry-escape", self.dependencies,
                         TABLES.read_text(), variant="COMPILE_FAIL_ENTRY_BORROW_ESCAPE",
                         extra_source=probe, compile_only=True)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("lifetime may not live long enough", result.stderr)

    def test_actual_static_entry_borrow_cannot_escape_actual_window_signature(self):
        probe = """
#[test]
fn static_entry_borrow_must_not_escape() {
    let _escaped = unsafe {
        machine::table_window::with_static_entry(0x4020_0000, 0, |entry| Ok(entry))
    };
}
"""
        result = execute(self.folder / "compile-fail-static-entry-escape", self.dependencies,
                         TABLES.read_text(), variant="COMPILE_FAIL_STATIC_ENTRY_BORROW_ESCAPE",
                         extra_source=probe, compile_only=True)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("lifetime may not live long enough", result.stderr)

    def test_static_window_callback_cannot_invalidate_borrowed_ledger_proof(self):
        probe = """
fn static_ledger_must_not_mutate_in_callback(fixed: fixed_tables::Root, ledger: &mut Ledger<'_>) {
    let _ = fixed.with_entry(ledger, 0, |_| {
        ledger.claim_static_dma(fixed.address()..fixed.address() + PAGE as u64,
            Owner { slot: 0x8000_0000, generation: 1 })
    });
}
"""
        result = execute(self.folder / "compile-fail-static-ledger-mutation", self.dependencies,
                         TABLES.read_text(), variant="COMPILE_FAIL_STATIC_LEDGER_MUTATION",
                         production_extra_source=probe, compile_only=True)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("E0500", result.stderr)
        self.assertIn("closure requires unique access", result.stderr)

    def test_negative_control_missing_image_alias_write_is_detected(self):
        source = ALIASES.read_text()
        original = "unsafe { leaf.write_volatile(descriptor) };"
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(original, "let _ = (leaf, descriptor); // negative: omit relocated-image write")
        result = execute(self.folder / "negative-missing-image-alias", self.dependencies, TABLES.read_text(),
            ("--exact", "production::actual_page_aliases_read_and_write_both_pairs_and_single_pool_alias"),
            "negative-missing-image-alias", alias_source=mutant)
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("both alias writes must happen", result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)

    def test_negative_control_missing_root_ancestor_check_is_detected(self):
        source = WINDOW_PATH.read_text()
        original = "aliases_match &= observed == Some(expected);"
        self.assertEqual(source.count(original), 1)
        mutant = source.replace(original, "aliases_match &= physical == path.root || observed == Some(expected);")
        result = execute(self.folder / "negative-missing-root-ancestor", self.dependencies, TABLES.read_text(),
            ("--exact", "production::actual_window_path_requires_all_control_aliases_readonly"),
            "negative-missing-root-ancestor", window_path_source=mutant)
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("right: Err(Unauthorized)", result.stdout + result.stderr)
        self.assertIn("0 passed; 1 failed", result.stdout)


if __name__ == "__main__":
    unittest.main()
