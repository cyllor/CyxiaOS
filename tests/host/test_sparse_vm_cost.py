"""Count actual sparse metadata visits without using host wall time as a native verdict.

Only iterator observations are added to a temporary copy of virtual_ranges.rs.
Native Vm methods remain the existing verbatim source extraction; hardware and
FrameMeta effects use that harness's documented seams. This is a deterministic
work bound, not a PMU, QEMU, or Chromium acceptance measurement.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import unittest

from tests.host.test_chromium_native_vm import VIRTUAL, execute, harness_source

COUNTER = """
mod sparse_row_cost {
    use std::cell::Cell;
    thread_local! { static VISITS: Cell<usize> = const { Cell::new(0) }; }
    pub fn hit() { VISITS.with(|v| v.set(v.get() + 1)); }
    pub fn reset() { VISITS.with(|v| v.set(0)); }
    pub fn total() -> usize { VISITS.with(Cell::get) }
}
"""

CASES = """
        #[test]
        fn sparse_cost_zero_hold_projection_has_no_capacity_scan() {
            let mut pages = SparsePages::<u32, 2048>::new();
            let scope = SparsePageScope::for_slot(0, 2).unwrap();
            pages.insert(0, 0, 7).unwrap();
            crate::sparse_row_cost::reset();
            let _view = pages.scoped_reserving(scope, 0).unwrap();
            let visits = crate::sparse_row_cost::total();
            println!("zero_hold_projection rows={visits}");
            assert_eq!(visits, 0, "zero withheld pages cannot exceed any free capacity");
        }

        #[test]
        fn sparse_cost_zero_hold_mutations_use_canonical_work_bound() {
            const N: usize = 2048;
            let mut pages = SparsePages::<u32, N>::new();
            let scope = SparsePageScope::for_slot(0, 2).unwrap();
            let mut view = pages.scoped(scope);
            crate::sparse_row_cost::reset();
            view.insert(0, 0, 7).unwrap();
            let inserted = crate::sparse_row_cost::total();
            println!("zero_hold_insert rows={inserted}");
            assert!(inserted <= N + 1, "scoped insertion repeated a canonical missing-key/capacity search");

            crate::sparse_row_cost::reset();
            assert_eq!(view.upsert(0, 1, 9), Ok(None));
            let updated = crate::sparse_row_cost::total();
            println!("zero_hold_upsert rows={updated}");
            assert!(updated <= 2 * N + 2, "scoped upsert repeated canonical admission");

            crate::sparse_row_cost::reset();
            view.can_insert_range(0, 0..3).unwrap();
            let range = crate::sparse_row_cost::total();
            println!("zero_hold_range rows={range}");
            assert!(range <= 2 * N, "zero withholding repeated canonical range/capacity checks");
        }

        #[test]
        fn sparse_cost_first_fault_has_bounded_repeated_key_work() {
            let mut v = vm_with_geometry(placement::AnonymousGeometry::BrowserTrial256GiBV1);
            let address = complete(v.linux_vm(SPACE, 123, 1,
                linux_mmap(0, 3, Protection::ReadWrite, false)));
            let context = current_fault(&v, address, true);
            crate::sparse_row_cost::reset();
            assert!(v.fault(SPACE, &context));
            let visits = crate::sparse_row_cost::total();
            println!("first_anonymous_fault rows={visits} capacity={SPARSE_PAGE_SLOTS}");
            // Retain the original first-touch row bound. The reservation
            // turn still pays usage and canonical insertion/lookup work.
            assert!(visits <= 4 * SPARSE_PAGE_SLOTS + 4,
                "one empty first touch repeatedly rescanned the full sparse pool");
            assert_eq!(v.states.len(), 1);
            let state = *v.states.get(0, 0).unwrap();
            let saved = state.reserved_handle(&v.header.pending_frames).unwrap().expect("first fault must retain its frame");
            assert!(state.mapping().is_none() && !state.reserved_committed);
            assert_eq!(v.tables.leaf(SPACE, address), Ok(0));
            assert_eq!(v.usage().unwrap().committed_pages, 3);
            EFFECTS.with(|e| {
                assert!(e.borrow().commits.is_empty());
                assert_eq!(e.borrow().publications, 0);
            });

            let fresh = current_fault(&v, address, true);
            assert_eq!((context.esr & 0x3f, fresh.esr & 0x3f), (5, 7));
            assert!(!v.fault(SPACE, &context), "old parent-level ESR must not resume");
            crate::sparse_row_cost::reset();
            assert!(v.fault(SPACE, &fresh));
            let completion = crate::sparse_row_cost::total();
            println!("anonymous_fault_completion rows={completion} capacity={SPARSE_PAGE_SLOTS}");
            // This same empty-pool fixture has its retained row in physical
            // slot zero: one usage pass and one mutable lookup finish it.
            // These are per-fixture visits, not a general occupancy ceiling.
            assert!(completion <= SPARSE_PAGE_SLOTS + 1,
                "completion repeated a missing-key or insertion scan");
            assert_eq!(v.states.len(), 1);
            let state = v.states.get(0, 0).unwrap();
            assert_eq!(state.mapping().unwrap().frame.handle, saved);
            assert!(state.reserved.is_none() && !state.reserved_committed);
            assert!(!state.mapping().unwrap().execute);
            assert_ne!(v.tables.leaf(SPACE, address).unwrap(), 0);
            assert_eq!(v.usage().unwrap().committed_pages, 3);
            EFFECTS.with(|e| {
                assert_eq!(e.borrow().commits, [saved]);
                assert_eq!(e.borrow().publications, 1);
                assert_eq!(e.borrow().paths.len(), 1);
            });
            LEDGER.with(|l| assert_eq!(l.borrow().reserved, [saved]));
        }

        #[test]
        fn sparse_cost_scope_capacity_and_error_order_remain_exact() {
            let scope = SparsePageScope::for_slot(0, 2).unwrap();
            for withheld in [0, 1, 2] {
                let mut pages = SparsePages::<u32, 4>::new();
                // A foreign address space consumes shared physical capacity.
                pages.insert(2, 0, 41).unwrap();
                {
                    let mut view = pages.scoped_reserving(scope, withheld).unwrap();
                    let available = 3 - withheld;
                    assert_eq!(view.insert(2, 0, 1), Err(SvcError::Invalid));
                    assert_eq!(view.upsert(2, 0, 1), Err(SvcError::Invalid));
                    for page in 0..available { view.insert(0, page as u64, 7).unwrap(); }
                    assert_eq!(view.insert(0, 0, 9), Err(SvcError::Conflict),
                        "duplicate key wins over capacity failure");
                    assert_eq!(view.upsert(0, 0, 11), Ok(Some(7)),
                        "an existing row remains mutable at full scoped capacity");
                    assert_eq!(view.insert(0, available as u64, 1), Err(SvcError::Capacity));
                    assert_eq!(view.upsert(0, available as u64, 1), Err(SvcError::Capacity));
                    assert_eq!(view.can_insert_range(0, 0..available as u64 + 1), Err(SvcError::Capacity));
                    // Preserve the original error order for invalid insertion
                    // into an already full projection. Range validates scope first.
                    assert_eq!(view.insert(2, 0, 1), Err(SvcError::Capacity));
                    assert_eq!(view.upsert(2, 0, 1), Err(SvcError::Capacity));
                    assert_eq!(view.can_insert_range(2, 0..1), Err(SvcError::Invalid));
                }
                assert_eq!(pages.get(2, 0), Some(&41), "foreign row was modified");
                assert_eq!(pages.len(), 4 - withheld);
                assert!(pages.scoped_reserving(scope, withheld + 1).is_err());
            }
        }

"""

def counted_source(directory):
    original = VIRTUAL.read_text()
    # Observe every underlying physical row visited, including empty and
    # foreign rows. Count before flatten/filter so occupancy cannot hide work.
    instrumented, changes = re.subn(
        r"(self\s*\.entries\s*\.iter(?:_mut)?\(\))",
        r"\1.inspect(|_| crate::sparse_row_cost::hit())",
        original,
    )
    if changes < 8:
        raise ValueError("sparse iterator instrumentation no longer covers the actual source")
    tests = VIRTUAL.with_suffix("") / "tests.rs"
    instrumented = instrumented.replace(
        "#[cfg(test)]\nmod tests;",
        "#[cfg(test)]\n#[path = " + json.dumps(str(tests)) + "]\nmod tests;",
    )
    path = directory / "counted_virtual_ranges.rs"
    path.write_text(instrumented)
    source = harness_source()
    source = source.replace("extern crate self as cyxia_kernel_core;",
                            "extern crate self as cyxia_kernel_core;\n" + COUNTER, 1)
    source = source.replace("pub mod virtual_ranges;",
                            "#[path = " + json.dumps(str(path)) + "] pub mod virtual_ranges;", 1)
    marker = "        fn vm() -> Vm<'static>"
    if source.count(marker) != 1:
        raise ValueError("native fixture setup insertion point changed")
    source = source.replace(marker, CASES + marker, 1)
    return source, {
        "instrumented_iterator_sites": changes,
        "production_sparse_sha256": hashlib.sha256(original.encode()).hexdigest(),
        "counted_sparse_sha256": hashlib.sha256(instrumented.encode()).hexdigest(),
        "measurement": "underlying sparse row iterator visits; no host timing verdict",
    }


class SparseVmCostTests(unittest.TestCase):
    def test_actual_sparse_work_and_capacity_boundaries(self):
        with tempfile.TemporaryDirectory(prefix="cyx-sparse-cost-") as temporary:
            evidence = os.environ.get("CYX_NATIVE_VM_EVIDENCE_DIR")
            directory = Path(evidence) / "sparse-cost" if evidence else Path(temporary)
            directory.mkdir(parents=True, exist_ok=True)
            source, receipt = counted_source(directory)
            result = execute(source, "sparse-cost",
                             filters=("sparse_cost_", "--nocapture"),
                             features=("v0303-browser-capacity-trial",),
                             extra_inputs=(Path(__file__),))
            if evidence:
                (directory / "cost-instrumentation.json").write_text(json.dumps(receipt, indent=2) + "\n")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
