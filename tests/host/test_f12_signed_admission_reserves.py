"""Execute the signed-business pre-admission reserve composition verbatim.

The host fixture substitutes finite owner inputs; it does not establish
physical service supply, scheduler admission, or F12 runtime acceptance.
"""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
SUPPLY = BUSINESS.with_suffix("") / "completion_supply.rs"

PREAMBLE = r'''
#![allow(dead_code, unused_variables)]
#[derive(Debug, PartialEq, Eq)]
enum Error { Invalid, Exhausted, Denied }
#[derive(Clone, Copy)]
struct Contract { budget_ns: u64 }
const GROUP_CPU: usize = 2;
mod network_worker {
    pub const BUDGET_NS: u64 = 5_000_000;
    pub fn owns_slot(slot: usize) -> bool { slot == 0 }
    pub fn staged(epoch: u64) -> bool { epoch == 1 }
}
mod file_owner { pub const CPU: usize = 3; }
struct Grant { child_budget_ns: u64, contexts: u16 }
impl Grant {
    fn native_owner_profile(&self) -> &Self { self }
    fn max_contexts(&self) -> u16 { self.contexts }
}
struct FileOwner(u64);
impl FileOwner { fn budget_ns(&self) -> u64 { self.0 } }
struct Package { grant: Grant, file_owner: FileOwner }
'''

TESTS = r'''
fn package(child: u64, contexts: u16, file: u64) -> Package {
    Package { grant: Grant { child_budget_ns: child, contexts },
              file_owner: FileOwner(file) }
}
#[test]
#[cfg(cyxia_business_realtime)]
fn rt_promise_fits_only_after_every_owner_has_reserved() {
    let p = package(0, 1, 0);
    let check = |q| preflight(90_000_000, 1, 1, &p, Some(Contract { budget_ns: q }));
    assert_eq!(check(89_000_000), Ok(89_000_000));
    assert_eq!(check(89_000_001), Err(Error::Denied));
}
#[test]
fn ordinary_zero_is_never_admitted() {
    assert_eq!(remaining(0, 1, 1, &package(0, 1, 0)), Err(Error::Exhausted));
}
#[test]
#[cfg(cyxia_completion_supply)]
fn settlement_only_reserves_without_saturating_into_a_zero_promise() {
    let p = package(0, 1, 0);
    assert_eq!(remaining(999_999, 1, 1, &p), Err(Error::Exhausted));
    assert_eq!(remaining(1_000_000, 1, 1, &p), Err(Error::Exhausted));
    assert_eq!(remaining(1_000_001, 1, 1, &p), Ok(1));
    assert_eq!(remaining(90_000_000, 1, 1, &p), Ok(89_000_000));
}
#[test]
#[cfg(cyxia_resident_net)]
fn resident_network_insufficient_exact_and_positive_remainder() {
    let p = package(0, 1, 0);
    assert_eq!(remaining(4_999_999, 0, 1, &p), Err(Error::Exhausted));
    assert_eq!(remaining(5_000_000, 0, 1, &p), Err(Error::Exhausted));
    assert_eq!(remaining(5_000_001, 0, 1, &p), Ok(1));
    assert_eq!(remaining(5_000_000, 0, 2, &p), Ok(5_000_000));
}
#[test]
#[cfg(cyxia_business_task_services)]
fn child_and_file_reserves_are_charged_once_to_the_same_ceiling() {
    let p = package(10, 4, 5);
    assert_eq!(remaining(36, 3, 1, &p), Ok(1));
    assert_eq!(remaining(35, 3, 1, &p), Err(Error::Exhausted));
    assert_eq!(remaining(34, 3, 1, &p), Err(Error::Exhausted));
    assert_eq!(remaining(100, 3, 1, &package(u64::MAX, 4, 0)), Err(Error::Exhausted));
    assert_eq!(remaining(100, 3, 1, &package(1, 0, 0)), Err(Error::Invalid));
}
'''

class SignedAdmissionReserves(unittest.TestCase):
    def test_actual_reserve_block_in_independent_feature_profiles(self):
        text = BUSINESS.read_text()
        anchor = "    let budget_ns = SIGNED_PROFILE.business_budget_ns();\n"
        self.assertEqual(text.count(anchor), 1)
        # Supply the ceiling fixture at the existing immutable profile source;
        # all subsequent reserve expressions are taken from actual production.
        prepare = text.split("pub(super) fn prepare(", 1)[1].split("fn publish_prepared_context(", 1)[0]
        # Exercise the exact code before any backing, client or service
        # staging. The harness has no substitutes for those side effects.
        end = "    let storage = backing(business_record(slot));"
        self.assertLess(prepare.index(anchor), prepare.index(end))
        block = prepare.split(anchor, 1)[1].split(end, 1)[0]
        self.assertIn("budget_ns == 0", block)
        supply = SUPPLY.read_text()
        # A prose marker after these helpers previously pulled unrelated
        # scheduler routines into this harness when the comment changed.
        start = supply.index("const WINDOW_RESERVE_NS:")
        last = supply.index("pub(super) const fn admission_completion_ns(", start)
        end = supply.index("\n}", last) + 2
        functions = supply[start:end]
        self.assertEqual(functions.count("pub(super) const fn admission_"), 3)
        source = PREAMBLE + "\nmod completion_supply {\n" + functions + "\n}\n"
        source += "fn remaining(budget_ns:u64, slot:usize, epoch:u64, package:&Package) -> Result<u64,Error> { preflight(budget_ns, slot, epoch, package, None) }\n"
        source += "fn preflight(budget_ns:u64, slot:usize, epoch:u64, package:&Package, realtime_contract:Option<Contract>) -> Result<u64,Error> {\n"
        source += block + "\nOk(budget_ns)\n}\n" + TESTS
        profiles = (
            (),
            ("cyxia_completion_supply",),
            ("cyxia_completion_supply", "cyxia_business_realtime"),
            ("cyxia_resident_net", "cyxia_business_task_services", "cyxia_file_owner_package",
             'feature="v0303-group-parallel-trial"', 'feature="v0303-group-arena-trial"'),
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "reserves.rs"
            path.write_text(source)
            for index, cfgs in enumerate(profiles):
                with self.subTest(cfgs=cfgs):
                    executable = Path(tmp) / f"reserves-{index}"
                    command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", "-O"]
                    for cfg in cfgs:
                        command += ["--cfg", cfg]
                    result = subprocess.run(command + [str(path), "-o", str(executable)],
                                            text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    result = subprocess.run([str(executable)], text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

if __name__ == "__main__":
    unittest.main()
