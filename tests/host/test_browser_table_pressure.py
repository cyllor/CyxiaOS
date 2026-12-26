"""Exercise the real browser page-table walk over a private, aligned host bank."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class BrowserTablePressure(unittest.TestCase):
    def test_reuse_without_discarding_protected_or_live_entries(self):
        source = (ROOT / "kernel/src/arch/aarch64/smp/browser_start/vm.rs").read_text()
        methods = source[source.index("    pub(super) fn root("):source.index("    fn alloc(")]
        table_type = source[source.index("#[repr(C, align(4096))]"):source.index("static mut TABLES_RAM")]
        program = r"""
mod vm {
    type Result<T> = core::result::Result<T, i64>;
    const TABLES: usize = 5;
    const HIGH: u64 = 0;
    const PAGE: u64 = 4096;
    const PA: u64 = 0x0000_ffff_ffff_f000;
    const GIB: u64 = 1 << 30;
    fn phys(address: u64) -> u64 { address }
    fn report(_: &str, _: u64, _: u64, _: u64) {}
    fn barrier() {}
    TABLE_TYPE
    struct Vm {
        tables: usize,
        free_tables: [u64; TABLES.div_ceil(64)],
        bank: Box<core::cell::UnsafeCell<[Table; TABLES]>>,
    }
    impl Vm {
        fn tables(&self) -> *mut Table { self.bank.get().cast() }
        METHODS
    }
    #[test]
    fn churn() {
        let mut vm = Vm { tables: 1, free_tables: [0], bank: Box::new(core::cell::UnsafeCell::new([Table([0; 512]); TABLES])) };
        // A PROT_NONE leaf retains a physical frame despite the clear valid bit.
        unsafe { vm.pte(0, true).unwrap().unwrap().write_volatile(PAGE); }
        for i in 1..80 {
            let va = i * GIB;
            let ptr = vm.pte(va, true).unwrap().unwrap();
            unsafe { ptr.write_volatile(2 * PAGE | 3); }
            assert_eq!(vm.pte(va + (1 << 21), true), Err(-12));
            assert_eq!(unsafe { ptr.read_volatile() }, 2 * PAGE | 3);
            unsafe { ptr.write_volatile(0); }
            assert_eq!(unsafe { vm.pte(0, false).unwrap().unwrap().read_volatile() }, PAGE);
        }
        // The root path we are extending must survive an empty-child sweep.
        let last = 79 * GIB + (1 << 21);
        let ptr = vm.pte(last, true).unwrap().unwrap();
        unsafe { ptr.write_volatile(PAGE | 3); }
        assert_eq!(vm.pte(last, false).unwrap(), Some(ptr));
        assert!(vm.pte(GIB, false).unwrap().is_none());
        assert_eq!(vm.pte(1 << 39, true), Err(-14));
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "walk.rs"
            path.write_text(program.replace("TABLE_TYPE", table_type).replace("METHODS", methods))
            subprocess.run(["rustc", "--test", "--edition=2024", str(path), "-o", str(path.with_suffix(""))], check=True)
            subprocess.run([str(path.with_suffix(""))], check=True)


if __name__ == "__main__":
    unittest.main()
