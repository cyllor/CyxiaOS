"""Run the production zero-tail caller with a bounded read seam.

These checks cover exact coverage, nonzero/error refusal and batching. They do
not emulate device timing or claim native acceptance.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tests.host.test_scratch_block_metered import function, item
from tests.host.test_scratch_zero_batch import unblock_macos_binary


ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))
VOLUME = ROOT / "kernel/src/arch/aarch64/production/media_staging/volume.rs"
EPOCH_IO = ROOT / "crates/kernel-core/src/security/epoch_redo_v0199.rs"

SEAM = r'''
#![allow(dead_code)]
use std::ops::Range;
const BLOCK_BYTES: usize = 4096;
const BLOCK_COUNT: u32 = 131072;
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum SecurityError { Conflict, Unknown, Invalid }
type Error = SecurityError;
#[derive(Default)] struct Disk {
    reads: usize,
    batches: Vec<(u32, usize)>,
    covered: Vec<u32>,
    dirty: Option<(u32, usize)>,
    fail: Option<u32>,
}
impl Disk {
    fn fill(&mut self, block: u32, out: &mut [u8; BLOCK_BYTES]) -> Result<(), SecurityError> {
        self.covered.push(block);
        if self.fail == Some(block) { return Err(SecurityError::Unknown); }
        out.fill(0);
        if let Some((dirty, offset)) = self.dirty {
            if block == dirty { out[offset] = 1; }
        }
        Ok(())
    }
}
impl EpochBlockIo for Disk {
    fn read(&mut self, block: u32, out: &mut [u8; BLOCK_BYTES]) -> Result<(), SecurityError> {
        self.reads += 1; self.fill(block, out)
    }
    fn check_zero_blocks(&mut self, first: u32, blocks: usize) -> Result<(), SecurityError> {
        self.batches.push((first, blocks));
        // Exercise the actual default byte checker with a separately named
        // receiver; native batching is exercised by the scratch caller tests.
        Fallback(self).check_zero_blocks(first, blocks)
    }
    fn write(&mut self, _: u32, _: &[u8; BLOCK_BYTES]) -> Result<(), Error> { unreachable!() }
    fn flush(&mut self) -> Result<(), Error> { unreachable!() }
}
struct Fallback<'a>(&'a mut Disk);
impl EpochBlockIo for Fallback<'_> {
    fn read(&mut self, block: u32, out: &mut [u8; BLOCK_BYTES]) -> Result<(), Error> { self.0.read(block,out) }
    fn write(&mut self, _: u32, _: &[u8; BLOCK_BYTES]) -> Result<(), Error> { unreachable!() }
    fn flush(&mut self) -> Result<(), Error> { unreachable!() }
}
'''

CASES = r'''
#[test]
fn complete_redo_tail_uses_bounded_batches_without_skipping_bytes() {
    let mut disk = Disk::default();
    assert_eq!(require_zero_blocks(&mut disk, 8..4098), Ok(()));
    assert_eq!(disk.covered, (8..4098).collect::<Vec<_>>());
    assert_eq!(disk.batches.len(), 1023, "production zero scan never uses the bounded zero-read interface");
    assert_eq!(disk.reads, 4090, "default backend must still read every block");
    assert_eq!(disk.batches.last(), Some(&(4096, 2)));
}
#[test]
fn every_byte_of_a_full_batch_is_checked() {
    for byte in 0..MAX_ZERO_READ_BLOCKS * BLOCK_BYTES {
        let mut disk = Disk { dirty: Some((8 + (byte / BLOCK_BYTES) as u32, byte % BLOCK_BYTES)),
                              ..Disk::default() };
        assert_eq!(require_zero_blocks(&mut disk, 8..12), Err(SecurityError::Conflict), "missed byte {byte}");
    }
}
#[test]
fn partial_tail_checks_its_last_byte_without_reading_past_end() {
    let mut disk = Disk { dirty: Some((4097, 4095)), ..Disk::default() };
    assert_eq!(require_zero_blocks(&mut disk, 4093..4098), Err(SecurityError::Conflict));
    assert_eq!(disk.covered, vec![4093,4094,4095,4096,4097]);
}
#[test]
fn read_error_is_preserved_without_claiming_zero_or_retrying() {
    let mut disk = Disk { fail: Some(11), ..Disk::default() };
    assert_eq!(require_zero_blocks(&mut disk, 8..16), Err(SecurityError::Unknown));
    assert_eq!(disk.covered, vec![8,9,10,11]);
}
#[test]
fn empty_range_has_no_io() {
    let mut disk = Disk::default();
    assert_eq!(require_zero_blocks(&mut disk, 8..8), Ok(()));
    assert!(disk.covered.is_empty() && disk.batches.is_empty());
}
#[test]
fn malformed_default_batch_has_no_io() {
    for (first, blocks) in [(8,0),(8,5),(u32::MAX,1),(u32::MAX,4),(BLOCK_COUNT-1,2)] {
        let mut disk = Disk::default();
        assert_eq!(Fallback(&mut disk).check_zero_blocks(first,blocks), Err(SecurityError::Invalid));
        assert!(disk.covered.is_empty());
    }
}
#[test]
fn final_volume_block_is_allowed_but_no_following_block_is_read() {
    let mut disk = Disk::default();
    assert_eq!(Fallback(&mut disk).check_zero_blocks(BLOCK_COUNT-1,1), Ok(()));
    assert_eq!(disk.covered, vec![BLOCK_COUNT-1]);
}
'''


class FileZeroScanTests(unittest.TestCase):
    def test_actual_zero_scan_covers_and_batches_the_complete_tail(self):
        source = function(VOLUME.read_text(), "require_zero_blocks")
        io_source = EPOCH_IO.read_text()
        interface = item(io_source, "pub trait EpochBlockIo {")
        bound = re.search(r"pub const MAX_ZERO_READ_BLOCKS: usize = [^;]+;", io_source).group()
        with tempfile.TemporaryDirectory(prefix="cyx-zero-tail-") as temporary:
            directory = Path(temporary)
            program, binary = directory / "scan.rs", directory / "scan"
            program.write_text(SEAM + bound + interface + source + CASES)
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "-O",
                                    "--test", str(program), "-o", str(binary)],
                                   text=True, capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            unblock_macos_binary(binary)
            ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"],
                                 text=True, capture_output=True, timeout=120)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            print(ran.stdout)


if __name__ == "__main__":
    unittest.main()
