"""Execute the real guest fault-report and console stream sources atomically.

The real smp report/defer/serialize source, the real resident console drain and
checkpoint contract, the real kernel-core OutputQueue / DeferredReports and the
real transport encoder are compiled into a host harness. The UART is a
deterministic byte wire with a checkpoint seam; this establishes frame
atomicity and sequence custody, not native timing or a live QEMU run.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import block, declaration
from tests.host.test_signed_startup_wait import function


ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))
INPUTS = (
    "kernel/src/arch/aarch64/smp.rs",
    "kernel/src/arch/aarch64/console.rs",
    "kernel/src/arch/aarch64/production/resident.rs",
    "crates/kernel-core/src/console.rs",
    "crates/contracts/src/transport.rs",
    "tests/host/test_signed_uart_atomic.py",
    "tests/host/signed_uart_atomic_harness.rs.in",
)


def source_program():
    console = (ROOT / "crates/kernel-core/src/console.rs").read_text()
    transport = (ROOT / "crates/contracts/src/transport.rs").read_text()
    smp = (ROOT / "kernel/src/arch/aarch64/smp.rs").read_text()
    resident = (ROOT / "kernel/src/arch/aarch64/production/resident.rs").read_text()
    arch_console = (ROOT / "kernel/src/arch/aarch64/console.rs").read_text()
    output = "\n".join((
        block(console, "pub struct OutputQueue<const N: usize> {"),
        block(console, "impl<const N: usize> OutputQueue<N> {"),
        console[console.index("/// Bounded FIFO of complete report payloads"):
                console.index("#[cfg(test)]")],
    ))
    transmit = block(console, "pub enum TransmitError {", attributes=True) + "\n" + function(
        console, "pub fn write_frame(")
    reports = smp[smp.index("/// Bytes the sole CPU0 stream queue retains"):
                  smp.index("pub(super) fn check_failures()")]
    constants = "\n".join(declaration(resident, name) for name in (
        "STATUS", "DISCARD_LINE", "STATUS_PENDING", "RX_BYTES_PER_TURN",
        "TX_BYTES_PER_TURN"))
    actual_console = resident[resident.index("/// Checkpoints identify"):
                              resident.index("\n#[cfg(not(cyxia_signed_resident))]\npub(crate) fn run(")]
    template = Path(__file__).with_name("signed_uart_atomic_harness.rs.in").read_text()
    return (template
            .replace("//<<TRANSPORT>>", transport[transport.index("pub fn crc32"):])
            .replace("//<<OUTPUT_QUEUE>>", output)
            .replace("//<<WRITE_FRAME>>", transmit)
            .replace("//<<REPORT_PAYLOAD>>", function(smp, "pub(crate) fn report_payload<'a>"))
            .replace("//<<DEFERRED_REPORTS>>", reports)
            .replace("//<<REPORT>>", function(smp, "pub(crate) fn report("))
            .replace("//<<ENQUEUE>>", function(
                arch_console, "pub(crate) fn enqueue_resident_frame("))
            .replace("//<<CONSOLE_CONSTANTS>>", constants)
            .replace("//<<CONSOLE>>", actual_console))


class SignedUartAtomicTests(unittest.TestCase):
    def test_real_report_and_console_sources_keep_fault_frames_atomic(self):
        evidence = os.environ.get("CYXIA_UART_ATOMIC_EVIDENCE")
        with tempfile.TemporaryDirectory(prefix="cyx-uart-atomic-") as temporary:
            directory = Path(temporary)
            source, binary = directory / "uart_atomic.rs", directory / "uart_atomic"
            source.write_text(source_program())
            command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "-O", "--test",
                       str(source), "-o", str(binary)]
            built = subprocess.run(command, text=True, capture_output=True, timeout=60)
            ran = None
            if built.returncode == 0:
                ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"],
                                     text=True, capture_output=True, timeout=30)
            if evidence:
                saved = Path(evidence)
                saved.mkdir(parents=True, exist_ok=True)
                (saved / "uart_atomic.rs").write_text(source.read_text())
                (saved / "compile.log").write_text(built.stdout + built.stderr)
                (saved / "run.log").write_text("" if ran is None else ran.stdout + ran.stderr)
                (saved / "inputs.json").write_text(json.dumps({
                    "sources": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                for name in INPUTS},
                    "compile_command": command,
                    "compile_exit": built.returncode,
                    "run_command": [str(binary), "--test-threads=1", "--nocapture"],
                    "run_exit": None if ran is None else ran.returncode,
                    "seams": ["deterministic UART byte wire with checkpoint seam",
                              "serialized CPU0 direct log", "no native timing claim"],
                }, indent=2) + "\n")
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            print(ran.stdout + ran.stderr, flush=True)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == "__main__":
    unittest.main()
