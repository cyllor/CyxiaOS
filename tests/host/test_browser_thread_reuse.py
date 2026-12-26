"""Run the browser's real clone, retire and identity paths with host memory."""
from pathlib import Path
import subprocess
import tempfile
import unittest

if __package__:
    from .test_governance_billing_priority import function
else:
    from test_governance_billing_priority import function

ROOT = Path(__file__).resolve().parents[2]


class ThreadReuse(unittest.TestCase):
    def test_churn_and_exhaustion(self):
        browser = ROOT / "kernel/src/arch/aarch64/smp/browser_start"
        source = (browser / "threads.rs").read_text()
        methods = "\n".join(function(source, signature) for signature in (
            "pub(super) fn id_at(", "pub(super) fn tid(", "pub(super) fn clone_thread(",
            "fn wake(", "pub(super) fn retire("))
        program = source[:source.index("// Separate static banks")]
        live = function((browser / "role_syscalls.rs").read_text(), "    fn live_tid(")
        program += "impl Process<'_> {\n" + methods + "\n" + live + "\n}\n"
        if "pair_retry::Retry" in program:
            program += f'#[path = "{browser / "pair_retry.rs"}"] mod pair_retry;\n'
        fixture = (Path(__file__).with_name("browser_thread_reuse.rs")).read_text()
        desktop = (ROOT / "kernel/src/desktop/user/threads.rs").read_text()
        allocator = function(desktop, "pub(crate) fn allocate_tid(")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "main.rs"
            path.write_text(fixture.replace("// PRODUCTION", program).replace("// TIDS", allocator))
            binary = path.with_suffix("")
            subprocess.run(["rustc", "--edition=2024", "--test", str(path), "-o", str(binary),
                            "--cfg", 'feature="ported"', "--cfg", 'feature="v0303-browser-wayland-selftest"',
                            "--cfg", 'feature="fusion-chromium-internet"'], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
