"""Check actual VM pool ownership in both single- and dual-bank builds."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class PrivatePages(unittest.TestCase):
    def test_all_roles_share_free_frames(self):
        harness = Path(__file__).with_name("browser_private_pool.rs")
        with tempfile.TemporaryDirectory(prefix="cyxia-private-pool-") as temporary:
            binary = Path(temporary) / "pool"
            for fusion in (False, True):
                with self.subTest(fusion=fusion):
                    flags = ["--cfg", 'feature="fusion-chromium-internet"'] if fusion else []
                    subprocess.run([os.environ.get("RUSTC", "rustc"), "--test", "--edition=2024",
                                    *flags, str(harness), "-o", binary], check=True, timeout=90)
                    subprocess.run([binary], check=True, timeout=60)


if __name__ == "__main__":
    unittest.main()
