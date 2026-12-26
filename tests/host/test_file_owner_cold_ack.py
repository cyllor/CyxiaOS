"""Run native FILE query, segmented sync and cold ACK over a simulated disk."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_file_execution_lease import rust_item

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "crates/kernel-core"
OWNER = ROOT / "kernel/src/arch/aarch64/production/signed_business/file_owner/durable.rs"
TEMPLATE = Path(__file__).with_name("file_owner_cold_ack_harness.rs.in")


class FileOwnerColdAck(unittest.TestCase):
    def test_power_cuts_on_retained_ack(self):
        # Reuse the transaction suite's disk, public fixture and FSYNC path.
        # Select only this test, never run the included suite a second time.
        owner = OWNER.read_text()
        functions = "\n".join(rust_item(owner, name) for name in
                              ("fn query<", "fn allocate<", "fn reserve(", "fn verify_metadata_writes<"))
        client = OWNER.with_name("client_read.rs").read_text()
        sync = [owner[owner.index("pub(super) const CACHE_PAGES:"):
                      owner.index("pub(super) struct NamespaceResolve")],
                owner[owner.index("pub(super) const FSYNC_BYTES:"):owner.index("pub(super) const QUERY_BYTES:")],
                rust_item(owner, "pub(super) enum ResultBody"),
                rust_item(client, "struct ReadView"), rust_item(client, "impl ReadView")]
        sync.extend(rust_item(owner, name) for name in
                    ("fn sync_file<", "fn read_inode<", "fn read_data<", "fn verify_frozen_result<"))
        harness = TEMPLATE.read_text().replace(
            "FIXTURE_PATH", json.dumps(str(CORE / "tests/file_transactions_v1.rs"))
        ).replace("// OWNER_FUNCTIONS", functions).replace(
            "// NATIVE_SYNC", "\n".join(sync)
        ).replace("// CLIENT_WRITE", rust_item(client, "fn prepare_write("))
        with tempfile.TemporaryDirectory(prefix="cyx-file-cold-ack-") as tmp:
            root = Path(tmp)
            (root / "harness.rs").write_text(harness)
            (root / "Cargo.toml").write_text(
                '[package]\nname="file-owner-cold-ack-host"\nversion="0.1.0"\n'
                'edition="2024"\n[lib]\npath="harness.rs"\n[dependencies]\n'
                f'cyxia-kernel-core={{path={json.dumps(str(CORE))}}}\n'
                f'cyxia-ai-fs={{path={json.dumps(str(ROOT / "crates/ai-fs"))},features=["file-effects"]}}\n'
                'sha2="=0.10.9"\n[workspace]\n'
            )
            result = subprocess.run(
                [os.environ.get("CARGO", "cargo"), "test", "--offline", "--manifest-path",
                 str(root / "Cargo.toml"), "--lib", "--", "--exact", "retained_ack_cuts",
                 "native_sync::sparse_prefixes"],
                cwd=ROOT, capture_output=True, text=True, timeout=480,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("test retained_ack_cuts ... ok", result.stdout)
            self.assertIn("test native_sync::sparse_prefixes ... ok", result.stdout)
