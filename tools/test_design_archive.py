"""The historical inputs must round-trip without overwriting the live package."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools import design_archive as archive
from tools import v0199_formal_run as formal

MANIFEST = "docs/design/v0.30.3/包清单.json"


class DesignArchive(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.path = self.root / archive.ARCHIVE
        self.path.parent.mkdir(parents=True)
        for name in (self.path.name, "manifest.json", "SHA256SUMS.txt"):
            shutil.copyfile(archive.ROOT / archive.ARCHIVE.parent / name, self.path.with_name(name))

    def test_round_trip_and_distinct_live_inputs(self):
        restored = self.root / "restored"
        index = archive.verify(self.root, restored)
        self.assertEqual(index["file_count"], 521)
        self.assertEqual({str(p.relative_to(restored)) for p in restored.rglob("*") if p.is_file()},
                         {row["path"] for row in index["files"]})
        for row in index["files"]:
            data = (restored / row["path"]).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), row["sha256"], row["path"])
        historical = archive.read_member(self.path.read_bytes(), MANIFEST)
        self.assertEqual(historical, (restored / MANIFEST).read_bytes())
        self.assertEqual(hashlib.sha256(historical).hexdigest(),
                         "3cd24866b49fc03ef1fb58c7e29a83c5e61ee2c362c2ce53c5146933fc36e5d5")
        self.assertFalse((archive.ROOT / MANIFEST).exists())
        self.assertEqual(archive.legacy_file(self.root, "tools/inventory.json"),
                         self.root / "tools/inventory.json")

    def test_changed_archive_rejected_before_extraction(self):
        self.path.write_bytes(self.path.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            archive.verify(self.root, self.root / "partial")
        self.assertFalse((self.root / "partial").exists())

    def test_manifest_drift_rejected(self):
        self.path.with_name("manifest.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "checksum list"):
            archive.verify(self.root)

    def test_restore_refuses_existing_or_active_directory(self):
        marker = self.root / "keep"
        marker.write_bytes(b"untouched")
        with self.assertRaises(FileExistsError):
            archive.verify(self.root, self.root)
        self.assertEqual(marker.read_bytes(), b"untouched")
        with self.assertRaisesRegex(ValueError, "outside"):
            archive.verify(self.root, self.root / "docs/design/history")

    def test_missing_archive_cannot_use_loose_copy_in_live_tree(self):
        live = self.root / "docs/design/v0.30.3"
        live.mkdir(parents=True)
        (live / "manifest.json").write_text("{}")
        (self.root / MANIFEST).write_text("stale")
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):
            archive.archived_root(self.root)

    def test_frozen_replay_uses_requested_commit_for_both_layouts(self):
        lock = "docs/design/v0.20-g0-baseline-lock.json"
        with patch.object(subprocess, "check_output", return_value=b"historical") as git:
            self.assertEqual(formal.frozen_source_blob(self.root, "before", lock), b"historical")
            self.assertEqual(git.call_args.args[0][-1], "before:" + lock)
        missing = subprocess.CalledProcessError(128, "git")
        with patch.object(subprocess, "check_output", side_effect=[missing, self.path.read_bytes()]) as git:
            result = formal.frozen_source_blob(self.root, "after", lock)
            self.assertEqual(git.call_args.args[0][-1], f"after:{archive.ARCHIVE}")
            self.assertEqual(json.loads(result)["schema"], "cyxia-v020-g0-baseline-lock/v1")
        with patch.object(subprocess, "check_output", side_effect=missing) as git:
            with self.assertRaisesRegex(ValueError, "unavailable"):
                formal.frozen_source_blob(self.root, "after", "tools/inventory.json")
            self.assertEqual(git.call_count, 1)


if __name__ == "__main__":
    unittest.main()
