import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

from tools import chromium_content_shell_host as host


class HostInputTests(unittest.TestCase):
    def test_changed_deps_is_rejected_before_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            deps = Path(tmp) / "DEPS"
            deps.write_text("raise RuntimeError()")
            with self.assertRaisesRegex(ValueError, "differs from lock"):
                host.locked_inputs(deps)

    def test_shell_group_materializes_font_from_locked_deps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            tree, cache = root / "src", root / "cache"
            tree.mkdir()
            cache.mkdir()
            archive = cache / "test-fonts.tar.gz"
            data = b"font input bytes"
            with tarfile.open(archive, "w:gz") as bundle:
                member = tarfile.TarInfo("./Ahem.ttf")
                member.size = len(data)
                bundle.addfile(member, io.BytesIO(data))
            sha = hashlib.sha256(archive.read_bytes()).hexdigest()
            obj = {"object_name": "fonts", "sha256sum": sha, "size_bytes": archive.stat().st_size}
            fonts = "third_party/test_fonts/test_fonts"
            entry = {"dep_type": "gcs", "bucket": "chromium-fonts", "objects": [obj]}
            deps = tree / "DEPS"
            deps.write_text("deps = " + repr({"src/" + fonts: entry}))
            lock = {"chromium": {"deps_sha256": hashlib.sha256(deps.read_bytes()).hexdigest()}}
            with mock.patch.object(host.sdk, "document", return_value=lock):
                fetched = host.fetch(deps, cache, "shell")
                self.assertEqual(fetched[fonts]["archive_sha256"], sha)
                self.assertEqual(host.install(tree, cache, "shell"), {fonts: sha})
            self.assertEqual((tree / fonts / "Ahem.ttf").read_bytes(), data)

    def test_install_merges_only_matching_bytes_and_can_be_repeated(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            src, cache = root / "src", root / "cache"
            dest = src / "third_party/rust-toolchain"
            dest.mkdir(parents=True)
            cache.mkdir()
            archive = cache / "rust-toolchain.tar.xz"
            with tarfile.open(archive, "w:xz") as output:
                for name, data in (("VERSION", b"pinned"), ("bin/rustc", b"test compiler")):
                    entry = tarfile.TarInfo(name)
                    entry.mode = 0o755 if name.startswith("bin/") else 0o644
                    entry.size = len(data)
                    output.addfile(entry, io.BytesIO(data))
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            entries = {"third_party/rust-toolchain": {"archive_sha256": digest,
                                                      "archive_bytes": archive.stat().st_size}}
            (dest / "VERSION").write_text("different")
            with mock.patch.object(host, "locked_inputs", return_value=entries):
                with self.assertRaisesRegex(ValueError, "conflicts"):
                    host.install(src, cache)
                self.assertFalse((dest / "bin").exists())
                self.assertEqual((dest / "VERSION").read_text(), "different")
                (dest / "VERSION").write_text("pinned")
                for _ in range(2):
                    self.assertEqual(host.install(src, cache)["third_party/rust-toolchain"], digest)
                self.assertEqual((dest / "bin/rustc").read_bytes(), b"test compiler")
                self.assertTrue((dest / "bin/rustc").stat().st_mode & 0o111)
                archive.write_bytes(b"corrupt")
                with self.assertRaisesRegex(ValueError, "length mismatch"):
                    host.install(src, cache)
