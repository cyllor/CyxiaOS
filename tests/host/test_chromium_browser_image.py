"""Export validated runtime extents into the unsigned V4 FILE format."""
from hashlib import sha256
from pathlib import Path
import struct
import tempfile
import unittest

from tests.host.test_chromium_sdk import image
from tools import chromium_runtime_package as package
from tools import chromium_segmented_runtime as segments

ENTRY = "/app/out/CyxiaOSArm64/content_shell"
LOADER = "/lib/ld-linux-aarch64.so.1"
BOOTSTRAP = "71" * 32


def stage(root, *, libraries=6, asset=False, image_pages=None):
    app, runtime, source, staged = (root / n for n in ("app", "sys", "package", "parts"))
    loader = runtime / LOADER[1:]
    lib = runtime / "lib/aarch64-linux-gnu"
    lib.mkdir(parents=True)
    loader.write_bytes(image())
    names = [f"lib{i}.so" for i in range(libraries)]
    for name in names:
        (lib / name).write_bytes(image(soname=name, entry=0))
    executable = app / ENTRY[5:]
    executable.parent.mkdir(parents=True)
    raw = image(interp=LOADER, needed=names).ljust(segments.EXTENT - 8, b"\x00") + b"two-real-extents"
    if image_pages is not None:
        # Real PT_LOAD memory span, excluding the one-page interpreter and DSOs.
        body = bytearray(raw)
        struct.pack_into("<Q", body, 64 + 40, (image_pages - 1 - libraries) * 4096)
        raw = bytes(body)
    executable.write_bytes(raw)
    executable.chmod(0o755)
    (app / "icudtl.dat").write_bytes(b"data")
    graph = package.package(app, runtime, source, ENTRY, assets=["/app/icudtl.dat"] if asset else [])
    digest = graph["closure_sha256"]
    segments.stage(source, digest, staged)
    return (staged, source, digest, root / "unsigned", BOOTSTRAP), raw


class ExportBrowserImage(unittest.TestCase):
    def test_pinned_input_reassembles_exact_v4_file_and_bootstrap(self):
        with tempfile.TemporaryDirectory() as temp:
            args, raw = stage(Path(temp))
            staged, _, _, out, _ = args
            report = segments.export_browser_image(*args)
            self.assertFalse(report["native_runtime_authorized"])
            self.assertFalse(report["guest_execution"])
            manifest = (out / "dynamic-sdk-manifest.bin").read_bytes()
            self.assertFalse((out / "dynamic-sdk-manifest.sig").exists())
            self.assertEqual(manifest[:8], b"CYXDSDK4")
            self.assertEqual(manifest[88:120].hex(), BOOTSTRAP)
            self.assertEqual(struct.unpack_from("<4I", manifest, 64), (8, 4096, 3584, 128))
            self.assertEqual(struct.unpack_from("<2I", manifest, 80), (416, 256))
            data = b"".join((out / f"browser.{i:02d}.bundle").read_bytes() for i in (1, 2))
            self.assertEqual(manifest[32:64], sha256(data).digest())
            self.assertEqual(data[:len(raw)], raw)
            self.assertEqual(report["objects"][0]["path"], ENTRY)
            with self.assertRaises(ValueError):
                segments.export_browser_image(*args)
            next(f for f in staged.iterdir() if f.name != "extents.json").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                segments.export_browser_image(*args[:3], out.parent / "bad", BOOTSTRAP)
            self.assertFalse((out.parent / "bad").exists())

    def test_exact_capacity_and_one_excess_pt_load_page(self):
        with tempfile.TemporaryDirectory() as temp:
            args, _ = stage(Path(temp), image_pages=3584)
            report = segments.export_browser_image(*args)
            self.assertEqual(report["image_virtual_pages"], 3584)
            self.assertEqual(report["vm_page_limit"], 3584)
        with tempfile.TemporaryDirectory() as temp:
            args, _ = stage(Path(temp), image_pages=3585)
            with self.assertRaisesRegex(ValueError, "image windows exhausted"):
                segments.export_browser_image(*args)
            self.assertFalse(args[3].exists())

    def test_no_partial_export_when_a_dependency_or_bootstrap_cannot_fit(self):
        for options in ({"libraries": 7}, {"asset": True}, {}):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as temp:
                args, _ = stage(Path(temp), **options)
                with self.assertRaises(ValueError):
                    segments.export_browser_image(*args[:-1], BOOTSTRAP if options else "00" * 32)
                self.assertFalse(args[3].exists())
