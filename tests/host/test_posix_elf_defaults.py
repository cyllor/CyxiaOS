"""Exercise the POSIX Cargo defaults through the real layout and SDK consumers.

The tiny ELF objects are test data, never executed or signed. The SDK checker
only validates structure. Kernel authorization remains outside this harness.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
LOADER = b"/lib/ld-linux-aarch64.so.1"


def elf(*, request=None, static=False):
    """File-backed PHDR, RX entry, separate RW page, optional PT_INTERP."""
    base = 0x1000000 if static else 0
    raw = bytearray(8192)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    headers = [(1, 5, 0, base, 2048, 2048, 4096),
               (1, 6, 4096, base + 4096, 64, 4096, 4096)]
    if request is not None:
        path = request + b"\0"
        raw[2048:2048 + len(path)] = path
        headers.insert(0, (3, 4, 2048, 0, len(path), len(path), 1))
    if not static:
        headers.append((2, 6, 4128, 4128, 32, 32, 8))
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 2 if static else 3, 183, 1,
                     base + 1024, 64, 0, 0, 64, 56, len(headers), 0, 0, 0)
    for i, (kind, flags, offset, va, length, memory, align) in enumerate(headers):
        struct.pack_into("<II6Q", raw, 64 + i * 56, kind, flags, offset, va, va,
                         length, memory, align)
    return bytes(raw)


def sdk(request=LOADER):
    objects = (elf(request=request), elf(), elf())
    data = b"".join(objects)
    raw = bytearray(608)
    struct.pack_into("<8sIIQQ32s6I", raw, 0, b"CYXDSDK1", 1, len(raw), 1, len(data),
                     sha256(data).digest(), 3, 4096, 1024, 16, 256, 256)
    raw[88:120] = sha256(b"test bootstrap").digest()
    offset = 0
    for i, path in enumerate((b"/app/sdk-probe", LOADER, b"/lib/aarch64-linux-gnu/libc.so.6")):
        bias = (128 << 30) + (i + 1) * (16 << 20)
        obj = objects[i]
        struct.pack_into("<BB6x5Q32s64s", raw, 128 + i * 160, i + 1, len(path),
                         offset, len(obj), bias, bias, 16384, sha256(obj).digest(), path)
        offset += len(obj)
    return raw, data


class PosixElfDefaults(unittest.TestCase):
    def test_default_preflight_keeps_static_entry_separate(self):
        with tempfile.TemporaryDirectory(prefix="cyx-elf-default-") as tmp:
            root = Path(tmp)
            manifest, bundle = root / "manifest.bin", root / "sdk.bundle"
            program = root / "static.elf"
            for defaults in (True, False):
                with self.subTest(defaults=defaults):
                    cmd = [os.environ.get("CARGO", "cargo"), "build", "--offline", "--locked",
                           "-p", "cyxia-posix", "--example", "check_async_runtime",
                           "--example", "check_elf_layout", "--message-format=json"]
                    if not defaults:
                        cmd.append("--no-default-features")
                    output = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                                            timeout=300)
                    self.assertEqual(output.returncode, 0, output.stderr + output.stdout[-3000:])
                    tools = {row["target"]["name"]: row for row in map(json.loads, output.stdout.splitlines())
                             if row.get("executable") and row["reason"] == "compiler-artifact"}
                    check = tools["check_async_runtime"]
                    layout = tools["check_elf_layout"]["executable"]
                    self.assertEqual("linux-elf" in check["features"], defaults)
                    self.assertEqual("linux-static" in check["features"], defaults)
                    self.assertFalse({"native-owner-trial", "native-ipc-trial",
                                      "browser-x11-session", "futex-candidate", "inet-sockets",
                                      "fd-ofd-candidate", "lac-gap3-candidate"} & set(check["features"]))

                    def inspect_sdk(raw, data, error=None):
                        manifest.write_bytes(raw)
                        bundle.write_bytes(data)
                        result = subprocess.run([check["executable"], manifest, bundle],
                                                capture_output=True, text=True, timeout=10)
                        if error:
                            self.assertEqual(result.returncode, 1, result.stderr)
                            self.assertIn(error, result.stderr)
                        else:
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertIn("proof_class=HOST_STRUCTURE", result.stdout)
                            self.assertIn("guest_execution=NOT_RUN", result.stdout)

                    for image, accepted in ((elf(static=True), True),
                                            (elf(request=LOADER, static=True), False),
                                            (elf(request=LOADER), False)):
                        program.write_bytes(image)
                        result = subprocess.run([layout, "legacy", "aarch64", program],
                                                capture_output=True, text=True, timeout=10)
                        self.assertEqual(result.returncode, 0 if accepted else 1, result.stderr)
                    if not defaults:
                        inspect_sdk(*sdk(), error="requires --features linux-elf")
                        continue
                    inspect_sdk(*sdk())
                    inspect_sdk(*sdk(b"/lib/alternate.so"), error="PT_INTERP")
                    # Test framing, generation, digest, count and page size independently.
                    for offset in (8, 12, 16, 32, 64, 68, 120):
                        with self.subTest(header_byte=offset):
                            raw, data = sdk()
                            raw[offset] ^= 1
                            inspect_sdk(raw, data, "manifest/container content mismatch")
                    for offset, error in ((0, "object role"), (48, "object digest"),
                                          (80, "object path"), (143, "object path"),
                                          (144, "object path")):
                        with self.subTest(loader_byte=offset):
                            raw, data = sdk()
                            raw[128 + 160 + offset] ^= 1
                            inspect_sdk(raw, data, error)
                    raw, data = sdk()
                    struct.pack_into("<Q", raw, 128 + 160 + 8, 4096)
                    inspect_sdk(raw, data, "object outside container")
                    raw, data = sdk()
                    struct.pack_into("<Q", raw, 128 + 8, (1 << 64) - 1)
                    inspect_sdk(raw, data, "object outside container")
                    raw, data = sdk()
                    raw[128 + 160 + 1] = 255
                    inspect_sdk(raw, data, "object path")


if __name__ == "__main__":
    unittest.main()
