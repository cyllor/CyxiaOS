"""Compile the Chromium and V8 JIT adapters with their AArch64 Ninja commands.

Set CYXIA_CHROMIUM_AARCH64_OUT to the GN output with its generated headers and
put its Ninja binary on PATH. Objects and dependency files use a private directory.
"""
import os
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile
import unittest


class ChromiumJitTargetCompileTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("CYXIA_CHROMIUM_AARCH64_OUT"),
                         "requires a configured Chromium AArch64 build")
    def test_native_page_allocators_and_instruction_cache(self):
        out = Path(os.environ["CYXIA_CHROMIUM_AARCH64_OUT"]).resolve(strict=True)
        targets = {
            "obj/gin/gin/v8_platform_page_allocator.o": "../../gin/v8_platform_page_allocator.cc",
            "obj/v8/v8_libbase/platform-linux.o": "../../v8/src/base/platform/platform-linux.cc",
            "obj/v8/v8_libbase/platform-posix.o": "../../v8/src/base/platform/platform-posix.cc",
            "obj/v8/v8_base_without_compiler/cpu-arm64.o": "../../v8/src/codegen/arm64/cpu-arm64.cc",
            "obj/v8/v8_base_without_compiler/flush-instruction-cache.o": "../../v8/src/codegen/flush-instruction-cache.cc",
        }
        graph = subprocess.check_output(["ninja", "-t", "commands", "-s", *targets], cwd=out, text=True)
        commands = {}
        for line in graph.splitlines():
            args = shlex.split(line)
            if "-c" in args and "-o" in args:
                commands[args[args.index("-o") + 1]] = args
        self.assertEqual(commands.keys(), targets.keys())
        with tempfile.TemporaryDirectory() as directory:
            for target, source in targets.items():
                with self.subTest(source=source):
                    args = commands[target]
                    self.assertEqual(args[args.index("-c") + 1], source)
                    for flag in ("-DCYXIAOS_BROWSER_NATIVE=1", "--target=aarch64-linux-gnu",
                                 "-Wunreachable-code-aggressive", "-Werror"):
                        self.assertIn(flag, args)
                    obj = Path(directory) / Path(target).name
                    dep = obj.with_suffix(".d")
                    args[args.index("-o") + 1] = str(obj)
                    args[args.index("-MF") + 1] = str(dep)
                    subprocess.run(args, cwd=out, check=True)
                    with obj.open("rb") as stream:
                        header = stream.read(20)
                    self.assertEqual(header[:6], b"\x7fELF\x02\x01")
                    self.assertEqual(struct.unpack_from("<HH", header, 16), (1, 183))
                    self.assertGreater(dep.stat().st_size, 0)


if __name__ == "__main__":
    unittest.main()
