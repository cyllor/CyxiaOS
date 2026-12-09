#!/usr/bin/env python3
"""Compile the real V8 public header and exercise extracted sandbox methods.

The inputs must be a verified prepared source slice. This is a host C++ test,
not a V8 integration build, generated-code test, or native VM validation.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


METHODS = {
    "POINTER_READER": ("src/sandbox/sandboxed-pointer-inl.h",
                       "V8_INLINE Address ReadSandboxedPointerField("),
    "BOUNDED_READER": ("src/sandbox/bounded-size-inl.h",
                       "V8_INLINE size_t ReadBoundedSizeField("),
    "ELEMENTS_STORE": ("src/objects/elements.cc",
                       "static size_t ComputeStoreOffset(size_t offset) {"),
    "CSA_OFFSET": ("src/codegen/code-stub-assembler.cc",
                   "TNode<IntPtrT> CodeStubAssembler::ComputeTypedArrayAccessOffset("),
    "ATOMICS_OFFSET": ("src/builtins/builtins-sharedarraybuffer-gen.cc",
                       "TNode<UintPtrT> ComputeStoreOffset(TNode<UintPtrT> index_word, int shift) {"),
    "ADDRESS_LIMIT": ("src/sandbox/sandbox.cc",
                      "static Address DetermineAddressSpaceLimit() {"),
}

DIMENSION_FIELDS = (
    "sandbox_size_bytes", "guard_each_bytes", "additional_trailing_guard_bytes",
    "alignment_bytes", "pointer_compression_cage_bytes", "pointer_shift",
    "access_masks", "full_reservation_bytes",
)
BOUND_PROFILES = {
    "linux_arm64_default": "upstream-linux-arm64",
    "cyxiaos_arm64_small": "cyxiaos-arm64-small-va",
}


def extract_method(text, marker):
    """Return a pinned method verbatim, rejecting missing/ambiguous markers."""
    if text.count(marker) != 1:
        raise ValueError("expected one pinned method: " + marker)
    start = text.index(marker)
    opening = text.index("{", start)
    depth = 0
    # These pinned methods have no braces in comments or string literals.
    for index in range(opening, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[start:index + 1]
    raise ValueError("unclosed pinned method: " + marker)


def exercise(source_root):
    v8_root = source_root / "v8"
    configuration_root = Path(__file__).resolve().parents[2] / "ports/chromium"
    profile_bytes = (configuration_root / "sandbox_profiles.json").read_bytes()
    profiles = json.loads(profile_bytes)
    lock = json.loads((configuration_root / "upstream.lock.json").read_bytes())
    template = Path(__file__).with_name("chromium_sandbox_layout_harness.cc.in").read_text()
    source_hashes = {}
    method_hashes = {}
    for marker, (path, signature) in METHODS.items():
        raw = (v8_root / path).read_bytes()
        source_hashes[path] = hashlib.sha256(raw).hexdigest()
        method = extract_method(raw.decode("utf-8"), signature)
        method_hashes[marker] = hashlib.sha256(method.encode()).hexdigest()
        token = "//UPSTREAM_" + marker
        if template.count(token) != 1:
            raise ValueError("invalid harness marker: " + token)
        template = template.replace(token, method)
    for path in ("include/v8-internal.h", "include/v8config.h"):
        source_hashes[path] = hashlib.sha256((v8_root / path).read_bytes()).hexdigest()

    compiler = shutil.which("g++")
    if compiler is None:
        raise unittest.SkipTest("g++ is unavailable; no host test was run")
    version = subprocess.run([compiler, "--version"], text=True, capture_output=True,
                             check=True).stdout.splitlines()[0]
    report = {
        "kind": "HOST_PUBLIC_HEADER_AND_EXTRACTED_METHODS",
        "source_sha256": source_hashes,
        "method_sha256": method_hashes,
        "compiler": version,
        "profile_sha256": hashlib.sha256(profile_bytes).hexdigest(),
        "profile_v8_commit": profiles["v8_commit"],
        "locked_v8_commit": lock["v8"]["commit"],
        "profile_commit_matches_lock": profiles["v8_commit"] == lock["v8"]["commit"],
        "v8_integration_build": "NOT_RUN",
        "generated_code_execution": "NOT_RUN",
        "target_runtime": "NOT_RUN",
        "cases": [],
        "rejected_configurations": [],
    }
    common = ["V8_ENABLE_SANDBOX=1", "V8_COMPRESS_POINTERS=1",
              "V8_COMPRESS_POINTERS_IN_SHARED_CAGE=1", "V8_HAVE_TARGET_OS=1",
              "V8_TARGET_ARCH_ARM64=1"]
    small = "V8_CYXIAOS_SMALL_VA_SANDBOX=1"
    cases = [
        ("linux_arm64_default", ["V8_TARGET_OS_LINUX=1"], 1024, 1376, 0),
        ("cyxiaos_arm64_small", ["V8_TARGET_OS_LINUX=1", small], 128, 256, 1),
        ("chromeos_arm64_reference", ["V8_TARGET_OS_CHROMEOS=1"], 128, 256, 1),
        ("android_arm64_reference", ["V8_TARGET_OS_ANDROID=1"], 128, 256, 1),
    ]
    invalid = [
        ("sandbox_off", "V8_ENABLE_SANDBOX=1", None),
        ("pointer_compression_off", "V8_COMPRESS_POINTERS=1", None),
        ("shared_cage_off", "V8_COMPRESS_POINTERS_IN_SHARED_CAGE=1", None),
        ("wrong_target_arch", "V8_TARGET_ARCH_ARM64=1", "V8_TARGET_ARCH_X64=1"),
        ("wrong_target_os", "V8_TARGET_OS_LINUX=1", "V8_TARGET_OS_ANDROID=1"),
        ("ambiguous_target_os", None, "V8_TARGET_OS_CHROMEOS=1"),
    ]
    with tempfile.TemporaryDirectory(prefix="cyxiaos-v8-layout-") as directory:
        root = Path(directory)
        cpp = root / "sandbox_layout.cc"
        cpp.write_text(template)
        for name, extra, sandbox_gib, total_gib, masks in cases:
            binary = root / name
            defines = common + extra + [f"EXPECT_SANDBOX_GIB={sandbox_gib}",
                                       f"EXPECT_TOTAL_GIB={total_gib}",
                                       f"EXPECT_ACCESS_MASKS={masks}"]
            command = [compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror", "-O2",
                       "-isystem", str(v8_root / "include")]
            command.extend("-D" + define for define in defines)
            command.extend([str(cpp), "-o", str(binary)])
            build = subprocess.run(command, text=True, capture_output=True)
            result = {"name": name, "defines": defines, "compile_command": command,
                      "compile_returncode": build.returncode,
                      "compile_stdout": build.stdout, "compile_stderr": build.stderr}
            if build.returncode == 0:
                run = subprocess.run([str(binary)], text=True, capture_output=True)
                result.update(returncode=run.returncode, stdout=run.stdout, stderr=run.stderr)
                if run.returncode == 0:
                    result["actual"] = json.loads(run.stdout)
                    if name in BOUND_PROFILES:
                        profile_name = BOUND_PROFILES[name]
                        expected = profiles["profiles"][profile_name]["dimensions"]
                        observed = {field: result["actual"][field] for field in DIMENSION_FIELDS}
                        result["bound_profile"] = profile_name
                        result["profile_dimensions_match"] = (
                            set(expected) == set(DIMENSION_FIELDS) and
                            expected == observed and
                            all(type(expected[field]) is type(observed[field])
                                for field in DIMENSION_FIELDS))
            report["cases"].append(result)

        header_only = root / "header_only.cc"
        header_only.write_text('#include "v8-internal.h"\n')
        for name, remove, add in invalid:
            defines = [item for item in common + ["V8_TARGET_OS_LINUX=1", small]
                       if item != remove]
            if add:
                defines.append(add)
            command = [compiler, "-std=c++20", "-fsyntax-only", "-I",
                       str(v8_root / "include")]
            command.extend("-D" + define for define in defines)
            command.append(str(header_only))
            build = subprocess.run(command, text=True, capture_output=True)
            report["rejected_configurations"].append({
                "name": name, "defines": defines, "command": command,
                "returncode": build.returncode, "stdout": build.stdout,
                "stderr": build.stderr,
                "rejected_by_profile_guard": build.returncode != 0 and
                "CyxiaOS small-VA sandbox requires" in build.stderr,
            })
    positive = all(case.get("returncode") == 0 and
                   case.get("profile_dimensions_match", True)
                   for case in report["cases"])
    negative = all(case["rejected_by_profile_guard"]
                   for case in report["rejected_configurations"])
    report["result"] = "PASS" if positive and negative and report["profile_commit_matches_lock"] else "FAIL"
    return report


class ChromiumSandboxLayoutTest(unittest.TestCase):
    def test_actual_header_and_sandbox_methods(self):
        source_root = os.environ.get("CYXIAOS_CHROMIUM_PREPARED_SOURCE_ROOT")
        if not source_root:
            self.skipTest("set CYXIAOS_CHROMIUM_PREPARED_SOURCE_ROOT or --source-root")
        report = exercise(Path(source_root))
        output = os.environ.get("CYXIAOS_CHROMIUM_SANDBOX_LAYOUT_REPORT")
        if output:
            Path(output).write_text(json.dumps(report, indent=2) + "\n")
        self.assertEqual(report["result"], "PASS", json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--report", type=Path)
    args, remaining = parser.parse_known_args()
    if args.source_root:
        os.environ["CYXIAOS_CHROMIUM_PREPARED_SOURCE_ROOT"] = str(args.source_root)
    if args.report:
        os.environ["CYXIAOS_CHROMIUM_SANDBOX_LAYOUT_REPORT"] = str(args.report)
    unittest.main(argv=[__file__, *remaining])
