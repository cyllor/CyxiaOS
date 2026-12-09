#!/usr/bin/env python3
"""Host test of the patched V8 method, with controlled allocation seams.

The source root must be a verified prepared source slice. The exact production
Sandbox::Initialize method is compiled; the platform, allocator and fatal-error
seams are fakes. This is not a V8 integration build or CyxiaOS runtime test.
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


def exercise(source_root):
    source = (source_root / "v8/src/sandbox/sandbox.cc").read_bytes()
    text = source.decode("utf-8")
    start_marker = "void Sandbox::Initialize(v8::Platform* platform, v8::VirtualAddressSpace* vas) {"
    end_marker = "\nbool Sandbox::Initialize("
    if text.count(start_marker) != 1:
        raise ValueError("expected one pinned Sandbox::Initialize method")
    start = text.index(start_marker)
    end = text.index(end_marker, start)
    method = text[start:end]
    template = Path(__file__).with_name("chromium_sandbox_flow_harness.cc.in").read_text()
    if template.count("//UPSTREAM_METHOD_BODY") != 1:
        raise ValueError("invalid harness marker")
    harness = template.replace("//UPSTREAM_METHOD_BODY", method)
    compiler = shutil.which("g++")
    if compiler is None:
        raise unittest.SkipTest("g++ is unavailable; no host test was run")
    version = subprocess.run([compiler, "--version"], text=True, capture_output=True,
                             check=True).stdout.splitlines()[0]
    report = {
        "kind": "HOST_EXTRACTED_METHOD_CONTROL_FLOW",
        "source_sha256": hashlib.sha256(source).hexdigest(),
        "method_sha256": hashlib.sha256(method.encode()).hexdigest(),
        "compiler": version,
        "v8_integration_build": "NOT_RUN",
        "target_runtime": "NOT_RUN",
        "cases": [],
    }
    with tempfile.TemporaryDirectory(prefix="cyxiaos-v8-policy-") as directory:
        root = Path(directory)
        cpp = root / "sandbox_flow.cc"
        cpp.write_text(harness)
        for strict in (False, True):
            binary = root / ("strict" if strict else "upstream")
            command = [compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror", "-O2",
                       "-DEXPECT_STRICT_POLICY=" + ("1" if strict else "0")]
            if strict:
                command.append("-DV8_CYXIAOS_REQUIRE_SECURE_SANDBOX")
            command.extend([str(cpp), "-o", str(binary)])
            build = subprocess.run(command, text=True, capture_output=True)
            case = {
                "strict": strict,
                "compile_command": command,
                "compile_returncode": build.returncode,
                "compile_stdout": build.stdout,
                "compile_stderr": build.stderr,
            }
            if build.returncode == 0:
                result = subprocess.run([str(binary)], text=True, capture_output=True)
                case.update(returncode=result.returncode, stdout=result.stdout,
                            stderr=result.stderr)
            report["cases"].append(case)
    report["result"] = "PASS" if all(c.get("returncode") == 0 for c in report["cases"]) else "FAIL"
    return report


class ChromiumSandboxFlowTest(unittest.TestCase):
    def test_actual_initialize_method(self):
        source_root = os.environ.get("CYXIAOS_CHROMIUM_PREPARED_SOURCE_ROOT")
        if not source_root:
            self.skipTest("set CYXIAOS_CHROMIUM_PREPARED_SOURCE_ROOT or --source-root to a verified slice")
        report = exercise(Path(source_root))
        output = os.environ.get("CYXIAOS_CHROMIUM_SANDBOX_FLOW_REPORT")
        if output:
            Path(output).write_text(json.dumps(report, indent=2) + "\n")
        self.assertEqual(report["result"], "PASS", json.dumps(report, indent=2))
        for case in report["cases"]:
            self.assertIn("PASS 9 scenarios", case["stdout"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path,
                        help="prepared source directory containing v8/ and chromium/")
    parser.add_argument("--report", type=Path)
    args, remaining = parser.parse_known_args()
    if args.source_root:
        os.environ["CYXIAOS_CHROMIUM_PREPARED_SOURCE_ROOT"] = str(args.source_root)
    if args.report:
        os.environ["CYXIAOS_CHROMIUM_SANDBOX_FLOW_REPORT"] = str(args.report)
    unittest.main(argv=[__file__, *remaining])
