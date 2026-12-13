#!/usr/bin/env python3
"""Execute the real V8 GN configuration fragments with a bounded fixture.

This exercises parameter admission and public/internal macro propagation using
GN itself. Unrelated V8 defaults and compiler commands are fixture seams. It
does not generate the complete V8/Chromium graph, compile V8, or run mksnapshot.
An explicitly requested missing or wrong GN binary is an error, never a skip.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SMALL = "V8_CYXIAOS_SMALL_VA_SANDBOX"
STRICT = "V8_CYXIAOS_REQUIRE_SECURE_SANDBOX"


def unique_start(text, marker):
    if text.count(marker) != 1:
        raise ValueError("expected one source marker: " + marker)
    return text.index(marker)


def balanced(text, marker, opening="{"):
    """Copy a delimited source statement; never interpret GN expressions."""
    begin = unique_start(text, marker)
    position = text.index(opening, begin)
    closing = "}" if opening == "{" else ")"
    depth, quoted, escaped, comment = 0, False, False, False
    for cursor in range(position, len(text)):
        char = text[cursor]
        if comment:
            if char == "\n":
                comment = False
            continue
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
            continue
        if char == "#":
            comment = True
        elif char == '"':
            quoted = True
        elif char == opening:
            depth += 1
        elif char == closing:
            depth -= 1
            if depth == 0:
                return begin, cursor + 1
    raise ValueError("unterminated source statement: " + marker)


def extract(text):
    spans = {}
    for name in ("v8_cyxiaos_require_secure_sandbox", "v8_cyxiaos_small_va_sandbox"):
        matches = list(re.finditer(r"^  " + name + r" = (?:false|true)$", text, re.M))
        if len(matches) != 1:
            raise ValueError("expected one real GN default assignment: " + name)
        spans[name + "_default"] = matches[0].span()
        spans[name + "_admission"] = balanced(text, "assert(!" + name, "(")
    spans["external_defines"] = (
        unique_start(text, "\nexternal_v8_defines = ["),
        unique_start(text, "# List of defines that can appear in externally visible cppgc"),
    )
    for name in ("headers_config", "external_config"):
        spans[name] = balanced(text, 'config("' + name + '")')
    spans["strict_runtime_define"] = balanced(
        text, "if (v8_cyxiaos_require_secure_sandbox && current_os == target_os &&")
    spans["features_json"] = balanced(text, 'generated_file("v8_generate_features_json")')
    spans["generated_header"] = balanced(text, '  action("gen_v8_gn")')
    fragments, metadata = {}, {}
    for name, (start, end) in spans.items():
        if end <= start:
            raise ValueError("empty or inverted GN fragment: " + name)
        fragment = text[start:end]
        fragments[name] = fragment
        metadata[name] = {
            "first_line": text.count("\n", 0, start) + 1,
            "last_line": text.count("\n", 0, end) + 1,
            "sha256": hashlib.sha256(fragment.encode()).hexdigest(),
        }
    # Detect missing source coverage instead of silently constructing a passing
    # seam that supplies the new public define or feature receipt itself.
    if SMALL not in fragments["external_defines"]:
        raise ValueError("the real public-header configuration lacks the small-VA define")
    if "v8_cyxiaos_small_va_sandbox" not in fragments["features_json"]:
        raise ValueError("the real v8_features.json producer lacks the small-VA selection")
    return fragments, metadata


# These are explicit fixture defaults for upstream inputs outside the copied
# scope. Policy defaults, policy admission, macro decisions, header modes and
# feature JSON production are copied verbatim from the supplied source.
FIXTURE_DEFAULTS = {
    "is_clang": True, "is_component_build": False, "is_tsan": False,
    "v8_array_buffer_internal_field_count": 0,
    "v8_array_buffer_view_internal_field_count": 0,
    "v8_promise_internal_field_count": 0, "v8_embedder_data_array_size": 0,
    "v8_use_default_hasher_secret": False,
    "v8_enable_v8_checks": False, "v8_enable_memory_accounting_checks": False,
    "v8_enable_pointer_compression": True,
    "v8_enable_pointer_compression_shared_cage": True,
    "v8_enable_external_code_space": True,
    "v8_enable_31bit_smis_on_64bit_arch": False, "v8_enable_sandbox": True,
    "v8_deprecation_warnings": False,
    "v8_disallow_js_in_api_interrupts_is_checked": False,
    "v8_imminent_deprecation_warnings": False, "v8_use_perfetto": False,
    "v8_use_perfetto_json_export": False, "v8_use_perfetto_sdk": False,
    "v8_enable_map_packing": False, "v8_enable_direct_handle": False,
    "v8_shortcut_strings_in_minor_ms": False, "v8_support_la57": False,
    "v8_generate_external_defines_header": False,
    "v8_enable_extensible_ro_snapshot": False, "v8_enable_gdbjit": False,
    "v8_enable_hugepage": False, "v8_enable_i18n_support": False,
    "v8_enable_temporal_support": False, "v8_enable_temporal_systemicu": False,
    "v8_enable_ecma402_icu4x": False, "v8_enable_javascript_promise_hooks": False,
    "v8_enable_lite_mode": False, "v8_enable_object_print": False,
    "v8_enable_short_builtin_calls": False, "v8_enable_webassembly": False,
    "v8_optimized_debug": False, "v8_random_seed": 0, "v8_use_siphash": False,
}


def make_fixture(root, fragments):
    (root / "v8").mkdir(parents=True)
    (root / "toolchain").mkdir()
    (root / ".gn").write_text('buildconfig = "//BUILDCONFIG.gn"\n')
    (root / "BUILDCONFIG.gn").write_text('''if (target_os == "") {
  target_os = "linux"
}
if (target_cpu == "") {
  target_cpu = "arm64"
}
if (current_os == "") {
  current_os = target_os
}
if (current_cpu == "") {
  current_cpu = target_cpu
}
declare_args() {
  v8_current_cpu = current_cpu
}
set_default_toolchain("//toolchain:target")
''')
    toolchains = []
    for name, cpu, v8_cpu in (("target", "target_cpu", "target_cpu"),
                              ("snapshot", '"x64"', '"arm64"'),
                              ("host", '"x64"', '"x64"')):
        toolchains.append('''toolchain("%s") {
  tool("cxx") {
    command = "fixture-compiler-never-executed {{source}} {{output}}"
    outputs = [ "{{source_out_dir}}/{{target_output_name}}.{{source_name_part}}.o" ]
  }
  tool("stamp") {
    command = "fixture-stamp-never-executed {{output}}"
  }
  toolchain_args = {
    current_os = "linux"
    current_cpu = %s
    v8_current_cpu = %s
  }
}
''' % (name, cpu, v8_cpu))
    (root / "toolchain/BUILD.gn").write_text("\n".join(toolchains))
    declarations = "\n".join("  " + key + " = " + json.dumps(value)
                              for key, value in FIXTURE_DEFAULTS.items())
    v8_build = 'declare_args() {\n' + declarations + "\n"
    for name in ("v8_cyxiaos_require_secure_sandbox", "v8_cyxiaos_small_va_sandbox"):
        v8_build += fragments[name + "_default"] + "\n"
    v8_build += "}\n"
    for name in ("v8_cyxiaos_require_secure_sandbox_admission",
                 "v8_cyxiaos_small_va_sandbox_admission", "external_defines",
                 "headers_config", "external_config", "features_json"):
        v8_build += fragments[name] + "\n"
    v8_build += '''
config("cppgc_header_features") { defines = [] }
config("policy") {
  defines = []
'''
    v8_build += fragments["strict_runtime_define"] + "\n}\n"
    v8_build += '''
if (v8_generate_external_defines_header) {
  enabled_external_defines = enabled_external_v8_defines
  disabled_external_defines = disabled_external_v8_defines
'''
    v8_build += fragments["generated_header"] + '''
} else {
  not_needed([ "disabled_external_v8_defines" ])
}
'''
    v8_build += '''
source_set("internal") {
  sources = [ "empty.cc" ]
  configs = [ ":v8_header_features", ":policy" ]
  deps = [ ":v8_generate_features_json" ]
  if (v8_generate_external_defines_header) {
    deps += [ ":gen_v8_gn" ]
  }
}
'''
    (root / "v8/BUILD.gn").write_text(v8_build)
    (root / "v8/empty.cc").write_text("// Deliberately not compiled.\n")
    (root / "empty.cc").write_text("// Deliberately not compiled.\n")
    (root / "BUILD.gn").write_text('''source_set("embedder") {
  sources = [ "empty.cc" ]
  configs = [ "//v8:external_config" ]
}
group("all") {
  deps = [
    "//v8:internal", ":embedder",
    "//v8:internal(//toolchain:snapshot)", ":embedder(//toolchain:snapshot)",
    "//v8:internal(//toolchain:host)", ":embedder(//toolchain:host)",
  ]
}
''')


def run(command, root):
    result = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=45)
    return {"command": command, "returncode": result.returncode,
            "stdout": result.stdout, "stderr": result.stderr}


def gn_value(gn, root, output, label, field, record):
    receipt = run([gn, "desc", str(output), label, field, "--format=json"], root)
    record["queries"].append(receipt)
    if receipt["returncode"]:
        raise ValueError("GN desc failed: " + receipt["stdout"] + receipt["stderr"])
    value = json.loads(receipt["stdout"])
    if not isinstance(value, dict) or len(value) != 1:
        raise ValueError("unexpected GN desc JSON shape")
    return next(iter(value.values()))[field]


def check_case(gn, root, name, overrides, valid, *, small=False, strict=False, header=False):
    output = root / ("out-" + name)
    gn_args = " ".join(key + "=" + json.dumps(value) for key, value in overrides.items())
    record = {"name": name, "overrides": overrides, "expected_admission": valid,
              "queries": [], "checks": []}
    record["generation"] = run([gn, "gen", str(output), "--args=" + gn_args,
                                "--fail-on-unused-args"], root)
    if not valid:
        # A syntax error, absent input, or unused parameter is not the expected
        # refusal. The policy assertion must be the cause.
        diagnostic = record["generation"]["stdout"] + record["generation"]["stderr"]
        record["result"] = "PASS" if (record["generation"]["returncode"] != 0
                                         and "Assertion failed." in diagnostic
                                         and "CyxiaOS" in diagnostic) else "FAIL"
        return record
    if record["generation"]["returncode"] != 0:
        record["result"] = "FAIL"
        return record
    try:
        for toolchain, suffix in (("target", ""), ("snapshot", "(//toolchain:snapshot)"),
                                  ("host", "(//toolchain:host)")):
            expected_small = small and toolchain != "host"
            for consumer, label in (("internal", "//v8:internal"), ("embedder", "//:embedder")):
                defines = gn_value(gn, root, output, label + suffix, "defines", record)
                expected_strict = strict and toolchain == "target" and consumer == "internal"
                checks = {
                    "toolchain": toolchain, "consumer": consumer,
                    "small_define": (SMALL in defines) == (expected_small and not header),
                    "strict_define": (STRICT in defines) == expected_strict,
                    "generated_header": ("V8_GN_HEADER" in defines) == header,
                    "linux_identity": header or "V8_TARGET_OS_LINUX" in defines,
                    "no_os_spoof": "V8_TARGET_OS_ANDROID" not in defines
                                    and "V8_TARGET_OS_CHROMEOS" not in defines,
                }
                record["checks"].append(checks)
            features = output / ("" if toolchain == "target" else toolchain) / "v8_features.json"
            value = json.loads(features.read_text())
            record["checks"].append({"toolchain": toolchain, "consumer": "feature_receipt",
                                      "small_selection": value["v8_cyxiaos_small_va_sandbox"] == expected_small})
            if header:
                arguments = gn_value(gn, root, output, "//v8:gen_v8_gn" + suffix, "args", record)
                positive = any(arguments[index:index + 2] == ["-p", SMALL]
                               for index in range(len(arguments) - 1))
                negative = any(arguments[index:index + 2] == ["-n", SMALL]
                               for index in range(len(arguments) - 1))
                record["checks"].append({"toolchain": toolchain, "consumer": "header_generator",
                                          "positive": positive == expected_small,
                                          "negative": negative != expected_small})
        record["result"] = "PASS" if all(value for check in record["checks"]
                                            for key, value in check.items()
                                            if key not in ("toolchain", "consumer")) else "FAIL"
    except (ValueError, KeyError, OSError) as error:
        record["error"] = str(error)
        record["result"] = "FAIL"
    return record


def exercise(source_root, gn):
    source = (source_root / "v8/BUILD.gn").read_bytes()
    report = {"kind": "EXTRACTED_GN_CONFIG_SCOPE", "source_sha256": hashlib.sha256(source).hexdigest(),
              "full_v8_gn_generation": "NOT_RUN", "compilation": "NOT_RUN",
              "host_snapshot_execution": "NOT_RUN", "native_runtime": "NOT_RUN", "cases": []}
    report["toolchain_fixture"] = {
        "selection_of_real_chromium_toolchains": "NOT_EXECUTED",
        "target": {"current_cpu": "target_cpu", "v8_current_cpu": "target_cpu"},
        "snapshot": {"current_cpu": "x64", "v8_current_cpu": "arm64"},
        "host": {"current_cpu": "x64", "v8_current_cpu": "x64"},
        "scope": "Provided per-toolchain inputs exercise the copied GN configuration; no compiler is executed.",
    }
    try:
        binary = Path(gn).resolve(strict=True)
        lock = json.loads((ROOT / "ports/chromium/upstream.lock.json").read_text())
        revision = lock["tools"]["gn"]["git_revision"]
        expected_binary = lock["tools"]["gn"]["binary_sha256"]
        if platform.system() == "Darwin" and platform.machine() == "arm64":
            host = json.loads((ROOT / "ports/chromium/macos_arm64_host.lock.json").read_text())
            if (host["chromium_commit"] != lock["chromium"]["commit"]
                    or host["gn"]["cipd_path"] != "gn/gn/mac-arm64/+/git_revision:" + revision):
                raise ValueError("GN host lock differs from Chromium revision")
            expected_binary = host["gn"]["sha256"]
        report["gn"] = {"path": str(binary), "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                        "expected_revision": revision}
        if report["gn"]["sha256"] != expected_binary:
            raise ValueError("GN binary SHA256 does not match the fixed tool receipt")
        version = run([str(binary), "--version"], ROOT)
        report["gn"]["version"] = version
        if version["returncode"] or revision[:12] not in version["stdout"]:
            raise ValueError("GN version does not match the fixed source revision")
        fragments, metadata = extract(source.decode())
        report["extracted_fragments"] = metadata
        report["fixture_defaults"] = FIXTURE_DEFAULTS
        enabled = {"v8_cyxiaos_small_va_sandbox": True, "v8_cyxiaos_require_secure_sandbox": True}
        cases = [
            ("defaults", {}, True, {}),
            ("strict_only", {"v8_cyxiaos_require_secure_sandbox": True}, True, {"strict": True}),
            ("small_va", enabled, True, {"small": True, "strict": True}),
            ("small_va_generated_header", {**enabled, "v8_generate_external_defines_header": True},
             True, {"small": True, "strict": True, "header": True}),
            ("default_generated_header", {"v8_generate_external_defines_header": True}, True,
             {"header": True}),
            ("reject_no_strict", {**enabled, "v8_cyxiaos_require_secure_sandbox": False}, False, {}),
            ("reject_sandbox_off", {**enabled, "v8_enable_sandbox": False}, False, {}),
            ("reject_android", {**enabled, "target_os": "android"}, False, {}),
            ("reject_x64_target", {**enabled, "target_cpu": "x64"}, False, {}),
            ("reject_pointer_compression_off", {**enabled, "v8_enable_pointer_compression": False}, False, {}),
            ("reject_shared_cage_off", {**enabled, "v8_enable_pointer_compression_shared_cage": False}, False, {}),
            ("reject_external_code_space_off", {**enabled, "v8_enable_external_code_space": False}, False, {}),
        ]
        with tempfile.TemporaryDirectory(prefix="cyxiaos-v8-gn-") as directory:
            root = Path(directory)
            make_fixture(root, fragments)
            report["fixture_sha256"] = {
                name: hashlib.sha256((root / name).read_bytes()).hexdigest()
                for name in (".gn", "BUILDCONFIG.gn", "BUILD.gn", "v8/BUILD.gn", "toolchain/BUILD.gn")
            }
            for name, overrides, valid, expected in cases:
                report["cases"].append(check_case(str(binary), root, name, overrides, valid, **expected))
        report["result"] = "PASS" if all(case["result"] == "PASS" for case in report["cases"]) else "FAIL"
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        report["result"], report["error"] = "FAIL", str(error)
    return report


class ChromiumGnConfigurationTest(unittest.TestCase):
    def test_actual_gn_configuration_fragments(self):
        source_root = os.environ.get("CYXIAOS_CHROMIUM_PREPARED_SOURCE_ROOT")
        if not source_root:
            self.skipTest("set CYXIAOS_CHROMIUM_PREPARED_SOURCE_ROOT or --source-root to a prepared slice")
        gn = os.environ.get("CYXIAOS_CHROMIUM_GN") or shutil.which("gn")
        if not gn:
            self.skipTest("fixed GN is unavailable; no GN configuration test was run")
        report = exercise(Path(source_root), gn)
        output = os.environ.get("CYXIAOS_CHROMIUM_GN_REPORT")
        if output:
            Path(output).write_text(json.dumps(report, indent=2) + "\n")
        self.assertEqual(report["result"], "PASS", json.dumps(report, indent=2))
        self.assertEqual(len(report["cases"]), 12)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--gn", help="explicit fixed GN executable; invalid paths are errors")
    parser.add_argument("--report", type=Path)
    args, remaining = parser.parse_known_args()
    for argument, variable in ((args.source_root, "CYXIAOS_CHROMIUM_PREPARED_SOURCE_ROOT"),
                               (args.gn, "CYXIAOS_CHROMIUM_GN"),
                               (args.report, "CYXIAOS_CHROMIUM_GN_REPORT")):
        if argument is not None:
            os.environ[variable] = str(argument)
    unittest.main(argv=[__file__, *remaining])
