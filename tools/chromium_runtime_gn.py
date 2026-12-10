"""Evaluate the real native GN configuration in an explicit toolchain fixture.

Only GN graph generation/query runs; fixture compiler commands cannot execute.
This does not generate the complete upstream Chromium or V8 graph.
"""
from pathlib import Path
import json
import os
import shutil
import subprocess

def verify_native_toolchains(gn, tree, output):
    """GN graph only: real native config/deps, synthetic target/host toolchains."""
    tree, output = Path(tree), Path(output)
    output.mkdir(parents=True, exist_ok=False)
    fixture = output / "fixture"
    fixture.mkdir()
    shutil.copytree(tree / "cyxia", fixture / "cyxia")
    (fixture / "toolchain").mkdir()
    (fixture / ".gn").write_text('buildconfig = "//BUILDCONFIG.gn"\n')
    (fixture / "BUILDCONFIG.gn").write_text('''declare_args() {
  fixture_host_cpu = "x64"
}
host_os = "linux"
host_cpu = fixture_host_cpu
target_os = "linux"
target_cpu = "arm64"
if (current_os == "") {
  current_os = target_os
}
if (current_cpu == "") {
  current_cpu = target_cpu
}
host_toolchain = "//toolchain:host"
set_default_toolchain("//toolchain:target")
''')
    blocks = []
    for name, cpu in (("target", "target_cpu"), ("host", "host_cpu"), ("snapshot", '\"x64\"')):
        blocks.append('''toolchain("%s") {
  tool("cxx") {
    command = "fixture-compiler-must-not-execute {{source}} {{output}}"
    outputs = [ "{{source_out_dir}}/{{target_output_name}}.{{source_name_part}}.o" ]
  }
  tool("stamp") {
    command = "fixture-stamp-must-not-execute {{output}}"
  }
  toolchain_args = {
    current_os = "linux"
    current_cpu = %s
  }
}
''' % (name, cpu))
    (fixture / "toolchain/BUILD.gn").write_text("\n".join(blocks))
    (fixture / "empty.cc").write_text("// Never compiled.\n")
    (fixture / "BUILD.gn").write_text('''source_set("probe") {
  sources = [ "empty.cc" ]
  deps = [ "//cyxia:runtime_bridge", "//cyxia:jit_bridge" ]
}
group("all") {
  deps = [ ":probe", ":probe(//toolchain:host)", ":probe(//toolchain:snapshot)" ]
}
''')
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "TMPDIR")}
    env["LC_ALL"] = "C"
    cases = []
    for name, enabled, host_cpu, admitted in (("cross_default_off", False, "x64", True),
            ("cross_native_on", True, "x64", True),
            ("same_arch_native_rejected", True, "arm64", False),
            ("same_arch_default_off", False, "arm64", True)):
        out = fixture / ("out-" + name)
        args = 'cyxia_native_runtime=' + json.dumps(enabled) + ' fixture_host_cpu=' + json.dumps(host_cpu)
        command = [str(gn), "gen", str(out), "--args=" + args]
        gen = subprocess.run(command, cwd=fixture, capture_output=True, text=True, timeout=45, env=env)
        case = {"name": name, "command": command, "exit_code": gen.returncode, "stdout": gen.stdout, "stderr": gen.stderr, "queries": []}
        cases.append(case)
        (output / (name + "-generation.stdout")).write_text(gen.stdout)
        (output / (name + "-generation.stderr")).write_text(gen.stderr)
        if bool(gen.returncode == 0) != admitted:
            raise ValueError("GN guard admission mismatch: " + name + "\n" + gen.stdout + gen.stderr)
        if not admitted:
            if "distinct cross-host generator" not in gen.stdout:
                raise ValueError("GN same-arch failure came from another cause: " + gen.stdout)
            continue
        for label, expected in (("//:probe", enabled), ("//:probe(//toolchain:host)", False), ("//:probe(//toolchain:snapshot)", False)):
            cmd = [str(gn), "desc", str(out), label, "defines", "--format=json"]
            desc = subprocess.run(cmd, cwd=fixture, capture_output=True, text=True, timeout=45, env=env)
            case["queries"].append({"command": cmd, "exit_code": desc.returncode, "stdout": desc.stdout, "stderr": desc.stderr})
            (output / (name + "-query-" + str(len(case["queries"])) + ".json")).write_text(
                json.dumps(case["queries"][-1], indent=2) + "\n")
            if desc.returncode:
                raise ValueError("GN guard desc failed: " + desc.stdout + desc.stderr)
            got = next(iter(json.loads(desc.stdout).values())).get("defines", [])
            if ("CYXIAOS_BROWSER_NATIVE=1" in got) != expected:
                raise ValueError("Native macro propagation mismatch: " + name + " " + label + " " + str(got))
    receipt = {"status": "REAL_GN_GUARD_AND_CONFIG_PROPAGATION_VERIFIED", "scope": "bounded_fixture_not_full_graph", "cases": cases, "commands_executed_beyond_gn": False}
    (output / "gn-guard-receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    return receipt
