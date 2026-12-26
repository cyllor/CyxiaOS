"""Run extracted production admission functions, then challenge a separate trace reader."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_signed_startup_wait import ROOT, RESIDENT, default_control_authorization, function
from tools.g1_if03_admission_oracle import validate


def source():
    adapter = Path(__file__).with_name("g1_if03_admission.rs.in").read_text()
    resident = RESIDENT.read_text()
    control = RESIDENT.with_name("signed_control.rs").read_text()
    bridge = (ROOT / "crates/kernel-core/src/control_plane/svc_bridge_v3.rs").read_text()
    fixture = function(bridge, "fn verified_role2_register_and_role8_publish_once_through_svc_v3_gate")
    inputs = fixture[fixture.index("let rules_bytes"):fixture.index("let role2 =")]
    adapter = adapter.replace("// AUTHORIZATION", default_control_authorization(control))
    for marker, code, signatures in (
        ("RESIDENT", resident, ("const fn role_dispatch_enabled(",
                                "enum CallOwner {", "fn call_owner(")),
        ("METHODS", resident, ("fn new(grants: RoleServices", "fn selector(&self, index:",
                               "fn optional_session_mask(",
                               "fn caller(&self, index:", "fn admits_control(",
                               "fn permits(&self, caller:")),
        ("WIRE_FIXTURES", bridge, ("fn sha(bytes:", "fn profile_bytes(", "fn plan_bytes(",
                                  "fn decision(p:")),
    ):
        adapter = adapter.replace("// " + marker, "\n".join(function(code, s) for s in signatures))
    return adapter.replace("// PLAN_FIXTURE", inputs)


def capture():
    with tempfile.TemporaryDirectory(prefix="g1-if03-") as tmp:
        work = Path(tmp)
        (work / "main.rs").write_text(source())
        manifest = work / "Cargo.toml"
        manifest.write_text(f"""
[package]
name="g1-if03-host"
edition="2024"
version="0.0.0"
[[bin]]
name="g1-if03-host"
path="main.rs"
[dependencies]
cyxia-kernel-core={{path="{ROOT / 'crates/kernel-core'}"}}
sha2={{version="=0.10.9",default-features=false}}
[workspace]
""")
        (work / "build.rs").write_text("""
fn main() {
    for key in ["cyxia_startup_catalog","cyxia_business_package"] {
        println!("cargo:rustc-check-cfg=cfg({key})");
        println!("cargo:rustc-cfg={key}");
    }
}
""")
        cargo = os.environ.get("CARGO", "cargo")
        args = ["--offline", "--manifest-path", str(manifest)]
        subprocess.run([cargo, "generate-lockfile", *args], cwd=ROOT, check=True, timeout=90)
        return subprocess.run([cargo, "run", "--locked", *args], cwd=ROOT,
                              stdout=subprocess.PIPE, check=True, text=True, timeout=300).stdout


class AdmissionTraceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trace = capture()

    def rejected(self, trace):
        self.assertNotEqual(trace, self.trace)
        result = validate(trace)
        self.assertFalse(result["consistent"])
        self.assertEqual(result["formal_status"], "NOT_RUN")

    def mutate(self, prefix, index, value):
        lines = self.trace.splitlines()
        row, = [i for i, line in enumerate(lines) if line.startswith(prefix)]
        fields = lines[row].split()
        fields[index] = value
        lines[row] = " ".join(fields)
        return "\n".join(lines) + "\n"

    def test_production_calls_keep_evidence_limits(self):
        result = validate(self.trace)
        self.assertTrue(result["consistent"], result)
        self.assertEqual(result["artifact_kind"], "candidate_validation_not_verdict")
        self.assertEqual(result["formal_status"], "NOT_RUN")
        self.assertFalse(result["native_evidence"])
        self.assertEqual(result["local_roles"], [2, 8, 11])
        self.assertEqual(result["synchronization"], "INSUFFICIENT_EVIDENCE")

    def test_no_missing_duplicate_or_reordered_obligations(self):
        rows = self.trace.splitlines(keepends=True)
        for i in range(len(rows)):
            with self.subTest(index=i):
                self.rejected("".join(rows[:i] + rows[i + 1:]))
                self.rejected("".join(rows[:i] + [rows[i]] + rows[i:]))
                if i:
                    self.rejected("".join(rows[:i-1] + [rows[i], rows[i-1]] + rows[i+1:]))

    def test_local_work_and_optional_fences_are_independent(self):
        for role in (2, 8, 11):
            self.rejected(self.mutate(f"gate new {role} ", -1, "false"))
            self.rejected(self.mutate(f"query_gate {role} ", -1, "false"))
        for role in (6, 7, 9, 3, 10):
            self.rejected(self.mutate(f"gate new {role} ", -1, "true"))
            self.rejected(self.mutate(f"old_endpoint {role} ", -1, "true"))
        self.rejected(self.mutate("partial ", 2, "114690"))
        self.rejected(self.mutate("gate generation 2 ", -1, "true"))
        self.rejected(self.mutate("gate source 8 ", -1, "true"))
        self.rejected(self.mutate("gate new 11 ", 5, "0"))
        self.rejected(self.mutate("gate new 2 ", 6, "114691"))
        self.rejected(self.mutate("boot ", -1, "1"))

    def test_custody_and_recovery_cannot_be_inferred_from_ready(self):
        self.rejected(self.mutate("register ", -1, "Err(Denied)"))
        self.rejected(self.mutate("publish 2 ", -1, "1"))
        self.rejected(self.trace.replace("Ok(ReplayNoEffect) 1", "Ok(AdapterAccepted) 2"))
        self.rejected(self.mutate("pending_ack ", -1, "None"))
        self.rejected(self.mutate("query ", 1, "00" * 64))
        self.rejected(self.mutate("query ", 2, "00" * 192))
        self.rejected(self.mutate("ack ", 1, "00" * 48))
        self.rejected(self.mutate("retired ", 1, "None"))
        self.rejected(self.mutate("detach ", -1, "true"))
        self.rejected(self.mutate("rebind ", 3, "114688"))
        self.rejected(self.mutate("rebind ", 4, "true"))
        self.rejected(self.trace + "resume 6 2 114696\n")
        self.rejected(self.trace + "sync true\nresume 6 2 114696\n")


if __name__ == "__main__":
    print(capture(), end="")
