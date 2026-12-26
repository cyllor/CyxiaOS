"""Use the F04 fixture to move the real signed route across host threads."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host import test_r710_f04_receive_path as ipc


class SignedEndpointHandoff(unittest.TestCase):
    def test_endpoint_turn(self):
        signed = ipc.SIGNED_SYSCALLS.read_text()
        owner = ipc.SIGNED_SYSCALLS.parent / "signed_syscalls" / "endpoint_handoff.rs"
        source = ipc.F04ReceivePathEvidence()._harness()
        extra = Path(__file__).with_name("signed_endpoint_handoff.rs.in").read_text()
        transfer = ipc.SIGNED_SYSCALLS.parent / "signed_resident" / "role_transfer.rs"
        extra = extra.replace("/*ENDPOINT*/", str(owner)).replace("/*MAILBOX*/", str(transfer))
        start = signed.index("pub(super) struct IpcRetry {")
        end = ipc._brace_end(signed, signed.index("{", signed.index("impl IpcRetry {")))
        extra = extra.replace("/*RETRY*/", "#[derive(Default)]\n" + signed[start:end + 1])
        for name in ("permits", "dispatch"):
            extra = extra.replace("/*" + name + "*/", ipc._object_method(signed, name))
        self.assertEqual(source.count("    mod tests {"), 1)
        source = source.replace("    mod tests {", extra + "\n    mod tests {", 1)
        with tempfile.TemporaryDirectory(prefix="cyx-endpoint-") as tmp:
            path = Path(tmp) / "endpoint.rs"
            path.write_text(source)
            for bridge in (False, True):
                with self.subTest(bridge=bridge):
                    command = [
                        os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                        "--cfg", 'feature="v040-role-handoff"', "--cfg", "cyxia_business_package",
                        "--cfg", "cyxia_startup_catalog", str(path), "-o", str(path.with_suffix("")),
                    ]
                    if bridge:
                        command += ["--cfg", 'feature="' + ipc.FEATURE + '"']
                    subprocess.run(command, check=True, timeout=120)
                    subprocess.run([str(path.with_suffix("")), "--test-threads=1", "--nocapture"],
                                   check=True, timeout=120)
