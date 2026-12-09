import base64
import os
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
import zlib

from tools import verify_openssh_service as service


NONCE = "0123456789abcdef0123456789abcdef"
GOOD = (f"CYXIA_SSH_SESSION nonce={NONCE} uid=1000 euid=1000 gid=1000 "
        "bash=5.3.20(1)-release pid=17 ppid=16 home=/home/cyxia cwd=/home/cyxia\n").encode()
AUTH = b'Authenticated to 127.0.0.1 ([127.0.0.1]:22222) using "publickey".\n'
NETWORK = (b"OPENSSH_NETWORK initialized=true physical=true endpoints=0 active=0 pending=0 draining=0 "
           b"denied=2 turns=99 frames=32 owner=COMPAT_FOREGROUND\r\n")


class ServiceEvidenceTests(unittest.TestCase):
    def test_remote_command_needs_fresh_nonce_identity_real_auth_and_exit(self):
        parsed = service.parse_session(GOOD, AUTH, 0, NONCE)
        self.assertEqual((parsed["pid"], parsed["parent_pid"], parsed["uid"]), (17, 16, 1000))
        for stdout, stderr, code, nonce in (
            (GOOD, AUTH, 1, NONCE), (GOOD, b"", 0, NONCE),
            (GOOD.replace(b"uid=1000", b"uid=0", 1), AUTH, 0, NONCE),
            (GOOD.replace(b"euid=1000", b"euid=0"), AUTH, 0, NONCE),
            (GOOD.replace(b"gid=1000", b"gid=0"), AUTH, 0, NONCE),
            (GOOD, AUTH, 0, "a" * 32), (GOOD + GOOD, AUTH, 0, NONCE),
            (GOOD.replace(b"bash=5.3.20(1)-release", b"bash=fake"), AUTH, 0, NONCE),
        ):
            with self.subTest(stdout=stdout, code=code), self.assertRaises(ValueError):
                service.parse_session(stdout, stderr, code, nonce)

    def test_transport_error_is_not_a_wrong_key_rejection(self):
        denied = b"cyxia@127.0.0.1: Permission denied (publickey).\r\n"
        service.require_rejection(b"", denied, 255)
        for stdout, stderr, code in ((b"", denied, 0), (b"executed", denied, 255),
                                     (b"", b"Connection refused", 255), (b"", AUTH + denied, 255)):
            with self.subTest(stderr=stderr), self.assertRaises(ValueError):
                service.require_rejection(stdout, stderr, code)

    def test_public_keys_are_real_ed25519_wire_objects(self):
        wire = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))
        raw = b"ssh-ed25519 " + base64.b64encode(wire)
        self.assertEqual(service.public_key(raw + b" test@example\n"), raw)
        self.assertTrue(service.fingerprint(raw).startswith("SHA256:"))
        for invalid in (b"ssh-rsa AAAA", raw + b"\0", raw.replace(b"AAA", b"%%", 1),
                        b"ssh-ed25519 " + base64.b64encode(wire[:-1])):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                service.public_key(invalid)

    def test_guest_terminal_is_same_pid_unique_and_not_host_exit(self):
        good = b"USER pid=17 Exited code=0 heap_pages=0\r\n"
        service.terminal(good, 17)
        for raw in (b"", good.replace(b"17", b"18"), good + good,
                    good.replace(b"Exited", b"Fault"), good.replace(b"code=0", b"code=1")):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                service.terminal(raw, 17)

    def test_architecture_is_bound_to_kernel_target_and_real_uart_labels(self):
        for architecture, target, prefix, abi in (
                ("x86_64", "x86_64-unknown-none", b"USER", b"x86_64"),
                ("aarch64", "aarch64-unknown-none-softfloat", b"EL0", b"AArch64")):
            self.assertEqual(service.architecture_for({"target": target}), architecture)
            self.assertEqual(service.architecture_for({"target": target}, architecture), architecture)
            raw = prefix + b" pid=17 Exited code=0\r\n"
            service.terminal(raw, 17, architecture=architecture)
            launch = b"ELF pid=17 started; ABI=Linux-" + abi + b"-subset image AI_DIRECT model=8195 pages=89\r\n"
            self.assertEqual(service.launch_record(launch, architecture), 17)
            other = "aarch64" if architecture == "x86_64" else "x86_64"
            with self.assertRaises(ValueError):
                service.architecture_for({"target": target}, other)
            with self.assertRaises(ValueError):
                service.architecture_for({"target": target, "architecture": other})
            with self.assertRaises(ValueError):
                service.terminal(raw, 17, architecture=other)
            with self.assertRaises(ValueError):
                service.terminal(raw + service.terminal_label(other) + b" pid=17 Exited code=0\n", 17,
                                 architecture=architecture)
            with self.assertRaises(ValueError):
                service.launch_record(launch, other)
        with self.assertRaises(ValueError):
            service.architecture_for({"target": "aarch64-unknown-linux-gnu"})

    def test_arm_system_receipt_is_not_relabelled_x86_or_unified_execution(self):
        arm = b"AI_SYSTEM schema=1 architecture=aarch64 cpus=1 ram_mib=512 models=local_integer full_contract=false\r\n"
        x86 = b"AI_SYSTEM schema=1 architecture=x86_64 cpus=4 ram_bytes=1073201152 models=local_integer full_contract=false\r\n"
        service.require_system_identity(arm, "aarch64")
        service.require_system_identity(x86, "x86_64")
        for raw in (x86, arm + arm, arm.replace(b"cpus=1", b"cpus=4"),
                    arm.replace(b"ram_mib=512", b"ram_bytes=512"),
                    arm.replace(b"full_contract=false", b"full_contract=true")):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                service.require_system_identity(raw, "aarch64")

    def test_arm_reclamation_uses_actual_process_grant_and_pool_receipts(self):
        capacity = dict(free_pages=64, exec_pages=4096, heap_pages=4096)
        row = dict(state="Exited", code=0, free_pages=64, heap_pages=0, image_pages=0, thread_count=0,
                   heap_free=4096, heap_allocations=0, heap_largest_free=4096, image_free=4096, esr=0, far=0)
        service.require_clean({17: row}, capacity)
        for field in ("free_pages", "heap_free", "heap_largest_free", "image_free", "esr", "far", "thread_count"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                service.require_clean({17: dict(row, **{field: row[field] + 1})}, capacity)

    def test_real_arm_uart_decoder_rejects_incomplete_corrupt_lost_and_late_fault_frames(self):
        from tools.verify_openssh_aarch64 import ArmPipeConsole

        def frame(text, sequence=1):
            data = struct.pack("<4sBBHQQ", b"CYX1", 1, 0, len(text), 12, sequence) + text
            return data + struct.pack("<I", zlib.crc32(data))

        good = frame(b"EL0 pid=17 Exited code=0\r\n")
        late = frame(b"EL0 pid=18 Fault code=139\r\n", 2)
        for wire, passes in ((good, True), (good[:-1], False),
                             (good[:-1] + bytes([good[-1] ^ 1]), False),
                             (frame(b"received\n", 2), False), (good + late, False)):
            with self.subTest(wire=wire), tempfile.TemporaryDirectory() as folder:
                read_fd, write_fd = os.pipe()
                os.write(write_fd, wire)
                os.close(write_fd)
                with os.fdopen(read_fd, "rb", buffering=0) as stdout, tempfile.TemporaryFile() as stdin:
                    process = SimpleNamespace(stdin=stdin, stdout=stdout, poll=lambda: 0)
                    console = ArmPipeConsole(process, Path(folder))
                    if passes:
                        service.finish_capture(console, process, "aarch64")
                        self.assertEqual(console.decoder.frames, 1)
                        self.assertEqual((Path(folder) / "serial.raw").read_bytes(), wire)
                    else:
                        with self.assertRaises(ValueError):
                            service.finish_capture(console, process, "aarch64")

    def test_reclamation_counts_closing_tcp_and_requires_real_owner(self):
        self.assertTrue(service.network_empty(service.network_snapshot(NETWORK)))
        for field in (b"endpoints", b"active", b"pending", b"draining"):
            changed = NETWORK.replace(field + b"=0", field + b"=1")
            self.assertFalse(service.network_empty(service.network_snapshot(changed)))
        for changed in (NETWORK + NETWORK, NETWORK.replace(b"physical=true", b"physical=false"),
                        NETWORK.replace(b"owner=COMPAT_FOREGROUND", b"owner=UNKNOWN"), b""):
            with self.assertRaises(ValueError):
                service.network_snapshot(changed)

    def test_host_forward_is_loopback_only_and_replaces_the_disabled_nic(self):
        argv = service.service_argv(["qemu-system-x86_64", "-nic", "none", "-kernel", "boot.bin"], 41234)
        self.assertNotIn("-nic", argv)
        self.assertEqual(argv[argv.index("-netdev") + 1], "user,id=sshnet,hostfwd=tcp:127.0.0.1:41234-:2222")
        self.assertIn("virtio-net-pci,netdev=sshnet,disable-legacy=on", argv)
        for port in (0, 22, 65536, "2222", True):
            with self.assertRaises(ValueError):
                service.service_argv(["qemu", "-nic", "none"], port)
        for source in (["qemu"], ["qemu", "-nic", "user"], ["qemu", "-nic", "none", "-netdev", "user"]):
            with self.assertRaises(ValueError):
                service.service_argv(source, 22222)

    def test_arm_launch_uses_validated_elf_and_modern_mmio_network(self):
        from tools import verify_openssh_aarch64 as arm
        base = arm.launch_argv("qemu-system-aarch64", Path("/kernel-build"),
                               {"boot_profile": arm.BOOT_PROFILE}, disk=Path("/temporary/data.raw"))
        argv = service.service_argv(base, 41234, "aarch64")
        self.assertEqual(argv[argv.index("-kernel") + 1], "/kernel-build/kernel.elf")
        self.assertEqual(argv[argv.index("-cpu") + 1], "cortex-a53")
        self.assertEqual(argv[argv.index("-smp") + 1], "1")
        self.assertIn("virtio-net-device,netdev=sshnet", argv)
        self.assertIn("virtio-blk-device,drive=sshstore", argv)
        self.assertNotIn("virtio-net-pci,netdev=sshnet,disable-legacy=on", argv)
        self.assertEqual(argv[argv.index("-netdev") + 1], "user,id=sshnet,hostfwd=tcp:127.0.0.1:41234-:2222")
        with self.assertRaises(ValueError):
            service.service_argv(["qemu", "-nic", "none"], 41234, "aarch64")

    def test_ssh_control_does_not_inherit_agent_config_or_password_auth(self):
        command = service.remote_command(NONCE)
        self.assertIn('! test -r /ssh-test/hostkey', command)
        self.assertIn('"$UID" -eq 1000', command)
        argv = service.client_argv("ssh", 22222, Path("key"), Path("known"), command)
        self.assertEqual(argv[-2], "cyxia@127.0.0.1")
        for option in ("-oIdentityAgent=none", "-oIdentitiesOnly=yes", "-oBatchMode=yes",
                       "-oStrictHostKeyChecking=yes", "-oPasswordAuthentication=no",
                       "-oKbdInteractiveAuthentication=no", "-oProxyCommand=none"):
            self.assertIn(option, argv)
        self.assertEqual(argv[1:3], ["-F", "/dev/null"])
        with self.assertRaises(ValueError):
            service.remote_command("invalid; command")

    def test_sftp_batch_only_accesses_its_generated_nonce_scoped_fixture(self):
        control = Path("/tmp/cyxia-ssh-control-test")
        upload, download, remote, batch, payload = service.sftp_fixture(control, NONCE)
        self.assertEqual((upload.parent, download.parent), (control, control))
        self.assertEqual(remote, "/tmp/cyx-" + NONCE)
        self.assertEqual(batch.splitlines(), [f'put "{upload}" "{remote}"',
                                             f'get "{remote}" "{download}"',
                                             f'rm "{remote}"', "bye"])
        self.assertNotIn("hostkey", batch)
        self.assertNotIn("-put", batch)
        self.assertNotIn("-rm", batch)
        self.assertEqual(len(payload), 3073)
        self.assertIn(b"\0", payload)
        self.assertIn(NONCE.encode(), payload)
        self.assertEqual(payload, service.sftp_fixture(control, NONCE)[4])
        self.assertNotEqual(payload, service.sftp_fixture(control, "a" * 32)[4])
        for path, nonce in ((control, "../hostkey"), (control, "a\nrm /etc/passwd"),
                            (Path("relative"), NONCE), (Path("/tmp/path with spaces"), NONCE),
                            (Path('/tmp/quote"'), NONCE), (Path("/tmp/wild*card"), NONCE),
                            (Path("/tmp/../etc"), NONCE), (Path("/tmp/new\ncommand"), NONCE)):
            with self.subTest(path=path, nonce=nonce), self.assertRaises(ValueError):
                service.sftp_fixture(path, nonce)

    def test_sftp_uses_the_pinned_ssh_program_publickey_and_known_hosts(self):
        argv = service.sftp_argv("/usr/bin/sftp", "/usr/bin/ssh", 41234,
                                 Path("/private/client"), Path("/private/known_hosts"),
                                 Path("/private/sftp.batch"))
        self.assertEqual(argv[-1], "cyxia@127.0.0.1")
        for flag, expected in (("-F", "/dev/null"), ("-P", "41234"), ("-S", "/usr/bin/ssh"),
                               ("-b", "/private/sftp.batch"), ("-s", "sftp"), ("-B", "4096"), ("-R", "1")):
            self.assertEqual(argv[argv.index(flag) + 1], expected)
        for option in ("-oIdentityAgent=none", "-oIdentitiesOnly=yes", "-oBatchMode=yes",
                       "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=/private/known_hosts",
                       "-oPasswordAuthentication=no", "-oKbdInteractiveAuthentication=no", "-oRequestTTY=no"):
            self.assertIn(option, argv)
        self.assertNotIn("-D", argv)
        with self.assertRaises(ValueError):
            service.sftp_argv("sftp", "ssh", True, Path("key"), Path("known"), Path("batch"))

    def test_sftp_requires_actual_subsystem_auth_exit_and_every_binary_byte(self):
        payload = service.sftp_fixture(Path("/tmp/control"), NONCE)[4]
        stderr = AUTH + b"debug1: Sending subsystem: sftp\n"
        parsed = service.verify_sftp_transfer(0, stderr, payload, payload)
        self.assertEqual(parsed["operations"], ["put", "get", "rm"])
        self.assertEqual(parsed["bytes"], 3073)
        self.assertEqual(parsed["expected_sha256"], parsed["downloaded_sha256"])
        for code, log, data in ((1, stderr, payload), (0, AUTH, payload),
                                (0, stderr.replace(b'using "publickey"', b'using "password"'), payload),
                                (0, stderr, payload[:-1]), (0, stderr, payload + b"\0"),
                                (0, stderr, payload[:3000] + bytes([payload[3000] ^ 1]) + payload[3001:])):
            with self.subTest(code=code, size=len(data)), self.assertRaises(ValueError):
                service.verify_sftp_transfer(code, log, data, payload)

    def test_seven_stage_denominator_keeps_not_run_and_fail(self):
        result = service.summary({"listener": {"status": "PASS"}})
        self.assertEqual((result["status"], result["total"], result["counts"]["NOT_RUN"]), ("PARTIAL", 7, 6))
        rows = {name: {"status": "PASS"} for name in service.STAGES}
        self.assertEqual(service.summary(rows)["status"], "PASS")
        without_sftp = {name: row for name, row in rows.items() if name != "sftp_roundtrip"}
        self.assertEqual(service.summary(without_sftp)["status"], "PARTIAL")
        self.assertEqual(service.summary(without_sftp)["counts"]["NOT_RUN"], 1)
        rows["reclamation"] = {"status": "FAIL"}
        self.assertEqual(service.summary(rows)["status"], "FAIL")
        with self.assertRaises(ValueError):
            service.summary({"made-up": {"status": "PASS"}})


if __name__ == "__main__":
    unittest.main()
