"""Reject stale, disabled or incomplete signed attachment evidence."""
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from zlib import crc32

from verify_v020_role_recovery import PROBE_MAGIC, PROBE_OFFSET, ROLE_BYTES
from verify_v0302_control_attachment import (
    AUDIT_DEGRADED, BOOT, BUSINESS, BUSINESS_READY, CONTROL_READY, MEDIA, PROGRESS, ROLE, ROLE_STOP,
    ROLES, STATE, check_rotation, check_serial, decode_serial,
)


def examples(expect="off"):
    enabled = int(expect != "off")
    attached = int(expect == "on-attached")
    control = [f"{CONTROL_READY} a=2 b=1 c=21"] if attached else []
    return [f"{MEDIA} a=4 b=1 c=2", *control, f"{BUSINESS_READY} a=2 b=14 c=0",
            f"{STATE} a={enabled} b={attached} c=2", f"{BOOT} a=2 b=8 c=0",
            *(f"{ROLE} a={index} b={role} c=1" for index, role in enumerate(ROLES)),
            f"{PROGRESS} a=12 b={0x8080 if not enabled else 0xFFFF} c=0",
            f"{BUSINESS} a=10 b=20 c=30", f"{PROGRESS} a=16 b=128 c=0",
            f"{BUSINESS} a=12 b=25 c=31"]


def frame(line, sequence):
    payload = line.encode("ascii") + b"\n"
    data = struct.pack("<4sBBHQQ", b"CYX1", 1, 0, len(payload), 1, sequence) + payload
    return data + struct.pack("<I", crc32(data))


class SignedControlAttachment(unittest.TestCase):
    def test_rotation_requires_exact_source_lifecycle_and_stopped_el0_readback(self):
        epoch = 2
        role = 6
        first, next_selector = (epoch << 16) + 0xc000, (epoch << 16) + 0xc008
        events = [f"V0302_SIGNED_SOURCE_DETACHED a=6 b=1 c={first}",
                  "V020_SIGNED_ROLE_STOP a=6 b=1 c=2",
                  f"V0302_SIGNED_SOURCE_REATTACHED a=6 b=2 c={next_selector}",
                  "V020_SIGNED_ROLE_RESTART a=6 b=2 c=80"]
        backing = bytearray(ROLE_BYTES * len(ROLES))
        probe = [PROBE_MAGIC | role, epoch, 2, next_selector, 3, 7, 10, 20] + [0] * 8
        probe[13] = 2**64 - 1
        struct.pack_into("<16Q", backing, PROBE_OFFSET, *probe)
        capture = examples("on-unconfigured") + events
        self.assertEqual(check_rotation(capture, backing, epoch, role)["snapshot_sequence"], 7)
        with self.assertRaises(ValueError):
            check_rotation(capture[:-1], backing, epoch, role)
        with self.assertRaises(ValueError):
            check_rotation(capture[:-4] + [events[2], events[1], events[0], events[3]], backing, epoch, role)
        with self.assertRaises(ValueError):
            check_rotation(events + examples("on-unconfigured"), backing, epoch, role)
        for offset, value in ((0, 0), (3, first), (4, 2), (13, 0), (15, 3)):
            damaged = backing[:]
            struct.pack_into("<Q", damaged, PROBE_OFFSET + 8 * offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                check_rotation(capture, damaged, epoch, role)

    def test_off_and_both_on_configurations_require_their_actual_state(self):
        for expect in ("off", "on-unconfigured", "on-attached"):
            with self.subTest(expect=expect):
                result = check_serial(examples(expect), 2, expect)
                self.assertEqual(result["control_attached"], expect == "on-attached")
                self.assertEqual(result["last_business_progress"], (12, 25, 31))

    def test_reject_stale_duplicate_malformed_and_out_of_order_authority(self):
        capture = examples()
        stale = capture[:]
        stale[2] = f"{STATE} a=0 b=0 c=1"
        reordered = capture[:]
        reordered[1], reordered[2] = reordered[2], reordered[1]
        attached = examples("on-attached")
        cases = [(stale, "off"), (reordered, "off"), (capture + [capture[2]], "off"),
                 (capture + [CONTROL_READY], "off"),
                 (capture + [f"{CONTROL_READY} a=2 b=1 c=21"], "off"),
                 (capture + ["V020_SIGNED_CONTROL_FENCED"], "off"),
                 (attached[:1] + attached[2:], "on-attached"),
                 (examples("on-unconfigured"), "off")]
        for index, (lines, expect) in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(ValueError):
                check_serial(lines, 2, expect)

    def test_off_requires_supervisor_and_advancing_business_on_each_cpu(self):
        capture = examples()
        for replacement in (f"{PROGRESS} a=20 b=1 c=0", f"{PROGRESS} a=20 b=0 c=256",
                            f"{BUSINESS} a=10 b=26 c=31", f"{BUSINESS} a=15 b=25 c=30"):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                check_serial(capture[:-1] + [replacement], 2, "off")
        idle = [line.replace("b=32896", "b=0").replace("b=128", "b=0") for line in capture]
        with self.assertRaisesRegex(ValueError, "Supervisor"):
            check_serial(idle, 2, "off")

    def test_off_audit_fence_is_bound_to_same_boot_and_supervisor_generation(self):
        capture = examples()
        before_progress = len(capture) - 4
        stopped = [*capture[:before_progress], f"{AUDIT_DEGRADED} a=2 b=2 c=0",
                   f"{ROLE_STOP} a=11 b=1 c=1", f"{PROGRESS} a=12 b=0 c=0",
                   capture[-3], f"{PROGRESS} a=16 b=0 c=0", capture[-1]]
        result = check_serial(stopped, 2, "off")
        self.assertEqual(result["supervisor_observation"], "fail-closed-observed")
        for index, replacement in ((before_progress, f"{AUDIT_DEGRADED} a=1 b=2 c=0"),
                                   (before_progress, f"{AUDIT_DEGRADED} a=2 b=1 c=0"),
                                   (before_progress + 1, f"{ROLE_STOP} a=11 b=2 c=1"),
                                   (before_progress + 1, f"{ROLE_STOP} a=2 b=1 c=1")):
            wrong = stopped[:]
            wrong[index] = replacement
            with self.subTest(replacement=replacement), self.assertRaisesRegex(ValueError, "audit fence"):
                check_serial(wrong, 2, "off")

    def test_transport_rejects_missing_corrupt_and_incomplete_frames(self):
        rows = examples()
        raw = b"".join(frame(line, i) for i, line in enumerate(rows, start=1))
        with TemporaryDirectory() as tmp:
            capture = Path(tmp) / "serial.bin"
            capture.write_bytes(raw)
            self.assertEqual(decode_serial(capture), rows)
            for damaged in (raw[len(frame(rows[0], 1)):], raw[:-1] + bytes([raw[-1] ^ 1]), raw[:-1]):
                with self.assertRaisesRegex(ValueError, "framed UART"):
                    capture.write_bytes(damaged)
                    decode_serial(capture)


if __name__ == "__main__":
    unittest.main()
