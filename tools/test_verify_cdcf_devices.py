from pathlib import Path
import json
import struct
import tempfile
import unittest
import zlib

from verify_v020_panic_stop import read_mmio32, validate_device_registers

from verify_cdcf_devices import (EVENT_IDX, QUEUE_ADDRESSES, check_accepted_ring, check_rejected_ring,
                                 check_serial, rng_completions, rng_writes, zero_queue)


class CdcfEvidence(unittest.TestCase):
    def test_mmio_read_binds_response_to_requested_address(self):
        class QmpStub:
            def __init__(self, reply):
                self.reply = reply
                self.calls = []

            def execute(self, name, args):
                self.calls.append((name, args))
                return self.reply

        cases = [
            (0x1234, "0000000000001234: 0x12345678", 0x12345678),
            (0xabcd, "ABCD: 0XABCDEF01\n", 0xabcdef01),
            (0, "0: 0x00000000", 0),
            (0xffff_ffff_ffff_fffc, "fffffffffffffffc: 0xffffffff", 0xffffffff),
            (0x1234, "0000000000001238: 0x12345678", None),
            (0x1234, "0000000100001234: 0x12345678", None),
            (0xabcd, "abcd0: 0xabcdef01", None),
            (0, "1: 0x00000000", None),
            (0x1234, "1234: 0x1234567", None),
            (0x1234, "1234: 0x12345678\n1238: 0x12345678", None),
            (0x1234, "no observation", None),
        ]
        for address, reply, expected in cases:
            with self.subTest(address=address, reply=reply):
                qmp = QmpStub(reply)
                if expected is None:
                    with self.assertRaises(ValueError):
                        read_mmio32(qmp, address)
                else:
                    self.assertEqual(read_mmio32(qmp, address), expected)
                self.assertEqual(qmp.calls, [
                    ("human-monitor-command", {"command-line": f"xp /1wx {address:#x}"})
                ])

    def test_terminal_mmio_observations_preserve_exact_attempted_prefix(self):
        class QmpStub:
            def __init__(self, replies):
                self.replies = iter(replies)
                self.calls = []

            def execute(self, name, arguments):
                self.calls.append((name, arguments))
                reply = next(self.replies)
                if isinstance(reply, Exception):
                    raise reply
                return reply

        for case in ("valid", "wrong_address", "transport", "nontext", "wrong_value"):
            with self.subTest(case=case):
                rows = [{"mmio_pa": base, "device_id": dev}
                        for base, dev in ((0x1000, 1), (0x2000, 2), (0x3000, 4))]
                addresses = [row["mmio_pa"] + offset for row in rows
                             for offset in (8, 0x70, 0x44)]
                values = [value for row in rows for value in (row["device_id"], 0, 0)]
                replies = [f"{a:016x}: 0x{v:08x}\n" for a, v in zip(addresses, values)]
                expected_error, count = None, 9
                if case == "wrong_address":
                    replies[4], expected_error, count = "0000000000002074: 0x00000000", ValueError, 5
                elif case == "transport":
                    replies[4], expected_error, count = RuntimeError("transport lost"), RuntimeError, 5
                elif case == "nontext":
                    replies[4], expected_error, count = {"unexpected": 0}, ValueError, 5
                elif case == "wrong_value":
                    replies[4], expected_error, count = "0000000000002070: 0x0000000f", ValueError, 6

                qmp = QmpStub(replies)
                report = {"confirmed_mask": 15, "expected_mask": 15}
                if expected_error is None:
                    validate_device_registers(qmp, report, rows)
                else:
                    with self.assertRaises(expected_error):
                        validate_device_registers(qmp, report, rows)
                observations = report["device_mmio_read_observations"]
                self.assertEqual(len(observations), count)
                self.assertEqual(len(qmp.calls), count)
                for i, observation in enumerate(observations):
                    self.assertEqual(observation["address"], addresses[i])
                    self.assertEqual((observation["command"], observation["arguments"]), qmp.calls[i])
                    self.assertEqual(observation["arguments"],
                                     {"command-line": f"xp /1wx {addresses[i]:#x}"})
                    if isinstance(replies[i], Exception):
                        self.assertFalse(observation["response_received"])
                        self.assertNotIn("response", observation)
                    else:
                        self.assertTrue(observation["response_received"])
                        self.assertEqual(observation["response"], replies[i])
                self.assertEqual(json.loads(json.dumps(observations)), observations)

    def test_failed_status_does_not_hide_an_earlier_queue_or_doorbell_write(self):
        rejected = [(0x70, 0), (0x70, 3), (0x14, 1), (0x14, 0), (0x70, 0x83)]
        check_rejected_ring(rejected)
        for mutation in [(0x44, 1), (0x50, 0), (0x80, 0x40000000), (0x70, 15)]:
            with self.subTest(write=mutation), self.assertRaises(ValueError):
                check_rejected_ring([mutation, *rejected])

    def test_unobserved_queue_fields_do_not_count_as_zero(self):
        with self.assertRaises(ValueError):
            zero_queue({"queue-index": 0, "inuse": 0})

    def test_hardware_feature_write_must_match_the_reported_mode(self):
        for value, mode, wrong in [(0, "native", "linux-event-idx"), (EVENT_IDX, "linux-event-idx", "native")]:
            writes = [(0x70, 0), (0x70, 3), (0x24, 0), (0x20, value), (0x24, 1), (0x20, 1),
                      (0x70, 11), (0x30, 0), (0x38, 16),
                      *[(offset, 0 if offset % 16 else 0x40000000 + offset * 256)
                        for offset in sorted(QUEUE_ADDRESSES)],
                      (0x44, 1), (0x70, 15), (0x70, 0)]
            check_accepted_ring(writes, mode)
            with self.assertRaises(ValueError):
                check_accepted_ring(writes, wrong)
            for invalid in [[(offset, 0 if offset in QUEUE_ADDRESSES else word) for offset, word in writes],
                            [(0x44, 1), *[write for write in writes if write != (0x44, 1)]],
                            [(0x50, 0), *writes], [*writes, (0x50, 0)], [*writes, (0x80, 8192)]]:
                with self.assertRaises(ValueError):
                    check_accepted_ring(invalid, mode)

    def test_another_devices_writes_cannot_supply_rng_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trace"
            line = "memory_region_ops_write cpu 0 mr 0xaa addr {:#x} value 0x1 size 4 name 'virtio-mmio'\n"
            path.write_text(line.format(0xa003e44))
            with self.assertRaises(ValueError):
                rng_writes(path, 0xa003a00)
            path.write_text(line.format(0xa003e44) + line.format(0xa003a70))
            self.assertEqual(rng_writes(path, 0xa003a00), [(0x70, 1)])

    def test_serial_result_after_negotiation_cannot_backdate_driver_selection(self):
        driver_id = "cyxia.virtio.rng"
        message = f"CDCF_DRIVER id={driver_id}\n".encode()
        frame = struct.pack("<4sBBHQQ", b"CYX1", 1, 0, len(message), 1, 1) + message
        frame += struct.pack("<I", zlib.crc32(frame))
        uart = "".join(f"memory_region_ops_write cpu 0 mr 0xff addr 0x9000000 value {b:#x} size 4 "
                       "name 'pl011'\n" for b in frame)
        reset = "memory_region_ops_write cpu 0 mr 0xaa addr 0xa003a70 value 0x0 size 4 name 'virtio-mmio'\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trace"
            path.write_text(uart + reset)
            self.assertEqual(rng_writes(path, 0xa003a00, driver_id=driver_id), [(0x70, 0)])
            path.write_text(reset + uart)
            with self.assertRaises(ValueError):
                rng_writes(path, 0xa003a00, driver_id=driver_id)

    def test_completion_requires_active_same_instance_pop_and_push(self):
        opened = "memory_region_ops_write cpu 0 mr 0xee addr 0xa003a70 value 0xf size 4 name 'virtio-mmio'\n"
        pop = "virtio_rng_popped rng 0xee: elem popped\n"
        push = "virtio_rng_pushed rng 0xee: 8 bytes pushed\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trace"
            path.write_text(opened + pop + push)
            self.assertEqual(rng_completions(path, 0xa003a00, rejected=False), [8])
            with self.assertRaises(ValueError):
                rng_completions(path, 0xa003a00, rejected=True)
            for rows in [opened, pop + push, opened + push, opened + pop + push.replace("ee", "ff")]:
                path.write_text(rows)
                with self.assertRaises(ValueError):
                    rng_completions(path, 0xa003a00, rejected=False)

    def test_stopped_descriptor_cannot_supply_the_next_activations_completion(self):
        active = "memory_region_ops_write cpu 0 mr 0xaa addr 0xa003a70 value 0xf size 4 name 'virtio-mmio'\n"
        reset = active.replace("value 0xf", "value 0x0")
        pop = "virtio_rng_popped rng 0xee: elem popped\n"
        done = "virtio_rng_pushed rng 0xee: 64 bytes pushed\n"
        first = active + (pop + done) * 4 + pop + reset
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / "trace"
            trace.write_text(first + active + pop + done + reset)
            self.assertEqual(rng_completions(trace, 0xa003a00, rejected=False, epoch_minimum=(4, 1)), [64] * 5)
            for suffix in [active + done + reset, active + reset, reset]:
                trace.write_text(first + suffix)
                with self.assertRaises(ValueError):
                    rng_completions(trace, 0xa003a00, rejected=False, epoch_minimum=(4, 1))

    def test_healthy_serial_cannot_mix_or_repeat_modes(self):
        driver = b"CDCF_DRIVER id=cyxia.virtio.rng\n"
        linux_driver = b"CDCF_DRIVER id=cyxia.virtio.rng.linux-event-idx\n"
        native = b"CDCF_RING mode=native entropy=completed\n"
        compat = b"CDCF_RING mode=linux-event-idx entropy=completed\n"
        domain = b"CDCF_BIND el0=denied direct=denied native=active\n"
        check_serial(driver + native + domain, "native")
        check_serial(linux_driver + compat + domain, "linux-event-idx")
        for wire in (driver + native + native + domain, driver + native + compat + domain,
                     driver + native, native + domain, native + driver + domain,
                     linux_driver + native + domain, driver + driver + native + domain,
                     driver + native + domain + b"CDCF_BIND direct=active\n"):
            with self.assertRaises(ValueError):
                check_serial(wire, "native")

    def test_rejection_requires_the_exact_selected_driver_before_the_result(self):
        driver = b"CDCF_DRIVER id=cyxia.virtio.rng.linux-event-idx\n"
        unsupported = b"CDCF_RING feature=EVENT_IDX result=unsupported\n"
        check_serial(driver + unsupported, "linux-event-idx", rejected=True)
        for wire in (unsupported, unsupported + driver, driver + driver + unsupported,
                     driver.replace(b".linux-event-idx", b"") + unsupported,
                     driver.replace(b"\n", b" other\n") + unsupported):
            with self.assertRaises(ValueError):
                check_serial(wire, "linux-event-idx", rejected=True)
