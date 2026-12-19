"""Frozen-byte replay of the diagnosed rt-default capture-boundary failures.

The fixtures are raw UART/probe bytes from GitHub Actions run 50442654053
(source a4f7d2b3), stored verbatim under tests/fixtures/f02-rt-default-diagnosis/.
The OW07 follow-up adds the 805d0210 periodic-on capture with 30 interleaved
RT_TRACE_LOST reports under tests/fixtures/f02-rt-default-ow8-interleaved-loss/.
Nothing here reads /tmp or runs a kernel/QEMU: the tests replay the verifier's
pure decoder/check functions against frozen bytes.  A replay PASS is a fixture
result, never native or formal evidence.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
import zlib

from tools.transport import FrameDecoder
from tools.verify_v0303_realtime_default import (
    BUDGET_NS, NATIVE_TURN_NS, PROBE_MAGIC, TERMS,
    TRACE_LOSS, TRACE_LOSS_BOUND, TraceLossFailure, check, classify_failure,
    decode, periodic_capture_ready, periodic_job_boundary, replay, verify_probe,
)


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "f02-rt-default-diagnosis"
PROVENANCE = json.loads((FIXTURES / "provenance.json").read_text(encoding="utf-8"))
OW8_FIXTURES = (Path(__file__).resolve().parents[1] / "fixtures"
                / "f02-rt-default-ow8-interleaved-loss")
OW8_PROVENANCE = json.loads((OW8_FIXTURES / "provenance.json").read_text(encoding="utf-8"))


def fixture(name):
    return (FIXTURES / name).read_bytes()


def ow8_fixture():
    return (OW8_FIXTURES / OW8_PROVENANCE["serial"]["file"]).read_bytes()


def frame(sequence, payload):
    header = struct.pack("<4sBBHQQ", b"CYX1", 1, 0, len(payload), 1, sequence)
    value = header + payload
    return value + struct.pack("<I", zlib.crc32(value))


def frame_bounds(raw):
    """End offsets of the complete v1 UART frames; reject torn or changed frames."""
    ends, position = [], 0
    while position < len(raw):
        if len(raw) - position < 28:
            raise AssertionError("trailing partial UART frame header")
        magic, version, cpu, length, session, sequence = struct.unpack_from(
            "<4sBBHQQ", raw, position)
        size = 28 + length
        if (magic, version, cpu, session, sequence) != (b"CYX1", 1, 0, 1, len(ends) + 1):
            raise AssertionError("unexpected UART frame header at %d" % position)
        if size > len(raw) - position:
            raise AssertionError("truncated UART frame at %d" % position)
        if zlib.crc32(raw[position:position + size - 4]) != struct.unpack_from(
                "<I", raw, position + size - 4)[0]:
            raise AssertionError("UART frame CRC differs at %d" % position)
        ends.append(position + size)
        position += size
    return ends


def first_passing_prefix(raw, control_plane):
    """(frame count, byte length, verdict) of the first PASS frame boundary."""
    for count, end in enumerate(frame_bounds(raw), 1):
        try:
            verdict = check(decode(raw[:end]), "periodic", control_plane)
        except ValueError:
            continue
        return count, end, verdict
    raise AssertionError("no passing periodic prefix")


class FixtureProvenance(unittest.TestCase):
    def test_frozen_bytes_match_artifact_provenance_and_transport_counters(self):
        self.assertEqual(PROVENANCE["kind"], "F02_RT_DEFAULT_DIAGNOSIS_FROZEN_CAPTURE_FIXTURES")
        self.assertEqual(PROVENANCE["github"]["workflow_run"], 50442654053)
        self.assertEqual(PROVENANCE["github"]["diagnosed_candidate_head"],
                         "a4f7d2b33e00ac3e6e343edfcd0f656639f75eaa")
        self.assertEqual(PROVENANCE["github"]["artifact_source_head"],
                         "749769d76bfe1fe70753a3e429276be4d0bacec4")
        self.assertEqual(PROVENANCE["github"]["source_manifest_sha256"],
                         "b45431c13cb1cc45a2a1eb3d28a9c511bcb9e562f337ba7fb69c367da8456b28")
        expected = set()
        for name, capture in PROVENANCE["captures"].items():
            with self.subTest(capture=name):
                raw = fixture(capture["file"])
                self.assertEqual(len(raw), capture["bytes"])
                self.assertEqual(sha256(raw).hexdigest(), capture["sha256"])
                expected.add(capture["file"])
                decoder = FrameDecoder()
                decoder.feed(raw)
                self.assertEqual(
                    (decoder.frames, decoder.loss, decoder.corrupt, len(decoder.buffer)),
                    (capture["transport"]["frames"], capture["transport"]["lost"],
                     capture["transport"]["corrupt"], capture["transport"]["pending_bytes"]))
                for slot, probe in capture.get("probes", {}).items():
                    data = fixture(probe["file"])
                    self.assertEqual(len(data), probe["bytes"])
                    self.assertEqual(sha256(data).hexdigest(), probe["sha256"])
                    expected.add(probe["file"])
        self.assertEqual(
            {path.name for path in FIXTURES.iterdir()
             if path.name not in {"README.md", "provenance.json"}},
            expected)


class PeriodicCapturePrefixReplay(unittest.TestCase):
    def test_att2_periodic_on_first_pass_prefix_is_complete_and_passes(self):
        raw = fixture("a4-att2-periodic-on-serial.bin")
        self.assertEqual(len(raw), 13867)
        self.assertEqual(sha256(raw).hexdigest(),
                         "09c12514fec3df1747cca5a756b28c60374e33c9db529fafcd46d266ed497163")
        count, end, verdict = first_passing_prefix(raw, "on")
        self.assertEqual((count, end), (103, 7307))
        prefix = raw[:end]
        self.assertEqual(sha256(prefix).hexdigest(),
                         "98992c965b5d42718cca374d771df7122c945ab49bf40dcacfccfbed5d532e76")
        events = decode(prefix)
        self.assertEqual(events[-1], ("RT_COMPLETE", 2, 15418852704, 15905544000))
        counts = Counter(row[0] for row in events)
        self.assertEqual((counts["RT_RELEASE"], counts["RT_COMPLETE"], counts["RT_SETTLE"]),
                         (3, 3, 12))
        self.assertEqual(verdict["status"], "PASS")
        self.assertEqual(verdict["completed_jobs"], 3)
        self.assertEqual(verdict["anchor_ns"], 14405544000)
        self.assertEqual(
            [(job["release"], job["cpu"], job["slices"], job["completed_at_ns"])
             for job in verdict["jobs"]],
            [(14405544000, 2863540, 5, 14414223360),
             (14905544000, 2165800, 4, 14916646464),
             (15405544000, 2130383, 3, 15418852704)])
        self.assertEqual(verdict["ordinary_progress"][-1], [48, 48, 49])
        # The next captured frame opens the fourth release, so a boundary one
        # frame later would be a different (unfinished) observation, not this PASS.
        next_events = decode(raw[:frame_bounds(raw)[count]])
        self.assertEqual(next_events[-1], ("RT_RELEASE", 2, 15905544000, 16305544000))

    def test_att4_periodic_off_first_pass_prefix_is_complete_and_passes(self):
        raw = fixture("a4-att4-periodic-off-serial.bin")
        self.assertEqual(len(raw), 7948)
        self.assertEqual(sha256(raw).hexdigest(),
                         "ca8accc742c60cf47da605721d074b3277d374b1f7d28384e1df36a28824dd1e")
        count, end, verdict = first_passing_prefix(raw, "off")
        self.assertEqual((count, end), (105, 7578))
        prefix = raw[:end]
        self.assertEqual(sha256(prefix).hexdigest(),
                         "7e8d085bf1b3c39ea1294a77cd49c34cd34340fcf2bfbcc8494db92c484f47d4")
        events = decode(prefix)
        self.assertEqual(events[-1], ("RT_COMPLETE", 2, 27215899552, 27701886688))
        counts = Counter(row[0] for row in events)
        self.assertEqual((counts["RT_RELEASE"], counts["RT_COMPLETE"], counts["RT_SETTLE"]),
                         (3, 3, 13))
        self.assertEqual(verdict["status"], "PASS")
        self.assertEqual(verdict["completed_jobs"], 3)
        self.assertEqual(verdict["anchor_ns"], 26201886688)
        self.assertEqual(
            [(job["release"], job["cpu"], job["slices"], job["completed_at_ns"])
             for job in verdict["jobs"]],
            [(26201886688, 2850234, 5, 26210594064),
             (26701886688, 2434544, 4, 26713389200),
             (27201886688, 2388488, 4, 27215899552)])
        self.assertEqual(verdict["ordinary_progress"][-1], [91, 93, 92])
        next_events = decode(raw[:frame_bounds(raw)[count]])
        self.assertEqual(next_events[-1], ("RT_RELEASE", 2, 27701886688, 28101886688))

    def test_next_inflight_job_is_rejected_until_its_rt_complete(self):
        # A strict periodic observation must end on a completed job boundary:
        # a trailing RT_RELEASE or RT_SETTLE is an open in-flight job and is
        # never accepted as a PASS.  Only the matching RT_COMPLETE closes it
        # and makes the next prefix valid with a real four-job count.
        raw = fixture("a4-att2-periodic-on-serial.bin")
        count, end, first = first_passing_prefix(raw, "on")
        self.assertEqual((count, end, first["completed_jobs"]), (103, 7307, 3))
        release_end, settle_end, complete_end = 7378, 7741, 8172
        started = decode(raw[:release_end])
        self.assertEqual(started[-1], ("RT_RELEASE", 2, 15905544000, 16305544000))
        with self.assertRaisesRegex(ValueError, "does not end at a completed job boundary"):
            check(started, "periodic", "on")
        settled = decode(raw[:settle_end])
        self.assertEqual(settled[-1][0], "RT_SETTLE")
        with self.assertRaisesRegex(ValueError, "does not end at a completed job boundary"):
            check(settled, "periodic", "on")
        closed = decode(raw[:complete_end])
        self.assertEqual(closed[-1], ("RT_COMPLETE", 2, 15921086752, 16405544000))
        verdict = check(closed, "periodic", "on")
        self.assertEqual(verdict["completed_jobs"], 4)
        self.assertIn(15905544000, [job["release"] for job in verdict["jobs"]])
        # periodic-off: the next release opens a job that never completes in
        # this frozen capture (the following frame is a real RT_TRACE_LOST).
        raw = fixture("a4-att4-periodic-off-serial.bin")
        count, end, _ = first_passing_prefix(raw, "off")
        self.assertEqual((count, end), (105, 7578))
        started = decode(raw[:7649])
        self.assertEqual(started[-1], ("RT_RELEASE", 2, 27701886688, 28101886688))
        with self.assertRaisesRegex(ValueError, "does not end at a completed job boundary"):
            check(started, "periodic", "off")

    def test_passing_prefix_with_partial_or_complete_terminal_marker_fails(self):
        # A partial terminal marker must never be trimmed into a PASS: the
        # observed bytes remain in the stream, so a partial frame is rejected
        # as incomplete evidence and the completed marker fails explicitly.
        # A bounded RT_TRACE_LOST is no longer a terminal failure (see below);
        # STOP/TAIL/fault/report-loss stay strict.
        markers = (
            (b"RT_STOP a=2 b=1 c=0\n", "stop without matching job debit"),
            (b"RT_TAIL a=2 b=1000000 c=1100000000\n",
             "cancelled grant does not match the unspent native job tail"),
            (b"V020_SIGNED_RESIDENT_OVERRUN a=2 b=1 c=0\n",
             "signed resident budget overrun"),
            (b"V020_SIGNED_REPORT_LOSS a=1 b=0 c=0\n", "signed deferred report loss"),
            (b"V020_STARTUP state=SECURE_DEGRADED reason=roles_fenced command=status\n",
             "guest reported failure"),
        )
        for name, control_plane in (
                ("a4-att2-periodic-on-serial.bin", "on"),
                ("a4-att4-periodic-off-serial.bin", "off")):
            raw = fixture(name)
            count, end, _ = first_passing_prefix(raw, control_plane)
            prefix = raw[:end]
            for payload, message in markers:
                marker = frame(count + 1, payload)
                for cut in (2, 17, len(marker) - 2):
                    with self.subTest(capture=name, marker=payload[:28], cut=cut), \
                            self.assertRaisesRegex(
                                ValueError,
                                "native UART evidence is incomplete or corrupt"):
                        decode(prefix + marker[:cut])
                with self.subTest(capture=name, marker=payload[:28]):
                    try:
                        events = decode(prefix + marker)
                    except ValueError as error:
                        self.assertRegex(str(error), message)
                    else:
                        with self.assertRaisesRegex(ValueError, message):
                            check(events, "periodic", control_plane)
        # A partial bounded-loss frame is still incomplete evidence, while a
        # complete loss report after the three closed jobs is retained and
        # tolerated without resetting the completed jobs.
        loss_payload = b"RT_TRACE_LOST a=2 b=1 c=0\n"
        for name, control_plane in (
                ("a4-att2-periodic-on-serial.bin", "on"),
                ("a4-att4-periodic-off-serial.bin", "off")):
            raw = fixture(name)
            count, end, _ = first_passing_prefix(raw, control_plane)
            prefix = raw[:end]
            marker = frame(count + 1, loss_payload)
            for cut in (2, 17, len(marker) - 2):
                with self.subTest(capture=name, marker="RT_TRACE_LOST", cut=cut), \
                        self.assertRaisesRegex(
                            ValueError,
                            "native UART evidence is incomplete or corrupt"):
                    decode(prefix + marker[:cut])
            events = decode(prefix + marker)
            self.assertEqual(events[-1], ("RT_TRACE_LOST", 2, 1, 0))
            verdict = check(events, "periodic", control_plane)
            self.assertEqual(verdict["completed_jobs"], 3)
            self.assertEqual(verdict["trace_loss"], {
                "observed": True, "lost": 1, "bound": TRACE_LOSS_BOUND,
                "reports": 1, "last_loss_position": len(events) - 1,
                "resyncs": [], "resync_release_ns": None, "tolerated": True})

    def test_full_captures_with_trace_loss_stay_fail(self):
        cases = (
            ("a4-att2-periodic-on-serial.bin", "on", 194, 192,
             b"RT_TRACE_LOST a=2 b=2 c=0\n", ("RT_TRACE_LOST", 2, 2, 0)),
            ("a4-att4-periodic-off-serial.bin", "off", 110, 109,
             b"RT_TRACE_LOST a=2 b=3 c=0\n", ("RT_TRACE_LOST", 2, 3, 0)),
        )
        for name, control_plane, frames, index, payload, loss in cases:
            with self.subTest(capture=name):
                raw = fixture(name)
                decoder = FrameDecoder()
                payloads = decoder.feed(raw)
                self.assertEqual(
                    (decoder.frames, decoder.loss, decoder.corrupt, len(decoder.buffer)),
                    (frames, 0, 0, 0))
                self.assertEqual(payloads[index], payload)
                # Decode retains the bounded loss instead of aborting at read time.
                events = decode(raw)
                self.assertIn(loss, events)
                # Both frozen captures end on an in-flight job opened after the
                # loss: valid completed jobs are preserved across the loss, but
                # the chain must still end at a completed job boundary.
                with self.assertRaisesRegex(
                        TraceLossFailure,
                        "does not end at a completed job boundary") as caught:
                    check(events, "periodic", control_plane)
                self.assertEqual(classify_failure(caught.exception), TRACE_LOSS)

    def test_bounded_loss_position_does_not_reset_closed_jobs(self):
        # Rebuild a closed observation from the frozen att4 bytes: drop the
        # trailing in-flight release.  A loss record no longer resets valid
        # completed jobs wherever it appears in the closed chain.
        raw = fixture("a4-att4-periodic-off-serial.bin")
        events = decode(raw)
        loss = ("RT_TRACE_LOST", 2, 3, 0)
        open_release = ("RT_RELEASE", 2, 27701886688, 28101886688)
        closed = [row for row in events if row not in (loss, open_release)]
        self.assertEqual(sum(row[0] == "RT_COMPLETE" for row in closed), 3)
        anchor = next(index for index, row in enumerate(closed)
                      if row[0] == "RT_ANCHOR")
        first_complete = next(index for index, row in enumerate(closed)
                              if row[0] == "RT_COMPLETE")
        for position in (anchor + 1, first_complete + 1, len(closed)):
            with self.subTest(position=position):
                verdict = check(closed[:position] + [loss] + closed[position:],
                                "periodic", "off")
                self.assertEqual(verdict["completed_jobs"], 3)
                self.assertEqual([job["release"] for job in verdict["jobs"]],
                                 [26201886688, 26701886688, 27201886688])
                self.assertEqual(verdict["trace_loss"], {
                    "observed": True, "lost": 3, "bound": TRACE_LOSS_BOUND,
                    "reports": 1, "last_loss_position": position,
                    "resyncs": [], "resync_release_ns": None, "tolerated": True})
        # The att2 fixture has ten closed jobs before its loss: a loss moved
        # before them keeps all ten completed jobs too.
        raw = fixture("a4-att2-periodic-on-serial.bin")
        events = decode(raw)
        last_complete = max(index for index, row in enumerate(events)
                            if row[0] == "RT_COMPLETE")
        closed = events[:last_complete + 1] + [
            row for row in events[last_complete + 1:] if not row[0].startswith("RT_")]
        loss = ("RT_TRACE_LOST", 2, 2, 0)
        anchor = next(index for index, row in enumerate(closed)
                      if row[0] == "RT_ANCHOR")
        verdict = check(closed[:anchor + 1] + [loss] + closed[anchor + 1:],
                        "periodic", "on")
        self.assertEqual(verdict["completed_jobs"], 10)
        self.assertEqual(verdict["trace_loss"]["lost"], 2)
        self.assertEqual(verdict["trace_loss"]["last_loss_position"], anchor + 1)
        self.assertEqual(verdict["trace_loss"]["resyncs"], [])
        self.assertEqual(verdict["trace_loss"]["resync_release_ns"], None)

    def test_mid_frame_cuts_are_never_accepted_as_prefixes(self):
        for name, control_plane, boundary in (
                ("a4-att2-periodic-on-serial.bin", "on", 7307),
                ("a4-att4-periodic-off-serial.bin", "off", 7578)):
            raw = fixture(name)
            count, end, _ = first_passing_prefix(raw, control_plane)
            self.assertEqual(end, boundary)
            for cut in (boundary - 1, boundary - 10, boundary + 1, boundary + 20):
                with self.subTest(capture=name, cut=cut), self.assertRaisesRegex(
                        ValueError, "native UART evidence is incomplete or corrupt"):
                    decode(raw[:cut])

    def test_periodic_prefix_rejects_illegal_termination_or_inflight_budget(self):
        for name, control_plane in (
                ("a4-att2-periodic-on-serial.bin", "on"),
                ("a4-att4-periodic-off-serial.bin", "off")):
            raw = fixture(name)
            count, end, _ = first_passing_prefix(raw, control_plane)
            events = decode(raw[:end])
            next_release = decode(raw[:frame_bounds(raw)[count]])[-1]
            self.assertEqual(next_release[0], "RT_RELEASE")
            mutations = (
                # A next release alone opens an in-flight job: not a PASS.
                ("open-release", [next_release],
                 "does not end at a completed job boundary"),
                ("open-settle", [next_release,
                                 ("RT_SETTLE", 2, 1_000_000, 1_000_000)],
                 "does not end at a completed job boundary"),
                ("RT_STOP", [("RT_STOP", 2, 1, BUDGET_NS - 100_000)],
                 "stop without matching job debit"),
                ("RT_TAIL", [("RT_TAIL", 2, 3_000_000, 0)],
                 "cancelled grant does not match the unspent native job tail"),
                # A trailing settle may not exceed the 4 ms native turn budget.
                ("over-budget", [next_release,
                                 ("RT_SETTLE", 2, NATIVE_TURN_NS + 1, NATIVE_TURN_NS + 1)],
                 "actual CPU does not reconcile with job budget"),
                # Two releases cannot overlap while the first job is still open.
                ("overlap", [next_release, next_release],
                 "missed, overlapping or rephased periodic obligation"),
            )
            for label, extra, message in mutations:
                with self.subTest(capture=name, mutation=label), self.assertRaisesRegex(
                        ValueError, message):
                    check(events + extra, "periodic", control_plane)


class InterleavedLossReplay(unittest.TestCase):
    """OW07 follow-up: real 805d0210 periodic-on capture with 30 losses."""

    @classmethod
    def setUpClass(cls):
        cls.raw = ow8_fixture()
        cls.events = decode(cls.raw)

    def test_frozen_interleaved_loss_bytes_and_counts(self):
        serial = OW8_PROVENANCE["serial"]
        self.assertEqual((len(self.raw), sha256(self.raw).hexdigest()),
                         (serial["bytes"], serial["sha256"]))
        decoder = FrameDecoder()
        decoder.feed(self.raw)
        self.assertEqual(
            (decoder.frames, decoder.loss, decoder.corrupt, len(decoder.buffer)),
            (serial["transport"]["frames"], serial["transport"]["lost"],
             serial["transport"]["corrupt"], serial["transport"]["pending_bytes"]))
        counts = Counter(row[0] for row in self.events)
        self.assertEqual((counts["RT_COMPLETE"], counts["RT_RELEASE"], counts["RT_SETTLE"],
                          counts["RT_TRACE_LOST"]), (7, 7, 25, 30))
        losses = [row for row in self.events if row[0] == "RT_TRACE_LOST"]
        self.assertEqual([row[2] for row in losses], OW8_PROVENANCE["decoded"]["loss_b"])
        self.assertEqual(losses[-1], ("RT_TRACE_LOST", 2, 540, 0))
        self.assertTrue(all(row[1] == 2 and row[3] == 0 for row in losses))
        self.assertEqual(OW8_PROVENANCE["candidate_head"],
                         "805d0210749019cb0ec69358a6e6cdf43d54fde0")

    def test_full_interleaved_loss_chain_passes_and_records_loss(self):
        verdict = check(self.events, "periodic", "on")
        self.assertEqual(verdict["status"], "PASS")
        self.assertEqual(verdict["completed_jobs"], 7)
        self.assertEqual([job["release"] for job in verdict["jobs"]],
                         OW8_PROVENANCE["decoded"]["completed_releases_ns"])
        self.assertEqual(verdict["trace_loss"], {
            "observed": True, "lost": 540, "bound": TRACE_LOSS_BOUND, "reports": 30,
            "last_loss_position": 146, "resyncs": [], "resync_release_ns": None,
            "tolerated": True})
        self.assertTrue(periodic_capture_ready(self.events))
        self.assertTrue(periodic_job_boundary(self.events))

    def test_first_ready_prefix_is_the_candidate_stop_point(self):
        prefix = OW8_PROVENANCE["first_ready_prefix"]
        bounds = frame_bounds(self.raw)
        self.assertEqual(bounds[prefix["frames"] - 1], prefix["bytes"])
        raw = self.raw[:prefix["bytes"]]
        self.assertEqual(sha256(raw).hexdigest(), prefix["sha256"])
        events = decode(raw)
        self.assertEqual(len(events), prefix["events"])
        self.assertEqual(events[-1], tuple(prefix["last_event"]))
        self.assertTrue(periodic_capture_ready(events))
        self.assertTrue(periodic_job_boundary(events))
        previous = decode(self.raw[:bounds[prefix["frames"] - 2]])
        self.assertFalse(periodic_capture_ready(previous))
        verdict = check(events, "periodic", "on")
        self.assertEqual(verdict["completed_jobs"], 3)
        self.assertEqual(verdict["trace_loss"], {
            "observed": True, "lost": 121, "bound": TRACE_LOSS_BOUND, "reports": 7,
            "last_loss_position": 57, "resyncs": [], "resync_release_ns": None,
            "tolerated": True})
        self.assertEqual([job["release"] for job in verdict["jobs"]],
                         [17806424752, 18306424752, 18806424752])

    def test_interleaved_loss_gap_resyncs_preserving_completed_jobs(self):
        events = list(self.events)
        releases = [index for index, row in enumerate(events) if row[0] == "RT_RELEASE"]
        settle = next(index for index, row in enumerate(events)
                      if index > releases[3] and row[0] == "RT_SETTLE")
        del events[settle]
        verdict = check(events, "periodic", "on")
        self.assertEqual(verdict["completed_jobs"], 6)
        self.assertEqual([job["release"] for job in verdict["jobs"]],
                         [17806424752, 18306424752, 18806424752,
                          19806424752, 20306424752, 20806424752])
        self.assertEqual(len(verdict["trace_loss"]["resyncs"]), 1)
        resync = verdict["trace_loss"]["resyncs"][0]
        self.assertEqual(resync["release_ns"], 19806424752)
        self.assertEqual(resync["lost"], 242)
        self.assertEqual(resync["position"],
                         next(index for index, row in enumerate(events)
                              if row[0] == "RT_RELEASE" and row[2] == 19806424752))
        self.assertEqual(verdict["trace_loss"]["resync_release_ns"], 19806424752)
        self.assertEqual(verdict["trace_loss"]["lost"], 540)
        self.assertTrue(verdict["trace_loss"]["tolerated"])
        # Without any loss report the same missing settle stays the original
        # strict guest-contract error (no resync is licensed).
        strict = [row for row in events if row[0] != "RT_TRACE_LOST"]
        with self.assertRaisesRegex(ValueError,
                                    "actual CPU does not reconcile with job budget"):
            check(strict, "periodic", "on")

    def test_interleaved_loss_over_bound_saturated_or_reordered_still_fails(self):
        last = [index for index, row in enumerate(self.events)
                if row[0] == "RT_TRACE_LOST"][-1]
        for label, change in (
                ("over-bound", ("RT_TRACE_LOST", 2, TRACE_LOSS_BOUND + 1, 0)),
                ("saturated", ("RT_TRACE_LOST", 2, 540, 1)),
                ("owner", ("RT_TRACE_LOST", 3, 540, 0)),
                ("nondecreasing", ("RT_TRACE_LOST", 2, 50, 0))):
            events = list(self.events)
            events[last] = change
            with self.subTest(case=label), self.assertRaisesRegex(
                    TraceLossFailure, "bounded real-time trace overflow") as caught:
                check(events, "periodic", "on")
            self.assertEqual(classify_failure(caught.exception), TRACE_LOSS)


class BudgetOffProbeReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        capture = PROVENANCE["captures"]["a4-att4-budget-off"]
        cls.serial = fixture(capture["file"])
        cls.probes = {slot: fixture(probe["file"])
                      for slot, probe in capture["probes"].items()}

    def test_att4_budget_off_raw_serial_passes_with_stop_reserve(self):
        events = decode(self.serial)
        verdict = check(events, "budget", "off")
        self.assertEqual(verdict["status"], "PASS")
        self.assertEqual(verdict["completed_jobs"], 0)
        self.assertEqual(verdict["stop_reason"], "StopReserve")
        self.assertEqual((verdict["stopped_cpu_ns"], verdict["cancelled_tail_ns"]),
                         (26391345, 3608655))
        self.assertEqual(verdict["stopped_cpu_ns"] + verdict["cancelled_tail_ns"], BUDGET_NS)
        self.assertEqual(verdict["anchor_ns"], 25502014000)
        self.assertEqual([row[0] for row in events].count("RT_STOP"), 1)

    def test_att4_budget_off_real_probes_are_scoped_by_slot(self):
        expected = {
            "1": (2, 9223372039002259456, 50549769504, 68891462),
            "2": (0, 0, 0, 10836612),
            "3": (2, 9223372039002259456, 50535987168, 74340505),
        }
        for slot, (completed, total, wake, progress) in expected.items():
            with self.subTest(slot=slot):
                data = self.probes[slot]
                words = struct.unpack("<8Q", data)
                self.assertEqual(words[0], PROBE_MAGIC)
                self.assertEqual(words[4], TERMS["budget"])
                result = verify_probe(data, "budget", 0, slot=slot)
                self.assertEqual(
                    (result["completed"], result["sum"], result["sleep_until_ns"],
                     result["terms"], result["last_iteration"]),
                    (completed, total, wake, TERMS["budget"], progress))
        # GENERAL slots 1 and 3 legitimately completed two inner sums.
        self.assertEqual(verify_probe(self.probes["1"], "budget", 0, slot="1")["completed"], 2)
        self.assertEqual(verify_probe(self.probes["3"], "budget", 0, slot="3")["completed"], 2)
        # The RT slot accepts completed=0, and must still reject any completion:
        # a real GENERAL probe or an RT probe whose completion count is bumped.
        with self.assertRaisesRegex(ValueError, "overrun workload unexpectedly completed"):
            verify_probe(self.probes["1"], "budget", 0, slot="2")
        words = list(struct.unpack("<8Q", self.probes["2"]))
        words[1], words[2], words[3] = 1, TERMS["budget"], 1
        with self.assertRaisesRegex(ValueError, "overrun workload unexpectedly completed"):
            verify_probe(struct.pack("<8Q", *words), "budget", 0, slot="2")

    def test_att4_budget_off_capture_replays_pass_only_with_scoped_probes(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "serial.bin").write_bytes(self.serial)
            for slot, data in self.probes.items():
                (root / ("probe-" + slot + ".bin")).write_bytes(data)
            replayed = replay(root, "budget", "off")
            self.assertEqual(replayed["verdict"]["status"], "PASS")
            self.assertEqual(replayed["verdict"]["completed_jobs"], 0)
            self.assertEqual([replayed["probes"][slot]["completed"]
                              for slot in ("1", "2", "3")], [2, 0, 2])
            # Replacing the RT probe with a completed GENERAL probe is rejected:
            # the scope fix must not turn the pre-DF01 false positive into a pass.
            (root / "probe-2.bin").write_bytes(self.probes["1"])
            with self.assertRaisesRegex(ValueError, "overrun workload unexpectedly completed"):
                replay(root, "budget", "off")


class UartInterleavingReplay(unittest.TestCase):
    def test_att1_interleaved_seq91_92_93_window_stays_fail_closed(self):
        raw = fixture("a4-att1-budget-off-serial.bin")
        self.assertEqual(len(raw), 6838)
        self.assertEqual(sha256(raw).hexdigest(),
                         "16d40d93db9373f7c667fa5b8fc4259e48d8b6d5a00b4343a68bea05bfc49442")
        transport = PROVENANCE["captures"]["a4-att1-budget-off"]
        self.assertEqual(transport["artifact_error"], "corrupt UART trace")
        self.assertEqual(transport["corrupt_frame"]["sequence"], 91)
        self.assertEqual(transport["corrupt_frame"]["offset"], 6617)

        decoder = FrameDecoder()
        decoder.feed(raw)
        self.assertEqual((decoder.frames, decoder.loss, decoder.corrupt, len(decoder.buffer)),
                         (91, 1, 90, 64))
        self.assertEqual((decoder.session, decoder.last), (1, 92))
        with self.assertRaisesRegex(ValueError, "native UART evidence is incomplete or corrupt"):
            decode(raw)

        # The stream through seq 90 is clean; corruption starts at seq 91
        # (offset 6617) whose declared 62-byte payload / 90-byte frame fails CRC.
        self.assertEqual(len(frame_bounds(raw[:6617])), 90)
        prefix = FrameDecoder()
        prefix.feed(raw[:6617])
        self.assertEqual((prefix.frames, prefix.loss, prefix.corrupt, len(prefix.buffer)),
                         (90, 0, 0, 0))
        self.assertEqual(decode(raw[:6617])[-1], ("RT_SETTLE", 2, 1048989, 4544589))
        magic, version, cpu, length, session, sequence = struct.unpack_from(
            "<4sBBHQQ", raw, 6617)
        self.assertEqual((magic, version, cpu, length, session, sequence),
                         (b"CYX1", 1, 0, 62, 1, 91))
        self.assertEqual(28 + length, 90)
        self.assertNotEqual(zlib.crc32(raw[6617:6617 + 90 - 4]),
                            struct.unpack_from("<I", raw, 6617 + 90 - 4)[0])

        # A complete, CRC-valid seq 92 frame was spliced into the middle of the
        # seq 91 payload; the seq 91 tail then resumes and a truncated seq 93 begins.
        embedded = raw[6680:6680 + 67]
        self.assertEqual(struct.unpack_from("<4sBBHQQ", embedded, 0)[5], 92)
        self.assertEqual(zlib.crc32(embedded[:-4]), struct.unpack_from("<I", embedded, 67 - 4)[0])
        self.assertEqual(embedded[24:24 + 39],
                         b"V020_SIGNED_TURN_PHASE_NS a=11 b=0 c=0\n")
        self.assertEqual(raw[6747:6770], b"=1536055916 c=58236579\n")
        self.assertEqual(len(raw[6770:6774]), 4)  # seq 91's own (displaced) CRC
        self.assertEqual(raw[6774:6778], b"CYX1")
        self.assertEqual(struct.unpack_from("<4sBBHQQ", raw, 6774)[5], 93)
        self.assertEqual(len(raw) - 6774, 64)

        # Replaying only the diagnosed 221-byte corrupt window reproduces the
        # failure and never yields a clean frame stream.
        window = raw[6617:]
        self.assertEqual((len(window), sha256(window).hexdigest()),
                         (221, "0f304efa37e4de097ce41e964f21c8fa687da5dbcd09bf839ebf212d9eb6ab8e"))
        window_decoder = FrameDecoder()
        delivered = window_decoder.feed(window)
        self.assertEqual((window_decoder.frames, window_decoder.loss, window_decoder.corrupt,
                          len(window_decoder.buffer)), (1, 91, 90, 64))
        self.assertEqual(delivered, [b"V020_SIGNED_TURN_PHASE_NS a=11 b=0 c=0\n"])
        with self.assertRaisesRegex(ValueError, "native UART evidence is incomplete or corrupt"):
            decode(window)


if __name__ == "__main__":
    unittest.main()
