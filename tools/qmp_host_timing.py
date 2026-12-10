"""Optional, bounded host observations around existing QMP command calls.

These intervals include Python/transport/reply-wait costs. They are neither
guest CPU time nor evidence that QEMU paused its guest. No additional QMP
commands are sent; the original transcript and deadlines belong to Qmp.
Records are buffered without disk I/O and saved after the cleanup attempt.
The opt-in clock reads/bookkeeping can perturb host scheduling and are not a
zero-overhead measurement or an attribution of any guest budget failure.
"""

from hashlib import sha256
import json
import time


FILE_NAME = "qmp-host-timing.jsonl"
MAX_RECORDS = 4096
MAX_BYTES = 1 << 20
METADATA_RESERVE = 2048
U64_MAX = (1 << 64) - 1


class HostQmpTiming:
    def __init__(self, *, clock=None, max_records=MAX_RECORDS, max_bytes=MAX_BYTES):
        if type(max_records) is not int or not 1 <= max_records <= MAX_RECORDS:
            raise ValueError("invalid host QMP observation record bound")
        if type(max_bytes) is not int or not 4096 <= max_bytes <= MAX_BYTES:
            raise ValueError("invalid host QMP observation byte bound")
        self.clock = time.monotonic_ns if clock is None else clock
        self.max_records = max_records
        self.max_bytes = max_bytes
        self.records = []
        self.record_bytes = 0
        self.calls = self.dropped = 0
        self.limit_reached = False
        self.observer_error = None
        self.last_ns = None

    def wrap(self, qmp):
        return _ObservedQmp(qmp, self)

    def _timestamp(self):
        try:
            stamp = self.clock()
        except Exception:
            self.observer_error = "clock-unavailable"
            return None
        if type(stamp) is not int or not 0 <= stamp <= U64_MAX:
            self.observer_error = "clock-invalid"
            return None
        if self.last_ns is not None and stamp < self.last_ns:
            self.observer_error = "clock-regressed"
            return None
        self.last_ns = stamp
        return stamp

    def begin(self):
        # Once full or unavailable, retain the prefix and stop sampling. The
        # saturating counters stay bounded even if a caller exceeds its limit.
        self.calls = min(self.calls + 1, U64_MAX)
        if self.observer_error or self.limit_reached:
            self.dropped = min(self.dropped + 1, U64_MAX)
            return None
        if len(self.records) >= self.max_records:
            self.limit_reached = True
            self.dropped = min(self.dropped + 1, U64_MAX)
            return None
        start = self._timestamp()
        if start is None:
            self.dropped = min(self.dropped + 1, U64_MAX)
            return None
        return self.calls, start

    def finish(self, token, command, outcome, exception_type):
        if token is None:
            return
        end = self._timestamp()
        if end is None:
            self.dropped = min(self.dropped + 1, U64_MAX)
            return
        try:
            call, start = token
            # Store names only; arguments, replies and exception messages can
            # contain paths or guest data and are deliberately not copied.
            name = command[:64] if isinstance(command, str) else "<non-string>"
            name = "".join(char if 32 <= ord(char) < 127 else "?" for char in name)
            row = {"kind": "command", "call": call, "command": name,
                   "start_ns": start, "end_ns": end, "elapsed_ns": end - start,
                   "outcome": outcome}
            if exception_type is not None:
                row["exception_type"] = exception_type[:64]
            encoded = (json.dumps(row, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
            if self.record_bytes + len(encoded) > self.max_bytes - METADATA_RESERVE:
                self.limit_reached = True
                self.dropped = min(self.dropped + 1, U64_MAX)
                return
            self.records.append(encoded)
            self.record_bytes += len(encoded)
        except Exception:
            # Observation failure cannot replace a QMP return or exception.
            self.observer_error = "record-unavailable"
            self.dropped = min(self.dropped + 1, U64_MAX)

    def save(self, output):
        """Flush after guest cleanup; saving failure is diagnostic only."""
        header = {"kind": "DIAGNOSTIC_HOST_QMP_COMMAND_TIMING", "schema_version": 1,
                  "authoritative": False, "clock": "time.monotonic_ns", "units": "ns",
                  "scope": "host command-call intervals; not guest CPU time or pause proof",
                  "record_limit": self.max_records, "byte_limit": self.max_bytes,
                  "arguments_and_responses_recorded": False}
        summary = {"kind": "summary", "calls": self.calls, "recorded": len(self.records),
                   "dropped": self.dropped, "limit_reached": self.limit_reached,
                   "observer_error": self.observer_error}
        receipt = {"authoritative": False, "file": FILE_NAME, **summary}
        try:
            def line(row):
                return (json.dumps(row, separators=(",", ":")) + "\n").encode("ascii")
            raw = line(header) + b"".join(self.records) + line(summary)
            if len(raw) > self.max_bytes:
                receipt["capture_error"] = "byte-bound"
                return receipt
            with (output / FILE_NAME).open("xb") as stream:
                stream.write(raw)
            receipt.update(bytes=len(raw), sha256=sha256(raw).hexdigest())
        except Exception:
            receipt["capture_error"] = "write-unavailable"
        return receipt


class _ObservedQmp:
    def __init__(self, qmp, observer):
        self._qmp = qmp
        self._observer = observer

    def __getattr__(self, name):
        return getattr(self._qmp, name)

    @property
    def deadline(self):
        return self._qmp.deadline

    @deadline.setter
    def deadline(self, value):
        self._qmp.deadline = value

    def execute(self, command, args=None):
        token = None
        try:
            token = self._observer.begin()
        except Exception:
            self._observer.observer_error = "record-unavailable"
        outcome, exception_type = "returned", None
        try:
            return self._qmp.execute(command, args)
        except BaseException as error:
            outcome, exception_type = "raised", type(error).__name__
            raise
        finally:
            try:
                self._observer.finish(token, command, outcome, exception_type)
            except Exception:
                self._observer.observer_error = "record-unavailable"
