#!/usr/bin/env python3
"""Replay G1-IF-08 host observations against F09 shutdown rules.

Capture with python3 tests/host/test_g1_if08_timer_oracle.py --capture TRACE
then run python3 tools/g1_if08_timer_oracle.py TRACE. The checker reads only
trace bytes. It cannot establish elapsed time, physical stop or target execution.
"""
import argparse
import hashlib
import json
from pathlib import Path

META = {"kind": "candidate_validation_not_verdict", "formal_status": "NOT_RUN",
        "scope": "host_only", "family": "G1-IF-08", "trace_format": "IF08-host-v1"}
LIMIT = 8192

# Pin the stimuli, never the observed results. Every row is mandatory, including
# failed attempts, repeated close queries and late deliveries after retirement.
PLAN = """
new:1 arm:a cancel:a arm:b start:a retain:b start:b cancel:b post:b:x
rearm:x:c run:x return:b post:b:y rearm:x:c start:c post:c:y run:y
close:1 poll:1 retry:1 arm:d post:c:z rearm:x:d retire:1 return:c finish:x
poll:1 run:y finish:x rearm:y:d poll:1 finish:y poll:1 retire:1 release:b
poll:1 retire:1 poll:1 start:c arm:d retire:1
new:2 arm:e start:a close:2 old_ticket:1 poll:2 cancel:e poll:2 retire:2
new:3 arm:f start:f close:3 poll:3 retire:3 return:f poll:3 retire:3
new:4 arm:f start:f post:f:w return:f close:4 poll:4 retire:4 withdraw:w poll:4 retire:4
new:5 arm:f start:f post:f:w return:f run:w close:5 poll:5 retire:5 finish:w poll:5 retire:5
""".split()


class Ledger:
    """Account for each outstanding responsibility independently of Rust storage."""

    def __init__(self):
        self.generation = None
        self.closed = False
        self.retired = set()
        self.held = set()

    def step(self, request):
        action, name, *target = request.split(":")
        if action == "new":
            if self.generation is not None and self.generation not in self.retired:
                raise ValueError("old generation still live")
            if name in self.retired or self.held:
                raise ValueError("generation or obligations reused")
            self.generation = name
            self.closed = False
            return "Created"

        if action in {"close", "poll", "retry", "retire", "old_ticket"}:
            if name != self.generation:
                return "Stale"
            if action == "close":
                self.closed = True
                return "Issued"
            if not self.closed:
                raise ValueError("missing close")
            if action == "retry":
                return "true"
            if action == "poll":
                if name in self.retired:
                    return "Retired"
                return "Draining" if self.held else "Drained"
            if action == "retire":
                if name in self.retired:
                    return "Stale"
                if self.held:
                    return "Busy"
                self.retired.add(name)
                return "Ok"
            raise ValueError("old ticket names current generation")

        if self.closed and action in {"arm", "rearm", "retain", "start", "post"}:
            return "Closed"
        if action == "cancel" and ("callback", name) in self.held:
            return "Busy"
        if action == "run" and any(kind == "worker" for kind, _ in self.held):
            return "Busy"

        # Input obligations consumed, borrowed, and created by a successful call.
        consumes = {"cancel": "arm", "start": "arm", "return": "callback",
                    "run": "queue", "finish": "worker", "withdraw": "queue",
                    "release": "backend"}
        borrows = {"retain": "arm", "post": "callback", "rearm": "worker"}
        creates = {"arm": "arm", "rearm": "arm", "retain": "backend",
                   "start": "callback", "post": "queue", "run": "worker"}
        required = consumes.get(action) or borrows.get(action)
        if required and (required, name) not in self.held:
            return "Stale"
        if action in consumes:
            self.held.remove((required, name))
        if action in creates:
            receipt = (creates[action], target[0] if target else name)
            if receipt in self.held:
                raise ValueError("duplicate live obligation")
            self.held.add(receipt)
        return "Ok"


def validate(raw):
    if len(raw) > LIMIT:
        raise ValueError("oversized trace")
    lines = raw.decode("ascii").split("\n")
    if (len(lines) != len(PLAN) + 3 or lines[0] != META["trace_format"]
            or lines[-2:] != ["END", ""]):
        raise ValueError("incomplete or unsupported host trace")
    ledger = Ledger()
    for line, (request, observed) in enumerate(zip(PLAN, lines[1:-2], strict=True), start=2):
        expected = f"{request} {ledger.step(request)}"
        if observed != expected:
            raise ValueError(f"line {line} expected {expected!r}, observed {observed!r}")
    if ledger.held or ledger.retired != {"1", "2", "3", "4", "5"}:
        raise ValueError("incomplete retirement")
    return {**META, "consistent": True, "events": len(PLAN), "retired": len(ledger.retired),
            "trace_sha256": hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    args = parser.parse_args()
    try:
        with args.trace.open("rb") as data:
            result = validate(data.read(LIMIT + 1))
    except (ValueError, OSError) as error:
        print(json.dumps({**META, "consistent": False, "error": str(error)}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
