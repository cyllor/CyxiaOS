#!/usr/bin/env python3
"""Independent reader for the fixed IF-03 host exercise, F11 §§6.4–6.7.

Consumes the stdout of python -m tests.host.test_g1_if03_admission. The
roster, post-catalog fixture grants, boot 1 and request vectors are fixed
inputs to this exercise. The reader never derives them from Rust code.
Exit 0 means the host observations are consistent. Exit 2 rejects the trace.
Neither exit code changes the formal gate.
"""

import argparse
import hashlib
import json
from pathlib import Path
import struct


ROSTER = (6, 7, 2, 8, 9, 3, 10, 11)
GRANTS = (3, 5, 17, 96, 256, 512, 4096, 8192)
LOCAL = {2, 8, 11}
LIMITS = (
    "verified_catalog_and_native_per_request_budget",
    "physical_D01_effect_and_durable_audit_completion",
    "atomic_runtime_OFF_and_quiescence",
    "effective_state_and_outstanding_obligations_sync",
)


class TraceError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise TraceError(reason)


def wire(value, length):
    require(len(value) == 2 * length, "wrong wire extent")
    raw = bytes.fromhex(value)
    require(raw.hex() == value, "noncanonical bytes")
    return raw


def inspect(trace):
    """Check the complete fixed coverage matrix and the ordered custody chain."""
    lines = iter(trace.splitlines())

    def take(name, count):
        parts = next(lines, "").split()
        require(len(parts) == count + 1 and parts[0] == name, f"expected {name}")
        return parts[1:]

    def expect(name, *values):
        require(take(name, len(values)) == list(map(str, values)), f"{name} mismatch")

    expect("boot", 1, "false", 0)
    expect("partial", 32, 0, 0, 0x1C007)
    caps = {}
    for slot, role in enumerate(ROSTER):
        local = role in LOCAL
        endpoint = 0x1C000 + slot if local else 0
        caps[role] = endpoint
        op = {6: "ReadSnapshot", 7: "ReadSnapshot", 8: "SubmitPlan"}.get(role, "ServiceCall")
        arg = 4096 if role == 8 else endpoint
        for case, actor, generation in (("new", role, 1), ("generation", role, 2),
                                        ("source", 99, 1)):
            entry = take("gate", 11)
            require(entry[:8] == list(map(str, (case, role, actor, generation,
                                                GRANTS[slot], endpoint, op, arg))),
                    f"unbound request {case} role {role}")
            live = actor == role and generation == 1
            require(entry[8:] == [str(x).lower() for x in (live, local, local and live)],
                    f"wrong lifecycle, turn or admission {case} role {role}")
        if local:
            expect("query_gate", role, endpoint, "true")
        else:
            expect("old_endpoint", role, 0x1C000 + slot, "false")

    # Independently join transport authority to the endpoint issued above.
    expect("register", caps[2], "Ok(Frozen)")
    expect("publish", 2, caps[2], "Err(Denied)", 0)
    expect("publish", 8, caps[8], "Ok(AdapterAccepted)", 1)
    expect("publish", 8, caps[8], "Ok(ReplayNoEffect)", 1)
    cap, request = take("read", 2)
    require(cap == str(caps[11]), "audit reader changed")
    # Legacy ControlRPC v1 op1, first holder sequence, generation 1.
    req = wire(request, 64)
    require(struct.unpack("<IHHHHI6Q", req) ==
            (0x43594351, 1, 48, 1, 0, 16, 1, 0, 1, 200, 1, 0), "bad audit key")
    expect("detach", 6, 1, 0x1C000, "false")
    ack, result = take("pending_ack", 2)
    require(struct.unpack("<IHHHHI4Q", wire(ack, 48)) ==
            (0x43594351, 1, 48, 12, 0, 0, 1, 1, 1, 200), "wrong ACK key")
    require(result == "Some(Busy)", "pending work acknowledged")
    terminal, = take("terminal", 1)
    reply = wire(terminal, 192)
    require(struct.unpack_from("<IHHHHi3QII", reply) ==
            (0x43594352, 1, 48, 1, 1, 0, 1, 1, 1, 144, 0)
            and not any(reply[48:]), "wrong terminal response or fixture payload")
    expect("query", request, terminal)
    ack_request, ack_reply = take("ack", 2)
    require(ack_request == ack and struct.unpack("<IHHHHi3QII", wire(ack_reply, 48)) ==
            (0x43594352, 1, 48, 12, 1, 0, 1, 1, 1, 0, 0), "terminal ACK mismatch")
    expect("retired", "Some(Stale)")
    expect("rebind", 6, 2, 0x1C008, "false", "false", "true")
    # Attachment::restore authenticates a successor but provides no effective
    # state or outstanding-key synchronization receipt. Never infer one from
    # a new selector, a mode flag, or an untrusted extra event.
    require(next(lines, None) is None, "unproven activity after rebind")
    return {"request_checks": 24, "local_roles": sorted(LOCAL),
            "receipt_sha256": hashlib.sha256(reply).hexdigest()}


def validate(trace):
    result = {"artifact_kind": "candidate_validation_not_verdict", "interface": "G1-IF-03",
              "formal_status": "NOT_RUN", "formal_gate_effect": "none",
              "native_evidence": False, "synchronization": "INSUFFICIENT_EVIDENCE",
              "unverified": list(LIMITS)}
    try:
        result.update(inspect(trace))
    except (ValueError, struct.error) as exc:
        result.update(consistent=False, error=str(exc))
    else:
        result.update(consistent=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    try:
        report = validate(parser.parse_args().trace.read_text(encoding="ascii"))
    except (OSError, UnicodeError) as exc:
        report = validate("")
        report["error"] = str(exc)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["consistent"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
