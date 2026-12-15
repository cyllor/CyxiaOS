#!/usr/bin/env python3
"""Decode diagnostic terminal reasons; this is never an acceptance oracle."""
import argparse
import json

PHASES = {
    1: "registered_cpu",
    2: "table_window_closed",
    3: "legacy_root_slot",
    4: "legacy_root_provenance",
    5: "static_table_validation",
    6: "stopped_mailbox_before_entry",
    7: "active_mailbox_after_return",
    8: "context_capture_after_return",
    9: "root_asid_capture_after_return",
    10: "owner_stopped",
    11: "stop_capture_acknowledgement",
    17: "owner_enter_authorize",
    18: "owner_enter_runtime_jit_projection",
    19: "owner_enter_context_identity",
    20: "owner_enter_binding_identity",
    21: "owner_enter_vm_projection",
    22: "owner_enter_vm_execution",
}
ERRORS = {
    0: None, 1: "Invalid", 2: "Unauthorized", 3: "Stale", 4: "Conflict",
    5: "Capacity", 6: "Busy", 7: "Unknown", 8: "Exhausted",
}


def decode(reason):
    if reason >> 16 != 0x5345:
        raise ValueError("reason is not a native entry phase diagnostic")
    phase, error = reason >> 8 & 0xff, reason & 0xff
    if phase not in PHASES or error not in ERRORS:
        raise ValueError("unknown entry diagnostic phase or error")
    return {"reason": hex(reason), "phase": PHASES[phase],
            "phase_id": phase, "service_error": ERRORS[error],
            "authoritative": False, "production_acceptance": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reason", type=lambda value: int(value, 0))
    args = parser.parse_args()
    try:
        print(json.dumps(decode(args.reason), indent=2))
    except ValueError as error:
        parser.error(str(error))
