#!/usr/bin/env python3
"""Prepare v1 group grants and the exact message for detached Ed25519 signing."""

import argparse
from hashlib import sha256
from pathlib import Path
import struct

from package_v020_role_services import ROSTER_BYTES, validate_roster


LABEL = b"CYX/STARTUP-GROUP-GRANTS/v1"
HEADER = struct.Struct("<8sHH4xQ")
ROW = struct.Struct("<4H4QBB6x")
MAX_ACTIONS = 16
U64_MAX = (1 << 64) - 1
SCOPE_FIELDS = "DOMAIN:TARGET:OWNER:FAMILY:SHARD_MASK"


def parse_scope(value):
    try:
        domain, target, owner, family, shard_mask = (int(field, 0) for field in value.split(":"))
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"expected {SCOPE_FIELDS}") from error
    return domain, target, owner, family, shard_mask


def prepare(roster, grants, max_actions, last_boot_epoch):
    """Encode the canonical scope for action 1 and a single native reference per row."""
    validate_roster(roster)
    if not 1 <= max_actions <= len(grants) <= MAX_ACTIONS:
        raise ValueError("expected at most 16 rows and an action cap between one and the row count")
    if not 1 <= last_boot_epoch < U64_MAX:
        raise ValueError("expected a nonzero, nonsentinel inclusive boot epoch")

    wire = bytearray(HEADER.pack(b"CYXGRP01", len(grants), max_actions, last_boot_epoch))
    previous = None
    for domain, target, owner, family, shard_mask in sorted(grants):
        key = domain, target
        if not (1 <= domain <= 15 and all(1 <= value <= U64_MAX for value in (target, owner, family))
                and 1 <= shard_mask <= 0xf):
            raise ValueError("invalid domain, target, owner, family or shard mask")
        if key == previous:
            raise ValueError("duplicate group (domain, target) scope")
        previous = key
        wire.extend(ROW.pack(domain, 1, 2, 8, target, owner, 1, family, shard_mask, 1))
    wire = bytes(wire)
    return wire, LABEL + sha256(roster).digest() + wire


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lifecycle-message", type=Path, required=True)
    parser.add_argument("--last-boot-epoch", type=int, required=True)
    parser.add_argument("--max-actions", type=int, required=True)
    parser.add_argument("--grant", type=parse_scope, metavar=SCOPE_FIELDS, action="append", required=True,
                        help="target owner and family; shard mask bit 0 is the CPU0 root")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        with args.lifecycle_message.open("rb") as source:
            roster = source.read(ROSTER_BYTES + 1)
        wire, message = prepare(roster, args.grant, args.max_actions, args.last_boot_epoch)
        args.output.mkdir()
        (args.output / "group-grants.bin").write_bytes(wire)
        (args.output / "group-grants-to-sign.bin").write_bytes(message)
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
