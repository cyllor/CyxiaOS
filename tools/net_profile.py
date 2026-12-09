#!/usr/bin/env python3
"""Provision a candidate (G1-pending) NetworkProfile for the opt-in v0303
application network slice.

Writes the 64-byte little-endian wire record parsed by
crates/kernel-core/src/security/network/profile.rs. The kernel build stages
it from CYXIA_NET_PROFILE_FILE; the guest has no write path. Validation here
mirrors the kernel's parser so a bad profile is rejected before the build.
"""
from __future__ import annotations

import argparse
import ipaddress
import struct
import sys
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path

WIRE_MAGIC = b'CYXNP01C'
WIRE_LEN = 64
MODE_STATIC, MODE_DHCP = 0, 1
REFERENCE_ACTIVE, REFERENCE_PENDING, REFERENCE_SOURCES = 16, 4, 32
REFERENCE_CONN_BUFFER = 16 * 1024


class ProfileError(ValueError):
    pass


def _ipv4(text: str) -> bytes:
    try:
        return ipaddress.IPv4Address(text).packed
    except ValueError as error:
        raise ProfileError(f'invalid IPv4 address {text!r}') from error


def _unicast(ip: bytes) -> bool:
    return 1 <= ip[0] <= 223 and ip[0] != 127


@dataclass(frozen=True)
class Profile:
    config_epoch: int = 1
    address_mode: int = MODE_STATIC
    ipv4: bytes = bytes(4)
    prefix_len: int = 0
    gateway: bytes = bytes(4)
    active_limit: int = REFERENCE_ACTIVE
    pending_limit: int = REFERENCE_PENDING
    source_limit: int = REFERENCE_SOURCES
    conn_buffer_bytes: int = REFERENCE_CONN_BUFFER
    egress_ip: bytes = bytes(4)
    egress_port: int = 0

    def validate(self) -> 'Profile':
        if not 1 <= self.config_epoch < 2**64:
            raise ProfileError('config epoch must be in 1..2^64-1')
        if self.address_mode == MODE_STATIC:
            self._validate_static()
        elif self.address_mode == MODE_DHCP:
            if self.ipv4 != bytes(4) or self.prefix_len != 0 or self.gateway != bytes(4):
                raise ProfileError('DHCP mode forbids static address fields')
        else:
            raise ProfileError('unknown address mode')
        if not (1 <= self.active_limit <= REFERENCE_ACTIVE
                and 0 <= self.pending_limit <= REFERENCE_PENDING
                and 1 <= self.source_limit <= REFERENCE_SOURCES
                and 1 <= self.conn_buffer_bytes <= REFERENCE_CONN_BUFFER):
            raise ProfileError('capacity exceeds the REF-A53-QEMU-4 reference bounds')
        deny_all = self.egress_ip == bytes(4) and self.egress_port == 0
        if not deny_all and (not _unicast(self.egress_ip) or not 1 <= self.egress_port <= 65535):
            raise ProfileError('egress must be a unicast IPv4 and nonzero port, or 0.0.0.0:0')
        return self

    def _validate_static(self) -> None:
        if not 1 <= self.prefix_len <= 30 or not _unicast(self.ipv4):
            raise ProfileError('static address needs a unicast IPv4 and prefix 1..30')
        mask = (0xFFFFFFFF << (32 - self.prefix_len)) & 0xFFFFFFFF
        host_mask = ~mask & 0xFFFFFFFF

        def valid_host(ip: bytes) -> bool:
            host = int.from_bytes(ip, 'big') & host_mask
            return host not in (0, host_mask)

        if not valid_host(self.ipv4):
            raise ProfileError('static address is a network or broadcast address')
        if self.gateway != bytes(4):
            same_net = int.from_bytes(self.gateway, 'big') & mask == int.from_bytes(self.ipv4, 'big') & mask
            if not (_unicast(self.gateway) and valid_host(self.gateway)
                    and self.gateway != self.ipv4 and same_net):
                raise ProfileError('gateway must be another host on the static subnet')

    def to_wire(self) -> bytes:
        self.validate()
        record = bytearray(WIRE_LEN)
        record[0:8] = WIRE_MAGIC
        struct.pack_into('<Q', record, 8, self.config_epoch)
        record[16:20] = self.ipv4
        record[20] = self.prefix_len
        record[24:28] = self.gateway
        struct.pack_into('<HHHxxI', record, 28, self.active_limit, self.pending_limit,
                         self.source_limit, self.conn_buffer_bytes)
        record[40:44] = self.egress_ip
        struct.pack_into('<HB', record, 44, self.egress_port, self.address_mode)
        return bytes(record)

    @classmethod
    def from_wire(cls, data: bytes) -> 'Profile':
        if (len(data) != WIRE_LEN or data[0:8] != WIRE_MAGIC or any(data[21:24])
                or any(data[34:36]) or any(data[47:64])):
            raise ProfileError('malformed NetworkProfile record')
        active, pending, sources, buffer = struct.unpack_from('<HHHxxI', data, 28)
        port, mode = struct.unpack_from('<HB', data, 44)
        return cls(struct.unpack_from('<Q', data, 8)[0], mode, bytes(data[16:20]), data[20],
                   bytes(data[24:28]), active, pending, sources, buffer, bytes(data[40:44]),
                   port).validate()


def self_test() -> None:
    reference = Profile(ipv4=_ipv4('10.0.2.15'), prefix_len=24, gateway=_ipv4('10.0.2.2'),
                        egress_ip=_ipv4('10.0.2.2'), egress_port=7)
    dhcp = replace(reference, address_mode=MODE_DHCP, ipv4=bytes(4), prefix_len=0, gateway=bytes(4))
    for profile in (reference, dhcp):
        wire = profile.to_wire()
        assert len(wire) == WIRE_LEN and Profile.from_wire(wire) == profile
    assert reference.to_wire()[46] == MODE_STATIC and dhcp.to_wire()[46] == MODE_DHCP
    for broken in (replace(reference, active_limit=17), replace(dhcp, prefix_len=24),
                   replace(reference, address_mode=2), replace(reference, egress_port=0)):
        try:
            broken.to_wire()
        except ProfileError:
            continue
        raise AssertionError(f'accepted invalid profile {broken}')
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'p.bin'
        path.write_bytes(reference.to_wire())
        assert Profile.from_wire(path.read_bytes()) == reference


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--dhcp', action='store_true', help='address assigned by a DHCPv4 server')
    parser.add_argument('--ip')
    parser.add_argument('--prefix', type=int)
    parser.add_argument('--gateway')
    parser.add_argument('--egress-ip')
    parser.add_argument('--egress-port', type=int)
    parser.add_argument('--epoch', type=int, default=1)
    parser.add_argument('--active', type=int, default=REFERENCE_ACTIVE)
    parser.add_argument('--pending', type=int, default=REFERENCE_PENDING)
    parser.add_argument('--sources', type=int, default=REFERENCE_SOURCES,
                        help=f'F07 D12 source-table limit (1..{REFERENCE_SOURCES}); '
                             'this application-only image uses zero D12 entries')
    parser.add_argument('--buffer', type=int, default=REFERENCE_CONN_BUFFER)
    parser.add_argument('--out', type=Path)
    args = parser.parse_args(argv)
    if args.self_test:
        return args
    if args.out is None or args.egress_ip is None or args.egress_port is None:
        parser.error('--out, --egress-ip and --egress-port are required')
    static = (args.ip, args.prefix, args.gateway)
    if args.dhcp and any(value is not None for value in static):
        parser.error('--dhcp is mutually exclusive with --ip/--prefix/--gateway')
    if not args.dhcp and any(value is None for value in static):
        parser.error('static mode needs --ip, --prefix and --gateway')
    return args


def build(args: argparse.Namespace) -> Profile:
    common = dict(config_epoch=args.epoch, active_limit=args.active, pending_limit=args.pending,
                  source_limit=args.sources, conn_buffer_bytes=args.buffer,
                  egress_ip=_ipv4(args.egress_ip), egress_port=args.egress_port)
    if args.dhcp:
        return Profile(address_mode=MODE_DHCP, **common).validate()
    return Profile(ipv4=_ipv4(args.ip), prefix_len=args.prefix, gateway=_ipv4(args.gateway),
                   **common).validate()


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.self_test:
        self_test()
        print('net_profile self-test: OK')
        return 0
    try:
        wire = build(args).to_wire()
    except ProfileError as error:
        print(f'net_profile: {error}', file=sys.stderr)
        return 2
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(wire)
    print(f'net_profile: wrote {len(wire)}-byte candidate profile to {args.out}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
