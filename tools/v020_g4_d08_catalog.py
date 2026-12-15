#!/usr/bin/env python3
"""Generate and independently verify the narrowly scoped D08 signed test catalog.

The existing scratch fixture authenticates three opaque label digests. For
this new lane use actual canonical RuleProfile v2 and SecurityProfile v3 bytes
under the already approved public RFC 8032 test root. The no-network scratch
key label is intentionally retained to grant no new network authority. These
are test inputs for the signed mount path, not a production deployment policy
or independently authorized formal G4 run manifest.
"""
import argparse
from hashlib import sha256
from pathlib import Path
import json
import struct
import subprocess
from tempfile import TemporaryDirectory

from test_v020_signed_scratch_vector import CATALOG, LABEL, UUID, sign_scratch_fixture

PUBLIC_TEST_ROOT = bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
PUBLIC_KEY_DER_PREFIX = bytes.fromhex('302a300506032b6570032100')


def rule_profile():
    # Exactly the existing rule-only, no-predicate, two-value catalog test
    # entry (startup_catalog_v0199.rs), with scratch generation 1.
    # No APPLY, real task-group selection or model is exercised by D08.
    return (struct.pack('<IHHQIIQ', 0x43595255, 2, 32, 1, 1, 80, 0)
            + struct.pack('<IHHQHHHHII', 1, 1, 1, 17, 0, 0, 2, 0, 48, 0)
            + struct.pack('<HHIHHI', 2, 0, 0, 4, 1, 0))


def security_profile(rules):
    # Baseline V0.19.9 安§0.8, pp109–113, exact little-endian wire table.
    wire = bytearray(256)
    struct.pack_into('<IHHQ', wire, 0, 0x43595350, 3, 256, 1)
    wire[16:48] = sha256(rules).digest()
    struct.pack_into('<Q', wire, 48, 15)
    for offset, values in (
        (56, (16, 8, 64, 64)), (64, (8, 32)), (72, (16, 16, 64, 32)),
        (80, (32, 16)), (84, (8, 32, 8, 8, 8, 1, 8)),
        (91, (16, 4, 4, 32, 8)), (108, (8, 8, 16)), (117, (5,)),
        (130, (32, 16)), (134, (4, 30, 5, 3, 24, 1)),
        (144, (16, 4, 8, 4, 32)), (157, (32, 16)), (163, (3,)),
        (170, (3, 8, 8, 16, 32, 4, 1, 5)), (192, (4,)),
        (195, (8, 17, 64, 32, 16, 16, 8, 4, 5, 2, 120)), (218, (1,)),
    ):
        wire[offset:offset + len(values)] = bytes(values)
    for offset, value in (
        (60, 256), (62, 64), (66, 128), (76, 2048), (78, 4096), (82, 256),
        (96, 1000), (98, 60), (100, 1500), (102, 1526), (104, 16384),
        (106, 16384), (111, 30), (113, 200), (115, 3000), (118, 3000),
        (120, 1000), (122, 16645), (124, 300), (126, 1000), (128, 1000),
        (132, 16), (140, 8), (142, 24), (149, 4096), (155, 600), (159, 256),
        (161, 1000), (164, 100), (166, 1000), (168, 1000), (178, 500),
        (180, 1000), (182, 250), (184, 100), (186, 100), (188, 5),
        (190, 50), (193, 30), (219, 45),
    ):
        struct.pack_into('<H', wire, offset, value)
    for offset, value in ((68, 8192), (151, 65536), (206, 1048576)):
        struct.pack_into('<I', wire, offset, value)
    struct.pack_into('<Q', wire, 210, 17179869184)
    return bytes(wire)


def assets():
    rules = rule_profile()
    return {'offline-ed25519-pubkey.bin': PUBLIC_TEST_ROOT,
            'rule-profile.bin': rules, 'security-profile.bin': security_profile(rules),
            'key-manifest.bin': CATALOG[2], 'key-generation.txt': b'1\n'}


def unsigned_config(public):
    # Existing scratch UUID, generations, sixteen principals and three empty
    # lists. No new service grant, mode, isolation clear, or trial permit.
    payload = b''.join(struct.pack('<QQ', i, 1) for i in range(1, 17)) + bytes(12)
    header = struct.pack('<IHHII16s4Q', 0x43594f46, 1, 256, 588, 268,
                         UUID, 1, 1, 1, 1)
    return (header + b''.join(sha256(public[name]).digest() for name in (
        'rule-profile.bin', 'security-profile.bin', 'key-manifest.bin'))
        + sha256(payload).digest() + bytes(64) + payload)


def read_catalog(directory):
    """Require exact test assets and a real Ed25519 signature; return envelope + digests."""
    public = assets()
    names = set(public) | {'offline-config.bin'}
    if {p.name for p in directory.iterdir()} != names:
        raise ValueError('unexpected or missing D08 catalog member')
    actual = {}
    for name in sorted(names):
        p = directory / name
        expected_len = 588 if name == 'offline-config.bin' else len(public[name])
        if p.is_symlink() or not p.is_file() or p.stat().st_size != expected_len:
            raise ValueError('invalid D08 catalog member: ' + name)
        actual[name] = p.read_bytes()
        if len(actual[name]) != expected_len or (name in public and actual[name] != public[name]):
            raise ValueError('unexpected D08 catalog bytes: ' + name)
    wire = actual['offline-config.bin']
    if wire[:-64] != unsigned_config(public):
        raise ValueError('signed D08 envelope does not bind the actual canonical catalog')
    with TemporaryDirectory(prefix='cyx-d08-verify-') as temp:
        root = Path(temp)
        (root / 'key.der').write_bytes(PUBLIC_KEY_DER_PREFIX + actual['offline-ed25519-pubkey.bin'])
        (root / 'msg').write_bytes(LABEL + wire[:-64])
        (root / 'sig').write_bytes(wire[-64:])
        result = subprocess.run(['openssl', 'pkeyutl', '-verify', '-rawin', '-pubin',
                                 '-inkey', str(root / 'key.der'), '-keyform', 'DER',
                                 '-in', str(root / 'msg'), '-sigfile', str(root / 'sig')],
                                capture_output=True, timeout=10)
        if result.returncode != 0:
            raise ValueError('D08 test envelope Ed25519 verification failed')
    return wire, {name: sha256(data).hexdigest() for name, data in actual.items()}


def build(directory):
    public = assets()
    unsigned = unsigned_config(public)
    with TemporaryDirectory(prefix='cyx-d08-sign-') as temp:
        signature = sign_scratch_fixture(Path(temp), LABEL + unsigned)
    directory.mkdir(parents=False, exist_ok=False)
    for name, data in {**public, 'offline-config.bin': unsigned + signature}.items():
        (directory / name).write_bytes(data)
    return read_catalog(directory)[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('build', 'verify'))
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    result = build(args.directory) if args.operation == 'build' else read_catalog(args.directory)[1]
    print(json.dumps({'scope': 'signed-canonical-test-catalog-no-network-authority',
                      'formal_status': 'NOT_RUN', 'sha256': result}, indent=2))


if __name__ == '__main__':
    main()
