#!/usr/bin/env python3
"""Encode normal-path RT_SOFT contracts without changing a legacy ABI.

The generic encoder and signing-message helper use no key. ``write_fixture``
is restricted to a catalog already pinned to the public RFC 8032 test key.
It cannot sign or replace a production-key catalog. This helper creates policy
inputs only; the real guest still authenticates and admits each normal task.
"""

from hashlib import sha256
from pathlib import Path
import struct
import tempfile

SIGNATURE_LABEL = b"CYX/STARTUP-REALTIME-SOFT/v1"
MANIFEST_BYTES = 320
# Always require an explicit version to include selector zero. A v1 policy
# never acquires a new binding when re-encoded by a newer tool.
FORMATS = {
    # magic, extent, first selector, signing label
    1: (b"CYXRTS01", MANIFEST_BYTES, 1, SIGNATURE_LABEL),
    2: (b"CYXRTS02", 416, 0, b"CYX/STARTUP-REALTIME-SOFT/v2"),
}
PUBLIC_TEST_KEY = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
ENTRY_KEYS = {"selector", "package_digest", "phase_ns", "period_ns", "deadline_ns", "budget_ns", "priority"}
U64_MAX = (1 << 64) - 1


def digest_bytes(value):
    value = bytes.fromhex(value) if isinstance(value, str) else value
    if not isinstance(value, bytes) or len(value) != 32 or value == bytes(32):
        raise ValueError("expected a nonzero 32-byte digest")
    return value


def unsigned(value, maximum=U64_MAX):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError("expected an in-range unsigned integer")
    return value


def encode_manifest(entries, generation=1, *, version=1):
    """Encode sorted exact task/image bindings; phase is relative to activation."""
    if type(version) is not int or version not in FORMATS:
        raise ValueError("unsupported real-time manifest version")
    magic, extent, first, _ = FORMATS[version]
    if not isinstance(entries, (list, tuple)) or not 1 <= len(entries) <= (extent - 32) // 96:
        raise ValueError("invalid number of real-time root bindings")
    if unsigned(generation) == 0:
        raise ValueError("real-time profile generation must be nonzero")
    raw = bytearray(extent)
    struct.pack_into("<8s4HQB", raw, 0, magic, version, 32, len(entries), 96, generation, 1)
    previous = first - 1
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or set(entry) != ENTRY_KEYS:
            raise ValueError("RT entry fields do not match the manifest schema")
        selector = unsigned(entry["selector"], 3)
        priority = unsigned(entry["priority"], 255)
        if selector <= previous or not priority:
            raise ValueError(f"selectors must increase within {first}..3; priority must be nonzero")
        phase, period, deadline, budget = (unsigned(entry[key]) for key in
            ("phase_ns", "period_ns", "deadline_ns", "budget_ns"))
        if not 0 <= phase < period or not 0 < budget <= deadline <= period or phase + period > U64_MAX:
            raise ValueError("infeasible or overflowing RT contract")
        offset = 32 + index * 96
        struct.pack_into("<HB", raw, offset, selector, priority)
        raw[offset + 8:offset + 40] = digest_bytes(entry["package_digest"])
        struct.pack_into("<4Q", raw, offset + 40, phase, period, deadline, budget)
        previous = selector
    return bytes(raw)


def signature_message(config_digest, manifest):
    if isinstance(manifest, bytes):
        for version, (magic, extent, _, label) in FORMATS.items():
            if len(manifest) == extent and manifest.startswith(struct.pack("<8sH", magic, version)):
                return label + digest_bytes(config_digest) + sha256(manifest).digest()
    raise ValueError("RT signing input must match a known version and extent")


def write_fixture(catalog, entries, generation=1, *, version=1):
    """Sign only for an existing disposable catalog using the public test key."""
    if __package__:
        from .test_v020_signed_scratch_vector import sign_scratch_fixture
    else:
        from test_v020_signed_scratch_vector import sign_scratch_fixture

    catalog = Path(catalog)
    if (catalog / "offline-ed25519-pubkey.bin").read_bytes() != PUBLIC_TEST_KEY:
        raise ValueError("real-time fixture requires the public RFC 8032 test catalog")
    config = (catalog / "offline-config.bin").read_bytes()
    manifest = encode_manifest(entries, generation, version=version)
    message = signature_message(sha256(config).digest(), manifest)
    with tempfile.TemporaryDirectory(prefix="cyxia-rt-test-sign-") as temporary:
        signature = sign_scratch_fixture(Path(temporary), message)
    if len(signature) != 64:
        raise ValueError("unexpected Ed25519 signature extent")
    (catalog / "business-realtime.bin").write_bytes(manifest)
    (catalog / "business-realtime.sig").write_bytes(signature)
    return {
        "mode": "RT_SOFT",
        "generation": generation,
        "entries": len(entries),
        "config_sha256": sha256(config).hexdigest(),
        "manifest_sha256": sha256(manifest).hexdigest(),
        "signature_sha256": sha256(signature).hexdigest(),
        "test_key_only": True,
    }
