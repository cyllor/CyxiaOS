"""Fingerprint the actual benchmarked native source checkout, independent of feature choice."""
import hashlib
import json
from pathlib import Path
import sys

from build_sources import code_source_map


def fingerprint(root):
    sources = code_source_map(root)
    return hashlib.sha256(json.dumps(sources, sort_keys=True, separators=(',', ':')).encode()).digest()


if __name__ == '__main__':
    Path(sys.argv[1]).write_bytes(fingerprint(Path(__file__).resolve().parents[1]))
