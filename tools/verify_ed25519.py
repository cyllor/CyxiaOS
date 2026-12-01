"""Shared offline Ed25519 signature verification; no cluster semantics."""
from pathlib import Path
import subprocess
import tempfile


def require(value, message):
    if not value:
        raise ValueError(message)


def signature(public, message, signed):
    require(len(public)==32 and len(signed)==64,'invalid Ed25519 signature shape')
    with tempfile.TemporaryDirectory(prefix='cyx-proof-') as temp:
        root=Path(temp)
        (root/'public.der').write_bytes(bytes.fromhex('302a300506032b6570032100')+public)
        (root/'message').write_bytes(message)
        (root/'signature').write_bytes(signed)
        result=subprocess.run(['openssl','pkeyutl','-verify','-pubin','-keyform','DER','-inkey',str(root/'public.der'),'-rawin','-in',str(root/'message'),'-sigfile',str(root/'signature')],capture_output=True,timeout=5)
        require(result.returncode==0,'Ed25519 proof signature verification failed')
