"""Source bindings shared by the CPU0 desktop scheduling fixtures."""
import json
from pathlib import Path

from test_governance_billing_priority import function

POSIX = Path(__file__).resolve().parents[2] / 'crates/posix/src'


def thread_capacity(source):
    signature = 'pub(super) const MAX_THREADS:'
    if source.count(signature) != 1:
        raise ValueError('Ambiguous production thread capacity')
    start = source.index(signature)
    return source[start:source.index(';', start) + 1]


def process_identity():
    path = json.dumps(str(POSIX / 'process_identity.rs'))
    errno = function((POSIX / 'lib.rs').read_text(), 'pub enum Errno')
    return (f'extern crate self as cyxia_posix;\n#[path = {path}] pub mod process_identity;\n'
            f'#[derive(Clone, Copy, Debug, PartialEq, Eq)]\n#[repr(i32)]\n{errno}\n')
