"""Exercise the real VM publication ledger in the two-thread V8 lock sequence."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class WriterWait(unittest.TestCase):
    def test_parked_writer_is_not_an_owner_or_an_early_publication(self):
        root = Path(__file__).resolve().parents[2]
        ledger = root / "kernel/src/arch/aarch64/smp/browser_start/publication.rs"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "writer.rs"
            path.write_text(r"""
mod owner { pub mod memory_owner {
    #[derive(Clone, Copy)]
    pub struct Request {pub ticket:[u64;3],pub seq:u64,pub session:u64}
}}
#[path="SEQUENCE"] mod request_sequence;
#[test]
fn concurrent_owner_requests_are_consumed_once() {
    let mut seq=request_sequence::Sequence::default();
    assert!(!seq.fresh(0));
    seq.record(42);
    seq.record(45);
    assert!(seq.fresh(43));
    assert!(!seq.fresh(42));
    seq.record(43);
    assert!(!seq.fresh(43));
    assert!(!seq.fresh(45));
    assert!(seq.fresh(44));
    seq.record(300);
    assert!(!seq.fresh(44));
    assert!(!seq.fresh(172));
    assert!(seq.fresh(173));
    seq.inherit(350);
    assert!(!seq.fresh(349));
    assert!(!seq.fresh(350));
    assert!(seq.fresh(351));
    seq.record(u64::MAX);
    assert!(!seq.fresh(1));
}
mod vm {
    #[path="LEDGER"] mod publication;
    use super::owner::memory_owner::Request;
    use publication::Publication;
    #[test]
    fn revoked_addresses_are_never_published_again() {
        let mut ledger=Publication::empty();
        let q=Request{ticket:[0;3],seq:1,session:7};
        ledger.begin(512,q).unwrap();
        ledger.register(4100,4500).unwrap();
        ledger.register(8000,8100).unwrap();
        ledger.register(8192,8300).unwrap();
        ledger.end();
        assert!(ledger.retire(4096,8192,false).is_err());
        ledger.begin(512,Request{seq:2,..q}).unwrap();
        assert!(ledger.retire(4100,4500,true).is_err());
        assert!(ledger.retire(4096,4300,false).is_err());
        assert!(ledger.retire(4096,8112,false).is_err());
        ledger.park(512).unwrap();
        ledger.begin(517,Request{seq:3,..q}).unwrap();
        assert!(ledger.retire(4096,8192,false).is_err());
        ledger.end();
        ledger.resume(512).unwrap();
        ledger.retire(4096,8192,false).unwrap();
        assert!(ledger.revoked_range(4096,8192));
        assert!(!ledger.revoked_range(4096,12288));
        assert!(!ledger.revoked_range(8192,8192));
        assert!(!ledger.overlaps(4096,8192));
        assert!(ledger.register(4096,4100).is_err());
        ledger.end();
        assert!(!ledger.executable(4096,8192));
        assert!(ledger.executable(8192,12288));
    }
    #[test]
    fn lock_holder_can_progress() {
        let mut ledger=Publication::empty();
        let q=Request{ticket:[0;3],seq:1,session:7};
        let a=ledger.begin(512,q).unwrap();
        assert!(ledger.park(517).is_err());
        ledger.park(512).unwrap();
        assert!(ledger.resume(517).is_err());
        assert!(ledger.begin(512,q).is_err());
        let b=ledger.begin(517,Request{seq:2,..q}).unwrap();
        assert!(ledger.resume(512).is_err());
        assert!(!ledger.allows(517,Request{ticket:a,..q}));
        assert!(ledger.allows(517,Request{ticket:b,..q}));
        ledger.register(4096,8192).unwrap();
        ledger.end();
        assert!(ledger.has_waiters());
        assert!(!ledger.executable(4096,8192));
        ledger.resume(512).unwrap();
        assert!(ledger.allows(512,Request{ticket:a,..q}));
        assert!(!ledger.executable(4096,8192));
        ledger.end();
        assert!(ledger.executable(4096,8192));
        assert!(!ledger.executable(8192,12288));
        assert!(ledger.resume(512).is_err());
    }
}
""".replace("LEDGER", str(ledger)).replace("SEQUENCE", str(ledger.with_name("request_sequence.rs"))))
            exe = Path(tmp) / "writer"
            subprocess.run([os.environ.get("RUSTC", "rustc"), "--test", "--edition=2024",
                            "--cfg", 'feature="v0303-browser-wayland-selftest"',
                            "--cfg", 'feature="v0303-browser-wayland-chrome-selftest"',
                            str(path), "-o", str(exe)], check=True)
            subprocess.run([str(exe)], check=True)
