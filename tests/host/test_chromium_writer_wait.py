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
fn report(_: &str, _:u64, _:u64, _:u64) {}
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
    fn sorted_intervals_keep_gaps_and_reject_atomic_overflow() {
        let mut ledger=Publication::empty();
        let q=Request{ticket:[0;3],seq:1,session:7};
        let capacity=if cfg!(feature="fusion-chromium-internet"){8192}else{512};
        ledger.begin(517,q).unwrap();
        // Out-of-order insertions, then deletion of a middle run.
        for parity in [1,0] {
            for i in (parity..capacity).step_by(2) {
                ledger.register(4096+i*32,4112+i*32).unwrap();
            }
        }
        assert_eq!(ledger.register(64,80),Err(-28));
        assert!(!ledger.overlaps(64,80));
        assert_eq!(ledger.retire(4128,4207,false),Err(-13));
        assert!(ledger.overlaps(4128,4144));
        ledger.retire(4128,4208,false).unwrap();
        assert!(ledger.overlaps(4096,4112));
        assert!(!ledger.overlaps(4112,4224));
        assert!(ledger.overlaps(4224,4240));
        ledger.register(64,80).unwrap();
        ledger.end();
        assert!(ledger.executable(64,80));
        ledger.register(80,88).unwrap();
        assert!(!ledger.executable(80,88));
        assert!(ledger.executable(79,88));
        ledger.begin(517,Request{seq:2,..q}).unwrap();
        ledger.end();
        assert!(ledger.executable(80,88));
    }
    #[cfg(feature="fusion-chromium-internet")]
    #[test]
    fn fusion_registration_pressure() {
        let mut ledger=Publication::empty();
        let q=Request{ticket:[0;3],seq:1,session:7};
        ledger.begin(517,q).unwrap();
        let base=379166166704u64;
        for i in 0..512 {
            ledger.register(base+4096+i*32,base+4096+i*32+16).unwrap();
        }
        // The failing 513th allocation in the Fusion Baidu trace.
        assert_eq!(ledger.register(base,base+2016),Ok(()));
        assert!(!ledger.executable(base,base+1));
        assert_eq!(ledger.register(base+2015,base+2048),Err(-13));
        ledger.end();
        assert!(ledger.executable(base,base+1));
        assert!(!ledger.executable(base+2016,base+4096));
        assert!(ledger.executable(base+4096,base+4112));
    }
    #[cfg(feature="fusion-chromium-internet")]
    #[test]
    fn only_instruction_fetches_in_previously_published_code_wait() {
        let mut ledger=Publication::empty();
        let q=Request{ticket:[0;3],seq:1,session:7};
        ledger.begin(512,q).unwrap();
        ledger.register(4096,4352).unwrap();
        ledger.end();
        assert!(!ledger.frozen_fetch(512,4096));
        ledger.begin(517,Request{seq:2,..q}).unwrap();
        ledger.register(8192,8448).unwrap();
        assert!(!ledger.frozen_fetch(512,4096));
        ledger.park(517).unwrap();
        assert!(ledger.frozen_fetch(512,4096));
        assert!(ledger.frozen_fetch(512,4348));
        for addr in [4095,4097,4352,8192,u64::MAX] {
            assert!(!ledger.frozen_fetch(512,addr));
        }
        assert!(!ledger.frozen_fetch(517,4096));
        assert!(!ledger.executable(4096,4352));
        ledger.resume(517).unwrap();
        assert!(!ledger.frozen_fetch(512,4096));
        ledger.end();
        assert!(ledger.executable(4096,4352));
        assert!(ledger.executable(8192,8448));
        ledger.begin(517,Request{seq:3,..q}).unwrap();
        ledger.retire(4096,8192,false).unwrap();
        ledger.park(517).unwrap();
        assert!(!ledger.frozen_fetch(512,4096));
    }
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
            for fusion in (False, True):
                with self.subTest(fusion=fusion):
                    extra = ["--cfg", 'feature="fusion-chromium-internet"'] if fusion else []
                    subprocess.run([os.environ.get("RUSTC", "rustc"), "--test", "--edition=2024",
                                    "--cfg", 'feature="v0303-browser-wayland-selftest"',
                                    "--cfg", 'feature="v0303-browser-wayland-chrome-selftest"',
                                    *extra, str(path), "-o", str(exe)], check=True)
                    subprocess.run([str(exe)], check=True)

    def test_fusion_data_fragment_compaction(self):
        root = Path(__file__).resolve().parents[2]
        src = (root / "kernel/src/arch/aarch64/smp/browser_start/vm.rs").read_text()
        area = src[src.index("#[derive(Clone, Copy)]\npub(super) struct Area"):src.index("pub(super) fn up(")]
        methods = "".join(src[src.index("    fn " + name + "("):src.index("\n    }", src.index("    fn " + name + "(")) + 6]
                          for name in ("slot", "split", "compact_data"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "compact.rs"
            path.write_text(r"""
mod vm {
    mod publication {
        #[derive(Clone, Copy, PartialEq)]
        pub enum Kind { Ordinary, Private, Managed, Sealed, Guard, FutureCode }
    }
    fn report(_: &str, _: u64, _: u64, _: u64) {}
    const ANON: usize = usize::MAX;
    const AREAS: usize = 4096;
    AREA_SOURCE
    struct Vm { index: usize, view: [Area; AREAS], count: usize }
    impl Vm { METHODS }
    #[test]
    fn restore_permissions_then_compact() {
        let mut a = Area::anon(0, AREAS as u64 * 4096, 3);
        a.native = publication::Kind::Private;
        let mut vm = Vm { index: 4, view: [a; AREAS], count: 1 };
        for i in 1..4094 { vm.split(i * 4096); }
        vm.view[9].prot = 1;
        vm.view[54].native = publication::Kind::Sealed;
        vm.view[67].file_map = true;
        vm.view[81].origin = 81 * 4096;
        vm.compact_data();
        assert_eq!(vm.count, 9);
        assert_eq!(vm.view[0].hi, 9 * 4096);
        assert_eq!(vm.view[1].prot, 1);
        assert!(vm.view[3].native == publication::Kind::Sealed);
        assert!(vm.view[5].file_map);
        assert_eq!(vm.view[7].origin, 81 * 4096);
        assert_eq!(vm.view[8].hi, a.hi);
        for pair in vm.view[..vm.count].windows(2) {
            assert_eq!(pair[0].hi, pair[1].lo);
        }
    }
    #[test]
    fn excluded_boundaries_stay_separate() {
        use publication::Kind::*;
        let a = Area::anon(0, 4096, 0);
        let b = Area {lo:4096, hi:8192, ..a};
        assert!(a.can_rejoin(b));
        for k in [Managed, Guard, Sealed, FutureCode] {
            assert!(!Area {native:k, ..a}.can_rejoin(Area {native:k, ..b}));
        }
        for other in [Area {lo:8192, hi:12288, ..b}, Area {file:2,..b},
                      Area {readonly:true,..b}, Area {exec:true,..b}, Area {end:1,..b},
                      Area {offset:1,..b}, Area {native:Private,..b}] {
            assert!(!a.can_rejoin(other));
        }
    }
}
""".replace("AREA_SOURCE", area).replace("METHODS", methods))
            exe = Path(tmp) / "compact"
            subprocess.run([os.environ.get("RUSTC", "rustc"), "--test", "--edition=2024",
                            "--cfg", 'feature="v0303-browser-wayland-selftest"',
                            "--cfg", 'feature="fusion-chromium-internet"',
                            str(path), "-o", str(exe)], check=True)
            subprocess.run([str(exe)], check=True)
