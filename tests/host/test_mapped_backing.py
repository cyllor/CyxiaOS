"""Execute the protected native backing registry with identity/type seams.

This proves bounded object/ref semantics, not native PTE/TLB or file I/O.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class MappedBackingTests(unittest.TestCase):
    def test_protected_backing_registry(self):
        source = r'''
#![allow(dead_code)]
mod control_plane {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Identity { pub id: u64, pub generation: u64 }
    impl Identity { pub fn valid(self) -> bool { self.id != 0 && self.generation != 0 } }
}
mod security {
    #[path = "DECODER"] pub mod linux_vm;
    pub mod memory {
        #[path = "BACKING"] pub mod mapped_backing;
    }
}
use control_plane::Identity;
use security::linux_vm::{Error, Protection};
use security::memory::mapped_backing::{Kind, ObjectBinding, Registry};
const OWNER: Identity = Identity { id: 99, generation: 12 };
const HOLDER: Identity = Identity { id: 47, generation: 8 };
const OBJECT: Identity = Identity { id: 100, generation: 3 };
fn snapshot() -> ObjectBinding {
    ObjectBinding::file_snapshot(OBJECT, OWNER, HOLDER, 17, 4099, true).unwrap()
}
fn shared() -> ObjectBinding {
    ObjectBinding::shared_memory(OBJECT, OWNER, HOLDER, 17, 8192, true).unwrap()
}
#[test]
fn snapshot_offset_eof_tail_and_private_write_are_explicit() {
    let mut r = Registry::<2, 4>::new();
    r.import(7, snapshot()).unwrap();
    let lease = r.acquire(HOLDER, 7, 0, 12288, Protection::ReadWrite, false, 17).unwrap();
    let first = r.page(lease, HOLDER, 17, 0).unwrap();
    let tail = r.page(lease, HOLDER, 17, 1).unwrap();
    assert_eq!((first.kind, first.offset, first.valid_bytes), (Kind::FileSnapshot, 0, 4096));
    assert_eq!((tail.offset, tail.valid_bytes), (4096, 3));
    assert_eq!(r.page(lease, HOLDER, 17, 2), Err(Error::Fault));
    assert_eq!(r.page(lease, HOLDER, 17, 3), Err(Error::Invalid));
    assert_eq!(r.acquire(HOLDER, 7, 0, 4096, Protection::Read, true, 17), Err(Error::NotSupported));
}
#[test]
fn close_reuse_keeps_the_old_mapped_object_and_owner() {
    let mut r = Registry::<2, 4>::new();
    r.import(7, snapshot()).unwrap();
    let lease = r.acquire(HOLDER, 7, 0, 4096, Protection::Read, false, 17).unwrap();
    assert_eq!(r.close(HOLDER, 7).unwrap(), OBJECT);
    assert_eq!(r.mapping_references(OBJECT).unwrap(), 1);
    assert_eq!(r.retire(OBJECT), Err(Error::Again));
    let other = Identity { id: 101, generation: 1 };
    r.import(7, ObjectBinding::file_snapshot(other, OWNER, HOLDER, 18, 4096, false).unwrap()).unwrap();
    assert_eq!(r.page(lease, HOLDER, 17, 0).unwrap().object, OBJECT);
    assert_eq!(r.binding(OBJECT).unwrap().owner(), OWNER);
    r.release(lease).unwrap();
    assert_eq!(r.release(lease), Err(Error::Stale));
    assert_eq!(r.retire(OBJECT).unwrap(), snapshot());
    assert_eq!(r.resolve(HOLDER, 7, 18).unwrap().object(), other);
}
#[test]
fn shared_aliases_reference_one_object_and_seal_waits_for_writers() {
    let mut r = Registry::<2, 4>::new();
    r.import(9, shared()).unwrap();
    let a = r.acquire(HOLDER, 9, 0, 8192, Protection::ReadWrite, true, 17).unwrap();
    let b = r.acquire(HOLDER, 9, 4096, 4096, Protection::Read, true, 17).unwrap();
    assert_ne!(a.lease_generation(), b.lease_generation());
    assert_eq!(r.page(a, HOLDER, 17, 1).unwrap(), r.page(b, HOLDER, 17, 0).unwrap());
    assert_eq!(r.mapping_references(OBJECT).unwrap(), 2);
    assert_eq!(r.seal_write(OBJECT), Err(Error::Busy));
    r.publish_protection(a, HOLDER, 17, Protection::Read).unwrap();
    r.seal_write(OBJECT).unwrap();
    assert_eq!(r.check_protection(a, HOLDER, 17, Protection::ReadWrite), Err(Error::Access));
    assert_eq!(r.acquire(HOLDER, 9, 0, 4096, Protection::ReadWrite, true, 17), Err(Error::Access));
    r.close(HOLDER, 9).unwrap();
    r.release(a).unwrap();
    assert_eq!(r.retire(OBJECT), Err(Error::Again));
    r.release(b).unwrap();
    assert_eq!(r.retire(OBJECT).unwrap().owner(), OWNER);
}
#[test]
fn stale_auth_holder_or_object_never_create_references() {
    let mut r = Registry::<2, 4>::new();
    r.import(7, snapshot()).unwrap();
    let wrong = Identity { generation: HOLDER.generation + 1, ..HOLDER };
    assert_eq!(r.acquire(wrong, 7, 0, 4096, Protection::Read, false, 17), Err(Error::Access));
    assert_eq!(r.acquire(HOLDER, 7, 0, 4096, Protection::Read, false, 18), Err(Error::Stale));
    assert_eq!(r.mapping_references(OBJECT).unwrap(), 0);
    let lease = r.acquire(HOLDER, 7, 0, 4096, Protection::Read, false, 17).unwrap();
    r.revoke(OBJECT).unwrap();
    assert_eq!(r.page(lease, HOLDER, 17, 0), Err(Error::Access));
    assert_eq!(r.check_protection(lease, HOLDER, 17, Protection::ReadWrite), Err(Error::Access));
    assert_eq!(r.acquire(HOLDER, 7, 0, 4096, Protection::Read, false, 17), Err(Error::Access));
    // Revocation closes new access, but cannot erase native retirement duties.
    assert_eq!(r.mapping_references(OBJECT).unwrap(), 1);
    r.close(HOLDER, 7).unwrap();
    r.release(lease).unwrap();
    r.retire(OBJECT).unwrap();
}
#[test]
fn capacities_and_bad_ranges_fail_without_extra_custody() {
    let mut r = Registry::<1, 1>::new();
    r.import(7, snapshot()).unwrap();
    let lease = r.acquire(HOLDER, 7, 0, 4096, Protection::Read, false, 17).unwrap();
    assert_eq!(r.acquire(HOLDER, 7, 0, 4096, Protection::Read, false, 17), Err(Error::NoMemory));
    assert_eq!(r.mapping_references(OBJECT).unwrap(), 1);
    r.release(lease).unwrap();
    for (offset, length) in [(1, 4096), (0, 0), (0, 1), (u64::MAX - 4095, 8192)] {
        assert_eq!(r.acquire(HOLDER, 7, offset, length, Protection::Read, false, 17), Err(Error::Invalid));
    }
    assert_eq!(r.mapping_references(OBJECT).unwrap(), 0);
    let lease2 = r.acquire(HOLDER, 7, 0, 4096, Protection::Read, false, 17).unwrap();
    assert_ne!(lease, lease2);
    assert_eq!(lease2.lease_generation(), lease.lease_generation() + 1);
    assert_eq!(r.release(lease), Err(Error::Stale));
    assert_eq!(r.mapping_references(OBJECT).unwrap(), 1);
}
#[test]
fn private_write_cannot_be_escalated_beyond_imported_rights() {
    let mut r = Registry::<1, 2>::new();
    r.import(7, ObjectBinding::file_snapshot(OBJECT, OWNER, HOLDER, 17, 4096, false).unwrap()).unwrap();
    assert_eq!(r.acquire(HOLDER, 7, 0, 4096, Protection::ReadWrite, false, 17), Err(Error::Access));
    let lease = r.acquire(HOLDER, 7, 0, 4096, Protection::None, false, 17).unwrap();
    assert_eq!(r.check_protection(lease, HOLDER, 17, Protection::ReadWrite), Err(Error::Access));
    r.check_protection(lease, HOLDER, 17, Protection::Read).unwrap();
}
#[test]
fn equal_object_ids_do_not_make_leases_cross_registry_tokens() {
    let mut first = Registry::<1, 1>::new();
    let mut second = Registry::<1, 1>::new();
    first.import(7, snapshot()).unwrap(); second.import(7, snapshot()).unwrap();
    let a = first.acquire(HOLDER, 7, 0, 4096, Protection::Read, false, 17).unwrap();
    let b = second.acquire(HOLDER, 7, 0, 4096, Protection::Read, false, 17).unwrap();
    assert_ne!(a, b);
    assert_eq!(second.release(a), Err(Error::Stale));
    assert_eq!(second.mapping_references(OBJECT).unwrap(), 1);
}
#[test]
fn revoked_mapping_accepts_only_exact_authority_monotonic_retirement() {
    let mut r = Registry::<1, 1>::new();
    r.import(9, shared()).unwrap();
    let lease = r.acquire(HOLDER, 9, 0, 4096, Protection::ReadWrite, true, 17).unwrap();
    r.revoke(OBJECT).unwrap();
    assert_eq!(r.check_protection(lease, HOLDER, 17, Protection::Read), Err(Error::Access));
    assert_eq!(r.publish_protection(lease, OWNER, 17, Protection::None), Err(Error::Access));
    assert_eq!(r.publish_protection(lease, HOLDER, 18, Protection::None), Err(Error::Stale));
    assert_eq!(r.seal_write(OBJECT), Err(Error::Busy));
    r.publish_protection(lease, HOLDER, 17, Protection::Read).unwrap();
    assert_eq!(r.publish_protection(lease, HOLDER, 17, Protection::ReadWrite), Err(Error::Access));
    r.seal_write(OBJECT).unwrap();
    r.publish_protection(lease, HOLDER, 17, Protection::Read).unwrap();
    r.publish_protection(lease, HOLDER, 17, Protection::None).unwrap();
    assert_eq!(r.publish_protection(lease, HOLDER, 17, Protection::Read), Err(Error::Access));
    r.seal_write(OBJECT).unwrap();
    assert_eq!(r.mapping_references(OBJECT).unwrap(), 1);
    assert_eq!(r.check_protection(lease, HOLDER, 17, Protection::Read), Err(Error::Access));
    assert_eq!(r.page(lease, HOLDER, 17, 0), Err(Error::Access));
    r.close(HOLDER, 9).unwrap(); r.release(lease).unwrap(); r.retire(OBJECT).unwrap();
}
#[test]
fn shared_seals_are_fd_scoped_atomic_and_stop_future_writers() {
    let mut r = Registry::<2, 4>::new();
    r.import(9, shared()).unwrap();
    assert_eq!(r.seals(HOLDER, 9, 17).unwrap(), 0);
    let wrong = Identity { generation: HOLDER.generation + 1, ..HOLDER };
    assert_eq!(r.seals(wrong, 9, 17), Err(Error::Access));
    assert_eq!(r.add_seals(wrong, 9, 17, 8), Err(Error::Access));
    assert_eq!(r.add_seals(HOLDER, 9, 18, 8), Err(Error::Stale));
    assert_eq!(r.add_seals(HOLDER, 9, 17, 0x10), Err(Error::Invalid));
    assert_eq!(r.add_seals(HOLDER, 9, 17, 1 << 31), Err(Error::Invalid));
    let writable = r.acquire(HOLDER, 9, 0, 8192, Protection::ReadWrite, true, 17).unwrap();
    // A live writable shared alias refuses F_SEAL_WRITE without changing any
    // seal bit, and the retry still works after real downgrade publication.
    assert_eq!(r.add_seals(HOLDER, 9, 17, 0x0f), Err(Error::Busy));
    assert_eq!(r.seals(HOLDER, 9, 17).unwrap(), 0);
    assert_eq!(r.add_seals(HOLDER, 9, 17, 0), Ok(0));
    r.publish_protection(writable, HOLDER, 17, Protection::Read).unwrap();
    assert_eq!(r.add_seals(HOLDER, 9, 17, 0x0f), Ok(0x0f));
    assert_eq!(r.seals(HOLDER, 9, 17).unwrap(), 0x0f);
    assert_eq!(r.add_seals(HOLDER, 9, 17, 4), Err(Error::Permission));
    assert_eq!(r.add_seals(HOLDER, 9, 17, 0), Err(Error::Permission));
    assert_eq!(r.acquire(HOLDER, 9, 0, 4096, Protection::ReadWrite, true, 17), Err(Error::Access));
    assert_eq!(r.check_protection(writable, HOLDER, 17, Protection::ReadWrite), Err(Error::Access));
    r.check_protection(writable, HOLDER, 17, Protection::Read).unwrap();
    // The descriptor key is gone after close, while the published mapping
    // keeps its own lease until the native owner retires it.
    r.close(HOLDER, 9).unwrap();
    assert_eq!(r.seals(HOLDER, 9, 17), Err(Error::Access));
    assert_eq!(r.add_seals(HOLDER, 9, 17, 8), Err(Error::Access));
    r.release(writable).unwrap();
    r.retire(OBJECT).unwrap();
    // A file snapshot descriptor is not a memfd and never reports seals.
    let mut n = Registry::<1, 1>::new();
    n.import(8, snapshot()).unwrap();
    assert_eq!(n.seals(HOLDER, 8, 17), Err(Error::Invalid));
    assert_eq!(n.add_seals(HOLDER, 8, 17, 8), Err(Error::Invalid));
}
'''.replace("DECODER", str(ROOT / "crates/kernel-core/src/security/linux_vm.rs")).replace(
            "BACKING", str(ROOT / "crates/kernel-core/src/security/memory/mapped_backing.rs"))
        rustc = os.environ.get("RUSTC", "rustc")
        with tempfile.TemporaryDirectory(prefix="cyx-mapped-backing-") as directory:
            path = Path(directory)
            (path / "tests.rs").write_text(source)
            built = subprocess.run([rustc, "--edition=2024", "--test", str(path / "tests.rs"),
                                    "-o", str(path / "tests")], capture_output=True, text=True, timeout=120)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            run = subprocess.run([str(path / "tests"), "--test-threads=1"],
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            for name in (
                "snapshot_offset_eof_tail_and_private_write_are_explicit",
                "close_reuse_keeps_the_old_mapped_object_and_owner",
                "shared_aliases_reference_one_object_and_seal_waits_for_writers",
                "stale_auth_holder_or_object_never_create_references",
                "capacities_and_bad_ranges_fail_without_extra_custody",
                "private_write_cannot_be_escalated_beyond_imported_rights",
                "equal_object_ids_do_not_make_leases_cross_registry_tokens",
                "revoked_mapping_accepts_only_exact_authority_monotonic_retirement",
                "shared_seals_are_fd_scoped_atomic_and_stop_future_writers",
            ):
                self.assertIn(name + " ... ok", run.stdout)


if __name__ == "__main__":
    unittest.main()
