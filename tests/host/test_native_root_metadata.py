"""Pure resident-root matching from actual source, without owner activation.

This extracts OwnerBinding and both root metadata predicates. Frame handles
and fixed storage addresses are value seams; no registry, authorization or
physical memory operation exists in this harness, so matching cannot become
access permission. Actual read/entry gates are tested separately.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block


def source():
    directory = ROOT / "kernel/src/arch/aarch64/production/signed_business"
    managed = (directory / "task_services/managed_roots.rs").read_text()
    provenance = (directory / "task_services/root_provenance.rs").read_text()
    fixed = (directory / "fixed_tables.rs").read_text()
    pool = (directory / "task_vm/pool.rs").read_text()
    owner = (ROOT / "crates/kernel-core/src/security/memory/process_owner.rs").read_text()
    return (HARNESS
        .replace("// ACTUAL_BINDING", block(owner, "pub struct OwnerBinding {", True) + "\n" + block(owner, "impl OwnerBinding {"))
        .replace("// ACTUAL_KEY", block(pool, "pub(in super::super) struct AddressSpaceKey {", True))
        .replace("// ACTUAL_FIXED", "\n".join((block(fixed, "pub(super) struct Binding {", True),
            block(fixed, "pub(super) struct Root {", True), "impl Root {",
            *(block(fixed, "pub(super) fn " + name + "(") for name in ("address", "asid", "epoch", "slot", "bound_to")), "}")))
        .replace("// ACTUAL_MANAGED", "\n".join((block(managed, "struct Frame {", True),
            block(managed, "pub(super) struct RootToken {", True), "impl RootToken {",
            *(block(managed, "pub(super) fn " + name + "(") for name in ("address", "asid", "epoch", "matches_metadata")), "}")))
        .replace("// ACTUAL_PROVENANCE", "\n".join((block(provenance, "pub(super) enum RootProvenance {", True),
            "impl RootProvenance {", *(block(provenance, "pub(super) fn " + name + "(")
                for name in ("address", "asid", "epoch", "matches_metadata")), "}"))))


HARNESS = r'''
#![allow(dead_code)]
mod native {
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] struct Identity{id:u64,generation:u64}
    impl Identity{fn valid(self)->bool{self.id!=0&&self.generation!=0}}
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] struct FrameOwner{slot:u32,generation:u64}
    #[derive(Clone,Copy)] struct Handle(FrameOwner);
    impl Handle{fn owner(self)->FrameOwner{self.0}}
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] enum Error{Invalid}
    const PAGE_SIZE:u64=4096;
    const TABLES:usize=5;
    const ROOT:usize=0;
    const CLOSED:u64=u64::MAX;
    type StaticPage=();
    struct Backing;
    // ACTUAL_BINDING
    mod vm {
        // ACTUAL_KEY
        pub(super) fn key(slot:u16,generation:u64)->AddressSpaceKey{AddressSpaceKey{slot,generation}}
    }
    mod fixed_tables {
        use super::*;
        fn addresses(storage:*mut Backing)->[u64;TABLES]{[storage as usize as u64;TABLES]}
        // ACTUAL_FIXED
        pub(super) fn fixture(storage:*mut Backing,actor:Identity,epoch:u64,asid:u8)->Root{
            Root{storage,binding:Binding{actor,epoch,slot:2,asid},pages:[();TABLES],image_index:0,stack_index:1}
        }
    }
    mod managed_roots {
        use super::*;
        // ACTUAL_MANAGED
        pub(super) fn fixture(key:vm::AddressSpaceKey,binding:OwnerBinding,epoch:u64,pa:u64,owner:FrameOwner)->RootToken{
            RootToken{key,binding,epoch,registry_slot:13,tables:[Frame{handle:Handle(owner),address:pa};TABLES],image_index:0,stack_index:1}
        }
    }
    mod root_provenance {
        use super::*;
        // ACTUAL_PROVENANCE
    }
    use root_provenance::RootProvenance;
    #[derive(Clone,Copy)] struct Space{actor:Identity,backing:*mut Backing,asid:u8,tables:Option<RootProvenance>}
    impl Space{fn root(self)->u64{self.tables.map_or(0,RootProvenance::address)}}
    #[cfg(test)] mod tests {
        use super::*;
        fn binding()->OwnerBinding{OwnerBinding::new(Identity{id:258,generation:7},FrameOwner{slot:13,generation:17},0x9000,13,17).unwrap()}
        fn managed()->(RootProvenance,Space,vm::AddressSpaceKey,OwnerBinding){
            let binding=binding();let key=vm::key(1,4);
            let root=RootProvenance::Managed(managed_roots::fixture(key,binding,7,binding.root_pa(),binding.frames()));
            (root,Space{actor:binding.subject(),backing:core::ptr::null_mut(),asid:13,tables:Some(root)},key,binding)
        }
        #[test] fn resident_lookup_matches_without_any_activation_or_registry_api(){
            let(root,space,key,binding)=managed();
            // No registry phase is consulted: a Closing/reclaimed header
            // retaining this identity must still be discoverable for cleanup.
            assert!(root.matches_metadata(space,key,binding,7));
            assert!(!root.matches_metadata(space,key,binding,0));
            assert!(!root.matches_metadata(space,key,binding,CLOSED));
            assert!(!root.matches_metadata(space,key,binding,8));
        }
        #[test] fn managed_lookup_requires_pool_key_and_complete_owner_incarnation(){
            let(root,space,key,binding)=managed();
            assert!(!root.matches_metadata(space,vm::key(1,5),binding,7));
            assert!(!root.matches_metadata(space,vm::key(2,4),binding,7));
            let next_asid=OwnerBinding::new(binding.subject(),binding.frames(),binding.root_pa(),binding.asid(),18).unwrap();
            assert!(!root.matches_metadata(space,key,next_asid,7));
            let next_frames=OwnerBinding::new(binding.subject(),FrameOwner{generation:18,..binding.frames()},binding.root_pa(),binding.asid(),17).unwrap();
            assert!(!root.matches_metadata(space,key,next_frames,7));
            let other_frames=OwnerBinding::new(binding.subject(),FrameOwner{slot:14,..binding.frames()},binding.root_pa(),binding.asid(),17).unwrap();
            assert!(!root.matches_metadata(space,key,other_frames,7));
        }
        #[test] fn malformed_root_custody_and_public_space_are_not_matches(){
            let(root,space,key,binding)=managed();
            for bad in [Space{actor:Identity{id:259,..space.actor},..space},
                Space{actor:Identity{generation:8,..space.actor},..space},Space{asid:14,..space},
                Space{backing:core::ptr::without_provenance_mut(0x9000),..space},Space{tables:None,..space}]{
                assert!(!root.matches_metadata(bad,key,binding,7));
            }
            for (address,owner) in [(0xa000,binding.frames()),(0x9000,FrameOwner{slot:14,..binding.frames()})]{
                let root=RootProvenance::Managed(managed_roots::fixture(key,binding,7,address,owner));
                assert!(!root.matches_metadata(Space{tables:Some(root),..space},key,binding,7));
            }
        }
        #[test] fn fixed_lookup_keeps_exact_backing_actor_asid_and_epoch(){
            let binding=binding();let key=vm::key(0,1);let backing=core::ptr::without_provenance_mut(0x9000);
            let root=RootProvenance::Fixed(fixed_tables::fixture(backing,binding.subject(),7,13));
            let space=Space{actor:binding.subject(),backing,asid:13,tables:Some(root)};
            assert!(root.matches_metadata(space,key,binding,7));
            for bad in [Space{backing:core::ptr::without_provenance_mut(0xa000),..space},
                Space{actor:Identity{id:259,..space.actor},..space},Space{asid:14,..space}]{
                assert!(!root.matches_metadata(bad,key,binding,7));
            }
            let wrong_epoch=RootProvenance::Fixed(fixed_tables::fixture(backing,binding.subject(),8,13));
            assert!(!wrong_epoch.matches_metadata(space,key,binding,7));
        }
    }
}
'''


class NativeRootMetadataTests(unittest.TestCase):
    def test_actual_metadata_match_requires_full_identity_without_activation(self):
        actual = source()
        variants = (
            ("actual", actual, None, 0),
            ("ignore-pool-generation", actual.replace("self.key == key", "true"),
             "managed_lookup_requires_pool_key_and_complete_owner_incarnation", 101),
            ("ignore-owner-incarnation", actual.replace("self.binding == binding",
                "self.binding.matches(binding.subject(), binding.root_pa(), binding.asid())"),
             "managed_lookup_requires_pool_key_and_complete_owner_incarnation", 101),
        )
        for name, selected, case, expected in variants:
            with self.subTest(variant=name), tempfile.TemporaryDirectory(prefix="cyx-root-metadata-") as folder:
                if name != "actual":
                    self.assertNotEqual(selected, actual)
                folder = Path(folder)
                path = folder / "metadata.rs"
                path.write_text(selected)
                built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                    "--cfg", 'feature="v0303-group-arena-trial"', str(path), "-o", str(folder / "metadata")],
                    text=True, capture_output=True, timeout=60)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                args = [str(folder / "metadata"), "--test-threads=1", "--nocapture"]
                if case:
                    args += ["--exact", "native::tests::" + case]
                ran = subprocess.run(args, text=True, capture_output=True, timeout=30)
                self.assertEqual(ran.returncode, expected, ran.stdout + ran.stderr)
                if name == "actual":
                    self.assertIn("4 passed", ran.stdout)
                    print(ran.stdout)
                else:
                    self.assertIn("::" + case + " ... FAILED", ran.stdout)
                    print(f"negative-control {name}: expected exit {expected}, observed {ran.returncode}")


if __name__ == "__main__":
    unittest.main()
