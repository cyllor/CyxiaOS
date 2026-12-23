"""Compile the exact profile store used by the complete browser guest."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'kernel/src/arch/aarch64/smp/browser_start/profile_store.rs'


class ProfileStore(unittest.TestCase):
    def test_profile_storage(self):
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / "profile-tests"
            src = Path(d) / "tests.rs"
            src.write_text(f'#[path="{SOURCE}"] mod store;\n' + r"""
#[test]
fn profile_lifetime() {
    let fs = store::Store::new_test();
    fs.mkdir(b"/tmp/.config").unwrap();
    assert!(fs.open(b"/tmp/.config/../bad", 66).is_err());
    assert!(fs.open(b"/app/foo", 66).is_err());
    let file = fs.open(b"/tmp/.config/a", 66).unwrap();
    assert!(fs.open(b"/tmp/.config/a", 194).is_err());
    fs.write(file, 4095, b"abc").unwrap();
    let mut out = [1; 4];
    assert_eq!(fs.read(file, 4094, &mut out).unwrap(),4);
    assert_eq!(&out,b"\0abc");
    fs.truncate(file,4095).unwrap();
    fs.truncate(file,4098).unwrap();
    fs.read(file,4094,&mut out).unwrap();
    assert_eq!(out,[0;4]);
    fs.rename(b"/tmp/.config/a",b"/tmp/.config/b", false).unwrap();
    assert_eq!(fs.find(b"/tmp/.config/b").unwrap(),file);
    fs.unlink(b"/tmp/.config/b", false).unwrap();
    assert!(fs.find(b"/tmp/.config/b").is_err());
    assert_ne!(file,fs.open(b"/tmp/.config/b",66).unwrap());
    fs.close(file);
    assert!(fs.write(file,0,b"x").is_err());
}
#[test]
fn open_replaced_file_and_enumerate_only_direct_children() {
    let fs=store::Store::new_test();
    let dir=fs.open(b"/tmp",0x4000).unwrap();
    fs.mkdir(b"/tmp/a").unwrap();
    let f=fs.open(b"/tmp/a/sub",66).unwrap();
    let old=fs.open(b"/tmp/old",66).unwrap();
    fs.write(old,0,b"old").unwrap();
    fs.write(f,0,b"new").unwrap();
    assert!(fs.rename(b"/tmp/a/sub", b"/tmp/old",true).is_err());
    fs.rename(b"/tmp/a/sub",b"/tmp/old",false).unwrap();
    let mut buf=[0;64];
    assert_eq!(fs.read(old,0,&mut buf).unwrap(),3);
    assert_eq!(&buf[..3],b"old");
    assert_eq!(fs.read(fs.find(b"/tmp/old").unwrap(),0,&mut buf).unwrap(),3);
    assert_eq!(&buf[..3],b"new");
    assert!(fs.dirent(dir,0,&mut buf[..3]).is_err());
    let (next,_)=fs.dirent(dir,0,&mut buf).unwrap().unwrap();
    assert_eq!(&buf[19..21],b"a\0");
    let (next,_)=fs.dirent(dir,next,&mut buf).unwrap().unwrap();
    assert_eq!(&buf[19..23],b"old\0");
    assert_eq!(fs.dirent(dir,next,&mut buf).unwrap(),None);
    fs.close(old);
    fs.close(f);
    fs.close(dir);
}
#[test]
fn capacity_and_boundaries() {
    let fs=store::Store::new_test();
    let f=fs.open(b"/tmp/data",66).unwrap();
    assert!(fs.write(f,usize::MAX,b"x").is_err());
    assert!(fs.write(f,1<<28,b"x").is_err());
    assert_eq!(fs.size(f),0);
    assert!(fs.open(b"/tmp",66).is_err());
    assert!(fs.unlink(b"/tmp",true).is_err());
    for i in 0..100 {fs.mkdir(format!("/tmp/test{i}").as_bytes()).unwrap();}
}
""")
            subprocess.run([os.environ.get("RUSTC", "rustc"), "--test", "--edition=2024",
                            str(src), "-o", str(exe)], check=True)
            subprocess.run([str(exe)], check=True)
