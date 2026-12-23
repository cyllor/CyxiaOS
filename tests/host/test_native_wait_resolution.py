"""Exercise native wait resolution against the actual D01 wake path.

The existing custody harness supplies explicit clock/VM lookup seams. These
cases exercise production futex wake, timeout and publication methods; they
do not claim EL0 execution or physical mapping-retirement evidence.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import block
from test_native_owner_wait_custody import source as custody_source
from test_native_owner_runtime_lifecycle import RUNTIME


def source():
    code = custody_source()
    method = block(RUNTIME.read_text(), "fn runtime_wake_futex(")
    code = code.replace("impl Group{", "impl Group{\n" + method, 1)
    return code + "\nconst RUNTIME_CONTEXT_SLOTS:usize=2;\nfn count(_:usize,_:u64){}\n" + CASES


CASES = r'''
fn enrolled(g:&mut Group,index:usize,key:FutexKey,bitset:u32,deadline:u64){
    g.runtime.contexts[index].wait=Some(Wait::Futex{address:0x4000,key,bitset,deadline:Some(deadline)});
    g.runtime.contexts[index].wake_result=None;
}

#[test]
fn refactor_wait_wake_before_timeout_keeps_the_original_reply(){
    let mut g=wait_group();let active=start(0);let key=FutexKey{root:1};
    enrolled(&mut g,0,key,1,50);
    assert_eq!(g.runtime_wake_futex(key,1,1),1);
    assert_eq!(g.runtime.contexts[0].wake_result,Some(0));
    NOW.set(50);g.wake();assert_active(active);
    assert_eq!(g.runtime.contexts[0].wake_result,Some(0));
    assert_eq!(g.runtime_wake_futex(key,1,1),0);
    settle(active,RunState::Blocked);g.wake();
    assert_eq!(dispatch(0).unwrap().thread,active.thread);
    assert_eq!(g.runtime.contexts[0].wake_result,Some(0));
}

#[test]
fn refactor_wait_timeout_before_wake_is_not_replaced(){
    let mut g=wait_group();let key=FutexKey{root:1};
    enrolled(&mut g,0,key,1,1);g.wake();
    assert_eq!(g.runtime.contexts[0].wake_result,Some(-110));
    assert_eq!(g.runtime_wake_futex(key,1,1),0);
    assert!(!g.runtime_publish_wait(0,0));
    assert_eq!(g.runtime.contexts[0].wake_result,Some(-110));
}

#[test]
fn refactor_wait_generation_and_temporary_lookup_keep_original_custody(){
    let mut g=wait_group();let old=FutexKey{root:1};let replacement=FutexKey{root:2};
    enrolled(&mut g,0,old,1,1);
    assert_eq!(g.runtime_wake_futex(replacement,1,1),0);
    for error in [RuntimeError::Retained,RuntimeError::Rejected(-11)]{
        KEY_RESULT.set(Err(error));g.wake();
        assert!(g.runtime.contexts[0].wait.is_some());
        assert_eq!(g.runtime.contexts[0].wake_result,None);
    }
    KEY_RESULT.set(Ok(replacement));g.wake();
    assert_eq!(g.runtime.contexts[0].wake_result,Some(-14));
    g.runtime.contexts[0].wake_result.take();
    enrolled(&mut g,0,replacement,1,100);
    assert_eq!(g.runtime_wake_futex(old,1,1),0);
    assert!(g.runtime.contexts[0].wait.is_some());
    assert_eq!(g.runtime_wake_futex(replacement,1,1),1);
    assert_eq!(g.runtime.contexts[0].wake_result,Some(0));
}

#[test]
fn refactor_wait_mask_and_count_limit_resolution_to_matching_enrollments(){
    let mut g=wait_group();let key=FutexKey{root:1};
    enrolled(&mut g,0,key,1,100);enrolled(&mut g,1,key,2,100);
    assert_eq!(g.runtime_wake_futex(key,0,u32::MAX),0);
    assert_eq!(g.runtime_wake_futex(key,1,2),1);
    assert_eq!(g.runtime.contexts[1].wake_result,Some(0));
    assert_eq!(g.runtime.contexts[0].wake_result,None);
    assert_eq!(g.runtime_wake_futex(key,2,u32::MAX),1);
    assert_eq!(g.runtime_wake_futex(key,2,u32::MAX),0);
    assert!(g.runtime.contexts.iter().all(|row|row.wait.is_none()));
}
'''


class NativeWaitResolutionTests(unittest.TestCase):
    def test_actual_futex_wait_resolution_interleavings(self):
        with tempfile.TemporaryDirectory(prefix="cyx-wait-resolution-") as temporary:
            directory = Path(temporary)
            path, binary = directory / "wait.rs", directory / "wait"
            path.write_text(source())
            compiled = subprocess.run(
                [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(path),
                 "-o", str(binary), "--cfg", 'feature="v0303-native-owner-trial"',
                 "--cfg", "cyxia_linux_process", "--cfg", 'feature="v0303-linux-process-trial"'],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "refactor_wait_", "--test-threads=1"],
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("4 passed", ran.stdout)
            print(ran.stdout)


if __name__ == "__main__":
    unittest.main()
