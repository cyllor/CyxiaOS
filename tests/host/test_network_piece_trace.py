"""Production network driver and TCP checkpoint stage regressions.
"""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from doctor import RUST_BIN, env


class NetworkPieceTrace(unittest.TestCase):
    def test_real_driver_reports_fixed_rx_and_queue_stages_without_new_checkpoints(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            shutil.copytree(ROOT / 'crates/driver-virtio/src', directory / 'src')
            (directory / 'Cargo.toml').write_text('[package]\nname="cyxia-driver-virtio"\nversion="0.1.0"\nedition="2024"\n[dependencies]\ncyxia-contracts={path=' + json.dumps(str(ROOT / 'crates/contracts')) + '}\n[workspace]\n')
            has_hook = 'fn diagnostic_stage(' in (directory / 'src/lib.rs').read_text()
            for name, fixture in [('queue.rs', 'queue'), ('net/batched.rs', 'rx')]:
                path = directory / 'src' / name
                source = path.read_text()
                source = source.replace('mod tests {', 'mod tests {\nstatic TRACE:std::sync::Mutex<std::vec::Vec<u64>>=std::sync::Mutex::new(std::vec::Vec::new());', 1)
                if has_hook:
                    start = source.index('unsafe impl Platform for Host {')
                    at = source.index('{', start) + 1
                    source = source[:at] + '\nfn diagnostic_stage(&self,n:u64){TRACE.lock().unwrap().push(n);}\n' + source[at:]
                if fixture == 'queue':
                    test = '''
#[test]fn trace_fixed_queue_stages_keep_eight_original_boundaries(){
 let(mut q,mut t,p)=fixture(16);q.enqueue(&mut t,&[],15,true,false,&p).unwrap();used(&mut q,0,15);
 TRACE.lock().unwrap().clear();let mut checkpoints=std::vec::Vec::new();let mut out=[0;15];
 let c=q.poll_with_checkpoint(&mut t,&mut out,&p,&mut||{checkpoints.push(TRACE.lock().unwrap().last().copied().unwrap_or(0));}).unwrap().unwrap();
 assert_eq!(c.len,15);assert_eq!(checkpoints.len(),8);
 assert_eq!(checkpoints,[11,12,13,15,16,17,18,19],"actual queue operations had no fixed stage identity");
 assert_eq!(TRACE.lock().unwrap().last().copied(),Some(20));
}
'''
                else:
                    test = '''
#[test]fn trace_fixed_rx_stages_preserve_copy_and_rearm_custody(){
 let(mut n,p,rx,_)=fixture();unsafe{let response=u64::from_le(read_volatile(rx as *const u64))as usize;
 for i in 0..76{write_volatile((response+i)as *mut u8,if i<12{0}else{0x62});}write_volatile((response+10)as *mut u16,1u16.to_le());used(rx,0,76);}
 TRACE.lock().unwrap().clear();let mut checkpoints=0;let mut out=[0;64];
 assert_eq!(n.receive_with_checkpoint(&mut out,&p,&mut||checkpoints+=1),Ok(Some(64)));
 assert_eq!(out,[0x62;64]);assert_eq!(checkpoints,10);assert_eq!(n.rx.free(),0);assert_eq!(n.rx.stats().published,9);
 let stages=TRACE.lock().unwrap();for id in [6,7,8,9,10]{assert!(stages.contains(&id),"actual RX custody transition had no fixed stage identity");}
}
'''
                source = source[:source.rindex('}')] + test + source[source.rindex('}'):]
                path.write_text(source)
            result = subprocess.run([str(RUST_BIN / 'cargo'), 'test', '--offline', '--manifest-path',
                str(directory / 'Cargo.toml'), '--target-dir', str(ROOT / 'target/host-network-stage-driver'),
                'trace_fixed_', '--', '--test-threads=1'], cwd=ROOT, env=env(), capture_output=True,
                text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('2 passed; 0 failed', result.stdout)

    def test_real_tcp_stages_keep_original_idle_and_clock_error_boundaries(self):
        source = (ROOT / 'crates/net-transport/tests/tcp_contract.rs').read_text()
        source = source.replace('struct Link {', 'struct Link {\n    trace: Vec<u64>,', 1)
        if 'fn diagnostic_stage(' in (ROOT / 'crates/net-transport/src/device.rs').read_text():
            source = source.replace('impl Port for TestPort {', 'impl Port for TestPort {\nfn diagnostic_stage(&self,n:u64){self.link.borrow_mut().trace.push(n);}', 1)
        source += '''
#[test]fn trace_fixed_tcp_stages_do_not_schedule_extra_pieces(){
 let link=Rc::new(RefCell::new(Link::default()));let(mut rx,mut tx)=([0;BUFFER_SIZE],[0;BUFFER_SIZE]);let mut storage=[Storage::EMPTY];
 let mut tcp=Tcp::new(TestPort{link:link.clone(),a:false},config(false),0,&mut rx,&mut tx,&mut storage).unwrap();tcp.listen().unwrap();
 link.borrow_mut().trace.clear();let mut checks=0;tcp.poll_with_checkpoints(1,&mut||checks+=1).unwrap();assert_eq!(checks,12);
 let stages=link.borrow().trace.clone();for id in [1,2,3,4,5,21,22,23,24,25,26]{assert!(stages.contains(&id),"actual TCP operation had no fixed stage identity");}
 link.borrow_mut().trace.clear();let mut checks=0;assert_eq!(tcp.poll_with_checkpoints(0,&mut||checks+=1),Err(Error::Clock));assert_eq!(checks,1);
 assert_eq!(link.borrow().trace,[1,2,28]);
}
'''
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'network.rs').write_text(source)
            (directory / 'Cargo.toml').write_text('[package]\nname="network-stage-tcp"\nversion="0.1.0"\nedition="2024"\n[[test]]\nname="network"\npath="network.rs"\n[dependencies]\ncyxia-net-transport={path=' + json.dumps(str(ROOT / 'crates/net-transport')) + ',features=["smoltcp"]}\n[workspace]\n')
            result = subprocess.run([str(RUST_BIN / 'cargo'), 'test', '--offline', '--manifest-path',
                str(directory / 'Cargo.toml'), '--target-dir', str(ROOT / 'target/host-network-stage-tcp'),
                'trace_fixed_', '--', '--test-threads=1'], cwd=ROOT, env=env(), capture_output=True,
                text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('1 passed; 0 failed', result.stdout)

if __name__ == '__main__':
    unittest.main()
