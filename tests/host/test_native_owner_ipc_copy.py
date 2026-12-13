"""Exercise the IPC continuation with synthetic CPU and copy-window results."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block


IPC = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/ipc.rs"

HARNESS = r"""
#![allow(dead_code)]
mod fixture {
    type Caller = u64;
    enum Errno { Again, Budget, Busy, Fault }
    #[derive(Debug, PartialEq, Eq)]
    enum PosixError { Again, Fault }
    enum RuntimeError { Rejected(i64), Retained }
    #[derive(Debug, PartialEq, Eq)]
    pub enum RunState { Runnable, Blocked, Exited }
    mod user { pub struct Context { pub regs:[u64;31], pub pc:u64 } }
    // PROGRESS
    enum Wait { Poll }
    // Synthetic transport/copy tests own no accepted epoll reference. Actual
    // Epoll/Pool lifetime and close/reuse run in test_native_epoll_close.
    struct PollToken;
    impl PollToken { fn retains_epoll(&self,_:Option<u64>)->bool { false } }
    struct Signals { ready: bool }
    impl Signals { fn ready(&self)->bool { self.ready } }
    struct Slot { ipc_input: Option<Input>, retained:bool, wait:Option<Wait>, poll:Option<PollToken>, signals:Signals }
    struct Runtime { current: usize, contexts: [Slot;1] }
    struct Group { runtime: Runtime, key:u64, session:u64, stream:Option<u64>, target:Option<u64>, calls:u64, mode:u8 }
    // No mask is passed in these copy-boundary cases. The separate real-POSIX
    // wait-mask harness exercises mask capture/restoration and signal frames.
    fn epoll_begin(_:u64){}
    fn epoll_park(_:u64,_:usize,_:bool){}
    fn epoll_terminal(_:u64,_:usize,_:bool,_:i64){}
    impl Group {
        fn runtime_epoll_threaded(&self)->bool{false}
        fn runtime_finish_wait_mask(&mut self,_:usize,_:i64){}
        fn runtime_finish_ipc_wait(&mut self,index:usize)->bool{
            self.runtime.contexts[index].poll=None;true
        }
        fn runtime_ipc_caller(&self)->Option<u64>{Some(self.key)}
        fn runtime_ipc_stream(&self,_:&[u64;31])->Option<u64>{self.stream}
        fn runtime_ipc_target(&self,_:&[u64;31])->Option<u64>{self.target}
        fn runtime_session_id(&self)->u64{self.session}
        fn runtime_authenticate(&self, root:u64)->bool{root!=0}
        fn runtime_ipc_reject(&mut self)->RunState {
            RunState::Exited
        }
        fn runtime_local_ipc(&mut self,_:&[u64;31],copy:&CopyProgress)->Result<Option<i64>,RuntimeError>{
            self.calls+=1;
            match self.mode {
                0 => return Ok(Some(1)),
                6 => {self.runtime.contexts[0].poll=Some(PollToken);return Ok(None);},
                1 => assert_eq!(copy.error(Errno::Busy),PosixError::Again),
                2 => (), // Genuine nonblocking transport EAGAIN
                3 => {copy.writing.set(true); copy.error(Errno::Again);}
                4 => return Err(RuntimeError::Retained),
                _ => return Err(RuntimeError::Rejected(-14)),
            }
            Err(RuntimeError::Rejected(-11))
        }
        // CALL
    }
    fn start(mode:u8)->(Group,user::Context){
        let mut ctx=user::Context{regs:[0;31],pc:0x3000};
        ctx.regs[0]=3;
        ctx.regs[8]=212;
        let slot=Slot{ipc_input:None,retained:false,wait:None,poll:None,signals:Signals{ready:false}};
        (Group{runtime:Runtime{current:0,contexts:[slot]},key:14,session:2,stream:Some(42),target:None,calls:0,mode},ctx)
    }
    #[test] fn staged_input_runs_once_per_turn_until_the_copy_completes(){
        let (mut group,mut ctx)=start(1);
        for n in 1..=2 {
            assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Runnable);
            assert!(group.runtime.contexts[0].ipc_input.is_some());
            assert_eq!((group.calls,ctx.regs[0]),(n,3));
        }
        group.mode=0;
        assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Runnable);
        assert_eq!((group.calls,ctx.regs[0]),(3,1));
        assert!(group.runtime.contexts[0].ipc_input.is_none());
    }
    #[test] fn a_parked_poll_revalidates_then_clears_its_continuation(){
        let (mut group,mut ctx)=start(6);
        ctx.regs[8]=73;
        assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Blocked);
        assert!(matches!(group.runtime.contexts[0].wait,Some(Wait::Poll)));
        assert!(group.runtime.contexts[0].ipc_input.is_some());
        assert_eq!(ctx.regs[0],3);
        group.mode=0;
        assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Runnable);
        assert_eq!(ctx.regs[0],1);
        assert!(group.runtime.contexts[0].ipc_input.is_none());
        assert!(group.runtime.contexts[0].wait.is_none());
        assert!(group.runtime.contexts[0].poll.is_none());
    }
    #[test] fn publication_and_empty_stream_never_replay(){
        for (mode,rc) in [(2,-11i64),(3,-11),(5,-14)]{
            let (mut group,mut ctx)=start(mode);
            assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Runnable);
            assert_eq!(ctx.regs[0] as i64,rc);
            assert!(group.runtime.contexts[0].ipc_input.is_none());
        }
        let (mut group,mut ctx)=start(4);
        assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Blocked);
        assert!(group.runtime.contexts[0].retained);
    }
    #[test] fn fd_close_or_reuse_cannot_redirect_a_pending_receive(){
        for replacement in [None,Some(99)] {
            let (mut group,mut ctx)=start(1);
            assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Runnable);
            group.stream=replacement;
            group.mode=0;
            assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Runnable);
            assert_eq!(ctx.regs[0] as i64, -9);
            assert_eq!(group.calls,1);
            assert!(group.runtime.contexts[0].ipc_input.is_none());
        }
    }
    #[test] fn continuation_revalidates_identity_and_the_original_trap(){
        for n in 0..12 {
            let (mut group,mut ctx)=start(1);
            group.runtime_ipc_call(&mut ctx,19);
            let mut root=19;
            match n {
                0=>group.key+=1,1=>group.session+=1,2=>root+=1,3=>ctx.pc+=4,
                4=>ctx.regs[8]+=1,5=>root=0,_=>ctx.regs[n-6]+=1,
            }
            assert_eq!(group.runtime_ipc_call(&mut ctx,root),RunState::Exited);
            assert_eq!(group.calls,1);
        }
    }
    #[test] fn a_closed_epfd_rejects_an_unaccepted_copy_preparation(){
        for replacement in [None,Some(99)] {
            let (mut group,mut ctx)=start(1);
            ctx.regs[8]=22;
            assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Runnable);
            assert!(group.runtime.contexts[0].poll.is_none());
            group.stream=replacement;
            assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Runnable);
            assert_eq!(ctx.regs[0] as i64,-9);
            assert_eq!(group.calls,1);
            let slot=&group.runtime.contexts[0];
            assert!(slot.ipc_input.is_none() && slot.poll.is_none() && slot.wait.is_none());
        }
    }
    #[test] fn ctl_copy_retry_cannot_redirect_a_reused_target_fd(){
        for replacement in [None,Some(101)] {
            let (mut group,mut ctx)=start(1);
            ctx.regs[8]=21;
            group.target=Some(77);
            assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Runnable);
            assert!(group.runtime.contexts[0].ipc_input.is_some());
            group.target=replacement;
            group.mode=0;
            assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Runnable);
            assert_eq!(ctx.regs[0] as i64,-9);
            assert_eq!(group.calls,1);
            let slot=&group.runtime.contexts[0];
            assert!(slot.ipc_input.is_none() && slot.poll.is_none() && slot.wait.is_none());
        }
    }
    #[test] fn pending_signal_wins_before_a_new_empty_wait_enrolls(){
        for nr in [22,73] {
            for mode in [1,6] {
                let (mut group,mut ctx)=start(mode);
                ctx.regs[8]=nr;
                group.runtime.contexts[0].signals.ready=true;
                assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Runnable);
                assert_eq!(ctx.regs[0] as i64,-4);
                assert_eq!(group.calls,1);
                let slot=&group.runtime.contexts[0];
                assert!(slot.signals.ready());
                assert!(slot.ipc_input.is_none() && slot.poll.is_none() && slot.wait.is_none());
            }
        }
    }
    #[test] fn delivery_fault_and_retained_debt_are_not_replaced_by_a_pending_signal(){
        for nr in [22,73] {
            for (mode,expected) in [(0,1i64),(3,-11),(5,-14)] {
                let (mut group,mut ctx)=start(mode);
                ctx.regs[8]=nr;
                group.runtime.contexts[0].signals.ready=true;
                assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Runnable);
                assert_eq!(ctx.regs[0] as i64,expected);
                let slot=&group.runtime.contexts[0];
                assert!(slot.signals.ready());
                assert!(slot.ipc_input.is_none() && slot.poll.is_none() && slot.wait.is_none());
            }
            let (mut group,mut ctx)=start(4);
            ctx.regs[8]=nr;
            group.runtime.contexts[0].signals.ready=true;
            assert_eq!(group.runtime_ipc_call(&mut ctx,19),RunState::Blocked);
            assert!(group.runtime.contexts[0].retained);
            assert!(group.runtime.contexts[0].signals.ready());
        }
    }
}
"""


class IpcCopyTests(unittest.TestCase):
    def test_input_replay_and_terminal_boundaries(self):
        production = IPC.read_text()
        items = "\n".join(block(production, name, True) for name in (
            "pub(super) struct Input {", "struct CopyProgress {", "impl CopyProgress {"))
        call = block(production, "pub(super) fn runtime_ipc_call(")
        code = HARNESS.replace("// PROGRESS", items).replace("// CALL", call)
        with tempfile.TemporaryDirectory(prefix="cyx-ipc-copy-") as work:
            source = Path(work) / "copy.rs"
            exe = Path(work) / "copy"
            source.write_text(code)
            subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                            source, "-o", exe], check=True, timeout=60)
            output = subprocess.check_output([exe], text=True, timeout=30)
            self.assertIn("9 passed", output)
