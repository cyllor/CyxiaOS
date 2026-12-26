"""Actual signed IPC dispatch, park eligibility, and stopped trace rows."""
import struct
import unittest

from tests.host import test_r710_f04_receive_path as path


class SignedWaitObservation(unittest.TestCase):
    def test_stopped_rows_preserve_unknowns_and_do_not_infer_a_wake(self):
        from tools.verify_v0303_realtime_default import decode_ipc_waits
        raw = bytearray(8 * 96)
        struct.pack_into('<12Q', raw, 0, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1)
        struct.pack_into('<12Q', raw, 96, 4, 2, 9, 5, 2, 1, 10, 50, 15, 52, 59, (1 << 64) - 6)
        struct.pack_into('<12Q', raw, 192, 5, 0, 9, 3, 1, 17, 2, 65, 8, 0, 29, 0)
        struct.pack_into('<12Q', raw, 288, 2, 0, 9, 6, 1, 25, 7, 80, 49, 0, 0, 0)
        partial, timed_out, unknown, parked = decode_ipc_waits(raw)
        self.assertEqual(partial, dict(slot=0, state='incomplete'))
        self.assertEqual((timed_out['overwritten'], timed_out['result']), (2, -6))
        self.assertEqual(timed_out['first_eligible_check_ns'], 52)
        self.assertEqual(timed_out['retry_ns'], 59)
        self.assertNotIn('first_eligible_check_ns', unknown)
        self.assertNotIn('retry_ns', parked)
        self.assertNotIn('result', parked)
        with self.assertRaises(ValueError):
            decode_ipc_waits(raw[:-1])

    def test_actual_dispatch_only_resumes_matching_wait_after_real_retry(self):
        fixture = path.F04ReceivePathEvidence()
        source = path.SIGNED_SYSCALLS.read_text()
        methods = '\n'.join(path._object_method(source, name) for name in ('permits', 'dispatch'))
        prelude = r"""
        #[derive(Clone,Copy,PartialEq)]
        enum Syscall { QueryTask, RevokeCap, IpcSend, IpcRecv, SubmitReadVector, Other }
        #[derive(Clone,Copy)]
        struct ValidatedCall { operation: Syscall, args: [u64; 6] }
        impl SignedCaller { fn registered(&self) -> bool { true } }
        impl Objects {
            fn query(&self,_:&SignedCaller,_:[u64;6])->Result<i64,i64>{ unreachable!() }
            fn vector(&self,_:&SignedCaller,_:[u64;6],_:u64)->Result<i64,i64>{ unreachable!() }
        """
        case = r"""
        #[test]
        fn ipc_wait_trace_is_not_a_reply_or_an_ack() {
            use std::sync::atomic::Ordering;
            let (mut objects, rx) = test_objects();
            reset_copy();
            let mut call = ValidatedCall { operation: Syscall::IpcRecv, args: recv_args(90,0,1) };
            let row = || wait_observation::ROWS[RECEIVER].each_ref().map(|v| v.load(Ordering::Acquire));
            assert_eq!(objects.dispatch(&rx, call, 10), BLOCKED);
            assert!(objects.receive_parked(RECEIVER, 19));
            assert_eq!(objects.dispatch(&rx, call, 20), BLOCKED);
            assert_eq!(row(), [2,0,EPOCH,EPOCH,2,1,1,90,10,0,0,0]);
            assert_eq!(send_empty(&mut objects, 1, 25), Ok(0));
            assert!(!objects.receive_parked(RECEIVER, 29));
            assert!(!objects.receive_parked(RECEIVER, 38));
            assert_eq!(row()[0], 3);
            assert_eq!(row()[9], 29);
            let mut stale = rx;
            stale.member.actor.generation += 1;
            assert_eq!(objects.dispatch(&stale, call, 39), E_AUTH);
            assert_eq!(row()[0], 3);
            assert_eq!(objects.dispatch(&rx, call, 41), 40);
            assert_eq!(row(), [4,0,EPOCH,EPOCH,2,1,1,90,10,29,41,40]);
            assert!(held(&objects));
            call.args = recv_args(0,2,1);
            assert_eq!(objects.dispatch(&rx, call, 44), 0);
            assert!(!held(&objects));
            assert_eq!(row()[11], 40);
            call.args = recv_args(60,0,2);
            assert_eq!(objects.dispatch(&rx, call, 50), BLOCKED);
            assert!(!objects.receive_parked(RECEIVER, 60));
            assert_eq!(objects.dispatch(&rx, call, 68), Error::Timeout as i64);
            assert_eq!(row(), [4,1,EPOCH,EPOCH,2,1,2,60,50,60,68,Error::Timeout as i64 as u64]);
        }
        """
        harness = fixture._harness().replace('    impl Objects {', prelude + methods, 1)
        harness = harness.replace('mod tests {', 'mod tests {' + case, 1)
        fixture._compile_and_run(True, path.FEATURE_ON_TESTS + 1, harness)
