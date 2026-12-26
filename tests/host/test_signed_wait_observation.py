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

    def test_gate_samples_require_current_wait_direction_clock_and_generation(self):
        from tools.verify_v0303_realtime_default import decode_ipc_wait_edges, decode_ipc_waits
        waits = bytearray(8 * 96)
        struct.pack_into('<12Q', waits, 96, 4, 2, 9, 5, 2, 1, 10, 50, 15, 52, 59, 40)
        rows = decode_ipc_waits(waits)
        def decode(*edge, key=(9, 5, 1, 10)):
            raw = bytearray(8 * 72)
            struct.pack_into('<9Q', raw, 72, *edge, *key)
            return decode_ipc_wait_edges(raw, rows)
        self.assertEqual(decode(0, 99, 0, 1, 2), [])
        self.assertEqual(decode(1, 99, 0, 1, 2), [dict(slot=1, state='incomplete')])
        joined, = decode(2, 2, 44, 6, 78)
        self.assertEqual(joined['cause'], 'enqueue')
        self.assertEqual(joined['gate_to_check_ns'], 8)
        self.assertEqual(joined['check_to_retry_ns'], 7)
        self.assertEqual(joined['peer_sequence'], 78)
        self.assertEqual(joined['sequence'], 10)
        self.assertNotIn('wake_ns', joined)
        for edge in ((3, 2, 44, 6, 78), (2, 1, 44, 6, 78), (2, 2, 53, 6, 78),
                     (2, 2, 12, 6, 78), (2, 2, 44, 0, 78), (4, 2, 44, 0, 0)):
            with self.assertRaises(ValueError):
                decode(*edge)
        for stale in ((8, 5, 1, 10), (9, 4, 1, 10), (9, 5, 17, 10), (9, 5, 1, 9)):
            with self.assertRaises(ValueError):
                decode(2, 2, 44, 6, 78, key=stale)
        with self.assertRaises(ValueError):
            decode_ipc_wait_edges(bytes(8 * 72 - 1), rows)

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
            let edge = |index: usize| wait_observation::EDGES[index].each_ref().map(|v| v.load(Ordering::Acquire));
            assert_eq!(objects.dispatch(&rx, call, 10), BLOCKED);
            assert_eq!(edge(RECEIVER)[0], 0);
            assert!(objects.receive_parked(RECEIVER, 19));
            assert_eq!(objects.dispatch(&rx, call, 20), BLOCKED);
            assert_eq!(row(), [2,0,EPOCH,EPOCH,2,1,1,90,10,0,0,0]);
            assert_eq!(send_empty(&mut objects, 1, 25), Ok(0));
            assert_eq!(edge(RECEIVER), [2,0,25,EPOCH,1,EPOCH,EPOCH,1,1]);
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
            assert_eq!(edge(RECEIVER)[0], 0);
            // A retained send retries successfully but does not enqueue.
            assert_eq!(send_empty(&mut objects, 1, 55), Ok(0));
            assert_eq!(edge(RECEIVER)[0], 0);
            assert!(!objects.receive_parked(RECEIVER, 60));
            assert_eq!(edge(RECEIVER), [4,1,60,0,0,EPOCH,EPOCH,1,2]);
            assert_eq!(objects.dispatch(&rx, call, 68), Error::Timeout as i64);
            assert_eq!(row(), [4,1,EPOCH,EPOCH,2,1,2,60,50,60,68,Error::Timeout as i64 as u64]);

            let tx = sender(&objects);
            send_empty(&mut objects, 2, 69).unwrap();
            let mut args = blocking_args(3, 100);
            args[2] = 0;
            let mut next = ValidatedCall { operation: Syscall::IpcSend, args };
            assert_eq!(objects.dispatch(&tx, next, 70), BLOCKED);
            set_copy(CopyMode::Fault);
            assert_eq!(objects.receive(&rx, recv_args(99, 0, 2), 71), Err(Error::Fault as i64));
            assert_eq!(edge(SENDER)[0], 0);
            set_copy(CopyMode::Exact);
            GATE_NOW.with(|t| t.set(77));
            assert_eq!(objects.receive(&rx, recv_args(99, 0, 2), 75), Ok(40));
            assert_eq!(edge(SENDER), [3,0,77,EPOCH,2,EPOCH,EPOCH,1,3]);
            assert!(!objects.receive_parked(SENDER, 80));
            assert_eq!(objects.dispatch(&tx, next, 83), 0);
            next.args[3] = 4;
            assert_eq!(objects.dispatch(&tx, next, 90), BLOCKED);
            assert_eq!(edge(SENDER)[0], 0);
            assert!(!objects.receive_parked(SENDER, 100));
            assert_eq!(edge(SENDER), [4,1,100,0,0,EPOCH,EPOCH,1,4]);
            assert_eq!(objects.dispatch(&tx, next, 120), Error::Timeout as i64);
        }
        """
        harness = fixture._harness().replace('    impl Objects {', prelude + methods, 1)
        harness = harness.replace('mod tests {', 'mod tests {' + case, 1)
        fixture._compile_and_run(True, path.FEATURE_ON_TESTS + 1, harness)
