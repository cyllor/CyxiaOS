"""Negative raw contract fixtures are never native execution evidence."""
import copy
import struct
import unittest

from verify_v15_registers import (WORDS, MAGIC, CONFIG_MAGIC, ROW, EVENT, check,
                                  make_config, expected_seed, observe_platform_query,
                                  require_platform_queries, validate_platform_dtb)


def fixture():
    config = make_config(bytes(range(16)), bytes([1])*32, bytes([2])*32, bytes([3])*32)
    identity = struct.unpack('<16Q', config)
    w = [0]*WORDS
    w[:8] = [MAGIC, 1, 2, 15, 6, 0, 1000000000, 1]
    w[8:24] = identity
    for j in range(6):
        cpu, local = j//2+1, j%2
        b = 64+j*ROW
        seed = expected_seed(identity, j)
        w[b:b+12] = [cpu, local, seed, 0x41000000+j*4096, 4, 4, 1, 1, 15+local, 0, 8, 0]
        for k in range(8):
            e = b+32+k*EVENT
            c = [0]*104
            c[19:30] = [seed+r for r in range(19,30)]
            c[31:38] = [0x10100, 0, 0x31000, 0 if k<4 else (0x15<<26)|0x606, 0, 9 if k<4 else 8, seed]
            c[38:102] = [v for r in range(32) for v in (seed+128+r, seed+256+r)]
            c[102:104] = [(seed&3)<<22, (seed%31)+1]
            turn = 2*k+local+1
            w[e:e+8] = [turn, 100+turn*10, 105+turn*10, 1 if k<4 else 2, j, 1, turn-1, 1 if k<4 else 0]
            w[e+8:e+112] = c
    return w, config


class Contract(unittest.TestCase):
    def test_reference_qmp_event_custody(self):
        from verify_v13_boot_receipt import _exchanges
        from verify_v15_registers import verify_reference_qmp_events
        version = 'QEMU emulator version 10.2.2 (v10.2.2)'
        rows = [{'direction': 'receive', 'message': {'QMP': {'version': {
            'qemu': {'major': 10, 'minor': 2, 'micro': 2}, 'package': 'v10.2.2'},
            'capabilities': ['oob']}}}]
        for i, (command, event) in enumerate((('cont', 'RESUME'), ('stop', 'STOP'),
                                               ('query-status', None), ('pmemsave', None),
                                               ('cont', 'RESUME'), ('stop', 'STOP'),
                                               ('query-status', None), ('pmemsave', None),
                                               ('quit', 'SHUTDOWN')), 1):
            rows.append({'direction': 'send', 'message': {'id': i, 'execute': command}})
            if event:
                m = {'event': event, 'timestamp': {'seconds': 1, 'microseconds': i}}
                if event == 'SHUTDOWN':
                    m['data'] = {'guest': False, 'reason': 'host-qmp-quit'}
                rows.append({'direction': 'receive', 'message': m})
            rows.append({'direction': 'receive', 'message': {'id': i, 'return': {}}})

        def verify(transcript):
            _exchanges(transcript)
            verify_reference_qmp_events(transcript, version)

        verify(rows)
        stop = next(i for i, r in enumerate(rows) if r['message'].get('event') == 'STOP')
        late = copy.deepcopy(rows)
        late[stop], late[stop+1] = late[stop+1], late[stop]
        verify(late)  # Event delivery after the reply is legal.
        late = copy.deepcopy(rows)
        late.insert(stop+2, late.pop(stop))
        verify(late)  # The next request can receive a queued STOP.
        for kind in ('missing', 'resume', 'reset', 'version', 'shutdown', 'duplicate', 'late'):
            x = copy.deepcopy(rows)
            if kind == 'missing':
                x.pop(stop)
            elif kind in ('resume', 'reset'):
                event = copy.deepcopy(x[stop]); event['message']['event'] = kind.upper()
                x.insert(stop+4, event)
            elif kind == 'version':
                x[0]['message']['QMP']['version']['qemu']['micro'] = 3
            elif kind == 'shutdown':
                x[-2]['message']['data'] = {'guest': True, 'reason': 'guest-shutdown'}
            elif kind == 'duplicate':
                x.insert(stop+1, copy.deepcopy(x[stop]))
            else:
                x.insert(stop+4, x.pop(stop))
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                verify(x)


    def test_reference_qmp_control_replies_are_empty_objects(self):
        from verify_v13_boot_receipt import _exchanges
        from verify_v15_registers import verify_reference_qmp_events
        version = 'QEMU emulator version 10.2.2 (v10.2.2)'
        rows = [{'direction': 'receive', 'message': {'QMP': {'version': {
            'qemu': {'major': 10, 'minor': 2, 'micro': 2}, 'package': 'v10.2.2'},
            'capabilities': ['oob']}}}]
        for i, (command, event) in enumerate((('qmp_capabilities', None),
                ('cont', 'RESUME'), ('stop', 'STOP'), ('cont', 'RESUME'),
                ('stop', 'STOP'), ('quit', 'SHUTDOWN')), 1):
            rows.append({'direction': 'send', 'message': {'id': i, 'execute': command}})
            if event:
                m = {'event': event, 'timestamp': {'seconds': 1, 'microseconds': i}}
                if event == 'SHUTDOWN':
                    m['data'] = {'guest': False, 'reason': 'host-qmp-quit'}
                rows.append({'direction': 'receive', 'message': m})
            rows.append({'direction': 'receive', 'message': {'id': i, 'return': {}}})

        def verify(transcript):
            _exchanges(transcript)
            verify_reference_qmp_events(transcript, version)

        verify(rows)
        for i, row in enumerate(rows):
            if 'return' not in row['message']:
                continue
            for value in ({'unexpected': True}, [], None, False):
                x = copy.deepcopy(rows)
                x[i]['message']['return'] = value
                with self.subTest(reply=row['message']['id'], value=value), self.assertRaises(ValueError):
                    verify(x)

    def test_reference_ready_capture_is_contiguous_until_first_full_lane(self):
        w, c = fixture()

        def shift_after(words, cutoff):
            x = words.copy()
            for j in range(6):
                b = 64 + j*ROW
                x[b+8] += 2
                for k in range(8):
                    e = b + 32 + k*EVENT
                    if x[e] > cutoff:
                        x[e] += 2
                        x[e+1] += 20
                        x[e+2] += 20
                        x[e+6] += 2
            return struct.pack('<%dQ'%WORDS, *x)

        # Before either lane has four samples, a missing ready turn is impossible.
        with self.assertRaisesRegex(ValueError, 'missing ready capture'):
            check(shift_after(w, 2), c)
        # Before readiness and after a lane fills, missing turns can be legal.
        self.assertEqual(check(shift_after(w, 0), c)['status'], 'STRUCTURE_VALID')
        self.assertEqual(check(shift_after(w, 8), c)['status'], 'STRUCTURE_VALID')

    def test_platform_queries_are_required_exactly_once(self):
        platform={'cpus':[{'cpu-index':i} for i in range(4)],'memory':{'base-memory':1024**3}}
        seen=set()
        with self.assertRaises(ValueError): require_platform_queries(seen)
        observe_platform_query('query-cpus-fast',platform['cpus'],{},platform,seen,'preboot')
        with self.assertRaises(ValueError): require_platform_queries(seen)
        with self.assertRaises(ValueError):
            observe_platform_query('query-cpus-fast',platform['cpus'],{},platform,seen,'preboot')
        observe_platform_query('query-memory-size-summary',platform['memory'],{},platform,seen,'preboot')
        require_platform_queries(seen)
        with self.assertRaises(ValueError):
            observe_platform_query('query-cpus-fast',platform['cpus'],{},platform,set(),'running')

    def test_header_only_dtb_is_not_a_four_cpu_platform(self):
        fake=struct.pack('>10I',0xd00dfeed,40,40,40,40,17,16,0,0,0)
        with self.assertRaises(ValueError): validate_platform_dtb(fake)

    def test_shape_is_not_native_pass(self):
        w,c = fixture()
        r = check(struct.pack('<%dQ'%WORDS,*w), c)
        self.assertEqual(r['native_acceptance_status'], 'NOT_RUN')
        self.assertEqual(r['status'], 'STRUCTURE_VALID')

    def test_each_register_and_pattern_half_is_required(self):
        w,c = fixture()
        for offset in list(range(19,30))+[37]+list(range(38,104)):
            x=copy.copy(w); x[64+32+8+offset]^=1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                check(struct.pack('<%dQ'%WORDS,*x),c)

    def test_same_cpu_turn_intervals_cannot_overlap_or_reverse(self):
        w, c = fixture()
        def verify(words):
            return check(struct.pack('<%dQ' % WORDS, *words), c)
        # Turn 1 and turn 2 are stored in different task rows on CPU1.
        first, second = 64 + 32, 64 + ROW + 32
        for start, end in [(112, 122), (90, 95)]:
            x = w.copy()
            x[second+1:second+3] = [start, end]
            with self.subTest(start=start, end=end), self.assertRaises(ValueError):
                verify(x)
        # Equal adjacent samples are legal; no positive inter-turn gap is required.
        x = w.copy()
        x[second+1] = x[first+2]
        self.assertEqual(verify(x)['status'], 'STRUCTURE_VALID')
        # Independent CPUs may overlap: never enforce global serialization.
        self.assertEqual(verify(w)['native_acceptance_status'], 'NOT_RUN')

    def test_shared_physical_counter_initialization_precedes_captures(self):
        w, c = fixture()
        earliest = min(w[64+j*ROW+32+k*EVENT+1]
                       for j in range(6) for k in range(8))
        latest = max(w[64+j*ROW+32+k*EVENT+2]
                     for j in range(6) for k in range(8))
        for initial in (earliest-1, earliest):
            x = w.copy(); x[7] = initial
            with self.subTest(initial=initial):
                self.assertEqual(check(struct.pack('<%dQ'%WORDS,*x),c)['status'],
                                 'STRUCTURE_VALID')
        for initial in (earliest+1, latest+1, (1<<64)-1):
            x = w.copy(); x[7] = initial
            with self.subTest(initial=initial), self.assertRaisesRegex(
                    ValueError, 'capture precedes initialization counter'):
                check(struct.pack('<%dQ'%WORDS,*x),c)
        # Earliest sample need not be on CPU1; cross-CPU ordering is not
        # serialized, but every reference capture follows initialization.
        x = w.copy(); x[7] = earliest
        e = 64+4*ROW+32
        x[e+1] = earliest-1
        with self.assertRaisesRegex(ValueError, 'capture precedes initialization counter'):
            check(struct.pack('<%dQ'%WORDS,*x),c)

    def test_reference_producer_terminal_and_slot_custody(self):
        w, c = fixture()
        def verify(words):
            return check(struct.pack('<%dQ' % WORDS, *words), c)
        for cpu in range(3):
            a = 64 + 2*cpu*ROW
            b = a + ROW
            for kind in ('parity', 'gap', 'slot_order', 'uncaptured_final'):
                x = w.copy()
                if kind == 'parity':
                    x[a+8] = 16
                elif kind == 'gap':
                    x[b+8] = 256
                elif kind == 'slot_order':
                    x[a+32:a+32+EVENT], x[a+32+EVENT:a+32+2*EVENT] = (
                        x[a+32+EVENT:a+32+2*EVENT], x[a+32:a+32+EVENT])
                else:
                    x[a+8], x[b+8] = 17, 18
                with self.subTest(cpu=cpu, kind=kind), self.assertRaises(ValueError):
                    verify(x)
        # One context may complete its captures early and then execute
        # uncaptured turns while the other finishes. Only the globally
        # last turn must be captured, and it may belong to either context.
        for final_local in (0, 1):
            x = w.copy()
            a, b = 64, 64+ROW
            last = (a,b)[final_local]
            turn = 19+final_local
            x[a+8], x[b+8] = (turn,turn-1) if final_local==0 else (turn-1,turn)
            e = last+32+7*EVENT
            x[e:e+3] = [turn,100+turn*10,105+turn*10]
            x[e+6] = turn-1
            self.assertEqual(verify(x)['status'], 'STRUCTURE_VALID')

    def test_no_zero_fresh_claim_or_fault_as_svc(self):
        w,c = fixture()
        for at,value in [(64+6,0),(64+4,0),(64+32+8+36,8),
                         (64+32+4*EVENT+8+34,0x24<<26), (64+32+6,999)]:
            x=copy.copy(w);x[at]=value
            with self.subTest(at=at), self.assertRaises(ValueError):
                check(struct.pack('<%dQ'%WORDS,*x),c)

    def test_identity_roots_and_reserved_are_strict(self):
        w,c=fixture()
        for at,value in [(8,0),(64+ROW+3,w[64+3]),(63,1),(64+31,1),(64+32+7,0)]:
            x=copy.copy(w);x[at]=value
            with self.subTest(at=at),self.assertRaises(ValueError):
                check(struct.pack('<%dQ'%WORDS,*x),c)


if __name__=='__main__': unittest.main()
