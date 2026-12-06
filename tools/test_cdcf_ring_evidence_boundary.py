import pathlib
import tempfile
import unittest
from verify_cdcf_devices import check_accepted_ring as check, rng_completions as completions, EVENT_IDX as event

def ring(mode='native', size=16, addresses=(0x40000000,0x40001000,0x40002000)):
    words=[(0x70,0),(0x30,0),(0x70,3),(0x24,0),(0x20,event if mode=='linux-event-idx' else 0),(0x24,1),(0x20,1),(0x70,11),(0x30,0),(0x38,size)]
    for offset,address in zip((0x80,0x90,0xa0),addresses):
        words.extend([(offset,address & 0xffffffff),(offset+4,address>>32)])
    return words+[(0x44,1),(0x70,15),(0x50,0),(0x70,0),(0x30,0)]

def before(w,at,x):
    i=w.index(at); return w[:i]+[x]+w[i:]

class Test(unittest.TestCase):
    def test_valid(self):
        for mode in ('native','linux-event-idx'):
            for size in (2,4,8,16):
                with self.subTest(mode=mode,size=size): check(ring(mode,size),mode)
        check(ring(addresses=(0x40000000,0x40000100,0x40000124)), 'native')
    def test_invalid(self):
        w=ring()
        cases={
            'overlap': ring(addresses=(0x40000000,0x40000004,0x40002000)),
            'misaligned_desc': ring(addresses=(0x40000001,0x40001000,0x40002000)),
            'misaligned_avail': ring(addresses=(0x40000000,0x40001001,0x40002000)),
            'misaligned_used': ring(addresses=(0x40000000,0x40001000,0x40002002)),
            'size_three': ring(size=3), 'size_zero':ring(size=0), 'size_too_large':ring(size=65536),
            'active_queue_change': before(w,(0x50,0),(0x30,1)),
            'early_enable': before(w,(0x38,16),(0x44,1)),
            'repeated_address': before(w,(0x44,1),(0x80,0x40003000)),
            'before_selection': before(w,(0x70,11),(0x38,16)),
            'late_feature': [x for x in w if x!=(0x20,1)][:],
            'late_notify': w+[(0x50,0)],
            'wrong_doorbell': [((0x50,1) if x==(0x50,0) else x) for x in w],
            'config_before_selection': w[:w.index((0x70,11))+1]+[(0x38,16)]+w[w.index((0x70,11))+1:],
            'extent_overflow':ring(addresses=((1<<64)-16,0x40001000,0x40002000)),
            'same_address':ring(addresses=(0x40000000,0x40000000,0x40002000)),
        }
        cases['late_feature']=before(cases['late_feature'],(0x44,1),(0x20,1))
        for name,rows in cases.items():
            with self.subTest(case=name),self.assertRaises(ValueError): check(rows,'native')
        with self.subTest(case="event_idx_tail_overlap"), self.assertRaises(ValueError):
            check(ring('linux-event-idx',addresses=(0x40000000,0x40000100,0x40000124)),'linux-event-idx')
    def test_port_requires_both_activations_valid(self):
        good=ring()
        bad=ring(addresses=(0x40000000,0x40000004,0x40002000))
        check(good+good, 'port-rust-rng')
        for writes in (bad+good, good+bad, good):
            with self.subTest(writes=len(writes)),self.assertRaises(ValueError):
                check(writes, 'port-rust-rng')
    def test_completion_epoch(self):
        def status(n): return f"memory_region_ops_write cpu 0 mr 0xee addr 0xa003a70 value {n:#x} size 4 name 'virtio-mmio'\n"
        pop='virtio_rng_popped rng 0xee: elem popped\n'; push='virtio_rng_pushed rng 0xee: 8 bytes pushed\n'
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'trace'
            for label, trace, expected, minimum in (
                ('complete', status(15)+pop+push+status(0), [8], (1,)),
                ('stale', status(15)+pop+push+pop+status(0)+status(15)+push, None, (1,1)),
                ('fresh_after_reset', status(15)+pop+push+pop+status(0)+status(15)+pop+push+status(0), [8,8], (1,1)),
                ('missing_second_completion', status(15)+pop+push+status(0)+status(15)+status(0), None, (1,1)),
            ):
                with self.subTest(case=label):
                    path.write_text(trace)
                    if expected is None:
                        with self.assertRaises(ValueError):
                            completions(path, 0xa003a00, rejected=False, epoch_minimum=minimum)
                    else:
                        self.assertEqual(completions(path, 0xa003a00, rejected=False, epoch_minimum=minimum), expected)


if __name__ == "__main__":
    unittest.main()
