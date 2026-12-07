"""Differential nonblocking reads with the original, offline Linux v6.6 functions."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
DONOR = ROOT / 'crates/driver-virtio/compat/port-rust-rng-v6.6'


class PortRng(unittest.TestCase):
    def test_original_copy_and_read_against_native_driver(self):
        raw = (DONOR / 'virtio-rng.c').read_bytes()
        profile = json.loads((DONOR / 'profile.json').read_text())
        self.assertEqual(hashlib.sha256(raw).hexdigest(), profile['upstream_sha256'])
        source = raw.decode()
        functions = []
        for prefix in ('static unsigned int copy_data(', 'static int virtio_read('):
            start = source.index(prefix)
            functions.append(source[start:source.index('\n}', start) + 2])
        # Only the synchronous data stream is compared here. The Rust test
        # drives a real descriptor ring; the C fixture supplies named completions.
        fixture = '''
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <stdbool.h>
struct hwrng { void *priv; };
struct virtrng_info { bool hwrng_removed; unsigned data_avail, data_idx; unsigned char data[64]; int have_data; };
#define min_t(type, a, b) ((type)(a) < (type)(b) ? (type)(a) : (type)(b))
#define smp_load_acquire(p) (*(p))
static void request_entropy(struct virtrng_info *v) { v->data_idx = 0; }
static int wait_for_completion_killable(int *c) { (void)c; return -EINTR; }
'''
        invoke = '''
int main(void) {
    struct virtrng_info v = {0};
    struct hwrng rng = { &v };
    int cases[][3] = {{0,0,4},{11,7,3},{0,0,9},{0,0,0},{30,64,64}};
    for (unsigned i=0; i<sizeof cases/sizeof cases[0]; ++i) {
        if (cases[i][1]) {
            if (v.data_avail != 0) return 1;
            v.data_avail = cases[i][1];
            for (unsigned j=0;j<v.data_avail;++j) v.data[j]=cases[i][0]+j;
        }
        unsigned char out[64];
        int n = virtio_read(&rng, out, cases[i][2], false);
        printf("PORT_VECTOR %d ", n);
        for (int j=0;j<n;++j) printf("%02x", out[j]);
        puts("");
    }
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            (work / 'read.c').write_text(fixture + '\n'.join(functions) + invoke)
            subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O2', 'read.c', '-o', 'oracle'],
                           cwd=work, check=True, timeout=30)
            reference = subprocess.check_output([work / 'oracle'], text=True, timeout=10)
        # Capture per-test stdout in libtest and display it after the tests finish.
        # Live --nocapture output can share a line with another test's status.
        driver = subprocess.run(
            ['cargo', 'test', '--offline', '--locked', '-p', 'cyxia-driver-virtio', '--features',
             'port-rust-rng', '--test', 'port_rng', '--', '--show-output'], cwd=ROOT,
            text=True, capture_output=True)
        diagnostic = f"Cargo stdout:\n{driver.stdout}\nCargo stderr:\n{driver.stderr}"
        self.assertEqual(driver.returncode, 0, diagnostic)
        self.assertEqual([s.rstrip() for s in reference.splitlines()],
                         [s.rstrip() for s in driver.stdout.splitlines() if s.startswith('PORT_VECTOR ')],
                         diagnostic)


if __name__ == '__main__':
    unittest.main()
