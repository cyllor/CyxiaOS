"""Compare the compiled Rust adapter with the original, pinned Linux helper."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PROFILE = ROOT / 'crates/driver-virtio/compat/linux-v6.6'


class LinuxRingSemantics(unittest.TestCase):
    def test_event_threshold_at_every_index_including_wrap(self):
        profile = json.loads((PROFILE / 'profile.json').read_text())
        header = (PROFILE / 'virtio_ring.h').read_bytes()
        self.assertEqual(hashlib.sha256(header).hexdigest(), profile['upstream_sha256'])
        source = header.decode()
        first = source.index('static inline int vring_need_event(')
        end = source.index('\n}', first) + 2
        reference = source[first:end]
        # Compile just the listed upstream pure function. No host Linux
        # headers, kernel module, or FFI are needed by the native image.
        oracle = '''#include <stdint.h>
#include <stdio.h>
typedef uint16_t __u16;
''' + reference + '''
int main(void) {
    unsigned char a[6];
    while (fread(a, 1, 6, stdin) == 6) {
        int result = vring_need_event(a[0] | a[1] << 8, a[2] | a[3] << 8, a[4] | a[5] << 8);
        if (putchar(result) == EOF) return 1;
    }
    return ferror(stdin) || fflush(stdout) == EOF;
}
'''
        adapter = ROOT / profile['implementation']
        rust = '#[path=' + json.dumps(str(adapter)) + '] mod linux_ring;\n' + '''
use std::io::{Read, Write};
fn main() {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let result: Vec<_> = input.chunks_exact(6).map(|a| {
        let u = |i: usize| u16::from_le_bytes([a[i], a[i+1]]);
        u8::from(linux_ring::vring_need_event(u(0), u(2), u(4)))
    }).collect();
    std::io::stdout().write_all(&result).unwrap();
}
'''
        vectors = bytearray()
        for old in range(65536):
            for delta in (0, 1, 8, 32768, 65535):
                new = (old + delta) & 0xffff
                for event in (old - 1, old, new - 1, new):
                    vectors.extend(struct.pack('<HHH', event & 0xffff, new, old))
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            (work / 'oracle.c').write_text(oracle)
            (work / 'adapter.rs').write_text(rust)
            subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-O2', 'oracle.c', '-o', 'oracle'],
                           cwd=work, check=True)
            subprocess.run(['rustc', '--edition=2024', '-O', 'adapter.rs', '-o', 'adapter'],
                           cwd=work, check=True)
            expected, actual = (subprocess.run([work / binary], input=vectors, capture_output=True,
                                               check=True).stdout for binary in ('oracle', 'adapter'))
        self.assertEqual(len(expected), 65536 * 5 * 4)
        self.assertEqual(expected[:8], bytes([0, 0, 0, 0, 0, 1, 1, 0]))
        self.assertEqual(actual, expected)


if __name__ == '__main__':
    unittest.main()
