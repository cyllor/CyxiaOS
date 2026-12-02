//! Scalar SHA-256 for the freestanding role probes.
//! No allocator, hardware privilege or external crypto service.
#[allow(dead_code)]
pub(super) fn record_digest(record: &[u8; 128]) -> [u8; 32] {
    let mut preimage = [0; 108];
    preimage[..12].copy_from_slice(b"CYX/AUDIT/v2");
    preimage[12..].copy_from_slice(&record[..96]);
    sha256(&preimage)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_and_shared_prefix_match_independent_sha256_vectors() {
        const INPUT: [u8; 408] = {
            let mut bytes = [0; 408];
            let mut i = 0;
            while i < bytes.len() {
                bytes[i] = (i as u8).wrapping_mul(29).wrapping_add(7);
                i += 1;
            }
            bytes
        };
        const PREFIX: Sha256Prefix = Sha256Prefix::new(INPUT.first_chunk::<64>().unwrap());
        for (len, expected) in [
            (
                0,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                55,
                "90049a7259f123e69f1cea2403d496ffa7b647cd45ea9f4487dd778f9578b246",
            ),
            (
                56,
                "40f60a3a579d89962bdffdbc476f9bd0d9a28231f4b65711c902127841d298e2",
            ),
            (
                63,
                "bfb702913b0eabf76eb88475599bd4932114c08fce4e205593d6b7a34eb85a2e",
            ),
            (
                64,
                "e7a402f6bfefa6ff48bc1fe1bb5b77e5c9c24ca9185937a8cf07a8fdaf2424f0",
            ),
            (
                65,
                "d1c3eeb9bcf3d1593eaddd2664f0adb6f4a9c0dc048012780e4b098d4c0aaca8",
            ),
            (
                212,
                "0919e6b86e95332b4ed4bbf71ff071d7d51c7273b9a023b0cd5df0053a31ce96",
            ),
            (
                403,
                "77480a5cf7b79e083d6c7a2ab7523f94b4af8b9dddea25ac059e64bf9b42215c",
            ),
            (
                408,
                "ba489eb840c98812e7035f92dab62dd9337228c155f4bc64c775b800df3b1557",
            ),
        ] {
            let mut check = [0; 32];
            for (i, byte) in check.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&expected[2 * i..2 * i + 2], 16).unwrap();
            }
            assert_eq!(sha256(&INPUT[..len]), check, "{len}");
            if len >= 64 {
                assert_eq!(PREFIX.digest(&INPUT[64..len]), check, "{len}, with prefix");
            }
        }
    }
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const INITIAL: [u32; 8] = [
    0x6a09e667u32,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
    0x510e527f,
    0x9b05688c,
    0x1f83d9ab,
    0x5be0cd19,
];

/// Chaining state after one exact shared 64-byte block, before padding.
#[allow(dead_code)] // Only the signed controller currently has a shared prefix.
pub(super) struct Sha256Prefix([u32; 8]);

#[allow(dead_code)]
impl Sha256Prefix {
    pub(super) const fn new(block: &[u8; 64]) -> Self {
        Self(compress(INITIAL, block))
    }

    pub(super) fn digest(&self, remaining: &[u8]) -> [u8; 32] {
        digest_remainder(self.0, 64, remaining)
    }
}

pub(super) fn sha256(bytes: &[u8]) -> [u8; 32] {
    digest_remainder(INITIAL, 0, bytes)
}

fn digest_remainder(mut state: [u32; 8], prefix_bytes: u64, bytes: &[u8]) -> [u8; 32] {
    let (blocks, tail) = bytes.as_chunks::<64>();
    for block in blocks {
        state = compress(state, block);
    }
    let mut pad = [0; 64];
    pad[..tail.len()].copy_from_slice(tail);
    pad[tail.len()] = 0x80;
    if tail.len() > 55 {
        state = compress(state, &pad);
        pad = [0; 64];
    }
    pad[56..].copy_from_slice(&((prefix_bytes + bytes.len() as u64) * 8).to_be_bytes());
    state = compress(state, &pad);

    let mut out = [0; 32];
    for (dst, v) in out.chunks_exact_mut(4).zip(state) {
        dst.copy_from_slice(&v.to_be_bytes());
    }
    out
}

const fn compress(mut state: [u32; 8], block: &[u8; 64]) -> [u32; 8] {
    // The next message word depends only on the last 16. Keep them in
    // place and overwrite the oldest after reading all four inputs.
    let mut words = [0u32; 16];
    let mut i = 0;
    while i < 16 {
        let byte = i * 4;
        words[i] = u32::from_be_bytes([
            block[byte],
            block[byte + 1],
            block[byte + 2],
            block[byte + 3],
        ]);
        i += 1;
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;

    macro_rules! round {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $k:expr, $word:expr) => {{
            let message_word = $word;
            let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
            let choose = $g ^ ($e & ($f ^ $g));
            let t1 = $h
                .wrapping_add(s1)
                .wrapping_add(choose)
                .wrapping_add(K[$k])
                .wrapping_add(message_word);
            let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
            let majority = ($a & $b) | (($a | $b) & $c);
            $d = $d.wrapping_add(t1);
            $h = t1.wrapping_add(s0).wrapping_add(majority);
        }};
    }
    macro_rules! initial_word {
        ($round:expr) => {
            words[$round]
        };
    }
    macro_rules! extended_word {
        ($round:expr) => {{
            let slot = $round & 15;
            let x = words[(slot + 1) & 15];
            let y = words[(slot + 14) & 15];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            let v = words[slot]
                .wrapping_add(s0)
                .wrapping_add(words[(slot + 9) & 15])
                .wrapping_add(s1);
            words[slot] = v;
            v
        }};
    }
    // Rotate the working roles between rounds. After eight they are back
    // to their original positions, without copying an eight-word state.
    macro_rules! eight_rounds {
        ($i:expr, $word:ident) => {{
            round!(a, b, c, d, e, f, g, h, $i, $word!($i));
            round!(h, a, b, c, d, e, f, g, $i + 1, $word!($i + 1));
            round!(g, h, a, b, c, d, e, f, $i + 2, $word!($i + 2));
            round!(f, g, h, a, b, c, d, e, $i + 3, $word!($i + 3));
            round!(e, f, g, h, a, b, c, d, $i + 4, $word!($i + 4));
            round!(d, e, f, g, h, a, b, c, $i + 5, $word!($i + 5));
            round!(c, d, e, f, g, h, a, b, $i + 6, $word!($i + 6));
            round!(b, c, d, e, f, g, h, a, $i + 7, $word!($i + 7));
        }};
    }
    eight_rounds!(0, initial_word);
    eight_rounds!(8, initial_word);
    while i < 64 {
        eight_rounds!(i, extended_word);
        i += 8;
    }
    let result = [a, b, c, d, e, f, g, h];
    let mut lane = 0;
    while lane < 8 {
        state[lane] = state[lane].wrapping_add(result[lane]);
        lane += 1;
    }
    state
}
