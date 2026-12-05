//! Byte transfers within a bounded ring. Callers own capacity and readiness.

const WORD: usize = core::mem::size_of::<usize>();

#[inline]
pub(super) fn read_and_clear<const N: usize>(bytes: &mut [u8; N], start: usize, out: &mut [u8]) {
    // Avoid bulk-copy setup for a terminal byte or a short IPC header.
    if out.len() <= WORD {
        if out.len() == WORD
            && let Some(word) = bytes[start..].first_chunk_mut::<WORD>()
        {
            out.copy_from_slice(&core::mem::take(word));
        } else {
            for (i, byte) in out.iter_mut().enumerate() {
                *byte = core::mem::take(&mut bytes[(start + i) % N]);
            }
        }
        return;
    }
    let first = out.len().min(N - start);
    out[..first].copy_from_slice(&bytes[start..start + first]);
    bytes[start..start + first].fill(0);
    let rest = out.len() - first;
    if rest != 0 {
        out[first..].copy_from_slice(&bytes[..rest]);
        bytes[..rest].fill(0);
    }
}

#[inline]
pub(super) fn write<const N: usize>(bytes: &mut [u8; N], start: usize, data: &[u8]) {
    if data.len() <= WORD {
        if data.len() == WORD
            && let Some(word) = bytes[start..].first_chunk_mut::<WORD>()
        {
            word.copy_from_slice(data);
        } else {
            for (i, &byte) in data.iter().enumerate() {
                bytes[(start + i) % N] = byte;
            }
        }
        return;
    }
    let first = data.len().min(N - start);
    bytes[start..start + first].copy_from_slice(&data[..first]);
    if first < data.len() {
        bytes[..data.len() - first].copy_from_slice(&data[first..]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_wrap_copies_and_scrubs_exactly_the_consumed_slots() {
        const SIZE: usize = 17;
        let message = *b"0123456789abcdefg";
        for start in 0..SIZE {
            for count in 0..=SIZE {
                let mut bytes = [0xaa; SIZE];
                let mut out = [0xbb; SIZE];
                write(&mut bytes, start, &message[..count]);
                let mut expected = [0xaa; SIZE];
                for i in 0..count {
                    expected[(start + i) % SIZE] = message[i];
                }
                assert_eq!(bytes, expected);
                read_and_clear(&mut bytes, start, &mut out[..count]);
                assert_eq!(&out[..count], &message[..count]);
                assert!(out[count..].iter().all(|&byte| byte == 0xbb));
                for i in 0..count {
                    expected[(start + i) % SIZE] = 0;
                }
                assert_eq!(bytes, expected);
            }
        }
    }
}
