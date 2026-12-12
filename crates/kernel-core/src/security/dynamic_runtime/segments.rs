//! Canonical read-only FILE layout. Every ordinal has a separate signed
//! grant. Only the final inode may be short. No physical offset is trusted
//! as a logical verification cursor.

use super::{MAX_CONTAINER_BYTES as PART, MAX_PARTS, PAGE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    bytes: u64,
}

impl Layout {
    pub fn new(parts: usize, tail: u64) -> Option<Self> {
        if !(2..=MAX_PARTS).contains(&parts)
            || !(1..=PART).contains(&tail)
            || !tail.is_multiple_of(PAGE)
        {
            return None;
        }
        Some(Self {
            bytes: (parts as u64 - 1) * PART + tail,
        })
    }

    pub const fn bytes(self) -> u64 {
        self.bytes
    }

    pub fn size(self, inode: u16) -> Option<u64> {
        let start = u64::from(inode.checked_sub(1)?) * PART;
        (start < self.bytes).then(|| (self.bytes - start).min(PART))
    }

    pub fn locate(self, logical: u64, len: usize) -> Option<(u16, u64, usize)> {
        if len == 0 || logical.checked_add(len as u64)? > self.bytes {
            return None;
        }
        let offset = logical % PART;
        Some((
            (logical / PART + 1) as u16,
            offset,
            len.min((PART - offset) as usize),
        ))
    }

    pub fn logical(self, inode: u16, offset: u64) -> Option<u64> {
        if offset >= self.size(inode)? {
            return None;
        }
        Some((u64::from(inode) - 1) * PART + offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_without_aliasing_at_every_boundary() {
        for n in 2..=MAX_PARTS {
            for tail in [PAGE, PART] {
                let layout = Layout::new(n, tail).unwrap();
                assert_eq!(layout.size(n as u16), Some(tail));
                assert_eq!(layout.size(0), None);
                assert_eq!(layout.size(n as u16 + 1), None);
                for i in 1..n as u16 {
                    let boundary = u64::from(i) * PART;
                    for rem in 1..=256 {
                        let start = boundary - rem;
                        assert_eq!(
                            layout.locate(start, 256),
                            Some((i, PART - rem, rem as usize))
                        );
                        assert_eq!(layout.logical(i, PART - rem), Some(start));
                        assert_eq!(layout.logical(i, PART), None);
                        assert_eq!(layout.logical(i + 1, 0), Some(boundary));
                        assert_eq!(layout.locate(boundary, 1), Some((i + 1, 0, 1)));
                    }
                }
                assert!(layout.locate(layout.bytes() - 1, 2).is_none());
                assert!(layout.locate(0, 0).is_none());
                assert!(layout.locate(u64::MAX, 1).is_none());
                assert!(layout.logical(n as u16, tail).is_none());
            }
        }
    }

    #[test]
    fn rejects_empty_unaligned_or_excess_authority() {
        for count in [0, 1, MAX_PARTS + 1, usize::MAX] {
            assert_eq!(Layout::new(count, PAGE), None);
        }
        for tail in [0, PAGE - 1, PAGE + 1, PART + PAGE, u64::MAX] {
            assert_eq!(Layout::new(2, tail), None);
        }
    }
}
