//! Bounded adapter for immutable, separately pinned FILE extents.
//!
//! The caller authenticates the logical digest and ordered extent identities,
//! keeps every pin live and owns cancellation. No part can cross a G1 file.
//! On Pending, keep the same underlying request and never publish a partial
//! result, including for a metadata read spanning two files.

use super::{AsyncSource, Identity, READ_BYTES, ReadError, ReadStatus};

pub const EXTENT_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_EXTENTS: usize = 128;

pub struct Segmented<'a, S> {
    logical: Identity,
    expected: &'a [Identity],
    extents: &'a mut [S],
    request: Option<(u64, usize)>,
    ready: usize,
    staging: [u8; READ_BYTES],
    failed: bool,
}

impl<'a, S: AsyncSource> Segmented<'a, S> {
    pub fn new(
        logical: Identity,
        expected: &'a [Identity],
        extents: &'a mut [S],
    ) -> Result<Self, ReadError> {
        if logical.generation == 0
            || logical.digest == [0; 32]
            || logical.bytes == 0
            || expected.len() != extents.len()
            || expected.len() > MAX_EXTENTS
            || logical.bytes.div_ceil(EXTENT_BYTES) != expected.len() as u64
        {
            return Err(ReadError::Denied);
        }
        for (i, (id, source)) in expected.iter().zip(extents.iter()).enumerate() {
            if id.generation == 0
                || id.digest == [0; 32]
                || source.identity() != *id
                || id.bytes != (logical.bytes - i as u64 * EXTENT_BYTES).min(EXTENT_BYTES)
            {
                return Err(ReadError::Denied);
            }
        }
        Ok(Self {
            logical,
            expected,
            extents,
            request: None,
            ready: 0,
            staging: [0; READ_BYTES],
            failed: false,
        })
    }

    fn fail(&mut self, error: ReadError) -> Result<ReadStatus, ReadError> {
        self.staging.fill(0);
        self.failed = true;
        Err(error)
    }
}

impl<S: AsyncSource> AsyncSource for Segmented<'_, S> {
    fn identity(&self) -> Identity {
        self.logical
    }

    fn poll_read_exact_at(&mut self, offset: u64, out: &mut [u8]) -> Result<ReadStatus, ReadError> {
        let request = (offset, out.len());
        if self.failed
            || out.is_empty()
            || out.len() > READ_BYTES
            || self.request.is_some_and(|pending| pending != request)
            || offset
                .checked_add(out.len() as u64)
                .is_none_or(|end| end > self.logical.bytes)
        {
            return Err(ReadError::Denied);
        }
        self.request = Some(request);
        let cursor = offset + self.ready as u64;
        let index = (cursor / EXTENT_BYTES) as usize;
        let local = cursor % EXTENT_BYTES;
        let size = (out.len() - self.ready).min((EXTENT_BYTES - local) as usize);
        let end = self.ready + size;
        if self.extents[index].identity() != self.expected[index] {
            return self.fail(ReadError::Denied);
        }
        match self.extents[index].poll_read_exact_at(local, &mut self.staging[self.ready..end]) {
            Ok(ReadStatus::Pending) => return Ok(ReadStatus::Pending),
            Err(error) => return self.fail(error),
            Ok(ReadStatus::Complete) => {}
        }
        // At most two extents are involved. Recheck the first one as well
        // after the second ACK, before exposing any of the combined bytes.
        for part in (offset / EXTENT_BYTES) as usize..=index {
            if self.extents[part].identity() != self.expected[part] {
                return self.fail(ReadError::Denied);
            }
        }
        if end != out.len() {
            self.ready = end;
            return Ok(ReadStatus::Pending);
        }
        out.copy_from_slice(&self.staging[..end]);
        self.staging[..end].fill(0);
        self.request = None;
        self.ready = 0;
        Ok(ReadStatus::Complete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Part {
        id: Identity,
        calls: usize,
    }
    impl AsyncSource for Part {
        fn identity(&self) -> Identity {
            self.id
        }
        fn poll_read_exact_at(
            &mut self,
            offset: u64,
            out: &mut [u8],
        ) -> Result<ReadStatus, ReadError> {
            assert!(offset + out.len() as u64 <= self.id.bytes);
            self.calls += 1;
            if self.calls == 1 {
                return Ok(ReadStatus::Pending);
            }
            out.fill(self.id.digest[0]);
            Ok(ReadStatus::Complete)
        }
    }
    fn id(n: u8, bytes: u64) -> Identity {
        Identity {
            digest: [n; 32],
            generation: 1,
            bytes,
        }
    }
    #[test]
    fn split_read_preserves_pending_and_custody() {
        let ids = [id(1, EXTENT_BYTES), id(2, 31)];
        let mut parts = ids.map(|id| Part { id, calls: 0 });
        let mut input = Segmented::new(id(3, EXTENT_BYTES + 31), &ids, &mut parts).unwrap();
        let mut out = [7; 32];
        for _ in 0..3 {
            assert_eq!(
                input.poll_read_exact_at(EXTENT_BYTES - 1, &mut out),
                Ok(ReadStatus::Pending)
            );
            assert_eq!(out, [7; 32]);
            assert_eq!(
                input.poll_read_exact_at(0, &mut out),
                Err(ReadError::Denied)
            );
        }
        assert_eq!(
            input.poll_read_exact_at(EXTENT_BYTES - 1, &mut out),
            Ok(ReadStatus::Complete)
        );
        assert_eq!(out[0], 1);
        assert_eq!(out[1..], [2; 31]);
        assert_eq!(parts.map(|p| p.calls), [2, 2]);
    }
    #[test]
    fn extent_changes_and_truncation_never_publish_partial_data() {
        let ids = [id(1, EXTENT_BYTES), id(2, 31)];
        let mut parts = ids.map(|id| Part { id, calls: 1 });
        assert!(Segmented::new(id(3, EXTENT_BYTES + 32), &ids, &mut parts).is_err());
        let mut input = Segmented::new(id(3, EXTENT_BYTES + 31), &ids, &mut parts).unwrap();
        let mut out = [7; 32];
        for offset in [u64::MAX, EXTENT_BYTES] {
            assert_eq!(
                input.poll_read_exact_at(offset, &mut out),
                Err(ReadError::Denied)
            );
        }
        assert_eq!(
            input.poll_read_exact_at(EXTENT_BYTES - 1, &mut out),
            Ok(ReadStatus::Pending)
        );
        input.extents[0].id.generation += 1;
        assert_eq!(
            input.poll_read_exact_at(EXTENT_BYTES - 1, &mut out),
            Err(ReadError::Denied)
        );
        assert_eq!(out, [7; 32]);
        assert_eq!(
            input.poll_read_exact_at(0, &mut out),
            Err(ReadError::Denied)
        );
    }
}
