// SPDX-License-Identifier: BSD-3-Clause
//! Pinned Linux split-ring event-index semantics. The offline reference and
//! redistribution notice are in `compat/linux-v6.6/virtio_ring.h`.

/// Whether advancing a 16-bit producer index crossed the requested event.
/// Each batch advances fewer than 65536 entries. The old index is included
/// and the new one is excluded, including across the 0xffff to zero wrap.
pub(crate) fn vring_need_event(event: u16, new: u16, old: u16) -> bool {
    event.wrapping_sub(old) < new.wrapping_sub(old)
}
