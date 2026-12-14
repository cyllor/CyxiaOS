//! Lossless storage for the existing page mapping, never a second owner.
//!
//! Full Mapping values remain the interface used by the VM, JIT and ledger
//! operations. Dynamic SDK/browser builds compact the retained per-page record.
//! Reading a value decodes its original bytes; it performs no ledger lookup,
//! reference change, allocation or permission decision.
use super::{Frame, Mapping, PageState};

// The V4 image and group arena have checked 4 KiB frames below 4 GiB.
// Preserve the full address in other profiles, including the dynamic SDK.
#[cfg(any(feature = "v0303-browser-image-trial", feature = "v0303-group-arena-trial"))]
pub(super) type StoredMapping = super::compact::StoredMapping;

#[cfg(all(
    any(feature = "v0303-dynamic-runtime-trial", feature = "v0303-browser-runtime-trial"),
    not(any(feature = "v0303-browser-image-trial", feature = "v0303-group-arena-trial"))
))]
#[derive(Clone, Copy)]
pub(super) struct StoredMapping {
    handle: cyxia_kernel_core::frame_meta_v0199::StoredHandle,
    address: [u8; 8],
    flags: u8,
}

#[cfg(not(any(
    feature = "v0303-dynamic-runtime-trial",
    feature = "v0303-browser-runtime-trial",
    feature = "v0303-browser-image-trial",
    feature = "v0303-group-arena-trial"
)))]
pub(super) type StoredMapping = Mapping;

#[cfg(all(
    any(feature = "v0303-dynamic-runtime-trial", feature = "v0303-browser-runtime-trial"),
    not(any(feature = "v0303-browser-image-trial", feature = "v0303-group-arena-trial"))
))]
const _: () = assert!(core::mem::size_of::<Option<StoredMapping>>() == 40);

#[cfg(all(
    any(feature = "v0303-dynamic-runtime-trial", feature = "v0303-browser-runtime-trial"),
    not(any(feature = "v0303-browser-image-trial", feature = "v0303-group-arena-trial"))
))]
impl From<Mapping> for StoredMapping {
    fn from(mapping: Mapping) -> Self {
        Self {
            handle: mapping.frame.handle.into(),
            address: mapping.frame.address.to_le_bytes(),
            flags: u8::from(mapping.owned)
                | (u8::from(mapping.shared) << 1)
                | (u8::from(mapping.write) << 2)
                | (u8::from(mapping.execute) << 3)
                | (u8::from(mapping.present) << 4),
        }
    }
}

#[cfg(all(
    any(feature = "v0303-dynamic-runtime-trial", feature = "v0303-browser-runtime-trial"),
    not(any(feature = "v0303-browser-image-trial", feature = "v0303-group-arena-trial"))
))]
impl From<StoredMapping> for Mapping {
    fn from(stored: StoredMapping) -> Self {
        Self {
            frame: Frame {
                handle: stored.handle.into(),
                address: u64::from_le_bytes(stored.address),
            },
            owned: stored.flags & 1 != 0,
            shared: stored.flags & 2 != 0,
            write: stored.flags & 4 != 0,
            execute: stored.flags & 8 != 0,
            present: stored.flags & 16 != 0,
        }
    }
}

impl PageState {
    #[inline]
    pub(super) fn mapping(&self) -> Option<Mapping> {
        self.mapping_record.map(Into::into)
    }

    #[inline]
    pub(super) fn set_mapping(&mut self, mapping: Option<Mapping>) {
        self.mapping_record = mapping.map(Into::into);
    }
}
