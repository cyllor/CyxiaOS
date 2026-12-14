//! Lossless storage for existing page obligations, never a second owner.
//!
//! Full Mapping values remain the interface used by the VM, JIT and ledger
//! operations. V2 capacity and dynamic builds compact the retained per-page record.
//! Reading a value decodes its original bytes; it performs no ledger lookup,
//! reference change, allocation or permission decision.
use super::{Frame, Handle, Mapping, PageState, PendingFrames};
use cyxia_kernel_core::security::Error as SvcError;

// The V4 image and group arena have checked 4 KiB frames below 4 GiB.
// Preserve the full address in other profiles, including the dynamic SDK.
#[cfg(any(feature = "v0303-browser-image-trial", feature = "v0303-group-arena-trial"))]
pub(super) type StoredMapping = super::compact::StoredMapping;

#[cfg(all(
    any(
        feature = "v0303-browser-capacity-trial",
        feature = "v0303-dynamic-runtime-trial",
        feature = "v0303-browser-runtime-trial"
    ),
    not(any(feature = "v0303-browser-image-trial", feature = "v0303-group-arena-trial"))
))]
#[derive(Clone, Copy)]
pub(super) struct StoredMapping {
    handle: cyxia_kernel_core::frame_meta_v0199::StoredHandle,
    address: [u8; 8],
    flags: u8,
}

#[cfg(not(any(
    feature = "v0303-browser-capacity-trial",
    feature = "v0303-dynamic-runtime-trial",
    feature = "v0303-browser-runtime-trial",
    feature = "v0303-browser-image-trial",
    feature = "v0303-group-arena-trial"
)))]
pub(super) type StoredMapping = Mapping;

#[cfg(all(
    any(
        feature = "v0303-browser-capacity-trial",
        feature = "v0303-dynamic-runtime-trial",
        feature = "v0303-browser-runtime-trial"
    ),
    not(any(feature = "v0303-browser-image-trial", feature = "v0303-group-arena-trial"))
))]
const _: () = assert!(core::mem::size_of::<Option<StoredMapping>>() == 40);

#[cfg(all(
    any(
        feature = "v0303-browser-capacity-trial",
        feature = "v0303-dynamic-runtime-trial",
        feature = "v0303-browser-runtime-trial"
    ),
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
    any(
        feature = "v0303-browser-capacity-trial",
        feature = "v0303-dynamic-runtime-trial",
        feature = "v0303-browser-runtime-trial"
    ),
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

#[cfg(not(all(
    any(feature = "v0303-dynamic-runtime-trial", feature = "v0303-browser-runtime-trial"),
    not(any(
        feature = "v0303-browser-image-trial",
        feature = "v0303-native-fork-vm-trial"
    ))
)))]
impl PageState {
    #[inline]
    pub(super) fn mapping(&self) -> Option<Mapping> {
        self.mapping_record.map(Into::into)
    }

    #[inline]
    pub(super) fn set_mapping(&mut self, mapping: Option<Mapping>) {
        self.mapping_record = mapping.map(Into::into);
    }

    pub(super) fn has_reserved(&self) -> bool {
        self.reserved.is_some()
    }

    pub(super) fn reserved_handle(
        &self,
        pending: &PendingFrames,
    ) -> Result<Option<Handle>, SvcError> {
        self.reserved.map(|frame| pending.handle(frame)).transpose()
    }

    pub(super) fn hold_reserved(&mut self, frame: Frame, pending: &mut PendingFrames) {
        self.reserved = Some(pending.hold(frame));
    }

    pub(super) fn clear_reserved(&mut self, pending: &mut PendingFrames) {
        pending.clear(&mut self.reserved);
    }

    pub(super) fn set_owned_mapping(&mut self, mapping: Mapping, _: &mut PendingFrames) {
        self.set_mapping(Some(mapping));
    }

    pub(super) fn publish_from_pending(&mut self, mapping: Mapping, pending: &mut PendingFrames) {
        self.set_mapping(Some(mapping));
        self.clear_reserved(pending);
        self.reserved_committed = false;
    }
}

#[cfg(all(
    any(feature = "v0303-dynamic-runtime-trial", feature = "v0303-browser-runtime-trial"),
    not(any(
        feature = "v0303-browser-image-trial",
        feature = "v0303-native-fork-vm-trial"
    ))
))]
impl PageState {
    // A row's primary record retains one complete frame identity and 64-bit
    // address. Its tag distinguishes a pending reservation from a mapping.
    // Only MapOwned needs both; its independent reservation goes into this
    // root's MAX_PAGES table. No reference or authority moves to another root.
    #[inline]
    pub(super) fn mapping(&self) -> Option<Mapping> {
        if self.primary_is_reserved {
            None
        } else {
            self.mapping_record.map(Into::into)
        }
    }

    #[inline]
    pub(super) fn set_mapping(&mut self, mapping: Option<Mapping>) {
        // Protection/JIT changes update an existing mapping. Transferring a
        // pending identity must use one of the explicit operations below.
        if self.primary_is_reserved {
            super::fatal(super::BUSINESS_FAULT);
        }
        self.mapping_record = mapping.map(Into::into);
    }

    #[inline]
    pub(super) fn has_reserved(&self) -> bool {
        self.primary_is_reserved || self.extra_pending.is_some()
    }

    pub(super) fn reserved_handle(
        &self,
        pending: &PendingFrames,
    ) -> Result<Option<Handle>, SvcError> {
        if self.primary_is_reserved {
            self.mapping_record
                .map(|record| Some(Mapping::from(record).frame.handle))
                .ok_or(SvcError::Stale)
        } else {
            self.extra_pending
                .map(|key| pending.owned_handle(key))
                .transpose()
        }
    }

    pub(super) fn hold_reserved(&mut self, frame: Frame, _: &mut PendingFrames) {
        if self.has_reserved() || self.mapping().is_some() {
            super::fatal(super::BUSINESS_FAULT);
        }
        self.mapping_record = Some(
            Mapping {
                frame,
                owned: false,
                shared: false,
                write: false,
                execute: false,
                present: false,
            }
            .into(),
        );
        self.primary_is_reserved = true;
    }

    pub(super) fn clear_reserved(&mut self, pending: &mut PendingFrames) {
        if self.primary_is_reserved {
            self.mapping_record = None;
            self.primary_is_reserved = false;
        } else {
            pending.clear_owned(&mut self.extra_pending);
        }
    }

    pub(super) fn set_owned_mapping(&mut self, mapping: Mapping, pending: &mut PendingFrames) {
        if !mapping.owned || self.mapping().is_some() || self.extra_pending.is_some() {
            super::fatal(super::BUSINESS_FAULT);
        }
        if self.primary_is_reserved {
            let handle = self
                .reserved_handle(pending)
                .unwrap_or_else(|_| super::fatal(super::BUSINESS_FAULT))
                .unwrap_or_else(|| super::fatal(super::BUSINESS_FAULT));
            self.extra_pending = Some(pending.hold_owned(handle));
        }
        self.mapping_record = Some(mapping.into());
        self.primary_is_reserved = false;
    }

    pub(super) fn publish_from_pending(&mut self, mapping: Mapping, _: &mut PendingFrames) {
        // Under the exclusive VM borrow, transfer the primary obligation in
        // one infallible operation. Ordinary fault/image publication must not
        // temporarily allocate a ninth slot when all MapOwned slots are held.
        // Shared-source publication may already have transferred its pending
        // frame to the backing owner, so no handle equality is assumed here.
        if self.extra_pending.is_some() {
            super::fatal(super::BUSINESS_FAULT);
        }
        self.mapping_record = Some(mapping.into());
        self.primary_is_reserved = false;
        self.reserved_committed = false;
    }
}
