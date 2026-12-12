//! Fixed boot seals and canonical managed roots have distinct constructors.
//! This wrapper never casts an ordinary frame into a fixed Backing proof.
use super::*;
use crate::machine::table_window::Entry;
use cyxia_kernel_core::frame_meta_v0199::Ledger;
use cyxia_kernel_core::security::memory::process_owner::OwnerBinding;

#[derive(Clone, Copy)]
pub(super) enum RootProvenance {
    Fixed(fixed_tables::Root),
    #[cfg(feature = "v0303-group-arena-trial")]
    Managed(super::managed_roots::RootToken),
}
impl From<fixed_tables::Root> for RootProvenance {
    fn from(root: fixed_tables::Root) -> Self { Self::Fixed(root) }
}
impl RootProvenance {
    pub(super) fn address(self) -> u64 { match self {
        Self::Fixed(root) => root.address(),
        #[cfg(feature = "v0303-group-arena-trial")]
        Self::Managed(root) => root.address(),
    }}
    pub(super) fn asid(self) -> u8 { match self {
        Self::Fixed(root) => root.asid(),
        #[cfg(feature = "v0303-group-arena-trial")]
        Self::Managed(root) => root.asid(),
    }}
    pub(super) fn epoch(self) -> u64 { match self {
        Self::Fixed(root) => root.epoch(),
        #[cfg(feature = "v0303-group-arena-trial")]
        Self::Managed(root) => root.epoch(),
    }}
    pub(super) fn fixed(self) -> Option<fixed_tables::Root> { match self {
        Self::Fixed(root) => Some(root),
        #[cfg(feature = "v0303-group-arena-trial")]
        Self::Managed(_) => None,
    }}
    /// Select only an exact resident header while Group metadata is held.
    /// Matching is independent of CPU activation and grants no table access.
    pub(super) fn matches_metadata(self, space: Space, key: vm::AddressSpaceKey,
        binding: OwnerBinding, epoch: u64) -> bool {
        if epoch == 0 || epoch == CLOSED || self.epoch() != epoch
            || space.actor.generation != epoch || space.root() != self.address()
            || space.asid != self.asid()
            || !binding.matches(space.actor, self.address(), u16::from(space.asid)) {
            return false;
        }
        match self {
            Self::Fixed(root) => root.bound_to(space.backing, space.actor, root.slot(), space.asid),
            #[cfg(feature = "v0303-group-arena-trial")]
            Self::Managed(root) => space.backing.is_null() && root.matches_metadata(key, binding, epoch),
        }
    }
    pub(super) fn validate_binding(self, space: Space, binding: OwnerBinding) -> Result<(), SvcError> {
        if !binding.matches(space.actor, self.address(), u16::from(space.asid))
            || space.root() != self.address() || space.asid != self.asid()
            || space.actor.generation != self.epoch() { return Err(SvcError::Stale); }
        match self {
            Self::Fixed(root) => {
                if !root.bound_to(space.backing, space.actor, root.slot(), space.asid) { return Err(SvcError::Stale); }
                Ok(())
            },
            #[cfg(feature = "v0303-group-arena-trial")]
            Self::Managed(root) => root.validate_binding(binding),
        }
    }
    pub(super) fn validate(self, ledger: &Ledger<'_>, binding: OwnerBinding) -> Result<(), SvcError> {
        if self.address() != binding.root_pa() || u16::from(self.asid()) != binding.asid() { return Err(SvcError::Stale); }
        match self {
            Self::Fixed(root) => root.validate(ledger),
            #[cfg(feature = "v0303-group-arena-trial")]
            Self::Managed(root) => root.validate(ledger, binding),
        }
    }
    pub(super) fn validate_ready(self, ledger: &Ledger<'_>, binding: OwnerBinding) -> Result<(), SvcError> {
        self.validate(ledger, binding)?;
        match self {
            Self::Fixed(root) => root.validate_ready(ledger),
            #[cfg(feature = "v0303-group-arena-trial")]
            Self::Managed(root) => root.validate_ready(ledger, binding),
        }
    }
    pub(super) fn validate_for_enter(self, ledger: &Ledger<'_>) -> Result<(), SvcError> {
        match self {
            Self::Fixed(root) => root.validate_for_enter(ledger),
            #[cfg(feature = "v0303-group-arena-trial")]
            Self::Managed(root) => root.validate_for_enter(ledger),
        }
    }
    pub(super) fn read_entry(self, binding: OwnerBinding, index: usize) -> Result<u64, SvcError> {
        if index >= 512 || self.address() != binding.root_pa() || u16::from(self.asid()) != binding.asid() {
            return Err(SvcError::Stale);
        }
        match self {
            Self::Fixed(_) => {
                // The fixed token retains its permanent exact-purpose seal.
                // The caller already validated the current owner and ledger.
                Ok(unsafe { core::ptr::without_provenance::<u64>((crate::HIGH + self.address()) as usize)
                    .add(index).read_volatile() })
            },
            #[cfg(feature = "v0303-group-arena-trial")]
            Self::Managed(root) => root.read_entry(binding, index),
        }
    }
    pub(super) fn count_nonzero_entries(self, binding: OwnerBinding,
        indices: core::ops::Range<usize>) -> Result<usize, SvcError> {
        if indices.start > indices.end || indices.end > 512 { return Err(SvcError::Invalid); }
        if self.address() != binding.root_pa() || u16::from(self.asid()) != binding.asid() {
            return Err(SvcError::Stale);
        }
        match self {
            Self::Fixed(_) => {
                let mut linked = 0;
                for index in indices { linked += usize::from(self.read_entry(binding, index)? != 0); }
                Ok(linked)
            },
            #[cfg(feature = "v0303-group-arena-trial")]
            Self::Managed(root) => root.count_nonzero_entries(binding, indices),
        }
    }
    pub(super) fn with_entry<T>(self, ledger: &Ledger<'_>, binding: OwnerBinding, index: usize,
        operation: impl FnOnce(&mut Entry<'_>) -> Result<T, SvcError>) -> Result<T, SvcError> {
        self.validate(ledger, binding)?;
        match self {
            Self::Fixed(root) => root.with_entry(ledger, index, operation),
            #[cfg(feature = "v0303-group-arena-trial")]
            Self::Managed(root) => root.with_entry(ledger, binding, index, operation),
        }
    }
}
