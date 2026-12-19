//! Dense firmware slots backed by complete, opaque hardware identifiers.

use crate::ids::CpuId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdError {
    Duplicate,
    Capacity,
    MissingBoot,
}

/// A boot inventory whose storage bound is supplied by the backend.
///
/// The length is the number of recorded CPUs, independent of the largest ID.
/// Slot zero may hold a nonzero ID. A slot conveys no scheduling permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuIds<Id, const N: usize> {
    ids: [Id; N],
    count: usize,
}

impl<Id: Copy + Default, const N: usize> Default for CpuIds<Id, N> {
    fn default() -> Self {
        Self {
            ids: [Id::default(); N],
            count: 0,
        }
    }
}

impl<Id: Copy + PartialEq, const N: usize> CpuIds<Id, N> {
    pub fn as_slice(&self) -> &[Id] {
        &self.ids[..self.count]
    }

    pub fn slot(&self, id: Id) -> Option<usize> {
        self.as_slice().iter().position(|&entry| entry == id)
    }

    pub fn insert(&mut self, id: Id) -> Result<(), IdError> {
        if self.slot(id).is_some() {
            return Err(IdError::Duplicate);
        }
        let target = self.ids.get_mut(self.count).ok_or(IdError::Capacity)?;
        *target = id;
        self.count += 1;
        Ok(())
    }

    /// Move the reported bootstrap processor to slot zero, keeping the
    /// firmware's original relative order for all other identifiers.
    pub fn put_boot_first(&mut self, id: Id) -> Result<(), IdError> {
        let slot = self.slot(id).ok_or(IdError::MissingBoot)?;
        self.ids[..=slot].rotate_right(1);
        Ok(())
    }

    /// Retain the fixed array and count for an existing backend boot ABI.
    pub fn into_parts(self) -> ([Id; N], usize) {
        (self.ids, self.count)
    }
}

/// A dense execution slot: the storage index of a CPU in the boot order.
///
/// A slot is neither a CPU identifier nor a mask bit, and it grants no
/// scheduling permission. The identifier-to-slot relation is owned by
/// [`CpuSlotTable`] so that sparse identifiers never become array indices by
/// accident. Slot zero is an ordinary slot and may hold a nonzero identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CpuSlot(usize);

impl CpuSlot {
    /// Name a dense slot index explicitly at a boundary.
    ///
    /// The value is not enlarged into a top-level map lookup: table and
    /// array users still validate it through [`Self::reserved_zero_index`]
    /// or by indexing a slice, both of which return `None` out of range.
    pub const fn from_index(index: usize) -> Self {
        Self(index)
    }

    pub const fn index(self) -> usize {
        self.0
    }

    /// Map this slot into a zero-based legacy array whose element zero is
    /// slot one (the fixed topology reserves slot zero for the resident).
    ///
    /// `capacity` is that array's length. Slot zero and every slot above
    /// `capacity` have no element. Returning `None` here is what lets a
    /// caller replace an unchecked `slot - 1` with an explicit check instead
    /// of underflowing or writing outside the array.
    pub const fn reserved_zero_index(self, capacity: usize) -> Option<usize> {
        if self.0 == 0 || self.0 > capacity {
            None
        } else {
            Some(self.0 - 1)
        }
    }
}

/// A dense slot table keyed by complete, opaque [`CpuId`]s.
///
/// Insertion order is the dense slot order (the firmware/boot order), while
/// identifiers may be sparse and slot zero may hold a nonzero identifier.
/// Resolving an id through this table is the explicit alternative to using a
/// mask bit or an integer slot number as both identity and index. A slot is
/// a storage index only and conveys no scheduling permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuSlotTable<const N: usize> {
    ids: CpuIds<CpuId, N>,
}

impl<const N: usize> CpuSlotTable<N> {
    pub const fn new() -> Self {
        Self {
            ids: CpuIds {
                ids: [CpuId(0); N],
                count: 0,
            },
        }
    }

    pub fn len(&self) -> usize {
        self.ids.as_slice().len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.as_slice().is_empty()
    }

    pub fn ids(&self) -> &[CpuId] {
        self.ids.as_slice()
    }

    /// Resolve an opaque identifier to its dense execution slot.
    pub fn slot(&self, id: CpuId) -> Option<CpuSlot> {
        self.ids.slot(id).map(CpuSlot::from_index)
    }

    /// Return the identifier stored at a dense execution slot.
    pub fn id(&self, slot: CpuSlot) -> Option<CpuId> {
        self.ids.as_slice().get(slot.index()).copied()
    }

    /// Append an identifier and return the slot it occupies.
    ///
    /// A duplicate or full table is rejected without modifying the table.
    pub fn insert(&mut self, id: CpuId) -> Result<CpuSlot, IdError> {
        let slot = CpuSlot::from_index(self.ids.as_slice().len());
        self.ids.insert(id)?;
        Ok(slot)
    }

    /// Move the reported bootstrap processor to slot zero, keeping the
    /// firmware's original relative order for all other identifiers.
    pub fn put_boot_first(&mut self, id: CpuId) -> Result<(), IdError> {
        self.ids.put_boot_first(id)
    }

    /// Iterate dense slots together with their opaque identifiers.
    pub fn iter(&self) -> impl Iterator<Item = (CpuSlot, CpuId)> + '_ {
        self.ids
            .as_slice()
            .iter()
            .copied()
            .enumerate()
            .map(|(index, id)| (CpuSlot::from_index(index), id))
    }
}

impl<const N: usize> Default for CpuSlotTable<N> {
    fn default() -> Self {
        Self::new()
    }
}
