//! Dense firmware slots backed by complete, opaque hardware identifiers.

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
