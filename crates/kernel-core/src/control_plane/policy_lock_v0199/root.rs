//! Protected policy copies carry the complete action and its version by value.

use super::Error;
use core::mem::size_of;

pub const LOCK_COPY_BYTES: usize = 256;

/// Serialized by the native policy lock. Readers retain an owned copy.
pub struct PolicyRoot<T: Copy> {
    value: Option<T>,
}

impl<T: Copy> PolicyRoot<T> {
    pub const fn empty() -> Self {
        Self { value: None }
    }

    fn check_width() -> Result<(), Error> {
        if size_of::<T>() > LOCK_COPY_BYTES {
            return Err(Error::Exhausted);
        }
        Ok(())
    }

    pub fn replace(&mut self, next: T) -> Result<(), Error> {
        Self::check_width()?;
        self.value = Some(next);
        Ok(())
    }

    pub fn copy(&self) -> Result<Option<T>, Error> {
        Self::check_width()?;
        Ok(self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_copy_accepts_256_bytes_and_rejects_257() {
        let mut root = PolicyRoot::<[u8; 256]>::empty();
        assert_eq!(root.copy(), Ok(None));
        root.replace([9; 256]).unwrap();
        let previous = root.copy().unwrap();
        root.replace([6; 256]).unwrap();
        assert_eq!(root.copy(), Ok(Some([6; 256])));
        assert_eq!(previous, Some([9; 256]));

        let mut oversized = PolicyRoot::<[u8; 257]>::empty();
        assert_eq!(oversized.replace([1; 257]), Err(Error::Exhausted));
        assert_eq!(oversized.copy(), Err(Error::Exhausted));
    }
}
