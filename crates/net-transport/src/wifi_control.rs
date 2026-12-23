//! Candidate Wi-Fi capability gate (no 802.11 driver or control path exists).
//!
//! This module deliberately exposes availability only. It has no scan,
//! connect, disconnect or forget method: adding an action before the 802.11
//! control ABI and credential lifecycle exist would only create a fake
//! success surface. No code in this crate returns `Ready`.

/// Why Wi-Fi control is not available. This is not a connection state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WifiAvailability {
    /// A successful device inventory found no wireless radio.
    ///
    /// Do not return this merely because a driver or probe is absent: in that
    /// case hardware presence is unknown and the answer is `Unavailable`.
    Absent,
    /// No usable control provider is present. This includes an image without
    /// an 802.11 backend and a failed or denied initialization; hardware
    /// presence is not implied either way.
    Unavailable,
    /// A control provider has at least one wireless device. This says nothing
    /// about association, scan results, IP connectivity or Internet access.
    Ready,
}

/// Capability gate for a future 802.11 control service.
///
/// A provider must derive `Absent` only from a completed real inventory and
/// `Ready` only from a real control-capable device. The missing operation
/// methods are intentional until the kernel-side 802.11 contract is frozen.
pub trait WifiControl {
    fn availability(&self) -> WifiAvailability;
}

/// The current build has no 802.11 provider. This does not claim that the
/// machine has no radio; it reports that CyxiaOS cannot observe or control it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoWifiBackend;

impl WifiControl for NoWifiBackend {
    fn availability(&self) -> WifiAvailability {
        WifiAvailability::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct EmptyInventory;

    impl WifiControl for EmptyInventory {
        fn availability(&self) -> WifiAvailability {
            WifiAvailability::Absent
        }
    }

    #[test]
    fn missing_backend_is_unavailable_not_absent_or_ready() {
        assert_eq!(NoWifiBackend.availability(), WifiAvailability::Unavailable);
        assert_ne!(NoWifiBackend.availability(), WifiAvailability::Absent);
        assert_ne!(NoWifiBackend.availability(), WifiAvailability::Ready);
    }

    #[test]
    fn an_empty_inventory_is_absent_but_never_ready() {
        assert_eq!(EmptyInventory.availability(), WifiAvailability::Absent);
        assert_ne!(EmptyInventory.availability(), WifiAvailability::Ready);
    }
}
