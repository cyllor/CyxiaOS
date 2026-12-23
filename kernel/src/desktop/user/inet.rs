//! Native network owner observations at the existing foreground OFD boundary.
use cyxia_posix::Errno;
#[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
use cyxia_posix::epoll;

pub(super) fn poll(owner: u32, handle: u64) -> Result<u32, Errno> {
    #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
    {
        crate::network::poll_nonconsuming(owner, handle)
    }
    #[cfg(not(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet")))]
    {
        let _ = (owner, handle);
        Err(Errno::Nosys)
    }
}

pub(super) fn close(owner: u32, handle: u64) -> Result<(), Errno> {
    #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
    {
        let result = crate::network::close(owner, handle);
        observe();
        result
    }
    #[cfg(not(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet")))]
    {
        let _ = (owner, handle);
        Err(Errno::Nosys)
    }
}

#[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
pub(super) fn observe() {
    super::objects::table().publish_poll_change();
    super::objects::table().observe_backend(epoll::Backend::InetSocket, |source| {
        let epoll::Source::InetSocket { owner, handle } = source else {
            return None;
        };
        Some((
            crate::network::poll_nonconsuming(owner, handle).ok()?,
            crate::network::wake_mask(owner, handle).unwrap_or(0),
        ))
    });
    crate::network::clear_wakes();
}

#[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
pub(super) fn turn() {
    if crate::network::poll_turn(super::now()) {
        observe();
    }
}
