//! Native network owner observations at the existing foreground OFD boundary.
use cyxia_posix::Errno;
#[cfg(feature = "openssh-server")]
use cyxia_posix::epoll;

pub(super) fn poll(owner: u32, handle: u64) -> Result<u32, Errno> {
    #[cfg(feature = "openssh-server")]
    {
        crate::network::poll_nonconsuming(owner, handle)
    }
    #[cfg(not(feature = "openssh-server"))]
    {
        let _ = (owner, handle);
        Err(Errno::Nosys)
    }
}

pub(super) fn close(owner: u32, handle: u64) -> Result<(), Errno> {
    #[cfg(feature = "openssh-server")]
    {
        let result = crate::network::close(owner, handle);
        observe();
        result
    }
    #[cfg(not(feature = "openssh-server"))]
    {
        let _ = (owner, handle);
        Err(Errno::Nosys)
    }
}

#[cfg(feature = "openssh-server")]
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

#[cfg(feature = "openssh-server")]
pub(super) fn turn() {
    if crate::network::poll_turn(super::now()) {
        observe();
    }
}
