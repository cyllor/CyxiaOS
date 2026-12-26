//! The handle directory stays resident across decommit. Only the current
//! generation can reach a page. No raw pointer or frame token crosses the ABI.
#[cfg(feature = "fusion-chromium-internet")]
use super::UnixSockets;
use super::{BUFFER_BYTES, Connection, Endpoint, Errno};
use core::ops::{Deref, DerefMut};

#[cfg(feature = "fusion-chromium-internet")]
pub struct Page<T: 'static> {
    payer: u32,
    inner: Inner<T>,
}
#[cfg(feature = "fusion-chromium-internet")]
enum Inner<T: 'static> {
    Kernel(Option<&'static mut T>, usize, fn(&'static mut T, usize)),
    #[cfg(not(target_os = "none"))]
    Host(alloc::vec::Vec<T>),
}
#[cfg(feature = "fusion-chromium-internet")]
impl<T> Page<T> {
    pub fn loan(
        payer: u32,
        value: &'static mut T,
        token: usize,
        release: fn(&'static mut T, usize),
    ) -> Self {
        Self {
            payer,
            inner: Inner::Kernel(Some(value), token, release),
        }
    }
}
#[cfg(feature = "fusion-chromium-internet")]
impl<T> Drop for Page<T> {
    fn drop(&mut self) {
        match &mut self.inner {
            Inner::Kernel(value, token, release) => {
                if let Some(value) = value.take() {
                    release(value, *token);
                }
            }
            #[cfg(not(target_os = "none"))]
            Inner::Host(_) => {}
        }
    }
}

#[cfg(not(feature = "fusion-chromium-internet"))]
#[repr(transparent)]
pub struct Page<T>(T);

impl<T> Deref for Page<T> {
    type Target = T;
    fn deref(&self) -> &T {
        #[cfg(not(feature = "fusion-chromium-internet"))]
        return &self.0;
        #[cfg(feature = "fusion-chromium-internet")]
        match &self.inner {
            Inner::Kernel(value, ..) => value.as_deref().unwrap(),
            #[cfg(not(target_os = "none"))]
            Inner::Host(v) => &v[0],
        }
    }
}
impl<T> DerefMut for Page<T> {
    fn deref_mut(&mut self) -> &mut T {
        #[cfg(not(feature = "fusion-chromium-internet"))]
        return &mut self.0;
        #[cfg(feature = "fusion-chromium-internet")]
        match &mut self.inner {
            Inner::Kernel(value, ..) => value.as_deref_mut().unwrap(),
            #[cfg(not(target_os = "none"))]
            Inner::Host(v) => &mut v[0],
        }
    }
}

pub trait Provider {
    fn allocate<T: 'static>(payer: u32, value: T) -> Result<Page<T>, Errno>;
}
pub(super) struct DefaultStorage;
#[cfg(all(feature = "fusion-chromium-internet", not(target_os = "none")))]
extern crate alloc;
impl Provider for DefaultStorage {
    fn allocate<T: 'static>(_payer: u32, value: T) -> Result<Page<T>, Errno> {
        #[cfg(not(feature = "fusion-chromium-internet"))]
        return Ok(Page(value));
        #[cfg(all(feature = "fusion-chromium-internet", target_os = "none"))]
        {
            let _ = value;
            Err(Errno::Nodev)
        }
        #[cfg(all(feature = "fusion-chromium-internet", not(target_os = "none")))]
        {
            let mut v = alloc::vec::Vec::new();
            v.try_reserve_exact(1).map_err(|_| Errno::Nomem)?;
            v.push(value);
            Ok(Page {
                payer: _payer,
                inner: Inner::Host(v),
            })
        }
    }
}

type Allocate<T> = fn(u32, T) -> Result<Page<T>, Errno>;
pub(super) struct Storage {
    pub(super) endpoint: Allocate<Endpoint>,
    pub(super) connection: Allocate<Connection>,
    pub(super) ring: Allocate<[u8; BUFFER_BYTES]>,
}
impl Storage {
    pub(super) const fn new<P: Provider>() -> Self {
        Self {
            endpoint: P::allocate,
            connection: P::allocate,
            ring: P::allocate,
        }
    }
}

#[cfg(feature = "fusion-chromium-internet")]
impl UnixSockets {
    /// Charge the creator throughout the loan, including after a transfer.
    /// A listener's pending peer is charged to the initiating client.
    fn usage(&self, payer: u32) -> (usize, usize) {
        (
            self.endpoints
                .iter()
                .filter(|s| s.endpoint.as_ref().is_some_and(|e| e.payer == payer))
                .count(),
            self.connections
                .iter()
                .flatten()
                .filter(|c| c.payer == payer)
                .count(),
        )
    }
    pub fn pages_for(&self, payer: u32) -> usize {
        let (endpoints, connections) = self.usage(payer);
        endpoints + 3 * connections
    }
    pub fn committed_pages(&self) -> usize {
        self.endpoints
            .iter()
            .filter(|s| s.endpoint.is_some())
            .count()
            + 3 * self.connections.iter().flatten().count()
    }
    pub fn set_page_quota(&mut self, pages: usize) -> Result<(), Errno> {
        if pages == 0 || pages > super::ENDPOINTS + 3 * super::CONNECTIONS {
            return Err(Errno::Inval);
        }
        if self.endpoints.iter().any(|s| s.generation != 0) {
            return Err(Errno::Busy);
        }
        self.quota = pages;
        Ok(())
    }
    pub(super) fn charge(
        &self,
        owner: u32,
        endpoints: usize,
        connections: usize,
    ) -> Result<(), Errno> {
        // Independently cap directory use, including unconnected sockets
        // and one-sided channels retained by another process.
        let (e, c) = self.usage(owner);
        let e = e + endpoints;
        let c = c + connections;
        if e > (self.endpoint_limit * 3 / 4).max(2)
            || c > (self.connection_limit * 3 / 4).max(1)
            || e + 3 * c > self.quota
        {
            Err(Errno::Again)
        } else {
            Ok(())
        }
    }
}
