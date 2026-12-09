use super::backend::{Backend, SLOTS};
use cyxia_net_transport::{device::Port, tcp_set::TcpSet};
use cyxia_posix::{
    Errno,
    inet::{Endpoint, Handle, InetSockets, MAX_INET_ENDPOINTS, SOCK_STREAM},
};

/// Issued only by trusted kernel launch policy. UID values and user-supplied
/// socket arguments cannot construct or upgrade this authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeNetAuthority {
    None,
    LoopbackProbe,
    SshServer,
}

#[derive(Clone, Copy)]
struct Authorization {
    owner: u32,
    raw: u64,
    authority: NativeNetAuthority,
}

#[derive(Clone, Copy, Debug)]
pub struct Status {
    pub initialized: bool,
    pub physical: bool,
    pub ipv4: Option<[u8; 4]>,
    pub endpoints: usize,
    pub active: usize,
    pub pending: usize,
    pub draining: usize,
    pub denied: u64,
    pub turns: u64,
    pub frames: u64,
}

pub struct Service<'a, P: Port> {
    sockets: InetSockets<Backend<'a, P>>,
    authorizations: [Option<Authorization>; MAX_INET_ENDPOINTS],
    physical: bool,
    denied: u64,
}
impl<'a, P: Port> Service<'a, P> {
    pub fn new(mut set: TcpSet<'a, P, SLOTS>, physical: bool) -> Self {
        set.enable_loopback();
        Self {
            sockets: InetSockets::new(Backend::new(set), MAX_INET_ENDPOINTS),
            authorizations: [None; MAX_INET_ENDPOINTS],
            physical,
            denied: 0,
        }
    }
    fn authorization(&self, owner: u32, raw: u64) -> Result<NativeNetAuthority, Errno> {
        self.authorizations
            .iter()
            .flatten()
            .find(|a| a.owner == owner && a.raw == raw)
            .map(|a| a.authority)
            .ok_or(Errno::Badf)
    }
    fn deny<T>(&mut self) -> Result<T, Errno> {
        self.denied = self.denied.saturating_add(1);
        Err(Errno::Access)
    }
    pub fn socket(&mut self, owner: u32, authority: NativeNetAuthority) -> Result<u64, Errno> {
        if owner == 0 || authority == NativeNetAuthority::None {
            return self.deny();
        }
        let slot = self
            .authorizations
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Mfile)?;
        let raw = self.sockets.socket(owner, SOCK_STREAM)?.raw();
        self.authorizations[slot] = Some(Authorization {
            owner,
            raw,
            authority,
        });
        Ok(raw)
    }
    pub fn bind(&mut self, owner: u32, raw: u64, address: [u8; 4], port: u16) -> Result<(), Errno> {
        match self.authorization(owner, raw)? {
            NativeNetAuthority::LoopbackProbe if address == [127, 0, 0, 1] => {}
            NativeNetAuthority::SshServer if port == 2222 => {
                if address != [127, 0, 0, 1] && !self.physical {
                    return Err(Errno::Nodev);
                }
            }
            _ => return self.deny(),
        }
        self.sockets
            .bind_addr(owner, Handle::from_raw(raw), address, port)
    }
    pub fn listen(&mut self, owner: u32, raw: u64, backlog: usize) -> Result<(), Errno> {
        self.authorization(owner, raw)?;
        self.sockets
            .listen_with_backlog(owner, Handle::from_raw(raw), backlog)
    }
    pub fn connect(
        &mut self,
        owner: u32,
        raw: u64,
        address: [u8; 4],
        port: u16,
    ) -> Result<(), Errno> {
        if self.authorization(owner, raw)? != NativeNetAuthority::LoopbackProbe
            || address != [127, 0, 0, 1]
            || port == 0
        {
            return self.deny();
        }
        self.sockets
            .connect(owner, Handle::from_raw(raw), address, port)
    }
    pub fn accept_for(
        &mut self,
        backend_owner: u32,
        raw: u64,
        caller_owner: u32,
    ) -> Result<u64, Errno> {
        if caller_owner == 0 {
            return Err(Errno::Inval);
        }
        let authority = self.authorization(backend_owner, raw)?;
        let slot = self
            .authorizations
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Mfile)?;
        let accepted = self
            .sockets
            .accept_for(backend_owner, Handle::from_raw(raw), caller_owner)?
            .raw();
        self.authorizations[slot] = Some(Authorization {
            owner: caller_owner,
            raw: accepted,
            authority,
        });
        Ok(accepted)
    }

    pub fn connect_pending(&self, owner: u32, raw: u64) -> Result<bool, Errno> {
        self.sockets.connect_pending(owner, Handle::from_raw(raw))
    }

    pub fn nodelay(&self, owner: u32, raw: u64) -> Result<bool, Errno> {
        Ok(self
            .sockets
            .tcp_options(owner, Handle::from_raw(raw))?
            .nodelay)
    }
    pub fn keepalive(&self, owner: u32, raw: u64) -> Result<bool, Errno> {
        Ok(self
            .sockets
            .tcp_options(owner, Handle::from_raw(raw))?
            .keepalive)
    }
    pub fn set_nodelay(&mut self, owner: u32, raw: u64, enabled: bool) -> Result<(), Errno> {
        let mut options = self.sockets.tcp_options(owner, Handle::from_raw(raw))?;
        options.nodelay = enabled;
        self.sockets
            .set_tcp_options(owner, Handle::from_raw(raw), options)
    }
    pub fn set_keepalive(&mut self, owner: u32, raw: u64, enabled: bool) -> Result<(), Errno> {
        let mut options = self.sockets.tcp_options(owner, Handle::from_raw(raw))?;
        options.keepalive = enabled;
        self.sockets
            .set_tcp_options(owner, Handle::from_raw(raw), options)
    }
    pub fn read(&mut self, owner: u32, raw: u64, out: &mut [u8]) -> Result<usize, Errno> {
        self.sockets.recv(owner, Handle::from_raw(raw), out)
    }
    pub fn write(&mut self, owner: u32, raw: u64, bytes: &[u8]) -> Result<usize, Errno> {
        self.sockets.send(owner, Handle::from_raw(raw), bytes)
    }
    pub fn shutdown(&mut self, owner: u32, raw: u64, how: u64) -> Result<(), Errno> {
        self.sockets.shutdown(owner, Handle::from_raw(raw), how)
    }
    pub fn name(&self, owner: u32, raw: u64, peer: bool) -> Result<Endpoint, Errno> {
        self.sockets.name(owner, Handle::from_raw(raw), peer)
    }
    pub fn poll_nonconsuming(&self, owner: u32, raw: u64) -> Result<u32, Errno> {
        self.sockets.poll_nonconsuming(owner, Handle::from_raw(raw))
    }
    pub fn so_error(&mut self, owner: u32, raw: u64) -> Result<u32, Errno> {
        self.sockets.so_error(owner, Handle::from_raw(raw))
    }
    pub fn wake_mask(&self, owner: u32, raw: u64) -> Result<u32, Errno> {
        self.sockets.wake_mask(owner, Handle::from_raw(raw))
    }
    pub fn clear_wakes(&mut self) {
        self.sockets.backend_mut().clear_wakes();
    }
    /// Called only for the last OFD reference; fork/dup do not close here.
    pub fn close(&mut self, owner: u32, raw: u64) -> Result<(), Errno> {
        self.sockets.close(owner, Handle::from_raw(raw))?;
        if let Some(a) = self
            .authorizations
            .iter_mut()
            .find(|a| a.is_some_and(|a| a.owner == owner && a.raw == raw))
        {
            *a = None;
        }
        Ok(())
    }
    pub fn poll_turn(&mut self, now_ms: u64) -> bool {
        self.sockets.backend_mut().poll(now_ms)
    }
    pub fn status(&self) -> Status {
        let b = self.sockets.backend();
        let (active, pending, draining) = b.counts();
        Status {
            initialized: true,
            physical: self.physical,
            ipv4: b.set.acquired().map(|c| c.ipv4),
            endpoints: self.sockets.open_count(),
            active,
            pending,
            draining,
            denied: self.denied,
            turns: b.turns,
            frames: b.frames,
        }
    }
}
