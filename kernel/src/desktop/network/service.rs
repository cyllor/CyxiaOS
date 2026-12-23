use super::backend::{Backend, SLOTS};
use super::state::{DhcpPhase, SnapshotV1, SourceKind};
use cyxia_net_transport::{
    device::Port,
    tcp_set::{DhcpState, TcpSet},
};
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
    pub prefix: Option<u8>,
    pub gateway: Option<[u8; 4]>,
    /// How the address was obtained. A live Service reports its builder
    /// outcome; `None` belongs only to the absent v1 snapshot.
    pub source: SourceKind,
    pub dhcp: DhcpPhase,
    pub endpoints: usize,
    pub active: usize,
    pub pending: usize,
    pub draining: usize,
    pub denied: u64,
    pub turns: u64,
    pub frames: u64,
}

impl Status {
    /// Project the observation-only status into the public v1 snapshot shape.
    /// The counters are bounded by the inet endpoint/slot tables, so the u32
    /// cast is total in this build (u32::MAX is the saturation fallback).
    pub fn snapshot_v1(&self) -> SnapshotV1 {
        SnapshotV1 {
            stack: self.initialized,
            device: self.physical,
            ipv4: self.ipv4,
            prefix: self.prefix,
            gateway: self.gateway,
            source: self.source,
            dhcp: self.dhcp,
            endpoints: u32::try_from(self.endpoints).unwrap_or(u32::MAX),
            active: u32::try_from(self.active).unwrap_or(u32::MAX),
            pending: u32::try_from(self.pending).unwrap_or(u32::MAX),
            draining: u32::try_from(self.draining).unwrap_or(u32::MAX),
            denied: self.denied,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cyxia_net_transport::device::{self, MTU};
    use cyxia_net_transport::tcp_set::{
        AddressSource, Link, NetConfig, SLOT_BUFFER_SIZE, SocketStorage,
    };

    struct NoNic;
    impl Port for NoNic {
        fn send(&mut self, _frame: &[u8]) -> Result<(), device::Error> {
            Err(device::Error::WouldBlock)
        }
        fn receive(&mut self, _out: &mut [u8; MTU]) -> Result<Option<usize>, device::Error> {
            Ok(None)
        }
    }

    fn stack(source: AddressSource) -> TcpSet<'static, NoNic, SLOTS> {
        let buffers = || {
            vec![[0u8; SLOT_BUFFER_SIZE]; SLOTS]
                .leak()
                .try_into()
                .unwrap()
        };
        let storage = (0..=SLOTS)
            .map(|_| SocketStorage::EMPTY)
            .collect::<Vec<_>>()
            .leak()
            .try_into()
            .unwrap();
        TcpSet::new(
            NoNic,
            Link {
                mac: [2, 0, 0, 0, 0, 1],
                random_seed: 7,
            },
            source,
            0,
            buffers(),
            buffers(),
            storage,
        )
        .unwrap()
    }

    #[test]
    fn static_status_exposes_prefix_gateway_and_source() {
        let config = NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 2]).unwrap();
        let service = Service::new(stack(AddressSource::Static(config)), true);
        let status = service.status();
        assert!(status.initialized);
        assert!(status.physical);
        assert_eq!(status.ipv4, Some([10, 0, 2, 15]));
        assert_eq!(status.prefix, Some(24));
        assert_eq!(status.gateway, Some([10, 0, 2, 2]));
        assert_eq!(status.source, SourceKind::Static);
        assert_eq!(status.dhcp, DhcpPhase::None);
        let snapshot = status.snapshot_v1();
        assert!(snapshot.stack);
        assert!(snapshot.device);
        assert_eq!(snapshot.source, SourceKind::Static);
        let mut out = [0u8; crate::network::state::V1_MAX_BYTES];
        let len = snapshot.encode_v1(&mut out);
        assert_eq!(
            &out[..len],
            b"CYXIA_NET v1 stack=ready device=virtio-net ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 source=static dhcp=none endpoints=0 active=0 pending=0 draining=0 denied=0\n"
        );
    }

    #[test]
    fn loopback_status_has_no_address_and_is_not_a_device() {
        let service = Service::new(stack(AddressSource::Loopback), false);
        let status = service.status();
        assert!(status.initialized);
        assert!(!status.physical);
        assert_eq!(status.ipv4, None);
        assert_eq!(status.prefix, None);
        assert_eq!(status.gateway, None);
        assert_eq!(status.source, SourceKind::Loopback);
        assert_eq!(status.dhcp, DhcpPhase::None);
        let snapshot = status.snapshot_v1();
        assert!(snapshot.stack);
        assert!(!snapshot.device);
        assert_eq!(snapshot.ipv4, None);
    }

    #[cfg(feature = "dhcpv4")]
    #[test]
    fn dhcp_status_is_pending_without_an_address_until_a_lease() {
        let service = Service::new(stack(AddressSource::Dhcp), true);
        let status = service.status();
        assert_eq!(status.source, SourceKind::Dhcp);
        assert_eq!(status.dhcp, DhcpPhase::Pending);
        assert_eq!(status.ipv4, None);
        assert_eq!(status.prefix, None);
        assert_eq!(status.gateway, None);
    }

    #[test]
    fn snapshot_projection_bounds_counters_and_keeps_observation_fields() {
        let status = Status {
            initialized: true,
            physical: true,
            ipv4: Some([192, 168, 0, 42]),
            prefix: Some(30),
            gateway: None,
            source: SourceKind::Dhcp,
            dhcp: DhcpPhase::Failed,
            endpoints: usize::MAX,
            active: usize::MAX,
            pending: usize::MAX,
            draining: usize::MAX,
            denied: u64::MAX,
            turns: 11,
            frames: 12,
        };
        let snapshot = status.snapshot_v1();
        assert_eq!(snapshot.endpoints, u32::MAX);
        assert_eq!(snapshot.active, u32::MAX);
        assert_eq!(snapshot.pending, u32::MAX);
        assert_eq!(snapshot.draining, u32::MAX);
        assert_eq!(snapshot.denied, u64::MAX);
        assert_eq!(snapshot.gateway, None);
        assert_eq!(snapshot.source, SourceKind::Dhcp);
        assert_eq!(snapshot.dhcp, DhcpPhase::Failed);
        let mut out = [0u8; crate::network::state::V1_MAX_BYTES];
        let len = snapshot.encode_v1(&mut out);
        assert!(len <= crate::network::state::V1_MAX_BYTES);
        assert!(
            core::str::from_utf8(&out[..len])
                .unwrap()
                .contains(" gateway=none source=dhcp dhcp=failed ")
        );
    }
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
        let config = b.set.acquired();
        let dhcp = match b.set.dhcp_state() {
            DhcpState::NotApplicable => DhcpPhase::None,
            DhcpState::Pending => DhcpPhase::Pending,
            DhcpState::Assigned => DhcpPhase::Assigned,
            DhcpState::Failed => DhcpPhase::Failed,
        };
        // `AddressSource` itself is not exposed by TcpSet. The only builders
        // are runtime::init_transport (Static with a NIC, Loopback without)
        // and the DHCP path, whose phase is NotApplicable only when it was
        // not selected. Never infer a source beyond what was actually set.
        let source = if dhcp != DhcpPhase::None {
            SourceKind::Dhcp
        } else if self.physical {
            SourceKind::Static
        } else {
            SourceKind::Loopback
        };
        Status {
            initialized: true,
            physical: self.physical,
            ipv4: config.map(|c| c.ipv4),
            prefix: config.map(|c| c.prefix_len),
            // NetConfig uses 0.0.0.0 for "no gateway"; the v1 schema spells
            // that `none` and only emits an address for a real gateway.
            gateway: config.map(|c| c.gateway).filter(|g| *g != [0; 4]),
            source,
            dhcp,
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
