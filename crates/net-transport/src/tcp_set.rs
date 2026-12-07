//! Bounded multi-connection TCP for the opt-in application network slice
//! (candidate, G1-pending). The caller owns every buffer and socket storage
//! slot; `N` connection slots are fixed at construction and never grow.
//!
//! Address sources: a checked static configuration or, with the `dhcpv4`
//! feature, smoltcp's DHCPv4 client (UDP 67/68 dispatch only, no general UDP
//! socket). Without an address every new listen/connect fails closed with
//! [`Error::NoAddress`]; existing sockets keep being polled to retirement.
use crate::device::{Ethernet, Port};
use smoltcp::{
    iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet},
    socket::tcp::{Socket, SocketBuffer, State},
    time::{Duration, Instant},
    wire::{EthernetAddress, IpAddress, IpCidr, Ipv4Address},
};

pub use smoltcp::iface::SocketStorage;

/// Per-slot receive and transmit buffer (F07 REF-A53-QEMU-4 reference value).
pub const SLOT_BUFFER_SIZE: usize = 16 * 1024;
/// Idle bound applied to every application stream.
pub const IDLE_TIMEOUT_SECS: u64 = 60;
/// smoltcp retries DISCOVER forever; this set fails closed after this long
/// without a usable lease.
pub const DHCP_ACQUIRE_DEADLINE_MS: u64 = 60_000;
/// Upper bound applied to any server-provided lease.
pub const DHCP_MAX_LEASE_SECS: u64 = 300;
/// Ingress/egress rounds per poll; every poll is bounded.
pub const TURN_FRAME_BUDGET: usize = 8;
const EPHEMERAL_FIRST: u16 = 49_152;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Capacity,
    Configuration,
    NoAddress,
    Busy,
    Clock,
    Device,
    Socket,
    Closed,
    WouldBlock,
}

/// A checked IPv4 interface configuration. `gateway == [0; 4]` means none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetConfig {
    pub ipv4: [u8; 4],
    pub prefix_len: u8,
    pub gateway: [u8; 4],
}

fn unicast(ip: [u8; 4]) -> bool {
    (1..=223).contains(&ip[0]) && ip[0] != 127
}

impl NetConfig {
    pub fn checked(ipv4: [u8; 4], prefix_len: u8, gateway: [u8; 4]) -> Result<Self, Error> {
        if !(1..=30).contains(&prefix_len) || !unicast(ipv4) {
            return Err(Error::Configuration);
        }
        let mask = u32::MAX << (32 - prefix_len);
        let host = |ip: [u8; 4]| u32::from_be_bytes(ip) & !mask;
        let valid_host = |ip: [u8; 4]| host(ip) != 0 && host(ip) != !mask;
        let net = |ip: [u8; 4]| u32::from_be_bytes(ip) & mask;
        if !valid_host(ipv4) {
            return Err(Error::Configuration);
        }
        if gateway != [0; 4]
            && (!unicast(gateway)
                || !valid_host(gateway)
                || gateway == ipv4
                || net(gateway) != net(ipv4))
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            ipv4,
            prefix_len,
            gateway,
        })
    }
}

/// Link identity: a unicast MAC and a nonzero CSPRNG seed.
#[derive(Clone, Copy, Debug)]
pub struct Link {
    pub mac: [u8; 6],
    pub random_seed: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressSource {
    Static(NetConfig),
    #[cfg(feature = "dhcpv4")]
    Dhcp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotState {
    Free,
    Listening,
    Connecting,
    Established,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DhcpState {
    NotApplicable,
    Pending,
    Assigned,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    Free,
    Open,
    /// Closed by the owner; freed once the socket finished its close.
    Draining,
}

pub struct TcpSet<'a, P: Port, const N: usize> {
    device: Ethernet<P>,
    interface: Interface,
    sockets: SocketSet<'a>,
    handles: [SocketHandle; N],
    slots: [Use; N],
    acquired: Option<NetConfig>,
    dhcp: Dhcp,
    last_ms: u64,
    next_port: u16,
    failed: bool,
}

#[cfg(feature = "dhcpv4")]
struct Dhcp {
    handle: Option<SocketHandle>,
    state: DhcpState,
    deadline_ms: u64,
    dns: [[u8; 4]; 3],
    dns_count: usize,
}

#[cfg(not(feature = "dhcpv4"))]
struct Dhcp {
    state: DhcpState,
}

#[cfg(not(feature = "dhcpv4"))]
impl Dhcp {
    const fn not_applicable() -> Self {
        Self {
            state: DhcpState::NotApplicable,
        }
    }
}

impl<'a, P: Port, const N: usize> TcpSet<'a, P, N> {
    /// `storage` must hold exactly `N + 1` slots (one reserved for DHCP).
    pub fn new(
        port: P,
        link: Link,
        source: AddressSource,
        now_ms: u64,
        rx: &'a mut [[u8; SLOT_BUFFER_SIZE]; N],
        tx: &'a mut [[u8; SLOT_BUFFER_SIZE]; N],
        storage: &'a mut [SocketStorage<'a>],
    ) -> Result<Self, Error> {
        let mac = EthernetAddress(link.mac);
        if N == 0
            || storage.len() != N + 1
            || !mac.is_unicast()
            || link.mac == [0; 6]
            || link.random_seed == 0
            || now_ms > i64::MAX as u64
        {
            return Err(Error::Configuration);
        }
        #[allow(irrefutable_let_patterns)] // Static is the only source without dhcpv4.
        if let AddressSource::Static(c) = source {
            NetConfig::checked(c.ipv4, c.prefix_len, c.gateway)?;
        }
        let mut device = Ethernet::new(port);
        let mut iface_config = InterfaceConfig::new(mac.into());
        iface_config.random_seed = link.random_seed;
        let interface = Interface::new(iface_config, &mut device, instant(now_ms));
        let mut sockets = SocketSet::new(storage);
        let mut handles = [None; N];
        for ((handle, rx), tx) in handles.iter_mut().zip(rx.iter_mut()).zip(tx.iter_mut()) {
            let mut socket = Socket::new(
                SocketBuffer::new(&mut rx[..]),
                SocketBuffer::new(&mut tx[..]),
            );
            socket.set_timeout(Some(Duration::from_secs(IDLE_TIMEOUT_SECS)));
            socket.set_nagle_enabled(false);
            *handle = Some(sockets.add(socket));
        }
        let mut set = Self {
            device,
            interface,
            sockets,
            handles: handles.map(|h| h.expect("every slot was populated above")),
            slots: [Use::Free; N],
            acquired: None,
            dhcp: Dhcp::not_applicable(),
            last_ms: now_ms,
            next_port: EPHEMERAL_FIRST,
            failed: false,
        };
        match source {
            AddressSource::Static(config) => set.apply(config),
            #[cfg(feature = "dhcpv4")]
            AddressSource::Dhcp => set.start_dhcp(now_ms),
        }
        Ok(set)
    }

    pub fn dhcp_state(&self) -> DhcpState {
        self.dhcp.state
    }

    pub fn acquired(&self) -> Option<NetConfig> {
        self.acquired
    }

    pub fn state(&self, slot: usize) -> SlotState {
        match self.slots.get(slot) {
            None | Some(Use::Free) => SlotState::Free,
            Some(Use::Draining) => SlotState::Closed,
            Some(Use::Open) => match self.socket(slot).state() {
                State::Listen => SlotState::Listening,
                State::SynSent | State::SynReceived => SlotState::Connecting,
                State::Established | State::FinWait1 | State::FinWait2 | State::CloseWait => {
                    SlotState::Established
                }
                State::Closing | State::LastAck | State::TimeWait | State::Closed => {
                    SlotState::Closed
                }
            },
        }
    }

    pub fn listen(&mut self, slot: usize, port: u16) -> Result<(), Error> {
        self.claimable(slot)?;
        if port == 0 {
            return Err(Error::Configuration);
        }
        let handle = self.handles[slot];
        self.sockets
            .get_mut::<Socket>(handle)
            .listen(port)
            .map_err(|_| Error::Socket)?;
        self.slots[slot] = Use::Open;
        Ok(())
    }

    pub fn connect(&mut self, slot: usize, remote: [u8; 4], port: u16) -> Result<(), Error> {
        self.claimable(slot)?;
        if !unicast(remote) || port == 0 {
            return Err(Error::Configuration);
        }
        let local = self.ephemeral_port();
        let handle = self.handles[slot];
        self.sockets
            .get_mut::<Socket>(handle)
            .connect(
                self.interface.context(),
                (Ipv4Address::from(remote), port),
                local,
            )
            .map_err(|_| Error::Socket)?;
        self.slots[slot] = Use::Open;
        Ok(())
    }

    pub fn send(&mut self, slot: usize, bytes: &[u8]) -> Result<usize, Error> {
        let socket = self.open_socket(slot)?;
        if !socket.may_send() {
            return Err(Error::Closed);
        }
        if !socket.can_send() {
            return Err(Error::WouldBlock);
        }
        socket.send_slice(bytes).map_err(|_| Error::Socket)
    }

    /// `Ok(0)` is end-of-stream: the peer closed and every byte was read.
    pub fn recv(&mut self, slot: usize, buf: &mut [u8]) -> Result<usize, Error> {
        let socket = self.open_socket(slot)?;
        if socket.can_recv() {
            return socket.recv_slice(buf).map_err(|_| Error::Socket);
        }
        if socket.may_recv() {
            Err(Error::WouldBlock)
        } else {
            Ok(0)
        }
    }

    pub fn shutdown_write(&mut self, slot: usize) -> Result<(), Error> {
        self.open_socket(slot)?.close();
        Ok(())
    }

    /// Release the slot exactly once. Queued bytes are still flushed with a
    /// FIN; the slot becomes reusable once the socket has fully closed.
    pub fn close(&mut self, slot: usize) {
        if self.slots.get(slot) != Some(&Use::Open) {
            return;
        }
        let handle = self.handles[slot];
        let socket = self.sockets.get_mut::<Socket>(handle);
        match socket.state() {
            State::Listen | State::SynSent | State::Closed | State::TimeWait => socket.abort(),
            _ => socket.close(),
        }
        self.slots[slot] = Use::Draining;
        self.reap();
    }

    /// One bounded protocol turn. The clock must be monotonic.
    pub fn poll(&mut self, now_ms: u64) -> Result<(), Error> {
        self.healthy()?;
        if now_ms < self.last_ms || now_ms > i64::MAX as u64 {
            self.fail();
            return Err(Error::Clock);
        }
        self.last_ms = now_ms;
        let now = instant(now_ms);
        for _ in 0..TURN_FRAME_BUDGET {
            self.service()?;
            let ingress =
                self.interface
                    .poll_ingress_single(now, &mut self.device, &mut self.sockets);
            let egress = self
                .interface
                .poll_egress(now, &mut self.device, &mut self.sockets);
            self.service()?;
            if ingress == smoltcp::iface::PollIngressSingleResult::None
                && egress == smoltcp::iface::PollResult::None
            {
                break;
            }
        }
        if self.device.port_mut().flush().is_err() {
            self.fail();
            return Err(Error::Device);
        }
        #[cfg(feature = "dhcpv4")]
        self.poll_dhcp(now_ms);
        self.reap();
        Ok(())
    }

    fn service(&mut self) -> Result<(), Error> {
        if self.device.service().is_err() {
            self.fail();
            return Err(Error::Device);
        }
        Ok(())
    }

    fn healthy(&self) -> Result<(), Error> {
        if self.failed {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }

    fn fail(&mut self) {
        self.abort_all();
        self.failed = true;
    }

    fn abort_all(&mut self) {
        for handle in self.handles {
            self.sockets.get_mut::<Socket>(handle).abort();
        }
    }

    fn socket(&self, slot: usize) -> &Socket<'a> {
        self.sockets.get::<Socket>(self.handles[slot])
    }

    fn claimable(&self, slot: usize) -> Result<(), Error> {
        self.healthy()?;
        if slot >= N {
            return Err(Error::Capacity);
        }
        if self.slots[slot] != Use::Free {
            return Err(Error::Busy);
        }
        if self.acquired.is_none() {
            return Err(Error::NoAddress);
        }
        Ok(())
    }

    fn open_socket(&mut self, slot: usize) -> Result<&mut Socket<'a>, Error> {
        self.healthy()?;
        if slot >= N {
            return Err(Error::Capacity);
        }
        if self.slots[slot] != Use::Open {
            return Err(Error::Closed);
        }
        Ok(self.sockets.get_mut::<Socket>(self.handles[slot]))
    }

    /// The next ephemeral port not bound by any occupied slot. At most N
    /// ports are taken and the range is far larger, so this terminates.
    fn ephemeral_port(&mut self) -> u16 {
        loop {
            let port = self.next_port;
            self.next_port = port.checked_add(1).unwrap_or(EPHEMERAL_FIRST);
            let taken = (0..N).any(|slot| {
                self.slots[slot] != Use::Free
                    && self.socket(slot).local_endpoint().map(|e| e.port) == Some(port)
            });
            if !taken {
                return port;
            }
        }
    }

    fn reap(&mut self) {
        for slot in 0..N {
            if self.slots[slot] != Use::Draining {
                continue;
            }
            let socket = self.sockets.get_mut::<Socket>(self.handles[slot]);
            if matches!(socket.state(), State::Closed | State::TimeWait) {
                socket.abort();
                self.slots[slot] = Use::Free;
            }
        }
    }

    fn apply(&mut self, config: NetConfig) {
        let cidr = IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::from(config.ipv4)),
            config.prefix_len,
        );
        self.interface.update_ip_addrs(|ips| {
            ips.clear();
            let _ = ips.push(cidr);
        });
        let routes = self.interface.routes_mut();
        routes.remove_default_ipv4_route();
        if config.gateway != [0; 4] {
            let _ = routes.add_default_ipv4_route(Ipv4Address::from(config.gateway));
        }
        self.acquired = Some(config);
    }
}

fn instant(ms: u64) -> Instant {
    Instant::from_millis(ms as i64)
}

#[cfg(feature = "dhcpv4")]
mod dhcp;

#[cfg(test)]
mod tests;
