use super::config::{self, NetworkConfigV1};
use super::state;
use super::{NativeNetAuthority, SLOTS, Service, Status};
use crate::virtio_platform::Board;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use cyxia_driver_virtio::{Platform, Transport};
#[cfg(not(feature = "fusion-e1000e"))]
use cyxia_driver_virtio::{QueueMemory, net::Net};
#[cfg(not(feature = "fusion-e1000e"))]
use cyxia_net_transport::device::VirtioPort;
#[cfg(not(feature = "v0303-cosmic-net-dhcp"))]
use cyxia_net_transport::tcp_set::NetConfig;
#[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
use cyxia_net_transport::tcp_set::{UDP_BUFFER_SIZE, UDP_METADATA_SLOTS, UdpPacketMetadata};
use cyxia_net_transport::{
    device::{self, MTU, Port},
    tcp_set::{AddressSource, Link, SLOT_BUFFER_SIZE, SocketStorage, TcpSet, UDP_SLOTS},
};
use cyxia_posix::{Errno, inet::Endpoint};

static BUSY: AtomicBool = AtomicBool::new(false);
static STARTED: AtomicBool = AtomicBool::new(false);
/// Last `CYXIA_NETCFG v1` proposal generation handled by this CPU0 owner.
/// Recorded before the checked apply, so a rejected proposal is not retried
/// on every turn; only a newer write creates another attempt.
static HANDLED_CONFIG_GENERATION: AtomicU64 = AtomicU64::new(0);
static PLATFORM: Board = Board;
// These bootstrap pools are never released/reused, including attach failure.
#[cfg(not(feature = "fusion-e1000e"))]
static mut RX_QUEUE: QueueMemory = QueueMemory::zeroed();
#[cfg(not(feature = "fusion-e1000e"))]
static mut TX_QUEUE: QueueMemory = QueueMemory::zeroed();
static mut RX: [[u8; SLOT_BUFFER_SIZE]; SLOTS] = [[0; SLOT_BUFFER_SIZE]; SLOTS];
static mut TX: [[u8; SLOT_BUFFER_SIZE]; SLOTS] = [[0; SLOT_BUFFER_SIZE]; SLOTS];
static mut STORAGE: [SocketStorage<'static>; SLOTS + 1 + UDP_SLOTS] =
    [const { SocketStorage::EMPTY }; SLOTS + 1 + UDP_SLOTS];
#[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
static mut UDP_RX: [[u8; UDP_BUFFER_SIZE]; UDP_SLOTS] = [[0; UDP_BUFFER_SIZE]; UDP_SLOTS];
#[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
static mut UDP_TX: [[u8; UDP_BUFFER_SIZE]; UDP_SLOTS] = [[0; UDP_BUFFER_SIZE]; UDP_SLOTS];
#[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
static mut UDP_RX_META: [[UdpPacketMetadata; UDP_METADATA_SLOTS]; UDP_SLOTS] =
    [[const { UdpPacketMetadata::EMPTY }; UDP_METADATA_SLOTS]; UDP_SLOTS];
#[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
static mut UDP_TX_META: [[UdpPacketMetadata; UDP_METADATA_SLOTS]; UDP_SLOTS] =
    [[const { UdpPacketMetadata::EMPTY }; UDP_METADATA_SLOTS]; UDP_SLOTS];
#[cfg(not(feature = "fusion-e1000e"))]
static mut NET: Option<Net> = None;
static mut SERVICE: Option<Service<'static, RuntimePort>> = None;

struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}
fn acquire() -> Result<Guard, Errno> {
    #[cfg(target_arch = "aarch64")]
    let cpu = cyxia_arch_aarch64::cpu::slot();
    #[cfg(target_arch = "x86_64")]
    let cpu = crate::machine::runtime::cpu_slot();
    if cpu != 0 {
        return Err(Errno::Again);
    }
    BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .map_err(|_| Errno::Again)?;
    Ok(Guard)
}

struct RuntimePort {
    #[cfg(feature = "fusion-e1000e")]
    physical: Option<crate::machine::fusion::ethernet::Ethernet>,
    #[cfg(not(feature = "fusion-e1000e"))]
    physical: Option<VirtioPort<'static, Board>>,
}
impl Port for RuntimePort {
    #[cfg(feature = "fusion-e1000e")]
    const BRIDGED_DHCP: bool = true;

    fn send(&mut self, frame: &[u8]) -> Result<(), device::Error> {
        self.physical
            .as_mut()
            .ok_or(device::Error::Device)?
            .send(frame)
    }
    fn receive(&mut self, frame: &mut [u8; MTU]) -> Result<Option<usize>, device::Error> {
        match self.physical.as_mut() {
            Some(port) => port.receive(frame),
            None => Ok(None),
        }
    }
    fn flush(&mut self) -> Result<(), device::Error> {
        match self.physical.as_mut() {
            Some(port) => port.flush(),
            None => Ok(()),
        }
    }
    fn tx_quiescent(&self) -> bool {
        self.physical.as_ref().is_none_or(Port::tx_quiescent)
    }
}

/// A single boot-time attach. The explicit compatibility profile uses the
/// QEMU user-network static address 10.0.2.15/24, router 10.0.2.2. With no NIC,
/// only 127.0.0.1 exists. No DHCP lease, external reset or DMA reclaim is forged.
/// With `v0303-cosmic-net-dhcp` a NIC starts the bounded smoltcp DHCP client
/// instead; its lease state is published as `source=dhcp dhcp=...`.
pub fn init_transport(transport: Option<Transport>) -> Result<(), Errno> {
    let _guard = acquire()?;
    if STARTED.swap(true, Ordering::AcqRel) {
        return Err(Errno::Busy);
    }
    let mut seed = [0; 8];
    crate::entropy::fill(&mut seed)?;
    let random_seed = u64::from_le_bytes(seed);
    if random_seed == 0 {
        return Err(Errno::Again);
    }
    #[cfg(feature = "fusion-e1000e")]
    let (physical, mac, port, source) = {
        let _ = transport;
        let nic = crate::machine::fusion::ethernet::Ethernet::attach();
        let (mac, source) = match &nic {
            Some(nic) => (nic.mac, AddressSource::Dhcp),
            None => ([2, 0, 0, 0, 0, 1], AddressSource::Loopback),
        };
        (nic.is_some(), mac, RuntimePort { physical: nic }, source)
    };
    #[cfg(not(feature = "fusion-e1000e"))]
    let physical = transport.is_some();
    #[cfg(not(feature = "fusion-e1000e"))]
    let (mac, port, source) = if let Some(transport) = transport {
        // SAFETY: one STARTED owner on CPU0. Queue pages are static and remain
        // pinned after every error; no other service receives these references.
        let net = unsafe {
            Net::initialize(
                transport,
                &mut *core::ptr::addr_of_mut!(RX_QUEUE),
                &mut *core::ptr::addr_of_mut!(TX_QUEUE),
                &PLATFORM,
            )
        }
        .map_err(|_| Errno::Io)?;
        let mac = net.mac();
        unsafe {
            *core::ptr::addr_of_mut!(NET) = Some(net);
        }
        let net = unsafe {
            (&mut *core::ptr::addr_of_mut!(NET))
                .as_mut()
                .ok_or(Errno::Nodev)?
        };
        let source = {
            #[cfg(feature = "v0303-cosmic-net-dhcp")]
            {
                AddressSource::Dhcp
            }
            #[cfg(not(feature = "v0303-cosmic-net-dhcp"))]
            {
                AddressSource::Static(
                    NetConfig::checked([10, 0, 2, 15], 24, [10, 0, 2, 2])
                        .map_err(|_| Errno::Inval)?,
                )
            }
        };
        (
            mac,
            RuntimePort {
                physical: Some(VirtioPort {
                    net,
                    platform: &PLATFORM,
                }),
            },
            source,
        )
    } else {
        // This MAC identifies only the internal packet loopback medium.
        (
            [2, 0, 0, 0, 0, 1],
            RuntimePort { physical: None },
            AddressSource::Loopback,
        )
    };
    let mut set = unsafe {
        TcpSet::new(
            port,
            Link { mac, random_seed },
            source,
            PLATFORM.now_ms(),
            &mut *core::ptr::addr_of_mut!(RX),
            &mut *core::ptr::addr_of_mut!(TX),
            &mut *core::ptr::addr_of_mut!(STORAGE),
        )
    }
    .map_err(|_| Errno::Io)?;
    // The datagram slots exist only in the OpenSSH-enabled candidate closure,
    // where the existing AF_INET syscall path is compiled. They reserve the
    // configured sockets up front; no authority is granted by this setup.
    #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
    for i in 0..UDP_SLOTS {
        let (rx_meta, rx, tx_meta, tx) = unsafe {
            (
                &mut (*core::ptr::addr_of_mut!(UDP_RX_META))[i],
                &mut (*core::ptr::addr_of_mut!(UDP_RX))[i],
                &mut (*core::ptr::addr_of_mut!(UDP_TX_META))[i],
                &mut (*core::ptr::addr_of_mut!(UDP_TX))[i],
            )
        };
        set.add_udp_socket(rx_meta, rx, tx_meta, tx)
            .map_err(|_| Errno::Io)?;
    }
    let service = Service::new(set, physical);
    // Publish the initial state before any other CPU can observe the service.
    // This runs under the same CPU0 guard that owns the builder.
    let status = service.status();
    state::publish_v1(&status.snapshot_v1());
    state::publish_dns_v1(&status.dns);
    unsafe {
        *core::ptr::addr_of_mut!(SERVICE) = Some(service);
    }
    Ok(())
}

fn with<T>(
    f: impl FnOnce(&mut Service<'static, RuntimePort>) -> Result<T, Errno>,
) -> Result<T, Errno> {
    let _guard = acquire()?;
    // SAFETY: IRQs and APs never access this state; the guard also rejects
    // accidental re-entry and serializes every foreground operation.
    let service = unsafe {
        (&mut *core::ptr::addr_of_mut!(SERVICE))
            .as_mut()
            .ok_or(Errno::Nodev)?
    };
    let result = f(service);
    // CPU0 is the only writer. Publish after every attempt: an error result
    // does not prove the service state was unchanged, and readers on other
    // CPUs acquire this seqlock mirror without ever taking the CPU0 guard.
    let status = service.status();
    state::publish_v1(&status.snapshot_v1());
    state::publish_dns_v1(&status.dns);
    result
}
pub fn socket(owner: u32, authority: NativeNetAuthority) -> Result<u64, Errno> {
    with(|s| s.socket(owner, authority))
}
pub fn datagram_socket(owner: u32, authority: NativeNetAuthority) -> Result<u64, Errno> {
    with(|s| s.datagram_socket(owner, authority))
}
pub fn send_to(
    owner: u32,
    raw: u64,
    ipv4: [u8; 4],
    port: u16,
    bytes: &[u8],
) -> Result<usize, Errno> {
    with(|s| s.send_to(owner, raw, ipv4, port, bytes))
}
pub fn recv_from(owner: u32, raw: u64, out: &mut [u8]) -> Result<(usize, [u8; 4], u16), Errno> {
    with(|s| s.recv_from(owner, raw, out))
}
pub fn socket_kind(owner: u32, raw: u64) -> Result<u32, Errno> {
    with(|s| s.socket_kind(owner, raw))
}
pub fn bind(owner: u32, raw: u64, ipv4: [u8; 4], port: u16) -> Result<(), Errno> {
    with(|s| s.bind(owner, raw, ipv4, port))
}
pub fn listen(owner: u32, raw: u64, backlog: usize) -> Result<(), Errno> {
    with(|s| s.listen(owner, raw, backlog))
}
pub fn connect(owner: u32, raw: u64, ipv4: [u8; 4], port: u16) -> Result<(), Errno> {
    with(|s| s.connect(owner, raw, ipv4, port))
}
pub fn accept_for(backend_owner: u32, listener: u64, caller_owner: u32) -> Result<u64, Errno> {
    with(|s| s.accept_for(backend_owner, listener, caller_owner))
}
pub fn connect_pending(owner: u32, raw: u64) -> Result<bool, Errno> {
    with(|s| s.connect_pending(owner, raw))
}
pub fn nodelay(owner: u32, raw: u64) -> Result<bool, Errno> {
    with(|s| s.nodelay(owner, raw))
}
pub fn keepalive(owner: u32, raw: u64) -> Result<bool, Errno> {
    with(|s| s.keepalive(owner, raw))
}
pub fn set_nodelay(owner: u32, raw: u64, enabled: bool) -> Result<(), Errno> {
    with(|s| s.set_nodelay(owner, raw, enabled))
}
pub fn set_keepalive(owner: u32, raw: u64, enabled: bool) -> Result<(), Errno> {
    with(|s| s.set_keepalive(owner, raw, enabled))
}
pub fn read(owner: u32, raw: u64, out: &mut [u8]) -> Result<usize, Errno> {
    with(|s| s.read(owner, raw, out))
}
pub fn peek(owner: u32, raw: u64, out: &mut [u8]) -> Result<usize, Errno> {
    with(|s| s.peek(owner, raw, out))
}
pub fn write(owner: u32, raw: u64, bytes: &[u8]) -> Result<usize, Errno> {
    with(|s| s.write(owner, raw, bytes))
}
pub fn shutdown(owner: u32, raw: u64, how: u64) -> Result<(), Errno> {
    with(|s| s.shutdown(owner, raw, how))
}
pub fn name(owner: u32, raw: u64, peer: bool) -> Result<Endpoint, Errno> {
    with(|s| s.name(owner, raw, peer))
}
pub fn poll_nonconsuming(owner: u32, raw: u64) -> Result<u32, Errno> {
    with(|s| s.poll_nonconsuming(owner, raw))
}
pub fn so_error(owner: u32, raw: u64) -> Result<u32, Errno> {
    with(|s| s.so_error(owner, raw))
}
pub fn wake_mask(owner: u32, raw: u64) -> Result<u32, Errno> {
    with(|s| s.wake_mask(owner, raw))
}
pub fn clear_wakes() {
    let _ = with(|s| {
        s.clear_wakes();
        Ok(())
    });
}
pub fn close(owner: u32, raw: u64) -> Result<(), Errno> {
    with(|s| s.close(owner, raw))
}

/// Consume a proposal from the bounded configuration store. The proposal is
/// only desired state: `apply_config` performs the checked transition and the
/// snapshot is republished by `with`; failure leaves the service down with
/// `last_error`, never an invented address.
fn apply_pending_config(service: &mut Service<'static, RuntimePort>, now_ms: u64) {
    let proposal = config::snapshot_v1();
    if proposal.generation == 0
        || HANDLED_CONFIG_GENERATION.load(Ordering::Relaxed) == proposal.generation
    {
        return;
    }
    HANDLED_CONFIG_GENERATION.store(proposal.generation, Ordering::Relaxed);
    if let Some(config) = proposal.config {
        let _ = service.apply_config(config, now_ms);
    } else {
        // A generation-bearing `mode=none` proposal is an explicit clear/down
        // request (the initial empty store has generation 0 and returned
        // above). It is the only user path to lane2's disconnect entry.
        let _ = service.disconnect(now_ms);
    }
}

/// Kernel-internal control entry (trusted CPU0 callers only; not a user
/// syscall or new Linux ABI). Returns the new link-state generation.
pub fn apply_config(config: NetworkConfigV1) -> Result<u64, Errno> {
    let now_ms = PLATFORM.now_ms();
    with(|s| s.apply_config(config, now_ms))
}

/// Kernel-internal administrator disconnect. Returns the link-state epoch.
pub fn disconnect() -> Result<u64, Errno> {
    let now_ms = PLATFORM.now_ms();
    with(|s| s.disconnect(now_ms))
}

pub fn poll_turn(now_ms: u64) -> bool {
    with(|s| {
        apply_pending_config(s, now_ms);
        Ok(s.poll_turn(now_ms))
    })
    .unwrap_or(false)
}
pub fn status() -> Result<Status, Errno> {
    with(|s| Ok(s.status()))
}
