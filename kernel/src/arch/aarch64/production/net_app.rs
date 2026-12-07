//! V0.30.3 application network slice 1 (candidate, G1-pending; opt-in
//! `v0303-app-net` diagnostic image only).
//!
//! CPU0 claims the one-shot VirtIO-net device, builds a bounded 16-slot
//! `TcpSet` from the build-staged NetworkProfile (static address or DHCPv4),
//! and runs the sealed `netconfig` EL0 guest once per fixture command over
//! SVC 0x46. Socket semantics come from `cyxia_posix::inet`; egress and the
//! active/pending quotas from the profile (`net_app_backend`).
//!
//! HONEST SCOPE:
//! * Polling only on CPU0 after the business CPUs stopped; no IRQ path, no
//!   latency claim (stock QEMU checks are functional; timing is NOT_RUN).
//! * The capability is the fixture's: runs staged with `authorized` act as
//!   owner 1 under the diagnostic `BootIdentity::FIXTURE` epoch; the
//!   unauthorized run gets EPERM for every socket op and creates nothing.
//!   This is no production deployment or signed authority.
//! * A profile that fails `NetworkProfile::parse` starts nothing (word 201);
//!   the boot continues. DHCP waits are bounded by the TcpSet deadline.
//! * This image replaces the SEC-N Echo service: the NIC is claimed once.
//!
//! Evidence words 200..207 (see `evidence.rs`).
//!
//! UNSAFE BOUNDARY REGISTRATION: RX/TX/SCRATCH (static mut, `.bss.sec_n`)
//! are borrowed exactly once, guarded by the SERVED swap, on CPU0; the
//! `TcpSet` borrowing them is dropped before `serve` returns.
#[path = "net_app_backend.rs"]
mod backend;
#[path = "net_app_broker.rs"]
mod broker;

use super::super::{report, sec_n_broker};
use super::evidence;
use crate::net_device;
use crate::virtio_platform::Board;
use backend::{Backend, SLOTS, Stats};
use broker::{COMMAND_OFFSET, MAX_PAYLOAD, OWNER, Session};
use core::sync::atomic::{AtomicBool, Ordering};
use cyxia_arch_aarch64::timer;
use cyxia_contracts::BootInfo;
use cyxia_driver_virtio::net::BatchedNet;
use cyxia_kernel_core::security::network::profile::{ADDRESS_MODE_DHCP, NetworkProfile};
use cyxia_net_transport::device::VirtioPort;
use cyxia_net_transport::tcp_set::{
    AddressSource, DhcpState, Link, NetConfig, SLOT_BUFFER_SIZE, SocketStorage, TcpSet,
};
use cyxia_posix::inet::InetSockets;
use sec_n_broker::app_guest::{self, Stop};

type Nic<'a> = VirtioPort<'a, Board, BatchedNet>;

static PROFILE_WIRE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/net-profile.bin"));
/// SVCs one guest command may issue (each EAGAIN is paced 1 ms).
const GUEST_SVC_BUDGET: u64 = 60_000;
/// DHCP acquisition wait: paced 1 ms turns, beyond the TcpSet's own deadline.
const DHCP_WAIT_TURNS: u32 = 75_000;
/// Turns that let closing streams flush their FINs before the device stops.
const SETTLE_TURNS: u32 = 500;
const CMD_SHOW: u8 = 1;
const CMD_SET: u8 = 2;
const CMD_ECHO: u8 = 3;
const CMD_PROBE_DOMAIN: u8 = 4;
const CMD_PROBE_EGRESS: u8 = 5;
const CMD_PROBE_QUOTA: u8 = 6;
const CMD_PROBE_UNAUTHORIZED: u8 = 7;
#[cfg(feature = "v0303-app-net-passive-probe")]
const CMD_PROBE_PASSIVE: u8 = 8;

#[cfg_attr(feature = "v020-production", unsafe(link_section = ".bss.sec_n"))]
static mut RX: [[u8; SLOT_BUFFER_SIZE]; SLOTS] = [[0; SLOT_BUFFER_SIZE]; SLOTS];
#[cfg_attr(feature = "v020-production", unsafe(link_section = ".bss.sec_n"))]
static mut TX: [[u8; SLOT_BUFFER_SIZE]; SLOTS] = [[0; SLOT_BUFFER_SIZE]; SLOTS];
#[cfg_attr(feature = "v020-production", unsafe(link_section = ".bss.sec_n"))]
static mut SCRATCH: [u8; MAX_PAYLOAD] = [0; MAX_PAYLOAD];
static SERVED: AtomicBool = AtomicBool::new(false);

/// Result of the one-shot app-net run (evidence words 200..207).
#[derive(Clone, Copy, Default)]
pub(super) struct AppOutcome {
    device: bool,
    started: bool,
    profile_rejected: bool,
    dhcp_state: u64,
    stats: Stats,
}

/// One staged guest command: (kind, target ip, port, count, authorized).
struct Command {
    kind: u8,
    ip: [u8; 4],
    port: u16,
    count: u16,
    authorized: bool,
}

impl Command {
    /// Mirrors `Command::to_bytes` in user/net/src/view.rs.
    fn bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = self.kind;
        b[2..4].copy_from_slice(&self.port.to_le_bytes());
        b[4..8].copy_from_slice(&self.ip);
        b[8..10].copy_from_slice(&self.count.to_le_bytes());
        b
    }
}

fn pace() {
    let until = timer::ticks().saturating_add((timer::frequency() / 1000).max(1));
    while timer::ticks() < until {
        core::hint::spin_loop();
    }
}

fn dhcp_code(state: DhcpState) -> u64 {
    match state {
        DhcpState::NotApplicable => 0,
        DhcpState::Pending => 1,
        DhcpState::Assigned => 2,
        DhcpState::Failed => 3,
    }
}

fn source(profile: &NetworkProfile) -> Option<AddressSource> {
    if profile.address_mode == ADDRESS_MODE_DHCP {
        return Some(AddressSource::Dhcp);
    }
    NetConfig::checked(profile.ipv4, profile.prefix_len, profile.gateway)
        .ok()
        .map(AddressSource::Static)
}

/// The fixture's command sequence for this profile.
fn commands(profile: &NetworkProfile) -> [Command; 7] {
    let (ip, port) = (profile.egress_ip, profile.egress_port);
    let cmd = |kind, port, count, authorized| Command {
        kind,
        ip,
        port,
        count,
        authorized,
    };
    [
        cmd(CMD_SHOW, port, 0, true),
        cmd(CMD_SET, port, 0, true),
        cmd(CMD_PROBE_DOMAIN, port, 0, true),
        cmd(CMD_PROBE_EGRESS, port.wrapping_add(1).max(1), 0, true),
        cmd(CMD_ECHO, port, 0, true),
        cmd(CMD_PROBE_QUOTA, port, profile.active_limit, true),
        cmd(CMD_PROBE_UNAUTHORIZED, port, 0, false),
    ]
}

fn run_command(
    layout: &sec_n_broker::Layout,
    sockets: &mut InetSockets<Backend<'_, '_, Nic<'_>>>,
    scratch: &mut [u8; MAX_PAYLOAD],
    command: &Command,
) {
    app_guest::prepare(layout, COMMAND_OFFSET, &command.bytes());
    let mut session = Session {
        sockets,
        scratch,
        authorized: command.authorized,
    };
    let result = app_guest::run(layout, GUEST_SVC_BUDGET, &mut |op, words| {
        session.dispatch(op, words)
    });
    // Process exit: every endpoint the run left open is reclaimed once.
    sockets.reclaim_owner(OWNER);
    let (code, stop) = match result {
        Ok(code) => (code, 0),
        Err(stop @ (Stop::Fault | Stop::ForeignSvc | Stop::Budget)) => (u64::MAX, stop as u64),
    };
    report("V0303_APP_NET_RUN", u64::from(command.kind), code, stop);
}

fn wait_for_address(sockets: &mut InetSockets<Backend<'_, '_, Nic<'_>>>) {
    for _ in 0..DHCP_WAIT_TURNS {
        let backend = sockets.backend_mut();
        if backend.poll(sec_n_broker::now_ms()).is_err()
            || backend.set_ref().dhcp_state() != DhcpState::Pending
        {
            return;
        }
        pace();
    }
}

fn settle(sockets: &mut InetSockets<Backend<'_, '_, Nic<'_>>>) {
    for _ in 0..SETTLE_TURNS {
        if sockets.backend_mut().poll(sec_n_broker::now_ms()).is_err() {
            return;
        }
        pace();
    }
}

fn serve_device(dev: &mut BatchedNet, profile: NetworkProfile) -> AppOutcome {
    let mut outcome = AppOutcome::default();
    let Some(source) = source(&profile) else {
        outcome.profile_rejected = true;
        return outcome;
    };
    let mut seed = [0u8; 8];
    if SERVED.swap(true, Ordering::AcqRel) || !sec_n_broker::fixture_entropy(&mut seed) {
        report("V0303_APP_NET_UNAVAILABLE", 0, 0, 0);
        return outcome;
    }
    let link = Link {
        mac: dev.mac(),
        random_seed: u64::from_le_bytes(seed) | 1,
    };
    let port = VirtioPort {
        net: dev,
        platform: &Board,
    };
    let mut storage = [SocketStorage::EMPTY; SLOTS + 1];
    // SAFETY: one-shot (SERVED swap above) on CPU0; the only references ever
    // formed to these buffers (see module header).
    let (rx, tx, scratch) = unsafe {
        (
            &mut *core::ptr::addr_of_mut!(RX),
            &mut *core::ptr::addr_of_mut!(TX),
            &mut *core::ptr::addr_of_mut!(SCRATCH),
        )
    };
    let mut set = match TcpSet::new_with_buffer_limit(
        port,
        link,
        source,
        sec_n_broker::now_ms(),
        rx,
        tx,
        &mut storage,
        profile.conn_buffer_bytes as usize,
    ) {
        Ok(set) => set,
        Err(error) => {
            report("V0303_APP_NET_SET_ERROR", error as u64, 0, 0);
            return outcome;
        }
    };
    let mut sockets = InetSockets::new(
        Backend::new(&mut set, profile),
        cyxia_posix::inet::MAX_INET_ENDPOINTS,
    );
    outcome.started = true;
    let layout = sec_n_broker::load_guest();
    report(
        "V0303_APP_NET_GUEST",
        layout.entry,
        layout.used_frames as u64,
        sec_n_broker::GUEST_ELF.len() as u64,
    );
    let script = commands(&profile);
    let (first, rest) = script.split_at(1);
    run_command(&layout, &mut sockets, scratch, &first[0]);
    if profile.address_mode == ADDRESS_MODE_DHCP {
        wait_for_address(&mut sockets);
        let set = sockets.backend().set_ref();
        let address = set
            .acquired()
            .map_or(0, |c| u64::from(u32::from_be_bytes(c.ipv4)));
        report(
            "V0303_APP_NET_DHCP",
            dhcp_code(set.dhcp_state()),
            address,
            0,
        );
        run_command(&layout, &mut sockets, scratch, &first[0]);
    }
    for command in rest {
        run_command(&layout, &mut sockets, scratch, command);
    }
    #[cfg(feature = "v0303-app-net-passive-probe")]
    run_command(
        &layout,
        &mut sockets,
        scratch,
        &Command {
            kind: CMD_PROBE_PASSIVE,
            ip: [0; 4],
            port: 18080,
            count: 2,
            authorized: true,
        },
    );
    settle(&mut sockets);
    outcome.dhcp_state = dhcp_code(sockets.backend().set_ref().dhcp_state());
    outcome.stats = sockets.backend().stats;
    outcome
}

/// One-shot app-net run on CPU0 (after the business CPUs stopped).
pub(super) fn serve(info: &BootInfo) -> AppOutcome {
    let profile = match NetworkProfile::parse(PROFILE_WIRE) {
        Ok(profile) => profile,
        Err(error) => {
            report("V0303_APP_NET_PROFILE_REJECTED", error as u64, 0, 0);
            return AppOutcome {
                profile_rejected: true,
                ..AppOutcome::default()
            };
        }
    };
    report(
        "V0303_APP_NET_PROFILE",
        profile.config_epoch,
        u64::from(profile.address_mode),
        u64::from(profile.active_limit),
    );
    let epoch = sec_n_broker::BootIdentity::FIXTURE.boot_epoch();
    let outcome = match net_device::with_device(info, epoch, |dev| serve_device(dev, profile)) {
        Ok(outcome) => {
            // The device was stopped after the run; account its custody.
            match net_device::terminal_custody(epoch) {
                Ok(custody) => {
                    let [rx, tx] = custody.chains;
                    report(
                        "V0303_APP_NET_RESET_CUSTODY",
                        u64::from(custody.reset.is_ok()),
                        rx.iter().flatten().count() as u64,
                        tx.iter().flatten().count() as u64,
                    );
                }
                Err(error) => report("V0303_APP_NET_RESET_UNCONFIRMED", error as u64, 0, 0),
            }
            AppOutcome {
                device: true,
                ..outcome
            }
        }
        Err(error) => {
            report(
                "V0303_APP_NET_ABSENT",
                error as u64,
                info.virtio_count as u64,
                0,
            );
            AppOutcome::default()
        }
    };
    report(
        "V0303_APP_NET_END",
        u64::from(outcome.started),
        outcome.stats.unauthorized,
        outcome.stats.egress_denials,
    );
    outcome
}

/// Evidence seal: words 200..207 (CPU0, after the page was zeroed).
pub(super) fn publish(outcome: &AppOutcome) {
    let stats = outcome.stats;
    // Wave-11 words: the device is real; this image runs no Echo relay.
    evidence::put(evidence::W11_REAL_NET_DEVICE, u64::from(outcome.device));
    evidence::put(evidence::W11_TCP_TO_LOCAL_ECHO, 0);
    evidence::put(evidence::W11_ADMISSION_LEASES, 0);
    evidence::put(evidence::W11_ECHO_BYTES, 0);
    evidence::put(evidence::W11_TLS_ECHO_TURN_VERIFIED, 0);
    evidence::put(evidence::W30_APP_NET_STARTED, u64::from(outcome.started));
    evidence::put(
        evidence::W30_APP_NET_PROFILE_REJECTED,
        u64::from(outcome.profile_rejected),
    );
    evidence::put(evidence::W30_APP_NET_ACTIVE_PEAK, stats.active_peak);
    evidence::put(evidence::W30_APP_NET_EGRESS_DENIALS, stats.egress_denials);
    evidence::put(evidence::W30_APP_NET_UNAUTHORIZED, stats.unauthorized);
    evidence::put(evidence::W30_APP_NET_RECLAIMS, stats.reclaims);
    evidence::put(evidence::W30_APP_NET_DHCP_STATE, outcome.dhcp_state);
    evidence::put(evidence::W30_APP_NET_QUOTA_DENIALS, stats.quota_denials);
}
