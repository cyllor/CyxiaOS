//! SVC 0x46 dispatch for the netconfig guest. The request wire mirrors
//! `user/net/src/wire.rs` (strict decode: unknown op, nonzero reserved word,
//! a descriptor wider than 32 bits or an oversized length is EINVAL and
//! creates nothing). Without the run's capability only LOG and EXIT are
//! served; every other op is refused with EPERM and counted.
use super::super::super::sec_n_broker::{self, app_guest, app_guest::Flow};
use super::backend::Backend;
use cyxia_arch_aarch64::timer;
use cyxia_kernel_core::security::network::profile::ADDRESS_MODE_DHCP;
use cyxia_net_transport::device::Port;
use cyxia_net_transport::tcp_set::DhcpState;
use cyxia_posix::Errno;
use cyxia_posix::inet::{Handle, InetSockets, SOCK_STREAM};

/// The authorized netconfig run's owner id.
pub(super) const OWNER: u32 = 1;
pub(super) const MAX_PAYLOAD: usize = 8192;
pub(super) const COMMAND_OFFSET: usize = 12_288;
const CONFIG_VIEW_LEN: usize = 16;
/// Console bytes accepted from one LOG request.
const LOG_LIMIT: usize = 512;
/// Pace after each EAGAIN so a guest retry loop is bounded in wall time.
const AGAIN_PACE_MS: u64 = 1;

const OP_SOCKET: u64 = 1;
const OP_BIND: u64 = 2;
const OP_LISTEN: u64 = 3;
const OP_CONNECT: u64 = 4;
const OP_ACCEPT: u64 = 5;
const OP_SEND: u64 = 6;
const OP_RECV: u64 = 7;
const OP_SHUTDOWN: u64 = 8;
const OP_CLOSE: u64 = 9;
const OP_GETCONFIG: u64 = 10;
const OP_LOG: u64 = 0x20;
const OP_EXIT: u64 = 0x21;

struct Request {
    op: u64,
    fd: u32,
    a: u64,
    b: u64,
    len: usize,
}

fn decode(op: u64, words: [u64; 5]) -> Option<Request> {
    let known = (OP_SOCKET..=OP_GETCONFIG).contains(&op) || op == OP_LOG || op == OP_EXIT;
    if !known || words[4] != 0 || words[3] > MAX_PAYLOAD as u64 {
        return None;
    }
    Some(Request {
        op,
        fd: u32::try_from(words[0]).ok()?,
        a: words[1],
        b: words[2],
        len: words[3] as usize,
    })
}

fn status(result: Result<u64, Errno>) -> u64 {
    match result {
        Ok(value) => value,
        Err(errno) => (-i64::from(errno as i32)) as u64,
    }
}

fn pace(ms: u64) {
    let until = timer::ticks().saturating_add((timer::frequency() / 1000).max(1) * ms);
    while timer::ticks() < until {
        core::hint::spin_loop();
    }
}

fn dhcp_code(state: DhcpState) -> u8 {
    match state {
        DhcpState::NotApplicable => 0,
        DhcpState::Pending => 1,
        DhcpState::Assigned => 2,
        DhcpState::Failed => 3,
    }
}

/// Mirrors `NetConfigView::to_bytes` in user/net/src/view.rs.
pub(super) fn config_view<P: Port>(backend: &Backend<'_, '_, P>) -> [u8; CONFIG_VIEW_LEN] {
    let profile = backend.profile();
    let set = backend.set_ref();
    let mut b = [0u8; CONFIG_VIEW_LEN];
    b[0] = profile.address_mode;
    b[1] = if profile.address_mode == ADDRESS_MODE_DHCP {
        dhcp_code(set.dhcp_state())
    } else {
        0
    };
    if let Some(config) = set.acquired() {
        b[2] = config.prefix_len;
        b[4..8].copy_from_slice(&config.ipv4);
        b[8..12].copy_from_slice(&config.gateway);
    }
    b[12..14].copy_from_slice(&profile.active_limit.to_le_bytes());
    b
}

pub(super) struct Session<'x, 's, 'a, P: Port> {
    pub(super) sockets: &'x mut InetSockets<Backend<'s, 'a, P>>,
    pub(super) scratch: &'x mut [u8; MAX_PAYLOAD],
    pub(super) authorized: bool,
}

impl<P: Port> Session<'_, '_, '_, P> {
    pub(super) fn dispatch(&mut self, op: u64, words: [u64; 5]) -> Flow {
        let Some(request) = decode(op, words) else {
            return Flow::Resume(status(Err(Errno::Inval)));
        };
        match request.op {
            OP_LOG => {
                self.log(request.len);
                Flow::Resume(0)
            }
            OP_EXIT => Flow::Exit(request.a),
            _ if !self.authorized => {
                self.sockets.backend_mut().stats.unauthorized += 1;
                Flow::Resume(status(Err(Errno::Perm)))
            }
            _ => {
                // Closing a descriptor still releases its owner reference on
                // transport failure. Other operations must observe the error.
                if let Err(errno) = self.sockets.backend_mut().poll(sec_n_broker::now_ms())
                    && request.op != OP_CLOSE
                {
                    return Flow::Resume(status(Err(errno)));
                }
                let result = self.serve(&request);
                if result == Err(Errno::Again) {
                    pace(AGAIN_PACE_MS);
                }
                Flow::Resume(status(result))
            }
        }
    }

    fn log(&mut self, len: usize) {
        let line = &mut self.scratch[..len.min(LOG_LIMIT)];
        app_guest::read(line);
        for byte in line.iter_mut() {
            if !(byte.is_ascii_graphic() || *byte == b' ' || *byte == b'\n') {
                *byte = b'?';
            }
        }
        for fragment in line.chunks(96) {
            super::super::super::super::log(fragment);
        }
    }

    fn descriptor(&mut self, handle: Handle) -> Result<u64, Errno> {
        if handle.raw() <= i32::MAX as u64 {
            return Ok(handle.raw());
        }
        let _ = self.sockets.close(OWNER, handle);
        Err(Errno::Mfile)
    }

    fn serve(&mut self, r: &Request) -> Result<u64, Errno> {
        let handle = Handle::from_raw(u64::from(r.fd));
        let port = || u16::try_from(r.a).map_err(|_| Errno::Inval);
        match r.op {
            OP_SOCKET => {
                InetSockets::<Backend<'_, '_, P>>::domain_supported(
                    u32::try_from(r.a).map_err(|_| Errno::Inval)?,
                )?;
                let kind = u32::try_from(r.b).map_err(|_| Errno::Inval)?;
                // The app-net broker is a TCP-only guest ABI. Keep the
                // historical SOCK_DGRAM rejection even though the shared
                // InetSockets layer can allocate datagram endpoints for the
                // separately gated Linux InternetClient path.
                if kind != SOCK_STREAM {
                    return Err(Errno::Protonosupport);
                }
                let handle = self.sockets.socket(OWNER, kind)?;
                self.descriptor(handle)
            }
            OP_BIND => self.sockets.bind(OWNER, handle, port()?).map(|()| 0),
            OP_LISTEN => self.sockets.listen(OWNER, handle).map(|()| 0),
            OP_CONNECT => {
                let ip = u32::try_from(r.a).map_err(|_| Errno::Inval)?.to_be_bytes();
                let port = u16::try_from(r.b).map_err(|_| Errno::Inval)?;
                self.sockets.connect(OWNER, handle, ip, port).map(|()| 0)
            }
            OP_ACCEPT => {
                let accepted = self.sockets.accept(OWNER, handle)?;
                self.descriptor(accepted)
            }
            OP_SEND => {
                let bytes = &mut self.scratch[..r.len];
                app_guest::read(bytes);
                self.sockets.send(OWNER, handle, bytes).map(|n| n as u64)
            }
            OP_RECV => {
                let n = self
                    .sockets
                    .recv(OWNER, handle, &mut self.scratch[..r.len])?;
                app_guest::write(&self.scratch[..n]);
                Ok(n as u64)
            }
            OP_SHUTDOWN => self.sockets.shutdown_write(OWNER, handle).map(|()| 0),
            OP_CLOSE => self.sockets.close(OWNER, handle).map(|()| 0),
            OP_GETCONFIG => {
                let view = config_view(self.sockets.backend());
                app_guest::write(&view);
                Ok(CONFIG_VIEW_LEN as u64)
            }
            _ => Err(Errno::Inval),
        }
    }
}
