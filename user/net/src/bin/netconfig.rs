//! `netconfig` EL0 guest: `show`, the read-only `set` refusal, and the
//! fixture's socket probes. The kernel stages one command per run in the
//! broker page; every wait is bounded by `AGAIN_LIMIT` (the kernel paces
//! each EAGAIN answer), so a silent peer ends the run, never hangs it.
#![no_std]
#![no_main]

use cyxia_net_user::sys;
use cyxia_net_user::*;

const AGAIN_LIMIT: u32 = 30_000;
const MESSAGE: &[u8] = b"cyxia-app-net-echo-0123456789\n";
const MAX_QUOTA: usize = 16;

type Step<T> = Result<T, (&'static [u8], i32)>;

fn retry<T>(stage: &'static [u8], mut op: impl FnMut() -> Result<T, i32>) -> Step<T> {
    for _ in 0..AGAIN_LIMIT {
        match op() {
            Err(EAGAIN) => continue,
            other => return other.map_err(|errno| (stage, errno)),
        }
    }
    Err((stage, EAGAIN))
}

fn report(tag: &[u8], result: Step<u64>) -> u64 {
    let mut buf = [0u8; 160];
    let mut line = Line::new(&mut buf);
    line.text(tag);
    let code = match result {
        Ok(value) => {
            line.text(b" ok=1 value=").num(value);
            0
        }
        Err((stage, errno)) => {
            line.text(b" ok=0 stage=")
                .text(stage)
                .text(b" errno=")
                .num(errno as u64);
            1
        }
    };
    line.text(b"\n");
    let n = line.len();
    sys::log(&buf[..n]);
    code
}

/// Write MESSAGE, read it back, half-close, drain to EOF. Returns bytes echoed.
fn exchange(sock: i32) -> Step<u64> {
    let mut sent = 0;
    while sent < MESSAGE.len() {
        sent += retry(b"send", || sys::send(sock, &MESSAGE[sent..]))?;
    }
    let mut back = [0u8; 64];
    let mut got = 0;
    while got < MESSAGE.len() {
        let n = retry(b"recv", || sys::recv(sock, &mut back[got..MESSAGE.len()]))?;
        if n == 0 {
            return Err((b"early-eof", 0));
        }
        got += n;
    }
    if &back[..got] != MESSAGE {
        return Err((b"mismatch", 0));
    }
    Ok(got as u64)
}

fn drain_and_close(sock: i32) -> Step<()> {
    retry(b"shutdown", || sys::shutdown_write(sock))?;
    let mut rest = [0u8; 64];
    while retry(b"drain", || sys::recv(sock, &mut rest))? != 0 {}
    sys::close(sock).map_err(|e| (&b"close"[..], e))
}

fn open(ip: [u8; 4], port: u16) -> Step<i32> {
    let sock = sys::socket().map_err(|e| (&b"socket"[..], e))?;
    if let Err(error) = retry(b"connect", || sys::connect(sock, ip, port)) {
        let _ = sys::close(sock);
        return Err(error);
    }
    Ok(sock)
}

fn echo(cmd: Command) -> Step<u64> {
    let sock = open(cmd.ip, cmd.port)?;
    let bytes = exchange(sock)?;
    drain_and_close(sock)?;
    Ok(bytes)
}

// The host half-closes after its challenge. Read through FIN before sending
// the reversed bytes, so a host-side echo cannot satisfy the oracle.
fn answer_client(sock: i32) -> Step<u64> {
    let mut bytes = [0u8; 128];
    let mut used = 0;
    while used < bytes.len() {
        let n = retry(b"recv", || sys::recv(sock, &mut bytes[used..]))?;
        if n == 0 {
            break;
        }
        used += n;
    }
    if used == 0 || used == bytes.len() {
        return Err((b"challenge-length", 0));
    }
    bytes[..used].reverse();
    let mut sent = 0;
    while sent < used {
        let n = retry(b"send", || sys::send(sock, &bytes[sent..used]))?;
        if n == 0 {
            return Err((b"short-write", 0));
        }
        sent += n;
    }
    retry(b"shutdown", || sys::shutdown_write(sock))?;
    sys::close(sock).map_err(|e| (&b"close-client"[..], e))?;
    Ok(used as u64)
}

fn probe_passive(cmd: Command) -> Step<u64> {
    let listener = sys::socket().map_err(|e| (&b"socket"[..], e))?;
    sys::bind(listener, cmd.port).map_err(|e| (&b"bind"[..], e))?;
    sys::listen_bound(listener).map_err(|e| (&b"listen"[..], e))?;
    expect_err(b"empty-accept", sys::accept(listener), EAGAIN)?;
    sys::log(b"APPNET_LISTEN_READY\n");
    let mut bytes = 0;
    for client in 0..cmd.count {
        let sock = retry(b"accept", || sys::accept(listener))?;
        if client + 1 == cmd.count {
            // Closing the listener must leave the accepted stream usable.
            sys::close(listener).map_err(|e| (&b"close-listener"[..], e))?;
        }
        bytes += answer_client(sock)?;
    }
    Ok(bytes)
}

fn expect_err(stage: &'static [u8], result: Result<i32, i32>, errno: i32) -> Step<()> {
    match result {
        Err(e) if e == errno => Ok(()),
        Err(e) => Err((stage, e)),
        Ok(sock) => {
            let _ = sys::close(sock);
            Err((stage, 0))
        }
    }
}

fn probe_domain() -> Step<u64> {
    expect_err(
        b"inet6",
        sys::socket_with(AF_INET6, SOCK_STREAM),
        EAFNOSUPPORT,
    )?;
    expect_err(
        b"dgram",
        sys::socket_with(AF_INET, SOCK_DGRAM),
        EPROTONOSUPPORT,
    )?;
    Ok(2)
}

fn probe_egress(cmd: Command) -> Step<u64> {
    expect_err(
        b"egress",
        open(cmd.ip, cmd.port).map_err(|(_, e)| e),
        EACCES,
    )?;
    Ok(1)
}

/// Fill the active quota, prove the next connect is refused, then prove the
/// first stream still carries data.
fn probe_quota(cmd: Command) -> Step<u64> {
    let depth = usize::from(cmd.count).clamp(1, MAX_QUOTA);
    let mut socks = [-1i32; MAX_QUOTA];
    for slot in socks.iter_mut().take(depth) {
        *slot = open(cmd.ip, cmd.port)?;
    }
    expect_err(
        b"over-quota",
        open(cmd.ip, cmd.port).map_err(|(_, e)| e),
        ENOBUFS,
    )?;
    let bytes = exchange(socks[0])?;
    drain_and_close(socks[0])?;
    for &sock in socks.iter().take(depth).skip(1) {
        let _ = sys::close(sock);
    }
    Ok(bytes)
}

fn probe_unauthorized() -> Step<u64> {
    expect_err(b"socket", sys::socket(), EPERM)?;
    sys::getconfig()
        .map(drop)
        .err()
        .filter(|&e| e == EPERM)
        .ok_or((&b"getconfig"[..], 0))?;
    Ok(1)
}

fn show() -> u64 {
    match sys::getconfig() {
        Ok(view) => {
            let mut buf = [0u8; 128];
            let n = format_show(&view, &mut buf);
            sys::log(&buf[..n]);
            0
        }
        Err(errno) => report(b"netconfig: show", Err((b"getconfig", errno))),
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start() -> ! {
    let Some(cmd) = sys::command() else {
        sys::log(b"netconfig: no command staged\n");
        sys::exit(64)
    };
    let code = match cmd.kind {
        CMD_SHOW => show(),
        CMD_SET => {
            sys::log(SET_REFUSAL);
            2
        }
        CMD_ECHO => report(b"APPNET_ECHO", echo(cmd)),
        CMD_PROBE_DOMAIN => report(b"APPNET_DOMAIN", probe_domain()),
        CMD_PROBE_EGRESS => report(b"APPNET_EGRESS", probe_egress(cmd)),
        CMD_PROBE_QUOTA => report(b"APPNET_QUOTA", probe_quota(cmd)),
        CMD_PROBE_UNAUTHORIZED => report(b"APPNET_UNAUTHORIZED", probe_unauthorized()),
        CMD_PROBE_PASSIVE => report(b"APPNET_PASSIVE", probe_passive(cmd)),
        _ => 64,
    };
    sys::exit(code)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    sys::exit(255)
}
