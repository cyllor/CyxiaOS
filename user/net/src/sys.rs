//! EL0 SVC 0x46 wrappers. Results are `Ok(value)` or `Err(errno)`.
use crate::wire::*;
use crate::{COMMAND_LEN, CONFIG_VIEW_LEN, Command, NetConfigView};

fn shared() -> *mut u8 {
    SHARED_VA as *mut u8
}

fn put(bytes: &[u8]) {
    for (i, byte) in bytes.iter().enumerate() {
        // SAFETY: the loader maps the broker page RW at SHARED_VA; i < MAX_PAYLOAD.
        unsafe { shared().add(i).write_volatile(*byte) };
    }
}

fn take(out: &mut [u8]) {
    for (i, byte) in out.iter_mut().enumerate() {
        // SAFETY: as in `put`.
        *byte = unsafe { shared().add(i).read_volatile() };
    }
}

fn call(request: Request) -> Result<u64, i32> {
    let ([mut a, b, c, d, e], op) = request.encode();
    // SAFETY: the app-net kernel broker services SVC 0x46 with this register
    // contract; no pointer crosses the call (bytes use the broker page).
    unsafe {
        core::arch::asm!(
            "svc #{number}", number = const SVC_APP_NET,
            inlateout("x0") a, inlateout("x1") b => _,
            inlateout("x2") c => _, inlateout("x3") d => _,
            inlateout("x4") e => _, inlateout("x8") op => _,
            clobber_abi("C"), options(nostack)
        );
    }
    decode_status(a)
}

fn fd(value: u64) -> Result<i32, i32> {
    i32::try_from(value).map_err(|_| EIO)
}

fn transfer(request: Request) -> Result<usize, i32> {
    let count = call(request)?;
    if count > u64::from(request.len) {
        return Err(EIO);
    }
    Ok(count as usize)
}

/// The command the kernel staged for this run, if any.
pub fn command() -> Option<Command> {
    let mut bytes = [0u8; COMMAND_LEN];
    for (i, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: the command block lies inside the mapped broker page.
        *byte = unsafe { shared().add(COMMAND_OFFSET + i).read_volatile() };
    }
    Command::from_bytes(&bytes)
}

pub fn socket_with(domain: u32, kind: u32) -> Result<i32, i32> {
    fd(call(Request::socket(domain, kind))?)
}
pub fn socket() -> Result<i32, i32> {
    socket_with(AF_INET, SOCK_STREAM)
}
pub fn bind(sock: i32, port: u16) -> Result<(), i32> {
    call(Request::bind(sock as u32, port)).map(drop)
}
/// Start listening on a socket previously bound with `bind`.
pub fn listen_bound(sock: i32) -> Result<(), i32> {
    call(Request::listen(sock as u32)).map(drop)
}
/// Bind a fresh socket and listen. A retry after binding uses `listen_bound`.
pub fn listen(sock: i32, port: u16) -> Result<(), i32> {
    bind(sock, port)?;
    listen_bound(sock)
}
/// On EAGAIN, retry the same socket and destination to finish its handshake.
pub fn connect(sock: i32, ip: [u8; 4], port: u16) -> Result<(), i32> {
    call(Request::connect(sock as u32, ip, port)).map(drop)
}
pub fn accept(sock: i32) -> Result<i32, i32> {
    fd(call(Request::accept(sock as u32))?)
}
pub fn send(sock: i32, bytes: &[u8]) -> Result<usize, i32> {
    let bytes = &bytes[..bytes.len().min(MAX_PAYLOAD)];
    put(bytes);
    transfer(Request::send(sock as u32, bytes.len() as u32))
}
/// `Ok(0)` is end-of-stream.
pub fn recv(sock: i32, buf: &mut [u8]) -> Result<usize, i32> {
    let limit = buf.len().min(MAX_PAYLOAD);
    let n = transfer(Request::recv(sock as u32, limit as u32))?;
    take(&mut buf[..n]);
    Ok(n)
}
pub fn shutdown_write(sock: i32) -> Result<(), i32> {
    call(Request::shutdown_write(sock as u32)).map(drop)
}
pub fn close(sock: i32) -> Result<(), i32> {
    call(Request::close(sock as u32)).map(drop)
}
pub fn getconfig() -> Result<NetConfigView, i32> {
    if call(Request::getconfig())? != CONFIG_VIEW_LEN as u64 {
        return Err(EIO);
    }
    let mut bytes = [0u8; CONFIG_VIEW_LEN];
    take(&mut bytes);
    NetConfigView::from_bytes(&bytes).ok_or(EIO)
}
pub fn log(line: &[u8]) {
    let line = &line[..line.len().min(MAX_PAYLOAD)];
    put(line);
    let _ = call(Request::log(line.len() as u32));
}
pub fn exit(code: u64) -> ! {
    let _ = call(Request::exit(code));
    loop {
        core::hint::spin_loop();
    }
}
