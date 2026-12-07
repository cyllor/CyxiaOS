//! Request/response wire shared with the kernel broker.

/// SVC immediate of the app-net broker (0x43/0x44/0x45 are taken).
pub const SVC_APP_NET: u16 = 0x46;
/// Argument registers x0..x4 carried by every request.
pub const REQUEST_WORDS: usize = 5;
/// Broker page mapped by the kernel loader (4 pages, XN).
pub const SHARED_VA: u64 = 0x0200_0000;
/// Largest payload one SEND/RECV/LOG moves through the broker page.
pub const MAX_PAYLOAD: usize = 8192;
/// Offset of the kernel-staged command inside the broker page.
pub const COMMAND_OFFSET: usize = 12_288;

pub const AF_INET: u32 = 2;
pub const AF_INET6: u32 = 10;
pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;

pub const OP_SOCKET: u32 = 1;
pub const OP_BIND: u32 = 2;
pub const OP_LISTEN: u32 = 3;
pub const OP_CONNECT: u32 = 4;
pub const OP_ACCEPT: u32 = 5;
pub const OP_SEND: u32 = 6;
pub const OP_RECV: u32 = 7;
pub const OP_SHUTDOWN: u32 = 8;
pub const OP_CLOSE: u32 = 9;
pub const OP_GETCONFIG: u32 = 10;
/// Console line from the payload (never needs the network capability).
pub const OP_LOG: u32 = 0x20;
/// Terminal: the run ends with exit code `a`.
pub const OP_EXIT: u32 = 0x21;

pub const EPERM: i32 = 1;
pub const EIO: i32 = 5;
pub const EAGAIN: i32 = 11;
pub const EACCES: i32 = 13;
pub const EPROTONOSUPPORT: i32 = 93;
pub const EAFNOSUPPORT: i32 = 97;
pub const ENETUNREACH: i32 = 101;
pub const ENOBUFS: i32 = 105;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub op: u32,
    pub fd: u32,
    pub a: u64,
    pub b: u64,
    pub len: u32,
}

impl Request {
    const fn new(op: u32, fd: u32, a: u64, b: u64, len: u32) -> Self {
        Self { op, fd, a, b, len }
    }
    pub const fn socket(domain: u32, kind: u32) -> Self {
        Self::new(OP_SOCKET, 0, domain as u64, kind as u64, 0)
    }
    pub const fn bind(fd: u32, port: u16) -> Self {
        Self::new(OP_BIND, fd, port as u64, 0, 0)
    }
    pub const fn listen(fd: u32) -> Self {
        Self::new(OP_LISTEN, fd, 0, 0, 0)
    }
    pub const fn connect(fd: u32, ip: [u8; 4], port: u16) -> Self {
        Self::new(
            OP_CONNECT,
            fd,
            u32::from_be_bytes(ip) as u64,
            port as u64,
            0,
        )
    }
    pub const fn accept(fd: u32) -> Self {
        Self::new(OP_ACCEPT, fd, 0, 0, 0)
    }
    pub const fn send(fd: u32, len: u32) -> Self {
        Self::new(OP_SEND, fd, 0, 0, len)
    }
    pub const fn recv(fd: u32, len: u32) -> Self {
        Self::new(OP_RECV, fd, 0, 0, len)
    }
    pub const fn shutdown_write(fd: u32) -> Self {
        Self::new(OP_SHUTDOWN, fd, 0, 0, 0)
    }
    pub const fn close(fd: u32) -> Self {
        Self::new(OP_CLOSE, fd, 0, 0, 0)
    }
    pub const fn getconfig() -> Self {
        Self::new(OP_GETCONFIG, 0, 0, 0, 0)
    }
    pub const fn log(len: u32) -> Self {
        Self::new(OP_LOG, 0, 0, 0, len)
    }
    pub const fn exit(code: u64) -> Self {
        Self::new(OP_EXIT, 0, code, 0, 0)
    }

    pub const fn encode(&self) -> ([u64; REQUEST_WORDS], u64) {
        (
            [self.fd as u64, self.a, self.b, self.len as u64, 0],
            self.op as u64,
        )
    }

    /// Strict decode: unknown op, nonzero reserved word, a descriptor wider
    /// than 32 bits or an oversized payload length is no request at all.
    pub fn decode(words: [u64; REQUEST_WORDS], op: u64) -> Option<Self> {
        let known = (u64::from(OP_SOCKET)..=u64::from(OP_GETCONFIG)).contains(&op)
            || op == u64::from(OP_LOG)
            || op == u64::from(OP_EXIT);
        if !known || words[4] != 0 || words[3] > MAX_PAYLOAD as u64 {
            return None;
        }
        Some(Self {
            op: op as u32,
            fd: u32::try_from(words[0]).ok()?,
            a: words[1],
            b: words[2],
            len: words[3] as u32,
        })
    }
}

/// `Ok(value)` is a nonnegative i64; `Err(errno)` is `-errno`.
pub const fn encode_status(result: Result<u64, i32>) -> u64 {
    match result {
        Ok(value) => value,
        Err(errno) => (-(errno as i64)) as u64,
    }
}

pub const fn decode_status(word: u64) -> Result<u64, i32> {
    let signed = word as i64;
    if signed >= 0 {
        Ok(word)
    } else if signed >= -(i32::MAX as i64) {
        Err((-signed) as i32)
    } else {
        Err(EIO)
    }
}
