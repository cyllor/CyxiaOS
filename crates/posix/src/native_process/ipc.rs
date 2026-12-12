//! AArch64 little-endian local IPC adapter. The protected group supplies
//! checked access to the current, stopped address space. This adapter has no
//! process lookup, user-pointer dereference, scheduler or ambient authority.
//! Only a nonblocking data path and a zero-timeout ppoll are admitted.

use super::{Descriptors, Pipes};
use crate::ancillary::{MAX_RIGHTS, parse_control};
use crate::{Errno, O_CLOEXEC, O_NONBLOCK};

const AF_UNIX: u64 = 1;
const SOCK_STREAM: u32 = 1;
const MSG_CTRUNC: u32 = 8;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_NOSIGNAL: u64 = 0x4000;
const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
const WINDOW: usize = 1024;
const MAX_IOV: usize = 4;
const CONTROL: usize = MAX_RIGHTS * 24;
const POLL_MAX: usize = 16;

pub trait UserMemory {
    fn read(&self, address: u64, bytes: &mut [u8]) -> Result<(), Errno>;
    fn writable(&self, address: u64, count: usize) -> Result<(), Errno>;
    fn write(&self, address: u64, bytes: &[u8]) -> Result<(), Errno>;
}

fn word(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

struct Message {
    header: Option<u64>,
    iov: [(u64, usize); MAX_IOV],
    size: usize,
    control: u64,
    capacity: usize,
}

impl Message {
    fn decode(memory: &impl UserMemory, regs: &[u64; 31], send: bool) -> Result<Self, Errno> {
        let mut msg = Self {
            header: None,
            iov: [(0, 0); MAX_IOV],
            size: 0,
            control: 0,
            capacity: 0,
        };
        if matches!(regs[8], 63 | 64) {
            msg.size = regs[2].min(WINDOW as u64) as usize;
            msg.iov[0] = (regs[1], msg.size);
            return Ok(msg);
        }
        let mut header = [0u8; 56];
        memory.read(regs[1], &mut header)?;
        if word(&header, 0) != 0 || header[8..12] != [0; 4] {
            return Err(Errno::Opnotsupp);
        }
        let count = word(&header, 24);
        if !(1..=MAX_IOV as u64).contains(&count) {
            return Err(Errno::Inval);
        }
        let count = count as usize;
        let mut vectors = [0u8; MAX_IOV * 16];
        memory.read(word(&header, 16), &mut vectors[..count * 16])?;
        for (slot, vector) in msg.iov[..count].iter_mut().zip(vectors.chunks_exact(16)) {
            let base = word(vector, 0);
            let length = word(vector, 8);
            base.checked_add(length).ok_or(Errno::Fault)?;
            let n = length.min((WINDOW - msg.size) as u64) as usize;
            *slot = (base, n);
            msg.size += n;
        }
        msg.header = Some(regs[1].checked_add(40).ok_or(Errno::Fault)?);
        msg.control = word(&header, 32);
        let capacity = word(&header, 40);
        if send && capacity > CONTROL as u64 {
            return Err(Errno::Inval);
        }
        msg.capacity = capacity.min(CONTROL as u64) as usize;
        if msg.capacity != 0 && msg.control == 0 {
            return Err(Errno::Fault);
        }
        Ok(msg)
    }

    fn gather(&self, memory: &impl UserMemory, data: &mut [u8]) -> Result<(), Errno> {
        let mut offset = 0;
        for &(base, n) in &self.iov {
            if n != 0 {
                memory.read(base, &mut data[offset..offset + n])?;
                offset += n;
            }
        }
        Ok(())
    }

    fn publish(
        &self,
        memory: &impl UserMemory,
        bytes: &[u8],
        fds: &[i32],
        truncated: bool,
    ) -> Result<(), Errno> {
        let mut control = [0u8; 16 + MAX_RIGHTS * 4];
        let mut used = 0;
        if !fds.is_empty() {
            let length = 16 + fds.len() * 4;
            if length > self.capacity {
                return Err(Errno::Io);
            }
            used = ((length + 7) & !7).min(self.capacity);
            control[..8].copy_from_slice(&(length as u64).to_le_bytes());
            control[8..12].copy_from_slice(&1i32.to_le_bytes()); // SOL_SOCKET
            control[12..16].copy_from_slice(&1i32.to_le_bytes()); // SCM_RIGHTS
            for (dest, fd) in control[16..].chunks_exact_mut(4).zip(fds) {
                dest.copy_from_slice(&fd.to_le_bytes());
            }
        }
        let mut result = [0u8; 12];
        result[..8].copy_from_slice(&(used as u64).to_le_bytes());
        if truncated {
            result[8..].copy_from_slice(&MSG_CTRUNC.to_le_bytes());
        }
        // Validate all output fragments before publishing any result. The
        // checked write pass can still fail; the caller retains the ticket.
        for commit in [false, true] {
            let put = |address, data: &[u8]| {
                if commit {
                    memory.write(address, data)
                } else {
                    memory.writable(address, data.len())
                }
            };
            let mut remaining = bytes;
            for &(address, n) in &self.iov {
                let n = n.min(remaining.len());
                if n != 0 {
                    put(address, &remaining[..n])?;
                    remaining = &remaining[n..];
                }
            }
            if used != 0 {
                put(self.control, &control[..used])?;
            }
            if let Some(address) = self.header {
                put(address, &result)?;
            }
        }
        Ok(())
    }
}

impl Descriptors<'_> {
    /// Called only after the kernel has matched the signed role, registration,
    /// current actor, VM incarnation and syscall number.
    pub fn local_ipc(
        &mut self,
        pipes: &mut Pipes,
        memory: &impl UserMemory,
        regs: &[u64; 31],
    ) -> Result<i64, Errno> {
        match regs[8] {
            199 => self.socketpair_to_user(pipes, memory, regs),
            73 => self.ppoll_now(pipes, memory, regs),
            63 | 64 | 211 | 212 => {
                let fd = i32::try_from(regs[0]).map_err(|_| Errno::Badf)?;
                if !self.is_socket(fd)? {
                    return Err(Errno::Badf);
                }
                let send = matches!(regs[8], 64 | 211);
                let flags = if matches!(regs[8], 63 | 64) {
                    0
                } else {
                    regs[2]
                };
                let allowed = MSG_DONTWAIT | if send { MSG_NOSIGNAL } else { MSG_CMSG_CLOEXEC };
                if flags & !allowed != 0
                    || (flags & MSG_DONTWAIT == 0 && self.flags(fd)? & O_NONBLOCK == 0)
                {
                    return Err(Errno::Opnotsupp);
                }
                if !send {
                    self.authorize_receive(fd)?;
                }
                let message = Message::decode(memory, regs, send)?;
                let mut data = [0u8; WINDOW];
                let window = &mut data[..message.size];
                let n = if send {
                    let mut control = [0u8; CONTROL];
                    let control = &mut control[..message.capacity];
                    if !control.is_empty() {
                        memory.read(message.control, control)?;
                    }
                    let (fds, count) = parse_control(control)?;
                    message.gather(memory, window)?;
                    self.sendmsg(pipes, fd, window, &fds[..count])?
                } else {
                    let limit = message.capacity.saturating_sub(16) / 4;
                    self.recvmsg(
                        pipes,
                        fd,
                        window,
                        limit,
                        flags & MSG_CMSG_CLOEXEC != 0,
                        |bytes, fds, truncated| message.publish(memory, bytes, fds, truncated),
                    )?
                };
                Ok(n as i64)
            }
            _ => Err(Errno::Nosys),
        }
    }

    fn socketpair_to_user(
        &mut self,
        pipes: &mut Pipes,
        memory: &impl UserMemory,
        regs: &[u64; 31],
    ) -> Result<i64, Errno> {
        if regs[0] != AF_UNIX {
            return Err(Errno::Afnotsupport);
        }
        let kind = u32::try_from(regs[1]).map_err(|_| Errno::Inval)?;
        if kind & !(O_CLOEXEC | O_NONBLOCK) != SOCK_STREAM || regs[2] != 0 {
            return Err(Errno::Protonosupport);
        }
        memory.writable(regs[3], 8)?;
        let pair = self.socketpair(pipes, kind & !SOCK_STREAM)?;
        let mut raw = [0u8; 8];
        raw[..4].copy_from_slice(&pair[0].to_le_bytes());
        raw[4..].copy_from_slice(&pair[1].to_le_bytes());
        if let Err(error) = memory.write(regs[3], &raw) {
            for fd in pair {
                self.close(pipes, fd).map_err(|_| Errno::Io)?;
            }
            return Err(error);
        }
        Ok(0)
    }

    fn ppoll_now(
        &self,
        pipes: &Pipes,
        memory: &impl UserMemory,
        regs: &[u64; 31],
    ) -> Result<i64, Errno> {
        if regs[2] == 0 || regs[3] != 0 {
            return Err(Errno::Opnotsupp);
        }
        let mut timeout = [0; 16];
        memory.read(regs[2], &mut timeout)?;
        if timeout != [0; 16] {
            return Err(Errno::Opnotsupp);
        }
        if regs[1] > POLL_MAX.min(self.process.fd_limit()) as u64 {
            return Err(Errno::Inval);
        }
        if regs[1] == 0 {
            return Ok(0);
        }
        let mut data = [0u8; POLL_MAX * 8];
        let rows = &mut data[..regs[1] as usize * 8];
        memory.read(regs[0], rows)?;
        memory.writable(regs[0], rows.len())?;
        let mut ready = 0;
        for row in rows.chunks_exact_mut(8) {
            let fd = i32::from_le_bytes(row[..4].try_into().unwrap());
            let events = u16::from_le_bytes(row[4..6].try_into().unwrap());
            let result = if fd < 0 {
                0
            } else {
                match self.poll(pipes, fd) {
                    Ok(mask) => mask & (events | 0x18), // POLLERR and POLLHUP
                    Err(Errno::Badf) => 0x20,           // POLLNVAL
                    Err(error) => return Err(error),
                }
            };
            ready += i64::from(result != 0);
            row[6..8].copy_from_slice(&result.to_le_bytes());
        }
        memory.write(regs[0], rows)?;
        Ok(ready)
    }
}
