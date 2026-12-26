//! One foreground I/O attempt on the initial browser's local stream.
//! The caller owns scheduling and the desktop pool's observation/wake boundary.
use super::{Process, Result, STREAM, owner};
use cyxia_posix::{
    epoll::{HUP, IN, OUT, RDHUP},
    unix::{BUFFER_BYTES, Handle, UnixSockets},
};

const MAX_IOV: usize = 64;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_NOSIGNAL: u64 = 0x4000;
const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;

fn word(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

impl Process<'_> {
    fn stream_handle(&self, fd: u64) -> Result<Handle> {
        let f = self.get(fd)?;
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        let inherited = (matches!(self.p.owner.pid, owner::GRAPHICS | owner::NETWORK)
            || owner::renderer(self.p.owner.pid))
            && !self.p.display[fd as usize]
            && ((fd == super::wstream::launch_fd(self.p.owner.pid)
                && self.p.owner.mojo_handle() == Some(f.pos))
                || self.broker_local(fd, f.pos)
                || self.introduction_local(fd, f.pos));
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        let inherited = false;
        if (self.p.owner.pid != owner::PID && !inherited) || f.index != STREAM {
            return Err(-9);
        }
        Ok(Handle::from_raw(f.pos))
    }

    pub(super) fn stream_poll(&self, pool: &UnixSockets, fd: u64) -> Result<u16> {
        let ready = pool
            .poll(self.p.owner.pid as u32, self.stream_handle(fd)?)
            .map_err(|e| -(e as i64))?;
        // poll(2) also supports the normal-data aliases POLLRDNORM/POLLWRNORM.
        Ok(((u32::from(ready.readable) * (IN | 0x40))
            | (u32::from(ready.writable) * (OUT | 0x100))
            | (u32::from(ready.hangup) * HUP)
            | (u32::from(ready.read_hangup) * RDHUP)) as u16)
    }

    pub(super) fn stream_io(
        &mut self,
        pool: &mut UnixSockets,
        n: u64,
        r: &[u64; 31],
    ) -> Result<u64> {
        let handle = self.stream_handle(r[0])?;
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        let mut control = None;
        let writing = matches!(n, 64 | 66 | 206 | 211);
        let (addr, len) = (r[1], r[2]);
        let (base, count) = match n {
            63 | 64 => (addr, 1),
            65 | 66 => (addr, len),
            206 | 207 => {
                let allowed = MSG_DONTWAIT | if writing { MSG_NOSIGNAL } else { 0 };
                if r[3] & !allowed != 0 || r[4] != 0 || r[5] != 0 {
                    return Err(-95);
                }
                (addr, 1)
            }
            211 | 212 => {
                let allowed = MSG_DONTWAIT
                    | if writing {
                        MSG_NOSIGNAL
                    } else {
                        MSG_CMSG_CLOEXEC
                    };
                if r[2] & !allowed != 0 {
                    return Err(-95);
                }
                let mut header = [0; 56];
                self.read(addr, &mut header)?;
                if writing {
                    if word(&header, 8) as u32 != 0 {
                        return Err(-95);
                    }
                } else {
                    self.writable(addr, header.len())?;
                }
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                {
                    control = self.wayland_control(
                        pool,
                        handle,
                        &header,
                        writing,
                        r[2],
                        self.p.display[r[0] as usize],
                    )?;
                }
                #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
                if writing && word(&header, 40) != 0 {
                    return Err(-95);
                }
                (word(&header, 16), word(&header, 24))
            }
            _ => return Err(-38),
        };
        if count > MAX_IOV as u64 {
            return Err(-22);
        }
        // Snapshot the vectors before scatter. The destination may overlap
        // the iovec array. Validate every touched page before dequeuing bytes.
        let mut vectors = [(0u64, 0usize); MAX_IOV];
        let mut bytes = [0; BUFFER_BYTES];
        let mut used = 0;
        let mut total = 0u64;
        for (i, vector) in vectors[..count as usize].iter_mut().enumerate() {
            let (ptr, size) = if matches!(n, 65 | 66 | 211 | 212) {
                let mut iov = [0; 16];
                self.read(base.checked_add(i as u64 * 16).ok_or(-14i64)?, &mut iov)?;
                (word(&iov, 0), word(&iov, 8))
            } else {
                (base, len)
            };
            total = total
                .checked_add(size)
                .filter(|v| *v <= i64::MAX as u64)
                .ok_or(-22i64)?;
            let take = (size as usize).min(BUFFER_BYTES - used);
            if take == 0 {
                continue;
            }
            if writing {
                self.read(ptr, &mut bytes[used..used + take])?;
            } else {
                self.writable(ptr, take)?;
            }
            *vector = (ptr, take);
            used += take;
        }
        let pid = self.p.owner.pid as u32;
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if writing && let Some(control) = control {
            return self.wayland_send(pool, handle, control, &bytes[..used]);
        }
        if writing {
            let n = pool
                .write(pid, handle, &bytes[..used])
                .map_err(|e| -(e as i64))?;
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            if self.p.display[r[0] as usize] {
                super::wstream::trace::observe(handle.raw(), true, &bytes[..n], &[]);
            }
            return Ok(n as u64);
        }
        // The byte-only API refuses pending ancillary tickets without taking
        // ownership. Empty and full rings propagate EAGAIN to the scheduler.
        let mut read = |out: &mut [u8]| pool.read(pid, handle, out).map_err(|e| -(e as i64));
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        let got = if let Some(control) = control {
            self.wayland_receive(pool, handle, control, addr, &mut bytes[..used])?
        } else {
            read(&mut bytes[..used])?
        };
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        let got = read(&mut bytes[..used])?;
        let mut copied = 0;
        for &(ptr, length) in &vectors[..count as usize] {
            let take = length.min(got - copied);
            if take != 0 {
                self.write(ptr, &bytes[copied..copied + take])?;
                copied += take;
            }
        }
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        let plain_recv = n == 212 && control.is_none();
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        let plain_recv = n == 212;
        if plain_recv {
            self.write(addr + 8, &[0; 4])?; // msg_namelen
            self.write(addr + 40, &[0; 12])?; // msg_controllen and msg_flags
        }
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if self.p.display[r[0] as usize] {
            #[cfg(feature = "fusion-chromium-internet")]
            if got == 0 && used > 0 {
                super::report("V5_WL_EOF", pid as u64, handle.raw(), used as u64);
            }
            super::wstream::trace::observe(handle.raw(), false, &bytes[..got], &[]);
        }
        Ok(got as u64)
    }
}
