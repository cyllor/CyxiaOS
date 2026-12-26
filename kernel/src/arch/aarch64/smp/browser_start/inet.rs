//! Opt-in IPv4 sockets for the isolated Chromium desktop trial.
//!
//! The ordinary Linux runner is the only existing consumer of the native
//! InternetClient authority.  The Chromium trial has its own syscall
//! interpreter, so it needs a narrow bridge to the same kernel network owner.
//! This module is compiled only with both the full desktop Chrome trial and the
//! explicit `v0303-cosmic-net-internet` test feature.  It does not add a
//! public ABI entry: it implements existing Linux socket numbers for this
//! test-only process family.
use super::*;
use crate::network::NativeNetAuthority;
use cyxia_posix::Errno;

fn linux_errno(error: Errno) -> i64 {
    -(error as i64)
}

// A bounded diagnostic for the one-CPU browser trial. Never dump buffers,
// host names or user pointers. A send result is a queue receipt, not wire proof.
fn trace(label: &str, a: u64, b: u64, c: u64) {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static LEFT: AtomicUsize = AtomicUsize::new(1024);
    if let Ok(old) = LEFT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_sub(1)) {
        report(label, a, b, c);
        if old == 1 {
            report("V5_INET_TRACE_LIMIT", 1024, 0, 0);
        }
    }
}

fn trace_udp(fd: u64, endpoint: ([u8; 4], u16), bytes: &[u8], received: bool) {
    let label = if received {
        "V5_INET_UDP_RX"
    } else {
        "V5_INET_UDP_TX"
    };
    trace(
        label,
        fd,
        u32::from_be_bytes(endpoint.0) as u64,
        u64::from(endpoint.1),
    );
    if endpoint.1 == 53 && bytes.len() >= 12 {
        let word = |i: usize| u64::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        trace(
            if received {
                "V5_INET_DNS_RX"
            } else {
                "V5_INET_DNS_TX"
            },
            fd,
            word(0),
            (word(2) << 16) | word(6),
        );
    }
}

impl Process<'_> {
    fn inet_handle(&self, fd: u64) -> Option<Fd> {
        self.get(fd).ok().filter(|f| f.index == INET)
    }

    fn inet_address(&mut self, address: u64, length: u64) -> Result<([u8; 4], u16)> {
        if length < 16 {
            return Err(linux_errno(Errno::Inval));
        }
        let mut bytes = [0u8; 16];
        self.read(address, &mut bytes)?;
        if u16::from_le_bytes([bytes[0], bytes[1]]) != 2 {
            return Err(linux_errno(Errno::Afnotsupport));
        }
        Ok((
            [bytes[4], bytes[5], bytes[6], bytes[7]],
            u16::from_be_bytes([bytes[2], bytes[3]]),
        ))
    }

    fn inet_address_capacity(&mut self, address: u64, length_ptr: u64) -> Result<usize> {
        let mut bytes = [0u8; 4];
        self.read(length_ptr, &mut bytes)?;
        let capacity = (u32::from_le_bytes(bytes) as usize).min(16);
        if address == 0 || capacity == 0 {
            return Err(linux_errno(Errno::Inval));
        }
        Ok(capacity)
    }

    fn inet_copy_address(
        &mut self,
        address: u64,
        length_ptr: u64,
        capacity: usize,
        endpoint: ([u8; 4], u16),
    ) -> Result<()> {
        let mut bytes = [0u8; 16];
        bytes[..2].copy_from_slice(&2u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&endpoint.1.to_be_bytes());
        bytes[4..8].copy_from_slice(&endpoint.0);
        self.write(address, &bytes[..capacity])?;
        self.write(length_ptr, &16u32.to_le_bytes())
    }

    fn inet_socket(&mut self, kind: u64, protocol: u64) -> Result<u64> {
        // Full Chrome can run its network service in the browser. Renderers,
        // the GPU process and the zygote do not acquire InternetClient.
        if !matches!(self.p.owner.pid, owner::PID | owner::NETWORK) {
            return Err(linux_errno(Errno::Access));
        }
        if kind & !(0x800 | 0x80000 | 0xf) != 0 {
            return Err(linux_errno(Errno::Inval));
        }
        let socket_type = kind & 0xf;
        if !matches!(socket_type, 1 | 2) {
            return Err(linux_errno(Errno::Protonosupport));
        }
        if !(protocol == 0
            || (socket_type == 1 && protocol == 6)
            || (socket_type == 2 && protocol == 17))
        {
            return Err(linux_errno(Errno::Protonosupport));
        }
        let owner = self.p.owner.pid as u32;
        let raw = if socket_type == 2 {
            crate::network::datagram_socket(owner, NativeNetAuthority::InternetClient)
        } else {
            crate::network::socket(owner, NativeNetAuthority::InternetClient)
        }
        .inspect_err(|e| report("V5_NET_FAIL", 1, socket_type, *e as u64))
        .map_err(linux_errno)?;
        let fd = match self.free(3) {
            Ok(fd) => fd,
            Err(error) => {
                let _ = crate::network::close(owner, raw);
                return Err(error);
            }
        };
        self.p.fd[fd] = Some(Fd {
            index: INET,
            pos: raw,
            flags: (kind & 0x80800) | 2,
        });
        report("V5_INET_SOCKET", socket_type, fd as u64, raw);
        Ok(fd as u64)
    }

    fn inet_connect(&mut self, fd: u64, address: u64, length: u64) -> Result<u64> {
        let f = self.get(fd)?;
        let (mut ipv4, port) = self.inet_address(address, length)?;
        let owner = self.p.owner.pid as u32;
        if crate::network::socket_kind(owner, f.pos).map_err(linux_errno)? == 2 {
            if port == 0 {
                self.p.inet_peer[fd as usize] = None;
                return Ok(0);
            }
            // The resolver polls for POLLOUT before it sends. A fresh UDP
            // handle has no backend queue until bind. Reuse a previous bind
            // on reconnect and let the network owner select the local port.
            let (local, local_port) =
                crate::network::name(owner, f.pos, false).map_err(linux_errno)?;
            if local_port == 0 {
                crate::network::bind(owner, f.pos, local, 0).map_err(linux_errno)?;
            }
            // This image has no /etc/resolv.conf, so Chromium falls back to
            // the localhost resolver. There is no local resolver in the guest;
            // use the DHCP-provided DNS server for this fixed test image.
            if ipv4 == [127, 0, 0, 1] && port == 53 {
                let dns = crate::network::state::dns_snapshot_v1();
                if let Some(server) = dns.servers().first() {
                    ipv4 = *server;
                    report(
                        "V5_INET_DNS_REDIRECT",
                        u64::from(ipv4[0]) << 24
                            | u64::from(ipv4[1]) << 16
                            | u64::from(ipv4[2]) << 8
                            | u64::from(ipv4[3]),
                        53,
                        u64::from(dns.count),
                    );
                }
            }
            self.p.inet_peer[fd as usize] = Some((ipv4, port));
            report(
                "V5_INET_UDP_PEER",
                fd,
                u64::from(ipv4[0]) << 24
                    | u64::from(ipv4[1]) << 16
                    | u64::from(ipv4[2]) << 8
                    | u64::from(ipv4[3]),
                u64::from(port),
            );
            return Ok(0);
        }
        let was_pending = crate::network::connect_pending(owner, f.pos).map_err(linux_errno)?;
        let result = crate::network::connect(owner, f.pos, ipv4, port);
        if let Err(e) = result
            && e != Errno::Again
        {
            report("V5_NET_FAIL", 2, port as u64, e as u64);
        }
        report(
            "V5_INET_CONNECT",
            fd,
            u64::from(ipv4[0]) << 24
                | u64::from(ipv4[1]) << 16
                | u64::from(ipv4[2]) << 8
                | u64::from(ipv4[3]),
            u64::from(port),
        );
        match result {
            Ok(()) => Ok(0),
            Err(Errno::Again) if f.flags & 0x800 != 0 => Err(linux_errno(if was_pending {
                Errno::Already
            } else {
                Errno::Inprogress
            })),
            Err(error) => Err(linux_errno(error)),
        }
    }

    fn inet_read(&mut self, fd: u64, address: u64, count: u64) -> Result<u64> {
        let f = self.get(fd)?;
        let amount = (count as usize).min(4096);
        let mut bytes = [0u8; 4096];
        let owner = self.p.owner.pid as u32;
        if crate::network::socket_kind(owner, f.pos).map_err(linux_errno)? == 2 {
            let (read, ipv4, port) = crate::network::recv_from(owner, f.pos, &mut bytes[..amount])
                .map_err(linux_errno)?;
            trace_udp(fd, (ipv4, port), &bytes[..read], true);
            self.write(address, &bytes[..read])?;
            return Ok(read as u64);
        }
        let read = crate::network::read(owner, f.pos, &mut bytes[..amount]).map_err(linux_errno)?;
        self.write(address, &bytes[..read])?;
        Ok(read as u64)
    }

    fn inet_write(&mut self, fd: u64, address: u64, count: u64) -> Result<u64> {
        let f = self.get(fd)?;
        let amount = (count as usize).min(4096);
        let mut bytes = [0u8; 4096];
        self.read(address, &mut bytes[..amount])?;
        let owner = self.p.owner.pid as u32;
        if crate::network::socket_kind(owner, f.pos).map_err(linux_errno)? == 2 {
            let Some((ipv4, port)) = self.p.inet_peer[fd as usize] else {
                return Err(linux_errno(Errno::Notconn));
            };
            trace_udp(fd, (ipv4, port), &bytes[..amount], false);
            return crate::network::send_to(owner, f.pos, ipv4, port, &bytes[..amount])
                .map_err(linux_errno)
                .map(|n| n as u64);
        }
        crate::network::write(owner, f.pos, &bytes[..amount])
            .map_err(linux_errno)
            .map(|n| n as u64)
    }

    fn inet_sendto(
        &mut self,
        fd: u64,
        address: u64,
        count: u64,
        flags: u64,
        destination: u64,
        destination_length: u64,
    ) -> Result<u64> {
        if flags & !0x4040 != 0 {
            return Err(linux_errno(Errno::Opnotsupp));
        }
        let f = self.get(fd)?;
        let owner = self.p.owner.pid as u32;
        let socket_type = crate::network::socket_kind(owner, f.pos).map_err(linux_errno)?;
        let amount = (count as usize).min(4096);
        let mut bytes = [0u8; 4096];
        self.read(address, &mut bytes[..amount])?;
        if socket_type == 2 {
            let endpoint = if destination != 0 {
                self.inet_address(destination, destination_length)?
            } else {
                self.p.inet_peer[fd as usize].ok_or_else(|| linux_errno(Errno::Notconn))?
            };
            trace_udp(fd, endpoint, &bytes[..amount], false);
            crate::network::send_to(owner, f.pos, endpoint.0, endpoint.1, &bytes[..amount])
                .map_err(linux_errno)
                .map(|n| n as u64)
        } else {
            if destination != 0 || destination_length != 0 {
                return Err(linux_errno(Errno::Isconn));
            }
            crate::network::write(owner, f.pos, &bytes[..amount])
                .map_err(linux_errno)
                .map(|n| n as u64)
        }
    }

    fn inet_recvfrom(
        &mut self,
        fd: u64,
        address: u64,
        count: u64,
        flags: u64,
        source: u64,
        source_length: u64,
    ) -> Result<u64> {
        const MSG_PEEK: u64 = 0x02;
        const MSG_DONTWAIT: u64 = 0x40;
        if flags & !(MSG_PEEK | MSG_DONTWAIT) != 0 {
            trace("V5_INET_RECVFROM_FLAGS", fd, flags, count);
            return Err(linux_errno(Errno::Opnotsupp));
        }
        let f = self.get(fd)?;
        let owner = self.p.owner.pid as u32;
        let socket_type = crate::network::socket_kind(owner, f.pos).map_err(linux_errno)?;
        let amount = (count as usize).min(4096);
        let mut bytes = [0u8; 4096];
        let capacity = if source != 0 {
            self.inet_address_capacity(source, source_length)?
        } else {
            0
        };
        if socket_type == 2 {
            if flags & MSG_PEEK != 0 {
                return Err(linux_errno(Errno::Opnotsupp));
            }
            let (read, ipv4, port) = crate::network::recv_from(owner, f.pos, &mut bytes[..amount])
                .map_err(linux_errno)?;
            trace_udp(fd, (ipv4, port), &bytes[..read], true);
            self.write(address, &bytes[..read])?;
            if source != 0 {
                self.inet_copy_address(source, source_length, capacity, (ipv4, port))?;
                trace(
                    "V5_INET_USER_SRC",
                    fd,
                    u32::from_be_bytes(ipv4) as u64,
                    port as u64,
                );
            }
            Ok(read as u64)
        } else {
            let read = if flags & MSG_PEEK != 0 {
                crate::network::peek(owner, f.pos, &mut bytes[..amount])
            } else {
                crate::network::read(owner, f.pos, &mut bytes[..amount])
            }
            .map_err(linux_errno)?;
            self.write(address, &bytes[..read])?;
            if source != 0 {
                let peer = crate::network::name(owner, f.pos, true).map_err(linux_errno)?;
                self.inet_copy_address(source, source_length, capacity, peer)?;
            }
            Ok(read as u64)
        }
    }

    fn inet_sendmsg(&mut self, fd: u64, header_address: u64, flags: u64) -> Result<u64> {
        if flags & !0x4040 != 0 {
            return Err(linux_errno(Errno::Opnotsupp));
        }
        let f = self.get(fd)?;
        let mut header = [0u8; 56];
        self.read(header_address, &mut header)?;
        let get = |p: usize| u64::from_le_bytes(header[p..p + 8].try_into().unwrap());
        let msg_name = get(0);
        let name_length = u64::from(u32::from_le_bytes(header[8..12].try_into().unwrap()));
        let iov = get(16);
        let iovlen = get(24);
        if iovlen > 16 || (iovlen != 0 && iov == 0) || get(32) != 0 || get(40) != 0 {
            return Err(linux_errno(Errno::Opnotsupp));
        }
        let mut bytes = [0u8; 4096];
        let mut total = 0usize;
        for i in 0..iovlen {
            let mut vec = [0u8; 16];
            self.read(
                iov.checked_add(i.checked_mul(16).ok_or(-22i64)?)
                    .ok_or(-14i64)?,
                &mut vec,
            )?;
            let base = u64::from_le_bytes(vec[..8].try_into().unwrap());
            let length = usize::try_from(u64::from_le_bytes(vec[8..].try_into().unwrap()))
                .map_err(|_| linux_errno(Errno::Fbig))?;
            if length > bytes.len() - total {
                return Err(linux_errno(Errno::Fbig));
            }
            self.read(base, &mut bytes[total..total + length])?;
            total += length;
        }
        let owner = self.p.owner.pid as u32;
        let socket_type = crate::network::socket_kind(owner, f.pos).map_err(linux_errno)?;
        if socket_type == 2 {
            let (ipv4, port) = if msg_name != 0 {
                self.inet_address(msg_name, name_length)?
            } else {
                self.p.inet_peer[fd as usize].ok_or_else(|| linux_errno(Errno::Notconn))?
            };
            trace_udp(fd, (ipv4, port), &bytes[..total], false);
            crate::network::send_to(owner, f.pos, ipv4, port, &bytes[..total])
                .map_err(linux_errno)
                .map(|n| n as u64)
        } else {
            if msg_name != 0 || name_length != 0 {
                return Err(linux_errno(Errno::Isconn));
            }
            crate::network::write(owner, f.pos, &bytes[..total])
                .map_err(linux_errno)
                .map(|n| n as u64)
        }
    }

    fn inet_recvmsg(&mut self, fd: u64, header_address: u64, flags: u64) -> Result<u64> {
        if flags & !0x40 != 0 {
            return Err(linux_errno(Errno::Opnotsupp));
        }
        let f = self.get(fd)?;
        let mut header = [0u8; 56];
        self.read(header_address, &mut header)?;
        let get = |p: usize| u64::from_le_bytes(header[p..p + 8].try_into().unwrap());
        let msg_name = get(0);
        let name_length = u64::from(u32::from_le_bytes(header[8..12].try_into().unwrap()));
        let iov = get(16);
        let iovlen = get(24);
        if iovlen > 16 || (iovlen != 0 && iov == 0) || get(32) != 0 || get(40) != 0 {
            return Err(linux_errno(Errno::Opnotsupp));
        }
        let mut total = 0usize;
        for i in 0..iovlen {
            let mut vec = [0u8; 16];
            self.read(
                iov.checked_add(i.checked_mul(16).ok_or(-22i64)?)
                    .ok_or(-14i64)?,
                &mut vec,
            )?;
            let length = usize::try_from(u64::from_le_bytes(vec[8..].try_into().unwrap()))
                .map_err(|_| linux_errno(Errno::Fbig))?;
            if length > 4096 - total {
                return Err(linux_errno(Errno::Fbig));
            }
            total += length;
        }
        let mut bytes = [0u8; 4096];
        let owner = self.p.owner.pid as u32;
        let socket_type = crate::network::socket_kind(owner, f.pos).map_err(linux_errno)?;
        let (read, source) = if socket_type == 2 {
            let (read, ipv4, port) = crate::network::recv_from(owner, f.pos, &mut bytes[..total])
                .map_err(linux_errno)?;
            trace_udp(fd, (ipv4, port), &bytes[..read], true);
            (read, Some((ipv4, port)))
        } else {
            let read =
                crate::network::read(owner, f.pos, &mut bytes[..total]).map_err(linux_errno)?;
            (read, None)
        };
        let mut offset = 0usize;
        for i in 0..iovlen {
            let mut vec = [0u8; 16];
            self.read(
                iov.checked_add(i.checked_mul(16).ok_or(-22i64)?)
                    .ok_or(-14i64)?,
                &mut vec,
            )?;
            let base = u64::from_le_bytes(vec[..8].try_into().unwrap());
            let length = usize::try_from(u64::from_le_bytes(vec[8..].try_into().unwrap()))
                .map_err(|_| linux_errno(Errno::Fbig))?;
            let amount = (read - offset).min(length);
            self.write(base, &bytes[offset..offset + amount])?;
            offset += amount;
        }
        if msg_name != 0 {
            let capacity = name_length.min(16) as usize;
            if capacity == 0 {
                return Err(linux_errno(Errno::Inval));
            }
            let endpoint = match source {
                Some(endpoint) => endpoint,
                None => crate::network::name(owner, f.pos, true).map_err(linux_errno)?,
            };
            let mut name = [0u8; 16];
            name[..2].copy_from_slice(&2u16.to_le_bytes());
            name[2..4].copy_from_slice(&endpoint.1.to_be_bytes());
            name[4..8].copy_from_slice(&endpoint.0);
            self.write(msg_name, &name[..capacity])?;
            header[8..12].copy_from_slice(&16u32.to_le_bytes());
        }
        header[48..52].copy_from_slice(&if read > total { 32u32 } else { 0 }.to_le_bytes());
        self.write(header_address, &header)?;
        Ok(read as u64)
    }

    fn inet_name(&mut self, fd: u64, address: u64, length_ptr: u64, peer: bool) -> Result<u64> {
        let f = self.get(fd)?;
        let capacity = self.inet_address_capacity(address, length_ptr)?;
        let owner = self.p.owner.pid as u32;
        let name = crate::network::name(owner, f.pos, peer).map_err(linux_errno)?;
        self.inet_copy_address(address, length_ptr, capacity, name)?;
        Ok(0)
    }

    fn inet_getsockopt(
        &mut self,
        fd: u64,
        level: u64,
        name: u64,
        value: u64,
        length_ptr: u64,
    ) -> Result<u64> {
        let f = self.get(fd)?;
        let owner = self.p.owner.pid as u32;
        let socket_type = crate::network::socket_kind(owner, f.pos).map_err(linux_errno)?;
        let mut length = [0u8; 4];
        self.read(length_ptr, &mut length)?;
        let capacity = (u32::from_le_bytes(length) as usize).min(4);
        let result = match (level, name) {
            (1, 3) => socket_type,
            (1, 4) => crate::network::so_error(owner, f.pos).map_err(linux_errno)?,
            (1, 9) => u32::from(crate::network::keepalive(owner, f.pos).map_err(linux_errno)?),
            (1, 38) => {
                if socket_type == 2 {
                    17
                } else {
                    6
                }
            }
            (1, 39) => 2,
            (6, 1) => u32::from(crate::network::nodelay(owner, f.pos).map_err(linux_errno)?),
            _ => return Err(linux_errno(Errno::Opnotsupp)),
        };
        self.write(value, &result.to_le_bytes()[..capacity])?;
        self.write(length_ptr, &(capacity as u32).to_le_bytes())?;
        Ok(0)
    }

    fn inet_setsockopt(
        &mut self,
        fd: u64,
        level: u64,
        name: u64,
        value: u64,
        length: u64,
    ) -> Result<u64> {
        report("V5_INET_SETSOCKOPT", level, name, length);
        if length < 4 {
            return Err(linux_errno(Errno::Inval));
        }
        let f = self.get(fd)?;
        let mut bytes = [0u8; 4];
        self.read(value, &mut bytes)?;
        let enabled = i32::from_le_bytes(bytes) != 0;
        let owner = self.p.owner.pid as u32;
        match (level, name) {
            (1, 9) => crate::network::set_keepalive(owner, f.pos, enabled).map_err(linux_errno)?,
            (6, 1) => crate::network::set_nodelay(owner, f.pos, enabled).map_err(linux_errno)?,
            // Chromium sets options such as IP_RECVERR (IPPROTO_IP, 11).
            // The fixed transport has no error queue, so accept these
            // advisory settings without claiming that they alter delivery.
            _ => report(
                "V5_INET_SETSOCKOPT_IGNORED",
                level,
                name,
                u64::from(enabled),
            ),
        }
        Ok(0)
    }

    pub(super) fn inet_syscall(&mut self, n: u64, r: &[u64; 31]) -> Option<Result<u64>> {
        if n == 198 {
            if r[0] != 2 {
                return None;
            }
            return Some(self.inet_socket(r[1], r[2]));
        }
        let f = self.inet_handle(r[0])?;
        let result = match n {
            63 => self.inet_read(r[0], r[1], r[2]),
            64 => self.inet_write(r[0], r[1], r[2]),
            203 => self.inet_connect(r[0], r[1], r[2]),
            204 => self.inet_name(r[0], r[1], r[2], false),
            205 => self.inet_name(r[0], r[1], r[2], true),
            206 => self.inet_sendto(r[0], r[1], r[2], r[3], r[4], r[5]),
            207 => self.inet_recvfrom(r[0], r[1], r[2], r[3], r[4], r[5]),
            208 => self.inet_setsockopt(r[0], r[1], r[2], r[3], r[4]),
            209 => self.inet_getsockopt(r[0], r[1], r[2], r[3], r[4]),
            210 => crate::network::shutdown(self.p.owner.pid as u32, f.pos, r[1])
                .map_err(linux_errno)
                .map(|()| 0),
            211 => self.inet_sendmsg(r[0], r[1], r[2]),
            212 => self.inet_recvmsg(r[0], r[1], r[2]),
            _ => return None,
        };
        let operation = match n {
            206 => Some("V5_INET_SENDTO"),
            207 => Some("V5_INET_RECVFROM"),
            211 => Some("V5_INET_SENDMSG"),
            212 => Some("V5_INET_RECVMSG"),
            _ => None,
        };
        if let Some(label) = operation {
            let (bytes, errno) = match result {
                Ok(bytes) => (bytes, 0),
                Err(error) => (0, error.unsigned_abs()),
            };
            trace(label, r[0], bytes, errno);
        }
        if let Err(error) = result {
            report("V5_INET_ERR", n, error.unsigned_abs(), r[0]);
        }
        Some(result)
    }
}
