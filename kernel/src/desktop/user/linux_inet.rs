//! Linux IPv4 stream ABI over the protected native network owner.
//! Socket creation authority is issued by trusted launch policy, never by UID.
//! Unix sockets keep their separate existing backend and SCM_RIGHTS protocol.
use super::{Errno, Runner, count, fd};
use cyxia_posix::{O_CLOEXEC, O_NONBLOCK, inet::SOCK_DGRAM, linux_abi::Call};

impl Runner {
    fn inet_address(&self, address: u64, length: u64) -> Result<([u8; 4], u16), Errno> {
        if length < 16 {
            return Err(Errno::Inval);
        }
        let mut bytes = [0; 16];
        self.copy_from(address, &mut bytes)?;
        if u16::from_le_bytes([bytes[0], bytes[1]]) != 2 {
            return Err(Errno::Afnotsupport);
        }
        Ok((
            [bytes[4], bytes[5], bytes[6], bytes[7]],
            u16::from_be_bytes([bytes[2], bytes[3]]),
        ))
    }

    fn inet_address_capacity(&self, address: u64, length: u64) -> Result<usize, Errno> {
        let mut bytes = [0; 4];
        self.copy_from(length, &mut bytes)?;
        self.validate(length, 4, true)?;
        let capacity = (u32::from_le_bytes(bytes) as usize).min(16);
        self.validate(address, capacity, true)?;
        Ok(capacity)
    }

    fn inet_copy_address(
        &mut self,
        address: u64,
        length: u64,
        capacity: usize,
        endpoint: ([u8; 4], u16),
    ) -> Result<(), Errno> {
        let mut bytes = [0; 16];
        bytes[..2].copy_from_slice(&2u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&endpoint.1.to_be_bytes());
        bytes[4..8].copy_from_slice(&endpoint.0);
        self.copy_to(address, &bytes[..capacity])?;
        self.copy_to(length, &16u32.to_le_bytes())
    }

    fn inet_install(&mut self, raw: u64, flags: u32) -> Result<i32, Errno> {
        match self.process.install_inet_socket(raw, flags) {
            Ok(descriptor) => Ok(descriptor),
            Err(error) => {
                // A failed FD admission still owns and releases the endpoint.
                let _ = crate::network::close(self.status.pid, raw);
                super::inet::observe();
                Err(error)
            }
        }
    }

    pub(super) fn inet_syscall(
        &mut self,
        call: Call,
        args: [u64; 6],
    ) -> Option<Result<u64, Errno>> {
        let [a, b, c, d, e, f] = args;
        if call == Call::Socket && a != 1 {
            return Some((|| {
                if a != 2 {
                    return Err(Errno::Afnotsupport);
                }
                let kind = u32::try_from(b).map_err(|_| Errno::Inval)?;
                if kind & !(O_NONBLOCK | O_CLOEXEC | 0xf) != 0 {
                    return Err(Errno::Inval);
                }
                let socket_type = kind & 0xf;
                let protocol_ok = match socket_type {
                    1 => c == 0 || c == 6,
                    2 => c == 0 || c == 17,
                    _ => return Err(Errno::Protonosupport),
                };
                if !protocol_ok {
                    return Err(Errno::Protonosupport);
                }
                self.process
                    .validate_inet_install(kind & (O_NONBLOCK | O_CLOEXEC))?;
                let raw = if socket_type == SOCK_DGRAM {
                    crate::network::datagram_socket(self.status.pid, self.network_authority)?
                } else {
                    crate::network::socket(self.status.pid, self.network_authority)?
                };
                self.inet_install(raw, kind & (O_NONBLOCK | O_CLOEXEC))
                    .map(|n| n as u64)
            })());
        }
        if !matches!(
            call,
            Call::Bind
                | Call::Connect
                | Call::Listen
                | Call::Accept
                | Call::Accept4
                | Call::Getsockname
                | Call::Getpeername
                | Call::Getsockopt
                | Call::Setsockopt
                | Call::Shutdown
                | Call::Sendto
                | Call::Recvfrom
                | Call::Sendmsg
                | Call::Recvmsg
                | Call::Ioctl
        ) {
            return None;
        }
        let descriptor = match fd(a) {
            Ok(n) => n,
            Err(error) => return Some(Err(error)),
        };
        let raw = match self.process.inet_socket(descriptor) {
            Ok(Some(raw)) => raw,
            // The existing generic dispatcher supplies Badf/NotSock for its
            // own descriptors; no unrelated file operation is intercepted.
            Ok(None) | Err(_) => return None,
        };
        Some((|| {
            let owner = self.process.backend_owner(descriptor)?;
            match call {
                Call::Bind => {
                    let (address, port) = self.inet_address(b, c)?;
                    crate::network::bind(owner, raw, address, port)?;
                    super::inet::observe();
                    Ok(0)
                }
                Call::Connect => {
                    let (address, port) = self.inet_address(b, c)?;
                    let was_pending = crate::network::connect_pending(owner, raw)?;
                    let result = crate::network::connect(owner, raw, address, port);
                    super::inet::observe();
                    if result == Err(Errno::Again)
                        && self.process.flags(descriptor)? & O_NONBLOCK != 0
                    {
                        return Err(if was_pending {
                            Errno::Already
                        } else {
                            Errno::Inprogress
                        });
                    }
                    self.socket_wait(descriptor, true, a, result.map(|()| 0))
                }
                Call::Listen => {
                    let backlog = cyxia_posix::unix::linux_listen_backlog(b);
                    crate::network::listen(owner, raw, backlog)?;
                    super::inet::observe();
                    Ok(0)
                }
                Call::Accept | Call::Accept4 => {
                    let flags = if call == Call::Accept4 {
                        u32::try_from(d).map_err(|_| Errno::Inval)?
                    } else {
                        0
                    };
                    if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
                        return Err(Errno::Inval);
                    }
                    let capacity = if b != 0 {
                        self.inet_address_capacity(b, c)?
                    } else {
                        0
                    };
                    self.process.validate_inet_install(flags)?;
                    match crate::network::accept_for(owner, raw, self.status.pid) {
                        Ok(accepted) => {
                            let result = (|| {
                                if b != 0 {
                                    let name =
                                        crate::network::name(self.status.pid, accepted, true)?;
                                    self.inet_copy_address(b, c, capacity, name)?;
                                }
                                Ok(())
                            })();
                            if let Err(error) = result {
                                let _ = crate::network::close(self.status.pid, accepted);
                                super::inet::observe();
                                return Err(error);
                            }
                            let result = self.inet_install(accepted, flags).map(|n| n as u64);
                            super::inet::observe();
                            result
                        }
                        Err(error) => self.socket_wait(descriptor, false, a, Err(error)),
                    }
                }
                Call::Getsockname | Call::Getpeername => {
                    let capacity = self.inet_address_capacity(b, c)?;
                    let name = crate::network::name(owner, raw, call == Call::Getpeername)?;
                    self.inet_copy_address(b, c, capacity, name)?;
                    Ok(0)
                }
                Call::Getsockopt => {
                    let socket_type = crate::network::socket_kind(owner, raw)?;
                    let mut length = [0; 4];
                    self.copy_from(e, &mut length)?;
                    self.validate(e, 4, true)?;
                    let capacity = (u32::from_le_bytes(length) as usize).min(4);
                    self.validate(d, capacity, true)?;
                    let value = match (b, c) {
                        (1, 3) => socket_type, // SO_TYPE: the real descriptor type.
                        (1, 4) => crate::network::so_error(owner, raw)?,
                        (1, 9) => u32::from(crate::network::keepalive(owner, raw)?),
                        (1, 38) => {
                            if socket_type == SOCK_DGRAM {
                                17
                            } else {
                                6
                            }
                        } // SO_PROTOCOL.
                        (1, 39) => 2, // SO_DOMAIN: AF_INET.
                        (6, 1) => u32::from(crate::network::nodelay(owner, raw)?),
                        _ => return Err(Errno::Opnotsupp),
                    };
                    self.copy_to(d, &value.to_le_bytes()[..capacity])?;
                    self.copy_to(e, &(capacity as u32).to_le_bytes())?;
                    super::inet::observe();
                    Ok(0)
                }
                // Option state is never fabricated. Optional tuning is added
                // only when the transport can enforce and report it faithfully.
                Call::Setsockopt => {
                    if e < 4 {
                        return Err(Errno::Inval);
                    }
                    let mut bytes = [0; 4];
                    self.copy_from(d, &mut bytes)?;
                    let enabled = i32::from_le_bytes(bytes) != 0;
                    match (b, c) {
                        (1, 9) => crate::network::set_keepalive(owner, raw, enabled)?,
                        (6, 1) => crate::network::set_nodelay(owner, raw, enabled)?,
                        _ => return Err(Errno::Opnotsupp),
                    }
                    Ok(0)
                }
                Call::Shutdown => {
                    crate::network::shutdown(owner, raw, b)?;
                    super::inet::observe();
                    Ok(0)
                }
                Call::Sendto | Call::Recvfrom => {
                    const DONTWAIT: u64 = 0x40;
                    const NOSIGNAL: u64 = 0x4000;
                    let writing = call == Call::Sendto;
                    let allowed = DONTWAIT | if writing { NOSIGNAL } else { 0 };
                    if d & !allowed != 0 {
                        return Err(Errno::Opnotsupp);
                    }
                    if crate::network::socket_kind(owner, raw)? == SOCK_DGRAM {
                        let requested = count(c)?;
                        self.validate(b, requested, !writing)?;
                        let mut bytes = [0u8; 1200];
                        let amount = requested.min(bytes.len());
                        let result = if writing {
                            if requested > bytes.len() {
                                return Err(Errno::Inval);
                            }
                            let (address, port) = self.inet_address(e, f)?;
                            self.copy_from(b, &mut bytes[..amount])?;
                            crate::network::send_to(owner, raw, address, port, &bytes[..amount])
                        } else {
                            let capacity = if e != 0 {
                                self.inet_address_capacity(e, f)?
                            } else {
                                0
                            };
                            let result =
                                crate::network::recv_from(owner, raw, &mut bytes[..amount]);
                            if let Ok((n, address, port)) = result {
                                self.copy_to(b, &bytes[..n])?;
                                if e != 0 {
                                    self.inet_copy_address(e, f, capacity, (address, port))?;
                                }
                                Ok(n)
                            } else {
                                result.map(|_| 0)
                            }
                        };
                        super::inet::observe();
                        return if d & DONTWAIT != 0 {
                            result.map(|n| n as u64)
                        } else {
                            self.socket_wait(descriptor, writing, a, result)
                        };
                    }
                    if writing && (e != 0 || f != 0) {
                        return Err(Errno::Isconn);
                    }
                    let capacity = if !writing && e != 0 {
                        self.inet_address_capacity(e, f)?
                    } else {
                        0
                    };
                    let requested = count(c)?;
                    self.validate(b, requested, !writing)?;
                    let mut bytes = [0; 1024];
                    let amount = requested.min(bytes.len());
                    let result = if writing {
                        self.copy_from(b, &mut bytes[..amount])?;
                        crate::network::write(owner, raw, &bytes[..amount])
                    } else {
                        crate::network::read(owner, raw, &mut bytes[..amount])
                    };
                    super::inet::observe();
                    if !writing && let Ok(n) = result {
                        self.copy_to(b, &bytes[..n])?;
                        if e != 0 {
                            let name = crate::network::name(owner, raw, true)?;
                            self.inet_copy_address(e, f, capacity, name)?;
                        }
                    }
                    if writing && result == Err(Errno::Pipe) && d & NOSIGNAL == 0 {
                        self.queue_signal(13, cyxia_posix::signal::Info::EMPTY, false)?;
                    }
                    if d & DONTWAIT != 0 {
                        result.map(|n| n as u64)
                    } else {
                        self.socket_wait(descriptor, writing, a, result)
                    }
                }
                Call::Ioctl if b == 0x5421 => {
                    // FIONBIO changes the shared OFD.
                    let mut bytes = [0; 4];
                    self.copy_from(c, &mut bytes)?;
                    let flags = self.process.flags(descriptor)?;
                    let flags = if i32::from_le_bytes(bytes) != 0 {
                        flags | O_NONBLOCK
                    } else {
                        flags & !O_NONBLOCK
                    };
                    self.process.set_flags(descriptor, flags)?;
                    Ok(0)
                }
                Call::Ioctl => Err(Errno::Notty),
                Call::Sendmsg | Call::Recvmsg => Err(Errno::Opnotsupp),
                _ => Err(Errno::Nosys),
            }
        })())
    }
}
