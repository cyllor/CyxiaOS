//! Candidate DHCPv4 client binding (G1-pending). smoltcp's DISCOVER loop is
//! unbounded, so the set imposes [`DHCP_ACQUIRE_DEADLINE_MS`] and fails
//! closed (no address, socket removed) when it expires without a lease.
use super::*;
use smoltcp::socket::dhcpv4::{Event, RetryConfig, Socket as DhcpSocket};

/// Pinned retry schedule: DISCOVER every 10 s, three REQUEST retries from
/// 5 s, renew retries between 60 s and 120 s.
pub fn retry_config() -> RetryConfig {
    let mut config = RetryConfig::default();
    config.discover_timeout = Duration::from_secs(10);
    config.initial_request_timeout = Duration::from_secs(5);
    config.request_retries = 3;
    config.min_renew_timeout = Duration::from_secs(60);
    config.max_renew_timeout = Duration::from_secs(120);
    config
}

impl Dhcp {
    pub(super) const fn not_applicable() -> Self {
        Self {
            handle: None,
            state: DhcpState::NotApplicable,
            deadline_ms: 0,
            dns: [[0; 4]; 3],
            dns_count: 0,
        }
    }
}

enum Outcome {
    Lease(Option<NetConfig>, [[u8; 4]; 3], usize),
    Lost,
}

impl<P: Port, const N: usize> TcpSet<'_, P, N> {
    /// DHCP-provided DNS servers, recorded only (resolution is out of scope).
    pub fn dns_servers(&self) -> &[[u8; 4]] {
        &self.dhcp.dns[..self.dhcp.dns_count]
    }

    pub(super) fn start_dhcp(&mut self, now_ms: u64) {
        let mut socket = DhcpSocket::new();
        socket.set_retry_config(retry_config());
        // The short reference-board cap forces premature renewals on LANs.
        // smoltcp applies the smaller of this limit and the actual ACK lease.
        // A NAK, a shorter lease, or a disconnect still revokes the address.
        let cap = if P::BRIDGED_DHCP {
            24 * 60 * 60
        } else {
            DHCP_MAX_LEASE_SECS
        };
        socket.set_max_lease_duration(Some(Duration::from_secs(cap)));
        self.dhcp.handle = Some(self.sockets.add(socket));
        self.dhcp.state = DhcpState::Pending;
        self.dhcp.deadline_ms = now_ms.saturating_add(DHCP_ACQUIRE_DEADLINE_MS);
    }

    /// Stop the DHCP socket before a late protocol turn can send or apply a lease.
    pub(super) fn expire_dhcp(&mut self, now_ms: u64) {
        if self.dhcp.state == DhcpState::Pending
            && now_ms >= self.dhcp.deadline_ms
            && let Some(handle) = self.dhcp.handle.take()
        {
            self.sockets.remove(handle);
            self.dhcp.state = DhcpState::Failed;
        }
    }

    pub(super) fn poll_dhcp(&mut self, now_ms: u64) {
        let Some(handle) = self.dhcp.handle else {
            return;
        };
        let socket = self.sockets.get_mut::<DhcpSocket>(handle);
        let outcome = match socket.poll() {
            None => None,
            Some(Event::Deconfigured) => Some(Outcome::Lost),
            Some(Event::Configured(lease)) => {
                let gateway = lease.router.map_or([0; 4], |r| r.octets());
                let checked = NetConfig::checked(
                    lease.address.address().octets(),
                    lease.address.prefix_len(),
                    gateway,
                )
                .ok();
                let mut dns = [[0; 4]; 3];
                let count = lease.dns_servers.len().min(dns.len());
                for (slot, server) in dns.iter_mut().zip(lease.dns_servers.iter()) {
                    *slot = server.octets();
                }
                Some(Outcome::Lease(checked, dns, count))
            }
        };
        match outcome {
            Some(Outcome::Lease(Some(config), dns, count)) => {
                if self.acquired.is_some_and(|old| old.ipv4 != config.ipv4) {
                    self.unapply();
                }
                self.apply(config);
                self.dhcp.dns = dns;
                self.dhcp.dns_count = count;
                self.dhcp.state = DhcpState::Assigned;
            }
            Some(Outcome::Lease(None, ..)) => {
                // A lease this set cannot use is never applied; rediscover.
                self.sockets.get_mut::<DhcpSocket>(handle).reset();
                self.lose_lease(now_ms);
            }
            Some(Outcome::Lost) => self.lose_lease(now_ms),
            None => {}
        }
    }

    fn lose_lease(&mut self, now_ms: u64) {
        if self.dhcp.state == DhcpState::Assigned {
            self.unapply();
            self.dhcp.state = DhcpState::Pending;
            self.dhcp.deadline_ms = now_ms.saturating_add(DHCP_ACQUIRE_DEADLINE_MS);
        }
    }

    fn unapply(&mut self) {
        self.interface.update_ip_addrs(|ips| {
            ips.clear();
            if self.loopback {
                let _ = ips.push(IpCidr::new(Ipv4Address::new(127, 0, 0, 1).into(), 8));
            }
        });
        self.interface.routes_mut().remove_default_ipv4_route();
        self.acquired = None;
        self.dhcp.dns_count = 0;
        // Streams bound to the lost address must not continue under it.
        self.abort_all();
    }
}
