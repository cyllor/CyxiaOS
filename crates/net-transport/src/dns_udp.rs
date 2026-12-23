//! Minimal DNS-over-UDP adapter for `TcpSet`'s bounded UDP slot (feature `udp`).
//!
//! The caller owns the UDP socket slot, its buffers, its local bind address
//! and the clock. This module never creates a socket and never grants network
//! authority; it only maps the existing poll-driven `TcpSet::udp_send_to` /
//! `udp_recv_from` pair onto the pure [`crate::dns::DatagramTransport`] trait.
//!
//! A "timeout" is a caller-owned fake-able `now_ms` value: each WouldBlock
//! poll advances it by [`DNS_UDP_CLOCK_STEP_MS`] up to the per-attempt
//! deadline. There is no sleep and no hidden wall-clock call. Callers in a
//! real event loop should provide their own progressive `now_ms` (typically
//! from the kernel network service's `poll_turn(now_ms)` clock).
//!
//! Server selection: with the `dhcpv4` feature, [`resolve_a_name`] takes the
//! first DHCP-provided server ([`dhcp_dns_server`]); with only `udp`, call
//! [`resolve_a_name_at`] with an explicit server.
//!
//! Caller shape (a kernel network service or net-web-probe adapter):
//! `add_udp_socket` one slot, `udp_bind(slot, local, 0)` an ephemeral port,
//! then call `resolve_a_name(&mut set, slot, name, &mut now, policy, id)`.
//! `now` is a monotonic millisecond value owned by the caller (kernel
//! `poll_turn` clock in production, a fake counter in tests). It is advanced
//! in place to the consumed timeout and must stay the canonical clock: a
//! later `TcpSet::poll` must not be given a smaller value (TcpSet's sticky
//! `Error::Clock` would fail the stack). No socket, port or DNS server
//! authority is created here; the UDP slot must already be authorized by
//! the existing network service policy.

use crate::device::Port;
use crate::dns::{self, Answer, DatagramTransport, DnsError, QueryType, Received, RetryPolicy};
use crate::tcp_set::{Error as UdpError, TcpSet};

/// Fake-clock advance after one WouldBlock poll. The caller still supplies
/// and observes `now_ms`; no wall-clock wait is performed here.
pub const DNS_UDP_CLOCK_STEP_MS: u64 = 10;

/// The first DHCP-provided DNS server, if any (`dns_servers()` is ordered).
#[cfg(feature = "dhcpv4")]
pub fn dhcp_dns_server<P: Port, const N: usize>(set: &TcpSet<'_, P, N>) -> Option<[u8; 4]> {
    first_dns_server(set.dns_servers())
}

/// Select the first configured server without requiring the DHCP feature.
pub fn first_dns_server(servers: &[[u8; 4]]) -> Option<[u8; 4]> {
    servers.first().copied()
}

/// One `DatagramTransport` over an already-added, already-bound UDP slot.
/// `send_to` uses `DNS_PORT` (53) and the configured server; `recv_from`
/// polls `TcpSet` at the caller's `now_ms` and advances that clock only while
/// waiting.
pub struct TcpSetDnsTransport<'a, 'b, P: Port, const N: usize> {
    set: &'a mut TcpSet<'b, P, N>,
    slot: usize,
    server: [u8; 4],
    now_ms: &'a mut u64,
    step_ms: u64,
}

impl<'a, 'b, P: Port, const N: usize> TcpSetDnsTransport<'a, 'b, P, N> {
    /// `slot` must already exist and be bound via `TcpSet::udp_bind`.
    pub fn new(
        set: &'a mut TcpSet<'b, P, N>,
        slot: usize,
        server: [u8; 4],
        now_ms: &'a mut u64,
        step_ms: u64,
    ) -> Self {
        Self {
            set,
            slot,
            server,
            now_ms,
            step_ms: step_ms.max(1),
        }
    }
}

impl<P: Port, const N: usize> DatagramTransport for TcpSetDnsTransport<'_, '_, P, N> {
    fn send_to(&mut self, server: [u8; 4], datagram: &[u8]) -> Result<(), DnsError> {
        if server != self.server {
            return Err(DnsError::SourceMismatch);
        }
        let sent = self
            .set
            .udp_send_to(self.slot, server, dns::DNS_PORT, datagram)
            .map_err(|_| DnsError::Transport)?;
        if sent != datagram.len() {
            return Err(DnsError::Transport);
        }
        Ok(())
    }

    fn recv_from(&mut self, timeout_ms: u32, out: &mut [u8]) -> Result<Option<Received>, DnsError> {
        let deadline = self.now_ms.saturating_add(u64::from(timeout_ms));
        loop {
            self.set
                .poll(*self.now_ms)
                .map_err(|_| DnsError::Transport)?;
            match self.set.udp_recv_from(self.slot, out) {
                Ok((len, (source, _port))) => {
                    return Ok(Some(Received { source, len }));
                }
                Err(UdpError::WouldBlock) => {}
                Err(_) => return Err(DnsError::Transport),
            }
            if *self.now_ms >= deadline {
                return Ok(None);
            }
            // Deterministic fake clock advance; never sleeps.
            let next = self.now_ms.saturating_add(self.step_ms);
            *self.now_ms = if next < deadline { next } else { deadline };
        }
    }
}

/// Resolve one A name against an explicit server over the given bound UDP
/// slot. Retries, timeout accounting and response validation are those of
/// [`crate::dns::resolve`]; `now_ms` is advanced deterministically while
/// waiting for a datagram, so host tests need no real sleep.
#[allow(clippy::too_many_arguments)]
pub fn resolve_a_name_at<'a, P: Port, const N: usize>(
    set: &mut TcpSet<'a, P, N>,
    slot: usize,
    server: [u8; 4],
    name: &str,
    now_ms: &mut u64,
    policy: RetryPolicy,
    next_id: &mut dyn FnMut() -> u16,
) -> Result<Answer, DnsError> {
    let mut transport = TcpSetDnsTransport::new(set, slot, server, now_ms, DNS_UDP_CLOCK_STEP_MS);
    dns::resolve(&mut transport, server, name, QueryType::A, next_id, policy)
}

/// Resolve one A name using the first DHCP-provided DNS server. Returns
/// [`DnsError::NoResolver`] (without sending anything) when no server was
/// recorded by the DHCP lease.
#[cfg(feature = "dhcpv4")]
#[allow(clippy::too_many_arguments)]
pub fn resolve_a_name<'a, P: Port, const N: usize>(
    set: &mut TcpSet<'a, P, N>,
    slot: usize,
    name: &str,
    now_ms: &mut u64,
    policy: RetryPolicy,
    next_id: &mut dyn FnMut() -> u16,
) -> Result<Answer, DnsError> {
    let server = dhcp_dns_server(set).ok_or(DnsError::NoResolver)?;
    resolve_a_name_at(set, slot, server, name, now_ms, policy, next_id)
}

#[cfg(all(test, feature = "udp"))]
mod tests {
    extern crate std;
    use super::*;
    use crate::device::{MTU, Port};
    use crate::dns::{Address, MAX_QUERY_BYTES, encode_query};
    use crate::tcp_set::{
        AddressSource, Link, SLOT_BUFFER_SIZE, SocketStorage, UDP_BUFFER_SIZE, UDP_METADATA_SLOTS,
        UDP_SLOTS, UdpPacketMetadata,
    };
    use std::boxed::Box;
    use std::vec::Vec;

    struct NoNic;
    impl Port for NoNic {
        fn send(&mut self, _frame: &[u8]) -> Result<(), crate::device::Error> {
            Err(crate::device::Error::WouldBlock)
        }
        fn receive(&mut self, _out: &mut [u8; MTU]) -> Result<Option<usize>, crate::device::Error> {
            Ok(None)
        }
    }

    fn leak<T>(value: T) -> &'static mut T {
        Box::leak(Box::new(value))
    }

    fn set() -> TcpSet<'static, NoNic, 1> {
        let rx = leak([[0u8; SLOT_BUFFER_SIZE]; 1]);
        let tx = leak([[0u8; SLOT_BUFFER_SIZE]; 1]);
        let storage = leak([SocketStorage::EMPTY; 1 + 1 + UDP_SLOTS]);
        TcpSet::new(
            NoNic,
            Link {
                mac: [2, 0, 0, 0, 0, 1],
                random_seed: 7,
            },
            AddressSource::Loopback,
            0,
            rx,
            tx,
            storage,
        )
        .unwrap()
    }

    fn add_udp(set: &mut TcpSet<'static, NoNic, 1>) -> usize {
        set.add_udp_socket(
            leak([UdpPacketMetadata::EMPTY; UDP_METADATA_SLOTS]),
            leak([0u8; UDP_BUFFER_SIZE]),
            leak([UdpPacketMetadata::EMPTY; UDP_METADATA_SLOTS]),
            leak([0u8; UDP_BUFFER_SIZE]),
        )
        .unwrap()
    }

    fn a_response(id: u16, name: &str, address: [u8; 4]) -> Vec<u8> {
        let mut query = [0u8; MAX_QUERY_BYTES];
        let qn = encode_query(id, name, QueryType::A, &mut query).unwrap();
        let question = &query[12..qn];
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]);
        out.extend_from_slice(question);
        out.extend_from_slice(&[0xc0, 0x0c]); // owner pointer -> question name
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&address);
        out
    }

    #[test]
    fn resolves_a_from_a_preloaded_loopback_udp_reply() {
        let mut set = set();
        let client = add_udp(&mut set);
        let server = add_udp(&mut set);
        assert!(client != server);
        assert_eq!(set.udp_bind(client, [127, 0, 0, 1], 40000), Ok(()));
        assert_eq!(set.udp_bind(server, [127, 0, 0, 1], 53), Ok(()));

        let reply = a_response(0x1234, "example.com", [10, 0, 2, 77]);
        assert_eq!(
            set.udp_send_to(server, [127, 0, 0, 1], 40000, &reply),
            Ok(reply.len())
        );

        let mut now = 0u64;
        let mut ids = [0x1234u16].into_iter();
        let answer = resolve_a_name_at(
            &mut set,
            client,
            [127, 0, 0, 1],
            "example.com",
            &mut now,
            RetryPolicy {
                attempts: 1,
                timeout_ms: 100,
            },
            &mut || ids.next().unwrap(),
        )
        .unwrap();
        assert_eq!(answer.qtype, QueryType::A);
        assert_eq!(answer.cname_hops, 0);
        assert_eq!(answer.addresses(), &[Address::V4([10, 0, 2, 77])]);

        // The server socket received the very query we encoded.
        let mut buf = [0u8; MAX_QUERY_BYTES];
        let (n, from) = set.udp_recv_from(server, &mut buf).unwrap();
        assert_eq!(from, ([127, 0, 0, 1], 40000));
        let mut expected = [0u8; MAX_QUERY_BYTES];
        let en = encode_query(0x1234, "example.com", QueryType::A, &mut expected).unwrap();
        assert_eq!(&buf[..n], &expected[..en]);
    }

    #[test]
    fn timeout_retries_advance_the_fake_clock_without_sleeping() {
        let mut set = set();
        let client = add_udp(&mut set);
        assert_eq!(set.udp_bind(client, [127, 0, 0, 1], 40000), Ok(()));
        let mut now = 0u64;
        let mut ids = [0x1111u16, 0x2222].into_iter();
        assert_eq!(
            resolve_a_name_at(
                &mut set,
                client,
                [127, 0, 0, 1],
                "example.com",
                &mut now,
                RetryPolicy {
                    attempts: 2,
                    timeout_ms: 30,
                },
                &mut || ids.next().unwrap(),
            ),
            Err(DnsError::Timeout)
        );
        // 2 attempts x 30 ms were supplied purely by the fake clock.
        assert_eq!(now, 60);
    }

    #[test]
    fn explicit_server_selection_takes_the_first_entry() {
        assert_eq!(
            first_dns_server(&[[10, 0, 2, 3], [10, 0, 2, 4]]),
            Some([10, 0, 2, 3])
        );
        assert_eq!(first_dns_server(&[]), None);
    }

    #[cfg(feature = "dhcpv4")]
    #[test]
    fn a_set_without_a_dhcp_dns_server_fails_before_sending() {
        let mut set = set();
        let client = add_udp(&mut set);
        assert_eq!(set.udp_bind(client, [127, 0, 0, 1], 40000), Ok(()));
        assert_eq!(dhcp_dns_server(&set), None);
        let mut now = 0u64;
        assert_eq!(
            resolve_a_name(
                &mut set,
                client,
                "example.com",
                &mut now,
                RetryPolicy::DEFAULT,
                &mut || 1,
            ),
            Err(DnsError::NoResolver)
        );
        assert_eq!(now, 0);
    }
}
