#![no_std]
#![forbid(unsafe_code)]
//! Native local-only TLS 1.3 and read-only Echo. The TLS engine uses
//! the EL0 service's quota-backed allocator and platform CSPRNG.
//!
//! The `smoltcp` feature hosts the bounded native Ethernet/IPv4/TCP device
//! stack. The TLS feature includes the native socket adapter for the
//! provisioned Echo peer.
pub const IDLE_TIMEOUT_SECS: u64 = 60;
#[cfg(feature = "tls")]
pub mod admission;
pub mod connection_pool;
#[cfg(feature = "smoltcp")]
pub mod device;
pub mod dns;
#[cfg(feature = "udp")]
pub mod dns_udp;
pub mod echo;
#[cfg(feature = "smoltcp")]
pub mod ingress;
#[cfg(feature = "tls")]
pub mod local_echo_tcp;
#[cfg(feature = "tls")]
pub mod native_tcp;
#[cfg(feature = "tls")]
pub mod service;
pub mod stream_window;
#[cfg(feature = "smoltcp")]
pub mod tcp;
#[cfg(feature = "smoltcp")]
pub mod tcp_set;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "smoltcp")]
pub mod virtio_custody;
#[cfg(feature = "tls")]
pub mod webpki;
#[cfg(feature = "wifi-control")]
pub mod wifi_control;
