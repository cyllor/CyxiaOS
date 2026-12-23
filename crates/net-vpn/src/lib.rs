#![no_std]
#![forbid(unsafe_code)]
//! Candidate VPN data-model pieces for a future CyxiaOS WireGuard slice.
//!
//! This crate is **not** a VPN client. It contains only two dependency-free,
//! host-testable pieces selected by the lane-7 VPN gap study:
//!
//! * [`wireguard`] — bounded WireGuard v1 message framing (four message
//!   layouts) and the 32-byte key's canonical base64 spelling. No crypto, no
//!   Noise handshake state machine, no socket, no tunnel.
//! * [`profile`] — a bounded `wg-quick` text subset (one IPv4 peer). It is a
//!   data model only; there is no configuration path that consumes it yet.
//!
//! The rest of WireGuard (X25519/ChaCha20-Poly1305/BLAKE2s/HKDF, cookies,
//! rekey, UDP, TUN, routing, DNS, key storage and authorization) is absent.
//! See `docs/implementation/v0303-cosmic-vpn-gap-20261223.md` for the gap map
//! and the work packages that must land before this can be called a backend.

#[cfg(test)]
extern crate std;

pub mod profile;
pub mod wireguard;
