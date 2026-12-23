//! Bounded WireGuard v1 message framing (candidate; not wired into a service).
//!
//! The byte layouts are the public WireGuard protocol layouts: handshake
//! initiation 148 B, handshake response 92 B, cookie reply 64 B, and transport
//! data with a 16 B header. The leading 4-byte type word is little-endian and
//! includes the three zero reserved bytes (wireguard-go `device/noise-protocol.go`).
//!
//! This module is *framing only*. It does not perform Noise, X25519,
//! ChaCha20-Poly1305, BLAKE2s, HKDF, MAC1/MAC2 or cookie computation, and it
//! never opens a socket or touches a tunnel. Validating a layout proves
//! nothing about a handshake or a key.

use core::fmt;

pub const TYPE_HANDSHAKE_INITIATION: u32 = 1;
pub const TYPE_HANDSHAKE_RESPONSE: u32 = 2;
pub const TYPE_COOKIE_REPLY: u32 = 3;
pub const TYPE_TRANSPORT_DATA: u32 = 4;

pub const HANDSHAKE_INITIATION_LEN: usize = 148;
pub const HANDSHAKE_RESPONSE_LEN: usize = 92;
pub const COOKIE_REPLY_LEN: usize = 64;
pub const TRANSPORT_HEADER_LEN: usize = 16;
pub const TRANSPORT_TAG_LEN: usize = 16;
/// Smallest legal transport message: header plus the Poly1305 tag (keepalive).
pub const TRANSPORT_MIN_LEN: usize = TRANSPORT_HEADER_LEN + TRANSPORT_TAG_LEN;
pub const TRANSPORT_MAX_LEN: usize = 65_535;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    TooShort,
    WrongLength,
    UnknownType,
    TransportTooShort,
    TransportTooLong,
    OutputTooSmall,
}

fn type_word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn le_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn le_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([
        bytes[at],
        bytes[at + 1],
        bytes[at + 2],
        bytes[at + 3],
        bytes[at + 4],
        bytes[at + 5],
        bytes[at + 6],
        bytes[at + 7],
    ])
}

/// The opaque 32-byte WireGuard key. No key exchange or derivation happens here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Key([u8; KEY_LEN]);

pub const KEY_LEN: usize = 32;
/// Canonical padded standard base64 of a 32-byte key (43 data chars + one `=`).
pub const KEY_BASE64_LEN: usize = 44;

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print key material in a Debug log.
        f.write_str("Key(<redacted>)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    Length,
    Alphabet,
    NonCanonical,
}

fn b64_value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

impl Key {
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Strictly decode the canonical padded base64 spelling (`wg` output).
    /// Unpadded or non-canonical encodings are rejected, never accepted as
    /// "a key that happens to work".
    pub fn from_base64(text: &str) -> Result<Self, KeyError> {
        let bytes = text.as_bytes();
        if bytes.len() != KEY_BASE64_LEN || bytes[KEY_BASE64_LEN - 1] != b'=' {
            return Err(KeyError::Length);
        }
        let mut out = [0u8; KEY_LEN];
        let mut acc = 0u32;
        let mut bits = 0u32;
        let mut written = 0usize;
        for &c in &bytes[..KEY_BASE64_LEN - 1] {
            let v = b64_value(c).ok_or(KeyError::Alphabet)?;
            acc = (acc << 6) | v;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out[written] = (acc >> bits) as u8;
                written += 1;
                acc &= (1u32 << bits).wrapping_sub(1);
            }
        }
        // 43 data chars encode 256 bits with two zero padding bits left over.
        if written != KEY_LEN || bits != 2 || acc != 0 {
            return Err(KeyError::NonCanonical);
        }
        Ok(Self(out))
    }

    pub fn to_base64(self) -> [u8; KEY_BASE64_LEN] {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = [b'='; KEY_BASE64_LEN];
        let mut i = 0usize;
        let mut j = 0usize;
        while i + 3 <= KEY_LEN {
            let n = (u32::from(self.0[i]) << 16)
                | (u32::from(self.0[i + 1]) << 8)
                | u32::from(self.0[i + 2]);
            out[j] = TABLE[((n >> 18) & 0x3f) as usize];
            out[j + 1] = TABLE[((n >> 12) & 0x3f) as usize];
            out[j + 2] = TABLE[((n >> 6) & 0x3f) as usize];
            out[j + 3] = TABLE[(n & 0x3f) as usize];
            i += 3;
            j += 4;
        }
        // 32 bytes leaves 2 bytes: three data chars and the final '='.
        let n = (u32::from(self.0[i]) << 8) | u32::from(self.0[i + 1]);
        out[j] = TABLE[((n >> 10) & 0x3f) as usize];
        out[j + 1] = TABLE[((n >> 4) & 0x3f) as usize];
        out[j + 2] = TABLE[((n << 2) & 0x3f) as usize];
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeInitiation {
    pub sender_index: u32,
    pub ephemeral: [u8; 32],
    pub encrypted_static: [u8; 48],
    pub encrypted_timestamp: [u8; 28],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

impl HandshakeInitiation {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != HANDSHAKE_INITIATION_LEN {
            return Err(Error::WrongLength);
        }
        if type_word(bytes) != TYPE_HANDSHAKE_INITIATION {
            return Err(Error::UnknownType);
        }
        let mut ephemeral = [0u8; 32];
        ephemeral.copy_from_slice(&bytes[8..40]);
        let mut encrypted_static = [0u8; 48];
        encrypted_static.copy_from_slice(&bytes[40..88]);
        let mut encrypted_timestamp = [0u8; 28];
        encrypted_timestamp.copy_from_slice(&bytes[88..116]);
        let mut mac1 = [0u8; 16];
        mac1.copy_from_slice(&bytes[116..132]);
        let mut mac2 = [0u8; 16];
        mac2.copy_from_slice(&bytes[132..148]);
        Ok(Self {
            sender_index: le_u32(bytes, 4),
            ephemeral,
            encrypted_static,
            encrypted_timestamp,
            mac1,
            mac2,
        })
    }

    pub fn encode(&self) -> [u8; HANDSHAKE_INITIATION_LEN] {
        let mut out = [0u8; HANDSHAKE_INITIATION_LEN];
        out[0..4].copy_from_slice(&TYPE_HANDSHAKE_INITIATION.to_le_bytes());
        out[4..8].copy_from_slice(&self.sender_index.to_le_bytes());
        out[8..40].copy_from_slice(&self.ephemeral);
        out[40..88].copy_from_slice(&self.encrypted_static);
        out[88..116].copy_from_slice(&self.encrypted_timestamp);
        out[116..132].copy_from_slice(&self.mac1);
        out[132..148].copy_from_slice(&self.mac2);
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeResponse {
    pub sender_index: u32,
    pub receiver_index: u32,
    pub ephemeral: [u8; 32],
    pub encrypted_nothing: [u8; 16],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

impl HandshakeResponse {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != HANDSHAKE_RESPONSE_LEN {
            return Err(Error::WrongLength);
        }
        if type_word(bytes) != TYPE_HANDSHAKE_RESPONSE {
            return Err(Error::UnknownType);
        }
        let mut ephemeral = [0u8; 32];
        ephemeral.copy_from_slice(&bytes[12..44]);
        let mut encrypted_nothing = [0u8; 16];
        encrypted_nothing.copy_from_slice(&bytes[44..60]);
        let mut mac1 = [0u8; 16];
        mac1.copy_from_slice(&bytes[60..76]);
        let mut mac2 = [0u8; 16];
        mac2.copy_from_slice(&bytes[76..92]);
        Ok(Self {
            sender_index: le_u32(bytes, 4),
            receiver_index: le_u32(bytes, 8),
            ephemeral,
            encrypted_nothing,
            mac1,
            mac2,
        })
    }

    pub fn encode(&self) -> [u8; HANDSHAKE_RESPONSE_LEN] {
        let mut out = [0u8; HANDSHAKE_RESPONSE_LEN];
        out[0..4].copy_from_slice(&TYPE_HANDSHAKE_RESPONSE.to_le_bytes());
        out[4..8].copy_from_slice(&self.sender_index.to_le_bytes());
        out[8..12].copy_from_slice(&self.receiver_index.to_le_bytes());
        out[12..44].copy_from_slice(&self.ephemeral);
        out[44..60].copy_from_slice(&self.encrypted_nothing);
        out[60..76].copy_from_slice(&self.mac1);
        out[76..92].copy_from_slice(&self.mac2);
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CookieReply {
    pub receiver_index: u32,
    pub nonce: [u8; 24],
    pub encrypted_cookie: [u8; 32],
}

impl CookieReply {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != COOKIE_REPLY_LEN {
            return Err(Error::WrongLength);
        }
        if type_word(bytes) != TYPE_COOKIE_REPLY {
            return Err(Error::UnknownType);
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&bytes[8..32]);
        let mut encrypted_cookie = [0u8; 32];
        encrypted_cookie.copy_from_slice(&bytes[32..64]);
        Ok(Self {
            receiver_index: le_u32(bytes, 4),
            nonce,
            encrypted_cookie,
        })
    }

    pub fn encode(&self) -> [u8; COOKIE_REPLY_LEN] {
        let mut out = [0u8; COOKIE_REPLY_LEN];
        out[0..4].copy_from_slice(&TYPE_COOKIE_REPLY.to_le_bytes());
        out[4..8].copy_from_slice(&self.receiver_index.to_le_bytes());
        out[8..32].copy_from_slice(&self.nonce);
        out[32..64].copy_from_slice(&self.encrypted_cookie);
        out
    }
}

/// A transport message's 16-byte header plus its still-encrypted body
/// (payload and the trailing 16-byte Poly1305 tag).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportData<'a> {
    pub receiver_index: u32,
    pub counter: u64,
    pub body: &'a [u8],
}

impl<'a> TransportData<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < TRANSPORT_MIN_LEN {
            return Err(Error::TransportTooShort);
        }
        if bytes.len() > TRANSPORT_MAX_LEN {
            return Err(Error::TransportTooLong);
        }
        if type_word(bytes) != TYPE_TRANSPORT_DATA {
            return Err(Error::UnknownType);
        }
        Ok(Self {
            receiver_index: le_u32(bytes, 4),
            counter: le_u64(bytes, 8),
            body: &bytes[TRANSPORT_HEADER_LEN..],
        })
    }

    pub fn encode_into(&self, out: &mut [u8]) -> Result<usize, Error> {
        let total = TRANSPORT_HEADER_LEN
            .checked_add(self.body.len())
            .ok_or(Error::TransportTooLong)?;
        if total < TRANSPORT_MIN_LEN {
            return Err(Error::TransportTooShort);
        }
        if total > TRANSPORT_MAX_LEN {
            return Err(Error::TransportTooLong);
        }
        if out.len() < total {
            return Err(Error::OutputTooSmall);
        }
        out[0..4].copy_from_slice(&TYPE_TRANSPORT_DATA.to_le_bytes());
        out[4..8].copy_from_slice(&self.receiver_index.to_le_bytes());
        out[8..16].copy_from_slice(&self.counter.to_le_bytes());
        out[TRANSPORT_HEADER_LEN..total].copy_from_slice(self.body);
        Ok(total)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message<'a> {
    HandshakeInitiation(HandshakeInitiation),
    HandshakeResponse(HandshakeResponse),
    CookieReply(CookieReply),
    TransportData(TransportData<'a>),
}

/// Dispatch by the little-endian type word; each arm enforces its exact size.
pub fn parse(bytes: &[u8]) -> Result<Message<'_>, Error> {
    if bytes.len() < 4 {
        return Err(Error::TooShort);
    }
    match type_word(bytes) {
        TYPE_HANDSHAKE_INITIATION => {
            HandshakeInitiation::parse(bytes).map(Message::HandshakeInitiation)
        }
        TYPE_HANDSHAKE_RESPONSE => HandshakeResponse::parse(bytes).map(Message::HandshakeResponse),
        TYPE_COOKIE_REPLY => CookieReply::parse(bytes).map(Message::CookieReply),
        TYPE_TRANSPORT_DATA => TransportData::parse(bytes).map(Message::TransportData),
        _ => Err(Error::UnknownType),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn sample_init() -> HandshakeInitiation {
        HandshakeInitiation {
            sender_index: 0x1122_3344,
            ephemeral: core::array::from_fn(|i| i as u8),
            encrypted_static: [0xaa; 48],
            encrypted_timestamp: [0xbb; 28],
            mac1: [0xcc; 16],
            mac2: [0xdd; 16],
        }
    }

    #[test]
    fn initiation_roundtrip_and_layout() {
        let msg = sample_init();
        let raw = msg.encode();
        assert_eq!(&raw[0..4], &[1, 0, 0, 0]);
        assert_eq!(&raw[4..8], &0x1122_3344u32.to_le_bytes());
        assert_eq!(raw[8], 0);
        assert_eq!(raw[39], 31);
        assert_eq!(&raw[40..88], &[0xaa; 48]);
        assert_eq!(&raw[88..116], &[0xbb; 28]);
        assert_eq!(&raw[116..132], &[0xcc; 16]);
        assert_eq!(&raw[132..148], &[0xdd; 16]);
        assert_eq!(HandshakeInitiation::parse(&raw).unwrap(), msg);
    }

    #[test]
    fn response_roundtrip_and_layout() {
        let msg = HandshakeResponse {
            sender_index: 1,
            receiver_index: 2,
            ephemeral: [3; 32],
            encrypted_nothing: [4; 16],
            mac1: [5; 16],
            mac2: [6; 16],
        };
        let raw = msg.encode();
        assert_eq!(&raw[0..4], &[2, 0, 0, 0]);
        assert_eq!(le_u32(&raw, 4), 1);
        assert_eq!(le_u32(&raw, 8), 2);
        assert_eq!(&raw[12..44], &[3; 32]);
        assert_eq!(&raw[44..60], &[4; 16]);
        assert_eq!(&raw[60..76], &[5; 16]);
        assert_eq!(&raw[76..92], &[6; 16]);
        assert_eq!(HandshakeResponse::parse(&raw).unwrap(), msg);
    }

    #[test]
    fn cookie_roundtrip_and_layout() {
        let msg = CookieReply {
            receiver_index: 0xdead_beef,
            nonce: [7; 24],
            encrypted_cookie: [8; 32],
        };
        let raw = msg.encode();
        assert_eq!(&raw[0..4], &[3, 0, 0, 0]);
        assert_eq!(le_u32(&raw, 4), 0xdead_beef);
        assert_eq!(&raw[8..32], &[7; 24]);
        assert_eq!(&raw[32..64], &[8; 32]);
        assert_eq!(CookieReply::parse(&raw).unwrap(), msg);
    }

    #[test]
    fn transport_roundtrip_and_layout() {
        let body = [0x5a; 48];
        let msg = TransportData {
            receiver_index: 9,
            counter: 0x0102_0304_0506_0708,
            body: &body,
        };
        let mut raw = [0u8; 64];
        assert_eq!(msg.encode_into(&mut raw).unwrap(), 64);
        assert_eq!(&raw[0..4], &[4, 0, 0, 0]);
        assert_eq!(le_u32(&raw, 4), 9);
        assert_eq!(le_u64(&raw, 8), 0x0102_0304_0506_0708);
        assert_eq!(&raw[16..], &body);
        assert_eq!(TransportData::parse(&raw).unwrap(), msg);
    }

    #[test]
    fn transport_bounds() {
        let mut short = [0u8; 31];
        short[0] = 4;
        assert_eq!(TransportData::parse(&short), Err(Error::TransportTooShort));
        let mut keepalive = [0u8; TRANSPORT_MIN_LEN];
        keepalive[0] = 4;
        assert_eq!(TransportData::parse(&keepalive).unwrap().body.len(), 16);
        let mut too_long = std::vec![0u8; TRANSPORT_MAX_LEN + 1];
        too_long[0] = 4;
        assert_eq!(
            TransportData::parse(&too_long),
            Err(Error::TransportTooLong)
        );
        let mut small = [0u8; 32];
        let msg = TransportData {
            receiver_index: 0,
            counter: 0,
            body: &[0u8; 16],
        };
        assert_eq!(msg.encode_into(&mut small).unwrap(), 32);
        assert_eq!(
            TransportData {
                receiver_index: 0,
                counter: 0,
                body: &[0u8; 8]
            }
            .encode_into(&mut small),
            Err(Error::TransportTooShort)
        );
        assert_eq!(
            TransportData {
                receiver_index: 0,
                counter: 0,
                body: &[0u8; 48]
            }
            .encode_into(&mut small),
            Err(Error::OutputTooSmall)
        );
    }

    #[test]
    fn each_fixed_type_rejects_truncation_and_extension() {
        for raw in [
            sample_init().encode().to_vec(),
            HandshakeResponse {
                sender_index: 1,
                receiver_index: 2,
                ephemeral: [0; 32],
                encrypted_nothing: [0; 16],
                mac1: [0; 16],
                mac2: [0; 16],
            }
            .encode()
            .to_vec(),
            CookieReply {
                receiver_index: 1,
                nonce: [0; 24],
                encrypted_cookie: [0; 32],
            }
            .encode()
            .to_vec(),
        ] {
            assert!(parse(&raw).is_ok());
            assert!(parse(&raw[..raw.len() - 1]).is_err());
            let mut extra = raw.clone();
            extra.push(0);
            assert!(parse(&extra).is_err());
        }
    }

    #[test]
    fn rejects_unknown_type_and_short_header() {
        assert_eq!(parse(&[1, 0, 0]), Err(Error::TooShort));
        let mut raw = sample_init().encode();
        raw[0] = 9;
        assert_eq!(HandshakeInitiation::parse(&raw), Err(Error::UnknownType));
        // The three bytes after the type byte are reserved and must stay zero.
        raw[0] = 1;
        raw[1] = 1;
        assert_eq!(HandshakeInitiation::parse(&raw), Err(Error::UnknownType));
        assert_eq!(parse(&raw), Err(Error::UnknownType));
    }

    #[test]
    fn key_base64_vectors_and_redacted_debug() {
        let zero = Key::from_bytes([0; 32]);
        assert_eq!(
            &zero.to_base64(),
            b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );
        assert_eq!(
            Key::from_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap(),
            zero
        );
        let seq: [u8; 32] = core::array::from_fn(|i| i as u8);
        let key = Key::from_bytes(seq);
        assert_eq!(
            key.to_base64().as_slice(),
            b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
        );
        assert_eq!(
            Key::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").unwrap(),
            key
        );
        assert_eq!(
            Key::from_base64("//////////////////////////////////////////8=").unwrap(),
            Key::from_bytes([0xff; 32])
        );
        assert_eq!(format!("{key:?}"), "Key(<redacted>)");
    }

    #[test]
    fn key_base64_rejects_bad_shapes() {
        assert_eq!(Key::from_base64(""), Err(KeyError::Length));
        assert_eq!(Key::from_base64(&"A".repeat(43)), Err(KeyError::Length));
        assert_eq!(
            Key::from_base64(&format!("{}=", "A".repeat(42))),
            Err(KeyError::Length)
        );
        assert_eq!(
            Key::from_base64("!AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            Err(KeyError::Alphabet)
        );
        assert_eq!(
            Key::from_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB="),
            Err(KeyError::NonCanonical)
        );
        assert_eq!(
            Key::from_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            Err(KeyError::Length)
        );
    }
}
