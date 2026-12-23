//! Bounded `wg-quick` text profile subset (candidate; no config path yet).
//!
//! Accepted grammar (one `[Interface]`, exactly one `[Peer]`):
//! `PrivateKey`, `Address` (one IPv4 CIDR), `DNS` (one IPv4), and for the peer
//! `PublicKey`, optional `PresharedKey`, `Endpoint` (IPv4:port), `AllowedIPs`
//! (one IPv4 CIDR) and optional `PersistentKeepalive`.
//!
//! Everything else is rejected: no IPv6, no hostname endpoints, no multiple
//! peers/addresses/routes, no unknown keys, no silent ignoring. Parsing a
//! profile proves only its shape; it grants no network access and stores no
//! secret. The private key is a plain copied `[u8; 32]` with no zeroization.

use crate::wireguard::{Key, KeyError};

pub const MAX_PROFILE_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Cidr {
    pub address: [u8; 4],
    pub prefix: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireGuardProfile {
    pub private_key: Key,
    pub address: Ipv4Cidr,
    pub dns: Option<[u8; 4]>,
    pub peer_public_key: Key,
    pub preshared_key: Option<Key>,
    pub endpoint: [u8; 4],
    pub endpoint_port: u16,
    pub allowed_ip: Ipv4Cidr,
    pub persistent_keepalive: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    TooLong,
    Syntax,
    UnknownSection,
    UnknownKey,
    Duplicate,
    Missing,
    BadValue,
    UnsupportedFamily,
    TooManyPeers,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Interface,
    Peer,
}

fn set<T>(slot: &mut Option<T>, value: T) -> Result<(), Error> {
    if slot.is_some() {
        return Err(Error::Duplicate);
    }
    *slot = Some(value);
    Ok(())
}

fn key(value: &str) -> Result<Key, Error> {
    Key::from_base64(value).map_err(|e| match e {
        KeyError::Length | KeyError::Alphabet | KeyError::NonCanonical => Error::BadValue,
    })
}

fn ipv4(value: &str) -> Result<[u8; 4], Error> {
    if value.contains(':') {
        return Err(Error::UnsupportedFamily);
    }
    let mut out = [0u8; 4];
    let mut count = 0usize;
    for part in value.split('.') {
        if count == 4 {
            return Err(Error::BadValue);
        }
        out[count] = part.parse::<u8>().map_err(|_| Error::BadValue)?;
        count += 1;
    }
    if count == 4 {
        Ok(out)
    } else {
        Err(Error::BadValue)
    }
}

fn cidr(value: &str) -> Result<Ipv4Cidr, Error> {
    let (address, prefix) = value.split_once('/').ok_or(Error::BadValue)?;
    let address = ipv4(address)?;
    let prefix: u8 = prefix.parse().map_err(|_| Error::BadValue)?;
    if prefix > 32 {
        return Err(Error::BadValue);
    }
    Ok(Ipv4Cidr { address, prefix })
}

fn endpoint(value: &str) -> Result<([u8; 4], u16), Error> {
    if value.contains('[') {
        return Err(Error::UnsupportedFamily);
    }
    let (address, port) = value.rsplit_once(':').ok_or(Error::BadValue)?;
    let port: u16 = port.parse().map_err(|_| Error::BadValue)?;
    if port == 0 {
        return Err(Error::BadValue);
    }
    Ok((ipv4(address)?, port))
}

pub fn parse(text: &str) -> Result<WireGuardProfile, Error> {
    if text.len() > MAX_PROFILE_BYTES {
        return Err(Error::TooLong);
    }
    let mut section = Section::None;
    let mut interface_seen = false;
    let mut peer_seen = false;
    let mut private_key = None;
    let mut address = None;
    let mut dns = None;
    let mut peer_public_key = None;
    let mut preshared_key = None;
    let mut peer_endpoint = None;
    let mut allowed_ip = None;
    let mut keepalive = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let name = rest.strip_suffix(']').ok_or(Error::Syntax)?;
            match name {
                "Interface" if !interface_seen => {
                    interface_seen = true;
                    section = Section::Interface;
                }
                "Peer" if interface_seen && !peer_seen => {
                    peer_seen = true;
                    section = Section::Peer;
                }
                "Interface" | "Peer" => return Err(Error::TooManyPeers),
                _ => return Err(Error::UnknownSection),
            }
            continue;
        }
        if section == Section::None {
            return Err(Error::Syntax);
        }
        let (name, value) = line.split_once('=').ok_or(Error::Syntax)?;
        let (name, value) = (name.trim(), value.trim());
        match (section, name) {
            (Section::Interface, "PrivateKey") => set(&mut private_key, key(value)?)?,
            (Section::Interface, "Address") => set(&mut address, cidr(value)?)?,
            (Section::Interface, "DNS") => set(&mut dns, ipv4(value)?)?,
            (Section::Peer, "PublicKey") => set(&mut peer_public_key, key(value)?)?,
            (Section::Peer, "PresharedKey") => set(&mut preshared_key, key(value)?)?,
            (Section::Peer, "Endpoint") => set(&mut peer_endpoint, endpoint(value)?)?,
            (Section::Peer, "AllowedIPs") => set(&mut allowed_ip, cidr(value)?)?,
            (Section::Peer, "PersistentKeepalive") => set(
                &mut keepalive,
                value.parse::<u16>().map_err(|_| Error::BadValue)?,
            )?,
            _ => return Err(Error::UnknownKey),
        }
    }

    if !interface_seen || !peer_seen {
        return Err(Error::Missing);
    }
    let (endpoint, endpoint_port) = peer_endpoint.ok_or(Error::Missing)?;
    Ok(WireGuardProfile {
        private_key: private_key.ok_or(Error::Missing)?,
        address: address.ok_or(Error::Missing)?,
        dns,
        peer_public_key: peer_public_key.ok_or(Error::Missing)?,
        preshared_key,
        endpoint,
        endpoint_port,
        allowed_ip: allowed_ip.ok_or(Error::Missing)?,
        persistent_keepalive: keepalive.unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::ToString;

    const PRIVATE: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const PEER: &str = "//////////////////////////////////////////8=";

    const MINIMAL: &str = "\
[Interface]
PrivateKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
Address = 10.9.0.2/32
[Peer]
PublicKey = //////////////////////////////////////////8=
Endpoint = 203.0.113.5:51820
AllowedIPs = 0.0.0.0/0
";

    #[test]
    fn minimal_profile() {
        let p = parse(MINIMAL).unwrap();
        assert_eq!(p.private_key.as_bytes()[0], 0);
        assert_eq!(
            p.address,
            Ipv4Cidr {
                address: [10, 9, 0, 2],
                prefix: 32
            }
        );
        assert_eq!(p.dns, None);
        assert_eq!(p.peer_public_key, Key::from_base64(PEER).unwrap());
        assert_eq!(p.preshared_key, None);
        assert_eq!(p.endpoint, [203, 0, 113, 5]);
        assert_eq!(p.endpoint_port, 51820);
        assert_eq!(
            p.allowed_ip,
            Ipv4Cidr {
                address: [0, 0, 0, 0],
                prefix: 0
            }
        );
        assert_eq!(p.persistent_keepalive, 0);
    }

    #[test]
    fn full_profile_comments_and_blank_lines() {
        let text = format!(
            "# sample\n\n[Interface]\nPrivateKey = {PRIVATE}\nAddress = 10.9.0.2/32\nDNS = 1.1.1.1\n\n; peer\n[Peer]\nPublicKey = {PEER}\nPresharedKey = {PRIVATE}\nEndpoint = 203.0.113.5:51820\nAllowedIPs = 10.9.0.0/16\nPersistentKeepalive = 25\n"
        );
        let p = parse(&text).unwrap();
        assert_eq!(p.dns, Some([1, 1, 1, 1]));
        assert_eq!(p.preshared_key, Some(Key::from_base64(PRIVATE).unwrap()));
        assert_eq!(p.allowed_ip.prefix, 16);
        assert_eq!(p.persistent_keepalive, 25);
    }

    #[test]
    fn rejects_ipv6_and_hostnames() {
        let v6 = MINIMAL.replace("Address = 10.9.0.2/32", "Address = 2001:db8::2/64");
        assert_eq!(parse(&v6), Err(Error::UnsupportedFamily));
        let host = MINIMAL.replace("203.0.113.5:51820", "vpn.example:51820");
        assert_eq!(parse(&host), Err(Error::BadValue));
        let v6peer = MINIMAL.replace("AllowedIPs = 0.0.0.0/0", "AllowedIPs = ::/0");
        assert_eq!(parse(&v6peer), Err(Error::UnsupportedFamily));
    }

    #[test]
    fn rejects_duplicates_unknown_and_extra_peers() {
        let dup = format!("{MINIMAL}DNS = 8.8.8.8\n");
        // DNS after the [Peer] section is a peer key, not an interface key.
        assert!(parse(&dup).is_err());
        let dup2 = MINIMAL.replace(
            "Address = 10.9.0.2/32",
            "Address = 10.9.0.2/32\nAddress = 10.9.0.3/32",
        );
        assert_eq!(parse(&dup2), Err(Error::Duplicate));
        let unknown = MINIMAL.replace("AllowedIPs = 0.0.0.0/0", "Table = off");
        assert_eq!(parse(&unknown), Err(Error::UnknownKey));
        let extra = format!("{MINIMAL}[Peer]\nPublicKey = {PEER}\n");
        assert_eq!(parse(&extra), Err(Error::TooManyPeers));
    }

    #[test]
    fn rejects_missing_sections_keys_and_bad_values() {
        assert_eq!(parse(""), Err(Error::Missing));
        let no_peer = MINIMAL.replace("[Peer]", "[Interface]");
        assert_ne!(parse(&no_peer), Ok(parse(MINIMAL).unwrap()));
        let bad_prefix = MINIMAL.replace("10.9.0.2/32", "10.9.0.2/33");
        assert_eq!(parse(&bad_prefix), Err(Error::BadValue));
        let bad_port = MINIMAL.replace(":51820", ":0");
        assert_eq!(parse(&bad_port), Err(Error::BadValue));
        let bad_key = MINIMAL.replace(PRIVATE, "not-a-key");
        assert_eq!(parse(&bad_key), Err(Error::BadValue));
        let missing_endpoint = MINIMAL.replace("Endpoint = 203.0.113.5:51820\n", "");
        assert_eq!(parse(&missing_endpoint), Err(Error::Missing));
    }

    #[test]
    fn size_bound_is_exact() {
        let mut padded = MINIMAL.to_string();
        padded.push_str(&"#".repeat(MAX_PROFILE_BYTES - padded.len()));
        assert!(parse(&padded).is_ok());
        padded.push('\n');
        assert_eq!(parse(&padded), Err(Error::TooLong));
    }
}
