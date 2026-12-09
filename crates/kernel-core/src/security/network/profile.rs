//! Candidate NetworkProfile for the opt-in v0303 application network slice.
//! **Candidate encoding, G1-pending**: the `C` suffix of [`WIRE_MAGIC`] marks
//! it as not frozen. Pure bounded data and validation; no device or runtime
//! dependency. Capacity is admitted only up to the F07 REF-A53-QEMU-4
//! reference values; raising them requires re-validating supply.
use super::super::Error;

pub const WIRE_MAGIC: &[u8; 8] = b"CYXNP01C";
pub const WIRE_LEN: usize = 64;
pub const ADDRESS_MODE_STATIC: u8 = 0;
pub const ADDRESS_MODE_DHCP: u8 = 1;
pub const REFERENCE_ACTIVE: u16 = 16;
pub const REFERENCE_PENDING: u16 = 4;
pub const REFERENCE_SOURCES: u16 = 32;
pub const REFERENCE_CONN_BUFFER: u32 = 16 * 1024;

/// Little-endian layout: 0 magic[8], 8 config_epoch, 16 ipv4[4],
/// 20 prefix_len, 21 pad[3], 24 gateway[4], 28 active_limit,
/// 30 pending_limit, 32 source_limit, 34 pad[2], 36 conn_buffer_bytes,
/// 40 egress_ip[4], 44 egress_port, 46 address_mode, 47 reserved[17].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkProfile {
    pub config_epoch: u64,
    /// [`ADDRESS_MODE_STATIC`] or [`ADDRESS_MODE_DHCP`].
    pub address_mode: u8,
    pub ipv4: [u8; 4],
    pub prefix_len: u8,
    /// `[0; 4]` means no gateway.
    pub gateway: [u8; 4],
    pub active_limit: u16,
    pub pending_limit: u16,
    /// F07 D12 source-table bound. This application-only image consumes
    /// zero entries because it does not instantiate the authenticated service.
    pub source_limit: u16,
    pub conn_buffer_bytes: u32,
    /// The only active-open target this slice admits; `0.0.0.0:0` denies all.
    pub egress_ip: [u8; 4],
    pub egress_port: u16,
}

fn unicast(ip: [u8; 4]) -> bool {
    (1..=223).contains(&ip[0]) && ip[0] != 127
}

/// Same rules as the transport's `NetConfig::checked`.
fn check_static(ipv4: [u8; 4], prefix_len: u8, gateway: [u8; 4]) -> Result<(), Error> {
    if !(1..=30).contains(&prefix_len) || !unicast(ipv4) {
        return Err(Error::Invalid);
    }
    let mask = u32::MAX << (32 - prefix_len);
    let host = |ip: [u8; 4]| u32::from_be_bytes(ip) & !mask;
    let valid_host = |ip: [u8; 4]| host(ip) != 0 && host(ip) != !mask;
    let net = |ip: [u8; 4]| u32::from_be_bytes(ip) & mask;
    if !valid_host(ipv4) {
        return Err(Error::Invalid);
    }
    if gateway != [0; 4]
        && (!unicast(gateway)
            || !valid_host(gateway)
            || gateway == ipv4
            || net(gateway) != net(ipv4))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn array<const L: usize>(bytes: &[u8], at: usize) -> [u8; L] {
    let mut out = [0u8; L];
    out.copy_from_slice(&bytes[at..at + L]);
    out
}

impl NetworkProfile {
    pub const fn reference() -> Self {
        Self {
            config_epoch: 1,
            address_mode: ADDRESS_MODE_STATIC,
            ipv4: [10, 0, 2, 15],
            prefix_len: 24,
            gateway: [10, 0, 2, 2],
            active_limit: REFERENCE_ACTIVE,
            pending_limit: REFERENCE_PENDING,
            source_limit: REFERENCE_SOURCES,
            conn_buffer_bytes: REFERENCE_CONN_BUFFER,
            egress_ip: [10, 0, 2, 2],
            egress_port: 7,
        }
    }

    pub const fn reference_dhcp() -> Self {
        Self {
            address_mode: ADDRESS_MODE_DHCP,
            ipv4: [0; 4],
            prefix_len: 0,
            gateway: [0; 4],
            ..Self::reference()
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != WIRE_LEN
            || &bytes[0..8] != WIRE_MAGIC
            || bytes[21..24] != [0; 3]
            || bytes[34..36] != [0; 2]
            || bytes[47..WIRE_LEN] != [0; 17]
        {
            return Err(Error::Invalid);
        }
        let profile = Self {
            config_epoch: u64::from_le_bytes(array(bytes, 8)),
            ipv4: array(bytes, 16),
            prefix_len: bytes[20],
            gateway: array(bytes, 24),
            active_limit: u16::from_le_bytes(array(bytes, 28)),
            pending_limit: u16::from_le_bytes(array(bytes, 30)),
            source_limit: u16::from_le_bytes(array(bytes, 32)),
            conn_buffer_bytes: u32::from_le_bytes(array(bytes, 36)),
            egress_ip: array(bytes, 40),
            egress_port: u16::from_le_bytes(array(bytes, 44)),
            address_mode: bytes[46],
        };
        profile.validate()?;
        Ok(profile)
    }

    fn validate(&self) -> Result<(), Error> {
        if self.config_epoch == 0 {
            return Err(Error::Invalid);
        }
        match self.address_mode {
            ADDRESS_MODE_STATIC => check_static(self.ipv4, self.prefix_len, self.gateway)?,
            // The server assigns the address; any static field is a contradiction.
            ADDRESS_MODE_DHCP => {
                if self.ipv4 != [0; 4] || self.prefix_len != 0 || self.gateway != [0; 4] {
                    return Err(Error::Invalid);
                }
            }
            _ => return Err(Error::Invalid),
        }
        if !(1..=REFERENCE_ACTIVE).contains(&self.active_limit)
            || self.pending_limit > REFERENCE_PENDING
            || !(1..=REFERENCE_SOURCES).contains(&self.source_limit)
            || !(1..=REFERENCE_CONN_BUFFER).contains(&self.conn_buffer_bytes)
        {
            return Err(Error::Capacity);
        }
        let deny_all = self.egress_ip == [0; 4] && self.egress_port == 0;
        if !deny_all && (!unicast(self.egress_ip) || self.egress_port == 0) {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    pub fn to_wire(&self) -> [u8; WIRE_LEN] {
        let mut out = [0u8; WIRE_LEN];
        out[0..8].copy_from_slice(WIRE_MAGIC);
        out[8..16].copy_from_slice(&self.config_epoch.to_le_bytes());
        out[16..20].copy_from_slice(&self.ipv4);
        out[20] = self.prefix_len;
        out[24..28].copy_from_slice(&self.gateway);
        out[28..30].copy_from_slice(&self.active_limit.to_le_bytes());
        out[30..32].copy_from_slice(&self.pending_limit.to_le_bytes());
        out[32..34].copy_from_slice(&self.source_limit.to_le_bytes());
        out[36..40].copy_from_slice(&self.conn_buffer_bytes.to_le_bytes());
        out[40..44].copy_from_slice(&self.egress_ip);
        out[44..46].copy_from_slice(&self.egress_port.to_le_bytes());
        out[46] = self.address_mode;
        out
    }

    /// Exact-match active-open authorization (§10.2.1); deny-all when zero.
    pub fn egress_allows(&self, remote: [u8; 4], port: u16) -> bool {
        self.egress_port != 0 && remote == self.egress_ip && port == self.egress_port
    }
}

#[cfg(test)]
mod tests;
