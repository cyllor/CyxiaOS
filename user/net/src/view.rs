//! Fixed-length views carried through the broker page and the show format.

pub const ADDRESS_MODE_STATIC: u8 = 0;
pub const ADDRESS_MODE_DHCP: u8 = 1;
pub const DHCP_NOT_APPLICABLE: u8 = 0;
pub const DHCP_PENDING: u8 = 1;
pub const DHCP_ASSIGNED: u8 = 2;
pub const DHCP_FAILED: u8 = 3;

pub const CONFIG_VIEW_LEN: usize = 16;
pub const COMMAND_LEN: usize = 16;

/// Commands the kernel stages for one guest run.
pub const CMD_SHOW: u8 = 1;
pub const CMD_SET: u8 = 2;
pub const CMD_ECHO: u8 = 3;
pub const CMD_PROBE_DOMAIN: u8 = 4;
pub const CMD_PROBE_EGRESS: u8 = 5;
pub const CMD_PROBE_QUOTA: u8 = 6;
pub const CMD_PROBE_UNAUTHORIZED: u8 = 7;
pub const CMD_PROBE_PASSIVE: u8 = 8;
const CMD_LAST: u8 = CMD_PROBE_PASSIVE;

pub const SET_REFUSAL: &[u8] = b"netconfig: set refused: guest configuration is read-only; \
update the host profile (tools/net_profile.py) and rebuild the image\n";

/// GETCONFIG answer: address mode, DHCP state and the effective address
/// (all zero while no address is assigned).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetConfigView {
    pub address_mode: u8,
    pub dhcp_state: u8,
    pub ipv4: [u8; 4],
    pub prefix_len: u8,
    pub gateway: [u8; 4],
    pub active_limit: u16,
}

impl NetConfigView {
    pub fn to_bytes(&self) -> [u8; CONFIG_VIEW_LEN] {
        let mut b = [0u8; CONFIG_VIEW_LEN];
        b[0] = self.address_mode;
        b[1] = self.dhcp_state;
        b[2] = self.prefix_len;
        b[4..8].copy_from_slice(&self.ipv4);
        b[8..12].copy_from_slice(&self.gateway);
        b[12..14].copy_from_slice(&self.active_limit.to_le_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let b: &[u8; CONFIG_VIEW_LEN] = b.try_into().ok()?;
        if b[0] > ADDRESS_MODE_DHCP || b[1] > DHCP_FAILED || b[2] > 32 {
            return None;
        }
        Some(Self {
            address_mode: b[0],
            dhcp_state: b[1],
            prefix_len: b[2],
            ipv4: [b[4], b[5], b[6], b[7]],
            gateway: [b[8], b[9], b[10], b[11]],
            active_limit: u16::from_le_bytes([b[12], b[13]]),
        })
    }
}

/// One kernel-staged guest command. `count` is the number of fixture connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Command {
    pub kind: u8,
    pub ip: [u8; 4],
    pub port: u16,
    pub count: u16,
}

impl Command {
    pub fn to_bytes(&self) -> [u8; COMMAND_LEN] {
        let mut b = [0u8; COMMAND_LEN];
        b[0] = self.kind;
        b[2..4].copy_from_slice(&self.port.to_le_bytes());
        b[4..8].copy_from_slice(&self.ip);
        b[8..10].copy_from_slice(&self.count.to_le_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let b: &[u8; COMMAND_LEN] = b.try_into().ok()?;
        if !(CMD_SHOW..=CMD_LAST).contains(&b[0]) {
            return None;
        }
        Some(Self {
            kind: b[0],
            port: u16::from_le_bytes([b[2], b[3]]),
            ip: [b[4], b[5], b[6], b[7]],
            count: u16::from_le_bytes([b[8], b[9]]),
        })
    }
}

/// Bounded line builder: output past the buffer is dropped, never overflows.
pub struct Line<'b> {
    out: &'b mut [u8],
    len: usize,
}

impl<'b> Line<'b> {
    pub fn new(out: &'b mut [u8]) -> Self {
        Self { out, len: 0 }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn text(&mut self, bytes: &[u8]) -> &mut Self {
        for &byte in bytes {
            if self.len < self.out.len() {
                self.out[self.len] = byte;
                self.len += 1;
            }
        }
        self
    }
    pub fn num(&mut self, value: u64) -> &mut Self {
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        let mut v = value;
        loop {
            at -= 1;
            digits[at] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.text(&digits[at..])
    }
    pub fn signed(&mut self, value: i64) -> &mut Self {
        if value < 0 {
            self.text(b"-").num(value.unsigned_abs())
        } else {
            self.num(value as u64)
        }
    }
    pub fn ipv4(&mut self, ip: [u8; 4]) -> &mut Self {
        for (i, octet) in ip.iter().enumerate() {
            if i > 0 {
                self.text(b".");
            }
            self.num(u64::from(*octet));
        }
        self
    }
}

fn dhcp_name(state: u8) -> &'static [u8] {
    match state {
        DHCP_PENDING => b"pending",
        DHCP_ASSIGNED => b"assigned",
        DHCP_FAILED => b"failed",
        _ => b"n/a",
    }
}

/// `netconfig show` output; returns the bytes written into `out`.
pub fn format_show(view: &NetConfigView, out: &mut [u8]) -> usize {
    let mut line = Line::new(out);
    line.text(b"netconfig: mode=");
    if view.address_mode == ADDRESS_MODE_DHCP {
        line.text(b"dhcp dhcp=").text(dhcp_name(view.dhcp_state));
    } else {
        line.text(b"static");
    }
    line.text(b" ipv4=")
        .ipv4(view.ipv4)
        .text(b"/")
        .num(u64::from(view.prefix_len))
        .text(b" gateway=")
        .ipv4(view.gateway)
        .text(b"\n");
    line.len()
}
