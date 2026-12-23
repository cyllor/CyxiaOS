//! Bounded DNS stub wire support for one IN-class question (A or AAAA).
//!
//! Scope, deliberately narrow:
//! - one standard query (`QDCOUNT=1`, `RD=1`), `QTYPE=A` (1) or `AAAA` (28);
//! - queries are encoded without any compression. Reply names at all standard
//!   name positions (question, owner, CNAME rdata, authority/additional) may
//!   use RFC 1035 `0xC0` pointers: a pointer must target an earlier offset
//!   outside the header, chains are depth-limited, loops and out-of-range or
//!   forward/self pointers are rejected as [`DnsError::Compression`], and the
//!   fully decompressed name is still limited to 255 bytes;
//! - a reply must carry our ID and exactly our question (ASCII case-insensitive
//!   names), so stray/spoofed datagrams do not satisfy a lookup;
//! - the answer section is bounded in record count, CNAME chain length and
//!   address count; consecutive CNAMEs are followed (loop/repeat checked);
//! - authority/additional records are parsed for structure but not interpreted,
//!   and trailing bytes after the declared sections are rejected;
//! - `TC=1` is reported as [`DnsError::Truncated`]; there is no TCP fallback;
//! - any non-zero RCODE is [`DnsError::Rcode`] (NXDOMAIN is `Rcode(3)`).
//!
//! No cache, no EDNS(0), no search list/ndots, no DNSSEC. This module does not
//! open sockets: the caller implements [`DatagramTransport`] (an existing or
//! future UDP socket) and passes send/recv through it. A future DNS transport
//! implementation must send to `server:53` and return only datagrams received
//! for that query socket; the IPv4 source is still checked here.
//!
//! A transport over the lane-3 `udp` feature's poll-driven `TcpSet::udp_*`
//! methods still needs a caller-owned deadline clock and event loop; this
//! module writes no socket and grants no network authority by itself.
//!
//! A query ID is supplied by `next_id`, one per attempt. Production callers
//! must draw it from the platform CSPRNG (for example the kernel entropy
//! source); host tests can use a small deterministic closure. Retries use a
//! fresh ID and resend the identical question.
#![forbid(unsafe_code)]

/// Standard DNS port for stub queries over UDP.
pub const DNS_PORT: u16 = 53;
/// Maximum length of one wire-encoded domain name, including the final zero.
pub const MAX_NAME_BYTES: usize = 255;
/// Maximum length of one label, not counting its length octet.
pub const MAX_LABEL_BYTES: usize = 63;
/// Maximum DNS message size we parse or build (classic UDP, no EDNS).
pub const MAX_MESSAGE_BYTES: usize = 512;
/// Header + longest name + QTYPE + QCLASS.
pub const MAX_QUERY_BYTES: usize = 12 + MAX_NAME_BYTES + 4;
/// Answer records accepted in one reply.
pub const MAX_ANSWER_RECORDS: usize = 16;
/// Authority records we accept in the header count (not interpreted).
pub const MAX_AUTHORITY_RECORDS: usize = 32;
/// Additional records we accept in the header count (not interpreted).
pub const MAX_ADDITIONAL_RECORDS: usize = 32;
/// Returned A/AAAA addresses are capped at this many (fail closed beyond).
pub const MAX_ADDRESSES: usize = 8;
/// Maximum number of consecutive CNAME links we follow.
pub const MAX_CNAME_CHAIN: usize = 8;
/// Invalid candidate datagrams ignored before a lookup gives up.
pub const MAX_CANDIDATES: usize = 16;
/// Largest accepted [`RetryPolicy::attempts`] (bounded sends per lookup).
pub const MAX_ATTEMPTS: u8 = 4;
/// Maximum number of `0xC0` compression pointers followed for one name.
pub const MAX_POINTER_HOPS: usize = 8;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_AAAA: u16 = 28;
pub const CLASS_IN: u16 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum QueryType {
    A = TYPE_A,
    Aaaa = TYPE_AAAA,
}

impl QueryType {
    pub const fn code(self) -> u16 {
        self as u16
    }

    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            TYPE_A => Some(Self::A),
            TYPE_AAAA => Some(Self::Aaaa),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsError {
    /// The caller's output buffer is too small for the encoded message.
    Buffer,
    /// The datagram is structurally invalid (short, bad offsets or lengths).
    Wire,
    /// The name text has an empty label (or is otherwise not a name).
    Name,
    /// A label exceeds 63 bytes.
    LabelTooLong,
    /// An encoded name exceeds 255 bytes.
    NameTooLong,
    /// A compression pointer was invalid: present in a query, pointing into
    /// the header, forward, to itself, into a loop/visited target, beyond the
    /// hop limit, or a reserved (0x40/0x80) label type was encountered.
    Compression,
    /// The header is not a standard query (`QR=1` or a non-zero opcode).
    NotQuery,
    /// `QDCOUNT` is not exactly one in a query or reply.
    QuestionCount,
    /// The header's question count is not acceptable for a stub reply.
    QuestionFormat,
    /// `QR=0` in what was expected to be a response.
    NotResponse,
    /// A non-zero opcode (only a standard query is implemented).
    Opcode,
    /// The reply ID differs from the request ID.
    IdMismatch,
    /// The reply question (name, type or class) differs from the request.
    QuestionMismatch,
    /// The reply question type is not A/AAAA.
    UnsupportedType,
    /// The TC (truncated) bit is set; there is no TCP retry here.
    Truncated,
    /// A non-zero response code (NXDOMAIN=3, SERVFAIL=2, ...).
    Rcode(u8),
    /// An answer/authority/additional record count exceeded a fixed limit.
    RecordCount,
    /// The answer carried more A/AAAA addresses than the fixed list holds.
    AddressCount,
    /// More than `MAX_CNAME_CHAIN` CNAME links would be followed.
    CnameChain,
    /// A CNAME chain revisited a name it had already seen.
    CnameLoop,
    /// A datagram was from an address other than the configured server.
    SourceMismatch,
    /// `RetryPolicy::attempts` was zero or above `MAX_ATTEMPTS`.
    Policy,
    /// All attempts timed out without one valid, matching response.
    Timeout,
    /// DHCP supplied no DNS server (or the server list was empty).
    NoResolver,
    /// The platform entropy source failed while generating a query ID.
    Entropy,
    /// A transport callback failed (the implementation chooses this mapping).
    Transport,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Address {
    V4([u8; 4]),
    V6([u8; 16]),
}

/// A successfully validated reply. Addresses are in wire order and only the
/// requested QTYPE is present; `count` indexes `addresses[..count]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub qtype: QueryType,
    /// Number of CNAME links followed from the question name to the owner of
    /// the returned addresses (0 for a direct answer).
    pub cname_hops: u8,
    pub count: u8,
    pub addresses: [Address; MAX_ADDRESSES],
}

impl Answer {
    pub fn addresses(&self) -> &[Address] {
        &self.addresses[..usize::from(self.count)]
    }
}

/// Result of one `recv_from` callback: source IPv4 address and bytes copied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    pub source: [u8; 4],
    pub len: usize,
}

/// The only transport interface this module needs. Implementors own the
/// socket and clock. `recv_from(timeout_ms, ...)` must return `Ok(None)` when
/// the wait expires; a returned datagram must be copied up to `out.len()`.
pub trait DatagramTransport {
    /// Send one UDP datagram to the configured server (normally port 53).
    fn send_to(&mut self, server: [u8; 4], datagram: &[u8]) -> Result<(), DnsError>;
    /// Receive one datagram from any source (the resolver checks the source).
    fn recv_from(&mut self, timeout_ms: u32, out: &mut [u8]) -> Result<Option<Received>, DnsError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Number of send attempts (1..=MAX_ATTEMPTS).
    pub attempts: u8,
    /// Per-receive timeout handed to the transport.
    pub timeout_ms: u32,
}

impl RetryPolicy {
    pub const DEFAULT: Self = Self {
        attempts: 2,
        timeout_ms: 1000,
    };
}

fn be16(data: &[u8], offset: usize) -> Result<u16, DnsError> {
    let end = offset.checked_add(2).ok_or(DnsError::Wire)?;
    let bytes = data.get(offset..end).ok_or(DnsError::Wire)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn be32(data: &[u8], offset: usize) -> Result<u32, DnsError> {
    let end = offset.checked_add(4).ok_or(DnsError::Wire)?;
    let bytes = data.get(offset..end).ok_or(DnsError::Wire)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Encode a dotted name without compression into `out`; returns the byte
/// count including the terminating zero. A final `.` (or just `.` for the
/// root) is accepted; any other empty label is rejected.
pub fn encode_name(name: &str, out: &mut [u8]) -> Result<usize, DnsError> {
    if name.is_empty() {
        return Err(DnsError::Name);
    }
    let body = if name == "." {
        ""
    } else {
        name.strip_suffix('.').unwrap_or(name)
    };
    if body.is_empty() && name != "." {
        return Err(DnsError::Name);
    }
    let mut total = 1usize;
    if !body.is_empty() {
        for label in body.split('.') {
            if label.is_empty() {
                return Err(DnsError::Name);
            }
            if label.len() > MAX_LABEL_BYTES {
                return Err(DnsError::LabelTooLong);
            }
            total = total
                .checked_add(1 + label.len())
                .ok_or(DnsError::NameTooLong)?;
        }
    }
    if total > MAX_NAME_BYTES {
        return Err(DnsError::NameTooLong);
    }
    if out.len() < total {
        return Err(DnsError::Buffer);
    }
    let mut at = 0usize;
    if !body.is_empty() {
        for label in body.split('.') {
            out[at] = label.len() as u8;
            at += 1;
            out[at..at + label.len()].copy_from_slice(label.as_bytes());
            at += label.len();
        }
    }
    out[at] = 0;
    Ok(total)
}

/// Encode one standard recursive-desired query. `out` must hold
/// [`MAX_QUERY_BYTES`] bytes at most; no compression pointer is ever emitted.
pub fn encode_query(
    id: u16,
    name: &str,
    qtype: QueryType,
    out: &mut [u8],
) -> Result<usize, DnsError> {
    let mut name_wire = [0u8; MAX_NAME_BYTES];
    let name_len = encode_name(name, &mut name_wire)?;
    let total = 12 + name_len + 4;
    if out.len() < total {
        return Err(DnsError::Buffer);
    }
    out[..12].fill(0);
    out[..2].copy_from_slice(&id.to_be_bytes());
    out[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // RD, standard query
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out[12..12 + name_len].copy_from_slice(&name_wire[..name_len]);
    out[12 + name_len..14 + name_len].copy_from_slice(&qtype.code().to_be_bytes());
    out[14 + name_len..16 + name_len].copy_from_slice(&CLASS_IN.to_be_bytes());
    Ok(total)
}

/// One decompressed wire name (length-prefixed labels plus the final zero).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NameBuf {
    bytes: [u8; MAX_NAME_BYTES],
    len: usize,
}

impl NameBuf {
    const EMPTY: Self = Self {
        bytes: [0; MAX_NAME_BYTES],
        len: 0,
    };

    fn wire(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Decode one wire name at `offset`.
///
/// A query is decoded with `allow_compression = false` (the encoder never
/// emits a pointer, so a pointer in a query is rejected). A reply is decoded
/// with `allow_compression = true`: an RFC 1035 `0xC0` pointer may only point
/// *strictly backwards* (before the pointer itself), outside the 12-byte
/// header, must not repeat an already-visited target, and a name may follow
/// at most [`MAX_POINTER_HOPS`] pointers. The decompressed wire name is
/// copied into a fixed `NameBuf`; it may not exceed 255 bytes in total.
///
/// Returns the decompressed name and the offset immediately after the name
/// occurrence that began at `offset` (i.e. after a pointer's two bytes, not
/// after the pointed-to name).
fn decode_name(
    data: &[u8],
    offset: usize,
    allow_compression: bool,
) -> Result<(NameBuf, usize), DnsError> {
    let mut name = NameBuf::EMPTY;
    let mut at = offset;
    let mut name_end: Option<usize> = None;
    let mut hops = 0usize;
    let mut visited = [0usize; MAX_POINTER_HOPS];
    loop {
        let length = *data.get(at).ok_or(DnsError::Wire)?;
        if length & 0xC0 == 0xC0 {
            if !allow_compression {
                return Err(DnsError::Compression);
            }
            let second = *data
                .get(at.checked_add(1).ok_or(DnsError::Wire)?)
                .ok_or(DnsError::Wire)?;
            let pointer = (usize::from(length & 0x3f) << 8) | usize::from(second);
            // Strictly backwards, never into the fixed header. This rejects
            // a pointer to itself as well as any forward/two-way cycle; the
            // visited list is an independent belt-and-braces loop check.
            if pointer < 12 || pointer >= at {
                return Err(DnsError::Compression);
            }
            if visited[..hops].contains(&pointer) {
                return Err(DnsError::Compression);
            }
            if hops == MAX_POINTER_HOPS {
                return Err(DnsError::Compression);
            }
            visited[hops] = pointer;
            hops += 1;
            if name_end.is_none() {
                name_end = Some(at.checked_add(2).ok_or(DnsError::Wire)?);
            }
            at = pointer;
            continue;
        }
        if length & 0xC0 != 0 {
            return Err(DnsError::Wire);
        }
        at = at.checked_add(1).ok_or(DnsError::Wire)?;
        if name.len >= MAX_NAME_BYTES {
            return Err(DnsError::NameTooLong);
        }
        name.bytes[name.len] = length;
        name.len += 1;
        if length == 0 {
            return Ok((name, name_end.unwrap_or(at)));
        }
        let end = at.checked_add(usize::from(length)).ok_or(DnsError::Wire)?;
        if end > data.len() {
            return Err(DnsError::Wire);
        }
        if name.len + usize::from(length) > MAX_NAME_BYTES {
            return Err(DnsError::NameTooLong);
        }
        name.bytes[name.len..name.len + usize::from(length)].copy_from_slice(&data[at..end]);
        name.len += usize::from(length);
        at = end;
    }
}

/// Compare two decompressed wire names ASCII case-insensitively.
fn names_eq(a: &[u8], b: &[u8]) -> bool {
    let (mut i, mut j) = (0usize, 0usize);
    loop {
        let (Some(&la), Some(&lb)) = (a.get(i), b.get(j)) else {
            return false;
        };
        if la != lb {
            return false;
        }
        i += 1;
        j += 1;
        if la == 0 {
            return i == a.len() && j == b.len();
        }
        let length = usize::from(la);
        if length > MAX_LABEL_BYTES {
            return false;
        }
        if i + length > a.len() || j + length > b.len() {
            return false;
        }
        if !a[i..i + length].eq_ignore_ascii_case(&b[j..j + length]) {
            return false;
        }
        i += length;
        j += length;
    }
}

#[derive(Clone, Copy)]
struct Question {
    name: NameBuf,
    qtype: u16,
    qclass: u16,
}

fn parse_question(
    data: &[u8],
    offset: usize,
    allow_compression: bool,
) -> Result<(Question, usize), DnsError> {
    let (name, after_name) = decode_name(data, offset, allow_compression)?;
    let qtype = be16(data, after_name)?;
    let qclass_offset = after_name.checked_add(2).ok_or(DnsError::Wire)?;
    let qclass = be16(data, qclass_offset)?;
    let end = qclass_offset.checked_add(2).ok_or(DnsError::Wire)?;
    Ok((
        Question {
            name,
            qtype,
            qclass,
        },
        end,
    ))
}

/// One parsed resource record. The owner name stays as an offset into the
/// response so its (possibly compressed) name can be decompressed again when
/// it is compared; only the record's uncompressed occurrence is remembered.
#[derive(Clone, Copy)]
struct Record {
    name_offset: usize,
    rtype: u16,
    class: u16,
    rdata_start: usize,
    rdata_end: usize,
}

fn parse_record(data: &[u8], offset: usize) -> Result<(Record, usize), DnsError> {
    let (_, after_name) = decode_name(data, offset, true)?;
    let rtype = be16(data, after_name)?;
    let class = be16(data, after_name.checked_add(2).ok_or(DnsError::Wire)?)?;
    // TTL is read only to validate that the fixed header fields are present.
    let _ttl = be32(data, after_name.checked_add(4).ok_or(DnsError::Wire)?)?;
    let rdlength = be16(data, after_name.checked_add(8).ok_or(DnsError::Wire)?)?;
    let rdata_start = after_name.checked_add(10).ok_or(DnsError::Wire)?;
    let rdata_end = rdata_start
        .checked_add(usize::from(rdlength))
        .ok_or(DnsError::Wire)?;
    let rdata = data.get(rdata_start..rdata_end).ok_or(DnsError::Wire)?;
    match rtype {
        TYPE_CNAME => {
            let (_, end) = decode_name(data, rdata_start, true)?;
            if end != rdata_end {
                return Err(DnsError::Wire);
            }
        }
        TYPE_A if rdata.len() != 4 => return Err(DnsError::Wire),
        TYPE_AAAA if rdata.len() != 16 => return Err(DnsError::Wire),
        _ => {}
    }
    Ok((
        Record {
            name_offset: offset,
            rtype,
            class,
            rdata_start,
            rdata_end,
        },
        rdata_end,
    ))
}

#[derive(Clone, Copy)]
struct Header {
    id: u16,
    flags: u16,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
}

fn parse_header(data: &[u8]) -> Result<Header, DnsError> {
    if data.len() < 12 {
        return Err(DnsError::Wire);
    }
    Ok(Header {
        id: be16(data, 0)?,
        flags: be16(data, 2)?,
        qdcount: be16(data, 4)?,
        ancount: be16(data, 6)?,
        nscount: be16(data, 8)?,
        arcount: be16(data, 10)?,
    })
}

/// Validate `response` against the exact `request` we sent and extract the
/// address answers for the question name, following a bounded CNAME chain.
/// Source-address checking is the transport driver's job (it has the source);
/// ID and question matching happen here.
pub fn parse_response(request: &[u8], response: &[u8]) -> Result<Answer, DnsError> {
    if request.len() < 12 {
        return Err(DnsError::Wire);
    }
    let req = parse_header(request)?;
    if req.flags & 0x8000 != 0 {
        return Err(DnsError::NotQuery);
    }
    if (req.flags >> 11) & 0xf != 0 {
        return Err(DnsError::Opcode);
    }
    if req.qdcount != 1 {
        return Err(DnsError::QuestionCount);
    }
    let (req_question, _) = parse_question(request, 12, false)?;
    if req_question.qclass != CLASS_IN {
        return Err(DnsError::QuestionFormat);
    }
    let qtype = QueryType::from_code(req_question.qtype).ok_or(DnsError::UnsupportedType)?;

    if response.len() < 12 || response.len() > MAX_MESSAGE_BYTES {
        return Err(DnsError::Wire);
    }
    let reply = parse_header(response)?;
    if reply.id != req.id {
        return Err(DnsError::IdMismatch);
    }
    if reply.flags & 0x8000 == 0 {
        return Err(DnsError::NotResponse);
    }
    if (reply.flags >> 11) & 0xf != 0 {
        return Err(DnsError::Opcode);
    }
    if reply.flags & 0x0200 != 0 {
        return Err(DnsError::Truncated);
    }
    let rcode = (reply.flags & 0x000f) as u8;
    if rcode != 0 {
        return Err(DnsError::Rcode(rcode));
    }
    if reply.qdcount != 1 {
        return Err(DnsError::QuestionCount);
    }
    if usize::from(reply.ancount) > MAX_ANSWER_RECORDS
        || usize::from(reply.nscount) > MAX_AUTHORITY_RECORDS
        || usize::from(reply.arcount) > MAX_ADDITIONAL_RECORDS
    {
        return Err(DnsError::RecordCount);
    }
    let (reply_question, after_question) = parse_question(response, 12, true)?;
    if reply_question.qtype != req_question.qtype
        || reply_question.qclass != req_question.qclass
        || !names_eq(reply_question.name.wire(), req_question.name.wire())
    {
        return Err(DnsError::QuestionMismatch);
    }

    let mut records = [Record {
        name_offset: 0,
        rtype: 0,
        class: 0,
        rdata_start: 0,
        rdata_end: 0,
    }; MAX_ANSWER_RECORDS];
    let answer_count = usize::from(reply.ancount);
    let mut at = after_question;
    for slot in records.iter_mut().take(answer_count) {
        let (record, next) = parse_record(response, at)?;
        *slot = record;
        at = next;
    }
    // The authority and additional sections are not interpreted, but their
    // records must still be structurally valid and the message must end
    // exactly after the declared sections (no trailing bytes).
    for _ in 0..usize::from(reply.nscount) + usize::from(reply.arcount) {
        let (_, next) = parse_record(response, at)?;
        at = next;
    }
    if at != response.len() {
        return Err(DnsError::Wire);
    }

    let mut seen: [NameBuf; MAX_CNAME_CHAIN + 1] = [NameBuf::EMPTY; MAX_CNAME_CHAIN + 1];
    seen[0] = reply_question.name;
    let mut seen_len = 1usize;
    let mut current = reply_question.name;
    let mut hops = 0u8;
    loop {
        let mut next_target = None;
        for record in &records[..answer_count] {
            if record.rtype != TYPE_CNAME || record.class != CLASS_IN {
                continue;
            }
            let (owner, _) = decode_name(response, record.name_offset, true)?;
            if names_eq(owner.wire(), current.wire()) {
                let (target, _) = decode_name(response, record.rdata_start, true)?;
                next_target = Some(target);
                break;
            }
        }
        let Some(target) = next_target else {
            break;
        };
        if usize::from(hops) == MAX_CNAME_CHAIN {
            return Err(DnsError::CnameChain);
        }
        if seen[..seen_len]
            .iter()
            .any(|name| names_eq(name.wire(), target.wire()))
        {
            return Err(DnsError::CnameLoop);
        }
        hops += 1;
        seen[seen_len] = target;
        seen_len += 1;
        current = target;
    }

    let mut addresses = [Address::V4([0; 4]); MAX_ADDRESSES];
    let mut count = 0usize;
    for record in &records[..answer_count] {
        if record.class != CLASS_IN || record.rtype != qtype.code() {
            continue;
        }
        let (owner, _) = decode_name(response, record.name_offset, true)?;
        if !names_eq(owner.wire(), current.wire()) {
            continue;
        }
        if count == MAX_ADDRESSES {
            return Err(DnsError::AddressCount);
        }
        let rdata = &response[record.rdata_start..record.rdata_end];
        addresses[count] = match qtype {
            QueryType::A => Address::V4(rdata.try_into().map_err(|_| DnsError::Wire)?),
            QueryType::Aaaa => Address::V6(rdata.try_into().map_err(|_| DnsError::Wire)?),
        };
        count += 1;
    }

    Ok(Answer {
        qtype,
        cname_hops: hops,
        count: count as u8,
        addresses,
    })
}

/// Datagrams that are not a reply to this ID/question at all. They are
/// ignored while waiting (a stray/spoofed packet must not cancel a lookup).
fn unrelated_response(error: DnsError) -> bool {
    matches!(
        error,
        DnsError::IdMismatch
            | DnsError::QuestionMismatch
            | DnsError::NotResponse
            | DnsError::Opcode
            | DnsError::QuestionCount
    )
}

/// Build, send and validate one stub-query exchange.
///
/// Each attempt takes a fresh ID from `next_id`, sends one query and waits in
/// `DatagramTransport::recv_from` for `timeout_ms`. Datagrams from another
/// source or replies whose ID/question does not match are ignored (bounded by
/// [`MAX_CANDIDATES`]) and the wait continues, so a stray packet cannot
/// satisfy or immediately cancel a lookup. After `attempts` timeouts the
/// result is [`DnsError::Timeout`].
pub fn resolve<T: DatagramTransport>(
    transport: &mut T,
    server: [u8; 4],
    name: &str,
    qtype: QueryType,
    next_id: &mut dyn FnMut() -> u16,
    policy: RetryPolicy,
) -> Result<Answer, DnsError> {
    if policy.attempts == 0 || policy.attempts > MAX_ATTEMPTS {
        return Err(DnsError::Policy);
    }
    let mut query = [0u8; MAX_QUERY_BYTES];
    let mut reply = [0u8; MAX_MESSAGE_BYTES];
    let mut candidates = 0usize;
    for _ in 0..policy.attempts {
        let id = next_id();
        let query_len = encode_query(id, name, qtype, &mut query)?;
        transport.send_to(server, &query[..query_len])?;
        loop {
            match transport.recv_from(policy.timeout_ms, &mut reply)? {
                None => break,
                Some(received) => {
                    if received.len > reply.len() {
                        return Err(DnsError::Wire);
                    }
                    if received.source != server {
                        candidates += 1;
                        if candidates >= MAX_CANDIDATES {
                            return Err(DnsError::SourceMismatch);
                        }
                        continue;
                    }
                    match parse_response(&query[..query_len], &reply[..received.len]) {
                        Ok(answer) => return Ok(answer),
                        Err(error) if unrelated_response(error) => {
                            candidates += 1;
                            if candidates >= MAX_CANDIDATES {
                                return Err(error);
                            }
                        }
                        // A reply that matches our ID/question but reports an
                        // RCODE, TC, a malformed answer or an unusable CNAME
                        // chain is the real outcome for this attempt: return
                        // it instead of burning the remaining attempts.
                        Err(error) => return Err(error),
                    }
                }
            }
        }
    }
    Err(DnsError::Timeout)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::format;
    use std::vec;
    use std::vec::Vec;

    const SERVER: [u8; 4] = [10, 0, 2, 3];
    const OTHER: [u8; 4] = [10, 0, 2, 4];

    fn wire_name(name: &str) -> Vec<u8> {
        let mut out = vec![0u8; MAX_NAME_BYTES];
        let n = encode_name(name, &mut out).unwrap();
        out.truncate(n);
        out
    }

    fn header(id: u16, flags: u16, qd: u16, an: u16, ns: u16, ar: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&qd.to_be_bytes());
        out.extend_from_slice(&an.to_be_bytes());
        out.extend_from_slice(&ns.to_be_bytes());
        out.extend_from_slice(&ar.to_be_bytes());
        out
    }

    fn question(name: &str, qtype: QueryType) -> Vec<u8> {
        let mut out = wire_name(name);
        out.extend_from_slice(&qtype.code().to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out
    }

    fn rr_wire(owner_wire: &[u8], rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut out = owner_wire.to_vec();
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    fn rr(owner: &str, rtype: u16, rdata: &[u8]) -> Vec<u8> {
        rr_wire(&wire_name(owner), rtype, rdata)
    }

    fn pointer(offset: usize) -> Vec<u8> {
        assert!(offset < 0x4000);
        vec![0xc0 | (offset >> 8) as u8, offset as u8]
    }

    fn response(id: u16, qname: &str, qtype: QueryType, answers: &[Vec<u8>]) -> Vec<u8> {
        let mut out = header(id, 0x8180, 1, answers.len() as u16, 0, 0);
        out.extend(question(qname, qtype));
        for answer in answers {
            out.extend_from_slice(answer);
        }
        out
    }

    fn encode(id: u16, name: &str, qtype: QueryType) -> Vec<u8> {
        let mut out = [0u8; MAX_QUERY_BYTES];
        let n = encode_query(id, name, qtype, &mut out).unwrap();
        out[..n].to_vec()
    }

    fn answer_for(id: u16, name: &str, qtype: QueryType, data: &[u8]) -> Vec<u8> {
        let record = rr(name, qtype.code(), data);
        response(id, name, qtype, &[record])
    }

    fn v4(octets: [u8; 4]) -> Address {
        Address::V4(octets)
    }

    #[test]
    fn query_is_one_uncompressed_question_and_trailing_dot_is_equivalent() {
        let mut out = [0u8; MAX_QUERY_BYTES];
        let n = encode_query(0xbeef, "example.com", QueryType::A, &mut out).unwrap();
        assert_eq!(n, 29);
        assert_eq!(&out[..2], &[0xbe, 0xef], "ID is big-endian");
        assert_eq!(&out[2..4], &[0x01, 0x00], "RD=1 standard query");
        assert_eq!(&out[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&out[12..25], b"\x07example\x03com\x00");
        assert_eq!(&out[25..n], &[0, 1, 0, 1]);
        let dotted = encode(0xbeef, "example.com.", QueryType::A);
        assert_eq!(&out[..n], &dotted[..]);
        let aaaa = encode(0xbeef, "example.com", QueryType::Aaaa);
        assert_eq!(&aaaa[25..], &[0, 28, 0, 1]);
    }

    #[test]
    fn query_encoder_rejects_bad_names_and_small_outputs() {
        let mut out = [0u8; MAX_QUERY_BYTES];
        assert_eq!(encode_name("", &mut out), Err(DnsError::Name));
        assert_eq!(encode_name("a..b", &mut out), Err(DnsError::Name));
        assert_eq!(encode_name(".a", &mut out), Err(DnsError::Name));
        assert_eq!(encode_name("a.", &mut out), Ok(3));
        assert_eq!(encode_name(".", &mut out), Ok(1));
        assert_eq!(out[0], 0);
        let long = "a".repeat(MAX_LABEL_BYTES + 1);
        assert_eq!(encode_name(&long, &mut out), Err(DnsError::LabelTooLong));
        let max = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert_eq!(encode_name(&max, &mut out), Ok(MAX_NAME_BYTES));
        let too_long = format!("{max}e");
        assert_eq!(encode_name(&too_long, &mut out), Err(DnsError::NameTooLong));
        let mut tiny = [0u8; 3];
        assert_eq!(encode_name("a.b", &mut tiny), Err(DnsError::Buffer));
        assert_eq!(
            encode_query(1, "example.com", QueryType::A, &mut out[..20]),
            Err(DnsError::Buffer)
        );
    }

    #[test]
    fn direct_a_answer_is_validated_and_extracted() {
        let request = encode(0x1234, "example.com", QueryType::A);
        let reply = answer_for(0x1234, "example.com", QueryType::A, &[93, 184, 216, 34]);
        let answer = parse_response(&request, &reply).unwrap();
        assert_eq!(answer.qtype, QueryType::A);
        assert_eq!(answer.cname_hops, 0);
        assert_eq!(answer.count, 1);
        assert_eq!(answer.addresses(), &[v4([93, 184, 216, 34])]);
    }

    #[test]
    fn question_and_owner_names_match_ascii_case_insensitively() {
        let request = encode(0x1234, "example.com", QueryType::A);
        let reply = answer_for(0x1234, "ExAmPlE.CoM", QueryType::A, &[1, 2, 3, 4]);
        let answer = parse_response(&request, &reply).unwrap();
        assert_eq!(answer.addresses(), &[v4([1, 2, 3, 4])]);
    }

    #[test]
    fn aaaa_uses_sixteen_byte_rdata_and_a_uses_four() {
        let request = encode(0x2222, "v6.example", QueryType::Aaaa);
        let data = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let reply = answer_for(0x2222, "v6.example", QueryType::Aaaa, &data);
        let answer = parse_response(&request, &reply).unwrap();
        assert_eq!(answer.qtype, QueryType::Aaaa);
        assert_eq!(answer.addresses(), &[Address::V6(data)]);
        let bad = answer_for(0x2222, "v6.example", QueryType::Aaaa, &[0; 15]);
        assert_eq!(parse_response(&request, &bad), Err(DnsError::Wire));
        let bad_a = answer_for(0x1234, "example.com", QueryType::A, &[1, 2, 3]);
        assert_eq!(
            parse_response(&encode(0x1234, "example.com", QueryType::A), &bad_a),
            Err(DnsError::Wire)
        );
    }

    #[test]
    fn consecutive_cnames_are_followed_and_addresses_collected_in_order() {
        let request = encode(0x3333, "www.example.com", QueryType::A);
        let mut reply = header(0x3333, 0x8180, 1, 4, 0, 0);
        reply.extend(question("www.example.com", QueryType::A));
        reply.extend(rr(
            "www.example.com",
            TYPE_CNAME,
            &wire_name("edge.example.net"),
        ));
        reply.extend(rr(
            "EDGE.example.net",
            TYPE_CNAME,
            &wire_name("final.example.net"),
        ));
        reply.extend(rr("final.example.net", TYPE_A, &[192, 0, 2, 44]));
        reply.extend(rr("final.example.net", TYPE_A, &[192, 0, 2, 45]));
        let answer = parse_response(&request, &reply).unwrap();
        assert_eq!(answer.cname_hops, 2);
        assert_eq!(answer.count, 2);
        assert_eq!(
            answer.addresses(),
            &[v4([192, 0, 2, 44]), v4([192, 0, 2, 45])]
        );
    }

    #[test]
    fn cname_loops_and_chain_limit_are_rejected() {
        let request = encode(1, "a.example", QueryType::A);
        let mut forward = header(1, 0x8180, 1, 2, 0, 0);
        forward.extend(question("a.example", QueryType::A));
        forward.extend(rr("a.example", TYPE_CNAME, &wire_name("b.example")));
        forward.extend(rr("b.example", TYPE_CNAME, &wire_name("a.example")));
        assert_eq!(parse_response(&request, &forward), Err(DnsError::CnameLoop));

        let mut self_loop = header(1, 0x8180, 1, 1, 0, 0);
        self_loop.extend(question("a.example", QueryType::A));
        self_loop.extend(rr("a.example", TYPE_CNAME, &wire_name("a.example")));
        assert_eq!(
            parse_response(&request, &self_loop),
            Err(DnsError::CnameLoop)
        );

        let chain_request = encode(1, "n0.example", QueryType::A);
        let mut exact = header(1, 0x8180, 1, MAX_CNAME_CHAIN as u16 + 1, 0, 0);
        exact.extend(question("n0.example", QueryType::A));
        for i in 0..MAX_CNAME_CHAIN {
            exact.extend(rr(
                &format!("n{i}.example"),
                TYPE_CNAME,
                &wire_name(&format!("n{}.example", i + 1)),
            ));
        }
        exact.extend(rr(
            &format!("n{MAX_CNAME_CHAIN}.example"),
            TYPE_A,
            &[192, 0, 2, 99],
        ));
        let answer = parse_response(&chain_request, &exact).unwrap();
        assert_eq!(answer.cname_hops, MAX_CNAME_CHAIN as u8);
        assert_eq!(answer.addresses(), &[v4([192, 0, 2, 99])]);

        let mut chain = header(1, 0x8180, 1, MAX_CNAME_CHAIN as u16 + 1, 0, 0);
        chain.extend(question("n0.example", QueryType::A));
        for i in 0..MAX_CNAME_CHAIN {
            chain.extend(rr(
                &format!("n{i}.example"),
                TYPE_CNAME,
                &wire_name(&format!("n{}.example", i + 1)),
            ));
        }
        chain.extend(rr(
            &format!("n{MAX_CNAME_CHAIN}.example"),
            TYPE_CNAME,
            &wire_name("past.example"),
        ));
        assert_eq!(
            parse_response(&chain_request, &chain),
            Err(DnsError::CnameChain)
        );
    }

    #[test]
    fn compression_pointers_are_decompressed_in_owner_and_cname_rdata() {
        let request = encode(7, "www.example.com", QueryType::A);
        let mut reply = header(7, 0x8180, 1, 3, 0, 0);
        reply.extend(question("www.example.com", QueryType::A));
        let qname_offset = 12usize;
        let suffix_offset = 16usize; // the "example" label inside the QNAME

        // CNAME owner -> pointer to QNAME; target = "cdn" + pointer to suffix.
        let mut target = b"\x03cdn".to_vec();
        target.extend_from_slice(&pointer(suffix_offset));
        reply.extend(rr_wire(&pointer(qname_offset), TYPE_CNAME, &target));

        // The next owner is the same compressed form, followed by an A record.
        let cdn_owner = {
            let mut owner = b"\x03cdn".to_vec();
            owner.extend_from_slice(&pointer(suffix_offset));
            owner
        };
        let cdn_owner_offset = reply.len();
        reply.extend(rr_wire(&cdn_owner, TYPE_A, &[192, 0, 2, 33]));

        // Another A answer reaches the same compressed owner through a pointer
        // to an occurrence that itself ends in a pointer.
        reply.extend(rr_wire(
            &pointer(cdn_owner_offset),
            TYPE_A,
            &[192, 0, 2, 34],
        ));

        let answer = parse_response(&request, &reply).unwrap();
        assert_eq!(answer.qtype, QueryType::A);
        assert_eq!(answer.cname_hops, 1);
        assert_eq!(answer.count, 2);
        assert_eq!(
            answer.addresses(),
            &[v4([192, 0, 2, 33]), v4([192, 0, 2, 34])]
        );
    }

    #[test]
    fn decoder_supports_pointer_chains_after_a_previous_name() {
        let mut data = header(1, 0, 1, 0, 0, 0);
        data.extend(question("example.com", QueryType::A)); // name at offset 12
        let www_offset = data.len();
        data.extend_from_slice(b"\x03www");
        data.extend_from_slice(&pointer(12));
        let chain_offset = data.len();
        data.extend_from_slice(&pointer(www_offset));
        let (name, end) = decode_name(&data, chain_offset, true).unwrap();
        assert_eq!(name.wire(), wire_name("www.example.com"));
        assert_eq!(end, chain_offset + 2);
        assert_eq!(&data[www_offset..www_offset + 6], b"\x03www\xc0\x0c");
        // The request-side decoder still refuses pointers.
        assert_eq!(
            decode_name(&data, chain_offset, false),
            Err(DnsError::Compression)
        );
    }

    #[test]
    fn invalid_compression_pointers_are_rejected() {
        let request = encode(7, "example.com", QueryType::A);
        let owner_response = |owner: &[u8]| {
            let mut out = header(7, 0x8180, 1, 1, 0, 0);
            out.extend(question("example.com", QueryType::A));
            out.extend(rr_wire(owner, TYPE_A, &[1, 2, 3, 4]));
            out
        };

        // Pointer into the 12-byte header.
        assert_eq!(
            parse_response(&request, &owner_response(&pointer(4))),
            Err(DnsError::Compression)
        );
        // Pointer beyond the message.
        assert_eq!(
            parse_response(&request, &owner_response(&pointer(0x3fff))),
            Err(DnsError::Compression)
        );
        // Forward pointer (points into the bytes after the pointer).
        let mut forward = header(7, 0x8180, 1, 1, 0, 0);
        forward.extend(question("example.com", QueryType::A));
        let owner_at = forward.len();
        forward.extend_from_slice(&pointer(owner_at + 2));
        forward.extend_from_slice(&TYPE_A.to_be_bytes());
        forward.extend_from_slice(&CLASS_IN.to_be_bytes());
        forward.extend_from_slice(&60u32.to_be_bytes());
        forward.extend_from_slice(&4u16.to_be_bytes());
        forward.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            parse_response(&request, &forward),
            Err(DnsError::Compression)
        );

        // Self pointer: the pointer value equals its own offset.
        let mut self_pointer = header(7, 0x8180, 1, 1, 0, 0);
        self_pointer.extend(question("example.com", QueryType::A));
        let self_at = self_pointer.len();
        self_pointer.extend_from_slice(&pointer(self_at));
        self_pointer.extend_from_slice(&TYPE_A.to_be_bytes());
        self_pointer.extend_from_slice(&CLASS_IN.to_be_bytes());
        self_pointer.extend_from_slice(&60u32.to_be_bytes());
        self_pointer.extend_from_slice(&4u16.to_be_bytes());
        self_pointer.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            parse_response(&request, &self_pointer),
            Err(DnsError::Compression)
        );

        // Two-way pointer loop (decoder level; one of the pointers is forward).
        let mut looped = vec![0u8; 12];
        let low = looped.len();
        looped.extend_from_slice(&pointer(low + 2));
        looped.extend_from_slice(&pointer(low));
        // Starting at the second pointer follows back to the first, whose
        // target is forward again: the loop is rejected.
        assert_eq!(
            decode_name(&looped, low + 2, true),
            Err(DnsError::Compression)
        );

        // A reserved label type (0b01) is not a compression pointer.
        let mut reserved = header(7, 0x8180, 1, 0, 0, 0);
        reserved.extend(question("example.com", QueryType::A));
        reserved.push(0x40);
        assert_eq!(parse_response(&request, &reserved), Err(DnsError::Wire));
    }

    #[test]
    fn compression_pointer_depth_and_total_name_length_are_bounded() {
        // A chain of exactly MAX_POINTER_HOPS pointers ending in the root
        // decompresses to the root name; one more pointer is rejected.
        let mut chain = vec![0u8; 12];
        chain.push(0); // root name at offset 12
        let mut last = 12usize;
        for _ in 0..MAX_POINTER_HOPS {
            let at = chain.len();
            let next = pointer(last);
            chain.extend_from_slice(&next);
            last = at;
        }
        let (name, _) = decode_name(&chain, last, true).unwrap();
        assert_eq!(name.wire(), &[0]);
        let at = chain.len();
        chain.extend_from_slice(&pointer(last));
        assert_eq!(decode_name(&chain, at, true), Err(DnsError::Compression));

        // A pointer to a 255-byte name plus one more label exceeds 255 after
        // decompression, even though the compressed occurrence is short.
        let long = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        let mut out = [0u8; MAX_NAME_BYTES];
        let n = encode_name(&long, &mut out).unwrap();
        assert_eq!(n, MAX_NAME_BYTES);
        let mut buffer = vec![0u8; 12];
        let target = buffer.len();
        buffer.extend_from_slice(&out[..n]);
        let compressed = buffer.len();
        buffer.extend_from_slice(&[1, b'x']);
        buffer.extend_from_slice(&pointer(target));
        assert_eq!(
            decode_name(&buffer, compressed, true),
            Err(DnsError::NameTooLong)
        );
    }

    #[test]
    fn rcode_and_truncated_flags_are_distinct_errors() {
        let request = encode(9, "example.com", QueryType::A);
        let mut nxdomain = response(9, "example.com", QueryType::A, &[]);
        nxdomain[3] = 0x83; // QR|RD|RA, RCODE=3
        assert_eq!(parse_response(&request, &nxdomain), Err(DnsError::Rcode(3)));
        let mut servfail = response(9, "example.com", QueryType::A, &[]);
        servfail[3] = 0x82;
        assert_eq!(parse_response(&request, &servfail), Err(DnsError::Rcode(2)));
        let mut truncated = response(9, "example.com", QueryType::A, &[]);
        truncated[2] |= 0x02; // TC
        assert_eq!(
            parse_response(&request, &truncated),
            Err(DnsError::Truncated)
        );
        let mut not_response = response(9, "example.com", QueryType::A, &[]);
        not_response[2] &= 0x7f;
        assert_eq!(
            parse_response(&request, &not_response),
            Err(DnsError::NotResponse)
        );
        let mut bad_opcode = response(9, "example.com", QueryType::A, &[]);
        bad_opcode[2] |= 0x08;
        assert_eq!(parse_response(&request, &bad_opcode), Err(DnsError::Opcode));
    }

    #[test]
    fn id_question_count_and_question_fields_must_match_the_request() {
        let request = encode(0xaaaa, "example.com", QueryType::A);
        let good = response(0xaaaa, "example.com", QueryType::A, &[]);
        assert!(parse_response(&request, &good).is_ok());
        assert_eq!(
            parse_response(
                &request,
                &response(0xaaab, "example.com", QueryType::A, &[])
            ),
            Err(DnsError::IdMismatch)
        );
        assert_eq!(
            parse_response(
                &request,
                &response(0xaaaa, "example.net", QueryType::A, &[])
            ),
            Err(DnsError::QuestionMismatch)
        );
        assert_eq!(
            parse_response(
                &request,
                &response(0xaaaa, "example.com", QueryType::Aaaa, &[])
            ),
            Err(DnsError::QuestionMismatch)
        );
        let mut zero_qd = header(0xaaaa, 0x8180, 0, 0, 0, 0);
        zero_qd.extend(question("example.com", QueryType::A));
        assert_eq!(
            parse_response(&request, &zero_qd),
            Err(DnsError::QuestionCount)
        );
        let mut two_qd = header(0xaaaa, 0x8180, 2, 0, 0, 0);
        two_qd.extend(question("example.com", QueryType::A));
        assert_eq!(
            parse_response(&request, &two_qd),
            Err(DnsError::QuestionCount)
        );
        assert_eq!(parse_response(b"short", &good), Err(DnsError::Wire));
        assert!(parse_response(&encode(1, "example.com", QueryType::A), &good).is_err());
    }

    #[test]
    fn malformed_offsets_lengths_and_record_counts_are_rejected() {
        let request = encode(1, "example.com", QueryType::A);
        let good = answer_for(1, "example.com", QueryType::A, &[1, 2, 3, 4]);
        for cut in 0..12 {
            assert_eq!(parse_response(&request, &good[..cut]), Err(DnsError::Wire));
        }
        assert_eq!(
            parse_response(&request, &good[..good.len() - 1]),
            Err(DnsError::Wire)
        );
        let mut too_big = good.clone();
        too_big.resize(MAX_MESSAGE_BYTES + 1, 0);
        assert_eq!(parse_response(&request, &too_big), Err(DnsError::Wire));
        let mut count_limit = header(1, 0x8180, 1, MAX_ANSWER_RECORDS as u16 + 1, 0, 0);
        count_limit.extend(question("example.com", QueryType::A));
        assert_eq!(
            parse_response(&request, &count_limit),
            Err(DnsError::RecordCount)
        );
        let mut authority_limit = header(1, 0x8180, 1, 0, MAX_AUTHORITY_RECORDS as u16 + 1, 0);
        authority_limit.extend(question("example.com", QueryType::A));
        assert_eq!(
            parse_response(&request, &authority_limit),
            Err(DnsError::RecordCount)
        );

        let mut rdlength_overrun = rr("example.com", TYPE_A, &[1, 2, 3, 4]);
        let n = rdlength_overrun.len();
        rdlength_overrun[n - 6] = 0;
        rdlength_overrun[n - 5] = 100;
        let mut reply = header(1, 0x8180, 1, 1, 0, 0);
        reply.extend(question("example.com", QueryType::A));
        reply.extend(rdlength_overrun);
        assert_eq!(parse_response(&request, &reply), Err(DnsError::Wire));

        let mut trailing_cname = header(1, 0x8180, 1, 1, 0, 0);
        trailing_cname.extend(question("example.com", QueryType::A));
        let mut rdata = wire_name("target.example");
        rdata.push(0);
        trailing_cname.extend(rr("example.com", TYPE_CNAME, &rdata));
        assert_eq!(
            parse_response(&request, &trailing_cname),
            Err(DnsError::Wire)
        );
        let mut label_overrun = good.clone();
        label_overrun[12] = 60;
        assert_eq!(
            parse_response(&request, &label_overrun),
            Err(DnsError::Wire)
        );
    }

    #[test]
    fn declared_extra_sections_are_parsed_and_trailing_bytes_are_rejected() {
        let request = encode(5, "example.com", QueryType::A);
        let mut with_sections = header(5, 0x8180, 1, 1, 1, 1);
        with_sections.extend(question("example.com", QueryType::A));
        with_sections.extend(rr("example.com", TYPE_A, &[1, 2, 3, 4]));
        // Authority: one NS record whose rdata is a (valid) uncompressed name.
        with_sections.extend(rr("example.com", 2, &wire_name("ns.example.com")));
        // Additional: one A record; both sections are counted and consumed.
        with_sections.extend(rr("ns.example.com", TYPE_A, &[192, 0, 2, 53]));
        let answer = parse_response(&request, &with_sections).unwrap();
        assert_eq!(answer.addresses(), &[v4([1, 2, 3, 4])]);

        let mut trailing = with_sections.clone();
        trailing.push(0);
        assert_eq!(parse_response(&request, &trailing), Err(DnsError::Wire));
        let mut missing = with_sections;
        missing.pop();
        assert_eq!(parse_response(&request, &missing), Err(DnsError::Wire));
    }

    #[test]
    fn more_than_the_fixed_address_capacity_is_rejected() {
        let request = encode(1, "example.com", QueryType::A);
        let mut reply = header(1, 0x8180, 1, MAX_ADDRESSES as u16 + 1, 0, 0);
        reply.extend(question("example.com", QueryType::A));
        for i in 0..=MAX_ADDRESSES {
            reply.extend(rr("example.com", TYPE_A, &[10, 0, 0, i as u8]));
        }
        assert_eq!(
            parse_response(&request, &reply),
            Err(DnsError::AddressCount)
        );
    }

    #[test]
    fn other_record_types_and_unrelated_owners_are_ignored() {
        let request = encode(1, "example.com", QueryType::A);
        let mut reply = header(1, 0x8180, 1, 2, 0, 0);
        reply.extend(question("example.com", QueryType::A));
        reply.extend(rr("example.com", 16, b"txt is ignored"));
        reply.extend(rr("other.example", TYPE_A, &[9, 9, 9, 9]));
        let answer = parse_response(&request, &reply).unwrap();
        assert_eq!(answer.count, 0);
        assert_eq!(answer.cname_hops, 0);
    }

    struct FakeTransport {
        sent: Vec<Vec<u8>>,
        incoming: Vec<Option<([u8; 4], Vec<u8>)>>,
        recv_calls: usize,
    }

    impl FakeTransport {
        fn new(incoming: Vec<Option<([u8; 4], Vec<u8>)>>) -> Self {
            Self {
                sent: Vec::new(),
                incoming,
                recv_calls: 0,
            }
        }
    }

    impl DatagramTransport for FakeTransport {
        fn send_to(&mut self, _server: [u8; 4], datagram: &[u8]) -> Result<(), DnsError> {
            self.sent.push(datagram.to_vec());
            Ok(())
        }

        fn recv_from(
            &mut self,
            _timeout_ms: u32,
            out: &mut [u8],
        ) -> Result<Option<Received>, DnsError> {
            self.recv_calls += 1;
            if self.incoming.is_empty() {
                return Ok(None);
            }
            match self.incoming.remove(0) {
                None => Ok(None),
                Some((source, bytes)) => {
                    out[..bytes.len()].copy_from_slice(&bytes);
                    Ok(Some(Received {
                        source,
                        len: bytes.len(),
                    }))
                }
            }
        }
    }

    #[test]
    fn resolve_sends_then_accepts_a_matching_reply() {
        let reply = answer_for(0x1111, "example.com", QueryType::A, &[10, 0, 2, 9]);
        let mut transport = FakeTransport::new(vec![Some((SERVER, reply))]);
        let mut ids = [0x1111u16].into_iter();
        let answer = resolve(
            &mut transport,
            SERVER,
            "example.com",
            QueryType::A,
            &mut || ids.next().unwrap(),
            RetryPolicy {
                attempts: 2,
                timeout_ms: 10,
            },
        )
        .unwrap();
        assert_eq!(answer.addresses(), &[v4([10, 0, 2, 9])]);
        assert_eq!(transport.sent.len(), 1);
        assert_eq!(&transport.sent[0][..2], &[0x11, 0x11]);
        assert_eq!(transport.recv_calls, 1);
    }

    #[test]
    fn resolve_retries_with_a_fresh_id_after_a_timeout() {
        let reply = answer_for(0x2222, "example.com", QueryType::A, &[10, 0, 2, 10]);
        let mut transport = FakeTransport::new(vec![None, Some((SERVER, reply))]);
        let mut ids = [0x1111u16, 0x2222].into_iter();
        let answer = resolve(
            &mut transport,
            SERVER,
            "example.com",
            QueryType::A,
            &mut || ids.next().unwrap(),
            RetryPolicy {
                attempts: 2,
                timeout_ms: 10,
            },
        )
        .unwrap();
        assert_eq!(answer.addresses(), &[v4([10, 0, 2, 10])]);
        assert_eq!(transport.sent.len(), 2);
        assert_eq!(&transport.sent[0][..2], &[0x11, 0x11]);
        assert_eq!(&transport.sent[1][..2], &[0x22, 0x22]);
        assert_eq!(transport.recv_calls, 2);
    }

    #[test]
    fn resolve_ignores_wrong_source_and_wrong_id_then_accepts_the_match() {
        let wrong_source = answer_for(0x1111, "example.com", QueryType::A, &[1, 1, 1, 1]);
        let wrong_id = answer_for(0x9999, "example.com", QueryType::A, &[2, 2, 2, 2]);
        let good = answer_for(0x1111, "example.com", QueryType::A, &[3, 3, 3, 3]);
        let mut transport = FakeTransport::new(vec![
            Some((OTHER, wrong_source)),
            Some((SERVER, wrong_id)),
            Some((SERVER, good)),
        ]);
        let mut ids = [0x1111u16].into_iter();
        let answer = resolve(
            &mut transport,
            SERVER,
            "example.com",
            QueryType::A,
            &mut || ids.next().unwrap(),
            RetryPolicy {
                attempts: 1,
                timeout_ms: 10,
            },
        )
        .unwrap();
        assert_eq!(answer.addresses(), &[v4([3, 3, 3, 3])]);
        assert_eq!(transport.recv_calls, 3);
    }

    #[test]
    fn resolve_surfaces_rcode_and_truncation_instead_of_timing_out() {
        let mut nxdomain = response(0x1111, "example.com", QueryType::A, &[]);
        nxdomain[3] = 0x83;
        let mut transport = FakeTransport::new(vec![Some((SERVER, nxdomain))]);
        let mut ids = [0x1111u16].into_iter();
        assert_eq!(
            resolve(
                &mut transport,
                SERVER,
                "example.com",
                QueryType::A,
                &mut || ids.next().unwrap(),
                RetryPolicy {
                    attempts: 2,
                    timeout_ms: 10
                },
            ),
            Err(DnsError::Rcode(3))
        );
        assert_eq!(transport.sent.len(), 1, "a matching NXDOMAIN is final");
        assert_eq!(transport.recv_calls, 1);

        let mut truncated = response(0x1111, "example.com", QueryType::A, &[]);
        truncated[2] |= 0x02;
        let mut transport = FakeTransport::new(vec![Some((SERVER, truncated))]);
        let mut ids = [0x1111u16].into_iter();
        assert_eq!(
            resolve(
                &mut transport,
                SERVER,
                "example.com",
                QueryType::A,
                &mut || ids.next().unwrap(),
                RetryPolicy {
                    attempts: 2,
                    timeout_ms: 10
                },
            ),
            Err(DnsError::Truncated)
        );
        assert_eq!(transport.sent.len(), 1);
    }

    #[test]
    fn resolve_times_out_after_all_attempts_and_rejects_bad_policy() {
        let mut transport = FakeTransport::new(vec![None, None]);
        let mut ids = [1u16, 2].into_iter();
        assert_eq!(
            resolve(
                &mut transport,
                SERVER,
                "example.com",
                QueryType::A,
                &mut || ids.next().unwrap(),
                RetryPolicy {
                    attempts: 2,
                    timeout_ms: 10
                },
            ),
            Err(DnsError::Timeout)
        );
        assert_eq!(transport.sent.len(), 2);
        let mut no_transport = FakeTransport::new(Vec::new());
        assert_eq!(
            resolve(
                &mut no_transport,
                SERVER,
                "example.com",
                QueryType::A,
                &mut || 7,
                RetryPolicy {
                    attempts: 0,
                    timeout_ms: 10
                },
            ),
            Err(DnsError::Policy)
        );
        assert!(no_transport.sent.is_empty());
    }

    #[test]
    fn stray_candidates_are_bounded() {
        let wrong_source = answer_for(0x1111, "example.com", QueryType::A, &[1, 1, 1, 1]);
        let mut incoming = Vec::new();
        for _ in 0..MAX_CANDIDATES {
            incoming.push(Some((OTHER, wrong_source.clone())));
        }
        let mut transport = FakeTransport::new(incoming);
        let mut ids = [0x1111u16].into_iter();
        assert_eq!(
            resolve(
                &mut transport,
                SERVER,
                "example.com",
                QueryType::A,
                &mut || ids.next().unwrap(),
                RetryPolicy {
                    attempts: 1,
                    timeout_ms: 10
                },
            ),
            Err(DnsError::SourceMismatch)
        );
        assert_eq!(transport.recv_calls, MAX_CANDIDATES);
    }
}
