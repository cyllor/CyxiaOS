//! F13 安0.10 参数分治与交叉引用注册表 (machine ParameterRegistry).
//!
//! WHY this exists
//! ---------------
//! The external review finding "机器 Schema 与 ABI 未完整冻结" requires a single
//! machine-readable parameter authority. F13 安0.10 mandates:
//! - unique ownership of every constant by exactly one `owner + key`;
//! - same-value-different-semantics MUST split into separate keys (e.g. the
//!   8388608-byte control pool, progress pool, file max and package max are four
//!   distinct keys, not one shared number);
//! - derived values register their formula AND dependencies, so executors and
//!   the Judge read one frozen constant rather than scraping prose;
//! - a CANONICAL registry JSON: UTF-8 without BOM, ASCII keys, object keys in
//!   dictionary order, no whitespace, decimal integers, values restricted to
//!   integer / ordered integer array / fixed ASCII string / string array;
//!   floats and duplicate keys are forbidden; unit / references / test IDs /
//!   derivation must all be registered.
//!
//! F13 安0.12 supplies the V0.30.1 *candidate* projections (delegate_bits, refill
//! 8/32/32, credit 1/4/4, idle_windows, shard_sample_attempts, audit_turn_max,
//! ready_batch_max, history_union_bits, gc_extent_batch, ...). These are a
//! candidate projection only: they MUST NOT be folded into the SecurityProfile
//! v3 reserved area, rewrite baseline wire, or become a second fact source.
//!
//! STATUS HONESTY (安0.10 G0/G1, plan governance boundary)
//! ------------------------------------------------------
//! - 安0.10 design-table items are [`ParamStatus::Locked`] (design bytes pinned).
//! - 安0.12 items are [`ParamStatus::Candidate`] (G1 not frozen).
//! - code-constant bindings are [`ParamStatus::Locked`] with `derivation`
//!   pointing at the Rust constant; compile-time `const _: () = assert!(..)`
//!   blocks below prove design value == code value (drift fails the build).
//! Building this infrastructure is NOT a G1 freeze. G1 demands 100% usage-site
//! mapping; that is NOT complete. [`ParameterRegistry::gap_ledger`] states this
//! honestly and lists the uncovered parameter areas. We do not claim 100%.
//!
//! DESIGN DECISIONS (documented per the fixed S2 API contract)
//! ----------------------------------------------------------
//! 1. Storage: entries are stored as OWNED fixed-size copies (bounded arrays +
//!    per-field length), never heap. `register` accepts `ParamEntry<'_>` of any
//!    lifetime, so borrowed data is copied into the registry's own buffers.
//!    Capacity is [`MAX_ENTRIES`]; overflow returns `Error::Capacity`.
//! 2. Canonical JSON structure: ONE deterministic object mapping
//!    `owner -> object(key -> entry-object)`. Owners are sorted lexicographically;
//!    keys within an owner are sorted lexicographically; the entry-object's
//!    metadata field names are emitted in dictionary order
//!    (`derivation` (only when present), `references`, `status`, `test_ids`,
//!    `unit`, `value`). No whitespace, no BOM, decimal integers, ASCII strings.
//!    `registry_digest` = SHA-256 of exactly these canonical bytes.
//! 3. The encoder is generic over a private `Sink`: a bounded buffer sink
//!    (`canonical_json`) and a SHA-256 sink (`registry_digest`). The digest path
//!    therefore needs NO large intermediate buffer and cannot overflow.
//! 4. `lookup` returns `Option<ParamValue<'_>>` for `Int`/`IntArray`/`Str`.
//!    A borrowed `&[&str]` (`ParamValue::StrArray`) cannot alias owned byte
//!    storage without `unsafe` (forbidden here), so `StrArray` values are read
//!    through the richer view `entry(..)` + [`StoredEntry::as_str_array`].
//!    `lookup` returns `None` for an absent key AND for a present `StrArray`
//!    entry; callers needing string arrays use `entry()`. This is the sanctioned
//!    "richer view" escape hatch in the S2 contract.
//!
//! DEVIATIONS FROM THE BRIEF (forced by repo reality / the fixed type; reported)
//! --------------------------------------------------------------------------
//! - Error type: the brief names `crate::control_plane::Error`, but that enum has
//!   NO `Conflict` variant (Invalid/Busy/Stale/Expired/Denied/Exhausted/NotReady/
//!   Clock). The brief AND plan S1/S2 require `Conflict` on duplicate owner+key.
//!   `crate::security::Error` provides `Conflict` and is the established bounded-
//!   ledger error (see `frame_meta_v0199`, `quota.rs`). We therefore use
//!   `crate::security::Error` so the required `Conflict` semantics are expressible
//!   and testable. This is the only crate error that satisfies the acceptance.
//! - ASCII normalization: design reference markers `主§X` / `安§X` are rendered
//!   `MAIN-X` / `AN-X` (and `§`->`-`) so the canonical JSON stays ASCII as 安0.10
//!   requires. Section paths and test IDs are kept verbatim; semantics preserved.
//! - Nested action pairs (D03/D04/D05 `[[a,b],..]`) are flattened row-major into
//!   `ParamValue::IntArray` (the fixed type has no nested array); the original
//!   pairing is recorded in `derivation` and the unit keeps `[pages,pages]` etc.
//! - Refill watermarks (8/32/32, 1/4/4) are function-local literals inside
//!   `pages::refill_amount`, not exported consts, so they are bound by a runtime
//!   test exercising the function rather than a `const` assert.

use crate::control_plane::control_pool_v0199::{
    CONTROL_POOL_BYTES, CONTROL_POOL_KIB_ROWS, NEW_CONTRACTS_KIB,
};
use crate::control_plane::policy_lock_v0199::{
    ACQUISITION_BUDGET_NS, IRQ_OFF_BUDGET_NS, MAX_LOCKS_PER_IRQ_OFF, MAX_TRY_INTERVALS,
    WORK_BUDGET_NS,
};
use crate::control_plane::role_budget_v0199::{
    CLASS_LIMITS, DECISION_DOMAIN_LIMIT_NS, KERNEL_COORDINATION_LIMIT_NS, LIMIT_NS, WINDOW_NS,
};
use crate::security::Error;
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Public contract types (fixed S2 API).
// ---------------------------------------------------------------------------

/// A parameter value. No float variant exists, so floats are impossible by
/// construction (安0.10 禁浮点). Arrays are ordered; strings are fixed ASCII.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParamValue<'a> {
    Int(u64),
    IntArray(&'a [u64]),
    Str(&'a str),
    StrArray(&'a [&'a str]),
}

/// Freeze status. `Locked` = design bytes pinned (安0.10 table / code binding);
/// `Candidate` = 安0.12 V0.30.1 projection, G1 not frozen.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParamStatus {
    Locked,
    Candidate,
}

/// One registration request. `owner + key` is the unique identity; `derivation`
/// carries the formula + dependencies for derived values (or the Rust constant
/// path for code bindings).
#[derive(Clone, Copy, Debug)]
pub struct ParamEntry<'a> {
    pub owner: &'a str,
    pub key: &'a str,
    pub value: ParamValue<'a>,
    pub unit: &'a str,
    pub references: &'a str,
    pub test_ids: &'a str,
    pub derivation: Option<&'a str>,
    pub status: ParamStatus,
}

/// Which value variant a stored entry holds (lets callers pick the accessor).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValueKind {
    Int,
    IntArray,
    Str,
    StrArray,
}

// ---------------------------------------------------------------------------
// Bounded storage limits. Sized to the registered key set plus margin.
// ---------------------------------------------------------------------------

/// Maximum registered entries. The key set is 135 (安0.10) + 19 (安0.12) + 6
/// (code-only bindings) = 160; 176 leaves headroom. Overflow -> `Capacity`.
pub const MAX_ENTRIES: usize = 176;
const OWNER_LEN: usize = 32;
const KEY_LEN: usize = 48;
const UNIT_LEN: usize = 28;
const REF_LEN: usize = 32;
const TEST_LEN: usize = 24;
const DERIV_LEN: usize = 96;
/// Longest string value (ASCII domain label, e.g. "CYX/SYN-BUCKET/v1").
pub const STR_LEN: usize = 24;
/// Longest integer array (V0.30.1 candidate control-pool rows = 20).
pub const MAX_ARRAY: usize = 24;
/// Longest string array (HKDF domain labels = 5).
pub const MAX_STR_ARRAY: usize = 8;

#[derive(Clone, Copy)]
enum StoredValue {
    Int(u64),
    IntArray {
        data: [u64; MAX_ARRAY],
        len: usize,
    },
    Str {
        data: [u8; STR_LEN],
        len: usize,
    },
    StrArray {
        data: [[u8; STR_LEN]; MAX_STR_ARRAY],
        lens: [usize; MAX_STR_ARRAY],
        len: usize,
    },
}

/// A stored, owned copy of one registration. Fields are private; read them via
/// the accessor methods. This is the richer view returned by `entry()`.
#[derive(Clone, Copy)]
pub struct StoredEntry {
    owner: [u8; OWNER_LEN],
    owner_len: usize,
    key: [u8; KEY_LEN],
    key_len: usize,
    value: StoredValue,
    unit: [u8; UNIT_LEN],
    unit_len: usize,
    references: [u8; REF_LEN],
    ref_len: usize,
    test_ids: [u8; TEST_LEN],
    test_len: usize,
    derivation: [u8; DERIV_LEN],
    deriv_len: usize,
    has_derivation: bool,
    status: ParamStatus,
}

const EMPTY_ENTRY: StoredEntry = StoredEntry {
    owner: [0; OWNER_LEN],
    owner_len: 0,
    key: [0; KEY_LEN],
    key_len: 0,
    value: StoredValue::Int(0),
    unit: [0; UNIT_LEN],
    unit_len: 0,
    references: [0; REF_LEN],
    ref_len: 0,
    test_ids: [0; TEST_LEN],
    test_len: 0,
    derivation: [0; DERIV_LEN],
    deriv_len: 0,
    has_derivation: false,
    status: ParamStatus::Locked,
};

fn bytes_to_str(buf: &[u8], len: usize) -> &str {
    // ASCII was validated at registration, so this never fails.
    core::str::from_utf8(&buf[..len]).expect("ascii validated at register")
}

impl StoredEntry {
    pub fn owner(&self) -> &str {
        bytes_to_str(&self.owner, self.owner_len)
    }
    pub fn key(&self) -> &str {
        bytes_to_str(&self.key, self.key_len)
    }
    pub fn unit(&self) -> &str {
        bytes_to_str(&self.unit, self.unit_len)
    }
    pub fn references(&self) -> &str {
        bytes_to_str(&self.references, self.ref_len)
    }
    pub fn test_ids(&self) -> &str {
        bytes_to_str(&self.test_ids, self.test_len)
    }
    pub fn derivation(&self) -> Option<&str> {
        if self.has_derivation {
            Some(bytes_to_str(&self.derivation, self.deriv_len))
        } else {
            None
        }
    }
    pub fn status(&self) -> ParamStatus {
        self.status
    }
    pub fn value_kind(&self) -> ValueKind {
        match self.value {
            StoredValue::Int(_) => ValueKind::Int,
            StoredValue::IntArray { .. } => ValueKind::IntArray,
            StoredValue::Str { .. } => ValueKind::Str,
            StoredValue::StrArray { .. } => ValueKind::StrArray,
        }
    }
    pub fn as_int(&self) -> Option<u64> {
        match self.value {
            StoredValue::Int(v) => Some(v),
            _ => None,
        }
    }
    pub fn as_int_array(&self) -> Option<&[u64]> {
        match &self.value {
            StoredValue::IntArray { data, len } => Some(&data[..*len]),
            _ => None,
        }
    }
    pub fn as_str_value(&self) -> Option<&str> {
        match &self.value {
            StoredValue::Str { data, len } => Some(bytes_to_str(data, *len)),
            _ => None,
        }
    }
    /// Reconstruct the borrowed `&[&str]` into a caller-owned buffer. The
    /// returned slice borrows `buf`; its elements borrow `self`. This is the
    /// safe way to read a `StrArray` value (see module doc deviation note).
    pub fn as_str_array<'s, 'b>(
        &'s self,
        buf: &'b mut [&'s str; MAX_STR_ARRAY],
    ) -> Option<&'b [&'s str]> {
        match &self.value {
            StoredValue::StrArray { data, lens, len } => {
                for i in 0..*len {
                    buf[i] = bytes_to_str(&data[i], lens[i]);
                }
                Some(&buf[..*len])
            }
            _ => None,
        }
    }
    fn owner_bytes(&self) -> &[u8] {
        &self.owner[..self.owner_len]
    }
    fn key_bytes(&self) -> &[u8] {
        &self.key[..self.key_len]
    }
}

// ---------------------------------------------------------------------------
// Registry.
// ---------------------------------------------------------------------------

/// Bounded machine parameter registry (安0.10). No heap; owned fixed copies.
pub struct ParameterRegistry {
    entries: [StoredEntry; MAX_ENTRIES],
    len: usize,
}

impl Default for ParameterRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ParameterRegistry {
    pub const fn new() -> Self {
        Self {
            entries: [EMPTY_ENTRY; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Register one entry. `owner + key` must be unique (duplicate -> `Conflict`),
    /// non-empty and ASCII; all string metadata and string values must be ASCII;
    /// arrays/strings must fit the bounded buffers (overflow -> `Capacity`).
    pub fn register(&mut self, e: ParamEntry<'_>) -> Result<(), Error> {
        if self.len == MAX_ENTRIES {
            return Err(Error::Capacity);
        }
        if e.owner.is_empty() || e.key.is_empty() {
            return Err(Error::Invalid);
        }
        if self.entry(e.owner, e.key).is_some() {
            return Err(Error::Conflict);
        }
        let mut se = EMPTY_ENTRY;
        se.owner_len = copy_ascii(&mut se.owner, e.owner)?;
        se.key_len = copy_ascii(&mut se.key, e.key)?;
        se.unit_len = copy_ascii(&mut se.unit, e.unit)?;
        se.ref_len = copy_ascii(&mut se.references, e.references)?;
        se.test_len = copy_ascii(&mut se.test_ids, e.test_ids)?;
        if let Some(d) = e.derivation {
            se.deriv_len = copy_ascii(&mut se.derivation, d)?;
            se.has_derivation = true;
        }
        se.value = store_value(e.value)?;
        se.status = e.status;
        self.entries[self.len] = se;
        self.len += 1;
        Ok(())
    }

    /// Convenience scalar/array/string lookup. Returns `None` for an absent key
    /// AND for a present `StrArray` entry (read those via `entry()`; see module
    /// doc). `Int`/`IntArray`/`Str` borrow the registry's owned storage.
    pub fn lookup(&self, owner: &str, key: &str) -> Option<ParamValue<'_>> {
        let e = self.entry(owner, key)?;
        match &e.value {
            StoredValue::Int(v) => Some(ParamValue::Int(*v)),
            StoredValue::IntArray { data, len } => Some(ParamValue::IntArray(&data[..*len])),
            StoredValue::Str { data, len } => Some(ParamValue::Str(bytes_to_str(data, *len))),
            StoredValue::StrArray { .. } => None,
        }
    }

    /// Richer view: the full stored entry (metadata + typed value accessors).
    pub fn entry(&self, owner: &str, key: &str) -> Option<&StoredEntry> {
        self.entries[..self.len]
            .iter()
            .find(|e| e.owner_bytes() == owner.as_bytes() && e.key_bytes() == key.as_bytes())
    }

    /// All stored entries in registration order (canonical order is produced by
    /// `canonical_json`, not by this slice).
    pub fn entries(&self) -> &[StoredEntry] {
        &self.entries[..self.len]
    }

    /// Encode the canonical JSON (安0.10) into `out`. Returns bytes written.
    /// `out` too small -> `Error::Capacity`. Deterministic regardless of the
    /// order in which entries were registered.
    pub fn canonical_json(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut sink = BufSink { out, pos: 0 };
        encode(self, &mut sink)?;
        Ok(sink.pos)
    }

    /// SHA-256 of the canonical JSON bytes. Streams directly into the hasher
    /// (no intermediate buffer), so it cannot overflow.
    pub fn registry_digest(&self) -> [u8; 32] {
        let mut sink = HashSink {
            hash: Sha256::new(),
        };
        // HashSink::push is infallible, so encode cannot fail here.
        encode(self, &mut sink).expect("hash sink is infallible");
        sink.hash.finalize().into()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Honest uncovered-area ledger (安0.10: 未穷尽参数留缺口台账，不假称100%).
    /// Never claims full coverage; G1 100% usage-site mapping is pending.
    pub fn gap_ledger(&self) -> &'static [&'static str] {
        GAP_LEDGER
    }
}

fn copy_ascii(dst: &mut [u8], src: &str) -> Result<usize, Error> {
    if src.len() > dst.len() {
        return Err(Error::Capacity);
    }
    if !src.is_ascii() {
        return Err(Error::Invalid);
    }
    dst[..src.len()].copy_from_slice(src.as_bytes());
    Ok(src.len())
}

fn store_value(v: ParamValue<'_>) -> Result<StoredValue, Error> {
    match v {
        ParamValue::Int(x) => Ok(StoredValue::Int(x)),
        ParamValue::IntArray(s) => {
            if s.len() > MAX_ARRAY {
                return Err(Error::Capacity);
            }
            let mut data = [0u64; MAX_ARRAY];
            data[..s.len()].copy_from_slice(s);
            Ok(StoredValue::IntArray { data, len: s.len() })
        }
        ParamValue::Str(s) => {
            let mut data = [0u8; STR_LEN];
            let len = copy_ascii(&mut data, s)?;
            Ok(StoredValue::Str { data, len })
        }
        ParamValue::StrArray(s) => {
            if s.len() > MAX_STR_ARRAY {
                return Err(Error::Capacity);
            }
            let mut data = [[0u8; STR_LEN]; MAX_STR_ARRAY];
            let mut lens = [0usize; MAX_STR_ARRAY];
            for i in 0..s.len() {
                lens[i] = copy_ascii(&mut data[i], s[i])?;
            }
            Ok(StoredValue::StrArray {
                data,
                lens,
                len: s.len(),
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Canonical JSON encoder (generic over a bounded sink).
// ---------------------------------------------------------------------------

trait Sink {
    fn push(&mut self, bytes: &[u8]) -> Result<(), Error>;
}

struct BufSink<'a> {
    out: &'a mut [u8],
    pos: usize,
}
impl Sink for BufSink<'_> {
    fn push(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.pos + bytes.len() > self.out.len() {
            return Err(Error::Capacity);
        }
        self.out[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
        Ok(())
    }
}

struct HashSink {
    hash: Sha256,
}
impl Sink for HashSink {
    fn push(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.hash.update(bytes);
        Ok(())
    }
}

fn put_json_str<W: Sink>(w: &mut W, s: &[u8]) -> Result<(), Error> {
    w.push(b"\"")?;
    for &c in s {
        match c {
            b'"' => w.push(b"\\\"")?,
            b'\\' => w.push(b"\\\\")?,
            0..=0x1f => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let esc = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(c >> 4) as usize],
                    HEX[(c & 0xf) as usize],
                ];
                w.push(&esc)?;
            }
            _ => w.push(&[c])?,
        }
    }
    w.push(b"\"")
}

fn put_field_str<W: Sink>(w: &mut W, name: &[u8], value: &[u8]) -> Result<(), Error> {
    w.push(b"\"")?;
    w.push(name)?;
    w.push(b"\":")?;
    put_json_str(w, value)
}

fn put_u64<W: Sink>(w: &mut W, mut v: u64) -> Result<(), Error> {
    if v == 0 {
        return w.push(b"0");
    }
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    w.push(&buf[i..])
}

fn put_value<W: Sink>(w: &mut W, value: &StoredValue) -> Result<(), Error> {
    match value {
        StoredValue::Int(v) => put_u64(w, *v),
        StoredValue::IntArray { data, len } => {
            w.push(b"[")?;
            for i in 0..*len {
                if i > 0 {
                    w.push(b",")?;
                }
                put_u64(w, data[i])?;
            }
            w.push(b"]")
        }
        StoredValue::Str { data, len } => put_json_str(w, &data[..*len]),
        StoredValue::StrArray { data, lens, len } => {
            w.push(b"[")?;
            for i in 0..*len {
                if i > 0 {
                    w.push(b",")?;
                }
                put_json_str(w, &data[i][..lens[i]])?;
            }
            w.push(b"]")
        }
    }
}

fn put_entry<W: Sink>(w: &mut W, e: &StoredEntry) -> Result<(), Error> {
    w.push(b"{")?;
    // Dictionary order: derivation (optional) < references < status < test_ids
    // < unit < value.
    if e.has_derivation {
        put_field_str(w, b"derivation", &e.derivation[..e.deriv_len])?;
        w.push(b",")?;
    }
    put_field_str(w, b"references", &e.references[..e.ref_len])?;
    w.push(b",")?;
    let status = match e.status {
        ParamStatus::Locked => b"Locked".as_slice(),
        ParamStatus::Candidate => b"Candidate".as_slice(),
    };
    put_field_str(w, b"status", status)?;
    w.push(b",")?;
    put_field_str(w, b"test_ids", &e.test_ids[..e.test_len])?;
    w.push(b",")?;
    put_field_str(w, b"unit", &e.unit[..e.unit_len])?;
    w.push(b",")?;
    w.push(b"\"value\":")?;
    put_value(w, &e.value)?;
    w.push(b"}")
}

fn encode<W: Sink>(reg: &ParameterRegistry, w: &mut W) -> Result<(), Error> {
    // Sort entry indices by (owner, key) lexicographically. Insertion sort is
    // stable and total because owner+key is unique; n <= MAX_ENTRIES.
    let mut order = [0usize; MAX_ENTRIES];
    for i in 0..reg.len {
        order[i] = i;
    }
    for i in 1..reg.len {
        let mut j = i;
        while j > 0 {
            let a = &reg.entries[order[j]];
            let b = &reg.entries[order[j - 1]];
            let less = a
                .owner_bytes()
                .cmp(b.owner_bytes())
                .then_with(|| a.key_bytes().cmp(b.key_bytes()))
                == core::cmp::Ordering::Less;
            if !less {
                break;
            }
            order.swap(j, j - 1);
            j -= 1;
        }
    }

    w.push(b"{")?;
    let mut i = 0;
    while i < reg.len {
        let owner = reg.entries[order[i]].owner_bytes();
        w.push(b"\"")?;
        w.push(owner)?;
        w.push(b"\":{")?;
        let start = i;
        while i < reg.len && reg.entries[order[i]].owner_bytes() == owner {
            if i > start {
                w.push(b",")?;
            }
            let e = &reg.entries[order[i]];
            w.push(b"\"")?;
            w.push(e.key_bytes())?;
            w.push(b"\":")?;
            put_entry(w, e)?;
            i += 1;
        }
        w.push(b"}")?;
        if i < reg.len {
            w.push(b",")?;
        }
    }
    w.push(b"}")
}

// ---------------------------------------------------------------------------
// Compile-time design == code bindings (drift fails the build, 安0.10 G1 rule).
// ---------------------------------------------------------------------------

const _: () = {
    // ResourceSchema control pool (design 8388608 B; baseline 18 KiB rows).
    assert!(CONTROL_POOL_BYTES as u64 == 8_388_608);
    assert!(CONTROL_POOL_KIB_ROWS.len() == 18);
    assert!(CONTROL_POOL_KIB_ROWS[0] == 1536);
    assert!(CONTROL_POOL_KIB_ROWS[1] == 256);
    assert!(CONTROL_POOL_KIB_ROWS[2] == 160);
    assert!(CONTROL_POOL_KIB_ROWS[3] == 384);
    assert!(CONTROL_POOL_KIB_ROWS[4] == 512);
    assert!(CONTROL_POOL_KIB_ROWS[5] == 1024);
    assert!(CONTROL_POOL_KIB_ROWS[6] == 256);
    assert!(CONTROL_POOL_KIB_ROWS[7] == 32);
    assert!(CONTROL_POOL_KIB_ROWS[8] == 64);
    assert!(CONTROL_POOL_KIB_ROWS[9] == 512);
    assert!(CONTROL_POOL_KIB_ROWS[10] == 9);
    assert!(CONTROL_POOL_KIB_ROWS[11] == 256);
    assert!(CONTROL_POOL_KIB_ROWS[12] == 512);
    assert!(CONTROL_POOL_KIB_ROWS[13] == 512);
    assert!(CONTROL_POOL_KIB_ROWS[14] == 512);
    assert!(CONTROL_POOL_KIB_ROWS[15] == 256);
    assert!(CONTROL_POOL_KIB_ROWS[16] == 1335);
    assert!(CONTROL_POOL_KIB_ROWS[17] == 64);
    assert!(NEW_CONTRACTS_KIB as u64 == 64);

    // role_budget_v0199 (design ms/us converted to the code's ns).
    assert!(LIMIT_NS == 70 * 1_000_000); // resource.control_total_ms = 70
    assert!(WINDOW_NS == 100 * 1_000_000); // resource.cpu_window_ms = 100
    assert!(DECISION_DOMAIN_LIMIT_NS == 500 * 1_000); // resource.decision_slot_us = 500
    assert!(KERNEL_COORDINATION_LIMIT_NS == 2_000_000);
    assert!(CLASS_LIMITS[0] == 30_000_000);
    assert!(CLASS_LIMITS[1] == 8_000_000);
    assert!(CLASS_LIMITS[2] == 7_500_000);
    assert!(CLASS_LIMITS[3] == 8_000_000);
    assert!(CLASS_LIMITS[4] == 8_000_000);
    assert!(CLASS_LIMITS[5] == 8_500_000);
    // control_total_ms is derived: sum of the six class limits.
    assert!(30_000_000 + 8_000_000 + 7_500_000 + 8_000_000 + 8_000_000 + 8_500_000 == LIMIT_NS);

    // policy_lock_v0199.
    assert!(WORK_BUDGET_NS == 45_000);
    assert!(IRQ_OFF_BUDGET_NS == 50_000);
    assert!(ACQUISITION_BUDGET_NS == 5_000);
    assert!(MAX_LOCKS_PER_IRQ_OFF == 8); // resource.lock_max_held = 8
    assert!(MAX_TRY_INTERVALS == 4);
};

// ---------------------------------------------------------------------------
// Static value tables (ordered integer arrays / ASCII string arrays).
// ---------------------------------------------------------------------------

static KIB_ROWS_BASE: [u64; 18] = [
    1536, 256, 160, 384, 512, 1024, 256, 32, 64, 512, 9, 256, 512, 512, 512, 256, 1335, 64,
];
static KIB_ROWS_CAND: [u64; 20] = [
    1536, 256, 160, 384, 512, 1024, 256, 32, 64, 512, 9, 256, 512, 512, 512, 256, 1027, 64, 52, 256,
];
static TRAIN_VAL: [u64; 2] = [8, 4];
static MODEL_SHAPE: [u64; 4] = [64, 32, 16, 1];
static PIE_WINDOW: [u64; 2] = [4_294_967_296, 34_359_738_368];
static ANON_WINDOW: [u64; 2] = [68_719_476_736, 274_877_906_944];
static STACK_WINDOW: [u64; 2] = [412_316_860_416, 481_036_337_152];
static NAME_PATH_MAX: [u64; 2] = [63, 512];
static LAYOUT_STARTS: [u64; 4] = [2, 4098, 4102, 4118];
static SENSITIVE_DOMAINS: [u64; 4] = [6, 11, 12, 14];
static D01: [u64; 4] = [1, 2, 4, 8];
static D02: [u64; 4] = [1, 2, 4, 8];
// D03/D04/D05 are nested pairs in the design; flattened row-major (see doc).
static D03: [u64; 8] = [64, 4, 256, 16, 1024, 32, 4096, 64];
static D04: [u64; 8] = [0, 4, 2, 8, 8, 16, 16, 32];
static D05: [u64; 8] = [8, 1, 32, 4, 64, 8, 128, 16];
static D06: [u64; 3] = [1, 2, 3];
static D07: [u64; 4] = [0, 50, 200, 1000];
static D08: [u64; 4] = [1, 2, 4, 8];
static D09: [u64; 4] = [100, 250, 500, 750];
static D10: [u64; 4] = [1, 4, 8, 16];
static D11: [u64; 4] = [1, 2, 4, 8];
static D12: [u64; 4] = [4, 8, 16, 32];
static D13: [u64; 4] = [50, 100, 200, 400];
static D14: [u64; 3] = [0, 1, 2];
static D15: [u64; 4] = [1, 8, 32, 64];
static MSS_VALUES: [u64; 8] = [536, 576, 960, 1200, 1280, 1360, 1440, 1460];
static SCORE_THRESHOLDS: [u64; 3] = [1, 256, 512];
static HKDF_LABELS: [&str; 5] = [
    "CYX/TLS/v1",
    "CYX/TCP-ISN/v1",
    "CYX/SYN/v1",
    "CYX/ASLR/v1",
    "CYX/ACK/v1",
];
static HORIZON_V3: [u64; 4] = [1000, 1000, 1000, 1000];

// ---------------------------------------------------------------------------
// 安0.10 baseline key table (135 items, Locked). Row =
// (owner, key, value, unit, references[ASCII-normalized], test_ids, derivation).
// ---------------------------------------------------------------------------

type Row = (
    &'static str,
    &'static str,
    ParamValue<'static>,
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
);

static BASELINE_ROWS: &[Row] = &[
    (
        "PlatformSchema.v1",
        "platform.cpu_count",
        ParamValue::Int(4),
        "CPUs",
        "MAIN-1.1/4",
        "A01/A02",
        None,
    ),
    (
        "PlatformSchema.v1",
        "platform.control_cpu",
        ParamValue::Int(0),
        "CPU ID",
        "MAIN-1/4",
        "A02/A03",
        None,
    ),
    (
        "PlatformSchema.v1",
        "platform.ram_bytes",
        ParamValue::Int(1_073_741_824),
        "B",
        "MAIN-1.1/9.1",
        "A09/A11",
        None,
    ),
    (
        "PlatformSchema.v1",
        "platform.dtb_pa",
        ParamValue::Int(1_073_741_824),
        "B address",
        "MAIN-2.1",
        "A01",
        None,
    ),
    (
        "PlatformSchema.v1",
        "platform.entry_pa",
        ParamValue::Int(1_075_838_976),
        "B address",
        "MAIN-2.1/13.3",
        "A01/P12",
        None,
    ),
    (
        "PlatformSchema.v1",
        "platform.page_bytes",
        ParamValue::Int(4096),
        "B",
        "MAIN-2/9",
        "M01/M13",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.control_pool_bytes",
        ParamValue::Int(8_388_608),
        "B",
        "MAIN-2.3/13.7",
        "A03/A11",
        Some("code:control_pool_v0199::CONTROL_POOL_BYTES=sum(control_pool_kib_rows)*1024"),
    ),
    (
        "ResourceSchema.v1",
        "resource.progress_pool_bytes",
        ParamValue::Int(8_388_608),
        "B",
        "MAIN-2.3/3.3",
        "A11",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.completion_slots_each",
        ParamValue::Int(64),
        "slots/queue",
        "MAIN-2.3",
        "E04/S08",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.io_queue_max",
        ParamValue::Int(256),
        "requests",
        "MAIN-2.3/8.9",
        "D05",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.ipc_endpoint_physical_capacity",
        ParamValue::Int(128),
        "entries/endpoint",
        "MAIN-8.5",
        "S08",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.ordinary_ipc_payload_bytes",
        ParamValue::Int(512),
        "B",
        "MAIN-2.2.2",
        "S01/S02",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.control_roles",
        ParamValue::Int(8),
        "roles",
        "MAIN-13.7",
        "A03/J13",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.cpu_window_ms",
        ParamValue::Int(100),
        "ms",
        "MAIN-4.1/5.3",
        "A03/A11",
        Some("code:role_budget_v0199::WINDOW_NS=100000000ns; ms=ns/1000000"),
    ),
    (
        "ResourceSchema.v1",
        "resource.business_cpu_commit_milli",
        ParamValue::Int(900),
        "milli-core/CPU",
        "MAIN-2.3/4.1",
        "E02/A11",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.business_maintenance_ms",
        ParamValue::Int(10),
        "ms",
        "MAIN-2.3/4.1",
        "A11",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.control_total_ms",
        ParamValue::Int(70),
        "ms",
        "MAIN-4.1/5.3",
        "A03/E14",
        Some("sum(RoleBudget.v0199/class_limits_ns)/1000000; code:role_budget_v0199::LIMIT_NS"),
    ),
    (
        "ResourceSchema.v1",
        "resource.ops_slot_us",
        ParamValue::Int(2000),
        "us",
        "MAIN-4.1/5.3",
        "A03",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.decision_slot_us",
        ParamValue::Int(500),
        "us",
        "MAIN-4.1/5.3",
        "A03",
        Some("code:role_budget_v0199::DECISION_DOMAIN_LIMIT_NS=500000ns; us=ns/1000"),
    ),
    (
        "ResourceSchema.v1",
        "resource.control_coord_ms",
        ParamValue::Int(8),
        "ms",
        "MAIN-4.1/5.3",
        "A03",
        Some("code:role_budget_v0199::CLASS_LIMITS[3]=8000000ns"),
    ),
    (
        "ResourceSchema.v1",
        "resource.recovery_ms",
        ParamValue::Int(8),
        "ms",
        "MAIN-4.1/5.3",
        "A04/A11",
        Some("code:role_budget_v0199::CLASS_LIMITS[4]=8000000ns"),
    ),
    (
        "ResourceSchema.v1",
        "resource.security_brain_ms",
        ParamValue::Int(8),
        "ms",
        "MAIN-4.1/13.1",
        "A03/J13",
        Some("code:role_budget_v0199::CLASS_LIMITS[1]=8000000ns"),
    ),
    (
        "ResourceSchema.v1",
        "resource.optional_us",
        ParamValue::Int(8500),
        "us",
        "MAIN-4.1/6.3",
        "E14",
        Some("code:role_budget_v0199::CLASS_LIMITS[5]=8500000ns; us=ns/1000"),
    ),
    (
        "ResourceSchema.v1",
        "resource.lock_copy_bytes",
        ParamValue::Int(256),
        "B",
        "MAIN-3.2",
        "S13",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.cap_depth",
        ParamValue::Int(8),
        "levels",
        "MAIN-13.2/0.7",
        "P13",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.batch_metadata_max",
        ParamValue::Int(16),
        "objects/batch",
        "MAIN-3.2/13.2",
        "M13/S13",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.irq_handler_us",
        ParamValue::Int(25),
        "us",
        "MAIN-3.2",
        "D10",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.control_pool_kib_rows",
        ParamValue::IntArray(&KIB_ROWS_BASE),
        "KiB",
        "MAIN-13.7",
        "A11",
        Some("code:control_pool_v0199::CONTROL_POOL_KIB_ROWS; sum=8192KiB"),
    ),
    (
        "PolicySchema.v2",
        "policy.plan_header_bytes",
        ParamValue::Int(64),
        "B",
        "MAIN-6.1",
        "A07",
        None,
    ),
    (
        "PolicySchema.v2",
        "policy.envelope_header_bytes",
        ParamValue::Int(144),
        "B",
        "MAIN-6.1",
        "A07",
        None,
    ),
    (
        "PolicySchema.v2",
        "policy.payload_max",
        ParamValue::Int(256),
        "B",
        "MAIN-6.1",
        "A07",
        None,
    ),
    (
        "PolicySchema.v2",
        "policy.actions_max",
        ParamValue::Int(16),
        "actions",
        "MAIN-6.1",
        "A07",
        None,
    ),
    (
        "PolicySchema.v2",
        "policy.plan_max_bytes",
        ParamValue::Int(6464),
        "B",
        "MAIN-6.1",
        "A07",
        None,
    ),
    (
        "DecisionSchema.v3",
        "decision.record_bytes",
        ParamValue::Int(256),
        "B",
        "MAIN-6.1",
        "A07/H05",
        None,
    ),
    (
        "AdviceSchema.v1",
        "advice.record_bytes",
        ParamValue::Int(152),
        "B",
        "MAIN-6.1",
        "H04",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.advice_slots",
        ParamValue::Int(64),
        "slots",
        "MAIN-6.1",
        "H04",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.advice_slot_bytes",
        ParamValue::Int(512),
        "B",
        "MAIN-6.1",
        "H04",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.pending_plans",
        ParamValue::Int(64),
        "plans",
        "MAIN-6.1",
        "A07",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.terminal_plan_summaries",
        ParamValue::Int(256),
        "summaries",
        "MAIN-6.1",
        "A07",
        None,
    ),
    (
        "RuleProfile.v2",
        "rules.storage_max_bytes",
        ParamValue::Int(65536),
        "B",
        "MAIN-6.1",
        "A07",
        None,
    ),
    (
        "RuleProfile.v2",
        "rules.hold_ms",
        ParamValue::Int(100),
        "ms",
        "MAIN-7.4",
        "E07",
        None,
    ),
    (
        "RuleProfile.v2",
        "rules.snapshot_age_ms",
        ParamValue::Int(100),
        "ms",
        "MAIN-6.1",
        "A07/E07",
        None,
    ),
    (
        "RuleProfile.v2",
        "rules.lease_ms",
        ParamValue::Int(10000),
        "ms",
        "MAIN-6.1",
        "E07",
        None,
    ),
    (
        "RuleProfile.v2",
        "rules.apply_deadline_ms",
        ParamValue::Int(50),
        "ms",
        "MAIN-7.3",
        "E07",
        None,
    ),
    (
        "RuleProfile.v2",
        "rules.d14_cooldown_ms",
        ParamValue::Int(1000),
        "ms",
        "MAIN-7.4/8.14",
        "J11",
        None,
    ),
    (
        "RuleProfile.v2",
        "rules.d12_hold_ms",
        ParamValue::Int(1000),
        "ms",
        "MAIN-7.4/8.12",
        "N16",
        None,
    ),
    (
        "RuleProfile.v2",
        "rules.max_reversals_per_sec",
        ParamValue::Int(4),
        "reversals/s",
        "MAIN-7.4",
        "E07",
        None,
    ),
    (
        "LearningConfig.v2",
        "learn.canary_initial_windows",
        ParamValue::Int(100),
        "windows",
        "MAIN-6.3",
        "A16",
        None,
    ),
    (
        "LearningConfig.v2",
        "learn.canary_max_windows",
        ParamValue::Int(300),
        "windows",
        "MAIN-6.3",
        "A16",
        None,
    ),
    (
        "LearningConfig.v2",
        "learn.window_sec",
        ParamValue::Int(10),
        "s",
        "MAIN-6.3",
        "A08",
        None,
    ),
    (
        "LearningConfig.v2",
        "learn.train_val_per_domain",
        ParamValue::IntArray(&TRAIN_VAL),
        "samples/domain",
        "MAIN-6.3",
        "A16",
        None,
    ),
    (
        "LearningConfig.v2",
        "learn.model_shape",
        ParamValue::IntArray(&MODEL_SHAPE),
        "neurons/layer",
        "MAIN-5.1/6.3",
        "A16",
        None,
    ),
    (
        "PlatformSchema.v1",
        "platform.pie_window",
        ParamValue::IntArray(&PIE_WINDOW),
        "B address range",
        "MAIN-13.3",
        "P12",
        None,
    ),
    (
        "PlatformSchema.v1",
        "platform.anonymous_window",
        ParamValue::IntArray(&ANON_WINDOW),
        "B address range",
        "MAIN-13.3",
        "P12",
        None,
    ),
    (
        "PlatformSchema.v1",
        "platform.stack_window",
        ParamValue::IntArray(&STACK_WINDOW),
        "B address range",
        "MAIN-13.3",
        "P12",
        None,
    ),
    (
        "PlatformSchema.v1",
        "platform.kaslr_base",
        ParamValue::Int(18_446_743_523_987_292_160),
        "B address",
        "MAIN-13.3",
        "P12",
        None,
    ),
    (
        "PlatformSchema.v1",
        "platform.kaslr_slots",
        ParamValue::Int(256),
        "slots",
        "MAIN-13.3",
        "P12",
        None,
    ),
    (
        "PlatformSchema.v1",
        "platform.random_alignment",
        ParamValue::Int(2_097_152),
        "B",
        "MAIN-13.3",
        "P12",
        None,
    ),
    (
        "PlatformSchema.v1",
        "platform.random_attempts",
        ParamValue::Int(16),
        "attempts",
        "MAIN-13.3",
        "P12",
        None,
    ),
    (
        "FileFormat.v1",
        "file.disk_bytes",
        ParamValue::Int(536_870_912),
        "B",
        "MAIN-9.2",
        "F09",
        None,
    ),
    (
        "FileFormat.v1",
        "file.blocks",
        ParamValue::Int(131072),
        "blocks",
        "MAIN-9.2",
        "F09",
        None,
    ),
    (
        "FileFormat.v1",
        "file.inodes",
        ParamValue::Int(256),
        "inodes",
        "MAIN-9.2",
        "F09",
        None,
    ),
    (
        "FileFormat.v1",
        "file.log_blocks",
        ParamValue::Int(4096),
        "blocks",
        "MAIN-9.2",
        "F09",
        None,
    ),
    (
        "FileFormat.v1",
        "file.txn_home_max",
        ParamValue::Int(128),
        "blocks",
        "MAIN-9.2/9.6",
        "F12",
        None,
    ),
    (
        "FileFormat.v1",
        "file.max_bytes",
        ParamValue::Int(8_388_608),
        "B",
        "MAIN-9.1",
        "F10",
        None,
    ),
    (
        "FileServiceRequest.v4",
        "file.io_max_bytes",
        ParamValue::Int(65536),
        "B",
        "MAIN-9.1/9.6",
        "F10",
        None,
    ),
    (
        "FileFormat.v1",
        "file.name_path_max",
        ParamValue::IntArray(&NAME_PATH_MAX),
        "B",
        "MAIN-9.1",
        "F01",
        None,
    ),
    (
        "FileFormat.v1",
        "file.layout_starts",
        ParamValue::IntArray(&LAYOUT_STARTS),
        "block index",
        "MAIN-9.2",
        "F09",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.max_package_bytes",
        ParamValue::Int(8_388_608),
        "B",
        "MAIN-2.1.1",
        "P09",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.load_concurrency",
        ParamValue::Int(1),
        "packages",
        "MAIN-2.1.1",
        "P09",
        None,
    ),
    (
        "PolicySchema.v2",
        "policy.candidate_max",
        ParamValue::Int(32),
        "candidates",
        "MAIN-5.3/6.1",
        "A07",
        None,
    ),
    (
        "RuleProfile.v2",
        "rules.sensitive_domains",
        ParamValue::IntArray(&SENSITIVE_DOMAINS),
        "domain ID",
        "MAIN-13.8",
        "H05/N16",
        None,
    ),
    (
        "ActionSchema.v2",
        "action.D01.values",
        ParamValue::IntArray(&D01),
        "weight",
        "MAIN-8.1",
        "A05/H05",
        None,
    ),
    (
        "ActionSchema.v2",
        "action.D02.values",
        ParamValue::IntArray(&D02),
        "tokens/100ms",
        "MAIN-8.2",
        "A05/H05",
        None,
    ),
    (
        "ActionSchema.v2",
        "action.D03.values",
        ParamValue::IntArray(&D03),
        "[pages,pages]",
        "MAIN-8.3",
        "A05/H05",
        Some("row-major flatten of [[64,4],[256,16],[1024,32],[4096,64]]"),
    ),
    (
        "ActionSchema.v2",
        "action.D04.values",
        ParamValue::IntArray(&D04),
        "[pages,pages]",
        "MAIN-8.4",
        "A05/H05",
        Some("row-major flatten of [[0,4],[2,8],[8,16],[16,32]]"),
    ),
    (
        "ActionSchema.v2",
        "action.D05.values",
        ParamValue::IntArray(&D05),
        "[slots,messages]",
        "MAIN-8.5",
        "A05/H05",
        Some("row-major flatten of [[8,1],[32,4],[64,8],[128,16]]"),
    ),
    (
        "ActionSchema.v2",
        "action.D06.values",
        ParamValue::IntArray(&D06),
        "CPU ID",
        "MAIN-8.6",
        "A05/H05",
        None,
    ),
    (
        "ActionSchema.v2",
        "action.D07.values",
        ParamValue::IntArray(&D07),
        "us",
        "MAIN-8.7",
        "A05/H05",
        None,
    ),
    (
        "ActionSchema.v2",
        "action.D08.values",
        ParamValue::IntArray(&D08),
        "items",
        "MAIN-8.8",
        "A05/H05",
        None,
    ),
    (
        "ActionSchema.v2",
        "action.D09.values",
        ParamValue::IntArray(&D09),
        "permille",
        "MAIN-8.9",
        "A05/H05",
        None,
    ),
    (
        "ActionSchema.v2",
        "action.D10.values",
        ParamValue::IntArray(&D10),
        "messages",
        "MAIN-8.10",
        "A05/H05",
        None,
    ),
    (
        "ActionSchema.v2",
        "action.D11.values",
        ParamValue::IntArray(&D11),
        "descriptors",
        "MAIN-8.11",
        "A05/H05",
        None,
    ),
    (
        "ActionSchema.v2",
        "action.D12.values",
        ParamValue::IntArray(&D12),
        "connections/s",
        "MAIN-8.12",
        "A05/H05",
        None,
    ),
    (
        "ActionSchema.v2",
        "action.D13.values",
        ParamValue::IntArray(&D13),
        "milli-core",
        "MAIN-8.13",
        "A05/H05",
        None,
    ),
    (
        "ActionSchema.v2",
        "action.D14.values",
        ParamValue::IntArray(&D14),
        "recipe ID",
        "MAIN-8.14",
        "A05/H05",
        None,
    ),
    (
        "ActionSchema.v2",
        "action.D15.values",
        ParamValue::IntArray(&D15),
        "chars",
        "MAIN-8.15",
        "A05/H05",
        None,
    ),
    // Second 安0.10 table.
    (
        "ResourceSchema.v1",
        "resource.thread_hard_budget_milli",
        ParamValue::Int(900),
        "milli-core/thread",
        "MAIN-4.1",
        "E02",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.d09_normal_window_bytes",
        ParamValue::Int(4_194_304),
        "B/100ms",
        "MAIN-8.9",
        "A05/J04",
        None,
    ),
    (
        "ActionSchema.v2",
        "action.d11_notify_deadline_us",
        ParamValue::Int(50),
        "us",
        "MAIN-8.11",
        "SEC-D05/J08",
        None,
    ),
    (
        "ActionSchema.v2",
        "action.d15_retry_us",
        ParamValue::Int(100),
        "us",
        "MAIN-8.15",
        "A05",
        None,
    ),
    (
        "RuleProfile.v2",
        "rules.d01_protected_wait_ms",
        ParamValue::Int(100),
        "ms",
        "MAIN-8.1",
        "A05/E02",
        None,
    ),
    (
        "TcpSchema.v1",
        "tcp.mss_values",
        ParamValue::IntArray(&MSS_VALUES),
        "B",
        "SEC-N",
        "SEC-N11/N13",
        None,
    ),
    (
        "TlsSchema.v1",
        "tls.leaf_der_max_bytes",
        ParamValue::Int(4096),
        "B",
        "MAIN-2.4.1/SEC-N",
        "SEC-N12",
        None,
    ),
    (
        "TlsSchema.v1",
        "tls.handshake_message_max_bytes",
        ParamValue::Int(16384),
        "B",
        "MAIN-2.4.1/SEC-N",
        "SEC-N12",
        None,
    ),
    (
        "EchoSchema.v1",
        "echo.payload_max_bytes",
        ParamValue::Int(4096),
        "B",
        "MAIN-2.4",
        "SEC-N01/N07",
        None,
    ),
    (
        "SecurityAudit.v2",
        "audit.deny_reason_count",
        ParamValue::Int(32),
        "codes",
        "AN-0.9",
        "SEC-S11",
        None,
    ),
    (
        "PlatformSchema.v1",
        "arch.entry_frame_margin_bytes",
        ParamValue::Int(512),
        "B",
        "MAIN-13.2",
        "SEC-M12/S09",
        None,
    ),
    (
        "CSPRNG.v1",
        "crypto.drbg_personalization",
        ParamValue::Str("CYX/DRBG/v1"),
        "ASCII",
        "MAIN-13.3",
        "SEC-N15",
        None,
    ),
    (
        "CSPRNG.v1",
        "crypto.hkdf_domain_labels",
        ParamValue::StrArray(&HKDF_LABELS),
        "ASCII ordered",
        "MAIN-13.3",
        "SEC-N15/P12",
        None,
    ),
    (
        "TcpSchema.v1",
        "tcp.syn_bucket_label",
        ParamValue::Str("CYX/SYN-BUCKET/v1"),
        "ASCII",
        "AN-0.8",
        "SEC-N13",
        None,
    ),
    (
        "TcpSchema.v1",
        "tcp.syn_cookie_label",
        ParamValue::Str("CYX/SYN-COOKIE/v1"),
        "ASCII",
        "AN-0.8",
        "SEC-N13",
        None,
    ),
    (
        "FileAuth.v3",
        "file.admit_digest_label",
        ParamValue::Str("CYX/FILE-ADMIT/v3"),
        "ASCII",
        "MAIN-9.6.1",
        "SEC-F11/S12",
        None,
    ),
    (
        "Verdict.v4",
        "evidence.verdict_digest_label",
        ParamValue::Str("CYX/VERDICT/v4"),
        "ASCII",
        "AN-0.9",
        "A07/H05",
        None,
    ),
    (
        "SecurityAudit.v2",
        "audit.digest_label",
        ParamValue::Str("CYX/AUDIT/v2"),
        "ASCII",
        "AN-0.9",
        "SEC-S11",
        None,
    ),
    (
        "RecoveryProof.v2",
        "audit.recovery_digest_label",
        ParamValue::Str("CYX/RECOVERY/v2"),
        "ASCII",
        "AN-0.9",
        "SEC-S11",
        None,
    ),
    (
        "OfflineConfigEnvelope.v1",
        "offline.signature_label",
        ParamValue::Str("CYX/OFFLINE/v1"),
        "ASCII",
        "AN-0.2",
        "J10/J12",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.recv_slot_bytes",
        ParamValue::Int(1024),
        "B/endpoint",
        "MAIN-2.2.2",
        "SEC-S03/S08",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.control_rpc_slots",
        ParamValue::Int(16),
        "slots",
        "MAIN-2.2.3/13.7",
        "SEC-S08/S11",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.control_rpc_slot_bytes",
        ParamValue::Int(2048),
        "B/slot",
        "MAIN-2.2.3",
        "SEC-S08",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.lock_max_held",
        ParamValue::Int(8),
        "locks",
        "MAIN-3.2",
        "SEC-S13",
        Some("code:policy_lock_v0199::MAX_LOCKS_PER_IRQ_OFF=8"),
    ),
    (
        "ResourceSchema.v1",
        "resource.bbm_transition_slots",
        ParamValue::Int(64),
        "slots",
        "MAIN-13.2",
        "SEC-M13",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.executor_targets_max",
        ParamValue::Int(96),
        "targets",
        "MAIN-8.0/13.7",
        "SEC-S05/E06",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.new_contracts_kib",
        ParamValue::Int(64),
        "KiB",
        "MAIN-13.7",
        "A11",
        Some("code:control_pool_v0199::NEW_CONTRACTS_KIB=64"),
    ),
    (
        "AdviceDisposition.v1",
        "advice.disposition_bytes",
        ParamValue::Int(240),
        "B",
        "MAIN-6.1",
        "H04/H05",
        None,
    ),
    (
        "NetworkTestSchema.v1",
        "test.n13_legit_rate",
        ParamValue::Int(5),
        "connections/s",
        "MAIN-13.8",
        "SEC-N13",
        None,
    ),
    (
        "NetworkTestSchema.v1",
        "test.n13_pending_target_ms",
        ParamValue::Int(600),
        "ms",
        "MAIN-13.8",
        "SEC-N13",
        None,
    ),
    (
        "NetworkTestSchema.v1",
        "test.n10b_pending_target_ms",
        ParamValue::Int(300),
        "ms",
        "MAIN-13.8",
        "SEC-N10",
        None,
    ),
    (
        "NetworkTestSchema.v1",
        "test.network_rtt_max_ms",
        ParamValue::Int(20),
        "ms",
        "MAIN-13.8",
        "SEC-N10/N13",
        None,
    ),
    (
        "NetworkTestSchema.v1",
        "test.signer_rate",
        ParamValue::Int(16),
        "jobs/s",
        "MAIN-13.3",
        "SEC-N15",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.frame_meta_bytes",
        ParamValue::Int(40),
        "B/frame",
        "MAIN-9.1",
        "SEC-M14/A11",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.frame_meta_count",
        ParamValue::Int(262144),
        "frames",
        "MAIN-9.1",
        "SEC-M14/A11",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.frame_meta_reserved_bytes",
        ParamValue::Int(10_485_760),
        "B",
        "MAIN-9.1",
        "SEC-M14/A11",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.frame_meta_reserved_pages",
        ParamValue::Int(2560),
        "pages",
        "MAIN-9.1",
        "SEC-M14/A11",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.lock_ticket_slots",
        ParamValue::Int(80),
        "slots",
        "MAIN-3.2",
        "SEC-S13/A11",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.lock_ticket_slot_bytes",
        ParamValue::Int(32),
        "B/slot",
        "MAIN-3.2",
        "SEC-S13",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.lock_ticket_page_bytes",
        ParamValue::Int(4096),
        "B",
        "MAIN-3.2/13.7",
        "A11",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.finding_review_slots",
        ParamValue::Int(16),
        "slots",
        "MAIN-13.1",
        "J13",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.finding_review_slot_bytes",
        ParamValue::Int(512),
        "B/slot",
        "MAIN-13.1",
        "J13/A11",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.finding_review_pool_bytes",
        ParamValue::Int(8192),
        "B",
        "MAIN-13.1/13.7",
        "J13/A11",
        None,
    ),
    (
        "ResourceSchema.v1",
        "resource.unpublished_plan_max",
        ParamValue::Int(1),
        "plan/controller_epoch",
        "MAIN-6.1",
        "A07/E08",
        None,
    ),
    (
        "SecurityBrainSchema.v2",
        "security.score_thresholds",
        ParamValue::IntArray(&SCORE_THRESHOLDS),
        "Q8.8 integer",
        "MAIN-13.1",
        "J13",
        None,
    ),
    (
        "FileFormat.v1",
        "file.initial_superblock_generation",
        ParamValue::Int(1),
        "generation",
        "MAIN-9.2.1",
        "SEC-F09",
        None,
    ),
    (
        "FileFormat.v1",
        "file.initial_log_epoch",
        ParamValue::Int(1),
        "epoch",
        "MAIN-9.2.1",
        "SEC-F09",
        None,
    ),
    (
        "FileFormat.v1",
        "file.initial_checkpoint_lsn",
        ParamValue::Int(0),
        "LSN",
        "MAIN-9.2.1",
        "SEC-F09",
        None,
    ),
];

// ---------------------------------------------------------------------------
// 安0.12 V0.30.1 candidate projections (Candidate; G1 not frozen).
// ---------------------------------------------------------------------------

static CANDIDATE_ROWS: &[Row] = &[
    (
        "ResourceSchema.v0301",
        "page.delegate_bits",
        ParamValue::Int(2),
        "bits",
        "AN-0.12",
        "V301-01/02/03/09",
        Some("an0.12 delegate_bits=2 (four delegations)"),
    ),
    (
        "ResourceSchema.v0301",
        "refill.pages_low",
        ParamValue::Int(8),
        "pages",
        "AN-0.12",
        "V301-01/02/03/09",
        Some("crate::v0301_candidate::pages::refill_amount(Kind::Page): low=8"),
    ),
    (
        "ResourceSchema.v0301",
        "refill.pages_high",
        ParamValue::Int(32),
        "pages",
        "AN-0.12",
        "V301-01/02/03/09",
        Some("crate::v0301_candidate::pages::refill_amount(Kind::Page): high=32"),
    ),
    (
        "ResourceSchema.v0301",
        "refill.pages_batch",
        ParamValue::Int(32),
        "pages",
        "AN-0.12",
        "V301-01/02/03/09",
        Some("crate::v0301_candidate::pages::refill_amount(Kind::Page): batch=32"),
    ),
    (
        "ResourceSchema.v0301",
        "credit_low",
        ParamValue::Int(1),
        "credits",
        "AN-0.12",
        "V301-01/02/03/09",
        Some("crate::v0301_candidate::pages::refill_amount(Kind::Credit): low=1"),
    ),
    (
        "ResourceSchema.v0301",
        "credit_high",
        ParamValue::Int(4),
        "credits",
        "AN-0.12",
        "V301-01/02/03/09",
        Some("crate::v0301_candidate::pages::refill_amount(Kind::Credit): high=4"),
    ),
    (
        "ResourceSchema.v0301",
        "credit_batch",
        ParamValue::Int(4),
        "credits",
        "AN-0.12",
        "V301-01/02/03/09",
        Some("crate::v0301_candidate::pages::refill_amount(Kind::Credit): batch=4"),
    ),
    (
        "ResourceSchema.v0301",
        "idle_windows",
        ParamValue::Int(2),
        "windows",
        "AN-0.12",
        "V301-01/02/03/09",
        None,
    ),
    (
        "ResourceSchema.v0301",
        "shard_sample_attempts",
        ParamValue::Int(2),
        "attempts",
        "AN-0.12",
        "V301-01/02/03/09",
        None,
    ),
    (
        "ResourceSchema.v0301",
        "control_pool_shard_candidate_kib",
        ParamValue::Int(256),
        "KiB",
        "AN-0.12",
        "V301-01/02/03/09",
        Some("an0.12 control_pool +256KiB shard candidate"),
    ),
    (
        "ResourceSchema.v0301",
        "control_pool_kib_rows",
        ParamValue::IntArray(&KIB_ROWS_CAND),
        "KiB",
        "AN-0.12",
        "V301-01/02/03/09",
        Some("V0.30.1 projection; sum=8192KiB; uncommitted 1335->1027; +52+256; G1 pending"),
    ),
    (
        "FileTxnConfig.v0301",
        "ready_batch_max",
        ParamValue::Int(4),
        "objects/batch",
        "AN-0.12",
        "V301-08",
        Some("an0.12 ready_batch_max=4; keeps 128 home/120 data/8 per s/2 FLUSH"),
    ),
    (
        "SnapshotConfig.v0301",
        "history_union_bits",
        ParamValue::Int(131072),
        "bits",
        "AN-0.12",
        "V301-04/06/07",
        Some("131072 bits = 16KiB union bitmap"),
    ),
    (
        "SnapshotConfig.v0301",
        "gc_extent_batch_max",
        ParamValue::Int(16),
        "extents/batch",
        "AN-0.12",
        "V301-04/06/07",
        Some("an0.12 gc_extent_batch<=16 (upper bound registered)"),
    ),
    (
        "SnapshotConfig.v0301",
        "recovery_generation_vector_entries",
        ParamValue::Int(224),
        "entries",
        "AN-0.12",
        "V301-04/06/07",
        Some("an0.12 recovery generation vector 224x8B"),
    ),
    (
        "SnapshotConfig.v0301",
        "recovery_generation_vector_entry_bytes",
        ParamValue::Int(8),
        "B/entry",
        "AN-0.12",
        "V301-04/06/07",
        Some("an0.12 recovery generation vector 224x8B"),
    ),
    (
        "AuditSchedule.v0301",
        "audit_turn_max",
        ParamValue::Int(8),
        "turns",
        "AN-0.12",
        "V301-10/11/12",
        Some("an0.12 audit_turn_max=8 (was single READ/ACK)"),
    ),
    (
        "SecurityBrainSchema.v3",
        "horizon",
        ParamValue::IntArray(&HORIZON_V3),
        "ms",
        "AN-0.12",
        "V301-05/10",
        Some("SecurityBrain v3 H=(1000,1000,1000,1000)"),
    ),
    (
        "SecurityBrainSchema.v3",
        "window_ms",
        ParamValue::Int(100),
        "ms",
        "AN-0.12",
        "V301-05/10",
        Some("SecurityBrain v3 full 100ms window"),
    ),
];

// ---------------------------------------------------------------------------
// Code-only bindings (Locked; no 安0.10 design key owns these). Values are the
// imported Rust constants themselves, so the registry reflects code directly.
// ---------------------------------------------------------------------------

static CODE_ROWS: &[Row] = &[
    (
        "RoleBudget.v0199",
        "class_limits_ns",
        ParamValue::IntArray(&CLASS_LIMITS),
        "ns",
        "MAIN-4.1/5.3",
        "A03/E14",
        Some("crate::control_plane::role_budget_v0199::CLASS_LIMITS; sum=LIMIT_NS"),
    ),
    (
        "RoleBudget.v0199",
        "kernel_coordination_limit_ns",
        ParamValue::Int(KERNEL_COORDINATION_LIMIT_NS),
        "ns",
        "MAIN-4.1/5.3",
        "A03",
        Some("crate::control_plane::role_budget_v0199::KERNEL_COORDINATION_LIMIT_NS"),
    ),
    (
        "PolicyLock.v0199",
        "work_budget_ns",
        ParamValue::Int(WORK_BUDGET_NS),
        "ns",
        "v0.19.9-spec-L1542/L7340",
        "SEC-S13",
        Some("crate::control_plane::policy_lock_v0199::WORK_BUDGET_NS"),
    ),
    (
        "PolicyLock.v0199",
        "irq_off_budget_ns",
        ParamValue::Int(IRQ_OFF_BUDGET_NS),
        "ns",
        "v0.19.9-spec-L1542",
        "SEC-S13",
        Some("crate::control_plane::policy_lock_v0199::IRQ_OFF_BUDGET_NS"),
    ),
    (
        "PolicyLock.v0199",
        "acquisition_budget_ns",
        ParamValue::Int(ACQUISITION_BUDGET_NS),
        "ns",
        "v0.19.9-spec-L1546",
        "SEC-S13",
        Some("crate::control_plane::policy_lock_v0199::ACQUISITION_BUDGET_NS"),
    ),
    (
        "PolicyLock.v0199",
        "max_try_intervals",
        ParamValue::Int(MAX_TRY_INTERVALS as u64),
        "intervals",
        "v0.19.9-spec-L1550",
        "SEC-S13",
        Some("crate::control_plane::policy_lock_v0199::MAX_TRY_INTERVALS"),
    ),
];

/// Build the V0.30.1 key-parameter registry: 安0.10 key items (Locked) +
/// 安0.12 candidates (Candidate) + code-constant bindings (Locked). Registration
/// is infallible for this fixed, conflict-free, ASCII, in-bounds table; a
/// failure here would be a programming error in the table itself.
pub fn v0301_key_params() -> ParameterRegistry {
    let mut reg = ParameterRegistry::new();
    for &(owner, key, value, unit, references, test_ids, derivation) in BASELINE_ROWS {
        reg.register(ParamEntry {
            owner,
            key,
            value,
            unit,
            references,
            test_ids,
            derivation,
            status: ParamStatus::Locked,
        })
        .expect("baseline table is conflict-free and in bounds");
    }
    for &(owner, key, value, unit, references, test_ids, derivation) in CANDIDATE_ROWS {
        reg.register(ParamEntry {
            owner,
            key,
            value,
            unit,
            references,
            test_ids,
            derivation,
            status: ParamStatus::Candidate,
        })
        .expect("candidate table is conflict-free and in bounds");
    }
    for &(owner, key, value, unit, references, test_ids, derivation) in CODE_ROWS {
        reg.register(ParamEntry {
            owner,
            key,
            value,
            unit,
            references,
            test_ids,
            derivation,
            status: ParamStatus::Locked,
        })
        .expect("code table is conflict-free and in bounds");
    }
    reg
}

// ---------------------------------------------------------------------------
// Honest gap ledger (安0.10). NOT a claim of full coverage.
// ---------------------------------------------------------------------------

static GAP_LEDGER: &[&str] = &[
    "G1-PENDING: 100% usage-site mapping of all constants is NOT complete. This registry covers only the F13 an0.10 key table (135 items) + an0.12 candidates + selected code bindings. Do not claim full coverage.",
    "UNCOVERED: remaining wire magic/version/length/enum constants across all schemas (handled by the schema_manifest lane S1, not here).",
    "UNCOVERED: FeatureSchema full H constants and sampling parameters.",
    "UNCOVERED: state-machine timeouts and capacities.",
    "UNCOVERED: firmware/register and device inventory constants.",
    "UNCOVERED: complete RuleProfile / model / offline-config package parameters.",
    "UNCOVERED: test workload / injection vector parameters and performance acceptance thresholds (an0.11/an0.12, G1-frozen).",
    "UNCOVERED: an0.12 protection-space lower bound / budget and D7 byte freeze (SnapshotConfig/FileProtectionView) remain G1-pending.",
    "NOTE: SecurityProfile v3 security-limit subset is referenced by offset/size, not duplicated here (an0.10 unique-ownership rule).",
    "NOTE: nested action value pairs (D03/D04/D05) are flattened row-major to fit ParamValue::IntArray; pairing recorded in derivation.",
    "NOTE: design doc-section markers (zhu/an/section-sign) are ASCII-normalized (MAIN-/AN-) to satisfy the an0.10 ASCII canonical-JSON rule.",
];

// ---------------------------------------------------------------------------
// Tests (WRITTEN, NOT EXECUTED — cargo is unmounted in this lane).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::v0301_candidate::pages::{Kind, refill_amount};
    use std::string::String;
    use std::vec::Vec;

    fn entry<'a>(owner: &'a str, key: &'a str, value: ParamValue<'a>) -> ParamEntry<'a> {
        ParamEntry {
            owner,
            key,
            value,
            unit: "B",
            references: "MAIN-1",
            test_ids: "T01",
            derivation: None,
            status: ParamStatus::Locked,
        }
    }

    fn render(reg: &ParameterRegistry) -> Vec<u8> {
        let mut buf = [0u8; 65536];
        let n = reg.canonical_json(&mut buf).unwrap();
        buf[..n].to_vec()
    }

    #[test]
    fn duplicate_owner_key_is_conflict() {
        let mut reg = ParameterRegistry::new();
        reg.register(entry(
            "ResourceSchema.v1",
            "resource.control_pool_bytes",
            ParamValue::Int(1),
        ))
        .unwrap();
        let again = reg.register(entry(
            "ResourceSchema.v1",
            "resource.control_pool_bytes",
            ParamValue::Int(2),
        ));
        assert_eq!(again, Err(Error::Conflict));
        assert_eq!(reg.len(), 1);
        // Same key under a different owner is a distinct identity (allowed).
        reg.register(entry(
            "OtherSchema.v1",
            "resource.control_pool_bytes",
            ParamValue::Int(3),
        ))
        .unwrap();
        assert_eq!(reg.len(), 2);
    }

    #[test]
    fn ascii_key_validation() {
        let mut reg = ParameterRegistry::new();
        // Non-ASCII owner / key rejected.
        assert_eq!(
            reg.register(entry("资源Schema", "k", ParamValue::Int(1))),
            Err(Error::Invalid)
        );
        assert_eq!(
            reg.register(entry("O", "键", ParamValue::Int(1))),
            Err(Error::Invalid)
        );
        // Empty owner / key rejected.
        assert_eq!(
            reg.register(entry("", "k", ParamValue::Int(1))),
            Err(Error::Invalid)
        );
        assert_eq!(
            reg.register(entry("O", "", ParamValue::Int(1))),
            Err(Error::Invalid)
        );
        // Non-ASCII metadata rejected.
        let mut bad = entry("O", "k", ParamValue::Int(1));
        bad.unit = "字节";
        assert_eq!(reg.register(bad), Err(Error::Invalid));
        assert_eq!(reg.len(), 0);
        // ASCII accepted.
        reg.register(entry("O", "k", ParamValue::Int(1))).unwrap();
        assert_eq!(reg.len(), 1);
    }

    #[test]
    fn same_value_different_semantics_split_keys() {
        let reg = v0301_key_params();
        // Four distinct owners/keys all equal 8388608 (安0.10 同值异义拆键).
        for (o, k) in [
            ("ResourceSchema.v1", "resource.control_pool_bytes"),
            ("ResourceSchema.v1", "resource.progress_pool_bytes"),
            ("FileFormat.v1", "file.max_bytes"),
            ("ResourceSchema.v1", "resource.max_package_bytes"),
        ] {
            assert_eq!(
                reg.lookup(o, k),
                Some(ParamValue::Int(8_388_608)),
                "{o}/{k}"
            );
        }
        // 900 appears as both per-CPU business commit and per-thread hard budget.
        assert_eq!(
            reg.lookup("ResourceSchema.v1", "resource.business_cpu_commit_milli"),
            Some(ParamValue::Int(900))
        );
        assert_eq!(
            reg.lookup("ResourceSchema.v1", "resource.thread_hard_budget_milli"),
            Some(ParamValue::Int(900))
        );
    }

    #[test]
    fn canonical_json_ordered_no_whitespace_no_bom() {
        let mut reg = ParameterRegistry::new();
        reg.register(entry("Zeta.v1", "b", ParamValue::Int(2)))
            .unwrap();
        reg.register(entry("Alpha.v1", "z", ParamValue::Int(1)))
            .unwrap();
        reg.register(entry("Alpha.v1", "a", ParamValue::Int(0)))
            .unwrap();
        let bytes = render(&reg);
        // No BOM, no whitespace anywhere.
        assert_ne!(bytes[0], 0xEF);
        assert!(
            bytes
                .iter()
                .all(|&c| c != b' ' && c != b'\n' && c != b'\r' && c != b'\t')
        );
        let s = core::str::from_utf8(&bytes).unwrap();
        // Owners sorted: Alpha before Zeta; keys within Alpha sorted: a before z.
        assert!(s.starts_with("{\"Alpha.v1\":{\"a\":"));
        let alpha_a = s.find("\"a\":").unwrap();
        let alpha_z = s.find("\"z\":").unwrap();
        let zeta = s.find("\"Zeta.v1\":").unwrap();
        assert!(alpha_a < alpha_z && alpha_z < zeta);
        assert!(s.ends_with("}}"));
    }

    #[test]
    fn canonical_json_decimal_integers_no_floats() {
        let mut reg = ParameterRegistry::new();
        // Dot-free owner/key/metadata so the only possible '.' would be a float.
        reg.register(entry(
            "Floattest",
            "big",
            ParamValue::Int(18_446_743_523_987_292_160),
        ))
        .unwrap();
        reg.register(entry("Floattest", "zero", ParamValue::Int(0)))
            .unwrap();
        let s = String::from_utf8(render(&reg)).unwrap();
        assert!(s.contains(&std::format!("\"value\":{}", 18_446_743_523_987_292_160u64)));
        assert!(s.contains("\"value\":0"));
        // No float syntax anywhere (no '.', no exponent in numeric tokens).
        assert!(!s.contains('.'));
        assert!(!s.contains("e+") && !s.contains("e-"));
    }

    #[test]
    fn determinism_register_order_independence() {
        let a = entry("O.v1", "a", ParamValue::Int(1));
        let b = entry("O.v1", "b", ParamValue::Int(2));
        let c = entry("P.v1", "c", ParamValue::Int(3));
        let mut r1 = ParameterRegistry::new();
        r1.register(a).unwrap();
        r1.register(b).unwrap();
        r1.register(c).unwrap();
        let mut r2 = ParameterRegistry::new();
        r2.register(c).unwrap();
        r2.register(a).unwrap();
        r2.register(b).unwrap();
        assert_eq!(render(&r1), render(&r2));
        assert_eq!(r1.registry_digest(), r2.registry_digest());
    }

    #[test]
    fn derivation_registration_and_optional_omission() {
        let mut reg = ParameterRegistry::new();
        let mut derived = entry("O.v1", "d", ParamValue::Int(70));
        derived.derivation = Some("sum(x)/1000000; dep:O.v1/x");
        reg.register(derived).unwrap();
        reg.register(entry("O.v1", "plain", ParamValue::Int(1)))
            .unwrap();
        let e = reg.entry("O.v1", "d").unwrap();
        assert_eq!(e.derivation(), Some("sum(x)/1000000; dep:O.v1/x"));
        assert_eq!(reg.entry("O.v1", "plain").unwrap().derivation(), None);
        let s = String::from_utf8(render(&reg)).unwrap();
        assert!(s.contains("\"derivation\":\"sum(x)/1000000; dep:O.v1/x\""));
        // The plain entry omits the derivation key entirely (no null).
        let plain = &s[s.find("\"plain\":").unwrap()..];
        assert!(!plain[..plain.find('}').unwrap()].contains("derivation"));
        assert!(!s.contains("null"));
    }

    #[test]
    fn candidate_vs_locked_status() {
        let reg = v0301_key_params();
        assert_eq!(
            reg.entry("ResourceSchema.v1", "resource.control_pool_bytes")
                .unwrap()
                .status(),
            ParamStatus::Locked
        );
        assert_eq!(
            reg.entry("ResourceSchema.v0301", "refill.pages_low")
                .unwrap()
                .status(),
            ParamStatus::Candidate
        );
        assert_eq!(
            reg.entry("AuditSchedule.v0301", "audit_turn_max")
                .unwrap()
                .status(),
            ParamStatus::Candidate
        );
        assert_eq!(
            reg.entry("PolicyLock.v0199", "work_budget_ns")
                .unwrap()
                .status(),
            ParamStatus::Locked
        );
        let s = String::from_utf8(render(&reg)).unwrap();
        assert!(s.contains("\"status\":\"Locked\""));
        assert!(s.contains("\"status\":\"Candidate\""));
        // Counts: 135 baseline + 6 code = 141 Locked; 19 Candidate.
        let locked = reg
            .entries()
            .iter()
            .filter(|e| e.status() == ParamStatus::Locked)
            .count();
        let candidate = reg
            .entries()
            .iter()
            .filter(|e| e.status() == ParamStatus::Candidate)
            .count();
        assert_eq!(locked, 141);
        assert_eq!(candidate, 19);
        assert_eq!(reg.len(), 160);
    }

    #[test]
    fn code_constant_equality_via_lookup() {
        let reg = v0301_key_params();
        assert_eq!(
            reg.lookup("ResourceSchema.v1", "resource.control_pool_bytes"),
            Some(ParamValue::Int(CONTROL_POOL_BYTES as u64))
        );
        assert_eq!(
            reg.lookup("ResourceSchema.v1", "resource.cpu_window_ms"),
            Some(ParamValue::Int(WINDOW_NS / 1_000_000))
        );
        assert_eq!(
            reg.lookup("ResourceSchema.v1", "resource.control_total_ms"),
            Some(ParamValue::Int(LIMIT_NS / 1_000_000))
        );
        assert_eq!(
            reg.lookup("ResourceSchema.v1", "resource.decision_slot_us"),
            Some(ParamValue::Int(DECISION_DOMAIN_LIMIT_NS / 1_000))
        );
        assert_eq!(
            reg.lookup("ResourceSchema.v1", "resource.lock_max_held"),
            Some(ParamValue::Int(MAX_LOCKS_PER_IRQ_OFF as u64))
        );
        assert_eq!(
            reg.lookup("RoleBudget.v0199", "class_limits_ns"),
            Some(ParamValue::IntArray(&CLASS_LIMITS))
        );
        assert_eq!(
            reg.lookup("RoleBudget.v0199", "kernel_coordination_limit_ns"),
            Some(ParamValue::Int(KERNEL_COORDINATION_LIMIT_NS))
        );
        assert_eq!(
            reg.lookup("PolicyLock.v0199", "work_budget_ns"),
            Some(ParamValue::Int(WORK_BUDGET_NS))
        );
        assert_eq!(
            reg.lookup("PolicyLock.v0199", "irq_off_budget_ns"),
            Some(ParamValue::Int(IRQ_OFF_BUDGET_NS))
        );
        assert_eq!(
            reg.lookup("PolicyLock.v0199", "acquisition_budget_ns"),
            Some(ParamValue::Int(ACQUISITION_BUDGET_NS))
        );
        assert_eq!(
            reg.lookup("PolicyLock.v0199", "max_try_intervals"),
            Some(ParamValue::Int(MAX_TRY_INTERVALS as u64))
        );
    }

    #[test]
    fn gap_ledger_is_honest_and_non_empty() {
        let reg = v0301_key_params();
        let ledger = reg.gap_ledger();
        assert!(!ledger.is_empty());
        assert!(ledger.iter().any(|s| s.contains("G1-PENDING")));
        assert!(ledger.iter().any(|s| s.contains("NOT complete")));
        // Must not claim full coverage.
        assert!(
            !ledger
                .iter()
                .any(|s| s.contains("100% complete") || s.contains("full coverage achieved"))
        );
        assert!(ledger.iter().any(|s| s.contains("UNCOVERED")));
    }

    #[test]
    fn buffer_too_small_is_capacity_error() {
        let reg = v0301_key_params();
        let full = render(&reg);
        let n = full.len();
        let mut exact = std::vec![0u8; n];
        assert_eq!(reg.canonical_json(&mut exact), Ok(n));
        assert_eq!(exact, full);
        let mut small = std::vec![0u8; n - 1];
        assert_eq!(reg.canonical_json(&mut small), Err(Error::Capacity));
        let mut tiny = [0u8; 4];
        assert_eq!(reg.canonical_json(&mut tiny), Err(Error::Capacity));
    }

    #[test]
    fn registry_full_is_capacity_error() {
        let mut reg = ParameterRegistry::new();
        let keys: Vec<String> = (0..=MAX_ENTRIES).map(|i| std::format!("k{i}")).collect();
        for k in &keys[..MAX_ENTRIES] {
            reg.register(entry("CapTest.v1", k, ParamValue::Int(1)))
                .unwrap();
        }
        assert_eq!(reg.len(), MAX_ENTRIES);
        assert_eq!(
            reg.register(entry("CapTest.v1", &keys[MAX_ENTRIES], ParamValue::Int(1))),
            Err(Error::Capacity)
        );
    }

    #[test]
    fn str_array_value_via_entry() {
        let reg = v0301_key_params();
        let e = reg.entry("CSPRNG.v1", "crypto.hkdf_domain_labels").unwrap();
        assert_eq!(e.value_kind(), ValueKind::StrArray);
        let mut buf: [&str; MAX_STR_ARRAY] = [""; MAX_STR_ARRAY];
        let labels = e.as_str_array(&mut buf).unwrap();
        assert_eq!(
            labels,
            [
                "CYX/TLS/v1",
                "CYX/TCP-ISN/v1",
                "CYX/SYN/v1",
                "CYX/ASLR/v1",
                "CYX/ACK/v1"
            ]
        );
        // lookup intentionally returns None for StrArray (documented limitation).
        assert_eq!(reg.lookup("CSPRNG.v1", "crypto.hkdf_domain_labels"), None);
    }

    #[test]
    fn refill_watermarks_match_code() {
        let reg = v0301_key_params();
        // Page watermarks 8/32/32: at available==low(8) refill is batch-capped 32.
        assert_eq!(
            reg.lookup("ResourceSchema.v0301", "refill.pages_low"),
            Some(ParamValue::Int(8))
        );
        assert_eq!(
            reg.lookup("ResourceSchema.v0301", "refill.pages_high"),
            Some(ParamValue::Int(32))
        );
        assert_eq!(
            reg.lookup("ResourceSchema.v0301", "refill.pages_batch"),
            Some(ParamValue::Int(32))
        );
        assert_eq!(refill_amount(Kind::Page, 8, 1000, 1000), 24); // high(32)-8=24, <batch32
        assert_eq!(refill_amount(Kind::Page, 0, 1000, 1000), 32); // capped at batch 32
        assert_eq!(refill_amount(Kind::Page, 9, 1000, 1000), 0); // above low -> no refill
        // Credit watermarks 1/4/4.
        assert_eq!(
            reg.lookup("ResourceSchema.v0301", "credit_low"),
            Some(ParamValue::Int(1))
        );
        assert_eq!(
            reg.lookup("ResourceSchema.v0301", "credit_high"),
            Some(ParamValue::Int(4))
        );
        assert_eq!(
            reg.lookup("ResourceSchema.v0301", "credit_batch"),
            Some(ParamValue::Int(4))
        );
        assert_eq!(refill_amount(Kind::Credit, 1, 1000, 1000), 3); // high(4)-1=3
        assert_eq!(refill_amount(Kind::Credit, 0, 1000, 1000), 4); // capped at batch 4
        assert_eq!(refill_amount(Kind::Credit, 2, 1000, 1000), 0); // above low
    }

    #[test]
    fn digest_equals_sha256_of_canonical_json() {
        let reg = v0301_key_params();
        let bytes = render(&reg);
        let mut h = Sha256::new();
        h.update(&bytes);
        let expect: [u8; 32] = h.finalize().into();
        assert_eq!(reg.registry_digest(), expect);
    }

    #[test]
    fn nested_action_values_flattened_row_major() {
        let reg = v0301_key_params();
        assert_eq!(
            reg.lookup("ActionSchema.v2", "action.D03.values"),
            Some(ParamValue::IntArray(&[64, 4, 256, 16, 1024, 32, 4096, 64]))
        );
        assert_eq!(
            reg.lookup("ActionSchema.v2", "action.D04.values"),
            Some(ParamValue::IntArray(&[0, 4, 2, 8, 8, 16, 16, 32]))
        );
        assert_eq!(
            reg.lookup("ActionSchema.v2", "action.D05.values"),
            Some(ParamValue::IntArray(&[8, 1, 32, 4, 64, 8, 128, 16]))
        );
        assert!(
            reg.entry("ActionSchema.v2", "action.D03.values")
                .unwrap()
                .derivation()
                .unwrap()
                .contains("row-major")
        );
    }

    #[test]
    fn canonical_json_is_ascii_utf8_without_bom() {
        let reg = v0301_key_params();
        let bytes = render(&reg);
        assert!(core::str::from_utf8(&bytes).is_ok());
        assert!(
            bytes.iter().all(|&c| c < 0x80),
            "canonical JSON must be pure ASCII"
        );
        assert!(bytes.len() >= 3 && bytes[0] != 0xEF && bytes[1] != 0xBB && bytes[2] != 0xBF);
        // No duplicate owner keys: each owner header appears exactly once.
        let s = core::str::from_utf8(&bytes).unwrap();
        for owner in [
            "ResourceSchema.v1",
            "PlatformSchema.v1",
            "ActionSchema.v2",
            "RoleBudget.v0199",
        ] {
            let needle = std::format!("\"{owner}\":{{");
            assert_eq!(s.matches(&needle).count(), 1, "{owner}");
        }
    }
}
