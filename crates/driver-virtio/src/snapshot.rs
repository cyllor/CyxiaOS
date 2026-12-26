//! Dedicated-disk two-slot snapshot wire format, independent of RAMFS layout.
//! CRC detects accidental corruption, not malicious modification. Publication
//! requires completed payload writes + FLUSH + header write + FLUSH.
use crate::block::SECTOR_BYTES;

pub const SLOT_SECTORS: u64 = 768;
pub const REQUIRED_SECTORS: u64 = 2 * SLOT_SECTORS;
pub const MAX_PAYLOAD: usize = (SLOT_SECTORS as usize - 1) * SECTOR_BYTES;
const MAGIC: &[u8; 8] = b"CYXSNAP1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Format,
    Length,
    Checksum,
    Exhausted,
    State,
}

// Reflected IEEE CRC-32 with the on-disk initial and final XOR. Compute the
// eight bit steps per possible byte once at compile time.
const CRC32_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < table.len() {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ (0xedb88320 & 0u32.wrapping_sub(crc & 1));
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc = (crc >> 8) ^ CRC32_TABLE[usize::from(crc as u8 ^ byte)];
    }
    !crc
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub generation: u64,
    pub length: usize,
    pub payload_crc: u32,
}
impl Header {
    pub fn new(generation: u64, payload: &[u8]) -> Result<Self, Error> {
        if generation == 0 {
            return Err(Error::Exhausted);
        }
        if payload.is_empty() || payload.len() > MAX_PAYLOAD {
            return Err(Error::Length);
        }
        Ok(Self {
            generation,
            length: payload.len(),
            payload_crc: crc32(payload),
        })
    }
    pub fn encode(self) -> [u8; SECTOR_BYTES] {
        let mut bytes = [0; SECTOR_BYTES];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&(SECTOR_BYTES as u32).to_le_bytes());
        bytes[16..24].copy_from_slice(&self.generation.to_le_bytes());
        bytes[24..28].copy_from_slice(&(self.length as u32).to_le_bytes());
        bytes[28..32].copy_from_slice(&self.payload_crc.to_le_bytes());
        let checksum = crc32(&bytes[..508]);
        bytes[508..].copy_from_slice(&checksum.to_le_bytes());
        bytes
    }
    pub fn decode(bytes: &[u8; SECTOR_BYTES]) -> Result<Self, Error> {
        if &bytes[..8] != MAGIC
            || bytes[8..12] != 1u32.to_le_bytes()
            || bytes[12..16] != (SECTOR_BYTES as u32).to_le_bytes()
            || bytes[32..508].iter().any(|b| *b != 0)
        {
            return Err(Error::Format);
        }
        if crc32(&bytes[..508]) != u32::from_le_bytes(bytes[508..].try_into().unwrap()) {
            return Err(Error::Checksum);
        }
        let header = Self {
            generation: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            length: u32::from_le_bytes(bytes[24..28].try_into().unwrap()) as usize,
            payload_crc: u32::from_le_bytes(bytes[28..32].try_into().unwrap()),
        };
        if header.generation == 0 || header.length == 0 || header.length > MAX_PAYLOAD {
            return Err(Error::Length);
        }
        Ok(header)
    }
    pub fn verify(self, payload: &[u8]) -> Result<(), Error> {
        if payload.len() != self.length {
            return Err(Error::Length);
        }
        if crc32(payload) != self.payload_crc {
            return Err(Error::Checksum);
        }
        Ok(())
    }
}

/// Pure base-point classification for the two desktop snapshot headers.
///
/// Only a provable newest generation can become a candidate: both headers
/// valid with adjacent generations, or one valid header whose peer header
/// sector is still blank (the first, interrupted or only save). Same
/// generation, non-adjacent generations, a valid header beside a non-blank
/// invalid header, or no valid header on a non-blank disk all require
/// recovery. `blank` records whether a slot's header sector was all zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// Both header sectors are blank: empty disk, normal bootstrap allowed.
    Empty,
    /// Candidate header for the only provable newest generation. Its payload
    /// and filesystem schema still have to pass before it may be restored.
    Candidate { slot: usize, header: Header },
    /// The newest durable generation cannot be proven: stop normal service.
    RecoveryRequired,
}

pub fn classify(headers: [Option<Header>; 2], blank: [bool; 2]) -> Choice {
    match (headers, blank) {
        ([None, None], [true, true]) => Choice::Empty,
        ([Some(header), None], [false, true]) => Choice::Candidate { slot: 0, header },
        ([None, Some(header)], [true, false]) => Choice::Candidate { slot: 1, header },
        ([Some(lower), Some(higher)], [false, false])
            if lower.generation.checked_add(1) == Some(higher.generation) =>
        {
            Choice::Candidate {
                slot: 1,
                header: higher,
            }
        }
        ([Some(higher), Some(lower)], [false, false])
            if lower.generation.checked_add(1) == Some(higher.generation) =>
        {
            Choice::Candidate {
                slot: 0,
                header: higher,
            }
        }
        _ => Choice::RecoveryRequired,
    }
}

impl Choice {
    /// Apply the payload/schema validation of the selected candidate. A
    /// failed candidate is terminal: never re-run `classify` over the other
    /// slot, because the newest generation may already have been fsynced.
    pub fn validated(self, valid: bool) -> Self {
        match (self, valid) {
            (Self::Candidate { .. }, true) => self,
            (Self::Candidate { .. }, false) => Self::RecoveryRequired,
            (other, _) => other,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Payload { sector: u64, offset: usize },
    PayloadFlush,
    Header { sector: u64 },
    HeaderFlush,
    Done,
}

pub struct Commit {
    pub slot: usize,
    pub header: Header,
    completed: usize,
}
impl Commit {
    pub fn new(current: Option<(usize, Header)>, payload: &[u8]) -> Result<Self, Error> {
        if current.is_some_and(|(slot, _)| slot > 1) {
            return Err(Error::State);
        }
        let (slot, generation) = match current {
            None => (0, 1),
            Some((slot, header)) => (
                slot ^ 1,
                header.generation.checked_add(1).ok_or(Error::Exhausted)?,
            ),
        };
        Ok(Self {
            slot,
            header: Header::new(generation, payload)?,
            completed: 0,
        })
    }
    pub fn step(&self) -> Step {
        let count = self.header.length.div_ceil(SECTOR_BYTES);
        let base = self.slot as u64 * SLOT_SECTORS;
        match self.completed {
            n if n < count => Step::Payload {
                sector: base + 1 + n as u64,
                offset: n * SECTOR_BYTES,
            },
            n if n == count => Step::PayloadFlush,
            n if n == count + 1 => Step::Header { sector: base },
            n if n == count + 2 => Step::HeaderFlush,
            _ => Step::Done,
        }
    }
    /// Call only after the matching real device completion was checked.
    pub fn complete(&mut self, step: Step) -> Result<(), Error> {
        if self.step() != step || step == Step::Done {
            return Err(Error::State);
        }
        self.completed += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{vec, vec::Vec};

    fn read_headers(disk: &[u8]) -> ([Option<Header>; 2], [bool; 2]) {
        let mut headers = [None; 2];
        let mut blank = [false; 2];
        for (slot, h) in headers.iter_mut().enumerate() {
            let at = slot * SLOT_SECTORS as usize * 512;
            let sector: &[u8; 512] = disk[at..at + 512].try_into().unwrap();
            blank[slot] = sector.iter().all(|b| *b == 0);
            *h = Header::decode(sector).ok();
        }
        (headers, blank)
    }
    fn recover(disk: &[u8]) -> Option<(usize, Header, Vec<u8>)> {
        let (headers, blank) = read_headers(disk);
        let Choice::Candidate { slot, header } = classify(headers, blank) else {
            return None;
        };
        let at = (slot * SLOT_SECTORS as usize + 1) * 512;
        if header.verify(&disk[at..at + header.length]).is_err() {
            return None;
        }
        Some((slot, header, disk[at..at + header.length].to_vec()))
    }
    fn apply(c: &mut Commit, data: &[u8], volatile: &mut [u8], stable: &mut [u8]) {
        let step = c.step();
        match step {
            Step::Payload { sector, offset } => {
                let n = (data.len() - offset).min(512);
                let at = sector as usize * 512;
                volatile[at..at + 512].fill(0);
                volatile[at..at + n].copy_from_slice(&data[offset..offset + n]);
            }
            Step::Header { sector } => volatile[sector as usize * 512..(sector as usize + 1) * 512]
                .copy_from_slice(&c.header.encode()),
            Step::PayloadFlush | Step::HeaderFlush => stable.copy_from_slice(volatile),
            Step::Done => panic!("completed transaction"),
        }
        c.complete(step).unwrap();
    }
    #[test]
    fn every_crash_point_retains_last_durable_snapshot() {
        let mut old = vec![0; REQUIRED_SECTORS as usize * 512];
        let mut volatile = old.clone();
        let first = vec![0x31; 777];
        let mut c = Commit::new(None, &first).unwrap();
        while c.step() != Step::Done {
            apply(&mut c, &first, &mut volatile, &mut old);
        }
        let current = (c.slot, c.header);
        let next = vec![0xab; 1301];
        for crash_after in 0..=6 {
            let mut stable = old.clone();
            let mut volatile = stable.clone();
            let mut c = Commit::new(Some(current), &next).unwrap();
            for _ in 0..crash_after {
                apply(&mut c, &next, &mut volatile, &mut stable);
            }
            let (_, h, data) = recover(&stable).unwrap();
            assert_eq!(
                data,
                if crash_after == 6 {
                    next.clone()
                } else {
                    first.clone()
                }
            );
            assert_eq!(h.generation, if crash_after == 6 { 2 } else { 1 });
        }
    }
    #[test]
    fn corrupt_new_payload_or_header_requires_recovery_and_overflow_fails() {
        let mut stable = vec![0; REQUIRED_SECTORS as usize * 512];
        let mut volatile = stable.clone();
        let first = [0x41; 777];
        let second = [0x42; 888];
        let mut c = Commit::new(None, &first).unwrap();
        while c.step() != Step::Done {
            apply(&mut c, &first, &mut volatile, &mut stable);
        }
        let mut c = Commit::new(Some((c.slot, c.header)), &second).unwrap();
        while c.step() != Step::Done {
            apply(&mut c, &second, &mut volatile, &mut stable);
        }
        let valid = stable.clone();
        stable[(SLOT_SECTORS as usize + 1) * 512 + 12] ^= 1;
        let (headers, blank) = read_headers(&stable);
        let selected = classify(headers, blank);
        let Choice::Candidate { slot, header } = selected else {
            panic!("newest header should be the selected candidate");
        };
        assert_eq!(slot, 1);
        let at = (slot * SLOT_SECTORS as usize + 1) * 512;
        assert_eq!(
            header.verify(&stable[at..at + header.length]),
            Err(Error::Checksum)
        );
        assert_eq!(selected.validated(false), Choice::RecoveryRequired);
        assert_eq!(recover(&stable), None);
        stable.copy_from_slice(&valid);
        stable[SLOT_SECTORS as usize * 512 + 18] ^= 1;
        let (headers, blank) = read_headers(&stable);
        assert_eq!(classify(headers, blank), Choice::RecoveryRequired);
        assert_eq!(recover(&stable), None);
        let mut h = Header::new(u64::MAX, &first).unwrap();
        assert!(matches!(
            Commit::new(Some((0, h)), &first),
            Err(Error::Exhausted)
        ));
        h.length = MAX_PAYLOAD + 1;
        assert_eq!(Header::decode(&h.encode()), Err(Error::Length));
    }

    #[test]
    fn classification_requires_provable_adjacency_or_a_blank_peer() {
        let first = Header::new(7, b"first").unwrap();
        let second = Header::new(8, b"second").unwrap();
        assert_eq!(
            classify([Some(first), Some(second)], [false, false]),
            Choice::Candidate {
                slot: 1,
                header: second
            }
        );
        assert_eq!(
            classify([Some(second), Some(first)], [false, false]),
            Choice::Candidate {
                slot: 0,
                header: second
            }
        );
        assert_eq!(
            classify([Some(first), None], [false, true]),
            Choice::Candidate {
                slot: 0,
                header: first
            }
        );
        assert_eq!(
            classify([None, Some(first)], [true, false]),
            Choice::Candidate {
                slot: 1,
                header: first
            }
        );
        assert_eq!(classify([None, None], [true, true]), Choice::Empty);

        // A non-blank invalid peer, same generation or a non-adjacent pair
        // all fail closed; none of these may pick an older slot.
        assert_eq!(
            classify([Some(first), None], [false, false]),
            Choice::RecoveryRequired
        );
        assert_eq!(
            classify([None, Some(first)], [false, false]),
            Choice::RecoveryRequired
        );
        let same = Header::new(7, b"same-generation").unwrap();
        assert_eq!(
            classify([Some(first), Some(same)], [false, false]),
            Choice::RecoveryRequired
        );
        let gap = Header::new(9, b"gap").unwrap();
        assert_eq!(
            classify([Some(first), Some(gap)], [false, false]),
            Choice::RecoveryRequired
        );
        assert_eq!(
            classify([Some(gap), Some(first)], [false, false]),
            Choice::RecoveryRequired
        );
        assert_eq!(
            classify([None, None], [false, false]),
            Choice::RecoveryRequired
        );
        // Inconsistent "blank" metadata is not trusted.
        assert_eq!(
            classify([Some(first), None], [true, true]),
            Choice::RecoveryRequired
        );
    }

    #[test]
    fn newest_payload_checksum_failure_never_selects_the_older_slot() {
        let older = Header::new(41, b"older").unwrap();
        let newer = Header::new(42, b"newer").unwrap();
        let selected = classify([Some(older), Some(newer)], [false, false]);
        assert_eq!(
            selected,
            Choice::Candidate {
                slot: 1,
                header: newer
            }
        );
        let mut damaged = *b"newer";
        damaged[0] ^= 1;
        assert_eq!(newer.verify(&damaged), Err(Error::Checksum));
        assert_eq!(selected.validated(false), Choice::RecoveryRequired);
        assert_eq!(selected.validated(true), selected);
    }
    #[test]
    fn payload_crc_matches_ieee_vectors_across_sector_boundaries() {
        let bytes: [u8; 4097] = core::array::from_fn(|i| (i * 103 + 53) as u8);
        // Independent zlib.crc32 results for these exact prefixes.
        for (length, expected) in [
            (0, 0x00000000),
            (1, 0x84b12bae),
            (255, 0x7657a253),
            (256, 0x5cca57d6),
            (511, 0x05ce144a),
            (512, 0x38d266a0),
            (513, 0x525f5a20),
            (4097, 0xe998a587),
        ] {
            assert_eq!(crc32(&bytes[..length]), expected);
        }
    }

    #[test]
    fn checksum_and_completion_order_are_strict() {
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        let mut c = Commit::new(None, b"hello").unwrap();
        assert_eq!(c.complete(Step::HeaderFlush), Err(Error::State));
        assert!(matches!(c.step(), Step::Payload { .. }));
    }
}
