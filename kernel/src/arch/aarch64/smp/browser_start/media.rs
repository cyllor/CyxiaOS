//! Read-only, independently hashed file pages. The public RFC 8032 test
//! signature does not grant trust. An exact root is also pinned in the kernel.
use super::*;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

#[cfg(feature = "v0303-browser-wayland-selftest")]
#[cfg_attr(
    all(
        feature = "v0303-desktop-chrome-selftest",
        feature = "v0303-cosmic-net-internet"
    ),
    path = "chrome_internet_medium.rs"
)]
#[cfg_attr(
    all(
        feature = "v0303-browser-wayland-chrome-selftest",
        not(all(
            feature = "v0303-desktop-chrome-selftest",
            feature = "v0303-cosmic-net-internet"
        ))
    ),
    path = "chrome_medium.rs"
)]
#[cfg_attr(
    not(feature = "v0303-browser-wayland-chrome-selftest"),
    path = "wayland_medium.rs"
)]
mod profile;
#[cfg(feature = "v0303-browser-wayland-selftest")]
pub(super) use profile::{ELFS, FILES, PAGES};
#[cfg(feature = "v0303-browser-wayland-selftest")]
use profile::{PAYLOAD, ROOT};
#[cfg(not(feature = "v0303-browser-wayland-selftest"))]
const ROOT: [u8; 32] = [
    0x1c, 0xf2, 0xd6, 0x02, 0x55, 0xe8, 0xba, 0x12, 0x71, 0x37, 0x40, 0x07, 0x29, 0xcc, 0x3e, 0xe1,
    0x72, 0x47, 0xe8, 0xd0, 0x18, 0x36, 0x08, 0x7f, 0x56, 0xc8, 0x0c, 0xbb, 0x37, 0x63, 0x97, 0xff,
];
const PUBLIC: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
#[cfg(not(feature = "v0303-browser-wayland-selftest"))]
pub(super) const FILES: usize = 5334;
#[cfg(not(feature = "v0303-browser-wayland-selftest"))]
pub(super) const ELFS: usize = 95;
#[cfg(not(feature = "v0303-browser-wayland-selftest"))]
pub(super) const PAGES: usize = 213224;
#[cfg(not(feature = "v0303-browser-wayland-selftest"))]
const PAYLOAD: usize = 8196096;
const HASHES: usize = 4096 + FILES * 256;
const LEN: usize = PAYLOAD + PAGES * 4096;
const _: () = assert!(LEN as u64 <= END - MEDIA && HASHES + PAGES * 32 <= PAYLOAD);

pub(super) struct Media {
    bytes: &'static [u8],
    valid: [u8; PAGES.div_ceil(8)],
    pub(super) verified: usize,
    pub(super) corrupt: bool,
}
fn word(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes(b[p..p + 8].try_into().unwrap())
}
impl Media {
    pub(super) fn manifest(&self) -> [u8; 32] {
        ROOT
    }
    pub(super) fn open() -> Result<Self> {
        // The complete RAM range is reserved, immutable and XN before borrowing.
        let b = unsafe { core::slice::from_raw_parts((HIGH + MEDIA) as *const u8, LEN) };
        if Sha256::digest(&b[..4096])[..] != ROOT {
            return Err(-1);
        }
        let key = VerifyingKey::from_bytes(&PUBLIC).map_err(|_| -2i64)?;
        key.verify_strict(
            &b[..128],
            &Signature::from_bytes(b[128..192].try_into().unwrap()),
        )
        .map_err(|_| -3i64)?;
        if &b[..8] != b"CYXSTART"
            || word(b, 24) != PAYLOAD as u64
            || Sha256::digest(&b[4096..PAYLOAD])[..] != b[72..104]
        {
            return Err(-4);
        }
        let s = Self {
            bytes: b,
            valid: [0; PAGES.div_ceil(8)],
            verified: 0,
            corrupt: false,
        };
        for i in 0..FILES {
            let row = s.row(i);
            if word(row, 0)
                .checked_add(word(row, 8))
                .is_none_or(|end| end > word(b, 32))
                || word(b, 32) > (PAGES * 4096) as u64
                || row[16] != u8::from(i < ELFS)
                || !(1..=192).contains(&row[20])
            {
                return Err(-5);
            }
        }
        Ok(s)
    }
    fn row(&self, i: usize) -> &'static [u8] {
        assert!(i < FILES);
        &self.bytes[4096 + 256 * i..4096 + 256 * (i + 1)]
    }
    pub(super) fn name(&self, i: usize) -> &'static [u8] {
        let row = self.row(i);
        &row[64..64 + row[20] as usize]
    }
    pub(super) fn size(&self, i: usize) -> u64 {
        word(self.row(i), 8)
    }
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pub(super) fn snapshot(&self) -> Result<Snapshot> {
        Snapshot::select((ELFS..FILES).map(|i| (self.name(i), self.size(i))))
    }
    pub(super) fn read(&mut self, i: usize, off: u64, len: usize) -> Result<&'static [u8]> {
        if i >= FILES || off.checked_add(len as u64).is_none_or(|n| n > self.size(i)) {
            return Err(-5);
        }
        let a = (word(self.row(i), 0) + off) as usize;
        let end = a + len;
        for p in a / 4096..end.div_ceil(4096) {
            let mask = 1u8 << (p % 8);
            if self.valid[p / 8] & mask == 0 {
                let at = PAYLOAD + p * 4096;
                if Sha256::digest(&self.bytes[at..at + 4096])[..]
                    != self.bytes[HASHES + 32 * p..HASHES + 32 * (p + 1)]
                {
                    self.corrupt = true;
                    report("V5_CORRUPT", i as u64, off, p as u64);
                    return Err(-5);
                }
                self.valid[p / 8] |= mask;
                self.verified += 1;
            }
        }
        Ok(&self.bytes[PAYLOAD + a..PAYLOAD + end])
    }
    pub(super) fn plan(&mut self, i: usize, bias: u64) -> Result<paged::Plan<Region>> {
        if i >= ELFS {
            return Err(-13);
        }
        let p = Region {
            address: bias,
            size: 512 << 20,
        };
        let mut src = Source(self, i);
        match i {
            0 => paged::parse_dynamic_executable(&mut src, ImageAbi::Aarch64, p, bias),
            1 => paged::parse_interpreter(&mut src, ImageAbi::Aarch64, p, bias),
            _ => paged::parse_shared_library(&mut src, ImageAbi::Aarch64, p, bias),
        }
        .map_err(|_| -8)
    }
}

struct Source<'a>(&'a mut Media, usize);
impl paged::Source for Source<'_> {
    fn identity(&self) -> paged::Identity {
        paged::Identity {
            digest: self.0.row(self.1)[24..56].try_into().unwrap(),
            generation: 1,
            bytes: self.0.size(self.1),
        }
    }
    fn read_exact_at(
        &mut self,
        off: u64,
        out: &mut [u8],
    ) -> core::result::Result<(), paged::ReadError> {
        out.copy_from_slice(
            self.0
                .read(self.1, off, out.len())
                .map_err(|_| paged::ReadError::Io)?,
        );
        Ok(())
    }
}
