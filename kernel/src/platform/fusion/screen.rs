//! BGRX, 1024 x 768, mapped NX. Only the foreground CPU draws.
//! The firmware loader places the glyph masks in the reserved first 2 MiB.
use crate::HIGH;
use core::sync::atomic::{AtomicUsize, Ordering};
use cyxia_contracts::PlatformError;
const BG: u32 = 0x0c182c;
const PANEL: u32 = 0x152641;
const WHITE: u32 = 0xe2ecff;
const MINT: u32 = 0x68e4ce;
const DIM: u32 = 0x9eb5d4;
static LINE: AtomicUsize = AtomicUsize::new(0);
fn pixel(x: usize, y: usize, c: u32) {
    if x < 1024 && y < 768 {
        // SAFETY: the bootstrap maps exactly these 768 framebuffer pages.
        unsafe {
            ((HIGH + 0x1000_0000) as *mut u32)
                .add(y * 1024 + x)
                .write_volatile(c)
        }
    }
}
fn rect(x: usize, y: usize, w: usize, h: usize, c: u32) {
    for row in y..y + h {
        for col in x..x + w {
            pixel(col, row, c)
        }
    }
}
fn text(mut x: usize, y: usize, s: &[u8], fg: u32, bg: u32) {
    for &b in s {
        if !(32..127).contains(&b) || x > 1000 {
            continue;
        }
        // SAFETY: 95 fixed size glyphs, generated at image build time.
        let mask = unsafe {
            core::slice::from_raw_parts(
                ((HIGH + cyxia_platform_virt::RAM_BASE) as *const u8)
                    .add((b - 32) as usize * 577 + 1),
                576,
            )
        };
        for j in 0..24 {
            for i in 0..11 {
                let a = u32::from(mask[j * 24 + i]);
                let mut c = 0;
                for sh in [0, 8, 16] {
                    c |= ((((fg >> sh) & 255) * a + ((bg >> sh) & 255) * (255 - a)) / 255) << sh;
                }
                pixel(x + i, y + j, c)
            }
        }
        x += 10
    }
}
pub(super) fn init() {
    rect(0, 0, 1024, 768, BG);
    rect(48, 56, 6, 24, MINT);
    text(70, 55, b"CyxiaOS    /    Native kernel", WHITE, BG);
    text(750, 55, b"VMware Fusion   ARM64", DIM, BG);
    rect(48, 125, 928, 110, PANEL);
    text(72, 145, b"PROCESSOR", DIM, PANEL);
    text(72, 185, b"1 vCPU   EL1", WHITE, PANEL);
    text(346, 145, b"KERNEL MEMORY", DIM, PANEL);
    #[cfg(not(feature = "fusion-cosmic"))]
    text(346, 185, b"256 MiB", WHITE, PANEL);
    #[cfg(feature = "fusion-cosmic")]
    text(346, 185, b"2048 MiB", WHITE, PANEL);
    #[cfg(not(feature = "fusion-cosmic"))]
    text(636, 145, b"TIMER INTERRUPTS", DIM, PANEL);
    #[cfg(feature = "fusion-cosmic")]
    text(636, 145, b"SESSION", DIM, PANEL);
    #[cfg(not(feature = "fusion-cosmic"))]
    text(636, 185, b"Waiting for PPI 27", WHITE, PANEL);
    #[cfg(all(feature = "fusion-cosmic", not(feature = "fusion-e1000e")))]
    text(636, 185, b"COSMIC / offline", WHITE, PANEL);
    #[cfg(feature = "fusion-e1000e")]
    text(636, 185, b"COSMIC / F8 Network", WHITE, PANEL);
    text(48, 280, b"BOOT LOG", MINT, BG);
    #[cfg(feature = "fusion-cosmic")]
    text(
        48,
        692,
        b"Chromium 158   /   Select the blue dock icon or press F4 after startup",
        DIM,
        PANEL,
    );
    #[cfg(not(feature = "fusion-cosmic"))]
    text(
        48,
        692,
        b"Read-only kernel console    /    No keyboard or pointer driver loaded",
        DIM,
        BG,
    );
}
pub(crate) fn log(s: &[u8]) {
    let y = 323 + LINE.fetch_add(1, Ordering::Relaxed) % 9 * 36;
    rect(48, y, 928, 24, BG);
    text(48, y, s, WHITE, BG);
}
pub(crate) struct Console {
    frame: [u8; 128],
    used: usize,
    last: u64,
}
impl Console {
    pub(crate) fn new() -> Self {
        Self {
            frame: [0; 128],
            used: 0,
            last: 0,
        }
    }
    pub(crate) fn tick(&mut self, irqs: u64) {
        if self.last != 0 && irqs.wrapping_sub(self.last) < 250 {
            return;
        }
        self.last = irqs;
        let mut n = irqs;
        let mut digits = [b' '; 20];
        for d in digits.iter_mut().rev() {
            *d = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        let first = digits.iter().position(|d| *d != b' ').unwrap_or(0);
        digits.rotate_left(first);
        text(636, 185, &digits, MINT, PANEL)
    }
    pub(crate) fn try_read(&mut self) -> Result<Option<u8>, PlatformError> {
        Ok(None)
    }
    pub(crate) fn try_write_before(
        &mut self,
        data: &[u8],
        mut permitted: impl FnMut() -> bool,
    ) -> usize {
        let mut count = 0;
        for &b in data.iter().take(64) {
            if !permitted() || !permitted() {
                break;
            }
            self.frame[self.used] = b;
            self.used += 1;
            count += 1;
            if self.used >= 8 {
                let n = u16::from_le_bytes([self.frame[6], self.frame[7]]) as usize;
                if n > 96 {
                    self.used = 0;
                    break;
                }
                if self.used == 28 + n {
                    let end = 24 + n;
                    if &self.frame[..4] == b"CYX1"
                        && cyxia_contracts::transport::crc32(&self.frame[..end]).to_le_bytes()
                            == self.frame[end..end + 4]
                    {
                        log(&self.frame[24..end]);
                    }
                    self.used = 0;
                }
            }
        }
        count
    }
}

#[cfg(feature = "fusion-e1000e")]
pub(crate) fn network_info(notes: &[[u8; 96]]) {
    use crate::network::state;
    let mut line = [0; state::V1_MAX_BYTES];
    let n = state::snapshot_v1().encode_v1(&mut line);
    let info = line[..n]
        .strip_prefix(b"CYXIA_NET v1 stack=ready ")
        .unwrap_or(&line[..n]);
    let end = info
        .windows(11)
        .position(|part| part == b" endpoints=")
        .unwrap_or(info.len());
    rect(0, 40, 1024, 28 + notes.len() * 24, BG);
    for (i, line) in notes.iter().enumerate() {
        text(10, 68 + 24 * i, line, WHITE, BG);
    }
    text(10, 42, &info[..end], MINT, BG);
}
