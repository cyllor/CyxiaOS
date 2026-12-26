//! Fusion backend for the existing COSMIC display and input syscalls.
//! CPU0 foreground is the sole owner. IRQ handlers never access the devices.
use crate::machine::fusion::usb::Host;
use core::sync::atomic::{AtomicBool, Ordering::*};
use cyxia_arch_aarch64::timer;
use cyxia_driver_virtio::{
    Error, InputEvent,
    gpu::{HEIGHT, UpdateRect, WIDTH},
    input_buffer::{InputBuffer, KEY_BYTES, SYN_REPORT},
};
static mut USB: Option<Host> = None;
static mut EVENTS: InputBuffer = InputBuffer::new();
static mut PREVIOUS: [u8; 8] = [0; 8];
static READY: AtomicBool = AtomicBool::new(false);
static START: AtomicBool = AtomicBool::new(false);
static BLIT: AtomicBool = AtomicBool::new(false);
static VIDEO: AtomicBool = AtomicBool::new(false);

pub fn trace(line: &[u8]) -> bool {
    if line.windows(19).any(|w| w == b"CHROMIUM_DOCK_READY") {
        READY.store(true, Release);
    }
    #[cfg(feature = "fusion-chromium-internet")]
    if VIDEO.load(Acquire)
        && [
            b"V5_TRAP".as_slice(),
            b"V5_BT ",
            b"V5_NATIVE_DENIED",
            b"V5_NATIVE_INPUT",
            b"V5_NATIVE_RANGE",
            b"V5_JIT_",
            b"V5_GC_DISCARD",
            b"V5_EXIT_BY",
            b"V5_ROLE_EXIT",
            b"V5_ROLE_ISOLATED",
            b"V5_ROLE_REFUSED",
            b"V5_ROLE_DENIED",
            b"V5_ROLE_COMMIT",
            b"V5_NET_FAIL",
            b"V5_FORK_SENT",
            b"V5_FORK_RECEIVED",
            b"V5_FORK_ERROR",
            b"V5_IPC_",
            b"V5_OBSERVATION_END",
            b"MMAP_DENIED",
            b"V5_WL_DENY",
            b"V5_WL_PREFIX",
            b"V5_WL_BATCH",
            b"V5_WL_CANVAS",
            b"V5_WL_EOF",
            b"V5_WL_RECOVERY",
            b"V5_WL_DISPLAY_ERR",
            b"V5_WL_SIZE",
            b"V5_WL_CLOSE",
            b"V5_WL_REQUEST",
            b"V5_WL_TRACE_STOP",
            b"V5_SIGNAL",
            b"V5_FAULT",
            b"V5_PAGE_ERR",
            b"V5_PEAK_",
            b"V5_VM_FAIL",
            b"V5_VM_COMPACT",
            b"V5_STREAM_ERRNO",
            b"V5_RESOURCE_ERR",
            b"V5_FAILED_BY",
            b"CHROMIUM_DOCK_ACTIVATE",
            b"V5_SESSION_START",
            b"V5_SESSION_END",
            b"V5_ARG_REFUSED",
            b"V5_MEMFD_ERROR",
            b"V5_MEMFD_GROW",
            b"V5_PIN_FULL",
            b"V5_PRIVATE_FULL",
            b"V5_POOL_",
            b"V5_RESIZE_ERR",
            b"Chromium test finished.",
        ]
        .iter()
        .any(|tag| line.starts_with(tag))
    {
        // Hold the last fault until F8. Direct console drawing would tear
        // when COSMIC repaints only the rectangle vacated by the window.
        overlay::remember(line);
        return false;
    }
    !VIDEO.load(Acquire) || line.starts_with(b"FAIL") || line.starts_with(b"V5_STOP")
}
pub fn launch_requested() -> bool {
    READY.load(Acquire) && START.swap(false, AcqRel)
}
pub struct Startup {
    step: usize,
    since: u64,
}
impl Startup {
    pub fn new() -> Self {
        Self {
            step: 0,
            since: timer::ticks(),
        }
    }
    pub fn next(&mut self) -> Option<&'static [u8]> {
        let cmds: &[&[u8]] = &[
            b"posix exec dbus-daemon\r",
            b"posix exec cyxia-nm-shim\r",
            b"posix exec cosmic-session\r",
        ];
        let c = *cmds.get(self.step)?;
        if self.step != 0 && timer::ticks() - self.since < timer::frequency() {
            return None;
        }
        self.step += 1;
        self.since = timer::ticks();
        Some(c)
    }
}
pub fn init(_: &cyxia_contracts::BootInfo) {
    match Host::start() {
        Ok(mut h) => {
            // COSMIC starts the pointer at (0, 0). Translate absolute HID
            // coordinates to deltas from that same origin.
            h.x = 0;
            h.y = 0;
            unsafe { *core::ptr::addr_of_mut!(USB) = Some(h) };
            crate::log(b"Fusion HID ready");
        }
        Err(e) => {
            crate::log(b"Fusion USB failed");
            crate::hex(e as u64);
        }
    }
}
#[cfg(feature = "fusion-e1000e")]
mod overlay {
    use super::*;
    // CPU0 foreground, same ownership as the USB and GOP drivers.
    static SHOWN: AtomicBool = AtomicBool::new(false);
    const LINES: usize = 24;
    const HEIGHT: usize = 28 + LINES * 24;
    const _: () = assert!(HEIGHT + 40 <= cyxia_driver_virtio::gpu::HEIGHT);
    static mut BACK: [u32; WIDTH * HEIGHT] = [0; WIDTH * HEIGHT];
    static mut NOTES: [[u8; 96]; LINES] = [[0; 96]; LINES];
    static ROWS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    static VISIBLE_ROWS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

    #[cfg(feature = "fusion-chromium-internet")]
    pub(super) fn remember(line: &[u8]) {
        // Only foreground V5 messages are recorded, never IRQ diagnostics.
        let notes = unsafe { &mut *core::ptr::addr_of_mut!(NOTES) };
        let mut row = ROWS.load(Relaxed);
        // Keep one sample per failure category for the current session.
        // A trap backtrace and renderer teardown alone can fill the ring.
        if line.starts_with(b"V5_SESSION_START ") {
            row = 0;
        }
        // Repeated writes to a full diagnostic sink must not push the
        // preceding error out of the overlay. Preserve distinct failures.
        if row > 0 && line.starts_with(b"V5_RESOURCE_ERR ") && line.len() < 96 {
            let last = &notes[row - 1];
            if last.starts_with(line) && last[line.len()] == 0 {
                return;
            }
        }
        const KEEP: &[&[u8]] = &[
            b"MMAP_DENIED_PID_",
            b"MMAP_DENIED_USED_",
            b"MMAP_DENIED_POOL_",
            b"MMAP_DENIED_ALIAS_NEED_",
            b"MMAP_DENIED_ALIAS_GAP ",
            b"V5_MEMFD_ERROR ",
            b"V5_RESIZE_ERR ",
            b"V5_PIN_FULL ",
            b"V5_WL_EOF ",
            b"V5_WL_RECOVERY ",
            b"V5_WL_DISPLAY_ERR ",
            b"V5_WL_DENY ",
            b"V5_WL_PREFIX ",
            b"V5_WL_BATCH1 ",
            b"V5_WL_BATCH2 ",
            b"V5_WL_BATCH3 ",
            b"V5_WL_CANVAS ",
            b"V5_WL_TRACE_STOP ",
            b"V5_ROLE_ISOLATED ",
        ];
        let replace = KEEP
            .iter()
            .find(|tag| line.starts_with(tag))
            .and_then(|tag| notes[..row].iter().position(|n| n.starts_with(tag)));
        if let Some(i) = replace {
            notes[i..row].rotate_left(1);
            row -= 1;
        } else if row == notes.len() {
            let i = notes
                .iter()
                .position(|n| !KEEP.iter().any(|tag| n.starts_with(tag)))
                .unwrap_or(0);
            notes[i..].rotate_left(1);
        }
        let dst = &mut notes[row.min(LINES - 1)];
        dst.fill(0);
        let n = line.len().min(dst.len());
        dst[..n].copy_from_slice(&line[..n]);
        ROWS.store((row + 1).min(LINES), Relaxed);
    }

    pub(super) fn save_row(y: usize, x: usize, src: &[u32]) -> bool {
        if !SHOWN.load(Relaxed) || !(40..68 + 24 * VISIBLE_ROWS.load(Relaxed)).contains(&y) {
            return false;
        }
        // SAFETY: UpdateRect has validated the row extent.
        unsafe {
            let start = (y - 40) * WIDTH + x;
            (&mut *core::ptr::addr_of_mut!(BACK))[start..start + src.len()].copy_from_slice(src);
        }
        true
    }
    pub(super) fn toggle() {
        let hide = SHOWN.fetch_xor(true, Relaxed);
        if !hide {
            VISIBLE_ROWS.store(ROWS.load(Relaxed), Relaxed);
        }
        let rows = VISIBLE_ROWS.load(Relaxed);
        // SAFETY: the bounded rows are wholly inside the fixed GOP mapping.
        unsafe {
            let fb = ((crate::HIGH + 0x10000000) as *mut u32).add(40 * WIDTH);
            for (i, pixel) in (&mut *core::ptr::addr_of_mut!(BACK))[..WIDTH * (28 + 24 * rows)]
                .iter_mut()
                .enumerate()
            {
                if hide {
                    fb.add(i).write_volatile(*pixel);
                } else {
                    *pixel = fb.add(i).read_volatile();
                }
            }
        }
        if !hide {
            crate::machine::fusion::network_info(unsafe {
                &(&*core::ptr::addr_of!(NOTES))[..rows]
            });
        }
    }
}

pub fn begin_blit(
    _: u32,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    pixels: &[u32],
) -> Result<(), Error> {
    UpdateRect::new(x, y, w, h)?;
    if w * h != pixels.len() || pixels.len() > cyxia_ai_runtime::display_policy::MAX_PIXELS {
        return Err(Error::Address);
    }
    if BLIT.swap(true, AcqRel) {
        return Err(Error::Busy);
    }
    VIDEO.store(true, Release);
    let base = (crate::HIGH + 0x10000000) as *mut u32;
    for (row, src) in pixels.chunks_exact(w).enumerate() {
        #[cfg(feature = "fusion-e1000e")]
        if overlay::save_row(y + row, x, src) {
            continue;
        }
        // SAFETY: the GOP mapping is pinned, device memory, BGRX with stride 1024.
        let dest = unsafe { base.add((y + row) * WIDTH + x) };
        for (i, &v) in src.iter().enumerate() {
            unsafe { dest.add(i).write_volatile(v) }
        }
    }
    unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
    Ok(())
}
pub fn poll_blit() -> Option<Result<(), Error>> {
    BLIT.swap(false, AcqRel).then_some(Ok(()))
}
pub fn ai_status(out: &mut impl core::fmt::Write) {
    let _ = writeln!(out, "Fusion GOP 1024x768");
}
pub fn info() -> Result<(u32, u32), Error> {
    Ok((WIDTH as u32, HEIGHT as u32))
}
pub fn read_events(out: &mut [InputEvent]) -> Result<usize, Error> {
    unsafe { (&mut *core::ptr::addr_of_mut!(EVENTS)).read(out) }
}
pub fn key_state(out: &mut [u8; KEY_BYTES]) {
    unsafe { (&*core::ptr::addr_of!(EVENTS)).key_state(out) }
}
fn linux_key(k: u8) -> u16 {
    match k {
        4..=29 => [
            30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20, 22, 47,
            17, 45, 21, 44,
        ][(k - 4) as usize],
        30..=39 => k as u16 - 28,
        40..=57 => [
            28, 1, 14, 15, 57, 12, 13, 26, 27, 43, 86, 39, 40, 41, 51, 52, 53, 58,
        ][(k - 40) as usize],
        #[cfg(feature = "fusion-e1000e")]
        65 => 0,
        58..=67 => k as u16 + 1,
        68 => 87,
        69 => 88,
        73..=82 => [110, 102, 104, 111, 107, 109, 106, 105, 108, 103][(k - 73) as usize],
        _ => 0,
    }
}
pub fn poll() {
    let Some(h) = (unsafe { &mut *core::ptr::addr_of_mut!(USB) }).as_mut() else {
        return;
    };
    let (x, y, down) = (h.x, h.y, h.down);
    let key = h.poll() as u8;
    #[cfg(feature = "fusion-e1000e")]
    if key == 65 {
        overlay::toggle();
    }
    if key == 61 {
        START.store(true, Release)
    }
    let events = unsafe { &mut *core::ptr::addr_of_mut!(EVENTS) };
    if (x, y, down) != (h.x, h.y, h.down) || h.wheel != [0, 0] {
        for (kind, code, value) in [
            (2, 0, h.x as i32 - x as i32),
            (2, 1, h.y as i32 - y as i32),
            (1, 272, h.down as i32),
            // COSMIC converts evdev wheel detents to Wayland v120 units.
            (2, 8, i32::from(h.wheel[0])),
            (2, 6, i32::from(h.wheel[1])),
        ] {
            if (kind == 2 && value != 0) || (kind == 1 && h.down != down) {
                let _ = events.push(1, InputEvent { kind, code, value });
            }
        }
        let _ = events.push(1, SYN_REPORT);
    }
    let prev = unsafe { &mut *core::ptr::addr_of_mut!(PREVIOUS) };
    let new = &h.last_report;
    if prev == new {
        return;
    }
    for (i, code) in [29, 42, 56, 125, 97, 54, 100, 126].into_iter().enumerate() {
        if (prev[0] ^ new[0]) & (1 << i) != 0 {
            let _ = events.push(
                0,
                InputEvent {
                    kind: 1,
                    code,
                    value: ((new[0] >> i) & 1) as i32,
                },
            );
        }
    }
    for (a, b, value) in [(&prev[2..], &new[2..], 0), (&new[2..], &prev[2..], 1)] {
        for &k in a {
            let code = linux_key(k);
            if code != 0 && !b.contains(&k) {
                let _ = events.push(
                    0,
                    InputEvent {
                        kind: 1,
                        code,
                        value,
                    },
                );
            }
        }
    }
    *prev = *new;
    let _ = events.push(0, SYN_REPORT);
}
