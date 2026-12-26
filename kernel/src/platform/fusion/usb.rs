//! Polled VMware xHCI. Directly connected virtual HID devices only.
//! One outstanding command or control TD during discovery. After discovery
//! each accepted endpoint holds at most one interrupt IN transfer.
use super::io::*;
use cyxia_arch_aarch64::timer;
const SLOTS: usize = 4;
const STRIDE: usize = 8;
static mut DMA: Pages<{ 4 + SLOTS * STRIDE }> = Pages([[0; 4096]; 4 + SLOTS * STRIDE]);
fn page(n: usize) -> usize {
    assert!(n < 4 + SLOTS * STRIDE);
    core::ptr::addr_of_mut!(DMA) as usize + n * 4096
}
fn slot(s: usize) -> usize {
    4 + (s - 1) * STRIDE
}
#[derive(Clone, Copy, Default)]
struct Ring {
    page: usize,
    next: usize,
    flip: bool,
}
impl Ring {
    fn new(page: usize) -> Self {
        Self {
            page,
            ..Self::default()
        }
    }
    fn push(&mut self, data: u64, size: u32, flags: u32) -> u64 {
        let base = page(self.page);
        let p = base + self.next * 16;
        let cycle = (!self.flip) as u32;
        put64(p, data);
        write(p + 8, size);
        barrier();
        write(p + 12, flags | cycle);
        self.next += 1;
        if self.next == 255 {
            put64(p + 16, pa(base));
            barrier();
            write(p + 28, (6 << 10) | 2 | cycle);
            self.next = 0;
            self.flip = !self.flip;
        }
        pa(base) + (p - base) as u64
    }
}
#[derive(Clone, Copy, Default)]
struct Pipe {
    s: usize,
    dci: u32,
    ring: Ring,
    buf: usize,
    token: u64,
    keyboard: bool,
}
pub(crate) struct Host {
    base: usize,
    db: usize,
    intr: usize,
    cmd: Ring,
    ev: usize,
    flip: bool,
    pipes: [Pipe; 3],
    // Keyboard, absolute pointer, relative pointer, in that order.
    pub devices: u8,
    pub x: u16,
    pub y: u16,
    pub down: bool,
    // Signed vertical Wheel and horizontal AC Pan detents, for one poll only.
    pub wheel: [i8; 2],
    keys: [u8; 6],
    #[cfg(feature = "fusion-cosmic")]
    pub last_report: [u8; 8],
}
impl Host {
    fn event(&mut self) -> Option<[u32; 4]> {
        let p = page(2) + self.ev * 16;
        let flags = read(p + 12);
        if flags & 1 == u32::from(self.flip) {
            return None;
        }
        barrier();
        let result = [read(p), read(p + 4), read(p + 8), flags];
        self.ev += 1;
        if self.ev == 256 {
            self.ev = 0;
            self.flip = !self.flip
        }
        barrier();
        put64(self.intr + 24, pa(page(2)) + self.ev as u64 * 16 + 8);
        Some(result)
    }
    fn ring(&self, s: usize, dci: u32) {
        barrier();
        write(self.db + s * 4, dci)
    }
    fn complete(&mut self, kind: u32, token: u64) -> Result<[u32; 4], u32> {
        let until = timeout(300);
        while timer::ticks() < until {
            if let Some(e) = self.event() {
                let ty = (e[3] >> 10) & 63;
                if ty == 34 {
                    continue;
                }
                if ty != kind || (e[0] as u64 | (e[1] as u64) << 32) != token {
                    return Err(0x30000000 | ty);
                }
                if e[2] >> 24 != 1 {
                    return Err(0x31000000 | (kind << 8) | (e[2] >> 24));
                }
                return Ok(e);
            }
        }
        Err(0x32000000 | kind)
    }
    fn command(&mut self, addr: u64, kind: u32, s: usize) -> Result<usize, u32> {
        let token = self.cmd.push(addr, 0, (kind << 10) | ((s as u32) << 24));
        self.ring(0, 0);
        let e = self.complete(33, token).map_err(|err| err | (kind << 16))?;
        let id = (e[3] >> 24) as usize;
        if !(1..=SLOTS).contains(&id) || (s != 0 && s != id) {
            return Err(0x33000000);
        }
        Ok(id)
    }
    fn control(&mut self, s: usize, ring: &mut Ring, req: u32, n: u16) -> Result<(), u32> {
        let buf = page(slot(s) + 3);
        let trt = if n != 0 { 3 << 16 } else { 0 };
        ring.push(req as u64 | ((n as u64) << 48), 8, (2 << 10) | 64 | trt);
        if n != 0 {
            ring.push(pa(buf), n as u32, (3 << 10) | (1 << 16));
        }
        let last = ring.push(0, 0, (4 << 10) | 32 | if n == 0 { 1 << 16 } else { 0 });
        self.ring(s, 1);
        self.complete(32, last)?;
        Ok(())
    }
    fn configure(&mut self, port: usize) -> Result<(), u32> {
        let reg = self.base + 0x420 + 16 * port;
        if read(reg) & 1 == 0 {
            return Ok(());
        }
        write(reg, 0x210);
        wait(reg, 19, 3)?;
        let speed = (read(reg) >> 10) & 15;
        if !matches!(speed, 1 | 2) {
            return Ok(());
        }
        let s = self.command(0, 9, 0)?;
        let i = slot(s);
        let out = page(i);
        let input = page(i + 1);
        let mut ep0 = Ring::new(i + 2);
        put64(page(0) + 8 * s, pa(out));
        write(input + 4, 3);
        write(input + 32, (1 << 27) | (speed << 20));
        write(input + 36, ((port + 1) as u32) << 16);
        write(input + 68, (8 << 16) | (4 << 3) | 6);
        put64(input + 72, pa(page(i + 2)) | 1);
        write(input + 80, 8);
        self.command(pa(input), 11, s)?;
        let data = page(i + 3);
        self.control(s, &mut ep0, 0x01000680, 18)?;
        let id = read(data + 8);
        let keyboard = match id {
            0x0006_0e0f => true,
            0x0003_0e0f => false,
            _ => return Ok(()),
        };
        let index = usize::from(!keyboard);
        if self.pipes[index].s != 0 {
            return Ok(());
        }
        self.control(s, &mut ep0, 0x02000680, 9)?;
        let len = read(data) >> 16;
        if !(9..=256).contains(&len) {
            return Err(0x41000000);
        }
        self.control(s, &mut ep0, 0x02000680, len as u16)?;
        let byte = |j: usize| unsafe { ((data + j) as *const u8).read_volatile() };
        let mut j = 9;
        // The Fusion mouse exposes two independent interrupt IN pipes.
        // Interface 0 carries absolute reports, interface 1 relative reports.
        // A button transition need not arrive on the pipe that moved the cursor.
        let mut interface = None;
        let mut intervals = [0u8; 2];
        while j + 2 <= len as usize {
            let l = byte(j) as usize;
            if l < 2 || j + l > len as usize {
                return Err(0x41000001);
            }
            match byte(j + 1) {
                4 => {
                    interface = None;
                    if l >= 9 && byte(j + 3) == 0 && byte(j + 5) == 3 {
                        let number = byte(j + 2) as usize;
                        if number == 0 || (!keyboard && number == 1) {
                            interface = Some(number);
                        }
                    }
                }
                5 if l >= 7 && byte(j + 3) & 3 == 3 && byte(j + 4) == 8 && byte(j + 5) == 0 => {
                    if let Some(k) = interface {
                        if byte(j + 2) == 0x81 + k as u8 {
                            intervals[k] = byte(j + 6);
                        }
                    }
                }
                _ => (),
            }
            j += l;
        }
        if intervals[0] == 0 {
            return Err(0x42000000 | index as u32);
        }
        let config = byte(5) as u32;
        let mut add = 1;
        let mut last = 0;
        for (k, interval) in intervals.into_iter().enumerate() {
            if interval == 0 {
                continue;
            }
            let dci = 3 + 2 * k as u32;
            let ring = i + 4 + 2 * k;
            add |= 1 << dci;
            last = dci;
            let ctx = input + 32 * (1 + dci as usize);
            write(ctx, (interval.ilog2() + 3) << 16);
            write(ctx + 4, (8 << 16) | (7 << 3) | 6);
            put64(ctx + 8, pa(page(ring)) | 1);
            write(ctx + 16, 8 | (8 << 16));
            self.pipes[index + k] = Pipe {
                s,
                dci,
                ring: Ring::new(ring),
                buf: page(ring + 1),
                token: 0,
                keyboard,
            };
            self.devices |= 1 << (index + k);
        }
        write(input + 4, add);
        write(input + 32, (read(out) & 0x07ffffff) | (last << 27));
        write(input + 36, read(out + 4));
        self.command(pa(input), 12, s)?;
        self.control(s, &mut ep0, 0x900 | (config << 16), 0)?;
        if keyboard {
            self.control(s, &mut ep0, 0xb21, 0)?
        }
        Ok(())
    }
    fn submit(&mut self, index: usize) {
        let pipe = &mut self.pipes[index];
        pipe.token = pipe.ring.push(pa(pipe.buf), 8, (1 << 10) | 32 | (1 << 2));
        let (s, dci) = (pipe.s, pipe.dci);
        self.ring(s, dci)
    }
    pub(crate) fn start() -> Result<Self, u32> {
        let base = pci(2, 0x077a15ad, 0x0c0330, 0x3fd00000)?;
        if read(base) & 255 != 32 {
            disable_master(2);
            return Err(0x40000000);
        }
        let result = Self::initialize(base);
        if result.is_err() {
            // Keep every page pinned even if halt cannot be confirmed.
            write(base + 32, 0);
            let _ = wait(base + 36, 1, 1);
            disable_master(2);
        }
        result
    }
    pub(super) fn stop(&mut self) {
        write(self.base + 32, 0);
        let _ = wait(self.base + 36, 1, 1);
        disable_master(2);
    }
    fn initialize(base: usize) -> Result<Self, u32> {
        if read(base) & 255 != 32
            || read(base + 4) >> 24 != 8
            || read(base + 8) >> 21 != 0
            || read(base + 16) & 4 != 0
            || read(base + 20) != 0x820
            || read(base + 24) != 0xa20
        {
            return Err(0x40000000);
        }
        let op = base + 32;
        write(op, 0);
        wait(op + 4, 1, 1)?;
        write(op, 2);
        wait(op, 2, 0)?;
        wait(op + 4, 1 << 11, 0)?;
        if read(op + 8) & 1 == 0 {
            return Err(0x40000001);
        }
        let intr = base + 0xa40;
        write(op + 56, SLOTS as u32);
        put64(op + 48, pa(page(0)));
        put64(op + 24, pa(page(1)) | 1);
        put64(page(3), pa(page(2)));
        write(page(3) + 8, 256);
        barrier();
        write(intr + 8, 1);
        put64(intr + 24, pa(page(2)));
        put64(intr + 16, pa(page(3)));
        barrier();
        write(op, 1);
        wait(op + 4, 1, 0)?;
        let mut h = Self {
            base,
            db: base + 0x820,
            intr,
            cmd: Ring::new(1),
            ev: 0,
            flip: false,
            pipes: [Pipe::default(); 3],
            devices: 0,
            x: 859,
            y: 578,
            down: false,
            wheel: [0; 2],
            keys: [0; 6],
            #[cfg(feature = "fusion-cosmic")]
            last_report: [0; 8],
        };
        // Only Fusion's direct keyboard and pointing-device ports.
        for port in [4, 5] {
            h.configure(port).map_err(|e| e | ((port as u32) << 20))?
        }
        for j in 0..3 {
            if h.pipes[j].s != 0 {
                h.submit(j)
            }
        }
        Ok(h)
    }
    pub(crate) fn poll(&mut self) -> u32 {
        self.wheel = [0; 2];
        let mut key = 0;
        for _ in 0..8 {
            let Some(e) = self.event() else { break };
            if (e[3] >> 10) & 63 != 32 {
                continue;
            }
            let Some(j) = self.pipes.iter().position(|p| {
                p.s != 0
                    && p.token == (e[0] as u64 | (e[1] as u64) << 32)
                    && p.s == (e[3] >> 24) as usize
                    && p.dci == (e[3] >> 16) & 31
            }) else {
                continue;
            };
            if e[2] != 1 << 24 {
                self.devices &= !(1 << j);
                continue;
            }
            let p = self.pipes[j];
            let b = unsafe { (p.buf as *const [u8; 8]).read_volatile() };
            if p.keyboard {
                if let Some(&k) = b[2..].iter().find(|k| **k > 3 && !self.keys.contains(k)) {
                    key = k as u32 | ((b[0] as u32) << 8);
                }
                #[cfg(feature = "fusion-cosmic")]
                {
                    self.last_report = b;
                }
                self.keys.copy_from_slice(&b[2..]);
            } else {
                let x = u16::from_le_bytes([b[2], b[3]]);
                let y = u16::from_le_bytes([b[4], b[5]]);
                if p.dci == 5 {
                    // Button-only reports have zero deltas. Keep the last
                    // absolute location rather than moving to the origin.
                    self.x = self.x.saturating_add_signed(x as i16).min(1023);
                    self.y = self.y.saturating_add_signed(y as i16).min(767);
                    self.down = b[0] & 1 != 0;
                    self.wheel = [b[6] as i8, b[7] as i8];
                } else if x <= 32767 && y <= 32767 {
                    self.x = x >> 5;
                    self.y = (y as u32 * 768 / 32768) as u16;
                    self.down = b[0] & 1 != 0;
                    self.wheel = [b[6] as i8, b[7] as i8];
                }
            }
            self.submit(j);
            if cfg!(feature = "fusion-cosmic") || key != 0 || !p.keyboard {
                break;
            }
        }
        key
    }
}

// Host-only test with emulated doorbells and pinned pages. This exercises
// the actual event consumer and re-submission path, without touching a VM.
#[cfg(test)]
#[test]
fn hid_completions() {
    let mut registers = [0u32; 32];
    let base = registers.as_mut_ptr() as usize;
    let mut host = Host {
        base,
        db: base,
        intr: base + 64,
        cmd: Ring::new(1),
        ev: 0,
        flip: false,
        pipes: [Pipe::default(); 3],
        devices: 7,
        x: 0,
        y: 0,
        down: false,
        wheel: [0; 2],
        keys: [0; 6],
    };
    for j in 0..3 {
        let i = slot((j + 1).min(2)) + if j == 2 { 2 } else { 0 };
        host.pipes[j] = Pipe {
            s: (j + 1).min(2),
            dci: if j == 2 { 5 } else { 3 },
            ring: Ring::new(i + 4),
            buf: page(i + 5),
            token: 0,
            keyboard: j == 0,
        };
        host.submit(j);
    }
    let complete = |h: &mut Host, j: usize, report: [u8; 8], status: u32, stale: bool| {
        let p = h.pipes[j];
        let e = page(2) + h.ev * 16;
        // SAFETY: one test owns the full mock controller and all DMA pages.
        unsafe { (p.buf as *mut [u8; 8]).write_volatile(report) };
        put64(e, p.token + if stale { 16 } else { 0 });
        write(e + 8, status);
        write(
            e + 12,
            (p.s as u32) << 24 | p.dci << 16 | 32 << 10 | u32::from(!h.flip),
        );
        h.poll()
    };
    let ok = 1 << 24;
    let mut click = [1, 0, 0, 64, 0, 64, 0, 0];
    complete(&mut host, 1, click, ok, true);
    assert_eq!((host.x, host.y, host.down), (0, 0, false));
    complete(&mut host, 1, click, ok, false);
    assert_eq!((host.x, host.y, host.down), (512, 384, true));
    click = [0, 0, 255, 127, 255, 127, 0, 0];
    complete(&mut host, 1, click, ok, false);
    assert_eq!((host.x, host.y, host.down), (1023, 767, false));
    // Two wraps of both transfer and event rings. Check each new TRB
    // address and cycle independently of the consumer's current position.
    for n in 0..520 {
        let transfer = page(slot(2) + 4);
        let index = (n + 2) % 255;
        assert_eq!(host.pipes[1].token, pa(transfer) + 16 * index as u64);
        assert_eq!(
            read(transfer + 16 * index + 12) & 1,
            1 - ((n + 2) / 255 % 2) as u32
        );
        assert_eq!(
            (host.ev, host.flip),
            ((n + 3) % 256, (n + 3) / 256 % 2 == 1)
        );
        let x = (n as u16 * 32).to_le_bytes();
        complete(&mut host, 1, [0, 0, x[0], x[1], 0, 0, 0, 0], ok, false);
        assert_eq!(host.x, n as u16);
    }
    // Move over the disk icon on EP 81 and click without motion on EP 82.
    complete(&mut host, 1, [0, 0, 0, 64, 0, 114, 0, 0], ok, false);
    complete(&mut host, 2, [1, 0, 0, 0, 0, 0, 0, 0], ok, false);
    assert_eq!((host.x, host.y, host.down), (512, 684, true));
    complete(&mut host, 2, [0; 8], ok, false);
    assert_eq!((host.x, host.y, host.down), (512, 684, false));
    // Stationary wheel, empty poll and simultaneous relative motion + click.
    complete(&mut host, 1, [0, 0, 0, 64, 0, 114, 254, 3], ok, false);
    assert_eq!(host.wheel, [-2, 3]);
    assert_eq!((host.x, host.y, host.down), (512, 684, false));
    host.poll();
    assert_eq!(host.wheel, [0, 0]);
    complete(&mut host, 2, [1, 0, 2, 0, 0, 0, 1, 255], ok, false);
    assert_eq!(host.wheel, [1, -1]);
    assert_eq!((host.x, host.y, host.down), (514, 684, true));
    complete(&mut host, 2, [0, 0, 254, 255, 0, 0, 1, 255], ok, true);
    assert_eq!(host.wheel, [0, 0]);
    complete(&mut host, 2, [0, 0, 254, 255, 0, 0, 0, 0], ok, false);
    assert_eq!(host.wheel, [0, 0]);
    let key = [2, 0, 4, 0, 0, 0, 0, 0];
    assert_eq!(complete(&mut host, 0, key, ok, false), 0x204);
    assert_eq!(complete(&mut host, 0, key, ok, false), 0);
    assert_eq!(complete(&mut host, 0, [0; 8], ok, false), 0);
    assert_eq!(complete(&mut host, 0, key, ok, false), 0x204);
    complete(&mut host, 1, click, (13 << 24) | 1, false);
    assert_eq!(host.devices, 5);
    assert_eq!(host.x, 512);
    complete(&mut host, 2, [1, 0, 253, 255, 8, 0, 0, 0], ok, false);
    assert_eq!((host.x, host.y, host.down), (509, 692, true));
    complete(&mut host, 2, [0; 8], ok, false);
    assert_eq!((host.x, host.y, host.down), (509, 692, false));
}
