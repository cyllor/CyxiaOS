//! Browser and generic Zygote use the pinned AArch64 Linux ABI.
//! Linux numbers never dispatch into the native table. No network, arbitrary process
//! creation, generic IOCTL, writable package or anonymous execute authority.
#[cfg(feature = "fusion-chromium-internet")]
#[path = "pair_retry.rs"]
mod pair_retry;
use super::media::{ELFS, FILES, Media};
use super::vm::{Area, HEAP, HIGH_MAP, LOW, STACK, Vm, down, up};
use super::*;
use cyxia_posix::{
    auxv::{DynamicAuxv, build_dynamic_stack},
    executable::StackConfig,
};
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
#[path = "counter.rs"]
mod counter;
#[path = "events.rs"]
mod events;
#[cfg(feature = "v0303-browser-wayland-selftest")]
#[path = "font_assets.rs"]
mod font_assets;
#[cfg(feature = "v0303-browser-wayland-selftest")]
#[path = "fork_message.rs"]
mod fork_message;
#[cfg(feature = "v0303-browser-wayland-selftest")]
#[path = "role_runtime.rs"]
mod role_runtime;
#[cfg(feature = "fusion-chromium-internet")]
#[path = "renderer_reuse.rs"]
mod renderer_reuse;
#[cfg(feature = "v0303-browser-wayland-selftest")]
#[path = "role_syscalls.rs"]
mod role_syscalls;
#[cfg(all(
    feature = "v0303-desktop-chrome-selftest",
    feature = "v0303-cosmic-net-internet"
))]
#[path = "inet.rs"]
mod inet;
#[cfg(feature = "v0303-browser-wayland-selftest")]
#[path = "wstream.rs"]
mod wstream;
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
#[path = "xstream.rs"]
mod xstream;
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
use crate::user::browser_unix;
#[path = "threads.rs"]
mod threads;
#[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
#[path = "profile_io.rs"]
mod profile_io;
use threads::{State, TASKS, Thread};
pub(super) const FDS: usize = 256;
const URANDOM: usize = FILES;
const EVENT: usize = FILES + 1;
const STREAM: usize = FILES + 3;
#[cfg(all(
    feature = "v0303-desktop-chrome-selftest",
    feature = "v0303-cosmic-net-internet"
))]
pub(super) const INET: usize = FILES + 4;
const CPUINFO: usize = 1_800_000;
const DATA_BYTES: u64 = 32 << 20;

// The desktop profile has exactly one online Cortex-A53, with FP and ASIMD
// advertised in AT_HWCAP. Do not present this model on another CPU.
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
fn cpuinfo() -> Result<&'static [u8]> {
    let id: u64;
    unsafe { asm!("mrs {}, midr_el1", out(reg) id, options(nomem, nostack, preserves_flags)) };
    if id & 0xff00_fff0 != 0x4100_d030 {
        return Err(-19);
    }
    Ok(b"processor\t: 0\nmodel name\t: ARM Cortex-A53\nFeatures\t: fp asimd\nCPU implementer\t: 0x41\nCPU architecture: 8\nCPU part\t: 0xd03\n\n")
}

#[derive(Clone, Copy)]
struct Fd {
    index: usize,
    pos: u64,
    flags: u64,
}
struct Process<'a> {
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    roles: Option<role_runtime::Staging<'a>>,
    vm: &'a mut Vm,
    m: &'a mut Media,
    ipc: &'a mut ipc::Channels,
    p: &'a mut Data,
    child: Option<(&'a mut Vm, &'a mut Option<Data>, &'a mut user::Context)>,
}
struct Data {
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    broker: [Option<wstream::Broker>; if cfg!(feature = "v0303-browser-wayland-chrome-selftest") {4} else {1}],
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    introductions: wstream::Introductions,
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    fork: Option<fork_message::Pending>,
    // Stale RAII owners in the fork snapshot can still close excluded fd
    // numbers. Don't reuse those numbers or give the child their authority.
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    excluded: [bool; FDS],
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    wl: Option<&'static mut cyxia_posix::Process<'static>>,
    #[cfg(any(
        feature = "v0303-browser-x11-selftest",
        feature = "v0303-browser-wayland-selftest"
    ))]
    display: [bool; FDS],
    // Unique open serials group dup aliases of a RAM file, independent of fd reuse.
    #[cfg(any(
        feature = "v0303-browser-x11-selftest",
        feature = "v0303-browser-wayland-selftest"
    ))]
    descriptions: [u64; FDS],
    watches: [Option<events::Watch>; events::LIMIT],
    store: shm::Store,
    started: bool,
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    profile: Option<&'static mut profile_store::Store>,
    // The fixed transport's UDP sockets are unconnected. Remember the peer
    // selected by Linux's connect(2) in the browser-side descriptor table so
    // subsequent send/write calls can use the same user-visible semantics.
    #[cfg(all(
        feature = "v0303-desktop-chrome-selftest",
        feature = "v0303-cosmic-net-internet"
    ))]
    inet_peer: [Option<([u8; 4], u16)>; FDS],
    scratch: scratch::Scratch,
    fd: [Option<Fd>; FDS],
    threads: &'static mut [Thread; TASKS],
    current: usize,
    brk: u64,
    random: usize,
    written: usize,
    opened: u64,
    dispositions: [[u8; 32]; 64],
    owner: owner::Registration,
}
fn text(path: &[u8], buf: &mut [u8; 288]) -> Result<usize> {
    if !path.starts_with(b"/") {
        return Err(-2);
    }
    let mut n = 0;
    for part in path.split(|&v| v == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." || n + part.len() + 1 > buf.len() {
            return Err(-13);
        }
        buf[n] = b'/';
        n += 1;
        buf[n..n + part.len()].copy_from_slice(part);
        n += part.len();
    }
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    let n = font_assets::resolve(buf, n)?;
    Ok(n)
}
impl Process<'_> {
    fn write(&mut self, va: u64, src: &[u8]) -> Result<()> {
        self.vm.write(self.m, va, src)
    }
    fn read(&mut self, va: u64, dst: &mut [u8]) -> Result<()> {
        self.vm.read(self.m, va, dst)
    }
    fn path(&mut self, mut va: u64, b: &mut [u8; 288]) -> Result<usize> {
        let mut s = [0; 256];
        let mut n = 0;
        while n < s.len() {
            let k = (s.len() - n).min((PAGE - va % PAGE) as usize);
            self.read(va, &mut s[n..n + k])?;
            if let Some(pos) = s[n..n + k].iter().position(|&x| x == 0) {
                return text(&s[..n + pos], b);
            }
            n += k;
            va += k as u64;
        }
        Err(-36)
    }
    fn lookup(&mut self, va: u64) -> Result<usize> {
        let mut b = [0; 288];
        let n = self.path(va, &mut b)?;
        if self.p.owner.pid == owner::PID
            && let Some(i) = self.p.store.lookup(&b[..n])
        {
            return Ok(i);
        }
        if let Some(i) = self.p.scratch.lookup(&b[..n]) {
            return Ok(i);
        }
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        if &b[..n] == b"/proc/cpuinfo" {
            cpuinfo()?;
            return Ok(CPUINFO);
        }
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if &b[..n] == font_assets::NAME {
            return Ok(font_assets::DIRECTORY);
        }
        if &b[..n] == b"/dev/urandom" {
            return Ok(URANDOM);
        }
        (0..FILES).find(|&i| self.m.name(i) == &b[..n]).ok_or(-2)
    }
    fn get(&self, fd: u64) -> Result<Fd> {
        self.p.fd.get(fd as usize).and_then(|s| *s).ok_or(-9)
    }
    fn free(&self, first: usize) -> Result<usize> {
        (first..FDS)
            .find(|&f| {
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                if self.p.excluded[f] {
                    return false;
                }
                self.p.fd[f].is_none() && !self.ipc.exists(f as u64)
            })
            .ok_or(-24)
    }
    fn pair(&mut self, ptr: u64, packet: bool, cloexec: bool) -> Result<u64> {
        let x = self.free(3)?;
        let y = self.free(x + 1)?;
        self.ipc.pair(x, y, packet, cloexec)?;
        let fds = x as u64 | ((y as u64) << 32);
        if let Err(e) = self.write(ptr, &fds.to_le_bytes()) {
            self.ipc.shut(x as u64, None)?;
            self.ipc.shut(y as u64, None)?;
            return Err(e);
        }
        report("V5_PAIR", u64::from(packet), x as u64, y as u64);
        Ok(0)
    }
    fn stat(&mut self, idx: usize, dst: u64) -> Result<u64> {
        let directory = idx >= FILES;
        let size = if shm::file(idx) {
            self.p.store.size(idx)
        } else if directory {
            0
        } else {
            self.m.size(idx)
        };
        let mut b = [0u8; 128];
        for (p, n) in [
            (0, 1u64),
            (8, 100 + idx as u64),
            (48, size),
            (64, size.div_ceil(512)),
        ] {
            b[p..p + 8].copy_from_slice(&n.to_le_bytes());
        }
        for (p, n) in [
            (
                16,
                if idx == URANDOM {
                    0o20444u32
                } else if idx == CPUINFO {
                    0o100444
                } else if directory {
                    0o40555u32
                } else if idx < ELFS {
                    0o100555
                } else {
                    0o100444
                },
            ),
            (20, 1),
            (56, 4096),
        ] {
            b[p..p + 4].copy_from_slice(&n.to_le_bytes());
        }
        if shm::file(idx) || idx == shm::DIR {
            let mode = if idx == shm::DIR {
                0o40700u32
            } else {
                0o100600
            };
            b[16..20].copy_from_slice(&mode.to_le_bytes());
            for p in [24, 28] {
                b[p..p + 4].copy_from_slice(&owner::USER.to_le_bytes());
            }
        }
        if idx >= scratch::START {
            b[16..20].copy_from_slice(&(0o40000 | self.p.scratch.mode(idx)).to_le_bytes());
            for p in [24, 28] {
                b[p..p + 4].copy_from_slice(&owner::USER.to_le_bytes());
            }
        }
        self.write(dst, &b)?;
        Ok(0)
    }
    fn output(&mut self, fd: u64, addr: u64, count: u64) -> Result<u64> {
        if !matches!(fd, 1 | 2) {
            return Err(-9);
        }
        let limit = if cfg!(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        )) {
            16384
        } else {
            4096
        };
        let len = (count as usize).min(limit - self.p.written);
        if len == 0 && count > 0 {
            return Err(-28);
        }
        let mut buf = [0; 16];
        for k in (0..len).step_by(16) {
            buf.fill(0);
            let size = (len - k).min(16);
            self.read(addr.checked_add(k as u64).ok_or(-14i64)?, &mut buf[..size])?;
            report(
                "V5_OUT",
                fd * 32 + size as u64,
                u64::from_le_bytes(buf[..8].try_into().unwrap()),
                u64::from_le_bytes(buf[8..].try_into().unwrap()),
            );
        }
        self.p.written += len;
        Ok(len as u64)
    }
    fn file_read(&mut self, fd: u64, va: u64, len: u64, off: Option<u64>) -> Result<u64> {
        let f = self.get(fd)?;
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if f.index == font_assets::DIRECTORY {
            return Err(-21);
        }
        if f.index >= scratch::START || f.index == shm::DIR {
            return Err(-21);
        }
        if shm::file(f.index) {
            if f.flags & 3 == 1 {
                return Err(-9);
            }
            let pos = off.unwrap_or(f.pos);
            let n = len
                .min(65536)
                .min(self.p.store.size(f.index).saturating_sub(pos));
            let mut buf = [0; 4096];
            let mut done = 0;
            while done < n {
                let k = (n - done).min(4096) as usize;
                unsafe {
                    ptr::copy_nonoverlapping(
                        (HIGH + shm::START + self.p.store.offset(f.index) + pos + done)
                            as *const u8,
                        buf.as_mut_ptr(),
                        k,
                    )
                }
                self.write(va + done, &buf[..k])?;
                done += k as u64;
            }
            if off.is_none() {
                #[cfg(feature = "v0303-browser-start-selftest")]
                {
                    self.p.fd[fd as usize].as_mut().unwrap().pos += n;
                }
                #[cfg(any(
                    feature = "v0303-browser-x11-selftest",
                    feature = "v0303-browser-wayland-selftest"
                ))]
                for (i, desc) in self.p.descriptions.iter().enumerate() {
                    if *desc == self.p.descriptions[fd as usize] {
                        self.p.fd[i].as_mut().unwrap().pos += n;
                    }
                }
            }
            return Ok(n);
        }
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        if f.index == CPUINFO {
            let data = cpuinfo()?
                .get(off.unwrap_or(f.pos) as usize..)
                .unwrap_or_default();
            let n = data.len().min(len as usize);
            self.write(va, &data[..n])?;
            if off.is_none() {
                self.p.fd[fd as usize].as_mut().unwrap().pos += n as u64;
            }
            return Ok(n as u64);
        }
        if f.index == events::EPOLL {
            return Err(-22);
        }
        if f.index == STREAM {
            return Err(-107);
        }
        if f.index == EVENT {
            if off.is_some() {
                return Err(-29);
            }
            if len < 8 {
                return Err(-22);
            }
            if f.pos == 0 {
                return Err(-11);
            }
            self.write(va, &f.pos.to_le_bytes())?;
            self.p.fd[fd as usize].as_mut().unwrap().pos = 0;
            return Ok(8);
        }
        if f.index == URANDOM {
            if off.is_some() {
                return Err(-29);
            }
            return self.random_bytes(va, len);
        }
        let p = off.unwrap_or(f.pos);
        let n = len.min(65536).min(self.m.size(f.index).saturating_sub(p));
        if n > 0 {
            let data = self.m.read(f.index, p, n as usize)?;
            self.write(va, data)?;
            if off.is_none() {
                self.p.fd[fd as usize].as_mut().unwrap().pos += n
            }
        }
        Ok(n)
    }
    fn map(&mut self, r: &[u64; 31]) -> Result<u64> {
        let (hint, size, p, flags, fd, off) = (r[0], up(r[1])?, r[2], r[3], r[4], r[5]);
        if size == 0 || size > 256 << 30 || off % PAGE != 0 || off.checked_add(size).is_none() {
            return Err(-22);
        }
        // An immutable file has no writers. Even unaligned packed assets
        // can supply identical read-only pages to multiple mappings.
        let ram = flags == 1 && self.get(fd).is_ok_and(|f| shm::file(f.index));
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        let desktop_memfd = self.get(fd).is_ok_and(|f| f.index == wstream::MEMFD);
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        let desktop_memfd = false;
        let shared = flags == 1 && (p == 1 || (ram || desktop_memfd) && p <= 3);
        if p > 7
            || p & 6 == 6
            || (!shared
                && (flags & 3 != 2
                    || flags & !(2 | 16 | 32 | 0x800 | 0x1000 | 0x4000 | 0x20000) != 0))
        {
            return Err(-13);
        }
        let fixed = flags & 16 != 0;
        if !fixed && flags & 32 != 0 && p == 0 && off == 0 && size > 1 << 30 {
            let lo = if hint == 65536 && size < 5 << 30 {
                hint
            } else if size == 256 << 30 {
                64 << 30
            } else if size == 32 << 30 {
                vm::POOLS
            } else if size == 16 << 30 {
                vm::POOLS + (32 << 30)
            } else {
                return Err(-12);
            };
            if lo + size > vm::POOL_END {
                return Err(-12);
            }
            self.vm.insert(Area::anon(lo, lo + size, 0))?;
            report("V5_LARGE", hint, size, lo);
            return Ok(lo);
        }
        if size > 1 << 30 {
            return Err(-12);
        }
        let lo = if fixed {
            let pool = hint >= vm::POOLS && hint <= vm::POOL_END - size && flags & 32 != 0;
            if (!pool && (hint < LOW || hint > HIGH_MAP - size)) || hint % PAGE != 0 {
                return Err(-22);
            }
            hint
        } else if hint >= LOW
            && hint <= HIGH_MAP - size
            && hint % PAGE == 0
            && self.vm.vacant(hint, hint + size)
        {
            hint
        } else {
            self.vm.gap(size)?
        };
        let hi = lo + size;
        let mut mapped_end = hi;
        let region = if flags & 32 != 0 {
            if p & 4 != 0 || off != 0 {
                return Err(-13);
            }
            Area::anon(lo, hi, p)
        } else {
            let idx = self.get(fd)?.index;
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            if desktop_memfd {
                if !matches!(flags, 1 | 2) || p > 3 {
                    return Err(-13);
                }
                let (handle, writable) = self.wayland_memfd(fd)?;
                let region = Area::new(lo, hi, p, wstream::MEMFD, off, off + r[1]);
                return self.vm.map_display(region, handle, writable, flags == 2);
            }
            if ram {
                let f = self.get(fd)?;
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                if self.p.owner.pid != owner::PID
                    && (!(matches!(self.p.owner.pid, owner::GRAPHICS | owner::NETWORK)
                        || owner::renderer(self.p.owner.pid))
                        || !self.p.store.granted(idx)
                        || f.flags & 3 != 0
                        || p & 6 != 0)
                {
                    return Err(-13);
                }
                if f.flags & 3 == 1 || p & 2 != 0 && f.flags & 3 != 2 {
                    return Err(-13);
                }
                let end = self.p.store.size(idx);
                if off + size > up(end)? {
                    return Err(-22);
                }
                let start = self.p.store.offset(idx);
                let mut area = Area::new(lo, hi, p, idx, start + off, start + end);
                area.file_map = true;
                area.readonly = f.flags & 3 != 2;
                self.vm.insert(area)?;
                return Ok(lo);
            }
            if idx >= FILES {
                return Err(-19);
            }
            if p & 4 != 0 {
                if idx < 2 || idx >= ELFS {
                    return Err(-13);
                }
                let plan = self.m.plan(idx, BASE)?;
                let load = plan
                    .loads()
                    .find(|load| {
                        load.permissions.execute
                            && !load.permissions.write
                            && off >= down(load.file_offset)
                            && off < load.file_offset + load.file_bytes
                    })
                    .ok_or(-13i64)?;
                let text_end = up(load.file_offset + load.file_bytes)?;
                if off + size > text_end {
                    // glibc maps the full DSO span before replacing holes
                    // and writable segments. Only the first RX load may run.
                    let top = plan
                        .loads()
                        .map(|l| l.address + l.memory_size)
                        .max()
                        .ok_or(-8i64)?;
                    if off != 0 || down(load.address) != BASE || size != up(top - BASE)? {
                        return Err(-13);
                    }
                    mapped_end = lo + text_end;
                }
            }
            let mut area = Area::new(lo, mapped_end, p, idx, off, self.m.size(idx));
            area.readonly = shared || p & 4 != 0;
            area.file_map = true;
            if shared {
                report("V5_SHARED", idx as u64, lo, r[1])
            }
            area
        };
        if fixed {
            self.vm.change(lo, hi, None)?
        }
        self.vm.insert(region)?;
        if mapped_end != hi {
            self.vm.insert(Area::anon(mapped_end, hi, 0))?;
        }
        Ok(lo)
    }
    fn time(&mut self, clock: u64, addr: u64) -> Result<u64> {
        let (seconds, ns) = match clock {
            0 | 5 => (crate::clock::seconds().ok_or(-19i64)?, 0),
            #[cfg(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            ))]
            2 | 3 => {
                // Charge actual dispatch intervals only. Waiting on another
                // thread or a desktop turn contributes no process CPU time.
                let t = if clock == 3 {
                    let thread = &self.p.threads[self.p.current];
                    thread.ticks - thread.ticks_at_start
                } else {
                    self.p.threads.iter().map(|t| t.ticks).sum()
                };
                let hz = timer::frequency();
                (t / hz, (t % hz) * 1_000_000_000 / hz)
            }
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            6 => {
                // CLOCK_MONOTONIC_COARSE samples the same epoch as
                // CLOCK_MONOTONIC, rounded down to one millisecond.
                let t = timer::ticks();
                let hz = timer::frequency();
                (t / hz, ((t % hz) * 1000 / hz) * 1_000_000)
            }
            1 | 7 => {
                let hz = timer::frequency();
                let t = timer::ticks();
                (t / hz, (t % hz) * 1_000_000_000 / hz)
            }
            _ => return Err(-22),
        };
        self.write(addr, &seconds.to_le_bytes())?;
        self.write(addr + 8, &ns.to_le_bytes())?;
        Ok(0)
    }
    fn writable(&mut self, va: u64, n: usize) -> Result<()> {
        let end = va.checked_add(n as u64).ok_or(-14i64)?;
        for p in (down(va)..end).step_by(4096) {
            self.vm.page(self.m, p, 2)?;
        }
        Ok(())
    }
    fn sendmsg(&mut self, fd: u64, addr: u64) -> Result<u64> {
        let mut header = [0u8; 56];
        self.read(addr, &mut header)?;
        let get = |p: usize| u64::from_le_bytes(header[p..p + 8].try_into().unwrap());
        if get(0) != 0 || get(24) != 1 {
            return Err(-95);
        }
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if get(40) != 0 {
            let result = self.wayland_fork_message(fd, get(16), get(32), get(40));
            if let Err(e) = result {
                report("V5_FORK_ERROR", self.p.owner.pid, fd, e.unsigned_abs());
            }
            return result;
        }
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        if get(40) != 0 {
            // This trial has no authority to export descriptors. In particular
            // a fork packet must not reach the Zygote stripped of its rights.
            #[cfg(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            ))]
            if get(40) >= 20 && get(32) != 0 {
                let mut control = [0; 16];
                self.read(get(32), &mut control)?;
                let len = u64::from_le_bytes(control[..8].try_into().unwrap());
                if control[8..] == [1, 0, 0, 0, 1, 0, 0, 0]
                    && (20..=get(40)).contains(&len)
                    && len % 4 == 0
                {
                    report("V5_RIGHTS_DENIED", self.p.owner.pid, fd, (len - 16) / 4);
                }
            }
            return Err(-95);
        }
        let mut vec = [0u8; 16];
        self.read(get(16), &mut vec)?;
        let buf = u64::from_le_bytes(vec[..8].try_into().unwrap());
        let size = u64::from_le_bytes(vec[8..].try_into().unwrap()) as usize;
        if size > 4096 {
            return Err(-90);
        }
        let mut data = [0; 4096];
        self.read(buf, &mut data[..size])?;
        let n = self.ipc.write(fd, &data[..size])?;
        report("V5_SENT", self.p.owner.pid, fd, n);
        Ok(n)
    }
    // The bounded connected-packet ABI accepts a single iovec and no
    // descriptor rights. SCM_CREDENTIALS is a kernel send-time snapshot.
    fn recvmsg(&mut self, fd: u64, addr: u64) -> Result<u64> {
        let mut header = [0u8; 56];
        self.read(addr, &mut header)?;
        let get = |p: usize| u64::from_le_bytes(header[p..p + 8].try_into().unwrap());
        if get(0) != 0 || get(24) != 1 {
            return Err(-95);
        }
        let ctl = get(32);
        let cap = get(40);
        let mut vec = [0u8; 16];
        self.read(get(16), &mut vec)?;
        let buf = u64::from_le_bytes(vec[..8].try_into().unwrap());
        let size = u64::from_le_bytes(vec[8..].try_into().unwrap()).min(4096) as usize;
        if size == 0 {
            return Err(-95);
        }
        self.writable(addr, 56)?;
        self.writable(buf, size)?;
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if self.p.fork.is_some() && fd == 3 {
            return self.receive_fork(addr, header, buf, size);
        }
        let sender = self.ipc.sender(fd)?;
        if sender.is_some() && cap >= 32 {
            self.writable(ctl, 32)?
        }
        let mut data = [0; 4096];
        let n = self.ipc.read(fd, &mut data, 4096)?;
        self.write(buf, &data[..size.min(n)])?;
        let mut flags = if n > size { 32u32 } else { 0 };
        header[40..48].fill(0);
        if let Some([pid, uid, gid]) = sender {
            if cap >= 32 {
                let mut cmsg = [0u8; 32];
                for (w, k) in cmsg
                    .chunks_exact_mut(4)
                    .zip([28u32, 0, 1, 2, pid, uid, gid])
                {
                    w.copy_from_slice(&k.to_le_bytes());
                }
                self.write(ctl, &cmsg)?;
                header[40..48].copy_from_slice(&32u64.to_le_bytes());
            } else {
                flags |= 8
            }
        }
        header[48..52].copy_from_slice(&flags.to_le_bytes());
        self.write(addr, &header)?;
        report("V5_RECEIVED", self.p.owner.pid, fd, n as u64);
        Ok(size.min(n) as u64)
    }
    fn random_bytes(&mut self, a: u64, b: u64) -> Result<u64> {
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        let (_, limit) = role_runtime::entropy(self.p.owner.pid)?;
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        let limit = if self.p.owner.pid == owner::PID {
            32768
        } else {
            65536
        };
        let mut len = (b as usize).min(limit - self.p.random);
        if len == 0 && b > 0 {
            // TEST-ONLY T14: BoringSSL in full Chrome can exhaust the
            // browser entropy slice. Only the original offline manual
            // test wraps the static pool instead of returning EAGAIN.
            #[cfg(not(feature = "fusion-chromium-internet"))]
            {
                self.p.random = 0;
                len = (b as usize).min(limit);
            }
            #[cfg(feature = "fusion-chromium-internet")]
            {
                // Refill only this actor's consumed slice from fresh boot bytes.
                let (start, _) = role_runtime::entropy(self.p.owner.pid)?;
                let size = limit - start as usize;
                // SAFETY: CPU0 is between EL0 entries and this partition is
                // exclusive to the current actor. No earlier read is in flight.
                let dst = unsafe {
                    core::slice::from_raw_parts_mut((HIGH + ENTROPY + start) as *mut u8, size)
                };
                crate::entropy::fill(dst).map_err(|_| -11i64)?;
                self.p.random = start as usize;
                len = (b as usize).min(size);
            }
        }
        let buf = unsafe {
            core::slice::from_raw_parts((HIGH + ENTROPY + self.p.random as u64) as *const u8, len)
        };
        self.write(a, buf)?;
        self.p.random += len;
        Ok(len as u64)
    }
    fn connect(&mut self, fd: u64, addr: u64, len: u64) -> Result<u64> {
        let f = self.get(fd)?;
        if f.index != STREAM || !(3..=110).contains(&len) {
            return Err(-22);
        }
        let mut bytes = [0; 110];
        self.read(addr, &mut bytes[..len as usize])?;
        if bytes[..2] != 1u16.to_le_bytes() {
            return Err(-97);
        }
        let raw = &bytes[2..len as usize];
        let name = if raw[0] == 0 {
            raw
        } else {
            raw.split(|&b| b == 0).next().unwrap()
        };
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        let which = wstream::display(name)?;
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        let which = if name == b"/tmp/.X11-unix/X0" {
            1
        } else if name == b"\0/tmp/.X11-unix/X0" {
            2
        } else {
            return Err(-13);
        };
        let mut creds = cyxia_posix::credentials::Credentials::root();
        creds.setgid(owner::USER).map_err(|_| -13i64)?;
        creds.setuid(owner::USER).map_err(|_| -13i64)?;
        let actor = self.p.owner.pid as u32;
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        let result = browser_unix::connect(|pool| {
            pool.connect_with_credentials(
                actor,
                cyxia_posix::unix::Handle::from_raw(f.pos),
                name,
                actor,
                &creds,
            )
        });
        #[cfg(feature = "v0303-browser-start-selftest")]
        let result = self.ipc.local.connect_with_credentials(
            actor,
            cyxia_posix::unix::Handle::from_raw(f.pos),
            name,
            actor,
            &creds,
        );
        #[cfg(feature = "v0303-browser-start-selftest")]
        let result = result.map_err(|e| -(e as i64));
        let status = result.map_or_else(i64::unsigned_abs, |_| 0);
        report(
            if cfg!(feature = "v0303-browser-wayland-selftest") {
                "V5_WL_CONNECT"
            } else {
                "V5_X11"
            },
            actor as u64,
            which,
            status,
        );
        if status == 0 {
            #[cfg(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            ))]
            {
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                wstream::pin_display(self.p, f.pos)?;
                self.p.display[fd as usize] = true;
                report(
                    if cfg!(feature = "v0303-browser-wayland-selftest") {
                        "V5_WL_FD"
                    } else {
                        "V5_XFD"
                    },
                    actor as u64,
                    fd,
                    f.pos,
                );
            }
            Ok(0)
        } else {
            Err(-(status as i64))
        }
    }
    fn syscall(
        &mut self,
        n: u64,
        r: &[u64; 31],
        #[cfg(feature = "v0303-browser-wayland-selftest")] ctx: &user::Context,
    ) -> Result<u64> {
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        if self.p.profile.is_some() && let Some(result)=self.profile_call(n,r) { return result; }
        #[cfg(all(
            feature = "v0303-desktop-chrome-selftest",
            feature = "v0303-cosmic-net-internet"
        ))]
        if let Some(result) = self.inet_syscall(n, r) {
            return result;
        }
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if let Some(result) = self.role_syscall(n, r) {
            return result;
        }
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if let Some(result) = self.wayland_fd(n, r) {
            return result;
        }
        let (a, b, c, d) = (r[0], r[1], r[2], r[3]);
        match n {
            #[cfg(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            ))]
            63..=66 | 206 | 207 | 211 | 212 if self.get(a).is_ok_and(|f| f.index == STREAM) => {
                let result = browser_unix::with(|pool| self.stream_io(pool, n, r));
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                if let Err(e) = result
                    && e != -11
                {
                    report("V5_STREAM_ERROR", self.p.owner.pid, n, a);
                    report("V5_STREAM_ERRNO", self.tid(), n, e.unsigned_abs());
                }
                let nonblocking = match n {
                    206 | 207 => d & 0x40 != 0,
                    211 | 212 => c & 0x40 != 0,
                    _ => false,
                };
                let fd = self.get(a)?;
                if result == Err(-11) && !nonblocking && fd.flags & 0x800 == 0 {
                    let mask = if matches!(n, 64 | 66 | 206 | 211) {
                        4
                    } else {
                        1
                    };
                    self.p.threads[self.p.current].state = State::Stream(a, fd.pos, mask);
                }
                if let Ok(bytes @ 1..) = result
                    && self.p.display[a as usize]
                {
                    report(
                        if cfg!(feature = "v0303-browser-wayland-selftest") {
                            "V5_WL_IO"
                        } else {
                            "V5_XIO"
                        },
                        n,
                        a,
                        bytes,
                    );
                }
                result
            }
            20 if a & !0x80000 == 0 => {
                let fd = self.free(3)?;
                self.p.fd[fd] = Some(Fd {
                    index: events::EPOLL,
                    pos: 0,
                    flags: a | 2,
                });
                Ok(fd as u64)
            }
            21 => self.control(a, b, c, d),
            22 if r[4] == 0 => self.epoll(a, b, c, d as i32),
            19 if b == 0x80800 || b == 0x800 => {
                let fd = self.free(3)?;
                self.p.fd[fd] = Some(Fd {
                    index: EVENT,
                    pos: a as u32 as u64,
                    flags: b | 2,
                });
                report("V5_EVENT", self.p.owner.pid, fd as u64, a);
                Ok(fd as u64)
            }
            #[cfg(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            ))]
            23 | 25
                if (n == 23 || matches!(b, 0 | 1030))
                    && self.get(a).is_ok_and(|f| shm::file(f.index)) =>
            {
                let first = if n == 23 { 3 } else { c.max(3) };
                if first >= FDS as u64 {
                    return Err(-22);
                }
                let new = self.free(first as usize)?;
                let mut f = self.get(a)?;
                f.flags = (f.flags & !0x80000) | (u64::from(n == 25 && b == 1030) << 19);
                self.p.fd[new] = Some(f);
                self.p.descriptions[new] = self.p.descriptions[a as usize];
                report("V5_SHM_DUP", a, new as u64, f.index as u64);
                Ok(new as u64)
            }
            25 if !self.ipc.exists(a) => {
                let f = self.get(a)?;
                match b {
                    1 => Ok(f.flags >> 19 & 1),
                    2 if c <= 1 => {
                        self.p.fd[a as usize].as_mut().unwrap().flags =
                            (f.flags & !0x80000) | (c << 19);
                        Ok(0)
                    }
                    3 => Ok(f.flags & !0x80000),
                    #[cfg(any(
                        feature = "v0303-browser-x11-selftest",
                        feature = "v0303-browser-wayland-selftest"
                    ))]
                    4 if f.index == STREAM && c & !0x802 == 0 => {
                        self.p.fd[a as usize].as_mut().unwrap().flags =
                            (f.flags & !0x800) | (c & 0x800);
                        Ok(0)
                    }
                    #[cfg(all(
                        feature = "v0303-desktop-chrome-selftest",
                        feature = "v0303-cosmic-net-internet"
                    ))]
                    4 if f.index == INET && c & !0x802 == 0 => {
                        self.p.fd[a as usize].as_mut().unwrap().flags =
                            (f.flags & !0x800) | (c & 0x800);
                        Ok(0)
                    }
                    _ => Err(-22),
                }
            }
            64 if self.get(a).is_ok_and(|f| f.index == EVENT) => {
                if c != 8 {
                    return Err(-22);
                }
                let mut data = [0; 8];
                self.read(b, &mut data)?;
                let add = u64::from_le_bytes(data);
                if add == u64::MAX {
                    return Err(-22);
                }
                let f = self.p.fd[a as usize].as_mut().unwrap();
                f.pos = f
                    .pos
                    .checked_add(add)
                    .filter(|n| *n < u64::MAX)
                    .ok_or(-11i64)?;
                Ok(8)
            }
            25 if b == 1 && self.ipc.exists(a) => self.ipc.cloexec(a),
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            25 if b == 3 && self.ipc.exists(a) => self.ipc.status_flags(a),
            57 if self.ipc.exists(a) => {
                self.unwatch(a);
                self.ipc.shut(a, None)
            }
            59 if b & !0x80000 == 0 => self.pair(a, false, b != 0),
            63 if self.ipc.exists(a) => {
                let mut buf = [0; 4096];
                if c != 0 {
                    self.writable(b, c.min(4096) as usize)?
                }
                let size = self.ipc.read(a, &mut buf, c as usize)?;
                self.write(b, &buf[..size])?;
                Ok(size as u64)
            }
            64 if self.ipc.exists(a) => {
                if c > 4096 {
                    return Err(-90);
                }
                let mut buf = [0; 4096];
                self.read(b, &mut buf[..c as usize])?;
                self.ipc.write(a, &buf[..c as usize])
            }
            198 if self.p.owner.pid == owner::PID && a == 1 && b & !0x80800 == 1 && c == 0 => {
                let fd = self.free(3)?;
                let pid = owner::PID as u32;
                let peer = cyxia_posix::credentials::PeerCredentials {
                    pid,
                    uid: owner::USER,
                    gid: owner::USER,
                };
                #[cfg(any(
                    feature = "v0303-browser-x11-selftest",
                    feature = "v0303-browser-wayland-selftest"
                ))]
                let h = browser_unix::create(|pool| pool.socket_with_credentials(pid, peer))?;
                #[cfg(feature = "v0303-browser-start-selftest")]
                let h = self
                    .ipc
                    .local
                    .socket_with_credentials(pid, peer)
                    .map_err(|e| -(e as i64))?;
                self.p.fd[fd] = Some(Fd {
                    index: STREAM,
                    pos: h.raw(),
                    flags: (b & 0x80800) | 2,
                });
                Ok(fd as u64)
            }
            203 if self.p.owner.pid == owner::PID => self.connect(a, b, c),
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            199 if self.p.owner.pid != owner::PID && b & 15 == 1 => self.broker_pair(a, b, c, d),
            #[cfg(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            ))]
            199 if self.p.owner.pid == owner::PID && a == 1 && b & !0x80800 == 1 && c == 0 => {
                let x = self.free(3)?;
                let y = self.free(x + 1)?;
                self.writable(d, 8)?;
                let pid = owner::PID as u32;
                let peer = cyxia_posix::credentials::PeerCredentials {
                    pid,
                    uid: owner::USER,
                    gid: owner::USER,
                };
                let [left, right] =
                    browser_unix::pair(|pool| pool.socketpair_with_credentials(pid, peer))?;
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                if let Err(e) = wstream::pin_mojo(self.p, left.raw()) {
                    browser_unix::close(pid, left.raw())?;
                    browser_unix::close(pid, right.raw())?;
                    return Err(e);
                }
                if let Err(e) = self.write(d, &(x as u64 | (y as u64) << 32).to_le_bytes()) {
                    #[cfg(feature = "v0303-browser-wayland-selftest")]
                    wstream::close_stream(self.p, left.raw())?;
                    #[cfg(feature = "v0303-browser-x11-selftest")]
                    browser_unix::close(pid, left.raw())?;
                    browser_unix::close(pid, right.raw())?;
                    return Err(e);
                }
                for (fd, h) in [(x, left), (y, right)] {
                    self.p.fd[fd] = Some(Fd {
                        index: STREAM,
                        pos: h.raw(),
                        flags: (b & 0x80800) | 2,
                    });
                }
                report("V5_STREAM_PAIR", pid as u64, x as u64, y as u64);
                Ok(0)
            }
            199 if a == 1 && b & !0x80000 == 5 && c == 0 => self.pair(d, true, b != 5),
            208 if b == 1 && c == 16 && r[4] == 4 => {
                let mut v = [0; 4];
                self.read(d, &mut v)?;
                self.ipc.passcred(a, u32::from_le_bytes(v) != 0)
            }
            210 => self.ipc.shut(a, Some(b)),
            211 if c & !16384 == 0 => self.sendmsg(a, b),
            212 if c == 0 => self.recvmsg(a, b),
            29 if a == owner::ENDPOINT && b == owner::REQUEST => {
                let mut data = [0; 4096];
                self.read(c, &mut data)?;
                #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
                if u64::from_le_bytes(data[16..24].try_into().unwrap()) == 3 {
                    let w = |i: usize| u64::from_le_bytes(data[i * 8..i * 8 + 8].try_into().unwrap());
                    report("V5_LAUNCH", w(24), w(25), w(22));
                    report("V5_LAUNCH2", w(15), w(3), self.p.owner.pid);
                    report("V5_LAUNCH3", w(23), w(21), 0);
                    let n = (256 + w(15) as usize).min(1024);
                    let mut off = 0usize;
                    while off + 16 <= n {
                        let a = u64::from_le_bytes(data[256 + off..256 + off + 8].try_into().unwrap());
                        let b = u64::from_le_bytes(data[264 + off..264 + off + 8].try_into().unwrap());
                        let c = if off + 24 <= n {
                            u64::from_le_bytes(data[272 + off..272 + off + 8].try_into().unwrap())
                        } else {
                            0
                        };
                        report("V5_LD", a, b, c);
                        off += 24;
                    }
                }
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                if matches!(u64::from_le_bytes(data[16..24].try_into().unwrap()), 4..=10) {
                    if self
                        .vm
                        .overlaps_native(c, c.checked_add(4096).ok_or(-14i64)?)
                    {
                        return Err(-13);
                    }
                    self.writable(c, 4096)?;
                    let q = self
                        .p
                        .owner
                        .memory(self.vm.root(), &data)
                        .inspect_err(|e| {
                            let op = u64::from_le_bytes(data[16..24].try_into().unwrap());
                            report("V5_NATIVE_INPUT", self.p.owner.pid, op, e.unsigned_abs());
                        })?;
                    if q.op == 10
                        && q.action != 0
                        && q.address < c + 4096
                        && c < q.address + q.length
                    {
                        return Err(-13);
                    }
                    if let Err(e) = self.vm.native_request(self.tid(), q, &mut data) {
                        report("V5_NATIVE_RANGE", q.address, q.length, q.permission);
                        data[104..112].copy_from_slice(&1u64.to_le_bytes());
                        data[112..120].copy_from_slice(&e.to_le_bytes());
                        report(
                            "V5_NATIVE_DENIED",
                            self.p.owner.pid,
                            q.op * 16 + q.action,
                            e.unsigned_abs(),
                        );
                    } else {
                        report(
                            "V5_NATIVE",
                            self.p.owner.pid,
                            q.op * 16 + q.action,
                            q.length,
                        );
                    }
                    self.write(c, &data)?;
                    return Ok(0);
                }
                if data[16..24] == 3u64.to_le_bytes() {
                    #[cfg(feature = "v0303-browser-wayland-selftest")]
                    if data[192..200] != 1u64.to_le_bytes() {
                        let role = u64::from_le_bytes(data[192..200].try_into().unwrap());
                        match self.launch_wayland_role(c, &data, ctx) {
                            Ok(()) => return Ok(0),
                            Err(e) => {
                                report("V5_ROLE_REFUSED", self.p.owner.pid, role, e.unsigned_abs());
                                if e == -115 {
                                    return Err(e);
                                }
                            }
                        }
                    }
                    #[cfg(any(
                        feature = "v0303-browser-x11-selftest",
                        feature = "v0303-browser-wayland-selftest"
                    ))]
                    if let Some((role, seq)) =
                        self.p.owner.reject_unenrolled(self.vm.root(), &mut data)?
                    {
                        report("V5_ROLE_DENIED", self.p.owner.pid, role, seq);
                        self.write(c, &data)?;
                        return Ok(0);
                    }
                    let [s, cfd] = self.p.owner.child_request(self.vm.root(), &data)?;
                    self.writable(c, 4096)?;
                    let (child_vm, state, ctx) = self.child.take().ok_or(-13i64)?;
                    if state.is_some() {
                        return Err(-13);
                    }
                    report("V5_CHILD_REQUEST", s, cfd, owner::CHILD);
                    let main = self.m.plan(0, BASE + CHILD_SHIFT)?;
                    let ld = self.m.plan(1, LOADER + CHILD_SHIFT)?;
                    let (child, entry) = prepare(
                        self.m,
                        child_vm,
                        &main,
                        &ld,
                        owner::CHILD,
                        #[cfg(feature = "v0303-browser-wayland-selftest")]
                        None,
                    )?;
                    self.ipc.transfer(s, cfd)?;
                    data[168..176].copy_from_slice(&owner::CHILD.to_le_bytes());
                    self.vm.write(self.m, c, &data)?;
                    report("V5_SPAWN", self.vm.root(), child_vm.root(), owner::CHILD);
                    *state = Some(child);
                    *ctx = entry;
                    return Ok(0);
                }
                let (op, seq) = self.p.owner.handle(self.vm.root(), &mut data)?;
                self.write(c, &data)?;
                if !cfg!(feature = "v0303-browser-wayland-chrome-selftest") || op != 1 {
                    report("V5_OWNER", op, seq, self.p.owner.pid);
                }
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                if op == 2
                    && data[184..192] == 2u64.to_le_bytes()
                    && self.p.owner.resource_bound(self.vm.root())
                {
                    report("V5_RESOURCE", self.p.owner.pid, self.vm.root(), seq);
                }
                Ok(0)
            }
            43 if self.p.owner.pid == owner::PID => {
                let i = self.lookup(a)?;
                if i != shm::DIR && !shm::file(i) {
                    return Err(-95);
                }
                let bytes = self.p.store.statfs();
                self.write(b, &bytes)?;
                Ok(0)
            }
            35 if c == 0 && self.p.owner.pid == owner::PID => {
                let i = self.lookup(b)?;
                self.p.store.unlink(i)
            }
            #[cfg(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            ))]
            47 if b == 0 && self.get(a).is_ok_and(|f| shm::file(f.index)) => {
                let f = self.get(a)?;
                if f.flags & 3 == 0 {
                    return Err(-9);
                }
                if c > i64::MAX as u64 || d == 0 || d > i64::MAX as u64 {
                    return Err(-22);
                }
                // An extent is fully backed and zeroed at creation. Never truncate.
                self.p
                    .store
                    .extend(f.index, self.p.store.size(f.index).max(c + d))
            }
            46 if self.get(a).is_ok_and(|f| shm::file(f.index)) => {
                let f = self.get(a)?;
                if f.flags & 3 == 0 {
                    return Err(-22);
                }
                self.p.store.extend(f.index, b)
            }
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            34 | 35 | 38 | 276 if matches!(self.p.owner.pid, owner::GRAPHICS | owner::NETWORK) => {
                Err(-13)
            }
            34 => {
                let mut path = [0; 288];
                let n = self.path(b, &mut path)?;
                self.p.scratch.mkdir(&path[..n], c)
            }
            35 if c == 512 => {
                let i = self.lookup(b)?;
                if self.p.fd.iter().flatten().any(|f| f.index == i) {
                    return Err(-16);
                }
                self.p.scratch.rmdir(i)
            }
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            61 if self.get(a).is_ok_and(|f| f.index == font_assets::DIRECTORY) => {
                self.list_fonts(a, b, c)
            }
            61 if self.get(a).is_ok_and(|f| f.index >= scratch::START) => {
                if self.p.scratch.empty(self.get(a)?.index) {
                    Ok(0)
                } else {
                    Err(-95)
                }
            }
            48 => {
                let idx = self.lookup(b)?;
                if cfg!(any(
                    feature = "v0303-browser-x11-selftest",
                    feature = "v0303-browser-wayland-selftest"
                )) && idx == shm::DIR
                    && c & !7 == 0
                {
                    // Private directory owned by the browser's effective uid, mode 0700.
                    return Ok(0);
                }
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                if idx == font_assets::DIRECTORY && c & !5 == 0 {
                    return Ok(0);
                }
                if c & 2 != 0 || c & 1 != 0 && idx >= ELFS {
                    Err(-13)
                } else {
                    Ok(0)
                }
            }
            56 => {
                let mut path = [0; 288];
                let n = self.path(b, &mut path)?;
                let fd = self.free(3)?;
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                if &path[..n] == font_assets::NAME {
                    if c & !(0x800 | 0x4000 | 0x8000 | 0x10000 | 0x20000 | 0x80000) != 0 {
                        return Err(-13);
                    }
                    self.p.fd[fd] = Some(Fd {
                        index: font_assets::DIRECTORY,
                        flags: c,
                        pos: 0,
                    });
                    self.p.opened += 1;
                    return Ok(fd as u64);
                }
                let i = if self.p.owner.pid == owner::PID
                    && (&path[..n] == b"/dev/shm" || path[..n].starts_with(b"/dev/shm/"))
                {
                    if c & 3 == 3
                        || c & !(3 | 64 | 128 | 512 | 0x4000 | 0x8000 | 0x20000 | 0x80000) != 0
                    {
                        return Err(-22);
                    }
                    self.p.store.open(&path[..n], c)?
                } else {
                    if c & (3 | 64 | 512 | 0x10000) != 0 {
                        return Err(-13);
                    }
                    self.lookup(b)?
                };
                self.p.fd[fd] = Some(Fd {
                    index: i,
                    pos: 0,
                    flags: c,
                });
                self.p.opened += 1;
                #[cfg(any(
                    feature = "v0303-browser-x11-selftest",
                    feature = "v0303-browser-wayland-selftest"
                ))]
                if shm::file(i) {
                    self.p.descriptions[fd] = self.p.opened;
                }
                if i >= shm::DIR {
                    report("V5_TMP", self.p.owner.pid, fd as u64, 0)
                } else if i == CPUINFO {
                    report("V5_CPUINFO", self.p.owner.pid, fd as u64, 0)
                } else if i == URANDOM {
                    report("V5_RANDOM_DEVICE", self.p.owner.pid, fd as u64, 0)
                } else {
                    report("V5_OPEN", i as u64, fd as u64, self.m.size(i))
                }
                Ok(fd as u64)
            }
            57 => {
                let f = self.get(a)?;
                if f.index == STREAM {
                    #[cfg(feature = "v0303-browser-x11-selftest")]
                    browser_unix::close(self.p.owner.pid as u32, f.pos)?;
                    #[cfg(feature = "v0303-browser-wayland-selftest")]
                    wstream::close_stream(self.p, f.pos)?;
                    #[cfg(feature = "v0303-browser-start-selftest")]
                    self.ipc
                        .local
                        .close(
                            self.p.owner.pid as u32,
                            cyxia_posix::unix::Handle::from_raw(f.pos),
                        )
                        .map_err(|e| -(e as i64))?;
                }
                #[cfg(all(
                    feature = "v0303-desktop-chrome-selftest",
                    feature = "v0303-cosmic-net-internet"
                ))]
                if f.index == INET {
                    crate::network::close(self.p.owner.pid as u32, f.pos)
                        .map_err(|e| -(e as i64))?;
                    self.p.inet_peer[a as usize] = None;
                }
                self.unwatch(a);
                #[cfg(any(
                    feature = "v0303-browser-x11-selftest",
                    feature = "v0303-browser-wayland-selftest"
                ))]
                {
                    self.p.descriptions[a as usize] = 0;
                    self.p.display[a as usize] = false;
                }
                self.p.fd[a as usize] = None;
                Ok(0)
            }
            62 => {
                let f = self.get(a)?;
                if f.index >= FILES && f.index != CPUINFO {
                    return Err(-29);
                }
                let base = match c {
                    0 => 0,
                    1 => f.pos,
                    2 if f.index == CPUINFO => return Err(-22),
                    2 => self.m.size(f.index),
                    _ => return Err(-22),
                };
                let pos = base
                    .checked_add_signed(b as i64)
                    .filter(|x| *x <= i64::MAX as u64)
                    .ok_or(-22i64)?;
                self.p.fd[a as usize].as_mut().unwrap().pos = pos;
                Ok(pos)
            }
            63 => self.file_read(a, b, c, None),
            64 => self.output(a, b, c),
            66 => {
                if c > 64 {
                    return Err(-22);
                }
                let mut total = 0;
                for i in 0..c {
                    let mut vec = [0; 16];
                    self.read(b.checked_add(i * 16).ok_or(-14i64)?, &mut vec)?;
                    let len = u64::from_le_bytes(vec[8..].try_into().unwrap());
                    let count =
                        self.output(a, u64::from_le_bytes(vec[..8].try_into().unwrap()), len)?;
                    total += count;
                    if count < len {
                        break;
                    }
                }
                Ok(total)
            }
            67 => self.file_read(a, b, c, Some(d)),
            78 => {
                let mut p = [0; 288];
                let len = self.path(b, &mut p)?;
                if &p[..len] != b"/proc/self/exe" {
                    return Err(-2);
                }
                let s = self.m.name(0);
                let bytes = (d as usize).min(s.len());
                self.write(c, &s[..bytes])?;
                Ok(bytes as u64)
            }
            79 => {
                let mut ch = [0];
                self.read(b, &mut ch)?;
                let i = if ch[0] == 0 && d & 4096 != 0 {
                    self.get(a)?.index
                } else {
                    let mut path = [0; 288];
                    let n = self.path(b, &mut path)?;
                    let name = &path[..n];
                    #[cfg(feature = "v0303-browser-wayland-selftest")]
                    if name == font_assets::NAME {
                        return self.stat(font_assets::DIRECTORY, c);
                    }
                    if self.p.owner.pid == owner::PID
                        && let Some(i) = self.p.store.lookup(name)
                    {
                        i
                    } else if cfg!(any(
                        feature = "v0303-browser-x11-selftest",
                        feature = "v0303-browser-wayland-selftest"
                    )) && name == b"/proc/cpuinfo"
                    {
                        CPUINFO
                    } else if let Some(i) = self.p.scratch.lookup(name) {
                        i
                    } else if let Some(k) = (0..FILES).find(|&k| self.m.name(k) == name) {
                        k
                    } else {
                        let first = (0..FILES)
                            .find(|&k| {
                                self.m
                                    .name(k)
                                    .strip_prefix(name)
                                    .is_some_and(|tail| tail.starts_with(b"/"))
                            })
                            .ok_or(-2i64)?;
                        FILES + first * 256 + n
                    }
                };
                self.stat(i, c)
            }
            80 => self.stat(self.get(a)?.index, b),
            73 if d == 0 || r[4] == 8 => {
                let mut mask = self.p.threads[self.p.current].blocked;
                if d != 0 {
                    let mut v = [0; 8];
                    self.read(d, &mut v)?;
                    mask = u64::from_le_bytes(v) & !((1 << 8) | (1 << 18));
                }
                let end = self.timeout(c, false, false)?;
                self.poll(a, b, mask, end)
            }
            96 => {
                self.p.threads[self.p.current].clear = a;
                Ok(self.tid())
            }
            98 => self.futex(r),
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            179 => {
                // AArch64 Linux sysinfo: real guest RAM, but only the
                // caller's still allocatable private frames count as free.
                let mut info = [0u8; 112];
                let seconds = timer::ticks() / timer::frequency();
                let total = END - cyxia_platform_virt::RAM_BASE as u64;
                #[cfg(feature = "fusion-chromium-internet")]
                let total = total + (renderer_bank::RANGE.end - renderer_bank::RANGE.start);
                let free = self.vm.available_private();
                let tasks = self
                    .p
                    .threads
                    .iter()
                    .filter(|t| !matches!(t.state, State::Unused | State::Dead))
                    .count() as u16;
                info[..8].copy_from_slice(&seconds.to_le_bytes());
                info[32..40].copy_from_slice(&total.to_le_bytes());
                info[40..48].copy_from_slice(&free.to_le_bytes());
                info[80..82].copy_from_slice(&tasks.to_le_bytes());
                info[104..108].copy_from_slice(&1u32.to_le_bytes());
                self.write(a, &info)?;
                report("V5_SYSINFO", self.p.owner.pid, total, free);
                Ok(0)
            }
            160 => {
                let fields: &[&[u8]] = &[
                    b"CyxiaOS",
                    b"virt",
                    b"0.30.3",
                    b"browser-start-selftest",
                    b"aarch64",
                    b"",
                ];
                let mut uts = [0u8; 65 * 6];
                for (out, s) in uts.chunks_exact_mut(65).zip(fields) {
                    out[..s.len()].copy_from_slice(s);
                }
                self.write(a, &uts)?;
                Ok(0)
            }
            167 if a == 15 => {
                let mut name = [0u8; 16];
                for k in 0..15 {
                    self.read(b + k as u64, &mut name[k..=k])?;
                    if name[k] == 0 {
                        break;
                    }
                }
                self.p.threads[self.p.current].name = name;
                Ok(0)
            }
            167 if a == 16 => self
                .write(b, &self.p.threads[self.p.current].name.clone())
                .map(|_| 0),
            113 => self.time(a, b),
            // sched_yield: the return path already advances to the next
            // runnable thread after every SVC, respecting a live JIT writer.
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            124 => Ok(0),
            // AArch64 rt_sigaction has 64-bit handler, flags, restorer
            // and mask. Until we can deliver user frames accept only
            // SIG_DFL and SIG_IGN. SIGKILL and SIGSTOP are immutable.
            134 => {
                if d != 8 || !(1..=64).contains(&a) {
                    return Err(-22);
                }
                let i = a as usize - 1;
                let previous = self.p.dispositions[i];
                let mut next = previous;
                if b != 0 {
                    if matches!(a, 9 | 19) {
                        return Err(-22);
                    }
                    self.read(b, &mut next)?;
                    let handler = u64::from_le_bytes(next[..8].try_into().unwrap());
                    if handler > 1 {
                        // The terminal Zygote can register its SIGCHLD action.
                        // No caller can create children of this role or send
                        // signals into this domain. Other handlers need frames.
                        #[cfg(not(feature = "v0303-browser-wayland-chrome-selftest"))]
                        if a != 17 || self.p.owner.pid != owner::CHILD {
                            return Err(-38);
                        }
                        // TEST-ONLY T14: full Chrome installs SIGCHLD, SIGTERM,
                        // SIGINT and SIGHUP handlers in the browser. Accept the
                        // registration; the V5 trial does not deliver them.
                        self.vm.page(self.m, handler, 4)?;
                    }
                }
                if c != 0 {
                    self.write(c, &previous)?
                }
                self.p.dispositions[i] = next;
                Ok(0)
            }
            135 => {
                if d != 8 {
                    return Err(-22);
                }
                let mut mask = self.p.threads[self.p.current].blocked;
                if b != 0 {
                    let mut input = [0; 8];
                    self.read(b, &mut input)?;
                    let m = u64::from_le_bytes(input) & !((1 << 8) | (1 << 18));
                    mask = match a {
                        0 => mask | m,
                        1 => mask & !m,
                        2 => m,
                        _ => return Err(-22),
                    };
                }
                if c != 0 {
                    self.write(c, &self.p.threads[self.p.current].blocked.to_le_bytes())?
                }
                self.p.threads[self.p.current].blocked = mask;
                Ok(0)
            }
            169 => {
                // PL031 has second resolution. QEMU virt runs on UTC.
                if a != 0 {
                    self.time(0, a)?;
                }
                if b != 0 {
                    self.write(b, &[0; 8])?;
                }
                Ok(0)
            }
            172 => Ok(self.p.owner.pid),
            178 => Ok(self.tid()),
            173 => Ok(if self.p.owner.pid != owner::PID {
                owner::PID
            } else {
                1
            }),
            174..=177 => Ok(u64::from(owner::USER)),
            214 => {
                if (HEAP..HEAP + DATA_BYTES).contains(&a) {
                    let old = up(self.p.brk)?;
                    let new = up(a)?;
                    if new > old {
                        self.vm.insert(Area::anon(old, new, 3))?
                    }
                    if new < old {
                        self.vm.change(new, old, None)?
                    }
                    self.p.brk = a;
                }
                Ok(self.p.brk)
            }
            215 => {
                self.vm
                    .change(a, a.checked_add(up(b)?).ok_or(-22i64)?, None)?;
                Ok(0)
            }
            222 => self.map(r),
            233 if c == 4 => self.vm.discard(a, b),
            226 => {
                self.vm
                    .change(a, a.checked_add(up(b)?).ok_or(-22i64)?, Some(c))?;
                Ok(0)
            }
            261 if a == 0 && b == 7 && c != 0 && d == 0 => {
                let mut v = [0; 16];
                self.read(c, &mut v)?;
                let soft = u64::from_le_bytes(v[..8].try_into().unwrap());
                let hard = u64::from_le_bytes(v[8..].try_into().unwrap());
                if soft > hard {
                    return Err(-22);
                }
                if hard > FDS as u64 {
                    return Err(-1);
                }
                if soft != FDS as u64 {
                    return Err(-95);
                }
                Ok(0)
            }
            261 if a == 0 && c == 0 && d != 0 => {
                let limit = match b {
                    #[cfg(feature = "v0303-browser-wayland-selftest")]
                    2 => DATA_BYTES,
                    3 => 8 << 20,
                    // Linux counts threads for RLIMIT_NPROC. Each of the
                    // fixed session actors owns a distinct bounded bank.
                    #[cfg(feature = "v0303-browser-wayland-selftest")]
                    6 => (TASKS * owner::ACTORS.len()) as u64,
                    7 => FDS as u64,
                    13 => 0,
                    _ => return Err(-22),
                };
                // Check both words before copying either. An inaccessible
                // output pointer is EFAULT in the Linux syscall ABI.
                self.writable(d, 16)
                    .map_err(|e| if e == -13 { -14 } else { e })?;
                let mut pair = [0; 16];
                pair[..8].copy_from_slice(&limit.to_le_bytes());
                pair[8..].copy_from_slice(&limit.to_le_bytes());
                self.write(d, &pair)?;
                Ok(0)
            }
            278 if c & !3 == 0 => self.random_bytes(a, b),
            _ => Err(-38),
        }
    }
}

const CHILD_SHIFT: u64 = 512 << 20;
#[inline(never)]
fn prepare(
    m: &mut Media,
    vm: &mut Vm,
    main: &paged::Plan<Region>,
    ld: &paged::Plan<Region>,
    pid: u64,
    #[cfg(feature = "v0303-browser-wayland-selftest")] activation: Option<(
        &owner::ExecPlan<'_>,
        &owner::Registration,
    )>,
) -> Result<(Data, user::Context)> {
    const STACK_BYTES: u64 = 8 << 20;
    report("V5_BIAS", pid, main.load_bias(), ld.load_bias());
    let mut data = [0u8; 16384];
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    let (entropy, _) = role_runtime::entropy(pid)?;
    #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
    let entropy = if pid == owner::PID { 0 } else { 32768 };
    let mut rand = [0; 16];
    unsafe {
        ptr::copy_nonoverlapping(
            (HIGH + ENTROPY + entropy) as *const u8,
            rand.as_mut_ptr(),
            16,
        )
    }
    if rand == [0; 16] {
        return Err(-22);
    }
    let cfg = StackConfig {
        phdr: main.phdr_address(),
        phnum: main.phnum(),
        entry: main.entry(),
        uid: owner::USER,
        euid: owner::USER,
        gid: owner::USER,
        egid: owner::USER,
        secure: false,
        random: rand,
    };
    let aux = DynamicAuxv {
        interp_bias: ld.load_bias(),
        hwcap: 3,
        clktck: 100,
        sysinfo_ehdr: 0,
        platform: Some(b"aarch64"),
    };
    let entry = m.name(0);
    // The browser and generic Zygote have separate immutable entry contracts.
    let argv: &[&[u8]] = &[
        entry,
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        b"--ozone-platform=wayland",
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        b"--content-shell-host-window-size=320x240",
        #[cfg(all(
            feature = "v0303-browser-wayland-selftest",
            feature = "v0303-browser-wayland-chrome-selftest"
        ))]
        // Defer construction of hidden omnibox WebContents until after paint.
        #[cfg(not(feature = "fusion-chromium-internet"))]
        b"--enable-features=NetworkServiceSandbox,NetworkServiceInProcess2,OmniboxAimPopupDeferCreation,OmniboxWebUIPopupDeferCreation",
        #[cfg(feature = "fusion-chromium-internet")]
        b"--enable-features=NetworkServiceSandbox,NetworkServiceInProcess2,OmniboxAimPopupDeferCreation,OmniboxWebUIPopupDeferCreation,V8Flag_regexp_interpret_all",
        #[cfg(all(
            feature = "v0303-browser-wayland-selftest",
            not(feature = "v0303-browser-wayland-chrome-selftest")
        ))]
        b"--enable-features=NetworkServiceSandbox",
        // Perform an actual synchronous GPU channel flush instead of
        // sharing a second-hop flush-counter descriptor with the client.
        // TEST-ONLY T14: for full Chrome also keep the spare renderer and
        // audio utility from adding more OOP services than V4's content_shell
        // (which never triggered them) needed.
        #[cfg(all(
            feature = "v0303-browser-wayland-selftest",
            feature = "v0303-browser-wayland-chrome-selftest"
        ))]
        // Keep speculative toolbar WebUI from consuming a renderer at startup.
        #[cfg(not(feature = "fusion-chromium-internet"))]
        b"--disable-features=ConditionallySkipGpuChannelFlush,SpareRendererForSitePerProcess,AudioServiceOutOfProcess,PassHistogramSharedMemoryOnLaunch,PreloadTopChromeWebUI",
        // Fusion trial only: request interpreter execution to limit V8
        // attempts to recycle revoked code addresses during GC.
        #[cfg(feature = "fusion-chromium-internet")]
        b"--disable-features=ConditionallySkipGpuChannelFlush,SpareRendererForSitePerProcess,AudioServiceOutOfProcess,PassHistogramSharedMemoryOnLaunch,PreloadTopChromeWebUI,V8Maglev,V8MemoryReducer,V8OptimizeJavascript,V8Sparkplug,V8Turbofan",
        // Software compositor: no disk-backed GPU shader cache in this guest.
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        b"--disable-gpu-shader-disk-cache",
        // On this software scanout, the first popup animation can take
        // seconds per frame. Request the final UI state on the first paint.
        #[cfg(feature = "v0303-desktop-chrome-selftest")]
        b"--animation-duration-scale=0",
        // Keep the single-vCPU network and renderer budgets for navigation.
        #[cfg(feature = "fusion-chromium-internet")]
        b"--disable-background-networking",
        #[cfg(feature = "fusion-chromium-internet")]
        b"--disable-component-update",
        #[cfg(feature = "fusion-chromium-internet")]
        b"--disable-sync",
        #[cfg(feature = "fusion-chromium-internet")]
        b"--disable-quic",
        #[cfg(feature = "fusion-chromium-internet")]
        b"--num-raster-threads=1",
        // Reserve the bounded fork slots for pages, not background extensions.
        #[cfg(feature = "fusion-chromium-internet")]
        b"--disable-extensions",
        #[cfg(feature = "fusion-chromium-internet")]
        b"--disable-component-extensions-with-background-pages",
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        b"--window-size=800,560",
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        b"--window-position=48,48",
        #[cfg(all(
            feature = "v0303-browser-wayland-selftest",
            not(feature = "v0303-browser-wayland-chrome-selftest")
        ))]
        b"--disable-features=ConditionallySkipGpuChannelFlush",
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        b"--ozone-platform=x11",
        // This virt board presents a CPU scanout without a DRM render
        // node. Request Viz DISPLAY_COMPOSITOR in the sandboxed GPU
        // process; software pixels go through Ozone's Wayland Canvas.
        b"--disable-gpu",
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        b"--disable-software-rasterizer",
        // T14: V5 has no fork(); crashpad's handler spawn would abort the
        // browser. Chrome ships this testing switch to skip crashpad init.
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        b"--disable-crashpad-for-testing",
        // Keep first-run and default-browser prompts out of the offline trial.
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        b"--no-first-run",
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        b"--no-default-browser-check",
        // Only the offline T14 trial overrides the sandbox settings because
        // V5 lacks fork(2) for the syscall broker. Omitting these switches on
        // Fusion does not provide Linux namespaces or seccomp isolation.
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        #[cfg(not(feature = "fusion-chromium-internet"))]
        b"--no-sandbox",
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        #[cfg(not(feature = "fusion-chromium-internet"))]
        b"--disable-gpu-sandbox",
        b"--no-unsandboxed-zygote",
        // Use Chromium's built-in Linux theme. The signed closure has no Qt
        // platform plugin. Ozone selects the session's native window system.
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        b"--ui-toolkit=fallback",
        #[cfg(feature = "v0303-browser-start-selftest")]
        b"about:blank",
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        // Keep the one available renderer free of a committed data URL
        // when a tester will supply the first real site via the omnibox.
        if cfg!(all(
            feature = "v0303-desktop-chrome-selftest",
            feature = "v0303-cosmic-net-internet"
        )) {
            #[cfg(feature = "fusion-chromium-internet")]
            {
                // A first document can also be requested before creation of the
                // sole renderer. Keep the usual empty omnibox by default.
                match option_env!("CYXIA_FUSION_START_URL") {
                    Some(url) if url.starts_with("https://") && url.len() <= 256 => url.as_bytes(),
                    _ => b"about:blank",
                }
            }
            #[cfg(not(feature = "fusion-chromium-internet"))]
            { b"about:blank" }
        } else {
            include_bytes!("page.url")
        },
    ];
    let child_argv: &[&[u8]] = &[entry, b"--type=zygote"];
    let argv = if pid == owner::CHILD {
        child_argv
    } else {
        argv
    };
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    let mut arguments = [b"".as_slice(); cyxia_posix::executable::MAX_ARGUMENTS];
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    let argv = if let Some((plan, _)) = activation {
        if plan.pid != pid {
            return Err(-13);
        }
        let count = role_runtime::arguments(plan, m.snapshot()?, &mut arguments)?;
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        {
            let last = arguments[count - 1];
            let mut tag = [0u8; 8];
            let n = last.len().min(8);
            tag[..n].copy_from_slice(&last[..n]);
            report("V5_ARGV", count as u64, last.len() as u64, u64::from_le_bytes(tag));
        }
        &arguments[..count]
    } else {
        argv
    };
    let env: &[&[u8]] = &[
        b"LD_LIBRARY_PATH=/lib/aarch64-linux-gnu:/usr/lib/aarch64-linux-gnu:/app/out/CyxiaOSArm64",
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        b"DISPLAY=:0",
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        b"XDG_RUNTIME_DIR=/run/user/1000",
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        b"WAYLAND_DISPLAY=wayland-1",
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        b"XDG_SESSION_TYPE=wayland",
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        b"XDG_CURRENT_DESKTOP=COSMIC",
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        b"FONTCONFIG_FILE=/app/out/CyxiaOSArm64/etc/fonts/fonts.conf",
        b"HOME=/tmp",
    ];
    let sp_base = STACK - data.len() as u64;
    let stack = build_dynamic_stack(
        &mut data,
        sp_base,
        argv,
        env,
        &cfg,
        entry,
        ImageAbi::Aarch64,
        main.profile(),
        main,
        ld,
        &aux,
    )
    .map_err(|_| -7i64)?;
    vm.install(0, main)?;
    vm.install(1, ld)?;
    vm.insert(Area::anon(STACK - STACK_BYTES, STACK, 3))?;
    vm.write(m, sp_base, &data)?;
    let mut ctx = user::Context::empty();
    ctx.pc = ld.entry();
    ctx.sp = stack.sp;
    let nonce = unsafe { ptr::read_volatile((HIGH + ENTROPY + entropy + 16) as *const u64) };
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    let owner = if let Some((plan, parent)) = activation {
        parent.exec_registration(plan, vm.root(), nonce)?
    } else {
        owner::Registration::install(vm.root(), m.manifest(), nonce, pid).ok_or(-13i64)?
    };
    #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
    let owner = owner::Registration::install(vm.root(), m.manifest(), nonce, pid).ok_or(-13i64)?;
    let threads = threads::acquire(pid).ok_or(-13i64)?;
    let state = Data {
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        broker: Default::default(),
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        introductions: wstream::Introductions::new(),
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        fork: None,
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        excluded: [false; FDS],
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        wl: if pid == owner::PID {
            Some(browser_unix::ofds(pid as u32, owner::USER)?)
        } else {
            None
        },
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        display: [false; FDS],
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        descriptions: [0; FDS],
        started: false,
        store: shm::Store::new(),
        watches: [None; events::LIMIT],
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        profile: None,
        #[cfg(all(
            feature = "v0303-desktop-chrome-selftest",
            feature = "v0303-cosmic-net-internet"
        ))]
        inet_peer: [None; FDS],
        scratch: scratch::Scratch::new(),
        fd: [None; FDS],
        threads,
        current: 0,
        brk: HEAP,
        random: entropy as usize + 24,
        written: 0,
        opened: 0,
        dispositions: [[0; 32]; 64],
        owner,
    };
    state.threads[0].state = State::Ready;
    report(
        if pid == owner::PID {
            "V5_ENTER"
        } else {
            "V5_CHILD_ELF"
        },
        ctx.pc,
        main.entry(),
        ctx.sp,
    );
    Ok((state, ctx))
}

#[cfg(feature = "fusion-chromium-internet")]
pub(super) unsafe fn release_threads() {
    unsafe { threads::release_all() }
}

#[cfg(feature = "fusion-chromium-internet")]
fn report_ipc(tag: &str) {
    let (live, peak, _) = crate::user_heap::socket_pages::stats();
    let actors: [_; owner::ACTORS.len()] = core::array::from_fn(owner::actor_at);
    report(tag, live, peak, browser_unix::pages_for(&actors));
}

pub(super) fn launch(
    m: &mut Media,
    vms: &mut [Vm; owner::ACTORS.len()],
    main: &paged::Plan<Region>,
    ld: &paged::Plan<Region>,
    #[cfg(any(
        feature = "v0303-browser-x11-selftest",
        feature = "v0303-browser-wayland-selftest"
    ))]
    pump: &mut impl FnMut(bool) -> bool,
    #[cfg(feature = "fusion-chromium-internet")] display_oom: &mut bool,
) -> Result<u64> {
    #[cfg(feature = "fusion-chromium-internet")]
    report_ipc("V5_IPC_START");
    #[cfg(feature = "fusion-chromium-internet")]
    let (mut retries, mut recovered, mut exhausted) = (0, 0, 0);
    let [first, second, _others @ ..] = vms;
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    let roles = unsafe { role_runtime::acquire() };
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    let mut fatal = false;
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    let mut role_exited = false;
    let (mut browser, mut initial) = prepare(
        m,
        first,
        main,
        ld,
        owner::PID,
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        None,
    )?;
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    {
        // CPU0 owns the active session. The region ends at shm::START
        // and is excluded from all VM frame budgets. No child inherits it.
        browser.profile=Some(unsafe{profile_store::Store::initialize((HIGH+PROFILE_BASE) as *mut u8)});
    }
    let mut child = None;
    let mut child_ctx = user::Context::empty();
    let ipc = unsafe { ipc::Channels::acquire() };
    let mut slot = 0;
    let mut idle = 0;
    // Sleeping after the two bootstrap actors can stall a runnable Viz,
    // network or renderer thread. Visit the entire actor set first.
    let idle_sweep = owner::ACTORS.len();
    // A full Chrome frame issues thousands of clock_gettime, getpid and
    // gettid queries. Rotating through every actor on each one delays input
    // and repaint. Allow at most 16 consecutive dispatches on this path.
    #[cfg(feature = "v0303-desktop-chrome-selftest")]
    let mut local_calls = 0u8;
    let mut launch_until = 0;
    let hz = timer::frequency();
    #[cfg(any(
        feature = "v0303-browser-x11-selftest",
        feature = "v0303-browser-wayland-selftest"
    ))]
    let mut counter_observed = false;
    let deadline = timer::ticks()
        + hz * if cfg!(feature = "v0303-browser-wayland-selftest") {
            900
        } else {
            45
        };
    let mut calls = 0;

    #[cfg(any(
        feature = "v0303-browser-x11-selftest",
        feature = "v0303-browser-wayland-selftest"
    ))]
    let mut next_desktop = timer::ticks();
    let mut code = Err(-110);
    #[cfg(feature = "fusion-chromium-internet")]
    let mut user_fault = false;
    #[cfg(feature = "fusion-chromium-internet")]
    let mut main_trap = false;
    let budget = if cfg!(feature = "v0303-desktop-chrome-hvf") {
        // Hardware virtualization can dispatch several hundred thousand
        // turns per second. Keep a finite cap and the same 900 s deadline.
        report("V5_DESKTOP_CNTV", hz, 600_000_000, 900);
        600_000_000
    } else if cfg!(feature = "v0303-browser-wayland-chrome-selftest") {
        // A full browser with a fresh profile reaches >1M dispatches before
        // first paint. Keep the independent wall-clock deadline above.
        6_000_000
    } else if cfg!(feature = "v0303-browser-wayland-selftest") {
        2_000_000
    } else {
        250_000
    };
    for turn in 0..budget {
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if fatal {
            report("V5_ROLE_ABORT", turn, calls, 0);
            code = Err(-115);
            break;
        }
        if m.corrupt {
            code = Err(-5);
            break;
        }
        if timer::ticks() >= deadline {
            break;
        }
        // Run the desktop only between EL0 entries, with no socket pool borrowed.
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        if turn % 32 == 0 || idle >= idle_sweep || timer::ticks() >= next_desktop {
            // Only the host harness can end the observation via serial.
            // This records teardown, never an assertion that a page rendered.
            // Service input and completions every 32 turns even if the
            // shared CPU quantum is not due. Never slide its deadline on
            // an early poll. A fully idle actor sweep yields immediately.
            let early = cfg!(feature = "v0303-desktop-chrome-selftest")
                && idle < idle_sweep
                && timer::ticks() < next_desktop;
            if pump(early) && cfg!(feature = "v0303-browser-wayland-selftest") {
                report("V5_OBSERVATION_END", turn, calls, 0);
                code = Ok(0);
                break;
            }
            if !early {
                next_desktop = timer::ticks().saturating_add((hz / 1000).max(1));
            }
            if idle >= idle_sweep {
                #[cfg(feature = "v0303-desktop-chrome-selftest")]
                let ready = crate::user::runnable();
                #[cfg(not(feature = "v0303-desktop-chrome-selftest"))]
                let ready = false;
                if !ready {
                    timer::idle();
                }
                idle = 0;
            }
        }
        #[cfg(feature = "v0303-desktop-chrome-selftest")]
        let (actor, consecutive) = (slot, core::mem::take(&mut local_calls));
        // Preserve round-robin bootstrap until the renderer compositor and
        // GPU have both received their broker introductions.
        #[cfg(feature = "v0303-desktop-chrome-selftest")]
        let connected = browser.introductions.compositor_connected();
        ipc.select(slot);
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        let next = (slot + 1) % owner::ACTORS.len();
        let (mut proc, ctx) = if slot == 0 {
            slot = 1;
            (
                Process {
                    #[cfg(feature = "v0303-browser-wayland-selftest")]
                    roles: Some(role_runtime::Staging {
                        vms: &mut *_others,
                        slots: &mut *roles,
                        fatal: &mut fatal,
                    }),
                    vm: &mut *first,
                    m,
                    ipc,
                    p: &mut browser,
                    child: Some((&mut *second, &mut child, &mut child_ctx)),
                },
                &mut initial,
            )
        } else if slot == 1 {
            #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
            {
                slot = usize::from(timer::ticks() < launch_until);
            }
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            {
                slot = if timer::ticks() < launch_until {
                    1
                } else {
                    next
                };
            }
            let Some(data) = child.as_mut() else {
                slot = 0;
                continue;
            };
            (
                Process {
                    #[cfg(feature = "v0303-browser-wayland-selftest")]
                    roles: Some(role_runtime::Staging {
                        vms: &mut *_others,
                        slots: &mut *roles,
                        fatal: &mut fatal,
                    }),
                    vm: &mut *second,
                    m,
                    ipc,
                    p: data,
                    child: None,
                },
                &mut child_ctx,
            )
        } else {
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            {
                let index = slot - 2;
                slot = next;
                let Some((state, ctx)) = roles[index].live.as_mut() else {
                    continue;
                };
                (
                    Process {
                        vm: &mut _others[index],
                        m,
                        ipc,
                        p: state,
                        child: None,
                        roles: None,
                    },
                    ctx,
                )
            }
            #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
            unreachable!()
        };
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        let parked = if let Some(writer) = proc.vm.writer() {
            if !proc.vm.writer_parked() && writer == proc.tid()
                && matches!(proc.p.threads[proc.p.current].state, State::Futex(..)) {
                proc.vm.park_writer(writer)?;
                report("V5_WRITER_PARK", proc.p.owner.pid, writer, calls);
            }
            proc.vm.writer_parked()
        } else { proc.vm.writer_parked() };
        #[cfg(all(feature = "v0303-browser-wayland-selftest",not(feature = "v0303-browser-wayland-chrome-selftest")))]
        let parked = false;
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        let scheduled = if let Some(writer) = proc.vm.writer().filter(|_| !parked) {
            if writer != proc.tid() || proc.p.threads[proc.p.current].state != State::Ready {
                report("V5_WRITER_STOP", proc.p.owner.pid, writer, proc.tid());
                report("V5_WRITER_PC", ctx.regs[8], ctx.pc, ctx.regs[30]);
                code = Err(-115);
                break;
            }
            true
        } else {
            #[cfg(feature = "v0303-desktop-chrome-selftest")]
            let resume = consecutive != 0
                && !parked
                && proc.p.threads[proc.p.current].state == State::Ready;
            #[cfg(not(feature = "v0303-desktop-chrome-selftest"))]
            let resume = false;
            resume || proc.schedule(ctx)
        };
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        let scheduled = proc.schedule(ctx);
        if !scheduled {
            #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
            {
                slot = usize::from(proc.p.owner.pid == owner::PID);
            }
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            {
                slot = next;
            }
            launch_until = 0;
            idle += 1;
            #[cfg(feature = "v0303-browser-start-selftest")]
            if idle >= 2 {
                report("V5_STALLED", proc.tid(), calls, turn);
                code = Err(-35);
                break;
            }
            continue;
        }
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        if parked && proc.vm.waiting_writer(proc.tid()) {
            proc.vm.resume_writer(proc.tid())?;
            report("V5_WRITER_RESUME", proc.p.owner.pid, proc.tid(), calls);
        }
        idle = 0;
        unsafe {
            #[cfg(feature = "v0303-browser-start-selftest")]
            timer::arm(timer::ticks() + (hz / 500).max(1));
            #[cfg(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            ))]
            let entered = timer::ticks();
            user::enter(ctx, proc.vm.root());
            #[cfg(any(
                feature = "v0303-browser-x11-selftest",
                feature = "v0303-browser-wayland-selftest"
            ))]
            {
                proc.p.threads[proc.p.current].ticks += timer::ticks().saturating_sub(entered);
            }
            #[cfg(feature = "v0303-browser-start-selftest")]
            cpu::disable_timer();
        }
        if turn % 16384 == 16383 {
            report("V5_PROGRESS", turn, calls, ctx.pc)
        }
        if ctx.kind == 9 {
            continue;
        }
        if ctx.kind != 8 {
            code = Err(-4);
            break;
        }
        let ec = ctx.esr >> 26;
        if !proc.p.started && ctx.pc >= BASE && ctx.pc < LOADER {
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            report("V5_ROLE_PC", proc.p.owner.pid, proc.vm.root(), ctx.pc);
            report("V5_SHELL_PC", ctx.pc, ctx.esr, ctx.far);
            proc.p.started = true;
        }
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        if ec == 0x18
            && counter::resume_read(ctx.esr, &mut ctx.pc, &mut ctx.regs, || {
                let value: u64;
                // SAFETY: read-only EL1 observation of the guest virtual timer.
                unsafe {
                    asm!("isb", "mrs {}, cntvct_el0", out(reg) value, options(nostack, preserves_flags));
                }
                value
            })
        {
            if !counter_observed {
                report("V5_COUNTER", proc.tid(), ctx.pc - 4, ctx.esr);
                counter_observed = true;
            }
            continue;
        }
        #[cfg(feature = "fusion-chromium-internet")]
        macro_rules! isolate_fault {
            ($signal:expr) => {{
                let signal = $signal;
                let safe = !proc.m.corrupt && proc.vm.writer().is_none();
                match proc.isolate_renderer(signal, safe) {
                    Ok(true) => {
                        report("V5_ROLE_ISOLATED", proc.p.owner.pid, u64::from(signal), calls);
                        role_exited = true;
                        continue;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        // A partial teardown is not an isolated user fault.
                        report("V5_ROLE_ABORT", proc.p.owner.pid, e.unsigned_abs(), calls);
                        code = Err(-5);
                        break;
                    }
                }
            }};
        }
        match ec {
            0x20 | 0x24 => {
                let access = if ec == 0x20 {
                    4
                } else if ctx.esr & 64 != 0 {
                    2
                } else {
                    1
                };
                #[cfg(feature = "fusion-chromium-internet")]
                if ec == 0x20 && ctx.esr & 63 == 15 && ctx.pc == ctx.far {
                    if proc.vm.frozen_fetch(proc.tid(), ctx.pc) {
                        report("V5_JIT_WAIT", proc.tid(), ctx.pc, turn);
                        proc.p.threads[proc.p.current].state = State::JitFetch;
                        continue;
                    }
                    report("V5_JIT_FAULT", proc.tid(), proc.vm.writer().unwrap_or(0),
                           proc.vm.writer_parked() as u64);
                }
                let resolved = if matches!(ctx.esr & 63, 4..=7) {
                    proc.vm.page(proc.m, ctx.far, access)
                } else {
                    Err(-14)
                };
                if let Err(_error) = resolved {
                    #[cfg(feature = "fusion-chromium-internet")]
                    {
                        report("V5_PAGE_ERR", proc.p.owner.pid, proc.tid(), _error.unsigned_abs());
                        user_fault = matches!(_error, -12 | -13 | -14) && !proc.m.corrupt;
                    }
                    report("V5_FAULT", ctx.pc, ctx.far, ctx.esr);
                    #[cfg(feature = "fusion-chromium-internet")]
                    if user_fault && matches!(_error, -13 | -14) {
                        isolate_fault!(11);
                    }
                    code = Err(-14);
                    break;
                }
            }
            0x15 if ctx.esr & 65535 == 0 => {
                let nr = ctx.regs[8];
                calls += 1;
                if nr == 131
                    && ctx.regs[0] == proc.p.owner.pid
                    && ctx.regs[1] == proc.tid()
                    && matches!(ctx.regs[2], 5 | 6)
                    && proc.p.dispositions[ctx.regs[2] as usize - 1][..8] == [0; 8]
                    && proc.p.threads[proc.p.current].blocked & (1 << (ctx.regs[2] - 1)) == 0
                {
                    report("V5_SIGNAL", proc.tid(), ctx.regs[2], ctx.pc);
                    #[cfg(feature = "fusion-chromium-internet")]
                    isolate_fault!(ctx.regs[2] as u8);
                    code = Err(-4);
                    break;
                }
                if nr == 93 {
                    proc.retire();
                    if proc
                        .p
                        .threads
                        .iter()
                        .any(|t| !matches!(t.state, State::Unused | State::Dead))
                    {
                        continue;
                    }
                }
                if nr == 93 || nr == 94 {
                    #[cfg(feature = "v0303-browser-wayland-selftest")]
                    if proc.p.owner.pid != owner::PID {
                        report("V5_ROLE_EXIT", proc.p.owner.pid, nr, ctx.regs[0]);
                        if let Err(e) = proc.retire_role(ctx.regs[0] as u8) {
                            code = Err(e);
                            break;
                        }
                        role_exited = true;
                        continue;
                    }
                    report("V5_EXIT_BY", proc.tid(), nr, ctx.regs[0]);
                    report("V5_EXIT", nr, ctx.regs[0], ctx.pc);
                    code = Ok(ctx.regs[0] & 255);
                    break;
                }
                let r = if nr == 220 {
                    proc.clone_thread(ctx)
                } else {
                    proc.syscall(
                        nr,
                        &ctx.regs,
                        #[cfg(feature = "v0303-browser-wayland-selftest")]
                        ctx,
                    )
                };
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                let r = if r == Err(-11)
                    && matches!(nr, 63 | 64 | 211 | 212)
                    && proc.ipc.exists(ctx.regs[0])
                    && (!matches!(nr, 211 | 212) || ctx.regs[2] & 0x40 == 0)
                {
                    let mask = if matches!(nr, 63 | 212) { 1 } else { 4 };
                    proc.wait_packet(ctx.regs[0], mask).map(|()| 0)
                } else {
                    r
                };
                // After the initial control packet, lend the remaining
                // bootstrap quantum to the cold child, until it blocks.
                if nr == 211 && proc.p.owner.pid == owner::PID && r.is_ok() && launch_until == 0 {
                    launch_until = timer::ticks() + 2 * hz;
                }
                #[cfg(feature = "fusion-chromium-internet")]
                if nr == 199
                    && ctx.regs[0] == 1
                    && ctx.regs[1] & !0x80800 == 1
                    && ctx.regs[2] == 0
                {
                    let thread = &mut proc.p.threads[proc.p.current];
                    let pending = thread.pair_retry.pending();
                    let delay = thread.pair_retry.delay(r, hz, proc.vm.writer().is_none());
                    if let Err(e) = r {
                        if let Some(ticks) = delay {
                            retries += 1;
                            thread.state = State::PairWait(timer::ticks().saturating_add(ticks));
                            report("V5_IPC_RETRY", proc.p.owner.pid, e.unsigned_abs(), ticks);
                            continue;
                        }
                        if matches!(e, -11 | -12 | -28) {
                            exhausted += 1;
                            if owner::renderer(proc.p.owner.pid) && proc.vm.writer().is_none() {
                                // Normal teardown preserves the other roles and wait receipts.
                                report("V5_IPC_RETIRE", proc.p.owner.pid, e.unsigned_abs(), calls);
                                if let Err(e) = proc.retire_role(125) {
                                    code = Err(e);
                                    break;
                                }
                                role_exited = true;
                                continue;
                            }
                        }
                        report("V5_IPC_DENY", proc.p.owner.pid, e.unsigned_abs(), calls);
                    } else if pending {
                        recovered += 1;
                    }
                }
                #[cfg(feature = "fusion-chromium-internet")]
                if let Err(e @ (-12 | -23 | -24 | -28)) = r {
                    report("V5_RESOURCE_ERR", proc.p.owner.pid, nr, e.unsigned_abs());
                }
                let val = r.unwrap_or_else(|e| e as u64);
                if proc.p.threads[proc.p.current].state != State::Ready {
                    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
                    if let Some(writer) = proc.vm.writer() {
                        report("V5_WRITER_WAIT", proc.tid(), nr, writer);
                    }
                    if calls < 4000 {
                        report("V5_WAIT", proc.tid(), nr, ctx.pc);
                    }
                } else if calls <= 12
                    || (r.is_err()
                        && r != Err(-2)
                        && calls
                            < if cfg!(any(
                                feature = "v0303-browser-x11-selftest",
                                feature = "v0303-browser-wayland-selftest"
                            )) {
                                10000
                            } else {
                                4000
                            })
                    || (proc.p.started && calls <= 2600)
                {
                    report("V5_CALL", nr, val, ctx.pc);
                    if r.is_err() {
                        report("V5_ARGS", ctx.regs[0], ctx.regs[1], ctx.regs[2]);
                    }
                    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
                    if calls % 20000 == 0 {
                        report("V5_SAMPLE", proc.tid(), nr, ctx.pc);
                        let mut fp = ctx.regs[29];
                        for _ in 0..14 {
                            let mut rec = [0u8; 16];
                            if fp < 0x10000 || fp & 7 != 0 || proc.read(fp, &mut rec).is_err() {
                                break;
                            }
                            let next = u64::from_le_bytes(rec[..8].try_into().unwrap());
                            let lr = u64::from_le_bytes(rec[8..].try_into().unwrap());
                            report("V5_SBT", lr, 0, 0);
                            if next <= fp || next - fp > 1 << 22 {
                                break;
                            }
                            fp = next;
                        }
                    }
                }
                if nr == 222 && r.is_err() && calls < 4000 {
                    report("V5_MAP", ctx.regs[3], ctx.regs[4], ctx.regs[5]);
                }
                ctx.regs[0] = val;
                // Resume only after successful, nonblocking local queries.
                // IRQs, faults and all other calls retain the normal rotation.
                // Each dispatch still observes the turn budget and pump deadline.
                #[cfg(feature = "v0303-desktop-chrome-selftest")]
                if connected
                    && matches!(nr, 113 | 172 | 178)
                    && r.is_ok()
                    && consecutive < 15
                    && !parked
                    && timer::ticks() < next_desktop
                    && proc.p.threads[proc.p.current].state == State::Ready
                {
                    slot = actor;
                    local_calls = consecutive + 1;
                }
            }
            _ => {
                report("V5_FAILED_BY", proc.tid(), calls, turn);
                report("V5_TRAP", ctx.pc, ctx.esr, ctx.far);
                report("V5_TRAP_LR", ctx.regs[30], ctx.sp, ctx.regs[29]);
                let mut fp = ctx.regs[29];
                for _ in 0..12 {
                    let mut rec = [0u8; 16];
                    if fp < 0x10000 || fp & 7 != 0 || proc.read(fp, &mut rec).is_err() {
                        break;
                    }
                    let next = u64::from_le_bytes(rec[..8].try_into().unwrap());
                    let lr = u64::from_le_bytes(rec[8..].try_into().unwrap());
                    report("V5_BT", fp, lr, next);
                    if next <= fp || next - fp > 1 << 22 {
                        break;
                    }
                    fp = next;
                }
                #[cfg(feature = "fusion-chromium-internet")]
                if ec == 0x3c {
                    isolate_fault!(5);
                    main_trap = proc.p.owner.pid == owner::PID && !proc.m.corrupt;
                }
                code = Err(-4);
                break;
            }
        }
    }
    #[cfg(feature = "fusion-chromium-internet")]
    let failed_display = main_trap && code == Err(-4) && browser.fd.iter().enumerate().any(|(i, fd)| {
        browser.display[i] && fd.is_some_and(|f| {
            f.index == STREAM && wstream::trace::out_of_memory(f.pos)
        })
    });
    report("V5_TASK", calls, browser.opened, first.resident as u64);
    if let Some(data) = child.as_mut() {
        report(
            "V5_CHILD",
            data.owner.pid,
            data.opened,
            second.resident as u64,
        )
    }
    #[cfg(feature = "v0303-browser-x11-selftest")]
    {
        for f in browser.fd.iter().flatten().filter(|f| f.index == STREAM) {
            browser_unix::close(owner::PID as u32, f.pos)?;
        }
        pump(false);
    }
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    let drained = {
        let mut drained = role_runtime::close(&mut browser);
        #[cfg(feature = "fusion-chromium-internet")]
        if let Some(wl) = browser.wl.take() {
            drained = drained.and(browser_unix::return_browser(wl));
        }
        if let Some(data) = child.as_mut() {
            drained = drained.and(role_runtime::close(data));
        }
        for role in roles {
            if let Some((data, _)) = role.live.as_mut() {
                drained = drained.and(role_runtime::close(data));
            }
            role.live = None;
        }
        pump(false);
        drained
    };
    ipc.finish();
    #[cfg(feature = "fusion-chromium-internet")]
    {
        report("V5_IPC_PAIRS", retries, recovered, exhausted);
        report_ipc("V5_IPC_END");
    }
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    drained?;
    #[cfg(feature = "fusion-chromium-internet")]
    {
        // Only a completed teardown may return to the desktop. Preserve
        // the failure code in the diagnostic. Early errors still fail closed.
        if matches!(code, Err(-4 | -110)) || (user_fault && code == Err(-14)) {
            report("V5_PEAK_BZG", vms[0].peak as u64, vms[1].peak as u64, vms[2].peak as u64);
            report("V5_PEAK_NR", vms[3].peak as u64, vms[4].peak as u64, 0);
            *display_oom = failed_display;
            report("V5_SESSION_END", code.unwrap_err().unsigned_abs(), calls, u64::from(failed_display));
            return Ok(1);
        }
    }
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    if role_exited && code.is_ok() && !cfg!(feature = "fusion-chromium-internet") {
        return Err(-10);
    }
    code
}
