//! Connection-local Wayland object state for display diagnostics and canvas admission.
//! Decode committed bytes only. Loss of framing or capacity stops observation
//! of that socket. No new GPU referral is admitted without a live trace.
use super::report;

const PREFIX: usize = 96;
const FIRST_SERVER_ID: u32 = 0xff00_0000;
const SESSIONS: usize = 2;
const OBJECTS: usize = 96;

#[derive(Clone, Copy)]
struct Frame {
    saved: [u8; PREFIX],
    used: usize,
}
impl Frame {
    const EMPTY: Self = Self {
        saved: [0; PREFIX],
        used: 0,
    };

    // Length is a little-endian u16 including the two header words. Never
    // scan a payload for another header. Skip long unrelated messages whole.
    fn next(&mut self, bytes: &mut &[u8]) -> Result<Option<[u8; PREFIX]>, ()> {
        if self.used < 8 {
            self.take(bytes, 8);
            if self.used < 8 {
                return Ok(None);
            }
        }
        let len = word(&self.saved, 4) as usize >> 16;
        if len < 8 || len % 4 != 0 || word(&self.saved, 0) == 0 {
            return Err(());
        }
        self.take(bytes, len);
        if self.used < len {
            return Ok(None);
        }
        self.used = 0;
        Ok((len <= PREFIX).then_some(self.saved))
    }

    fn take(&mut self, bytes: &mut &[u8], end: usize) {
        let n = (end - self.used).min(bytes.len());
        let keep = n.min(PREFIX.saturating_sub(self.used));
        if keep != 0 {
            self.saved[self.used..self.used + keep].copy_from_slice(&bytes[..keep]);
        }
        self.used += n;
        *bytes = &bytes[n..];
    }
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

// A string occupies its declared length including one trailing NUL, rounded
// to a word. The whole remaining signature must have exactly tail bytes.
fn string(bytes: &[u8], offset: usize, tail: usize) -> Option<&[u8]> {
    let length = u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?) as usize;
    let end = offset + 4 + length;
    if length == 0 || end.next_multiple_of(4) + tail != bytes.len() || bytes[end - 1] != 0 {
        return None;
    }
    Some(&bytes[offset + 4..end - 1])
}

#[derive(Clone, Copy)]
enum Object {
    Empty,
    Registry,
    Compositor,
    Shm,
    Manager,
    Activation,
    ActivationToken,
    Seat,
    Input {
        keyboard: bool,
        surface: u32,
        down: bool,
    },
    Surface {
        // None means unchanged, Some(0) explicitly detaches on commit.
        pending: Option<u32>,
        current: u32,
    },
    Xdg {
        surface: u32,
        top: u32,
        serial: Option<u32>,
        acked: bool,
    },
    Top,
    Pool(u32),
    Buffer {
        busy: bool,
    },
    // Client IDs cannot name another allocation until wl_display.delete_id.
    Retired,
}

#[derive(Clone, Copy)]
struct Global {
    registry: u32,
    name: u32,
    kind: u32,
    version: u32,
}

struct Trace {
    raw: u64,
    #[cfg(any(test, feature = "fusion-chromium-internet"))]
    no_memory: bool,
    directions: [Frame; 2],
    globals: [Option<Global>; 12],
    objects: [(u32, Object); OBJECTS],
    capacities: [u32; cyxia_posix::ancillary::MAX_RIGHTS],
    rights: usize,
}
impl Trace {
    const EMPTY: Self = Self {
        raw: 0,
        #[cfg(any(test, feature = "fusion-chromium-internet"))]
        no_memory: false,
        directions: [Frame::EMPTY; 2],
        globals: [None; 12],
        objects: [(0, Object::Empty); OBJECTS],
        capacities: [0; cyxia_posix::ancillary::MAX_RIGHTS],
        rights: 0,
    };

    fn emit(&self, label: &str, b: u32, c: u32) {
        report(label, self.raw, b.into(), c.into());
    }
    fn find(&self, id: u32) -> Option<usize> {
        if id <= 1 {
            return None;
        }
        self.objects.iter().position(|e| e.0 == id)
    }
    fn add(&mut self, id: u32, object: Object) -> bool {
        if !(2..FIRST_SERVER_ID).contains(&id) || self.find(id).is_some() {
            return false;
        }
        if let Some(entry) = self.objects.iter_mut().find(|e| e.0 == 0) {
            *entry = (id, object);
            true
        } else {
            self.disable(2);
            false
        }
    }
    fn disable(&mut self, reason: u32) {
        self.emit("V5_WL_TRACE_STOP", reason, 0);
        self.raw = 0;
    }
    fn remove(&mut self, id: u32) {
        if id < 2 {
            return;
        }
        for entry in &mut self.objects {
            if entry.0 == id {
                *entry = (0, Object::Empty);
                continue;
            }
            match &mut entry.1 {
                Object::Surface { pending, current } => {
                    if *pending == Some(id) {
                        *pending = None;
                    }
                    if *current == id {
                        *current = 0;
                    }
                }
                Object::Input { surface, down, .. } if *surface == id => {
                    *surface = 0;
                    *down = false;
                }
                Object::Xdg {
                    surface,
                    top,
                    acked,
                    ..
                } if *surface == id || *top == id => {
                    *surface = 0;
                    *top = 0;
                    *acked = false;
                }
                _ => {}
            }
        }
        for g in &mut self.globals {
            if g.is_some_and(|g| g.registry == id) {
                *g = None;
            }
        }
    }
    fn registry(&mut self, id: u32, sent: bool, packet: &[u8]) {
        let len = packet.len();
        let kind = match string(packet, 12, if sent { 8 } else { 4 }) {
            Some(b"wl_compositor") => 1,
            Some(b"wl_shm") => 2,
            Some(b"xdg_wm_base") => 3,
            Some(b"wl_seat") => 4,
            Some(b"xdg_activation_v1") => 5,
            _ => return,
        };
        let name = word(packet, 8);
        let version = word(packet, len - if sent { 8 } else { 4 });
        if version == 0 {
            return;
        }
        if !sent {
            if let Some(slot) = self.globals.iter_mut().find(|slot| slot.is_none()) {
                *slot = Some(Global {
                    registry: id,
                    name,
                    kind,
                    version,
                });
            } else {
                self.disable(3);
            }
            return;
        }
        let new = word(packet, len - 4);
        if self
            .globals
            .iter()
            .flatten()
            .any(|g| g.registry == id && g.name == name && g.kind == kind && version <= g.version)
            && self.add(
                new,
                match kind {
                    1 => Object::Compositor,
                    2 => Object::Shm,
                    3 => Object::Manager,
                    4 => Object::Seat,
                    _ => Object::Activation,
                },
            )
        {
            self.emit("V5_WL_BIND", kind, new);
        }
    }
    fn packet(&mut self, sent: bool, bytes: &[u8]) {
        let id = word(bytes, 0);
        let op = word(bytes, 4) & 0xffff;
        let len = bytes.len();
        let a = if len >= 12 { word(bytes, 8) } else { 0 };
        let b = if len >= 16 { word(bytes, 12) } else { 0 };
        if id == 1 {
            match (sent, op, len) {
                (true, 1, 12) if self.add(a, Object::Registry) => self.emit("V5_WL_REG", a, 0),
                (false, 1, 12) => self.remove(a),
                #[cfg(any(test, feature = "fusion-chromium-internet"))]
                (false, 0, 20..) => {
                    // wl_display.error(object, code, message). Only the
                    // authenticated compositor can send this event.
                    self.no_memory = a != 0 && b == 2 && string(bytes, 16, 0).is_some();
                    self.emit("V5_WL_DISPLAY_ERR", a, b);
                }
                _ => {}
            }
            return;
        }
        let Some(i) = self.find(id) else { return };
        use Object::*;
        // Request and event opcodes from wayland.xml and stable/xdg-shell.xml.
        match (self.objects[i].1, sent, op, len) {
            // xdg-activation-v1.xml. Track the object identity only. Token
            // contents and activation policy belong to the compositor.
            (Activation, true, 1, 12) => {
                self.add(a, ActivationToken);
            }
            (ActivationToken, true, 4, 8) | (Activation, true, 0, 8) => {
                self.objects[i].1 = Retired;
            }
            (Seat, true, 0 | 1, 12) => {
                let keyboard = op == 1;
                if self.add(
                    a,
                    Input {
                        keyboard,
                        surface: 0,
                        down: false,
                    },
                ) {
                    self.emit(
                        if keyboard {
                            "V5_WL_KEYBOARD"
                        } else {
                            "V5_WL_POINTER"
                        },
                        a,
                        id,
                    )
                }
            }
            (Input { keyboard, .. }, false, _, _) if op == u32::from(keyboard) => {
                // Pointer enter includes x/y. Keyboard enter ends in a
                // length-prefixed array of u32 keys. Never record its values.
                let framed = if keyboard {
                    len >= 20 && word(bytes, 16) as usize == len - 20
                } else {
                    len == 24
                };
                let valid = framed
                    && self
                        .find(b)
                        .is_some_and(|j| matches!(self.objects[j].1, Surface { .. }));
                let surface = if valid { b } else { 0 };
                self.objects[i].1 = Input {
                    keyboard,
                    surface,
                    down: false,
                };
                if valid {
                    self.emit(
                        if keyboard {
                            "V5_WL_KEY_ENTER"
                        } else {
                            "V5_WL_PTR_ENTER"
                        },
                        id,
                        surface,
                    );
                }
            }
            (Input { keyboard, .. }, false, _, 16) if op == 1 + u32::from(keyboard) => {
                self.objects[i].1 = Input {
                    keyboard,
                    surface: 0,
                    down: false,
                };
            }
            (
                Input {
                    keyboard,
                    surface,
                    down,
                },
                false,
                3,
                24,
            ) if surface != 0 => {
                // Only the two explicitly injected controls are observed.
                let state = word(bytes, 20);
                if word(bytes, 16) == if keyboard { 30 } else { 272 }
                    && state <= 1
                    && (state != 0) != down
                {
                    self.objects[i].1 = Input {
                        keyboard,
                        surface,
                        down: state != 0,
                    };
                    self.emit(
                        if keyboard {
                            "V5_WL_KEY"
                        } else {
                            "V5_WL_BUTTON"
                        },
                        surface,
                        state,
                    );
                }
            }
            (Input { keyboard, .. }, true, _, 8) if op == u32::from(!keyboard) => self.remove(id),
            (Seat, true, 3, 8) => self.remove(id),
            (Registry, _, 0, _) => self.registry(id, sent, bytes),
            (Registry, false, 1, 12) => {
                for g in &mut self.globals {
                    if g.is_some_and(|g| g.registry == id && g.name == a) {
                        *g = None;
                    }
                }
            }
            (Compositor, true, 0, 12)
                if self.add(
                    a,
                    Surface {
                        pending: None,
                        current: 0,
                    },
                ) =>
            {
                self.emit("V5_WL_SURFACE", a, id)
            }
            (Manager, true, 2, 16)
                if self
                    .find(b)
                    .is_some_and(|j| matches!(self.objects[j].1, Surface { .. }))
                    && !self
                        .objects
                        .iter()
                        .any(|(_, obj)| matches!(obj,Xdg{surface,..} if *surface==b))
                    && self.add(
                        a,
                        Xdg {
                            surface: b,
                            top: 0,
                            serial: None,
                            acked: false,
                        },
                    ) =>
            {
                self.emit("V5_WL_XDG", a, b)
            }
            (
                Xdg {
                    surface, top: 0, ..
                },
                true,
                1,
                12,
            ) if surface != 0 && self.add(a, Top) => {
                self.objects[i].1 = Xdg {
                    surface,
                    top: a,
                    serial: None,
                    acked: false,
                };
                self.emit("V5_WL_TOP", a, id);
            }
            #[cfg(feature = "fusion-chromium-internet")]
            (Top, false, 0, 20..) => self.emit("V5_WL_SIZE", a, b),
            #[cfg(feature = "fusion-chromium-internet")]
            (Top, false, 1, 8) => self.emit("V5_WL_CLOSE", id, 0),
            #[cfg(feature = "fusion-chromium-internet")]
            (Top, true, 0 | 9 | 10 | 11 | 12, _) => self.emit("V5_WL_REQUEST", id, op),
            (Top, true, 2, _)
                if self
                    .objects
                    .iter()
                    .any(|(_, obj)| matches!(obj,Xdg{top,..} if *top==id)) =>
            {
                let stage = match string(bytes, 8, 0) {
                    Some(b"Cyxia input ready") => 1,
                    Some(b"Cyxia pointer accepted") => 2,
                    Some(b"Cyxia key accepted") => 3,
                    _ => return,
                };
                self.emit("V5_WL_TITLE", id, stage);
            }
            (Xdg { surface, top, .. }, false, 0, 12) if top != 0 => {
                self.objects[i].1 = Xdg {
                    surface,
                    top,
                    serial: Some(a),
                    acked: false,
                };
                self.emit("V5_WL_CONFIG", id, a);
            }
            (
                Xdg {
                    surface,
                    top,
                    serial: Some(s),
                    ..
                },
                true,
                4,
                12,
            ) if top != 0 && s == a => {
                self.objects[i].1 = Xdg {
                    surface,
                    top,
                    serial: None,
                    acked: true,
                };
                self.emit("V5_WL_ACK", id, a);
            }
            // The fd argument of create_pool consumes SCM_RIGHTS, no wire
            // word. Its backing size comes only from a successful sendmsg.
            (Shm, true, 0, 16) if self.rights != 0 => {
                let capacity = self.capacities[0];
                self.capacities.copy_within(1..self.rights, 0);
                self.rights -= 1;
                if b > 0 && b <= capacity && self.add(a, Pool(b)) {
                    self.emit("V5_WL_POOL", a, b)
                }
            }
            (Pool(size), true, 0, 32) => {
                let (w, h, stride, format) = (
                    word(bytes, 16),
                    word(bytes, 20),
                    word(bytes, 24),
                    word(bytes, 28),
                );
                // Chromium uses ARGB8888 or XRGB8888. All signed dimensions
                // must be positive and fit inside the admitted pool.
                if format <= 1
                    && w > 0
                    && h > 0
                    && u64::from(w) * 4 <= u64::from(stride)
                    && u64::from(stride) * u64::from(h) + u64::from(b) <= u64::from(size)
                    && self.add(a, Buffer { busy: false })
                {
                    self.emit("V5_WL_BUFFER", a, id);
                }
            }
            (Surface { current, .. }, true, 1, 20) => {
                let valid = self
                    .find(a)
                    .is_some_and(|j| matches!(self.objects[j].1, Buffer { .. }));
                self.objects[i].1 = Surface {
                    pending: (valid || a == 0).then_some(a),
                    current,
                };
                if valid {
                    self.emit("V5_WL_ATTACH", id, a);
                }
            }
            (
                Surface {
                    pending: Some(next),
                    current,
                },
                true,
                6,
                8,
            ) => {
                self.objects[i].1 = Surface {
                    pending: None,
                    current: next,
                };
                if next == 0 {
                    self.emit("V5_WL_DETACH", id, current);
                    return;
                }
                if let Some(j) = self.find(next) {
                    self.objects[j].1 = Buffer { busy: true };
                }
                // A swap does not authorize reuse of the old frame. Only a
                // release from this connection retires its outstanding use.
                if current != 0 && current != next {
                    self.emit("V5_WL_SWAP", current, next);
                }
                if self.objects.iter().any(|(_, object)| {
                    matches!(object, Xdg { surface, top, acked: true, .. } if *surface == id && *top != 0)
                }) {
                    self.emit("V5_WL_COMMIT", id, next);
                }
            }
            (Buffer { busy: true }, false, 0, 8) => {
                self.objects[i].1 = Buffer { busy: false };
                self.emit("V5_WL_RELEASE", id, 0);
            }
            (Buffer { .. }, true, 0, 8) | (Pool(_), true, 1, 8) => {
                // Destroy invalidates the protocol ID, not the backing.
                // The receiver's OFD and mappings own their own references.
                let busy = matches!(self.objects[i].1, Buffer { busy: true });
                self.remove(id);
                self.objects[i] = (id, Retired);
                self.emit("V5_WL_RETIRE", id, u32::from(busy));
            }
            (Surface { .. } | Xdg { .. } | Top | Manager, true, 0, 8)
            | (Shm, true, 1, 8)
            | (Compositor, true, 2, 8) => self.remove(id),
            _ => {}
        }
    }

    fn feed(&mut self, sent: bool, mut bytes: &[u8], sizes: &[u32]) {
        if sizes.len() > self.capacities.len() - self.rights {
            self.disable(4);
            return;
        }
        self.capacities[self.rights..self.rights + sizes.len()].copy_from_slice(sizes);
        self.rights += sizes.len();
        while !bytes.is_empty() && self.raw != 0 {
            match self.directions[usize::from(sent)].next(&mut bytes) {
                Err(()) => self.disable(1),
                Ok(Some(frame)) => {
                    let len = (word(&frame, 4) >> 16) as usize;
                    self.packet(sent, &frame[..len]);
                }
                Ok(None) => {}
            }
        }
    }
}

// CPU0 runs only between guest turns. No IRQ, DMA, thread or AP calls these
// routines. No reference escapes and the observer never dispatches a guest.
const _: () = assert!(core::mem::size_of::<Trace>() <= 4096);
static mut TRACES: [Trace; SESSIONS] = [const { Trace::EMPTY }; SESSIONS];
fn with(f: impl FnOnce(&mut [Trace; SESSIONS])) {
    // SAFETY: the foreground boundary above serializes each observation.
    f(unsafe { &mut *core::ptr::addr_of_mut!(TRACES) });
}
pub(in super::super) fn start(raw: u64) {
    with(|all| {
        if let Some(s) = all.iter_mut().find(|s| s.raw == 0) {
            *s = Trace::EMPTY;
            s.raw = raw;
        } else {
            report("V5_WL_TRACE_STOP", raw, 5, 0)
        }
    })
}
#[cfg(any(test, feature = "fusion-chromium-internet"))]
pub(in super::super) fn out_of_memory(raw: u64) -> bool {
    let mut found = false;
    with(|all| {
        found = raw != 0 && all.iter().any(|s| s.raw == raw && s.no_memory);
    });
    found
}

pub(in super::super) fn stop(raw: u64) {
    with(|all| {
        if let Some(s) = all.iter_mut().find(|s| s.raw == raw) {
            s.raw = 0;
        }
    })
}

/// Validate side-effect-free against the same display and reserve the
/// entire prefix. Never search the payload for an allocation signature.
pub(in super::super) fn canvas_prefix(raw: u64, bytes: &[u8], size: u32) -> Option<usize> {
    if raw == 0 || size == 0 || bytes.len() < 48 {
        return None;
    }
    let mut result = None;
    with(|all| {
        if let Some(s) = all.iter().find(|s| s.raw == raw) {
            result = allocation(s, bytes, size);
            #[cfg(feature = "fusion-chromium-internet")]
            if result.is_none() || result.is_some_and(|n| n >= 100) {
                let mut rest = bytes;
                for label in ["V5_WL_BATCH1", "V5_WL_BATCH2", "V5_WL_BATCH3"] {
                    if rest.len() < 8 {
                        break;
                    }
                    let id = word(rest, 0);
                    let header = word(rest, 4);
                    let len = (header >> 16) as usize;
                    let kind = match s.find(id).map(|i| s.objects[i].1) {
                        Some(Object::Top) => 1,
                        Some(Object::Surface { .. }) => 2,
                        Some(Object::Shm) => 3,
                        Some(Object::Pool(_)) => 4,
                        Some(Object::Buffer { .. }) => 5,
                        Some(Object::Xdg { .. }) => 6,
                        Some(Object::Retired) => 7,
                        Some(Object::Activation) => 9,
                        Some(Object::ActivationToken) => 10,
                        Some(_) => 8,
                        None => 0,
                    };
                    report(label, id.into(), header.into(), kind);
                    if len < 8 || len > rest.len() || len % 4 != 0 {
                        break;
                    }
                    rest = &rest[len..];
                }
            }
        }
    });
    result
}

fn allocation(s: &Trace, mut bytes: &[u8], size: u32) -> Option<usize> {
    if s.rights != 0
        || s.directions[1].used != 0
        || s.objects.iter().filter(|e| e.0 == 0).take(2).count() != 2
    {
        return None;
    }
    let total = bytes.len();
    let mut retired = [false; OBJECTS];
    while bytes.len() >= 48 {
        let slot = s.find(word(bytes, 0))?;
        let header = word(bytes, 4);
        let len = (header >> 16) as usize;
        // These requests never consume an fd or introduce a new object.
        // A title is an opaque, length-delimited string. Never record it.
        match (s.objects[slot].1, header & 0xffff, len) {
            (Object::Shm, 0, 16) => break,
            // A pending title/size update can be committed immediately
            // before the next allocation in the very same display flush.
            (Object::Surface { .. }, 6, 8) => {}
            (Object::Activation, 2, 20..) => {
                let packet = bytes.get(..len)?;
                let value = string(packet, 8, 4)?;
                let surface = s.find(word(packet, len - 4))?;
                if value.is_empty()
                    || value.contains(&0)
                    || core::str::from_utf8(value).is_err()
                    || !matches!(s.objects[surface].1, Object::Surface { .. })
                {
                    return None;
                }
            }
            (Object::ActivationToken, 4, 8)
            | (Object::Buffer { .. }, 0, 8)
            | (Object::Pool(_), 1, 8)
                if !retired[slot] =>
            {
                retired[slot] = true
            }
            (Object::Top, 2, 16..) => {
                let title = string(bytes.get(..len)?, 8, 0)?;
                if title.contains(&0) || core::str::from_utf8(title).is_err() {
                    return None;
                }
            }
            _ => return None,
        }
        bytes = bytes.get(len..)?;
    }
    if bytes.len() < 48 {
        return None;
    }
    if word(bytes, 4) != 16 << 16 || word(bytes, 20) != 32 << 16 {
        return None;
    }
    let (pool, buffer) = (word(bytes, 8), word(bytes, 24));
    let (w, h, stride, format) = (
        word(bytes, 32),
        word(bytes, 36),
        word(bytes, 40),
        word(bytes, 44),
    );
    if word(bytes, 12) != size
        || word(bytes, 16) != pool
        || word(bytes, 28) != 0
        || !(2..FIRST_SERVER_ID).contains(&pool)
        || !(2..FIRST_SERVER_ID).contains(&buffer)
        || pool == buffer
        || format > 1
        || w.checked_mul(4) != Some(stride)
        || h.checked_mul(stride) != Some(size)
    {
        return None;
    }
    if s.find(pool).is_some() || s.find(buffer).is_some() {
        return None;
    }
    Some(total - bytes.len() + 48)
}

pub(in super::super) fn observe(raw: u64, sent: bool, bytes: &[u8], sizes: &[u32]) {
    if raw == 0 || bytes.is_empty() {
        return;
    }
    with(|all| {
        if let Some(s) = all.iter_mut().find(|s| s.raw == raw) {
            s.feed(sent, bytes, sizes);
        }
    })
}
