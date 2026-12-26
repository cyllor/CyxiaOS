//! Single-owner desktop on the Fusion GOP display. Event-driven, no allocator.
use super::*;
use cyxia_ai_fs::{Kind, Path};

unsafe extern "C" {
    fn graphics() -> i32;
    fn present(pixels: *const u32) -> bool;
    fn next_event(x: *mut i32, y: *mut i32) -> u32;
    fn clock_value() -> u32;
}

const W: usize = 1024;
const H: usize = 768;
const WALL: usize = W * H * 4;
const FONT: usize = WALL + 5 * 64 * 64 * 4;
const ART: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/desktop.bin"));
const CHARS: &str = include_str!(concat!(env!("OUT_DIR"), "/alphabet"));
const WHITE: u32 = 0xffffff;
const MUTED: u32 = 0xaabbd2;
const AQUA: u32 = 0x7af1e1;
const INK: u32 = 0x101b35;
const LABELS: [&str; 5] = ["文件", "便笺", "终端", "系统", "电源"];
const UP: u32 = 0x10001;
const DOWN: u32 = 0x10002;
const RIGHT: u32 = 0x10003;
const LEFT: u32 = 0x10004;
const ESC: u32 = 0x10017;
const F2: u32 = 0x1000c;
const MOVE: u32 = 0x20000;
const CLICK: u32 = 0x20001;

#[derive(Clone, Copy)]
enum Font {
    Body,
    Title,
    Time,
    Mono,
}
use Font::*;

fn glyph(font: Font, ch: char) -> (i32, usize, &'static [u8]) {
    let count = CHARS.chars().count();
    let (base, cell, alphabet) = match font {
        Body => (FONT, 24, CHARS),
        Title => (FONT + 577 * count, 32, CHARS),
        Time => (FONT + 1602 * count, 108, "0123456789:"),
        Mono => (FONT + 1602 * count + 11 * 11665, 24, CHARS),
    };
    let i = alphabet.chars().position(|c| c == ch).unwrap_or(0);
    let start = base + i * (1 + cell * cell);
    (
        ART[start] as i32,
        cell,
        &ART[start + 1..start + 1 + cell * cell],
    )
}

struct Frame([u32; W * H]);
impl Frame {
    fn pixel(&mut self, x: i32, y: i32, c: u32, alpha: u32) {
        if !(0..W as i32).contains(&x) || !(0..H as i32).contains(&y) {
            return;
        }
        let p = &mut self.0[y as usize * W + x as usize];
        let a = alpha + 1;
        let blend = |mask| (((*p & mask) * (256 - a) + (c & mask) * a) >> 8) & mask;
        *p = blend(0xff00ff) | blend(0xff00);
    }
    fn rect(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, c: u32, a: u32) {
        for v in 0..h {
            let dy = (r - v.min(h - 1 - v)).max(0);
            let inset = r - (r * r - dy * dy).isqrt();
            for u in inset..w - inset {
                self.pixel(x + u, y + v, c, a);
            }
        }
    }
    fn text(&mut self, x: i32, y: i32, s: &str, font: Font, c: u32) {
        let mut pen = x;
        for ch in s.chars() {
            let (advance, size, mask) = glyph(font, ch);
            for (j, &a) in mask.iter().enumerate() {
                if a != 0 {
                    self.pixel(pen + (j % size) as i32, y + (j / size) as i32, c, a as u32);
                }
            }
            pen += advance;
        }
    }
    fn center(&mut self, x: i32, y: i32, s: &str, font: Font, c: u32) {
        let width: i32 = s.chars().map(|ch| glyph(font, ch).0).sum();
        self.text(x - width / 2, y, s, font, c);
    }
    fn icon(&mut self, i: usize, x: i32, y: i32) {
        let start = WALL + i * 64 * 64 * 4;
        for (j, p) in ART[start..start + 16384].chunks_exact(4).enumerate() {
            if p[3] != 0 {
                self.pixel(
                    x + j as i32 % 64,
                    y + j as i32 / 64,
                    u32::from_le_bytes([p[0], p[1], p[2], 0]),
                    p[3] as u32,
                );
            }
        }
    }
    fn home(&mut self, ui: &Desktop, clock: u32, storage: bool) {
        for (pixel, src) in self.0.iter_mut().zip(ART[..WALL].chunks_exact(4)) {
            *pixel = u32::from_le_bytes(src.try_into().unwrap());
        }
        self.rect(0, 0, 1024, 42, 0, 0x060e25, 155);
        for i in 0..12 {
            self.rect(31 - i, 10 + i, 2 * i + 1, 1, 0, AQUA, 255);
            self.rect(31 - i, 32 - i, 2 * i + 1, 1, 0, 0x61adff, 255);
        }
        self.rect(29, 18, 6, 6, 3, INK, 255);
        self.text(54, 9, "CyxiaOS", Title, WHITE);
        self.text(163, 12, "桌面", Body, MUTED);
        self.rect(778, 17, 8, 8, 4, if storage { AQUA } else { 0xffbf70 }, 255);
        self.text(
            795,
            12,
            if storage { "本地存储" } else { "仅内存" },
            Body,
            WHITE,
        );
        self.text(879, 12, "ARM64", Body, MUTED);
        self.text(957, 12, "电源", Body, WHITE);
        if ui.app.is_none() {
            let mut time = Text::<24>::new();
            let _ = write!(time, "{:02}:{:02}", (clock >> 8) & 255, clock & 255);
            self.center(512, 99, time.as_str(), Time, WHITE);
            let mut date = Text::<48>::new();
            let _ = write!(date, "{} 月 {} 日", clock >> 24, (clock >> 16) & 255);
            self.center(512, 204, date.as_str(), Title, WHITE);
            let radius = if ui.pointer { 117 } else { 173 };
            self.rect(512 - radius, 577, 2 * radius, 34, 17, INK, 145);
            self.center(
                512,
                584,
                if ui.pointer {
                    "单击图标或按数字键打开应用"
                } else {
                    "按数字键打开应用   ·   方向键选择   ·   回车打开"
                },
                Body,
                WHITE,
            );
        }
        self.rect(237, 624, 550, 120, 29, 0x020915, 95);
        self.rect(237, 620, 550, 120, 29, 0xcbdfff, 105);
        self.rect(238, 621, 548, 118, 28, 0x121c35, 221);
        for (i, label) in LABELS.iter().enumerate() {
            let x = 304 + i as i32 * 104;
            if ui.app.unwrap_or(ui.focus) == i {
                self.rect(x - 46, 629, 92, 102, 19, 0xddefff, 44);
                self.rect(x - 10, 726, 20, 3, 1, AQUA, 255);
            }
            self.icon(i, x - 32, 635);
            let mut tag = Text::<32>::new();
            let _ = write!(tag, "{}  {}", i + 1, label);
            self.center(x, 701, tag.as_str(), Body, WHITE);
        }
    }
    fn window(&mut self, i: usize, subtitle: &str) {
        self.rect(141, 107, 742, 472, 24, 0x070b1d, 60);
        self.rect(145, 99, 734, 470, 21, 0xbed7ff, 145);
        self.rect(146, 100, 732, 468, 20, INK, 249);
        self.text(173, 118, LABELS[i], Title, WHITE);
        self.text(248, 121, subtitle, Body, MUTED);
        self.text(780, 121, "Esc  关闭", Body, WHITE);
        self.rect(146, 158, 732, 1, 0, 0x526080, 150);
    }
    fn cursor(&mut self, x: i32, y: i32) {
        for i in 0..20 {
            let len = if i < 14 { i * 3 / 4 } else { 6 };
            let start = if i < 14 { 0 } else { 4 };
            for j in start..=len {
                self.pixel(
                    x + j,
                    y + i,
                    if j == start || j == len || i == 19 {
                        INK
                    } else {
                        WHITE
                    },
                    255,
                );
            }
        }
    }
}

struct Text<const N: usize> {
    bytes: [u8; N],
    n: usize,
}
impl<const N: usize> Text<N> {
    const fn new() -> Self {
        Self {
            bytes: [0; N],
            n: 0,
        }
    }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.n]).unwrap_or("")
    }
    fn clear(&mut self) {
        self.n = 0;
    }
    fn input(&mut self, k: u32) {
        match k {
            8 => self.n = self.n.saturating_sub(1),
            32..=126 if self.n < N => {
                self.bytes[self.n] = k as u8;
                self.n += 1;
            }
            _ => (),
        }
    }
}
impl<const N: usize> Write for Text<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.n + s.len();
        if end > N {
            return Err(fmt::Error);
        }
        self.bytes[self.n..end].copy_from_slice(s.as_bytes());
        self.n = end;
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum NoteState {
    Ready,
    Dirty,
    Full,
    ReadOnly,
    Saved,
    Volatile,
    Failed,
}

impl NoteState {
    fn label(self) -> &'static str {
        match self {
            Self::Ready => "按 F2 保存便笺和文件系统",
            Self::Dirty => "尚未保存",
            Self::Full => "便笺已满，最多 1024 个字符",
            Self::ReadOnly => "文件无法编辑，请在终端查看",
            Self::Saved => "已保存到本地磁盘",
            Self::Volatile => "仅内存，未保存到磁盘",
            Self::Failed => "写入失败，草稿已保留",
        }
    }
}

struct Desktop {
    app: Option<usize>,
    focus: usize,
    pointer: bool,
    x: i32,
    y: i32,
    selected: usize,
    input: Text<1152>,
    output: Text<8192>,
    note: Text<1024>,
    note_state: NoteState,
    power: usize,
    preview: bool,
}

fn lines(f: &mut Frame, s: &str, y: i32, rows: usize, c: u32) {
    // Keep the tail visible when typing or displaying a long command result.
    let count: usize = s.split('\n').map(|l| l.len().max(1).div_ceil(74)).sum();
    let mut skip = count.saturating_sub(rows);
    let mut top = y;
    for line in s.split('\n') {
        let line = line.trim_end_matches('\r');
        for row in 0..line.len().max(1).div_ceil(74) {
            if skip > 0 {
                skip -= 1;
                continue;
            }
            let mut printable = Text::<74>::new();
            for b in line.bytes().skip(row * 74).take(74) {
                printable.input(if (32..127).contains(&b) { b as u32 } else { 63 });
            }
            f.text(175, top, printable.as_str(), Mono, c);
            top += 22;
        }
    }
}
fn note_path() -> Path {
    Path::resolve(Path::ROOT, "/Notes.txt").unwrap()
}

impl Desktop {
    fn draw(&self, f: &mut Frame, fs: &FileSystem, active: Result<Active, ()>, clock: u32) {
        f.home(self, clock, active.is_ok());
        if let Some(i) = self.app {
            match i {
                0 => {
                    f.window(0, "上下选择文件，回车预览，退格返回");
                    if self.preview {
                        lines(f, self.output.as_str(), 180, 16, WHITE);
                    } else if fs.status().nodes == 0 {
                        f.center(512, 292, "还没有文件", Title, WHITE);
                        f.center(
                            512,
                            337,
                            "打开便笺写下内容，按 F2 保存到这里。",
                            Body,
                            MUTED,
                        );
                    } else {
                        for (n, e) in fs
                            .entries()
                            .enumerate()
                            .skip(self.selected / 10 * 10)
                            .take(10)
                        {
                            let y = 177 + (n % 10) as i32 * 37;
                            if n == self.selected {
                                f.rect(163, y - 6, 698, 34, 9, 0x285893, 235);
                            }
                            f.text(
                                176,
                                y,
                                if e.kind == Kind::Directory {
                                    "目录"
                                } else {
                                    "文件"
                                },
                                Body,
                                AQUA,
                            );
                            let path = e.path.as_str();
                            f.text(242, y, path.get(..53).unwrap_or(path), Mono, WHITE);
                            let mut len = Text::<24>::new();
                            let _ = write!(len, "{} B", e.len);
                            f.text(778, y, len.as_str(), Mono, MUTED);
                        }
                    }
                }
                1 => {
                    f.window(1, "/Notes.txt   ·   英文输入，回车换行");
                    f.rect(164, 175, 696, 311, 12, 0xfff7df, 255);
                    let mut shown = Text::<1030>::new();
                    let _ = write!(shown, "{}_", self.note.as_str());
                    lines(f, shown.as_str(), 188, 13, INK);
                    f.text(176, 511, self.note_state.label(), Body, MUTED);
                    f.rect(701, 498, 154, 48, 11, 0xffc95e, 255);
                    f.center(778, 512, "保存   F2", Body, INK);
                }
                2 => {
                    f.window(2, "输入 help 查看命令，输入 save 保存文件");
                    lines(f, self.output.as_str(), 176, 14, 0xd5efff);
                    f.rect(164, 496, 696, 48, 11, 0x080f20, 255);
                    f.text(176, 509, "cyxia>", Mono, AQUA);
                    let cmd = self.input.as_str();
                    let mut shown = Text::<80>::new();
                    let _ = write!(shown, "{}_", &cmd[cmd.len().saturating_sub(65)..]);
                    f.text(241, 509, shown.as_str(), Mono, WHITE);
                }
                3 => {
                    f.window(3, "系统信息");
                    f.icon(3, 188, 186);
                    f.text(272, 191, "CyxiaOS", Title, WHITE);
                    f.text(
                        272,
                        222,
                        "VMware Fusion   /   ARM64   /   UEFI",
                        Body,
                        MUTED,
                    );
                    let state = fs.status();
                    let mut detail = Text::<256>::new();
                    let _ = write!(
                        detail,
                        "{} 个文件及目录   /   {} B",
                        state.nodes, state.bytes
                    );
                    let mut storage = Text::<80>::new();
                    match active {
                        Ok(a) => {
                            let _ = write!(
                                storage,
                                "本地磁盘   ·   检查点 {}",
                                a.map_or(0, |(_, h)| h.generation)
                            );
                        }
                        Err(_) => {
                            let _ = write!(storage, "仅内存，保存已停用");
                        }
                    }
                    for (n, (k, v)) in [
                        ("显示", "1024 × 768   /   UEFI GOP"),
                        (
                            "输入",
                            if self.pointer {
                                "键盘和指针"
                            } else {
                                "键盘"
                            },
                        ),
                        ("文件系统", detail.as_str()),
                        ("存储", storage.as_str()),
                        ("运行环境", "固件桌面，支持本地文件与 AI 策略"),
                    ]
                    .iter()
                    .enumerate()
                    {
                        let y = 284 + n as i32 * 53;
                        f.rect(180, y - 12, 658, 1, 0, 0x435075, 180);
                        f.text(190, y, k, Body, MUTED);
                        f.text(353, y, v, Body, WHITE);
                    }
                }
                _ => {
                    f.window(4, "左右选择，回车确认");
                    f.center(512, 227, "电源选项", Title, WHITE);
                    f.center(512, 272, "重启或关机前，请保存文件和便笺。", Body, MUTED);
                    for (n, label) in ["取消", "重新启动", "关机"].iter().enumerate() {
                        let x = 334 + n as i32 * 178;
                        f.rect(
                            x - 78,
                            335,
                            156,
                            58,
                            14,
                            if n == self.power { 0x3670df } else { 0x293856 },
                            255,
                        );
                        f.center(x, 353, label, Body, WHITE);
                    }
                }
            }
        }
        if self.pointer {
            f.cursor(self.x, self.y);
        }
    }

    fn open(&mut self, i: usize, fs: &mut FileSystem) {
        self.app = Some(i);
        self.focus = i;
        self.selected = 0;
        self.power = 0;
        self.preview = false;
        if i == 1
            && !matches!(
                self.note_state,
                NoteState::Dirty | NoteState::Full | NoteState::Failed
            )
        {
            self.note.clear();
            self.note_state = match fs.read(note_path(), &mut self.note.bytes) {
                Ok(n) if self.note.bytes[..n].is_ascii() => {
                    self.note.n = n;
                    NoteState::Ready
                }
                Err(cyxia_ai_fs::Error::NotFound) => NoteState::Ready,
                _ => NoteState::ReadOnly,
            };
        }
    }

    fn event(
        &mut self,
        mut k: u32,
        shell: &mut Shell,
        buf: &mut [u8],
        active: &mut Result<Active, ()>,
    ) {
        let (x, y) = (self.x, self.y);
        if k == ESC || k == 27 || (k == CLICK && (758..868).contains(&x) && (99..160).contains(&y))
        {
            self.app = None;
            return;
        }
        if k == CLICK {
            if y < 42 && x >= 930 {
                self.open(4, shell.fs_mut());
                return;
            }
            if (623..740).contains(&y) && (252..772).contains(&x) {
                self.open((x as usize - 252) / 104, shell.fs_mut());
                return;
            }
        }
        match self.app {
            None => match k {
                49..=53 => self.open((k - 49) as usize, shell.fs_mut()),
                LEFT | UP => self.focus = (self.focus + 4) % 5,
                RIGHT | DOWN | 9 => self.focus = (self.focus + 1) % 5,
                13 => self.open(self.focus, shell.fs_mut()),
                _ => (),
            },
            Some(0) => {
                let fs = shell.fs_mut();
                let count = fs.status().nodes;
                if k == 8 {
                    self.preview = false;
                    return;
                }
                if self.preview || count == 0 {
                    return;
                }
                if k == CLICK && (163..862).contains(&x) && (171..541).contains(&y) {
                    let n = self.selected / 10 * 10 + (y - 171) as usize / 37;
                    if n < count {
                        self.selected = n;
                        k = 13;
                    }
                }
                match k {
                    UP => self.selected = self.selected.saturating_sub(1),
                    DOWN => self.selected = (self.selected + 1).min(count - 1),
                    13 => {
                        let entry = fs.entries().nth(self.selected);
                        if let Some(e) = entry {
                            self.output.clear();
                            let _ = writeln!(self.output, "{}\n", e.path.as_str());
                            if e.kind == Kind::File {
                                let mut data = [0; 4096];
                                match fs.read(e.path, &mut data) {
                                    Ok(n) => {
                                        let _ = self.output.write_str(
                                            core::str::from_utf8(&data[..n])
                                                .unwrap_or("Binary data"),
                                        );
                                    }
                                    Err(_) => {
                                        let _ = self.output.write_str("Read failed");
                                    }
                                }
                            }
                            self.preview = true;
                        }
                    }
                    _ => (),
                }
            }
            Some(1) => {
                if self.note_state == NoteState::ReadOnly {
                    return;
                }
                if k == F2 || (k == CLICK && (701..855).contains(&x) && (498..546).contains(&y)) {
                    if shell
                        .fs_mut()
                        .write(note_path(), &self.note.bytes[..self.note.n], false)
                        .is_err()
                    {
                        self.note_state = NoteState::Failed;
                        return;
                    }
                    *active = active.and_then(|a| save(shell.fs_mut(), buf, a));
                    self.note_state = if active.is_ok() {
                        NoteState::Saved
                    } else {
                        NoteState::Volatile
                    };
                } else if k == 13 || k == 8 || (32..127).contains(&k) {
                    if k != 8 && self.note.n == self.note.bytes.len() {
                        self.note_state = NoteState::Full;
                        return;
                    }
                    self.note_state = NoteState::Dirty;
                    if k == 13 {
                        let _ = self.note.write_str("\n");
                    } else {
                        self.note.input(k);
                    }
                }
            }
            Some(2) => {
                if k == 13 {
                    let cmd = self.input.as_str().trim();
                    self.output.clear();
                    if matches!(cmd, "poweroff" | "reboot") {
                        let selection = if cmd == "reboot" { 1 } else { 2 };
                        self.open(4, shell.fs_mut());
                        self.power = selection;
                    } else if cmd != "clear" {
                        let _ = writeln!(self.output, "cyxia> {cmd}");
                        if execute(cmd, shell, buf, active, &mut self.output).is_err() {
                            self.output.clear();
                            let _ = self.output.write_str("Output too long");
                        }
                    }
                    self.input.clear();
                } else {
                    self.input.input(k);
                }
            }
            Some(4) => {
                if k == CLICK && (335..393).contains(&y) && (256..768).contains(&x) {
                    if (x - 256) % 178 >= 156 {
                        return;
                    }
                    self.power = (x - 256) as usize / 178;
                    k = 13;
                }
                match k {
                    RIGHT | 9 => self.power = (self.power + 1) % 3,
                    LEFT => self.power = (self.power + 2) % 3,
                    13 if self.power == 0 => self.app = None,
                    // SAFETY: explicit confirmation; firmware takes over on reset.
                    13 => unsafe { reset_vm(self.power == 2) },
                    _ => (),
                }
            }
            _ => (),
        }
    }
}

pub(super) fn run(
    shell: &mut Shell,
    buf: &mut [u8],
    active: &mut Result<Active, ()>,
) -> Result<bool, fmt::Error> {
    // SAFETY: single firmware foreground task. The framebuffer isn't retained
    // by GOP after synchronous Blt. No input callback re-enters this loop.
    let mode = unsafe { graphics() };
    if mode == 0 {
        return Ok(false);
    }
    static mut FRAME: Frame = Frame([0; W * H]);
    let frame = unsafe { &mut *(&raw mut FRAME) };
    let mut ui = Desktop {
        app: None,
        focus: 0,
        pointer: mode == 2,
        x: 520,
        y: 540,
        selected: 0,
        note: Text::new(),
        input: Text::new(),
        output: Text::new(),
        note_state: NoteState::Ready,
        power: 0,
        preview: false,
    };
    let mut clock = unsafe { clock_value() };
    loop {
        ui.draw(frame, shell.fs_mut(), *active, clock);
        if !unsafe { present(frame.0.as_ptr()) } {
            return Ok(false);
        }
        loop {
            let k = unsafe { next_event(&mut ui.x, &mut ui.y) };
            if k == u32::MAX {
                return Ok(false);
            }
            if k == 0 {
                let now = unsafe { clock_value() };
                if now == clock {
                    continue;
                }
                clock = now;
            } else if k != MOVE {
                ui.event(k, shell, buf, active);
            }
            break;
        }
    }
}
