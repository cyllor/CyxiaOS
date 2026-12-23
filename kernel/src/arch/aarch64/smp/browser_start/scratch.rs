//! Each root has an ephemeral, directory-only /tmp. No package shadowing,
//! host paths, executable or file contents. All slots die with the trial.
use super::*;
pub(super) const START: usize = 2_000_000;
const N: usize = 16;
#[derive(Clone, Copy)]
struct Dir {
    path: [u8; 288],
    len: usize,
    mode: u32,
}
impl Dir {
    fn name(&self) -> &[u8] {
        &self.path[..self.len]
    }
}
pub(super) struct Scratch {
    dirs: [Dir; N],
}
impl Scratch {
    pub(super) fn new() -> Self {
        let mut v = Self {
            dirs: [Dir {
                path: [0; 288],
                len: 0,
                mode: 0,
            }; N],
        };
        v.dirs[0].path[..4].copy_from_slice(b"/tmp");
        v.dirs[0].len = 4;
        v.dirs[0].mode = 0o700;
        v
    }
    pub(super) fn lookup(&self, name: &[u8]) -> Option<usize> {
        if name.is_empty() {
            return None;
        }
        self.dirs
            .iter()
            .position(|d| d.name() == name)
            .map(|n| START + n)
    }
    pub(super) fn mode(&self, idx: usize) -> u32 {
        self.dirs[idx - START].mode
    }
    pub(super) fn mkdir(&mut self, name: &[u8], mode: u64) -> Result<u64> {
        if !name.starts_with(b"/tmp/") || mode & 0o700 != 0o700 || name.len() > 288 {
            return Err(-13);
        }
        if self.lookup(name).is_some() {
            return Err(-17);
        }
        let pos = name.iter().rposition(|&b| b == b'/').ok_or(-22i64)?;
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        if name == b"/tmp/.config/chromium" && self.lookup(b"/tmp/.config").is_none() {
            // GPU and utility roots have their own temporary configuration directory.
            self.mkdir(b"/tmp/.config", 0o700)?;
        }
        self.lookup(&name[..pos]).ok_or(-2i64)?;
        let dir = self
            .dirs
            .iter_mut()
            .find(|dir| dir.len == 0)
            .ok_or(-28i64)?;
        dir.path[..name.len()].copy_from_slice(name);
        dir.len = name.len();
        dir.mode = mode as u32 & 0o700;
        Ok(0)
    }
    pub(super) fn empty(&self, i: usize) -> bool {
        let name = self.dirs[i - START].name();
        !self.dirs.iter().any(|d| {
            d.name()
                .strip_prefix(name)
                .is_some_and(|tail| tail.starts_with(b"/"))
        })
    }
    pub(super) fn rmdir(&mut self, idx: usize) -> Result<u64> {
        if idx <= START {
            return Err(-13);
        }
        if !self.empty(idx) {
            return Err(-39);
        }
        self.dirs[idx - START].len = 0;
        Ok(0)
    }
}
