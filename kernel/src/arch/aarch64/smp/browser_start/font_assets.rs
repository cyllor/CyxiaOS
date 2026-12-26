//! A directory view of the bundled, immutable font files. Fontconfig's
//! packaged configuration names /test_fonts; expose no other host paths.
use super::*;

pub(super) const DIRECTORY: usize = 1_800_001;
pub(super) const NAME: &[u8] = b"/app/out/CyxiaOSArm64/test_fonts";

pub(super) fn resolve(path: &mut [u8; 288], len: usize) -> Result<usize> {
    let alias = b"/test_fonts";
    if &path[..len] != alias && !path[..len].starts_with(b"/test_fonts/") {
        return Ok(len);
    }
    let end = NAME.len() + len - alias.len();
    if end > path.len() {
        return Err(-36);
    }
    path.copy_within(alias.len()..len, NAME.len());
    path[..NAME.len()].copy_from_slice(NAME);
    Ok(end)
}

impl Process<'_> {
    // Only packaged font bytes can cross the browser -> renderer boundary.
    // Media::read validates every page before exposing its immutable slice.
    pub(super) fn font_bytes(&mut self, f: Fd) -> Result<Option<&'static [u8]>> {
        if f.index < ELFS || f.index >= FILES || f.flags & 3 != 0 || f.pos != 0 {
            return Ok(None);
        }
        let Some(file) = self.m.name(f.index).strip_prefix(NAME) else {
            return Ok(None);
        };
        let internet_font = cfg!(all(
            feature = "v0303-desktop-chrome-selftest",
            feature = "v0303-cosmic-net-internet"
        )) && matches!(
            file,
            b"/CyxiaTestSC1.otf"
                | b"/CyxiaTestSC2.otf"
                | b"/CyxiaTestSC3.otf"
                | b"/CyxiaTestSC4.otf"
                | b"/CyxiaTestSC5.otf"
                | b"/CyxiaTestSC6.otf"
        );
        if !internet_font
            && !matches!(
                file,
                b"/Arimo-Regular.ttf"
                    | b"/Arimo-Bold.ttf"
                    | b"/Tinos-Regular.ttf"
                    | b"/Cousine-Regular.ttf"
            )
        {
            return Ok(None);
        }
        let len = self.m.size(f.index) as usize;
        if !(1..=524288).contains(&len) {
            return Err(-13);
        }
        self.m.read(f.index, 0, len).map(Some)
    }

    pub(super) fn list_fonts(&mut self, fd: u64, dst: u64, len: u64) -> Result<u64> {
        let mut cursor = self.get(fd)?.pos as usize;
        let mut used = 0;
        let mut buf = [0; 1024];
        while cursor < FILES + 2 {
            let (ino, kind, name) = match cursor {
                0 => (DIRECTORY + 100, 4, b".".as_slice()),
                1 => (1, 4, b"..".as_slice()),
                _ => {
                    let i = cursor - 2;
                    let Some(name) = self
                        .m
                        .name(i)
                        .strip_prefix(NAME)
                        .and_then(|s| s.strip_prefix(b"/"))
                        .filter(|s| !s.is_empty() && !s.contains(&b'/'))
                    else {
                        cursor += 1;
                        continue;
                    };
                    (i + 100, 8, name)
                }
            };
            let n = (20 + name.len()).next_multiple_of(8);
            if used + n > buf.len().min(len as usize) {
                if used == 0 {
                    return Err(-22);
                }
                break;
            }
            cursor += 1;
            let row = &mut buf[used..used + n];
            row[..8].copy_from_slice(&(ino as u64).to_le_bytes());
            row[8..16].copy_from_slice(&(cursor as u64).to_le_bytes());
            row[16..18].copy_from_slice(&(n as u16).to_le_bytes());
            row[18] = kind;
            row[19..19 + name.len()].copy_from_slice(name);
            used += n;
        }
        self.write(dst, &buf[..used])?;
        self.p.fd[fd as usize].as_mut().unwrap().pos = cursor as u64;
        Ok(used as u64)
    }
}
