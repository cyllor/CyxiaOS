//! Signed native-owner model 3: closed, in-image dynamic PIE relocation.
//!
//! PT_DYNAMIC and DT_RELA are the authoritative input, including for stripped
//! ELF files. No interpreter, DT_NEEDED, PLT, symbol resolver, constructors or
//! dynamically allocated TLS is supplied by this model. Unsupported behavior
//! fails qualification before an image page is modified. It is a bounded
//! executable format step, not a claim that the Linux loader/libc closure runs.
use super::*;

pub const EXECUTION_MODEL: u32 = 3;
const MAX_DYNAMIC_ENTRIES: usize = 64;
const DT_NULL: u64 = 0;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_STRSZ: u64 = 10;
const DT_SYMENT: u64 = 11;
const DT_DEBUG: u64 = 21;
const DT_BIND_NOW: u64 = 24;
const DT_FLAGS: u64 = 30;
const DT_GNU_HASH: u64 = 0x6fff_fef5;
const DT_RELACOUNT: u64 = 0x6fff_fff9;
const DT_FLAGS_1: u64 = 0x6fff_fffb;

/// Translate exactly one verified file-backed LOAD interval. The image
/// parser has already rejected overlapping LOAD pages and arithmetic wrap.
fn file_offset(image: &PieImage<'_>, address: u64, length: u64) -> Result<usize, Error> {
    let segment = image.loads[..image.load_count]
        .iter()
        .flatten()
        .find(|segment| segment.contains_file(address, length))
        .ok_or(Error::Denied)?;
    let offset = address
        .checked_sub(segment.virtual_address)
        .and_then(|delta| segment.file_offset.checked_add(delta))
        .ok_or(Error::Invalid)?;
    if !within(offset, length, 0, image.verified_bytes.len() as u64) {
        return Err(Error::Denied);
    }
    usize::try_from(offset).map_err(|_| Error::Invalid)
}

pub(super) fn relocations(image: &PieImage<'_>) -> Result<(usize, usize), Error> {
    let bytes = image.verified_bytes;
    let headers = le64(bytes, 32)? as usize;
    let mut dynamic = None;
    for index in 0..usize::from(le16(bytes, 56)?) {
        let at = headers + index * 56;
        if le32(bytes, at)? != 2 {
            continue;
        }
        let flags = le32(bytes, at + 4)?;
        let offset = le64(bytes, at + 8)?;
        let address = le64(bytes, at + 16)?;
        let file_bytes = le64(bytes, at + 32)?;
        let memory_bytes = le64(bytes, at + 40)?;
        if dynamic.is_some()
            || !matches!(flags, PF_R | 6)
            || file_bytes == 0
            || file_bytes != memory_bytes
            || file_bytes % 16 != 0
            || file_bytes / 16 > MAX_DYNAMIC_ENTRIES as u64
            || le64(bytes, at + 48)? != 8
            || address % 8 != 0
            || offset % 8 != 0
            || file_offset(image, address, file_bytes)? as u64 != offset
        {
            return Err(Error::Denied);
        }
        dynamic = Some((offset as usize, file_bytes as usize / 16));
    }
    let (offset, count) = dynamic.ok_or(Error::Denied)?;
    let mut tags = [(0u64, 0u64); MAX_DYNAMIC_ENTRIES];
    let mut used = 0;
    let mut terminated = false;
    for index in 0..count {
        let at = offset + index * 16;
        let tag = le64(bytes, at)?;
        let value = le64(bytes, at + 8)?;
        if tag == DT_NULL {
            if value != 0 {
                return Err(Error::Denied);
            }
            terminated = true;
            continue;
        }
        if terminated || tags[..used].iter().any(|entry| entry.0 == tag) {
            return Err(Error::Denied);
        }
        match tag {
            DT_RELA | DT_RELASZ | DT_RELAENT | DT_RELACOUNT | DT_SYMTAB | DT_SYMENT | DT_STRTAB
            | DT_STRSZ | DT_HASH | DT_GNU_HASH => (),
            DT_FLAGS_1 if value & !(0x0800_0000 | 1) == 0 => (), // PIE, NOW
            DT_FLAGS if value & !(8 | 16) == 0 => (),            // BIND_NOW, STATIC_TLS
            DT_DEBUG | DT_BIND_NOW if value == 0 => (),
            // No DT_NEEDED/RPATH/RUNPATH/PLT/TEXTREL/init/fini or unknown
            // extension may silently acquire unimplemented loader semantics.
            _ => return Err(Error::Denied),
        }
        tags[used] = (tag, value);
        used += 1;
    }
    if !terminated {
        return Err(Error::Denied);
    }
    let get = |tag| {
        tags[..used]
            .iter()
            .find(|entry| entry.0 == tag)
            .map(|entry| entry.1)
    };

    // These linker metadata tables do not authorize symbol lookup. Validate
    // the mapped portions that this model consumes and their required pair.
    match (get(DT_SYMTAB), get(DT_SYMENT)) {
        (None, None) => (),
        (Some(address), Some(24)) => {
            let at = file_offset(image, address, 24)?;
            if address % 8 != 0 || bytes[at..at + 24].iter().any(|byte| *byte != 0) {
                return Err(Error::Denied);
            }
        }
        _ => return Err(Error::Denied),
    }
    match (get(DT_STRTAB), get(DT_STRSZ)) {
        (None, None) => (),
        (Some(address), Some(length)) if length != 0 => {
            let at = file_offset(image, address, length)?;
            if bytes[at] != 0 || bytes[at + length as usize - 1] != 0 {
                return Err(Error::Denied);
            }
        }
        _ => return Err(Error::Denied),
    }
    for (tag, minimum) in [(DT_HASH, 8), (DT_GNU_HASH, 16)] {
        if let Some(address) = get(tag) {
            if get(DT_SYMTAB).is_none() || address % 4 != 0 {
                return Err(Error::Denied);
            }
            file_offset(image, address, minimum)?;
        }
    }
    let result = match (get(DT_RELA), get(DT_RELASZ), get(DT_RELAENT)) {
        (None, None, None) => (0, 0),
        (Some(address), Some(length), Some(24))
            if address % 8 == 0
                && length % 24 == 0
                && length / 24 <= native_static::MAX_STATIC_RELOCATIONS as u64 =>
        {
            (file_offset(image, address, length)?, (length / 24) as usize)
        }
        _ => return Err(Error::Denied),
    };
    if get(DT_RELACOUNT).is_some_and(|value| value > result.1 as u64) {
        return Err(Error::Denied);
    }
    Ok(result)
}
