//! Bounded static TLS and in-image RELATIVE relocations for native-owner model 2.
//!
//! This is not a dynamic loader: PT_INTERP/PT_DYNAMIC, symbol resolution,
//! shared libraries, dynamic TLS and constructors remain unsupported. The
//! ordinary package parser keeps its historical header admission unchanged.
use super::*;

pub const EXECUTION_MODEL: u32 = 2;
pub const TLS_PAGE_BYTES: usize = PAGE_BYTES as usize;
pub const TLS_TCB_BYTES: usize = 16;
pub const MAX_STATIC_RELOCATIONS: usize = 128;
const MAX_SECTIONS: usize = 64;

#[derive(Clone, Copy)]
struct TlsTemplate {
    offset: usize,
    virtual_address: u64,
    file_bytes: usize,
    memory_bytes: usize,
    data_offset: usize,
}

#[derive(Clone, Copy)]
pub(super) struct Metadata {
    tls: Option<TlsTemplate>,
    relocation_offset: usize,
    relocation_count: usize,
}

impl Metadata {
    fn relocation(self, bytes: &[u8], index: usize) -> RelativeRelocation {
        let at = self.relocation_offset + index * 24;
        // Complete immutable bounds were checked before this metadata existed.
        RelativeRelocation {
            offset: u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()),
            info: u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap()),
            addend: i64::from_le_bytes(bytes[at + 16..at + 24].try_into().unwrap()),
        }
    }
}

impl<'a> PieImage<'a> {
    /// Called only after the separately signed native-owner manifest selected
    /// its explicit execution model. Model 1 remains the original parser.
    pub fn parse_verified_native_owner(
        bytes: &'a [u8],
        digest: [u8; 32],
        execution_model: u32,
    ) -> Result<Self, Error> {
        if execution_model == 1 {
            return Self::parse_verified(bytes, digest);
        }
        if execution_model != EXECUTION_MODEL && execution_model != native_dynamic::EXECUTION_MODEL
        {
            return Err(Error::Denied);
        }
        let dynamic = execution_model == native_dynamic::EXECUTION_MODEL;
        let mut image = Self::parse_verified_policy(bytes, digest, || {}, true, dynamic)?;
        let mut metadata = Metadata {
            tls: None,
            relocation_offset: 0,
            relocation_count: 0,
        };
        let headers = le64(bytes, 32)? as usize;
        for index in 0..usize::from(le16(bytes, 56)?) {
            let at = headers + index * 56;
            if le32(bytes, at)? != 7 {
                continue;
            }
            let flags = le32(bytes, at + 4)?;
            let offset = le64(bytes, at + 8)?;
            let address = le64(bytes, at + 16)?;
            let file_bytes = le64(bytes, at + 32)?;
            let memory_bytes = le64(bytes, at + 40)?;
            let alignment = le64(bytes, at + 48)?;
            if metadata.tls.is_some()
                || flags != PF_R
                || memory_bytes == 0
                || file_bytes > memory_bytes
                || !alignment.is_power_of_two()
                || alignment > PAGE_BYTES
                || address % alignment != 0
                || offset % alignment != 0
                || !within(offset, file_bytes, 0, bytes.len() as u64)
                || !image.loads[..image.load_count]
                    .iter()
                    .flatten()
                    .any(|segment| {
                        !segment.executable()
                            && segment.contains_file(address, file_bytes)
                            && address
                                .checked_sub(segment.virtual_address)
                                .and_then(|delta| segment.file_offset.checked_add(delta))
                                == Some(offset)
                    })
            {
                return Err(Error::Denied);
            }
            let data_offset = (TLS_TCB_BYTES as u64).next_multiple_of(alignment);
            if data_offset
                .checked_add(memory_bytes)
                .is_none_or(|end| end > PAGE_BYTES)
            {
                return Err(Error::Exhausted);
            }
            metadata.tls = Some(TlsTemplate {
                offset: offset as usize,
                virtual_address: address,
                file_bytes: file_bytes as usize,
                memory_bytes: memory_bytes as usize,
                data_offset: data_offset as usize,
            });
        }
        if dynamic {
            (metadata.relocation_offset, metadata.relocation_count) =
                native_dynamic::relocations(&image)?;
        } else {
            let sections = le64(bytes, 40)?;
            let count = usize::from(le16(bytes, 60)?);
            if count == 0 {
                // Extended section numbering is not part of this finite format.
                if sections != 0 {
                    return Err(Error::Invalid);
                }
            } else {
                if count > MAX_SECTIONS
                    || le16(bytes, 58)? != 64
                    || !within(sections, (count * 64) as u64, 0, bytes.len() as u64)
                {
                    return Err(Error::Invalid);
                }
                let mut found_relocations = false;
                for index in 0..count {
                    let at = sections as usize + index * 64;
                    let kind = le32(bytes, at + 4)?;
                    let flags = le64(bytes, at + 8)?;
                    if flags & 2 == 0 {
                        continue;
                    }
                    // No implicit-addend/packed relocation interpretation.
                    if kind == 9
                        || kind == 19
                        || (matches!(kind, 14..=16) && le64(bytes, at + 32)? != 0)
                    {
                        return Err(Error::Denied);
                    }
                    if kind != 4 {
                        continue;
                    }
                    let offset = le64(bytes, at + 24)?;
                    let size = le64(bytes, at + 32)?;
                    if found_relocations
                        || flags & !2 != 0
                        || size % 24 != 0
                        || le64(bytes, at + 56)? != 24
                        || le64(bytes, at + 48)? != 8
                        || !within(offset, size, 0, bytes.len() as u64)
                        || size / 24 > MAX_STATIC_RELOCATIONS as u64
                    {
                        return Err(Error::Denied);
                    }
                    found_relocations = true;
                    metadata.relocation_offset = offset as usize;
                    metadata.relocation_count = (size / 24) as usize;
                }
            }
        }
        let mut entries = [RelativeRelocation {
            offset: 0,
            info: 0,
            addend: 0,
        }; MAX_STATIC_RELOCATIONS];
        for (index, entry) in entries[..metadata.relocation_count].iter_mut().enumerate() {
            *entry = metadata.relocation(bytes, index);
        }
        // At base zero this checks types, symbols, duplicates, writable
        // destinations and actual mapped addend targets before any effects.
        image.validate_relative_sidecar(
            &entries[..metadata.relocation_count],
            0,
            0,
            MAX_IMAGE_BYTES as u64,
        )?;
        if let Some(tls) = metadata.tls {
            // This finite model copies an immutable byte template into each
            // TCB reservation. Pointer-valued TLS initializers would require
            // relocation of that per-thread copy, which is not implemented.
            // Refuse them instead of fixing only the ordinary image alias.
            let end = tls.virtual_address + tls.memory_bytes as u64;
            if entries[..metadata.relocation_count]
                .iter()
                .any(|entry| entry.offset < end && tls.virtual_address < entry.offset + 8)
            {
                return Err(Error::Denied);
            }
        }
        image.native_static = Some(metadata);
        Ok(image)
    }

    pub fn native_tls_reserved_bytes(&self) -> usize {
        if self.native_static.and_then(|meta| meta.tls).is_some() {
            TLS_PAGE_BYTES
        } else {
            0
        }
    }

    pub fn native_tls_pointer(&self, stack_base: u64) -> Result<u64, Error> {
        if self.native_tls_reserved_bytes() == 0 {
            return Ok(0);
        }
        if !stack_base.is_multiple_of(PAGE_BYTES) || stack_base.checked_add(PAGE_BYTES).is_none() {
            return Err(Error::Invalid);
        }
        Ok(stack_base)
    }

    /// Initialize an isolated TCB plus initial-exec/local-exec TLS block in
    /// the first reserved stack page. No DTV or libc-owned dynamic TLS exists.
    /// The caller owns unpublished or reliably stopped writable destination.
    pub fn initialize_native_tls(&self, storage: &mut [u8], stack_base: u64) -> Result<u64, Error> {
        let pointer = self.native_tls_pointer(stack_base)?;
        let Some(tls) = self.native_static.and_then(|meta| meta.tls) else {
            return Ok(0);
        };
        if storage.len() < TLS_PAGE_BYTES {
            return Err(Error::Invalid);
        }
        storage[..TLS_PAGE_BYTES].fill(0);
        let start = tls.data_offset;
        storage[start..start + tls.file_bytes]
            .copy_from_slice(&self.verified_bytes[tls.offset..tls.offset + tls.file_bytes]);
        // The TCB, .tbss, alignment and unused bytes remain zero. Keeping the
        // complete reservation deterministic prevents old-thread disclosure.
        debug_assert!(start + tls.memory_bytes <= TLS_PAGE_BYTES);
        Ok(pointer)
    }

    pub fn stage_native_owner_image(
        &self,
        staging: &mut [u8],
        base: u64,
        start: u64,
        end: u64,
    ) -> Result<(), Error> {
        let mut entries = [RelativeRelocation {
            offset: 0,
            info: 0,
            addend: 0,
        }; MAX_STATIC_RELOCATIONS];
        let count = if let Some(metadata) = self.native_static {
            for (index, entry) in entries[..metadata.relocation_count].iter_mut().enumerate() {
                *entry = metadata.relocation(self.verified_bytes, index);
            }
            metadata.relocation_count
        } else {
            0
        };
        self.stage_private_image(staging, base, start, end, &entries[..count])
    }

    /// Reconstruct one private image page during bounded exec/child staging.
    /// Signed relocation values are restored with the same image base; no
    /// mutable old image or process-supplied relocation list is consumed.
    pub fn restore_native_owner_page(
        &self,
        offset: usize,
        base: u64,
        page: &mut [u8],
    ) -> Result<(), Error> {
        if page.len() != PAGE_BYTES as usize
            || !offset.is_multiple_of(PAGE_BYTES as usize)
            || offset
                .checked_add(page.len())
                .is_none_or(|end| end > MAX_IMAGE_BYTES)
            || !base.is_multiple_of(PAGE_BYTES)
            || base.checked_add(MAX_IMAGE_BYTES as u64).is_none()
        {
            return Err(Error::Invalid);
        }
        page.fill(0);
        for segment in self.loads[..self.load_count].iter().flatten() {
            let first = (offset as u64).max(segment.virtual_address);
            let last =
                ((offset + page.len()) as u64).min(segment.virtual_address + segment.file_bytes);
            if last > first {
                let from = (segment.file_offset + first - segment.virtual_address) as usize;
                let to = (first - offset as u64) as usize;
                let size = (last - first) as usize;
                page[to..to + size].copy_from_slice(&self.verified_bytes[from..from + size]);
            }
        }
        if let Some(metadata) = self.native_static {
            for index in 0..metadata.relocation_count {
                let entry = metadata.relocation(self.verified_bytes, index);
                if entry.offset < offset as u64 || entry.offset >= (offset + page.len()) as u64 {
                    continue;
                }
                let to = (entry.offset - offset as u64) as usize;
                let value = base
                    .checked_add(entry.addend as u64)
                    .ok_or(Error::Invalid)?;
                page[to..to + 8].copy_from_slice(&value.to_le_bytes());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
