//! Software-PAN copies from or to a single authorized, pinned user page.

use core::{arch::asm, ptr};
use cyxia_arch_aarch64::{cpu, mmu};
use cyxia_contracts::{PagePermissions, PhysAddr};
use cyxia_kernel_core::{
    control_plane::Identity,
    security::{
        Error,
        memory::{COPY_SPAN_ALIGN, CopyWindow, PAGE_SIZE, SoftwarePanContext},
    },
};
use cyxia_platform_virt::{RAM_BASE, USER_RAM_END};

use super::{window_maintenance, window_path};

const WINDOW_VA: u64 = super::HIGH + 0x8000_0000;
const PAGE_MASK: u64 = PAGE_SIZE - 1;
const NON_GLOBAL: u64 = 1 << 11;
const DAIF_MASK: u64 = 0x3c0;
const TCR_A1: u64 = 1 << 22;
const TCR_EPD0: u64 = 1 << 7;
const _: () = {
    assert!(WINDOW_VA - super::HIGH >= USER_RAM_END);
    assert!((WINDOW_VA >> 30) & 511 == 258);
};

unsafe extern "C" {
    static empty_l1: u8;
}

#[cfg(feature = "v020-production-diagnostic")]
pub(crate) fn cpu0_closed() -> bool {
    let _mask = MaskDaif::all();
    cpu::registered_slot() == Some(0) && window_maintenance::closed()
}

struct MaskDaif(u64);

impl MaskDaif {
    fn all() -> Self {
        let saved: u64;
        // SAFETY: this read observes the executing CPU's interrupt mask.
        unsafe {
            asm!("mrs {}, daif", out(reg) saved, options(nostack, preserves_flags));
        }
        if saved & DAIF_MASK != DAIF_MASK {
            // SAFETY: only this CPU's DAIF changes. The saved masks are
            // restored after any live descriptor has been revoked.
            unsafe { asm!("msr daifset, #15", options(nostack, preserves_flags)) };
        }
        Self(saved)
    }
}

impl Drop for MaskDaif {
    fn drop(&mut self) {
        // CopyWindow operations do not change DAIF. A nested masked copy
        // that entered with all masks set has no change to restore.
        if self.0 & DAIF_MASK != DAIF_MASK {
            // SAFETY: restore this CPU's saved masks once the window closes.
            unsafe {
                asm!("msr daif, {}", in(reg) self.0, options(nostack, preserves_flags));
            }
        }
    }
}

/// # Safety
/// The caller checked this page's actual user mapping and owner and holds its
/// backing stable against reclaim or concurrent writers until return. The
/// output is an independent, initialized EL1 buffer.
pub(crate) unsafe fn copy_in(
    physical: u64,
    owner: Identity,
    user_asid: u8,
    output: &mut [u8],
) -> Result<(), Error> {
    // SAFETY: the checked, stable user page and disjoint output satisfy
    // copy_buffer's read contract.
    unsafe { copy_buffer(physical, owner, user_asid, CopyBuffer::FromUser(output)) }.map(|_| ())
}

/// Read one futex word through the same pinned, read-only software-PAN window.
///
/// # Safety
/// The caller checked an aligned four-byte user mapping and keeps its exact
/// backing pinned until return. Other user CPUs may access the word: this
/// must be one architectural scalar load, never a byte-copy or a Rust
/// reference with an assumed exclusive lifetime over untrusted user memory.
#[cfg(feature = "v0303-native-owner-trial")]
pub(crate) unsafe fn load_futex_word(
    physical: u64,
    owner: Identity,
    user_asid: u8,
) -> Result<u32, Error> {
    if physical & 3 != 0 {
        return Err(Error::Invalid);
    }
    copy_fragment(physical, owner, user_asid, 4, false, |mapped| {
        // SAFETY: the checked Normal-memory window stays live for this one
        // naturally aligned load. No pointer or user reference escapes it.
        unsafe { load_futex_u32(mapped.cast()) }
    })
}

#[cfg(feature = "v0303-native-owner-trial")]
unsafe fn load_futex_u32(mapped: *const u32) -> u32 {
    let value: u32;
    // SAFETY: the private caller holds the authorized four-byte window.
    // LDAR reads one aligned word and orders subsequent queue publication;
    // the enclosing Group owner serializes wait/requeue/wake mutations.
    unsafe {
        asm!("ldar {value:w}, [{mapped}]", value = out(reg) value,
             mapped = in(reg) mapped, options(nostack, preserves_flags));
    }
    value
}

/// Clean a pinned code page to the point of unification without creating a
/// writable physical alias. Code publication and target ISB/ACK follow later.
///
/// # Safety
/// The native owner has stopped all writers, revoked writable PTEs, completed
/// their target TLB round and holds this exact FrameMeta page pinned.
#[cfg(feature = "v0303-native-owner-trial")]
pub(crate) unsafe fn clean_code(
    physical: u64,
    owner: Identity,
    user_asid: u8,
) -> Result<(), Error> {
    copy_fragment(
        physical,
        owner,
        user_asid,
        PAGE_SIZE as usize,
        false,
        |mapped| {
            let ctr: u64;
            unsafe {
                asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags));
            }
            let line = 4usize << ((ctr >> 16) & 15);
            for offset in (0..PAGE_SIZE as usize).step_by(line) {
                unsafe {
                    asm!("dc cvau, {}", in(reg) mapped.add(offset), options(nostack, preserves_flags));
                }
            }
            unsafe {
                asm!("dsb ish", options(nostack, preserves_flags));
            }
        },
    )
}

/// # Safety
/// The caller holds the checked writable span exclusively and supplies a
/// disjoint EL1 input. The readback takes place before the window closes.
#[cfg(any(
    cyxia_startup_catalog,
    feature = "v020-production-live-control",
    feature = "v020-production-fsync-scratch"
))]
pub(crate) unsafe fn copy_out_and_check(
    physical: u64,
    owner: Identity,
    user_asid: u8,
    input: &[u8],
) -> Result<bool, Error> {
    // SAFETY: the writable page is pinned exclusively across the copy and
    // readback, and the input is independent of the user mapping.
    unsafe { copy_buffer(physical, owner, user_asid, CopyBuffer::ToUser(input)) }
}

// Keep the mapping and teardown code shared between a cold request and
// its reply. Only code is shared: each call opens a fresh authorized lease.
enum CopyBuffer<'a> {
    FromUser(&'a mut [u8]),
    #[cfg(any(
        cyxia_startup_catalog,
        feature = "v020-production-live-control",
        feature = "v020-production-fsync-scratch"
    ))]
    ToUser(&'a [u8]),
}

/// # Safety
/// The caller pins a checked user page, disjoint from the EL1 buffer, with
/// stable contents for a read or exclusive write permission for a reply.
#[inline(never)]
unsafe fn copy_buffer(
    physical: u64,
    owner: Identity,
    user_asid: u8,
    buffer: CopyBuffer<'_>,
) -> Result<bool, Error> {
    let (length, write) = match &buffer {
        CopyBuffer::FromUser(out) => (out.len(), false),
        #[cfg(any(
            cyxia_startup_catalog,
            feature = "v020-production-live-control",
            feature = "v020-production-fsync-scratch"
        ))]
        CopyBuffer::ToUser(input) => (input.len(), true),
    };
    copy_fragment(physical, owner, user_asid, length, write, |mapped| {
        // SAFETY: the direction and exact length above come from this
        // same disjoint buffer. The lease stays live through readback.
        match buffer {
            CopyBuffer::FromUser(out) => {
                unsafe { ptr::copy_nonoverlapping(mapped, out.as_mut_ptr(), out.len()) };
                true
            }
            #[cfg(any(
                cyxia_startup_catalog,
                feature = "v020-production-live-control",
                feature = "v020-production-fsync-scratch"
            ))]
            CopyBuffer::ToUser(input) => unsafe {
                ptr::copy_nonoverlapping(input.as_ptr(), mapped, input.len());
                matches_reply(mapped, input)
            },
        }
    })
}

/// Compare the entire checked window span with the expected reply bytes.
///
/// # Safety
/// `mapped` is a live Normal-memory span of at least `input.len()` readable
/// bytes. The caller holds its backing stable until this comparison finishes.
#[cfg(any(
    cyxia_startup_catalog,
    feature = "v020-production-live-control",
    feature = "v020-production-fsync-scratch"
))]
unsafe fn matches_reply(mapped: *const u8, input: &[u8]) -> bool {
    const WORD_BYTES: usize = core::mem::size_of::<u64>();
    // Both controller replies consist of whole words. On strict-alignment
    // targets a byte-slice comparison otherwise assembles each expected word
    // from eight separate loads. Keep the volatile user read in this lease.
    let actual = mapped.cast::<u64>();
    let expected = input.as_ptr().cast::<u64>();
    if actual.is_aligned() && expected.is_aligned() && input.len().is_multiple_of(WORD_BYTES) {
        // SAFETY: both spans are aligned, initialized and long enough for
        // exactly these whole words. All bit patterns are valid for u64.
        // Read every word once. OR differences so equal faults in
        // different words cannot cancel or terminate readback early.
        let mut difference = 0u64;
        for i in 0..input.len() / WORD_BYTES {
            difference |= unsafe { actual.add(i).read_volatile() ^ expected.add(i).read() };
        }
        return difference == 0;
    }
    let head_len = mapped
        .align_offset(core::mem::align_of::<u64>())
        .min(input.len());
    let (head, rest) = input.split_at(head_len);
    let (words, tail) = rest.as_chunks::<WORD_BYTES>();
    let tail_at = head_len + words.len() * WORD_BYTES;
    head.iter()
        .enumerate()
        .all(|(i, &byte)| unsafe { mapped.add(i).read_volatile() == byte })
        && words.iter().enumerate().all(|(i, word)| {
            // SAFETY: a nonempty word slice starts after the full alignment
            // prefix, and every word fits entirely in the validated span.
            let actual = unsafe {
                mapped
                    .add(head_len + i * WORD_BYTES)
                    .cast::<u64>()
                    .read_volatile()
            };
            actual == u64::from_ne_bytes(*word)
        })
        && tail
            .iter()
            .enumerate()
            .all(|(i, &byte)| unsafe { mapped.add(tail_at + i).read_volatile() == byte })
}

/// Copy a request and publish its verified response in one stack-page
/// lease. The two spans are independently authorized before either copy.
///
/// # Safety
/// The caller pins this exclusively owned, checked writable user stack page
/// for the entire operation. Both EL1 buffers are disjoint from that page.
/// The bounded handler must not block, enter EL0, change mappings or CPU,
/// or borrow any copy/table window. It sees only the detached EL1 buffers.
#[cfg(feature = "v0303-dynamic-runtime-trial")]
pub(crate) unsafe fn exchange_and_check<E>(
    owner: Identity,
    user_asid: u8,
    (input, request): (u64, &mut [u8]),
    (output, reply): (u64, &mut [u8]),
    handle: impl FnOnce(&[u8], &mut [u8]) -> Result<(), E>,
) -> Result<Result<bool, E>, Error> {
    copy_fragments(
        input,
        owner,
        user_asid,
        request.len(),
        true,
        Some((output, reply.len())),
        |mapped| {
            // SAFETY: the common page, both physical spans and their
            // disjointness have all been verified before the mapping opens.
            unsafe { ptr::copy_nonoverlapping(mapped, request.as_mut_ptr(), request.len()) };
            handle(request, reply)?;
            let target = mapped
                .wrapping_sub((input & PAGE_MASK) as usize)
                .wrapping_add((output & PAGE_MASK) as usize);
            // SAFETY: the same stopped-page lease covers the reply span.
            unsafe {
                ptr::copy_nonoverlapping(reply.as_ptr(), target, reply.len());
                Ok(matches_reply(target, reply))
            }
        },
    )
}

fn copy_fragment<R>(
    physical: u64,
    owner: Identity,
    user_asid: u8,
    length: usize,
    write: bool,
    transfer: impl FnOnce(*mut u8) -> R,
) -> Result<R, Error> {
    copy_fragments(physical, owner, user_asid, length, write, None, transfer)
}

fn copy_fragments<R>(
    physical: u64,
    owner: Identity,
    user_asid: u8,
    length: usize,
    write: bool,
    reply: Option<(u64, usize)>,
    transfer: impl FnOnce(*mut u8) -> R,
) -> Result<R, Error> {
    let offset = physical & PAGE_MASK;
    if length == 0
        || length as u64 > PAGE_SIZE - offset
        || !(RAM_BASE..USER_RAM_END).contains(&physical)
    {
        return Err(Error::Invalid);
    }
    let permissions = PagePermissions::new(write, false).map_err(|_| Error::Invalid)?;
    let leaf = mmu::encode_leaf(
        PhysAddr(physical & !PAGE_MASK),
        permissions,
        mmu::MemoryAttr::Normal,
    )
    .map_err(|_| Error::Invalid)?
        | NON_GLOBAL;

    let _mask = MaskDaif::all();
    let slot = cpu::registered_slot().ok_or(Error::Unauthorized)?;
    let expected_root = window_path::root_for_cpu(slot).ok_or(Error::Unauthorized)?;
    let (root0, root1, daif, tcr): (u64, u64, u64, u64);
    // SAFETY: these are read-only observations of the executing CPU.
    unsafe {
        asm!("mrs {}, ttbr0_el1", "mrs {}, ttbr1_el1", "mrs {}, daif", "mrs {}, tcr_el1",
             out(reg) root0, out(reg) root1, out(reg) daif, out(reg) tcr,
             options(nomem, nostack, preserves_flags));
    }
    if tcr & TCR_A1 == 0 {
        return Err(Error::Unauthorized);
    }
    let pan = SoftwarePanContext {
        ttbr0_empty_root: root0 == ptr::addr_of!(empty_l1) as u64,
        ttbr1_asid_zero: root1 == expected_root,
        daif_masked: daif & DAIF_MASK == DAIF_MASK,
        epd0: tcr & TCR_EPD0 != 0,
    };
    let mut window = CopyWindow::open(
        slot as u8,
        WINDOW_VA,
        WINDOW_VA + PAGE_SIZE,
        owner.id,
        owner.generation,
        user_asid,
        pan,
    )?;
    let authorize = |offset: u64, length: usize| {
        let start = WINDOW_VA + offset;
        let aligned = start & !(COPY_SPAN_ALIGN - 1);
        window.authorize_copy(
            slot as u8,
            owner.id,
            owner.id,
            owner.generation,
            aligned,
            (start - aligned) as usize + length,
        )
    };
    authorize(offset, length)?;
    if let Some((address, bytes)) = reply {
        let target = address & PAGE_MASK;
        if !write
            || address & !PAGE_MASK != physical & !PAGE_MASK
            || bytes == 0
            || bytes as u64 > PAGE_SIZE - target
            || (offset < target + bytes as u64 && target < offset + length as u64)
        {
            return Err(Error::Invalid);
        }
        authorize(target, bytes)?;
    }
    let start = WINDOW_VA + offset;
    // SAFETY: the checked copy authority and physical Pin stay live across
    // this lease. The maintenance owner closes its control alias before the
    // transfer, then revokes the copy slot before returning either value.
    let (result, invalidating) = unsafe {
        window_maintenance::with_slot(window_path::COPY_SLOT, leaf, || {
            let result = transfer(ptr::without_provenance_mut(start as usize));
            (result, window.begin_teardown())
        })
    }?;
    invalidating?;
    window.finish_teardown(true)?;
    Ok(result)
}
