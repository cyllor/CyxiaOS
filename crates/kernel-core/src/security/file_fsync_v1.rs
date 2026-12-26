//! Frozen FSYNC for existing files. The serialized file owner holds
//! the verified mount, live admission, frozen pages and
//! completion resources for all segments. Recovery may query a prior boot's
//! receipt but cannot use it to resume writing.

use sha2::{Digest, Sha256};

use super::{
    Error,
    boot_epoch_v1::BootEpochStoreV1,
    epoch_redo_v0199::EpochBlockIo,
    file_admission_flow_v1::FileAdmissionFlowV1,
    file_auth_context_v1::{AdmissionLedgerV1, AuthContextV1, Linearization},
    file_auth_v3::{AdmitRequestV3, Completion, operation_digest},
    file_index_v0199::{FileStreamIndexV4, STREAMS_PER_GROUP, SecurityStateStoreV2},
    file_media_unified_v1::{
        BUSINESS_INODES, CANONICAL_BUSINESS_START, FILE_TRANSACTION_WORKSPACE_KIB,
    },
    file_media_v0199::{
        BITMAP_START, BLOCK_COUNT, DATA_START, FileReceiptV4, INODE_START, RECEIPT_BYTES,
        crc32c_zeroed,
    },
    file_mount_v1::{Acl, MountEvidence},
    file_receipt_query_v4::ReceiptKey,
    file_receipt_store_v0199::{RECEIPT_STORE_BYTES, home_closure, scan_receipts_with_index},
    file_service_v4::Request,
    file_structure_v1::{BLOCK, Extent, INODE_BYTES, INODES, Inode, MAX_FILE, SystemKind},
    offline_config_v1::VerifiedOfflineConfig,
    recovery_v1::{CommittedRedo, RecoveryWorkspace, RedoImage, RedoTransaction, RedoWriter},
};

const FSYNC: u16 = 5;
const FSYNC_RIGHT: u32 = 1 << 13;
const ACL_BYTES: usize = 64;
const ISSUED: u16 = 1;
const BOUND: u16 = 2;
const DONE: u16 = 3;
const MAX_DATA_HOMES: usize = 120;
const BLOCKS_PER_BITMAP: u32 = (8 * BLOCK) as u32;
const BITMAP_PAGES: usize = (INODE_START - BITMAP_START) as usize;
const RECEIPT_CLOSURE_PAGES: usize = 2;
// Data, both halves of a straddling receipt, its index, and the final inode
// plus every bitmap page touched by this segment's allocation.
const MAX_SEGMENT_HOMES: usize = MAX_DATA_HOMES + RECEIPT_CLOSURE_PAGES + 2 + BITMAP_PAGES;
const _: () = assert!(MAX_SEGMENT_HOMES <= 128);
const _: () = assert!(BITMAP_PAGES as u32 * BLOCKS_PER_BITMAP == BLOCK_COUNT);
const _: () = assert!(RECEIPT_STORE_BYTES == (RECEIPT_CLOSURE_PAGES + BITMAP_PAGES) * BLOCK);

/// The protected file service resolves the caller's live cap to the v1
/// inode and supplies the authenticated mount and original copied frame.
pub struct FsyncJob<'a> {
    pub config: &'a VerifiedOfflineConfig<'a>,
    pub mounted: &'a MountEvidence,
    pub admission: &'a FileAdmissionFlowV1,
    pub ledger: &'a AdmissionLedgerV1,
    pub inode_id: u16,
    pub cap_selector: u64,
    pub frame: &'a [u8],
    pub key: ReceiptKey,
    /// Bind the new logical size as a little-endian u64 before the pages in
    /// the frozen digest. A growth segment may append multiple free runs.
    /// An unchanged-size job uses the legacy pages-only digest.
    pub grown_size: Option<usize>,
    /// Complete frozen logical file, in order, with zero padding after EOF.
    pub pages: &'a [&'a [u8; BLOCK]],
}

/// The exact in-flight admission and locally reverified freeze. Native
/// transport may move it to the sole journal owner while the ledger and
/// file service retain the in-flight reference and immutable data.
#[derive(Clone, Copy)]
pub struct FsyncAuthorization {
    context: AuthContextV1,
    proposal: AdmitRequestV3,
}

impl FsyncAuthorization {
    pub fn from_execution(
        admission: &FileAdmissionFlowV1,
        ledger: &AdmissionLedgerV1,
    ) -> Result<Self, Error> {
        let context = admission.ctx();
        let proposal = admission.request();
        if admission.state() != Linearization::Execute {
            return Err(Error::Unauthorized);
        }
        // Export only the same protected registration used by execute and
        // complete, including the original acceptance time and verdict.
        // The public export boundary retains its Unauthorized error contract.
        let registered = admission
            .require_bound_registration(ledger)
            .map_err(|_| Error::Unauthorized)?;
        if registered.completion != Completion::InFlight {
            return Err(Error::Unauthorized);
        }
        Ok(Self { context, proposal })
    }
}

pub struct AuthorizedFsyncJob<'a> {
    pub config: &'a VerifiedOfflineConfig<'a>,
    pub mounted: &'a MountEvidence,
    pub authorization: FsyncAuthorization,
    pub inode_id: u16,
    pub cap_selector: u64,
    pub frame: &'a [u8],
    pub key: ReceiptKey,
    pub grown_size: Option<usize>,
    pub pages: &'a [&'a [u8; BLOCK]],
}

/// The current extent of a boot-qualified, fixed-size one-page file. A
/// baseline volume has live view epoch zero; a unified volume has a view
/// epoch from its mounted protection record.
#[derive(Clone, Copy)]
pub struct LiveFilePage {
    pub home: u32,
    pub live_view_epoch: u64,
}

struct PageMutation<'a> {
    live_view_epoch: u64,
    one_page_home: Option<u32>,
    dirty: Option<DirtyFile<'a>>,
    cursor: Option<&'a DirtyFsyncCursor>,
    history_owns: &'a mut dyn FnMut(u32) -> Result<bool, Error>,
}

/// One live FILE dispatch retains the exact previous bound prefix across
/// CPU0 turns. Only successful flush and readback advance it. A lost
/// dispatch cannot adopt a BOUND row from the journal.
#[derive(Default)]
pub struct DirtyFsyncCursor {
    previous: Option<(u32, u64)>,
}

impl DirtyFsyncCursor {
    fn matches(&self, receipt: &FileReceiptV4) -> bool {
        match self.previous {
            None => receipt.status == ISSUED,
            Some(previous) => {
                receipt.status == BOUND
                    && previous == (receipt.completed_prefix, receipt.commit_lsn)
            }
        }
    }

    /// Process at most one segment. A partial result keeps the same
    /// admission and terminal cell in custody. DONE is returned only once.
    pub fn advance<I: EpochBlockIo>(
        &mut self,
        writer: &mut RedoWriter<'_, I>,
        job: &AuthorizedFsyncJob<'_>,
        work: &mut FsyncWorkspace,
        live_view_epoch: u64,
        dirty: DirtyFile<'_>,
        history_owns: impl FnMut(u32) -> Result<bool, Error>,
        reserve: impl FnOnce(&RedoTransaction) -> Result<(), Error>,
    ) -> Result<Option<(FileReceiptV4, CommittedRedo)>, Error> {
        let progress = commit_dirty_segment(
            writer,
            job,
            work,
            live_view_epoch,
            dirty,
            Some(self),
            history_owns,
            reserve,
        )?;
        let FsyncProgress::Committed { receipt, redo } = progress else {
            return Err(Error::Conflict);
        };
        let prefix = receipt.completed_prefix;
        let terminal = match (self.previous, receipt.status) {
            (None, BOUND) if prefix == 0 => false,
            (Some((old, _)), BOUND)
                if prefix > old && u64::from(prefix) < dirty.size && prefix % BLOCK as u32 == 0 =>
            {
                false
            }
            (Some((old, _)), DONE)
                if prefix > old && u64::from(prefix) == dirty.size && receipt.result == 0 =>
            {
                true
            }
            _ => return Err(Error::Unknown),
        };
        self.previous = Some((prefix, receipt.commit_lsn));
        Ok(terminal.then_some((receipt, redo)))
    }
}

/// A pinned after-image in the frozen, ascending logical page order.
#[derive(Clone, Copy)]
pub struct DirtyPage<'a> {
    pub logical: u32,
    pub contents: &'a [u8; BLOCK],
}

#[derive(Clone, Copy)]
pub struct DirtyFile<'a> {
    pub original_size: u64,
    pub size: u64,
    pub pages: &'a [DirtyPage<'a>],
}

impl<'a> DirtyFile<'a> {
    /// The digest binds the size and page positions of a sparse freeze. Keep
    /// the original pages-only digest for an unchanged single-page file.
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        if self.size == 0 || self.size > MAX_FILE || self.original_size > self.size {
            return Err(Error::Invalid);
        }
        let target_pages = self.size.div_ceil(BLOCK as u64);
        if self.pages.is_empty()
            || self.pages.windows(2).any(|p| p[0].logical >= p[1].logical)
            || self.pages.last().is_some_and(|page| {
                u64::from(page.logical) >= target_pages
                    || u64::from(page.logical) + 1 == target_pages
                        && self.size % BLOCK as u64 != 0
                        && page.contents[self.size as usize % BLOCK..]
                            .iter()
                            .any(|&b| b != 0)
            })
        {
            return Err(Error::Invalid);
        }
        if self.size == self.original_size && target_pages == 1 {
            return Ok(Sha256::digest(self.pages[0].contents).into());
        }
        let mut hash = Sha256::new();
        hash.update(b"CYX/FILE-FSYNC-DIRTY/v1");
        hash.update(self.original_size.to_le_bytes());
        hash.update(self.size.to_le_bytes());
        for page in self.pages {
            hash.update(page.logical.to_le_bytes());
            hash.update(page.contents);
        }
        Ok(hash.finalize().into())
    }

    fn page(&self, logical: u32) -> Option<&'a [u8; BLOCK]> {
        self.pages
            .binary_search_by_key(&logical, |page| page.logical)
            .ok()
            .map(|index| self.pages[index].contents)
    }
}

pub struct FsyncWorkspace {
    receipts: [u8; RECEIPT_STORE_BYTES],
    inode_page: [u8; BLOCK],
    scratch: [u8; BLOCK],
}

const _: () = assert!(
    core::mem::size_of::<FsyncWorkspace>() + core::mem::size_of::<RecoveryWorkspace>()
        <= FILE_TRANSACTION_WORKSPACE_KIB as usize * 1024
);

impl FsyncWorkspace {
    pub const fn new() -> Self {
        Self {
            receipts: [0; RECEIPT_STORE_BYTES],
            inode_page: [0; BLOCK],
            scratch: [0; BLOCK],
        }
    }
}

impl Default for FsyncWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

pub enum FsyncProgress {
    Committed {
        receipt: FileReceiptV4,
        redo: CommittedRedo,
    },
    AlreadyDone(FileReceiptV4),
}

fn same_key(receipt: &FileReceiptV4, key: ReceiptKey) -> bool {
    receipt.fs_uuid == key.fs_uuid
        && receipt.issued_boot_epoch == key.issued_boot_epoch
        && receipt.group_id == key.group_id
        && receipt.group_generation == key.group_generation
        && receipt.stream_slot == key.stream_slot
        && receipt.stream_generation == key.stream_generation
        && receipt.request_seq == key.request_seq
}

fn bitmap_bit(block: u32) -> (usize, u8) {
    let bit = (block % BLOCKS_PER_BITMAP) as usize;
    (bit / 8, 1 << (bit % 8))
}

fn first_free_run(bitmap: &[u8; BLOCK], start: u32, end: u32, blocks: u32) -> Option<u32> {
    let mut free = 0;
    for block in start..end {
        let (byte, mask) = bitmap_bit(block);
        if bitmap[byte] & mask != 0 {
            free = 0;
        } else {
            free += 1;
            if free == blocks {
                return Some(block + 1 - blocks);
            }
        }
    }
    None
}

#[derive(Clone, Copy, Default)]
struct FreeRun {
    physical: u32,
    count: u32,
}

fn bitmap_page(block: u32) -> usize {
    (block / BLOCKS_PER_BITMAP) as usize
}

fn block_free(bitmaps: &[[u8; BLOCK]; BITMAP_PAGES], block: u32) -> bool {
    let (byte, mask) = bitmap_bit(block);
    bitmaps[bitmap_page(block)][byte] & mask == 0
}

fn stage_growth_run(
    inode: &mut Inode,
    bitmaps: &mut [[u8; BLOCK]; BITMAP_PAGES],
    physical: u32,
    count: u32,
) -> u8 {
    let mut changed = 0;
    for block in physical..physical + count {
        let page = bitmap_page(block);
        let (byte, mask) = bitmap_bit(block);
        bitmaps[page][byte] |= mask;
        changed |= 1 << page;
    }
    let extent_count = usize::from(inode.extents);
    let last = inode.runs[..extent_count].last().copied();
    if last.is_some_and(|run| run.physical + run.count == physical) {
        inode.runs[extent_count - 1].count += count;
    } else {
        inode.runs[extent_count] = Extent {
            logical: last.map_or(0, |run| run.logical + run.count),
            physical,
            count,
        };
        inode.extents += 1;
    }
    changed
}

fn allocate_growth(
    mut read_bitmap: impl FnMut(u32, &mut [u8; BLOCK]) -> Result<(), Error>,
    inode: &mut Inode,
    bitmaps: &mut [[u8; BLOCK]; BITMAP_PAGES],
    allocation_floor: u32,
    blocks: u32,
) -> Result<u8, Error> {
    let extent_count = usize::from(inode.extents);
    let adjacent = inode.runs[..extent_count]
        .last()
        .map(|run| run.physical + run.count)
        .filter(|&home| (allocation_floor..BLOCK_COUNT).contains(&home));
    let mut loaded = 0u8;
    let mut load_bitmap = |page: usize, bitmaps: &mut [[u8; BLOCK]; BITMAP_PAGES]| {
        if loaded & (1 << page) == 0 {
            read_bitmap(BITMAP_START + page as u32, &mut bitmaps[page])?;
            loaded |= 1 << page;
        }
        Ok::<(), Error>(())
    };

    // Extend the existing extent even when it crosses a bitmap page boundary.
    if let Some(home) = adjacent.filter(|&home| home + blocks <= BLOCK_COUNT) {
        for page in bitmap_page(home)..=bitmap_page(home + blocks - 1) {
            load_bitmap(page, bitmaps)?;
        }
        if (home..home + blocks).all(|block| block_free(bitmaps, block)) {
            return Ok(stage_growth_run(inode, bitmaps, home, blocks));
        }
    }
    let new_extents = inode.runs.len() - extent_count;
    if new_extents == 0 {
        return Err(Error::Capacity);
    }

    // Keep the typical fast path to one bitmap page and one new extent.
    let preferred = bitmap_page(adjacent.unwrap_or(allocation_floor));
    for offset in 0..BITMAP_PAGES {
        let page = (preferred + offset) % BITMAP_PAGES;
        let end = (page as u32 + 1) * BLOCKS_PER_BITMAP;
        let first = (page as u32 * BLOCKS_PER_BITMAP).max(allocation_floor);
        if end <= first {
            continue;
        }
        load_bitmap(page, bitmaps)?;
        if let Some(home) = first_free_run(&bitmaps[page], first, end, blocks) {
            return Ok(stage_growth_run(inode, bitmaps, home, blocks));
        }
    }

    // With every eligible bitmap read, plan a complete allocation before
    // changing any image. Keep the longest runs that fit the remaining
    // extent slots. Equal lengths retain their ascending physical order.
    let mut candidates = inode.runs.map(|_| FreeRun::default());
    let candidates = &mut candidates[..new_extents];
    let mut extension = FreeRun::default();
    let mut run = FreeRun::default();
    for block in allocation_floor..=BLOCK_COUNT {
        if block < BLOCK_COUNT && block_free(bitmaps, block) {
            if run.count == 0 {
                run.physical = block;
            }
            run.count += 1;
            continue;
        }
        if run.count == 0 {
            continue;
        }
        if Some(run.physical) == adjacent {
            extension = run;
        } else if run.count > candidates[new_extents - 1].count {
            let at = candidates
                .iter()
                .position(|item| item.count < run.count)
                .unwrap();
            candidates.copy_within(at..new_extents - 1, at + 1);
            candidates[at] = run;
        }
        run.count = 0;
    }
    let capacity = extension.count + candidates.iter().map(|run| run.count).sum::<u32>();
    if capacity < blocks {
        return Err(Error::Capacity);
    }
    let mut changed = 0;
    let mut remaining = blocks;
    for run in core::iter::once(extension).chain(candidates.iter().copied()) {
        let count = remaining.min(run.count);
        if count != 0 {
            changed |= stage_growth_run(inode, bitmaps, run.physical, count);
            remaining -= count;
        }
        if remaining == 0 {
            break;
        }
    }
    Ok(changed)
}

fn remap_history_pages(
    mut read_bitmap: impl FnMut(u32, &mut [u8; BLOCK]) -> Result<(), Error>,
    inode: &mut Inode,
    bitmaps: &mut [[u8; BLOCK]; BITMAP_PAGES],
    allocation_floor: u32,
    logical: &[u32],
    new_pages: u32,
    allocated: u8,
    history_owns: &mut dyn FnMut(u32) -> Result<bool, Error>,
) -> Result<u8, Error> {
    let mut loaded = allocated;
    let mut load = |page: usize, bitmaps: &mut [[u8; BLOCK]; BITMAP_PAGES]| {
        if loaded & (1 << page) == 0 {
            read_bitmap(BITMAP_START + page as u32, &mut bitmaps[page])?;
            loaded |= 1 << page;
        }
        Ok::<(), Error>(())
    };
    let mut replacements = [0; MAX_DATA_HOMES];
    let mut changed = 0;
    let old_pages = inode.size.div_ceil(BLOCK as u64) as u32;
    for (&logical, destination) in logical.iter().zip(&mut replacements) {
        let old = inode.physical(logical)?;
        if !history_owns(old)? {
            continue;
        }
        if logical >= old_pages {
            return Err(Error::Conflict);
        }
        load(bitmap_page(old), bitmaps)?;
        if block_free(bitmaps, old) {
            return Err(Error::Conflict);
        }
        for page in bitmap_page(allocation_floor)..BITMAP_PAGES {
            load(page, bitmaps)?;
            let first = (page as u32 * BLOCKS_PER_BITMAP).max(allocation_floor);
            let end = (page as u32 + 1) * BLOCKS_PER_BITMAP;
            if let Some(home) = first_free_run(&bitmaps[page], first, end, 1) {
                if history_owns(home)? {
                    return Err(Error::Conflict);
                }
                let (byte, mask) = bitmap_bit(home);
                bitmaps[page][byte] |= mask;
                *destination = home;
                changed |= 1 << page;
                break;
            }
        }
        if *destination == 0 {
            return Err(Error::Capacity);
        }
    }
    if changed == 0 {
        return Ok(0);
    }

    let mut alternate = *inode;
    alternate.extents = 0;
    alternate.runs.fill(Extent {
        logical: 0,
        physical: 0,
        count: 0,
    });
    let mut edits = logical.iter().zip(replacements).peekable();
    for page in 0..new_pages {
        let mut home = inode.physical(page)?;
        if edits.peek().is_some_and(|(logical, _)| **logical == page) {
            let (_, replacement) = edits.next().unwrap();
            if replacement != 0 {
                home = replacement;
            }
        }
        let count = usize::from(alternate.extents);
        if let Some(last) = alternate.runs[..count].last_mut()
            && last.physical + last.count == home
        {
            last.count += 1;
        } else {
            *alternate.runs.get_mut(count).ok_or(Error::Capacity)? = Extent {
                logical: page,
                physical: home,
                count: 1,
            };
            alternate.extents += 1;
        }
    }
    *inode = alternate;
    Ok(changed)
}

fn next_segment(
    dirty: Option<DirtyFile<'_>>,
    first: usize,
    pages: usize,
    old_pages: usize,
    logicals: &mut [u32; MAX_DATA_HOMES],
) -> (usize, usize) {
    let mut count = 0;
    for logical in first..pages {
        if dirty.is_none_or(|file| logical >= old_pages || file.page(logical as u32).is_some()) {
            if count == logicals.len() {
                return (logical, count);
            }
            logicals[count] = logical as u32;
            count += 1;
        }
    }
    (pages, count)
}

/// Bind an issued ticket or durably advance one FSYNC prefix on baseline
/// media. The unified snapshot volume requires its COW owner. The final
/// segment updates the inode write sequence and terminal receipt together.
/// On I/O uncertainty the writer requires recovery before further mutations.
pub fn commit_segment<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    job: &FsyncJob<'_>,
    work: &mut FsyncWorkspace,
    reserve: impl FnOnce(&RedoTransaction) -> Result<(), Error>,
) -> Result<FsyncProgress, Error> {
    commit_segment_with_floor(writer, job, work, DATA_START, reserve)
}

/// Commit a segment using the verified mount layout's first eligible data
/// block for new allocation. Existing committed extents retain their homes.
pub fn commit_segment_with_floor<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    job: &FsyncJob<'_>,
    work: &mut FsyncWorkspace,
    allocation_floor: u32,
    reserve: impl FnOnce(&RedoTransaction) -> Result<(), Error>,
) -> Result<FsyncProgress, Error> {
    let authorized = AuthorizedFsyncJob {
        config: job.config,
        mounted: job.mounted,
        authorization: FsyncAuthorization::from_execution(job.admission, job.ledger)?,
        inode_id: job.inode_id,
        cap_selector: job.cap_selector,
        frame: job.frame,
        key: job.key,
        grown_size: job.grown_size,
        pages: job.pages,
    };
    commit_authorized_segment(writer, &authorized, work, allocation_floor, reserve)
}

pub fn commit_authorized_segment<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    job: &AuthorizedFsyncJob<'_>,
    work: &mut FsyncWorkspace,
    allocation_floor: u32,
    reserve: impl FnOnce(&RedoTransaction) -> Result<(), Error>,
) -> Result<FsyncProgress, Error> {
    commit_authorized_segment_inner(writer, job, work, allocation_floor, None, reserve)
        .map(|(progress, _)| progress)
}

/// Bind or finish a signed one-page FSYNC and return its committed physical
/// home. On unified media the caller supplies the history census of the
/// same mount from the sole writer, after the catalog/protection pair is
/// reverified here. Updating a shared page preserves its historical home
/// and publishes the replacement, inode, bitmap and receipt in one redo.
pub fn commit_authorized_page<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    job: &AuthorizedFsyncJob<'_>,
    work: &mut FsyncWorkspace,
    view: LiveFilePage,
    mut history_owns: impl FnMut(u32) -> Result<bool, Error>,
    reserve: impl FnOnce(&RedoTransaction) -> Result<(), Error>,
) -> Result<(FsyncProgress, u32), Error> {
    commit_authorized_segment_inner(
        writer,
        job,
        work,
        CANONICAL_BUSINESS_START,
        Some(PageMutation {
            live_view_epoch: view.live_view_epoch,
            one_page_home: Some(view.home),
            dirty: None,
            cursor: None,
            history_owns: &mut history_owns,
        }),
        reserve,
    )
}

/// Apply the next durable prefix from pinned dirty images. Clean extents are
/// already committed and can count towards the prefix without being written.
/// Unwritten pages in a contiguous extension have an explicit zero image.
pub fn commit_authorized_dirty<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    job: &AuthorizedFsyncJob<'_>,
    work: &mut FsyncWorkspace,
    live_view_epoch: u64,
    dirty: DirtyFile<'_>,
    history_owns: impl FnMut(u32) -> Result<bool, Error>,
    reserve: impl FnOnce(&RedoTransaction) -> Result<(), Error>,
) -> Result<FsyncProgress, Error> {
    commit_dirty_segment(
        writer,
        job,
        work,
        live_view_epoch,
        dirty,
        None,
        history_owns,
        reserve,
    )
}

fn commit_dirty_segment<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    job: &AuthorizedFsyncJob<'_>,
    work: &mut FsyncWorkspace,
    live_view_epoch: u64,
    dirty: DirtyFile<'_>,
    cursor: Option<&DirtyFsyncCursor>,
    mut history_owns: impl FnMut(u32) -> Result<bool, Error>,
    reserve: impl FnOnce(&RedoTransaction) -> Result<(), Error>,
) -> Result<FsyncProgress, Error> {
    if !job.pages.is_empty() || job.grown_size.is_some() {
        return Err(Error::Invalid);
    }
    commit_authorized_segment_inner(
        writer,
        job,
        work,
        CANONICAL_BUSINESS_START,
        Some(PageMutation {
            live_view_epoch,
            one_page_home: None,
            dirty: Some(dirty),
            cursor,
            history_owns: &mut history_owns,
        }),
        reserve,
    )
    .map(|(progress, _)| progress)
}

fn commit_authorized_segment_inner<I: EpochBlockIo>(
    writer: &mut RedoWriter<'_, I>,
    job: &AuthorizedFsyncJob<'_>,
    work: &mut FsyncWorkspace,
    allocation_floor: u32,
    mut page: Option<PageMutation<'_>>,
    reserve: impl FnOnce(&RedoTransaction) -> Result<(), Error>,
) -> Result<(FsyncProgress, u32), Error> {
    if !(DATA_START..BLOCK_COUNT).contains(&allocation_floor) {
        return Err(Error::Invalid);
    }
    let ctx = job.authorization.context;
    let proposal = job.authorization.proposal;
    let request = Request::decode(job.frame, job.cap_selector)?;
    if request.op != FSYNC
        || ctx.boot_epoch != job.key.issued_boot_epoch
        || job.key.request_id() != Some(request.request_id)
        || proposal.request_seq != job.key.request_seq
        || proposal.target_id != u64::from(job.inode_id)
        || proposal.required_rights & u64::from(FSYNC_RIGHT) == 0
        || operation_digest(ctx.boot_epoch, job.frame, &proposal)? != proposal.operation_digest
    {
        return Err(Error::Unauthorized);
    }
    let write_seq = u64::from_le_bytes(request.payload.try_into().map_err(|_| Error::Invalid)?);

    if job.mounted.boot.fs_uuid != job.key.fs_uuid {
        return Err(Error::Unauthorized);
    }
    job.config.check_committed(&job.mounted.security)?;
    let system = job.mounted.baseline_system().ok_or(Error::Unauthorized)?;
    let inode_id = usize::from(job.inode_id);
    if inode_id == 0
        || inode_id >= INODES
        || system.iter().any(|object| object.inode == job.inode_id)
        || job.mounted.snapshot.is_some() && inode_id >= BUSINESS_INODES as usize
    {
        return Err(Error::Unauthorized);
    }

    // The authenticated manifest supplies exact locations, and the mounted
    // journal overlay includes the durable BootEpoch pair for this boot.
    let home = |kind| {
        system
            .iter()
            .find(|object| object.kind == kind)
            .map(|object| object.first_block)
            .ok_or(Error::Invalid)
    };
    writer.read_committed(home(SystemKind::Security)?, &mut work.scratch)?;
    let security = SecurityStateStoreV2::decode(&work.scratch)?;
    job.config.check_committed(&security)?;
    writer.read_committed(home(SystemKind::BootEpoch)?, &mut work.scratch)?;
    let boot = BootEpochStoreV1::decode(&work.scratch)?;
    if !boot.matches(&security)
        || page.is_some() && boot != job.mounted.boot
        || boot.fs_uuid != job.key.fs_uuid
        || boot.boot_epoch != ctx.boot_epoch
    {
        return Err(Error::Stale);
    }
    let allocation_floor = if let Some(snapshot) = &job.mounted.snapshot {
        if !job.mounted.writes_open() || page.is_none() && !job.mounted.may_overwrite_in_place() {
            return Err(Error::Busy);
        }
        if let Some(page) = &page {
            let protection = snapshot.protection.ok_or(Error::Stale)?;
            if page.live_view_epoch != protection.live_view_epoch {
                return Err(Error::Stale);
            }
        }
        snapshot.verify_current(&mut work.scratch, |home, page| {
            writer.read_committed(home, page)
        })?;
        allocation_floor.max(CANONICAL_BUSINESS_START)
    } else {
        if page.as_ref().is_some_and(|page| page.live_view_epoch != 0) {
            return Err(Error::Stale);
        }
        allocation_floor
    };

    let inode_offset = inode_id * INODE_BYTES;
    let inode_home = INODE_START + (inode_offset / BLOCK) as u32;
    let inode_at = inode_offset % BLOCK;
    writer.read_committed(inode_home, &mut work.inode_page)?;
    let mut inode = Inode::decode(&work.inode_page[inode_at..inode_at + INODE_BYTES])?;
    let acl_offset = inode_id * ACL_BYTES;
    writer.read_committed(
        home(SystemKind::Acl)? + (acl_offset / BLOCK) as u32,
        &mut work.scratch,
    )?;
    let acl_at = acl_offset % BLOCK;
    let acl = Acl::decode(&work.scratch[acl_at..acl_at + ACL_BYTES])?;
    let principal = job.config.principals()[job.key.group_id as usize];
    if inode.kind != 1
        || inode.generation != proposal.target_generation
        || acl.inode_id != u32::from(job.inode_id)
        || acl.inode_generation != inode.generation
        || acl.parent != inode.parent
        || acl.state != 1
        || acl.acl_generation != proposal.acl_generation
        || acl.principal != principal
        || principal.id != ctx.principal
        || proposal.required_rights & !u64::from(acl.owner_rights) != 0
    {
        return Err(Error::Unauthorized);
    }

    let current_size = usize::try_from(inode.size).map_err(|_| Error::Invalid)?;
    let original_home = inode.runs[0].physical;
    if page.is_some()
        && inode.runs[..usize::from(inode.extents)]
            .iter()
            .any(|extent| extent.physical < allocation_floor)
    {
        return Err(Error::Unauthorized);
    }
    let dirty = page.as_ref().and_then(|page| page.dirty);
    let size = dirty.map_or(job.grown_size.unwrap_or(current_size), |f| f.size as usize);
    let pages = size.div_ceil(BLOCK);
    let old_pages = current_size.div_ceil(BLOCK);
    if let Some(home) = page.as_ref().and_then(|page| page.one_page_home) {
        let extent = inode.runs[0];
        if job.grown_size.is_some() || old_pages != 1 || inode.extents != 1 || extent.count != 1 {
            return Err(Error::Invalid);
        }
        if extent.logical != 0
            || extent.physical != home
            || !(allocation_floor..BLOCK_COUNT).contains(&extent.physical)
        {
            return Err(Error::Stale);
        }
    }
    if job.grown_size.is_some() && (size == 0 || size < current_size || size as u64 > MAX_FILE) {
        return Err(Error::Invalid);
    }
    let (frozen, output_digest) = if let Some(file) = dirty {
        let digest = file.digest()?;
        // Before making the old EOF tail visible, require either a pinned
        // after-image or the verified zero bytes in the committed tail.
        if file.original_size < file.size
            && inode.size == file.original_size
            && file.original_size % BLOCK as u64 != 0
        {
            let logical = (file.original_size / BLOCK as u64) as u32;
            if file.page(logical).is_none() {
                writer.read_committed(inode.physical(logical)?, &mut work.scratch)?;
                if work.scratch[file.original_size as usize % BLOCK..]
                    .iter()
                    .any(|&b| b != 0)
                {
                    return Err(Error::Conflict);
                }
            }
        }
        (digest, digest)
    } else {
        if job.pages.len() != pages
            || size % BLOCK != 0
                && job
                    .pages
                    .last()
                    .is_some_and(|page| page[size % BLOCK..].iter().any(|&b| b != 0))
        {
            return Err(Error::Invalid);
        }
        let mut digest = Sha256::new();
        for page in job.pages {
            digest.update(*page);
        }
        let output: [u8; 32] = if job.pages.is_empty() {
            [0; 32]
        } else {
            digest.finalize().into()
        };
        let frozen = if job.grown_size.is_some() {
            let mut digest = Sha256::new();
            digest.update((size as u64).to_le_bytes());
            for page in job.pages {
                digest.update(*page);
            }
            digest.finalize().into()
        } else {
            output
        };
        (frozen, output)
    };
    if frozen != proposal.frozen_data_digest {
        return Err(Error::Conflict);
    }

    let receipt_home = home(SystemKind::Receipts)?;
    for (offset, raw) in work.receipts.chunks_exact_mut(BLOCK).enumerate() {
        writer.read_committed(receipt_home + offset as u32, raw.try_into().unwrap())?;
    }
    writer.read_committed(receipt_home + 6, &mut work.scratch)?;
    scan_receipts_with_index(&work.receipts, &work.scratch, boot.fs_uuid)?;
    let index = FileStreamIndexV4::decode(&work.scratch)?;
    let group = index.groups[job.key.group_id as usize];
    let stream =
        index.streams[job.key.group_id as usize * STREAMS_PER_GROUP + job.key.stream_slot as usize];
    if index.groups.map(|group| group.manifest_principal_id)
        != job.config.principals().map(|principal| principal.id)
        || group.generation != job.key.group_generation
        || group.boot_epoch != ctx.boot_epoch
        || group.flags != 1
        || u64::from(stream.generation) != job.key.stream_generation
        || stream.flags != 1
    {
        return Err(Error::Stale);
    }
    // The scanner checked every occupied record, including full key
    // uniqueness, exact owner identity and contiguous sequence custody.
    let (slot, mut receipt) = work
        .receipts
        .chunks_exact(RECEIPT_BYTES)
        .enumerate()
        .filter_map(|(slot, raw)| FileReceiptV4::decode(raw).ok().map(|record| (slot, record)))
        .find(|(_, record)| same_key(record, job.key))
        .ok_or(Error::Stale)?;
    let bind = receipt.status == ISSUED;
    if let Some(cursor) = page.as_ref().and_then(|page| page.cursor) {
        if !cursor.matches(&receipt) {
            return Err(Error::Conflict);
        }
        if !bind {
            writer.verify_receipt_commit(receipt_home, slot, &receipt)?;
        }
    }
    if receipt.owner_principal_id != principal.id
        || (!bind
            && (receipt.operation_digest != proposal.operation_digest
                || receipt.write_seq != write_seq
                || receipt.commit_lsn == 0
                || receipt.completed_prefix as usize > size))
    {
        return Err(Error::Conflict);
    }
    if receipt.status == DONE {
        if receipt.completed_prefix as usize != size
            || receipt.result != 0
            || receipt.output_digest != output_digest
            || (dirty.is_some() || job.grown_size.is_some()) && current_size != size
            || inode.durable_write_seq < write_seq
        {
            return Err(Error::Conflict);
        }
        return Ok((FsyncProgress::AlreadyDone(receipt), inode.runs[0].physical));
    }
    if !matches!(receipt.status, ISSUED | BOUND)
        || receipt.result != 0
        || inode.durable_write_seq >= write_seq
    {
        return Err(Error::Busy);
    }
    if job.grown_size.is_some() && current_size == size {
        return Err(Error::Conflict);
    }
    let prefix = receipt.completed_prefix as usize;
    if prefix > current_size
        || prefix != size && prefix % BLOCK != 0
        || dirty.is_some_and(|file| current_size != (file.original_size as usize).max(prefix))
    {
        return Err(Error::Conflict);
    }
    let first = prefix.div_ceil(BLOCK);
    let mut logicals = [0; MAX_DATA_HOMES];
    let (planned_end, mut data_count) = next_segment(dirty, first, pages, old_pages, &mut logicals);
    let end = if bind { first } else { planned_end };
    let completed = (end * BLOCK).min(size);
    let final_segment = !bind && end == pages;
    // Every visible byte must be covered by the old file or by this
    // initialized segment. The terminal write sequence advances separately.
    let published_size = current_size.max(completed);
    let checked_pages = if bind {
        old_pages.max(planned_end)
    } else {
        published_size.div_ceil(BLOCK)
    };
    let closure = home_closure(slot).ok_or(Error::Invalid)?;
    // The full store scan is complete. Move just this record's one or two
    // home pages down, and reuse the remaining four pages for the bitmaps.
    let receipt_start = closure.receipt.first * BLOCK;
    let receipt_end = receipt_start + closure.receipt_block_count * BLOCK;
    work.receipts.copy_within(receipt_start..receipt_end, 0);
    let (receipt_images, bitmap_images) = work.receipts.split_at_mut(RECEIPT_CLOSURE_PAGES * BLOCK);
    let bitmaps: &mut [[u8; BLOCK]; BITMAP_PAGES] =
        bitmap_images.as_chunks_mut::<BLOCK>().0.try_into().unwrap();
    // Before binding, check space for the first segment without publishing
    // allocation. Recheck under the exclusive writer on every growth commit.
    let mut changed_bitmaps = 0;
    if checked_pages > old_pages {
        changed_bitmaps = allocate_growth(
            |home, bytes| writer.read_committed(home, bytes),
            &mut inode,
            bitmaps,
            allocation_floor,
            (checked_pages - old_pages) as u32,
        )?;
    }
    if let Some(page) = &mut page
        && job.mounted.snapshot.is_some()
    {
        changed_bitmaps |= remap_history_pages(
            |home, bytes| writer.read_committed(home, bytes),
            &mut inode,
            bitmaps,
            allocation_floor,
            &logicals[..data_count],
            checked_pages as u32,
            changed_bitmaps,
            page.history_owns,
        )?;
    }
    let receipt_homes =
        closure.receipt_block_count + usize::from(closure.requires_stream_index_block);
    if bind {
        // The BOUND itself only updates the receipt and index. Do not
        // consume those homes when its first frozen effect cannot fit.
        // Include growth/COW bitmap pages and both halves of a split row.
        let effect_inode = planned_end == pages
            || (planned_end * BLOCK).min(size) > current_size
            || changed_bitmaps != 0;
        let effect_homes = data_count
            + receipt_homes
            + usize::from(effect_inode)
            + changed_bitmaps.count_ones() as usize;
        writer.verify_following_append(receipt_homes, effect_homes)?;
        data_count = 0;
        changed_bitmaps = 0;
    }
    let update_inode = final_segment || published_size != current_size || changed_bitmaps != 0;
    let count = data_count
        + receipt_homes
        + usize::from(update_inode)
        + changed_bitmaps.count_ones() as usize;
    let plan = writer.prepare(count)?;
    if plan.fs_uuid != boot.fs_uuid
        || plan.log_epoch < receipt.log_epoch
        || plan.begin_lsn <= receipt.commit_lsn
    {
        return Err(Error::Conflict);
    }

    receipt.log_epoch = plan.log_epoch;
    receipt.txid = plan.txid;
    receipt.commit_lsn = plan.commit_lsn;
    receipt.completed_prefix = completed as u32;
    if bind {
        receipt.status = BOUND;
        receipt.operation_digest = proposal.operation_digest;
        receipt.write_seq = write_seq;
    }
    if final_segment {
        receipt.status = DONE;
        receipt.output_digest = output_digest;
    }
    if update_inode {
        let raw = &mut work.inode_page[inode_at..inode_at + INODE_BYTES];
        raw[16..24].copy_from_slice(&(published_size as u64).to_le_bytes());
        if changed_bitmaps != 0 {
            raw[32..34].copy_from_slice(&inode.extents.to_le_bytes());
            for (bytes, run) in raw[48..240].chunks_exact_mut(12).zip(inode.runs) {
                bytes[..4].copy_from_slice(&run.logical.to_le_bytes());
                bytes[4..8].copy_from_slice(&run.physical.to_le_bytes());
                bytes[8..12].copy_from_slice(&run.count.to_le_bytes());
            }
        }
        if final_segment {
            raw[24..32].copy_from_slice(&write_seq.to_le_bytes());
        }
        let crc = crc32c_zeroed(raw, 252)?;
        raw[252..].copy_from_slice(&crc.to_le_bytes());
    }
    let offset = slot * RECEIPT_BYTES % BLOCK;
    receipt_images[offset..offset + RECEIPT_BYTES].copy_from_slice(&receipt.encode()?);
    let mut images: [RedoImage<'_>; MAX_SEGMENT_HOMES] = core::array::from_fn(|_| RedoImage {
        home: 0,
        contents: &[0; BLOCK],
    });
    for (index, &logical) in logicals[..data_count].iter().enumerate() {
        let contents = if let Some(file) = dirty {
            file.page(logical).unwrap_or(&[0; BLOCK])
        } else {
            job.pages[logical as usize]
        };
        images[index] = RedoImage {
            home: inode.physical(logical)?,
            contents,
        };
    }
    let mut next = data_count;
    for (offset, contents) in receipt_images
        .as_chunks::<BLOCK>()
        .0
        .iter()
        .take(closure.receipt_block_count)
        .enumerate()
    {
        images[next] = RedoImage {
            home: receipt_home + (closure.receipt.first + offset) as u32,
            contents,
        };
        next += 1;
    }
    // Even unchanged index bytes belong to the receipt's redo closure.
    // A recovered segment must prove the complete jointly committed view.
    images[next] = RedoImage {
        home: receipt_home + 6,
        contents: &work.scratch,
    };
    next += 1;
    if update_inode {
        for (page, contents) in bitmaps.iter().enumerate() {
            if changed_bitmaps & (1 << page) != 0 {
                images[next] = RedoImage {
                    home: BITMAP_START + page as u32,
                    contents,
                };
                next += 1;
            }
        }
        images[next] = RedoImage {
            home: inode_home,
            contents: &work.inode_page,
        };
    }
    let redo = writer.append(plan, &images[..count], reserve)?;
    Ok((
        FsyncProgress::Committed { receipt, redo },
        if bind {
            original_home
        } else {
            inode.runs[0].physical
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_inode() -> Inode {
        Inode {
            kind: 1,
            generation: 1,
            size: 0,
            durable_write_seq: 0,
            parent: 0,
            parent_generation: 1,
            extents: 0,
            runs: [Extent {
                logical: 0,
                physical: 0,
                count: 0,
            }; 16],
        }
    }

    fn fragmented_image(home: u32, free: &[u32], out: &mut [u8; BLOCK]) {
        out.fill(u8::MAX);
        for &block in free {
            if home == BITMAP_START + block / BLOCKS_PER_BITMAP {
                let (byte, mask) = bitmap_bit(block);
                out[byte] &= !mask;
            }
        }
    }

    #[test]
    fn reserves_a_contiguous_extent_across_two_bitmap_pages() {
        let free = [BLOCKS_PER_BITMAP - 1, BLOCKS_PER_BITMAP];
        let mut inode = empty_inode();
        let mut bitmaps = [[0; BLOCK]; BITMAP_PAGES];
        assert_eq!(
            allocate_growth(
                |home, out| {
                    fragmented_image(home, &free, out);
                    Ok(())
                },
                &mut inode,
                &mut bitmaps,
                DATA_START,
                2,
            ),
            Ok(0b11)
        );
        assert_eq!(inode.extents, 1);
        assert_eq!(inode.runs[0].physical, free[0]);
        assert_eq!(inode.runs[0].count, 2);
        assert!(bitmaps.iter().flatten().all(|&byte| byte == u8::MAX));
    }

    #[test]
    fn reserves_multiple_runs_when_the_free_space_is_fragmented() {
        let free = [DATA_START + 1, BLOCKS_PER_BITMAP, BLOCKS_PER_BITMAP + 1];
        let mut inode = empty_inode();
        let mut bitmaps = [[0; BLOCK]; BITMAP_PAGES];
        assert_eq!(
            allocate_growth(
                |home, out| {
                    fragmented_image(home, &free, out);
                    Ok(())
                },
                &mut inode,
                &mut bitmaps,
                DATA_START,
                3,
            ),
            Ok(0b11)
        );
        assert_eq!(inode.extents, 2);
        assert_eq!((inode.runs[0].physical, inode.runs[0].count), (free[1], 2));
        assert_eq!(
            inode.runs[1],
            Extent {
                logical: 2,
                physical: free[0],
                count: 1,
            }
        );
        assert!(bitmaps.iter().flatten().all(|&byte| byte == u8::MAX));
    }

    #[test]
    fn exhausted_extent_table_leaves_inode_and_bitmap_bits_untouched() {
        let free = [DATA_START + 1, BLOCKS_PER_BITMAP, 2 * BLOCKS_PER_BITMAP];
        let mut inode = empty_inode();
        inode.extents = 15;
        for (index, run) in inode.runs[..15].iter_mut().enumerate() {
            *run = Extent {
                logical: index as u32,
                physical: DATA_START + 2 * index as u32 + 10,
                count: 1,
            };
        }
        let prior = inode;
        let mut bitmaps = [[0; BLOCK]; BITMAP_PAGES];
        assert_eq!(
            allocate_growth(
                |home, out| {
                    fragmented_image(home, &free, out);
                    Ok(())
                },
                &mut inode,
                &mut bitmaps,
                DATA_START,
                2,
            ),
            Err(Error::Capacity)
        );
        assert_eq!(inode, prior);
        assert!(free.into_iter().all(|block| block_free(&bitmaps, block)));
    }

    #[test]
    fn sparse_freeze_binds_positions_and_sizes_and_advances_only_proven_prefix() {
        let body = [0x11; BLOCK];
        let pages = [
            DirtyPage {
                logical: 1,
                contents: &body,
            },
            DirtyPage {
                logical: 127,
                contents: &body,
            },
        ];
        let file = DirtyFile {
            original_size: 4 * BLOCK as u64,
            size: 128 * BLOCK as u64,
            pages: &pages,
        };
        let mut positions = [0; MAX_DATA_HOMES];
        assert_eq!(
            next_segment(Some(file), 0, 128, 4, &mut positions),
            (123, 120)
        );
        assert_eq!((positions[0], positions[1], positions[119]), (1, 4, 122));
        assert_eq!(
            next_segment(Some(file), 123, 128, 123, &mut positions),
            (128, 5)
        );
        assert_eq!(positions[..5], [123, 124, 125, 126, 127]);
        let shifted = [
            DirtyPage {
                logical: 2,
                contents: &body,
            },
            pages[1],
        ];
        assert_ne!(
            file.digest().unwrap(),
            DirtyFile {
                pages: &shifted,
                ..file
            }
            .digest()
            .unwrap()
        );
        assert_eq!(
            DirtyFile {
                size: file.size - 1,
                ..file
            }
            .digest(),
            Err(Error::Invalid)
        );
        assert_eq!(
            DirtyFile {
                pages: &[pages[1], pages[0]],
                ..file
            }
            .digest(),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn cow_across_growth_keeps_history_and_does_not_reallocate_growth_home() {
        let mut inode = empty_inode();
        inode.size = 2 * BLOCK as u64;
        inode.extents = 1;
        let old = CANONICAL_BUSINESS_START + 10;
        inode.runs[0] = Extent {
            logical: 0,
            physical: old,
            count: 2,
        };
        let first_free = CANONICAL_BUSINESS_START + 3;
        let growth = old + 2;
        let free = [first_free, first_free + 1, growth];
        let mut bitmap = [[0; BLOCK]; BITMAP_PAGES];
        let mut read_bitmap = |home, out: &mut [u8; BLOCK]| {
            fragmented_image(home, &free, out);
            Ok(())
        };
        let allocated = allocate_growth(
            &mut read_bitmap,
            &mut inode,
            &mut bitmap,
            CANONICAL_BUSINESS_START,
            1,
        )
        .unwrap();
        assert_eq!(inode.physical(2), Ok(growth));
        assert_eq!(
            remap_history_pages(
                &mut read_bitmap,
                &mut inode,
                &mut bitmap,
                CANONICAL_BUSINESS_START,
                &[0, 1, 2],
                3,
                allocated,
                &mut |block| Ok(block == old || block == old + 1),
            ),
            Ok(1)
        );
        assert_eq!(inode.extents, 2);
        assert_eq!(inode.physical(0), Ok(first_free));
        assert_eq!(inode.physical(1), Ok(first_free + 1));
        assert_eq!(inode.physical(2), Ok(growth));
        assert!(
            free.into_iter()
                .chain([old, old + 1])
                .all(|block| !block_free(&bitmap, block))
        );
    }
}
