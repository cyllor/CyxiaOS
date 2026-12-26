//! Post-admission anonymous allocation while every user root is stopped/retired.
//! The caller authenticates the exact owner/page count in `request`, serializes
//! backing access, and publishes no new mapping until this transaction succeeds.
use cyxia_contracts::{PageCount, RedemptionId};
use cyxia_kernel_core::grants::{
    AuthorizedGrantRequest, BoundedGrantLedger, Owner, ReleaseReceipt,
};
use cyxia_posix::{
    Errno,
    vm::{Page, PageBatch, Vm},
};

pub trait Backing {
    /// Record any acquired frame before a later staging operation can fail.
    fn stage(&mut self, page: Page) -> Result<(), Errno>;
    /// Remove desired PTEs without releasing backing; tolerate unstaged pages.
    fn unstage(&mut self, page: Page);
    /// Clear and release recorded backing after all new PTEs are removed.
    /// A page that acquired no backing must succeed without changing ownership.
    fn release(&mut self, page: Page) -> Result<(), Errno>;
}

/// Commit one admitted grant and stage its complete virtual range. Ordinary
/// allocation failures restore mappings and capacity; scratch output and consumed
/// identity sequences are not restored. A reclamation invariant failure is
/// fail-stop with VM/grant charges retained: returning an ordinary errno would
/// lose the unreturned redemption and let the caller discard its owner.
pub fn allocate<const N: usize>(
    vm: &mut Vm,
    batch: &mut PageBatch,
    ledger: &mut BoundedGrantLedger<N>,
    request: AuthorizedGrantRequest,
    owner: Owner,
    pages: usize,
    backing: &mut impl Backing,
    account: impl FnMut(bool, usize),
) -> Result<RedemptionId, Errno> {
    allocate_at(
        vm, batch, ledger, request, owner, pages, None, backing, account,
    )
}

/// `start` is used only for an unpublished eager-fork copy. A conflicting live
/// range is rejected; this transaction never revokes or replaces old pages.
pub fn allocate_at<const N: usize>(
    vm: &mut Vm,
    batch: &mut PageBatch,
    ledger: &mut BoundedGrantLedger<N>,
    request: AuthorizedGrantRequest,
    owner: Owner,
    pages: usize,
    start: Option<u64>,
    backing: &mut impl Backing,
    mut account: impl FnMut(bool, usize),
) -> Result<RedemptionId, Errno> {
    let redemption = ledger
        .commit_and_redeem(request)
        .map_err(|_| Errno::Nomem)?;
    account(true, pages);
    let reservation = match start {
        Some(start) => vm.allocate_at_into(start, pages, batch),
        #[cfg(feature = "fusion-chromium-internet")]
        None => vm.allocate_heap_into(pages, batch),
        #[cfg(not(feature = "fusion-chromium-internet"))]
        None => vm.allocate_into(pages, batch),
    };
    let result = reservation.and_then(|()| {
        for page in batch.iter() {
            backing.stage(page)?;
        }
        Ok(())
    });
    if let Err(error) = result {
        // Vm empties the output on allocation failure. Otherwise every entry is
        // newly reserved, including pages whose staging was never attempted.
        if batch.page_count() != 0 {
            for page in batch.iter() {
                backing.unstage(page);
            }
            for page in batch.iter() {
                backing
                    .release(page)
                    .expect("unpublished allocation backing reclamation");
            }
            vm.unmap_into(batch.start(), pages, batch)
                .expect("owned unpublished allocation range");
        }
        // New pages were never published, and all staged backing has now been
        // revoked. Existing allocations and their grants remain untouched.
        ledger
            .release_completed(unsafe {
                ReleaseReceipt::after_revoke(redemption, owner, PageCount(pages as u32))
            })
            .expect("owned unpublished allocation grant");
        account(false, pages);
        return Err(error);
    }
    Ok(redemption)
}
