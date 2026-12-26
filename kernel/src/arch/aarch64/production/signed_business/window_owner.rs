//! Sole owner under the signed scheduler gate. No admission/dispatch fallback
//! when the selected supply is absent, stale or overcommitted. Settlement
//! always uses the old scheduler and original receipts, even after expiry.

use super::window_certificate::{Binding, Certificate};
use super::{
    Error, SIGNED_PROFILE, Scheduler, completion_supply, signed_layout, timer, unified_slots,
};
use core::{num::NonZeroU64, ptr::addr_of_mut};
use cyxia_kernel_core::v0302::budget::window_ledger::{WindowKey, WindowLedger, WindowSupply};
use cyxia_prototype::domains::tasks::SealedWindow;

pub(super) fn authorize(config: [u8; 32], digest: [u8; 32]) -> Result<Certificate, Error> {
    Certificate::verify(
        option_env!("CYXIA_SIGNED_WINDOW_HEX").ok_or(Error::NotReady)?,
        option_env!("CYXIA_SIGNED_WINDOW_EVIDENCE_SHA256").ok_or(Error::NotReady)?,
        include_bytes!(concat!(
            env!("OUT_DIR"),
            "/startup-catalog/offline-ed25519-pubkey.bin"
        )),
        config,
        digest,
    )
    .ok_or(Error::Denied)
}

struct Owner {
    certificate: Option<Certificate>,
    last: Option<SealedWindow>,
    consumed: u128,
    deficits: u128,
}

static mut OWNER: Owner = Owner {
    certificate: None,
    last: None,
    consumed: 0,
    deficits: 0,
};
pub(super) const METADATA_BYTES: usize = core::mem::size_of::<Owner>();

// SAFETY: the caller must hold the exclusive scheduler gate. The same
// certificate is required for all independently staged roots.
pub(super) unsafe fn stage(certificate: Certificate) -> bool {
    let owner = unsafe { &mut *addr_of_mut!(OWNER) };
    *owner.certificate.get_or_insert(certificate) == certificate
}

// SAFETY: the caller must hold the exclusive scheduler gate throughout.
pub(super) unsafe fn qualify(
    scheduler: &mut Scheduler,
    epoch: u64,
    now: u64,
    publishing: bool,
) -> bool {
    let owner = unsafe { &mut *addr_of_mut!(OWNER) };
    owner.update(scheduler, epoch, now, publishing).is_some()
}

impl Owner {
    fn update(
        &mut self,
        scheduler: &mut Scheduler,
        epoch: u64,
        now: u64,
        publishing: bool,
    ) -> Option<()> {
        let layout = signed_layout(epoch, true);
        let cpu_mask = layout.business_mask & layout.healthy_mask;
        if cpu_mask != unified_slots::RECORD_MASK || layout.generation != epoch {
            return None;
        }
        let width = SIGNED_PROFILE.window_ns();
        let binding = Binding {
            epoch,
            cpu_mask,
            width,
            wall_hz: timer::frequency(),
            execution_hz: timer::cpu_frequency(),
            modes: u64::from(timer::USES_VIRTUAL_COUNTER)
                | (u64::from(crate::CONTROL_PLANE_ENABLED) << 1)
                | (u64::from(cfg!(cyxia_business_realtime)) << 2)
                | (u64::from(cfg!(cyxia_mobile_roots)) << 3),
        };
        let start_ns = now - now % width;
        let key = WindowKey {
            window_id: now / width + 1,
            clock_ref: 1 + u64::from(timer::USES_VIRTUAL_COUNTER),
            clock_generation: NonZeroU64::new(epoch),
            start_ns,
            end_ns: start_ns.checked_add(width)?,
            // Fixed v1 signed business pool and its parent, no subdomains.
            domain: cpu_mask,
            class: u64::from_le_bytes(*b"CYXF12B1"),
            ancestor: 0,
        };
        let current = scheduler.window_admission().map(|w| w.key());
        if current.is_none() != publishing {
            return None;
        }
        let lower = self
            .certificate?
            .supply(binding, now, current != Some(key))?;
        if current == Some(key) {
            return Some(());
        }
        let ceiling = SIGNED_PROFILE.parent_budget_ns();
        if lower > ceiling {
            return None;
        }
        let mut ledger = WindowLedger::<1>::new(ceiling, key.window_id);
        ledger
            .register_window(key, WindowSupply::guaranteed(lower, ceiling))
            .ok()?;
        // The certificate above has admitted this opening, including its
        // latest-start and clock-error checks. A missed period receives no
        // grant. Resume only after the old owner can seal every live charge.
        let completion = completion_supply::admission_completion_ns();
        let retired = match current {
            Some(old) if old.end_ns < start_ns => Some(
                scheduler
                    .resume_shared_window(old, key, ledger, now, completion)
                    .ok()?,
            ),
            _ => scheduler
                .publish_shared_window(current, key, ledger, now, completion)
                .ok()?,
        };
        if let Some(sealed) = retired {
            // One exact last window and lossless boot totals. At most u64::MAX
            // periods, each with u64 consumption/deficit, fit in u128.
            self.consumed += u128::from(sealed.consumed());
            self.deficits += u128::from(sealed.account()?.deficit());
            self.last = Some(sealed);
        }
        Some(())
    }
}
