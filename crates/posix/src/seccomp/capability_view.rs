//! CANDIDATE (LA-T10, gap3 L10): bounded Linux capability *view* for the
//! compatibility domain. These masks are a self-consistent projection of the
//! Linux UID state only. They are **not** a second native authority: nothing in
//! this module can grant, reference or mutate a native CyxiaOS capability, OFD
//! owner, device or cross-domain right. The real permission intersection
//! (proposal §12.1) is enforced by the actual resource owner; this view must be
//! intersected with, never substituted for, the native grant.
//!
//! Semantics implemented here (fail-closed, bounded, no allocation):
//! * `capget` derives permitted/effective/inheritable from the *live* effective
//!   UID. UID 0 sees the full domain-local set; a non-root UID sees the empty
//!   set because the admitted executable closure has no file-capability or
//!   set-ID activation (§12.1). A stale snapshot can never re-grant.
//! * `capset` is reduction-only and validates the wire version. Any attempt to
//!   raise a bit, or a forged/unknown header version, is rejected before commit.
//! * Credential revocation (UID drop) monotonically shrinks the view; a later
//!   `capset` cannot restore a revoked bit (concurrent-revocation safety).
//! * Missing capabilities report honestly (§6.2/§12.3): absent features return
//!   ENOSYS, a valid operation outside this explicit profile returns EOPNOTSUPP,
//!   and a permission denial returns EPERM. No empty-stub success.
//!
//! This is a prototype candidate, not a production admission. It is mounted
//! `#[cfg(test)]` so the default build closure is unchanged; promotion wiring is
//! declared in the lane report (serial point).

use crate::Errno;
use crate::credentials::Credentials;

/// Highest modeled capability index (Linux 6.x `CAP_LAST_CAP` = 40). The view
/// is a single bounded word; it is not a claim of the full Linux cap table.
pub const CAP_LAST_CAP: u32 = 40;
/// Domain-local mask covering capabilities 0..=CAP_LAST_CAP.
pub const CAP_MASK: u64 = (1u64 << (CAP_LAST_CAP + 1)) - 1;
/// `_LINUX_CAPABILITY_VERSION_3`. capset rejects any other header version.
pub const CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// A read-only snapshot of the three capability sets. Like `PeerCredentials`,
/// this is informational: it carries no authority and must never be used to
/// authorize an operation. Authorization always recomputes from live credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapView {
    pub permitted: u64,
    pub effective: u64,
    pub inheritable: u64,
}

impl CapView {
    pub const fn empty() -> Self {
        Self {
            permitted: 0,
            effective: 0,
            inheritable: 0,
        }
    }
}

/// Base view derived from the live effective UID. Root (UID 0) holds the full
/// domain-local set; any other UID holds nothing, because file capabilities and
/// set-ID exec are not activated in the admitted closure. This never consults a
/// native grant.
fn base(creds: &Credentials) -> CapView {
    if creds.effective_uid() == 0 {
        CapView {
            permitted: CAP_MASK,
            effective: CAP_MASK,
            inheritable: 0,
        }
    } else {
        CapView::empty()
    }
}

/// Per-task bounded capability state. It stores the last committed (reduced)
/// masks and intersects them with the live base on every read, so a credential
/// revocation can only shrink what is visible or authorizable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityState {
    permitted: u64,
    effective: u64,
    inheritable: u64,
}

impl CapabilityState {
    /// Initialize from the current credentials (root -> full domain view).
    pub fn from_credentials(creds: &Credentials) -> Self {
        let b = base(creds);
        Self {
            permitted: b.permitted,
            effective: b.effective,
            inheritable: b.inheritable,
        }
    }

    /// The live view: stored masks intersected with the current UID base. This
    /// is what `capget` returns; it can never exceed what the live UID allows.
    pub fn capget(&self, creds: &Credentials) -> CapView {
        let b = base(creds);
        CapView {
            permitted: self.permitted & b.permitted,
            effective: self.effective & b.effective,
            inheritable: self.inheritable & b.inheritable,
        }
    }

    /// Monotonic refresh after a credential change. Intersects stored masks with
    /// the new base; it can only remove bits, never add them. This is the hook a
    /// credential revocation calls so a stale state cannot outlive the drop.
    pub fn refresh(&mut self, creds: &Credentials) {
        let b = base(creds);
        self.permitted &= b.permitted;
        self.effective &= b.effective;
        self.inheritable &= b.inheritable;
    }

    /// Reduction-only `capset`. Validates the wire version, then requires the
    /// requested sets to be a subset of the current live view (effective must
    /// also be a subset of requested permitted, as in Linux). Any gain or forged
    /// header is rejected atomically; the prior state is preserved on error.
    pub fn capset(
        &mut self,
        creds: &Credentials,
        version: u32,
        requested: CapView,
    ) -> Result<(), Errno> {
        if version != CAPABILITY_VERSION_3 {
            return Err(Errno::Inval);
        }
        // Reject bits outside the modeled table rather than silently masking.
        if requested.permitted & !CAP_MASK != 0
            || requested.effective & !CAP_MASK != 0
            || requested.inheritable & !CAP_MASK != 0
        {
            return Err(Errno::Inval);
        }
        let current = self.capget(creds);
        // Reduction-only: each requested set must be a subset of the matching
        // current set. Any raised bit is a gain and is rejected.
        if requested.permitted & !current.permitted != 0
            || requested.effective & !current.effective != 0
            || requested.inheritable & !current.inheritable != 0
        {
            return Err(Errno::Perm);
        }
        if requested.effective & !requested.permitted != 0 {
            return Err(Errno::Perm);
        }
        // Everything fallible precedes this commit; an error never mutates state.
        self.permitted = requested.permitted;
        self.effective = requested.effective;
        self.inheritable = requested.inheritable;
        Ok(())
    }

    /// Authorize a single capability against the *live* credentials. Recomputes
    /// the effective set; a previously captured `CapView` snapshot is never
    /// consulted, so a concurrent UID revocation takes effect immediately.
    pub fn authorize(&self, creds: &Credentials, cap: u32) -> bool {
        if cap > CAP_LAST_CAP {
            return false;
        }
        let effective = self.effective & base(creds).effective;
        effective & (1u64 << cap) != 0
    }
}

/// Honest missing-path reporting (§6.2/§12.3). These features are absent from
/// the admitted closure; they return ENOSYS (feature not implemented), never a
/// fake success and never a permission error that would mask their absence.
pub fn read_file_capabilities() -> Result<CapView, Errno> {
    Err(Errno::Nosys)
}
pub fn set_ambient_capabilities() -> Result<(), Errno> {
    Err(Errno::Nosys)
}
pub fn securebits() -> Result<u32, Errno> {
    Err(Errno::Nosys)
}
/// A valid wire operation that lies outside this explicit bounded profile
/// (capability manipulation across user namespaces) reports EOPNOTSUPP, distinct
/// from both ENOSYS (absent feature) and EPERM (permission denial).
pub fn capset_in_user_namespace() -> Result<(), Errno> {
    Err(Errno::Opnotsupp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> Credentials {
        Credentials::root()
    }
    fn dropped() -> Credentials {
        let mut c = Credentials::root();
        c.setuid(1000).unwrap();
        c
    }

    #[test]
    fn capget_is_self_consistent_with_uid_and_never_exceeds_the_live_base() {
        let r = root();
        let state = CapabilityState::from_credentials(&r);
        let view = state.capget(&r);
        assert_eq!(view.permitted, CAP_MASK);
        assert_eq!(view.effective, CAP_MASK);
        assert_eq!(view.inheritable, 0);
        // A non-root UID sees the empty set even against a root-initialized state.
        let d = dropped();
        assert_eq!(state.capget(&d), CapView::empty());
        assert!(!state.authorize(&d, 0));
    }

    #[test]
    fn capset_is_reduction_only_and_any_gain_is_rejected_atomically() {
        let r = root();
        let mut state = CapabilityState::from_credentials(&r);
        let reduced = CapView {
            permitted: CAP_MASK & !(1 << 21), // drop CAP_SYS_ADMIN-ish bit
            effective: CAP_MASK & !(1 << 21),
            inheritable: 0,
        };
        state.capset(&r, CAPABILITY_VERSION_3, reduced).unwrap();
        assert!(!state.authorize(&r, 21));
        // Attempting to restore the dropped bit is a gain -> EPERM, no mutation.
        let before = state;
        let gain = CapView {
            permitted: CAP_MASK,
            effective: CAP_MASK,
            inheritable: 0,
        };
        assert_eq!(
            state.capset(&r, CAPABILITY_VERSION_3, gain),
            Err(Errno::Perm)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn forged_header_version_and_out_of_table_bits_fail_before_commit() {
        let r = root();
        let mut state = CapabilityState::from_credentials(&r);
        let before = state;
        let ok = CapView {
            permitted: CAP_MASK,
            effective: CAP_MASK,
            inheritable: 0,
        };
        for version in [0, 1, 0x2007_1026, CAPABILITY_VERSION_3.wrapping_add(1)] {
            assert_eq!(state.capset(&r, version, ok), Err(Errno::Inval));
        }
        let out_of_table = CapView {
            permitted: 1u64 << 63,
            effective: 0,
            inheritable: 0,
        };
        assert_eq!(
            state.capset(&r, CAPABILITY_VERSION_3, out_of_table),
            Err(Errno::Inval)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn effective_must_be_a_subset_of_permitted() {
        let r = root();
        let mut state = CapabilityState::from_credentials(&r);
        let bad = CapView {
            permitted: 1 << 5,
            effective: (1 << 5) | (1 << 6),
            inheritable: 0,
        };
        assert_eq!(
            state.capset(&r, CAPABILITY_VERSION_3, bad),
            Err(Errno::Perm)
        );
    }

    #[test]
    fn concurrent_uid_revocation_shrinks_the_view_and_a_stale_snapshot_cannot_regrant() {
        let mut creds = root();
        let mut state = CapabilityState::from_credentials(&creds);
        // Capture a root snapshot before the drop (informational only).
        let stale = state.capget(&creds);
        assert!(stale.effective & (1 << 21) != 0);
        // Concurrent revocation: drop UID, then refresh.
        creds.setuid(1000).unwrap();
        state.refresh(&creds);
        assert_eq!(state.capget(&creds), CapView::empty());
        assert!(!state.authorize(&creds, 21));
        // Even without an explicit refresh, authorize recomputes from live creds.
        let unrefreshed = CapabilityState::from_credentials(&root());
        assert!(!unrefreshed.authorize(&creds, 21));
        // A later capset cannot restore the revoked bit.
        let gain = CapView {
            permitted: CAP_MASK,
            effective: CAP_MASK,
            inheritable: 0,
        };
        assert_eq!(
            state.capset(&creds, CAPABILITY_VERSION_3, gain),
            Err(Errno::Perm)
        );
    }

    #[test]
    fn missing_paths_report_enosys_and_out_of_profile_reports_eopnotsupp() {
        assert_eq!(read_file_capabilities(), Err(Errno::Nosys));
        assert_eq!(set_ambient_capabilities(), Err(Errno::Nosys));
        assert_eq!(securebits(), Err(Errno::Nosys));
        assert_eq!(capset_in_user_namespace(), Err(Errno::Opnotsupp));
    }

    #[test]
    fn authorize_rejects_out_of_range_and_never_reads_a_snapshot() {
        let r = root();
        let state = CapabilityState::from_credentials(&r);
        assert!(state.authorize(&r, 0));
        assert!(state.authorize(&r, CAP_LAST_CAP));
        assert!(!state.authorize(&r, CAP_LAST_CAP + 1));
        assert!(!state.authorize(&r, u32::MAX));
    }
}
