//! Explicit metadata envelopes. Per-process quotas do not reserve a share of
//! the global pools; global exhaustion remains an ordinary checked error.
#[derive(Clone, Copy)]
pub struct ObjectProfile {
    pub name: &'static str,
    pub fds_per_process: usize,
    pub open_descriptions: usize,
    pub epolls_per_owner: usize,
    pub epoll_instances: usize,
    pub inotify_per_owner: usize,
    pub inotify_instances: usize,
}

impl ObjectProfile {
    pub(crate) fn is_within_build(self) -> bool {
        (3..=PROFILE.fds_per_process).contains(&self.fds_per_process)
            && (3..=PROFILE.open_descriptions).contains(&self.open_descriptions)
            && (1..=PROFILE.epolls_per_owner).contains(&self.epolls_per_owner)
            && (1..=PROFILE.epoll_instances).contains(&self.epoll_instances)
            && (1..=PROFILE.inotify_per_owner).contains(&self.inotify_per_owner)
            && (1..=PROFILE.inotify_instances).contains(&self.inotify_instances)
    }
}

// The combined desktop has the applet catalog plus independent clients.
// Budget four more full FD tables globally without increasing any owner quota.
// The catalog itself and standalone COSMIC profiles retain their v3 limits.
const DESKTOP_SESSION: bool = cfg!(all(
    feature = "cosmic-app-library-v1",
    feature = "browser-wayland-session"
));

pub const PROFILE: ObjectProfile = if cfg!(feature = "cosmic-applets-v1") {
    ObjectProfile {
        name: if DESKTOP_SESSION {
            "desktop-session-objects-v1"
        } else if cfg!(feature = "cosmic-notifications-applet-v1") {
            "cosmic-notifications-applet-objects-v3"
        } else {
            "cosmic-applets-objects-v3"
        },
        fds_per_process: 128,
        open_descriptions: if DESKTOP_SESSION { 512 + 4 * 128 } else { 512 },
        epolls_per_owner: 16,
        epoll_instances: 80,
        inotify_per_owner: 8,
        inotify_instances: 32,
    }
} else if cfg!(feature = "full-os") {
    ObjectProfile {
        name: "full-os-objects-v1",
        fds_per_process: 64,
        open_descriptions: 256,
        epolls_per_owner: 16,
        epoll_instances: 64,
        inotify_per_owner: 8,
        inotify_instances: 32,
    }
} else if cfg!(feature = "native-runtime-files-v1") {
    ObjectProfile {
        name: if cfg!(feature = "native-runtime-files-v2") {
            "native-runtime-files-v2"
        } else {
            "native-runtime-files-v1"
        },
        fds_per_process: if cfg!(feature = "native-runtime-files-v2") {
            128
        } else {
            64
        },
        open_descriptions: 32
            + if cfg!(feature = "native-runtime-files-v2") {
                128
            } else {
                64
            },
        epolls_per_owner: 2,
        epoll_instances: 8,
        inotify_per_owner: 2,
        inotify_instances: 2,
    }
} else if cfg!(feature = "native-owner-metadata-v1") {
    ObjectProfile {
        name: "native-owner-metadata-v1",
        fds_per_process: 16,
        // The native boot grant is max_fds * 2 for its two process slots.
        // Match that ceiling so unused OFDs can fund the shared epoll graph.
        open_descriptions: 32,
        epolls_per_owner: 2,
        // Nested graphs and inherited watches span several resource owners.
        // Keep the per-owner quota while allowing the full nesting contract.
        epoll_instances: 8,
        inotify_per_owner: 2,
        inotify_instances: 2,
    }
} else if cfg!(feature = "browser-wayland-session") {
    // cosmic-comp's calloop and config watchers exhaust the legacy two
    // epoll slots during startup. Keep each owner inside a bounded profile.
    ObjectProfile {
        name: "browser-wayland-objects-v1",
        fds_per_process: 64,
        open_descriptions: 192,
        epolls_per_owner: 16,
        epoll_instances: 48,
        inotify_per_owner: 8,
        inotify_instances: 24,
    }
} else {
    ObjectProfile {
        name: "legacy-objects-v1",
        fds_per_process: 16,
        open_descriptions: 128,
        epolls_per_owner: 2,
        epoll_instances: 16,
        inotify_per_owner: 2,
        inotify_instances: 8,
    }
};

// Expanding signed immutable FILE names must not enlarge the IPC epoll grant.
// These are the original native metadata profile's physical watch slots;
// other object profiles retain their existing OPEN_MAX watch envelope.
pub(crate) const EPOLL_WATCHES: usize = if cfg!(feature = "native-runtime-files-v1")
    && !cfg!(feature = "full-os")
    && !cfg!(feature = "cosmic-applets-v1")
{
    16
} else {
    PROFILE.fds_per_process
};

#[cfg(all(
    test,
    feature = "native-owner-metadata-v1",
    not(feature = "full-os"),
    not(feature = "native-runtime-files-v1")
))]
mod native_metadata_tests {
    use super::*;
    use crate::{Errno, OpenDescriptions};

    #[test]
    fn native_metadata_boot_caps_cannot_claim_unallocated_storage() {
        let objects = OpenDescriptions::new();
        let mut attempted = PROFILE;
        attempted.open_descriptions = 33;
        assert_eq!(objects.set_boot_limits(attempted), Err(Errno::Inval));
        attempted = PROFILE;
        attempted.epoll_instances = 9;
        assert_eq!(objects.set_boot_limits(attempted), Err(Errno::Inval));
        attempted = PROFILE;
        attempted.inotify_instances = 3;
        assert_eq!(objects.set_boot_limits(attempted), Err(Errno::Inval));
        assert_eq!(objects.snapshot().capacity, 32);
        assert_eq!(objects.snapshot().references, 0);
    }

    #[test]
    fn native_metadata_actual_storage_is_below_its_candidate_ceiling() {
        // Check the real representation, including epoll/inotify arrays and
        // unused slots. A boot quota alone cannot satisfy this storage bound.
        assert!(core::mem::size_of::<OpenDescriptions>() <= 64 * 1024);
    }
}

#[cfg(all(
    test,
    feature = "native-runtime-files-v1",
    not(feature = "full-os"),
    not(feature = "cosmic-applets-v1")
))]
mod native_runtime_metadata_tests {
    use super::*;
    use crate::{Errno, OpenDescriptions};

    #[test]
    fn file_names_preserve_the_original_native_watch_envelope() {
        assert_eq!(EPOLL_WATCHES, 16);
        assert_eq!(PROFILE.epoll_instances, 8);
        assert_eq!(PROFILE.epolls_per_owner, 2);
        assert_eq!(
            PROFILE.fds_per_process,
            if cfg!(feature = "native-runtime-files-v2") {
                128
            } else {
                64
            }
        );
        let objects = OpenDescriptions::new();
        let mut attempted = PROFILE;
        attempted.open_descriptions += 1;
        assert_eq!(objects.set_boot_limits(attempted), Err(Errno::Inval));
        assert_eq!(objects.snapshot().capacity, PROFILE.open_descriptions);
        // Actual storage, including all metadata; unused capacity is charged.
        let ceiling = if cfg!(feature = "native-runtime-files-v2") {
            64
        } else {
            48
        } * 1024;
        assert!(core::mem::size_of::<OpenDescriptions>() <= ceiling);
    }
}
