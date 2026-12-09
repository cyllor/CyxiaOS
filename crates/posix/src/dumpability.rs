//! Permanent no-dump/no-tracing contract of the bounded Linux personality.
//!
//! There is no core writer, procfs memory exporter, memory device or admitted
//! tracing interface in this profile. RLIMIT_CORE is fixed at zero. Reporting
//! zero confirms those enforced restrictions; it does not model Linux's mutable
//! dumpability state or authorize a future exporter. New memory/debug exports
//! must honor this policy before they can be admitted.
use crate::{Errno, ImageAbi};

pub const PROFILE_ID: &str = "cyxia-linux-permanent-no-dump-v1";
pub const PR_GET_DUMPABLE: u64 = 3;
pub const PR_SET_DUMPABLE: u64 = 4;

/// Handle only the two dumpability controls. Linux ignores the unused variadic
/// arguments for both operations (kernel/sys.c in the pinned Linux 6.18 tree).
/// In particular, OpenSSH passes only option and zero to prctl; requiring the
/// remaining argument registers to be zero would reject its real call.
pub fn prctl([option, value, _, _, _, _]: [u64; 6]) -> Option<Result<u64, Errno>> {
    match option {
        PR_GET_DUMPABLE => Some(Ok(0)),
        PR_SET_DUMPABLE => Some(match value {
            0 => Ok(0),
            1 => Err(Errno::Perm),
            _ => Err(Errno::Inval),
        }),
        _ => None,
    }
}

/// These interfaces must not reach ordinary dispatch, even if a future decoder
/// learns their numbers. Evaluate installed seccomp filters first; this policy
/// then denies actual execution without reading a pid, pointer or user buffer.
/// Numbers come from the pinned Linux 6.18 UAPI for each selected 64-bit ABI.
pub const fn denied_memory_syscall(abi: ImageAbi, number: u64) -> bool {
    match abi {
        ImageAbi::X86_64 => matches!(number, 101 | 310 | 311),
        ImageAbi::Aarch64 => matches!(number, 117 | 270 | 271),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource_limits::{CORE, Limit, Limits};

    #[test]
    fn strict_disable_is_idempotent_and_unused_registers_are_ignored() {
        for unused in [0, 1, u64::MAX, 0xa5a5_5a5a_1234_5678] {
            let args = [PR_SET_DUMPABLE, 0, unused, unused, unused, unused];
            assert_eq!(prctl(args), Some(Ok(0)));
            assert_eq!(prctl(args), Some(Ok(0)));
            assert_eq!(
                prctl([PR_GET_DUMPABLE, unused, unused, unused, unused, unused]),
                Some(Ok(0))
            );
        }
    }

    #[test]
    fn enabling_or_invalid_values_cannot_change_the_restriction() {
        assert_eq!(
            prctl([PR_SET_DUMPABLE, 1, 0, 0, 0, 0]),
            Some(Err(Errno::Perm))
        );
        for value in [2, 3, u32::MAX as u64, 1 << 32, u64::MAX] {
            assert_eq!(
                prctl([PR_SET_DUMPABLE, value, 1, 2, 3, 4]),
                Some(Err(Errno::Inval))
            );
            assert_eq!(prctl([PR_GET_DUMPABLE, 0, 0, 0, 0, 0]), Some(Ok(0)));
        }
    }

    #[test]
    fn unrelated_prctl_controls_remain_owned_by_their_real_implementations() {
        for option in [0, 1, 2, 5, 15, 21, 22, 38, 39, u64::MAX] {
            assert_eq!(prctl([option, 0, 0, 0, 0, 0]), None);
        }
    }

    #[test]
    fn each_abi_blocks_all_three_memory_interfaces() {
        for (abi, numbers) in [
            (ImageAbi::X86_64, [101, 310, 311]),
            (ImageAbi::Aarch64, [117, 270, 271]),
        ] {
            for number in numbers {
                assert!(denied_memory_syscall(abi, number));
                // Current ordinary dispatch has no hidden exporter either.
                assert!(crate::linux_abi::decode(abi, number, [0; 6]).is_err());
            }
        }
    }

    #[test]
    fn memory_denial_never_reinterprets_the_other_architecture() {
        for number in [117, 270, 271] {
            assert!(!denied_memory_syscall(ImageAbi::X86_64, number));
        }
        for number in [101, 310, 311] {
            assert!(!denied_memory_syscall(ImageAbi::Aarch64, number));
        }
        for abi in [ImageAbi::X86_64, ImageAbi::Aarch64] {
            for number in [0, 1, 63, 64, 157, 167, 221, 231, 277, 317, u64::MAX] {
                assert!(!denied_memory_syscall(abi, number));
            }
        }
    }

    #[test]
    fn core_limit_stays_zero_even_for_privileged_callers() {
        let mut limits = Limits::new();
        for privileged in [false, true] {
            assert_eq!(limits.get(CORE), Some(Limit::fixed(0)));
            assert_eq!(
                limits.set(CORE, Limit::fixed(0), privileged, crate::OPEN_MAX),
                Ok(())
            );
            assert_eq!(
                limits.set(CORE, Limit::fixed(1), privileged, crate::OPEN_MAX),
                Err(Errno::Perm)
            );
            assert_eq!(limits.get(CORE), Some(Limit::fixed(0)));
        }
    }
}
