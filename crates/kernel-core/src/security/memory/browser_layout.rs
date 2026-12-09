//! Complete 39-bit user VA partition for the explicit browser VM trial v1.
//!
//! This fixed, bounded trial is not an approved BrowserProfile or ASLR policy.
//! Ranges describe ownership classes, never physical allocation or authority.
//! The native owner still validates identity, permissions, references and PTEs.
use super::super::Error;
use super::PAGE_SIZE;

pub const GIB: u64 = 1 << 30;
pub const USER_VA_BYTES: u64 = 512 * GIB;
pub const V8_RESERVATION_BYTES: u64 = 256 * GIB;
pub const V8_GUARD_BYTES: u64 = 64 * GIB;
pub const V8_SANDBOX_BYTES: u64 = 128 * GIB;
pub const V8_ALIGNMENT_BYTES: u64 = 4 * GIB;
pub const REGION_COUNT: usize = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Range {
    pub start: u64,
    pub end: u64,
}

impl Range {
    pub const fn bytes(self) -> u64 {
        self.end - self.start
    }

    pub const fn contains(self, other: Self) -> bool {
        self.start <= other.start && other.start < other.end && other.end <= self.end
    }

    fn valid(self) -> bool {
        self.start < self.end
            && self.end <= USER_VA_BYTES
            && self.start.is_multiple_of(PAGE_SIZE)
            && self.end.is_multiple_of(PAGE_SIZE)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    Reserved,
    ImageLoader,
    JitCode,
    PointerTables,
    V8Reservation,
    Anonymous,
    File,
    SharedIpc,
    ThreadStacks,
    MainStack,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Region {
    pub purpose: Purpose,
    pub range: Range,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct V8Layout {
    pub reservation: Range,
    pub front_guard: Range,
    pub sandbox: Range,
    pub trailing_guard: Range,
    /// A contained subrange; never charged as a second VA reservation.
    pub cage: Range,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GuardedStack {
    pub guard: Range,
    pub stack: Range,
}

/// Immutable geometry with every gap explicitly owned by a reserved region.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BrowserLayout {
    regions: [Region; REGION_COUNT],
    v8: V8Layout,
}

impl BrowserLayout {
    pub const fn trial_v1() -> Self {
        use Purpose::*;
        // The explicit entries are used instead of an implicit free hole.
        Self {
            regions: [
                Region {
                    purpose: Reserved,
                    range: Range {
                        start: 0,
                        end: 4 * GIB,
                    },
                },
                Region {
                    purpose: ImageLoader,
                    range: Range {
                        start: 4 * GIB,
                        end: 32 * GIB,
                    },
                },
                Region {
                    purpose: JitCode,
                    range: Range {
                        start: 32 * GIB,
                        end: 48 * GIB,
                    },
                },
                Region {
                    purpose: PointerTables,
                    range: Range {
                        start: 48 * GIB,
                        end: 56 * GIB,
                    },
                },
                Region {
                    purpose: Reserved,
                    range: Range {
                        start: 56 * GIB,
                        end: 64 * GIB,
                    },
                },
                Region {
                    purpose: V8Reservation,
                    range: Range {
                        start: 64 * GIB,
                        end: 320 * GIB,
                    },
                },
                Region {
                    purpose: Anonymous,
                    range: Range {
                        start: 320 * GIB,
                        end: 336 * GIB,
                    },
                },
                Region {
                    purpose: File,
                    range: Range {
                        start: 336 * GIB,
                        end: 352 * GIB,
                    },
                },
                Region {
                    purpose: SharedIpc,
                    range: Range {
                        start: 352 * GIB,
                        end: 368 * GIB,
                    },
                },
                Region {
                    purpose: ThreadStacks,
                    range: Range {
                        start: 368 * GIB,
                        end: 384 * GIB,
                    },
                },
                Region {
                    purpose: MainStack,
                    range: Range {
                        start: 384 * GIB,
                        end: 448 * GIB,
                    },
                },
                Region {
                    purpose: Reserved,
                    range: Range {
                        start: 448 * GIB,
                        end: USER_VA_BYTES,
                    },
                },
            ],
            v8: V8Layout {
                reservation: Range {
                    start: 64 * GIB,
                    end: 320 * GIB,
                },
                front_guard: Range {
                    start: 64 * GIB,
                    end: 128 * GIB,
                },
                sandbox: Range {
                    start: 128 * GIB,
                    end: 256 * GIB,
                },
                trailing_guard: Range {
                    start: 256 * GIB,
                    end: 320 * GIB,
                },
                cage: Range {
                    start: 128 * GIB,
                    end: 132 * GIB,
                },
            },
        }
    }

    pub fn new(regions: [Region; REGION_COUNT], v8: V8Layout) -> Result<Self, Error> {
        let value = Self { regions, v8 };
        value.validate()?;
        Ok(value)
    }

    pub const fn regions(&self) -> &[Region; REGION_COUNT] {
        &self.regions
    }

    pub const fn v8(&self) -> V8Layout {
        self.v8
    }

    pub fn validate(&self) -> Result<(), Error> {
        let expected = Self::trial_v1();
        let mut end = 0;
        for (index, region) in self.regions.iter().enumerate() {
            if !region.range.valid()
                || region.range.start != end
                || region.purpose != expected.regions[index].purpose
            {
                return Err(Error::Invalid);
            }
            end = region.range.end;
        }
        let v8 = self.v8;
        if end != USER_VA_BYTES
            || [
                v8.reservation,
                v8.front_guard,
                v8.sandbox,
                v8.trailing_guard,
                v8.cage,
            ]
            .iter()
            .any(|range| !range.valid())
            || self.regions[5].range != v8.reservation
            || v8.reservation.bytes() != V8_RESERVATION_BYTES
            || v8.front_guard.bytes() != V8_GUARD_BYTES
            || v8.trailing_guard.bytes() != V8_GUARD_BYTES
            || v8.sandbox.bytes() != V8_SANDBOX_BYTES
            || v8.cage.bytes() != V8_ALIGNMENT_BYTES
            || !v8.sandbox.contains(v8.cage)
            || !v8.reservation.start.is_multiple_of(V8_ALIGNMENT_BYTES)
            || !v8.sandbox.start.is_multiple_of(V8_ALIGNMENT_BYTES)
            || !v8.cage.start.is_multiple_of(V8_ALIGNMENT_BYTES)
            || v8.front_guard.start != v8.reservation.start
            || v8.front_guard.end != v8.sandbox.start
            || v8.sandbox.end != v8.trailing_guard.start
            || v8.trailing_guard.end != v8.reservation.end
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Geometry only. V8 guard pages may be reserved but cannot be committed.
    /// This does not grant JIT execute permission or publish a file/shared map.
    pub fn check_mapping(&self, purpose: Purpose, address: u64, length: u64) -> Result<(), Error> {
        self.validate()?;
        let range = Range {
            start: address,
            end: address.checked_add(length).ok_or(Error::Invalid)?,
        };
        if !range.valid() {
            return Err(Error::Invalid);
        }
        if purpose == Purpose::Reserved {
            return Err(Error::Unauthorized);
        }
        let allowed = if purpose == Purpose::V8Reservation {
            self.v8.sandbox
        } else {
            self.regions
                .iter()
                .find(|region| region.purpose == purpose)
                .ok_or(Error::Unauthorized)?
                .range
        };
        if allowed.contains(range) {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }

    /// A thread/main stack consumes its real extent plus one unmapped guard.
    /// The owner's live interval index must additionally reject peer collisions.
    pub fn stack_with_guard(
        &self,
        purpose: Purpose,
        base: u64,
        bytes: u64,
    ) -> Result<GuardedStack, Error> {
        if !matches!(purpose, Purpose::ThreadStacks | Purpose::MainStack) {
            return Err(Error::Invalid);
        }
        let guard_start = base.checked_sub(PAGE_SIZE).ok_or(Error::Invalid)?;
        self.check_mapping(
            purpose,
            guard_start,
            bytes.checked_add(PAGE_SIZE).ok_or(Error::Invalid)?,
        )?;
        if bytes == 0 {
            return Err(Error::Invalid);
        }
        Ok(GuardedStack {
            guard: Range {
                start: guard_start,
                end: base,
            },
            stack: Range {
                start: base,
                end: base + bytes,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_partition_and_contained_cage_never_double_charge() {
        let layout = BrowserLayout::trial_v1();
        layout.validate().unwrap();
        assert_eq!(
            layout
                .regions()
                .iter()
                .map(|entry| entry.range.bytes())
                .sum::<u64>(),
            USER_VA_BYTES
        );
        assert_eq!(layout.v8().reservation.bytes() / PAGE_SIZE, 67_108_864);
        assert_eq!(layout.v8().cage.bytes(), 4 * GIB);
    }

    #[test]
    fn both_guards_and_crossing_guard_requests_are_rejected() {
        let layout = BrowserLayout::trial_v1();
        for start in [
            64 * GIB,
            128 * GIB - PAGE_SIZE,
            256 * GIB,
            320 * GIB - PAGE_SIZE,
        ] {
            assert_eq!(
                layout.check_mapping(Purpose::V8Reservation, start, PAGE_SIZE),
                Err(Error::Unauthorized)
            );
        }
        assert_eq!(
            layout.check_mapping(Purpose::V8Reservation, 256 * GIB - PAGE_SIZE, 2 * PAGE_SIZE),
            Err(Error::Unauthorized)
        );
        for start in [128 * GIB, 256 * GIB - PAGE_SIZE] {
            layout
                .check_mapping(Purpose::V8Reservation, start, PAGE_SIZE)
                .unwrap();
        }
    }

    #[test]
    fn image_stack_file_shared_and_reserved_ownership_cannot_collide() {
        let layout = BrowserLayout::trial_v1();
        for region in layout.regions() {
            if region.purpose == Purpose::Reserved {
                continue;
            }
            if region.purpose != Purpose::V8Reservation {
                layout
                    .check_mapping(region.purpose, region.range.start, PAGE_SIZE)
                    .unwrap();
            }
            assert_eq!(
                layout.check_mapping(region.purpose, region.range.end - PAGE_SIZE, 2 * PAGE_SIZE),
                Err(Error::Unauthorized)
            );
        }
        assert_eq!(
            layout.check_mapping(Purpose::File, 352 * GIB, PAGE_SIZE),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            layout.check_mapping(Purpose::Reserved, 0, PAGE_SIZE),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            layout.check_mapping(Purpose::Anonymous, u64::MAX - PAGE_SIZE + 1, PAGE_SIZE),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn malformed_partition_and_smaller_guard_are_rejected() {
        let layout = BrowserLayout::trial_v1();
        for delta in [-(PAGE_SIZE as i64), PAGE_SIZE as i64] {
            let mut regions = *layout.regions();
            regions[8].range.start = regions[8].range.start.checked_add_signed(delta).unwrap();
            assert_eq!(
                BrowserLayout::new(regions, layout.v8()),
                Err(Error::Invalid)
            );
        }
        let mut v8 = layout.v8();
        v8.front_guard.end -= PAGE_SIZE;
        v8.sandbox.start -= PAGE_SIZE;
        assert_eq!(
            BrowserLayout::new(*layout.regions(), v8),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn stack_guard_must_fit_its_own_class() {
        let layout = BrowserLayout::trial_v1();
        assert_eq!(
            layout.stack_with_guard(Purpose::ThreadStacks, 368 * GIB, 64 * 1024),
            Err(Error::Unauthorized)
        );
        let stack = layout
            .stack_with_guard(Purpose::ThreadStacks, 368 * GIB + PAGE_SIZE, 64 * 1024)
            .unwrap();
        assert_eq!(stack.guard.bytes(), PAGE_SIZE);
        assert_eq!(stack.stack.bytes(), 64 * 1024);
    }
}
