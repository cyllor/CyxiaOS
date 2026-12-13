//! Complete 39-bit user VA partition for the explicit browser VM trial v1.
//!
//! This fixed, bounded trial is not an approved BrowserProfile or ASLR policy.
//! Ranges describe ownership classes, never physical allocation or authority.
//! The native owner still validates identity, permissions, references and PTEs.
use super::super::Error;
use super::PAGE_SIZE;

pub const GIB: u64 = 1 << 30;
/// Keep automatic anonymous placements clear of the dynamic brk prefix.
pub const PROCESS_BRK_BYTES: u64 = 128 * PAGE_SIZE;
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
    /// libc and shared dynamic libraries (process-class candidate).
    Libc,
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

/// Process classes for the complete per-class layout candidate (BA-01/BR-22).
///
/// The opt-in browser runtime uses a finite native role classification.
/// Production role bindings, physical commitments and ASLR policy remain
/// separate deployment decisions. Service roles cannot consume a V8 cage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessClass {
    /// Hosts the complete V8 sandbox reservation (trial v1 V8 geometry).
    V8Host,
    /// No V8 cage/JIT: those windows stay explicitly reserved, never mapped.
    Service,
}

impl ProcessClass {
    /// Native runtime role numbers come from the authenticated root or child
    /// policy, never from a memory request or a userspace command line.
    /// This trial classification is independent of actual JIT authority.
    pub fn for_runtime_role(role: u8) -> Result<Self, Error> {
        match role {
            0..=2 => Ok(Self::V8Host),  // Browser, Zygote, Renderer
            3 | 4 => Ok(Self::Service), // Network, Graphics
            _ => Err(Error::Unauthorized),
        }
    }
}

pub const PROCESS_REGION_COUNT: usize = 13;

/// Shared class-independent boundaries of the complete 512 GiB partition.
const PROCESS_RANGES: [Range; PROCESS_REGION_COUNT] = [
    Range {
        start: 0,
        end: 4 * GIB,
    },
    Range {
        start: 4 * GIB,
        end: 16 * GIB,
    },
    Range {
        start: 16 * GIB,
        end: 32 * GIB,
    },
    Range {
        start: 32 * GIB,
        end: 48 * GIB,
    },
    Range {
        start: 48 * GIB,
        end: 56 * GIB,
    },
    Range {
        start: 56 * GIB,
        end: 64 * GIB,
    },
    Range {
        start: 64 * GIB,
        end: 320 * GIB,
    },
    Range {
        start: 320 * GIB,
        end: 336 * GIB,
    },
    Range {
        start: 336 * GIB,
        end: 352 * GIB,
    },
    Range {
        start: 352 * GIB,
        end: 368 * GIB,
    },
    Range {
        start: 368 * GIB,
        end: 384 * GIB,
    },
    Range {
        start: 384 * GIB,
        end: 448 * GIB,
    },
    Range {
        start: 448 * GIB,
        end: USER_VA_BYTES,
    },
];

/// Purposes whose bases may be randomized within their own class window.
const RANDOMIZABLE: [Purpose; 6] = [
    Purpose::Anonymous,
    Purpose::File,
    Purpose::SharedIpc,
    Purpose::Libc,
    Purpose::ThreadStacks,
    Purpose::MainStack,
];

/// Complete per-process-class VA layout candidate upgrading trial v1.
///
/// Keeps the frozen 39-bit/512 GiB partition and the trial v1 V8 constants and
/// adds an explicit libc/dynamic-library class plus per-class presence of the
/// JIT/pointer-table/V8 windows. Geometry only: it grants no ownership,
/// physical commitment, permission or table budget. Permissions, growth bounds
/// and reserve/commit/release policies remain UNBOUND for the frozen Profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessLayout {
    class: ProcessClass,
    regions: [Region; PROCESS_REGION_COUNT],
    v8: Option<V8Layout>,
}

impl ProcessLayout {
    pub const fn candidate(class: ProcessClass) -> Self {
        use Purpose::*;
        let purposes = match class {
            ProcessClass::V8Host => [
                Reserved,
                ImageLoader,
                Libc,
                JitCode,
                PointerTables,
                Reserved,
                V8Reservation,
                Anonymous,
                File,
                SharedIpc,
                ThreadStacks,
                MainStack,
                Reserved,
            ],
            ProcessClass::Service => [
                Reserved,
                ImageLoader,
                Libc,
                Reserved,
                Reserved,
                Reserved,
                Reserved,
                Anonymous,
                File,
                SharedIpc,
                ThreadStacks,
                MainStack,
                Reserved,
            ],
        };
        let mut regions = [Region {
            purpose: Reserved,
            range: Range { start: 0, end: 0 },
        }; PROCESS_REGION_COUNT];
        let mut index = 0;
        while index < PROCESS_REGION_COUNT {
            regions[index] = Region {
                purpose: purposes[index],
                range: PROCESS_RANGES[index],
            };
            index += 1;
        }
        let v8 = match class {
            ProcessClass::V8Host => Some(BrowserLayout::trial_v1().v8()),
            ProcessClass::Service => None,
        };
        Self { class, regions, v8 }
    }

    pub fn new(
        class: ProcessClass,
        regions: [Region; PROCESS_REGION_COUNT],
        v8: Option<V8Layout>,
    ) -> Result<Self, Error> {
        let value = Self { class, regions, v8 };
        value.validate()?;
        Ok(value)
    }

    pub const fn class(&self) -> ProcessClass {
        self.class
    }

    pub const fn regions(&self) -> &[Region; PROCESS_REGION_COUNT] {
        &self.regions
    }

    pub const fn v8(&self) -> Option<V8Layout> {
        self.v8
    }

    pub fn validate(&self) -> Result<(), Error> {
        let expected = Self::candidate(self.class);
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
        if end != USER_VA_BYTES {
            return Err(Error::Invalid);
        }
        match self.class {
            ProcessClass::V8Host => {
                let v8 = self.v8.ok_or(Error::Invalid)?;
                // Equality to the validated trial v1 V8 geometry guarantees
                // every containment/alignment/guard rule without restating or
                // drifting the frozen constants.
                if v8 != BrowserLayout::trial_v1().v8() || self.regions[6].range != v8.reservation {
                    return Err(Error::Invalid);
                }
            }
            ProcessClass::Service => {
                if self.v8.is_some() {
                    return Err(Error::Invalid);
                }
            }
        }
        Ok(())
    }

    /// Bind the process VM to the native placement and capacity contracts
    /// before installing a root. Service processes reserve the same partition
    /// but have no mapping rights in the V8 or JIT windows.
    pub fn check_vm_aperture(
        &self,
        base: u64,
        end: u64,
        required_reservation: u64,
    ) -> Result<(), Error> {
        self.validate()?;
        let aperture = Range { start: base, end };
        let expected = Range {
            start: self.reservation_window(Purpose::Libc)?.end,
            end: self.reservation_window(Purpose::MainStack)?.start,
        };
        if aperture != expected
            || required_reservation != V8_RESERVATION_BYTES
            || self.v8.is_some_and(|v8| {
                !aperture.contains(v8.reservation) || v8.reservation.bytes() != required_reservation
            })
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Defense in depth for fault, protect and map. A full reservation
    /// can include V8 guards, but a visible mapping must remain inside
    /// exactly one of these classes and never in either guard.
    pub fn check_process_mapping(&self, address: u64, length: u64) -> Result<(), Error> {
        let end = address.checked_add(length).ok_or(Error::Invalid)?;
        let purpose = self
            .regions
            .iter()
            .find(|region| {
                region.range.contains(Range {
                    start: address,
                    end,
                })
            })
            .ok_or(Error::Unauthorized)?
            .purpose;
        match purpose {
            Purpose::JitCode
            | Purpose::PointerTables
            | Purpose::V8Reservation
            | Purpose::Anonymous
            | Purpose::File
            | Purpose::SharedIpc => self.check_mapping(purpose, address, length),
            _ => Err(Error::Unauthorized),
        }
    }

    /// Trial subrange for a sparse reservation. Only the complete V8
    /// PROT_NONE reservation may include both uncommittable guards.
    pub fn reservation_window(&self, purpose: Purpose) -> Result<Range, Error> {
        self.validate()?;
        if purpose == Purpose::Reserved {
            return Err(Error::Unauthorized);
        }
        self.regions
            .iter()
            .find(|r| r.purpose == purpose)
            .map(|r| r.range)
            .ok_or(Error::Unauthorized)
    }

    /// Geometry-only mapping admission for the class. Reserved windows and any
    /// class absent purpose are refused; V8 mappings stay inside the sandbox.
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
            self.v8.ok_or(Error::Unauthorized)?.sandbox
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

    /// Allowed candidate interval for randomized placement of a class, or
    /// `None` when the class is fixed (loader/JIT/pointer-table/V8), reserved,
    /// or absent from this process class.
    pub fn aslr_window(&self, purpose: Purpose) -> Option<Range> {
        if !RANDOMIZABLE.contains(&purpose) {
            return None;
        }
        self.regions
            .iter()
            .find(|region| region.purpose == purpose)
            .map(|region| region.range)
    }

    /// Check a randomized candidate extent against its class ASLR window.
    /// Geometry only; the owner still proves identity, permissions and PTEs.
    pub fn check_random_candidate(
        &self,
        purpose: Purpose,
        base: u64,
        bytes: u64,
    ) -> Result<(), Error> {
        self.validate()?;
        let window = self.aslr_window(purpose).ok_or(Error::Unauthorized)?;
        let range = Range {
            start: base,
            end: base.checked_add(bytes).ok_or(Error::Invalid)?,
        };
        if !range.valid() {
            return Err(Error::Invalid);
        }
        if window.contains(range) {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_aperture_covers_the_complete_signed_process_partition() {
        for role in 0..=4 {
            let layout = ProcessLayout::candidate(ProcessClass::for_runtime_role(role).unwrap());
            let start = 32 * GIB;
            let end = 384 * GIB;
            assert_eq!(
                layout.check_vm_aperture(start, end, V8_RESERVATION_BYTES),
                Ok(())
            );
            for (lo, hi, required) in [
                (start, 224 * GIB, V8_RESERVATION_BYTES),
                (start, end - PAGE_SIZE, V8_RESERVATION_BYTES),
                (start + GIB, end + GIB, V8_RESERVATION_BYTES),
                (start, end, 192 * GIB),
                (start, end, V8_RESERVATION_BYTES + PAGE_SIZE),
            ] {
                assert!(layout.check_vm_aperture(lo, hi, required).is_err());
            }
        }
    }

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

    #[test]
    fn process_class_candidates_partition_user_space_and_keep_v8_constants() {
        for class in [ProcessClass::V8Host, ProcessClass::Service] {
            let layout = ProcessLayout::candidate(class);
            layout.validate().unwrap();
            assert_eq!(layout.class(), class);
            assert_eq!(
                layout
                    .regions()
                    .iter()
                    .map(|entry| entry.range.bytes())
                    .sum::<u64>(),
                USER_VA_BYTES
            );
        }
        let host = ProcessLayout::candidate(ProcessClass::V8Host);
        assert_eq!(host.v8(), Some(BrowserLayout::trial_v1().v8()));
        assert_eq!(host.regions()[6].range, host.v8().unwrap().reservation);
        let service = ProcessLayout::candidate(ProcessClass::Service);
        assert_eq!(service.v8(), None);
        // The libc class is explicit and confined to [16,32) GiB.
        assert_eq!(host.regions()[2].purpose, Purpose::Libc);
        assert_eq!(
            host.regions()[2].range,
            Range {
                start: 16 * GIB,
                end: 32 * GIB
            }
        );
    }

    #[test]
    fn service_class_cannot_map_v8_jit_or_pointer_tables() {
        let service = ProcessLayout::candidate(ProcessClass::Service);
        for purpose in [
            Purpose::V8Reservation,
            Purpose::JitCode,
            Purpose::PointerTables,
            Purpose::Reserved,
        ] {
            assert_eq!(
                service.check_mapping(purpose, 64 * GIB, PAGE_SIZE),
                Err(Error::Unauthorized)
            );
        }
        // Shared classes remain mappable for a service process.
        service
            .check_mapping(Purpose::Libc, 16 * GIB, PAGE_SIZE)
            .unwrap();
        service
            .check_mapping(Purpose::SharedIpc, 352 * GIB, PAGE_SIZE)
            .unwrap();
        let host = ProcessLayout::candidate(ProcessClass::V8Host);
        host.check_mapping(Purpose::JitCode, 32 * GIB, PAGE_SIZE)
            .unwrap();
        host.check_mapping(Purpose::V8Reservation, 128 * GIB, PAGE_SIZE)
            .unwrap();
        assert_eq!(
            host.check_mapping(Purpose::V8Reservation, 64 * GIB, PAGE_SIZE),
            Err(Error::Unauthorized)
        );
    }

    #[test]
    fn libc_mapping_cannot_cross_into_the_loader_class() {
        let host = ProcessLayout::candidate(ProcessClass::V8Host);
        host.check_mapping(Purpose::Libc, 32 * GIB - PAGE_SIZE, PAGE_SIZE)
            .unwrap();
        assert_eq!(
            host.check_mapping(Purpose::Libc, 32 * GIB - PAGE_SIZE, 2 * PAGE_SIZE),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            host.check_mapping(Purpose::Libc, 16 * GIB - PAGE_SIZE, PAGE_SIZE),
            Err(Error::Unauthorized)
        );
    }

    #[test]
    fn random_candidate_window_is_class_scoped_and_alignment_checked() {
        let host = ProcessLayout::candidate(ProcessClass::V8Host);
        assert_eq!(
            host.aslr_window(Purpose::Anonymous),
            Some(Range {
                start: 320 * GIB,
                end: 336 * GIB
            })
        );
        for fixed in [
            Purpose::ImageLoader,
            Purpose::JitCode,
            Purpose::PointerTables,
            Purpose::V8Reservation,
            Purpose::Reserved,
        ] {
            assert_eq!(host.aslr_window(fixed), None);
            assert_eq!(
                host.check_random_candidate(fixed, 320 * GIB, PAGE_SIZE),
                Err(Error::Unauthorized)
            );
        }
        host.check_random_candidate(Purpose::Anonymous, 320 * GIB, 16 * GIB)
            .unwrap();
        assert_eq!(
            host.check_random_candidate(Purpose::Anonymous, 336 * GIB - PAGE_SIZE, 2 * PAGE_SIZE),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            host.check_random_candidate(Purpose::Anonymous, 320 * GIB + 1, PAGE_SIZE),
            Err(Error::Invalid)
        );
        // A service process has no JIT window to randomize.
        let service = ProcessLayout::candidate(ProcessClass::Service);
        assert_eq!(service.aslr_window(Purpose::JitCode), None);
        service
            .check_random_candidate(Purpose::File, 336 * GIB, PAGE_SIZE)
            .unwrap();
    }

    #[test]
    fn process_class_stack_guard_and_malformed_layouts_are_rejected() {
        for class in [ProcessClass::V8Host, ProcessClass::Service] {
            let layout = ProcessLayout::candidate(class);
            let stack = layout
                .stack_with_guard(Purpose::ThreadStacks, 368 * GIB + PAGE_SIZE, 64 * 1024)
                .unwrap();
            assert_eq!(stack.guard.bytes(), PAGE_SIZE);
            assert_eq!(
                layout.stack_with_guard(Purpose::ThreadStacks, 368 * GIB, 64 * 1024),
                Err(Error::Unauthorized)
            );
        }
        let host = ProcessLayout::candidate(ProcessClass::V8Host);
        // Unowned gap.
        let mut regions = *host.regions();
        regions[8].range.start += PAGE_SIZE;
        assert_eq!(
            ProcessLayout::new(ProcessClass::V8Host, regions, host.v8()),
            Err(Error::Invalid)
        );
        // V8-host missing its V8 sub-layout.
        assert_eq!(
            ProcessLayout::new(ProcessClass::V8Host, *host.regions(), None),
            Err(Error::Invalid)
        );
        // Service carrying a V8 sub-layout is a class/geometry contradiction.
        let service = ProcessLayout::candidate(ProcessClass::Service);
        assert_eq!(
            ProcessLayout::new(
                ProcessClass::Service,
                *service.regions(),
                Some(BrowserLayout::trial_v1().v8())
            ),
            Err(Error::Invalid)
        );
        // Drifted V8 guard is rejected even though the partition is intact.
        let mut v8 = host.v8().unwrap();
        v8.front_guard.end -= PAGE_SIZE;
        v8.sandbox.start -= PAGE_SIZE;
        assert_eq!(
            ProcessLayout::new(ProcessClass::V8Host, *host.regions(), Some(v8)),
            Err(Error::Invalid)
        );
    }
}
