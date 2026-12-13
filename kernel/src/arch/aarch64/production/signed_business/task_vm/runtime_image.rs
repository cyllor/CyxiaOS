//! FILE-qualified dynamic images in the existing native VM.
//!
//! This is a trusted loader interface, not another mmap decoder. Its private
//! reservation binds an authenticated runtime object, parsed metadata, holder
//! and exact root. The caller retains the FILE ExecutionMapping throughout
//! the reservation's lifetime, rechecks that lease before every page read and
//! publication, and releases it only after this VM's ordinary retirement.
//! All physical pages, table paths, references, budgets and cleanup remain in
//! the canonical Vm/FrameMeta owner. No executable bytes live in a new arena.

use super::*;
use cyxia_kernel_core::security::dynamic_runtime::{Role, VerifiedRuntimeObject};
use cyxia_posix::executable::{self, paged};

/// A protected reference to one native reservation. Copying this reference
/// does not duplicate a mapping, a FILE lease or any physical responsibility.
#[derive(Clone, Copy)]
pub(in super::super) struct ImageReservation {
    object: VerifiedRuntimeObject,
    actor: Identity,
    root_asid: u64,
    capability: u64,
}

impl ImageReservation {
    pub(in super::super) fn window(self) -> core::ops::Range<u64> {
        self.object.window()
    }
    pub(in super::super) fn object(self) -> VerifiedRuntimeObject {
        self.object
    }
}

fn verified_plan(object: VerifiedRuntimeObject, plan: &paged::Plan<executable::Region>) -> bool {
    let window = object.window();
    let identity = plan.identity();
    let profile = plan.profile();
    identity.digest == object.object_digest()
        && identity.generation == object.runtime_generation()
        && identity.bytes == object.object_bytes()
        && plan.abi() == cyxia_posix::ImageAbi::Aarch64
        && plan.load_bias() == object.load_bias()
        && profile.address == window.start
        && profile.address.checked_add(profile.size) == Some(window.end)
        && plan
            .loads()
            .map(|load| load.address & !(PAGE as u64 - 1))
            .min()
            == Some(window.start)
        && plan
            .loads()
            .map(|load| (load.address + load.memory_size).next_multiple_of(PAGE as u64))
            .max()
            == Some(window.end)
}

fn load_page(plan: &paged::Plan<executable::Region>, address: u64) -> Option<&paged::Load> {
    plan.loads().find(|load| {
        address >= load.address & !(PAGE as u64 - 1) && address < load.address + load.memory_size
    })
}

impl Vm<'_> {
    fn runtime_image_space(&self) -> Result<(), Errno> {
        let (binding, cpu, _) = managed(owner_context::authorize(self.subject()))?;
        if binding != self.header.owner_binding
            || !self.live()
            || self.header.retiring
            || self.header.retired
            || self.header.execution.running_mask() != 0
            || self.header.pending_unmap.is_some()
            || self.header.pending_protect.is_some()
            || self.header.execution.frozen_request().is_some()
            || self.jit_requires_retirement()
        {
            return Err(Errno::Again);
        }
        // The separately signed dynamic SDK profile admits one process and
        // one context. A fresh executable page is published only by its actual
        // sole execution CPU (or before any entry). Wider migration requires
        // the explicit multi-target instruction publication protocol.
        if cpu >= VM_EXECUTION_CPUS || self.header.execution.seen_mask() & !(1u64 << cpu) != 0 {
            return Err(Errno::Unsupported);
        }
        Ok(())
    }

    fn runtime_image_slot(&self, image: ImageReservation) -> Result<usize, Errno> {
        if self.subject() != image.actor
            || self.header.owner_binding.root_pa() | (u64::from(self.asid()) << 48)
                != image.root_asid
        {
            return Err(Errno::Auth);
        }
        let slot = self.region(image.capability)?;
        let region = self.regions[slot].ok_or(Errno::Stale)?;
        let window = image.object.window();
        if self.header.base + region.start() * PAGE as u64 != window.start
            || region.pages() * PAGE as u64 != window.end - window.start
        {
            return Err(Errno::Stale);
        }
        Ok(slot)
    }

    /// Reserve the exact signed object span without mapping pages. Initially
    /// every page is PROT_NONE; inaccessible gaps remain reserved and cannot
    /// be consumed by an unrelated mmap. The request id is native-generated.
    pub(in super::super) fn runtime_reserve_image(
        &mut self,
        deadline_ns: u64,
        request_id: u64,
        object: &VerifiedRuntimeObject,
        plan: &paged::Plan<executable::Region>,
    ) -> Result<ImageReservation, Errno> {
        self.runtime_image_space()?;
        if !verified_plan(*object, plan) {
            return Err(Errno::Auth);
        }
        let window = object.window();
        let length = window.end - window.start;
        #[cfg(feature = "v0303-browser-runtime-trial")]
        if let Some(layout) = self.process_layout() {
            managed(layout.check_mapping(Purpose::File, window.start, length))?;
        }
        self.check_mapping_range(window.start, length)?;
        let permissions =
            Permissions::new(length / PAGE as u64, Protection::None).map_err(|_| Errno::Format)?;
        let operation = Operation::Reserve {
            hint: window.start,
            length,
            flags: 0,
        };
        let slot = self.reserve_owned(
            deadline_ns,
            window.start,
            length,
            0,
            request_id,
            operation,
            Some(permissions),
        )?;
        Ok(ImageReservation {
            object: *object,
            actor: self.subject(),
            root_asid: self.header.owner_binding.root_pa() | (u64::from(self.asid()) << 48),
            capability: selector(self.subject().generation, REGION_CAP + slot as u32),
        })
    }

    /// Publish one correctly prepared PT_LOAD page of the main or interpreter.
    /// `false` retains a physical reservation for a later paid dispatch. The
    /// exact prepared page and FILE lease stay with the caller until `true`.
    pub(in super::super) fn runtime_install_page(
        &mut self,
        deadline_ns: u64,
        image: &ImageReservation,
        object: &VerifiedRuntimeObject,
        plan: &paged::Plan<executable::Region>,
        address: u64,
        bytes: &[u8; PAGE],
    ) -> Result<bool, Errno> {
        if image.object != *object || !verified_plan(*object, plan) {
            return Err(Errno::Auth);
        }
        let load = load_page(plan, address).ok_or(Errno::Auth)?;
        self.runtime_publish_page(
            deadline_ns,
            *image,
            address,
            bytes,
            load.permissions.write,
            load.permissions.execute,
        )
    }

    /// Publish a real immutable-file mmap page. The standard loader's initial
    /// linear RX mapping may cover all approved library file pages; later
    /// MAP_FIXED LOAD replacements must match the parsed VA/file-offset pair
    /// and cannot grant more than the segment's final permissions. The caller
    /// first runs runtime_prepare_replace for any already-present page.
    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn runtime_install_file_page(
        &mut self,
        deadline_ns: u64,
        image: &ImageReservation,
        object: &VerifiedRuntimeObject,
        plan: &paged::Plan<executable::Region>,
        address: u64,
        file_offset: u64,
        write: bool,
        execute: bool,
        bytes: &[u8; PAGE],
    ) -> Result<bool, Errno> {
        if image.object != *object
            || !verified_plan(*object, plan)
            || !file_offset.is_multiple_of(PAGE as u64)
            || file_offset >= object.object_bytes()
            || write && execute
        {
            return Err(Errno::Auth);
        }
        let linear = object.role() == Role::Library
            && !write
            && address.checked_sub(object.load_bias()) == Some(file_offset);
        let load_mapping = load_page(plan, address).is_some_and(|load| {
            let page_start = load.address & !(PAGE as u64 - 1);
            let file_start = load.file_offset & !(PAGE as u64 - 1);
            file_start.checked_add(address - page_start) == Some(file_offset)
                && (!write || load.permissions.write)
                && (!execute || load.permissions.execute)
        });
        if !linear && !load_mapping {
            return Err(Errno::Auth);
        }
        // A final partial file page is zero-filled. Wholly beyond EOF remains
        // inaccessible until an approved anonymous BSS replacement is made.
        let valid = (object.object_bytes() - file_offset).min(PAGE as u64) as usize;
        if bytes[valid..].iter().any(|byte| *byte != 0) {
            return Err(Errno::Auth);
        }
        // A V2 DSO may start with a read-only header or have non-code
        // pages inside the loader's linear span. Never publish those as
        // executable. The exact LOAD mapping is checked again on replacement.
        let execute = execute && (!cfg!(feature = "v0303-browser-runtime-trial") || load_mapping);
        self.runtime_publish_page(deadline_ns, *image, address, bytes, write, execute)
    }

    /// Whole anonymous BSS pages of an approved writable LOAD only. This does
    /// not grant arbitrary anonymous executable memory or change JIT policy.
    pub(in super::super) fn runtime_install_bss_page(
        &mut self,
        deadline_ns: u64,
        image: &ImageReservation,
        object: &VerifiedRuntimeObject,
        plan: &paged::Plan<executable::Region>,
        address: u64,
        bytes: &[u8; PAGE],
    ) -> Result<bool, Errno> {
        if image.object != *object
            || !verified_plan(*object, plan)
            || bytes.iter().any(|byte| *byte != 0)
        {
            return Err(Errno::Auth);
        }
        let load = load_page(plan, address).ok_or(Errno::Auth)?;
        if !load.permissions.write
            || load.permissions.execute
            || address < (load.address + load.file_bytes).next_multiple_of(PAGE as u64)
        {
            return Err(Errno::Auth);
        }
        self.runtime_publish_page(deadline_ns, *image, address, bytes, true, false)
    }

    /// Break old mappings through the existing retained BBM operation. This
    /// leaves their physical frames and Mapping references in the canonical
    /// page state for replacement; it does not claim a stop or TLB receipt.
    pub(in super::super) fn runtime_prepare_replace(
        &mut self,
        space: Space,
        deadline_ns: u64,
        request_id: u64,
        image: &ImageReservation,
        address: u64,
        length: u64,
    ) -> Result<linux::Outcome, linux_vm::Error> {
        self.runtime_image_slot(*image)
            .map_err(|_| linux_vm::Error::Access)?;
        let window = image.window();
        if length == 0
            || !address.is_multiple_of(PAGE as u64)
            || !length.is_multiple_of(PAGE as u64)
            || address < window.start
            || address
                .checked_add(length)
                .is_none_or(|end| end > window.end)
        {
            return Err(linux_vm::Error::Invalid);
        }
        self.linux_vm(
            space,
            deadline_ns,
            request_id,
            linux_vm::Call::Mprotect {
                address,
                length,
                protection: Protection::None,
            },
        )
    }

    fn runtime_publish_page(
        &mut self,
        deadline_ns: u64,
        image: ImageReservation,
        address: u64,
        bytes: &[u8; PAGE],
        write: bool,
        execute: bool,
    ) -> Result<bool, Errno> {
        self.runtime_image_space()?;
        if !address.is_multiple_of(PAGE as u64) || write && execute {
            return Err(Errno::Format);
        }
        let slot = self.runtime_image_slot(image)?;
        let region = self.regions[slot].ok_or(Errno::Stale)?;
        let absolute = address.checked_sub(self.header.base).ok_or(Errno::Auth)? / PAGE as u64;
        if !region.owns(absolute) {
            return Err(Errno::Auth);
        }
        self.check_mapping_range(address, PAGE as u64)?;
        let offset = absolute - region.start();
        let protection = if write {
            Protection::ReadWrite
        } else {
            Protection::Read
        };
        let permissions = self
            .regions
            .permissions(slot)
            .as_ref()
            .ok_or(Errno::Auth)?
            .changed(offset..offset + 1, protection)
            .map_err(|_| Errno::NoMemory)?;
        let previous = self.states.get(slot, offset).copied().unwrap_or_default();
        if previous.cleanup_stage != 0
            || previous.retirement_pin
            || previous
                .mapping()
                .is_some_and(|mapping| mapping.present || mapping.owned || mapping.shared)
            || self.tables.read_leaf(absolute).map_err(|_| Errno::Fault)? != 0
        {
            return Err(Errno::Conflict);
        }
        self.reserve_completion(self.active_pages(), self.completion_runs())?;
        self.preflight_budget(VmUsage {
            committed_pages: u64::from(previous.reserved.is_none() && previous.mapping().is_none()),
            ..VmUsage::ZERO
        })?;
        if self.states.get(slot, offset).is_none() {
            managed(self.states.insert(slot, offset, PageState::default()))?;
        }
        let subject = self.subject();
        let asid = self.asid();
        let state = self.states.get_mut(slot, offset).unwrap();
        let result = with_business_ledger(|ledger| {
            admit_vm(subject, Some(deadline_ns))?;
            let (frame, replacing) = if let Some(mapping) = state.mapping() {
                (mapping.frame, true)
            } else if let Some(frame) = state.reserved {
                (
                    frame_for(ledger, self.header.pending_frames.handle(frame)?),
                    false,
                )
            } else {
                self.header.pending_frames.check(1)?;
                let frames = self.tables.prepare_range(
                    ledger,
                    &mut self.table_budget,
                    absolute,
                    1,
                    1,
                    || admit_vm(subject, Some(deadline_ns)),
                )?;
                state.reserved = Some(
                    self.header
                        .pending_frames
                        .hold(frames[0].ok_or(SvcError::Conflict)?),
                );
                // Separate potentially expensive quota/table reservation from
                // copy/cache publication. The next turn retains this frame.
                return Ok(false);
            };
            if !replacing && !state.reserved_committed {
                commit_frame(ledger, frame)?;
                state.reserved_committed = true;
            }
            ledger.retain(frame.handle, Reference::Pin, |pa| {
                if pa != frame.address {
                    return Err(SvcError::Stale);
                }
                Ok(())
            })?;
            // The native frame is exclusively held and every old EL0 leaf is
            // invalid with its required TLB acknowledgement complete. The
            // temporary writable copy window closes before any executable map.
            let copied = unsafe {
                crate::machine::copy_window::copy_out_and_check(frame.address, subject, asid, bytes)
            };
            let copied = match copied {
                Ok(true) if execute => unsafe {
                    crate::machine::copy_window::clean_code(frame.address, subject, asid)
                },
                Ok(true) => Ok(()),
                Ok(false) => Err(SvcError::Conflict),
                Err(error) => Err(error),
            };
            ledger.release_ref(frame.handle, Reference::Pin, |pa| {
                if pa != frame.address {
                    return Err(SvcError::Stale);
                }
                Ok(())
            })?;
            copied?;
            revalidate_vm_make(subject)?;
            if execute {
                // runtime_image_space proved that this is the sole actual
                // execution CPU. Publish new immutable code before its next
                // EL0 entry; no remote acknowledgement is inferred.
                unsafe {
                    core::arch::asm!(
                        "dsb ish",
                        "ic ialluis",
                        "dsb ish",
                        "isb",
                        options(nostack, preserves_flags)
                    );
                }
            }
            let mapping = Mapping {
                frame,
                owned: false,
                shared: false,
                write,
                execute,
                present: true,
            };
            self.tables.with_leaf(ledger, absolute, |ledger, entry| {
                if replacing {
                    publish_leaf(entry, mapping, asid)
                } else {
                    ledger.retain(frame.handle, Reference::Mapping, |_| {
                        publish_leaf(entry, mapping, asid)
                    })
                }
            })?;
            state.set_mapping(Some(mapping));
            self.header.pending_frames.clear(&mut state.reserved);
            state.reserved_committed = false;
            Ok(true)
        });
        if state.reserved.is_none() && state.mapping().is_none() {
            self.states.remove(slot, offset);
        }
        let published = managed(result)?;
        if published {
            *self.regions.permissions_mut(slot) = Some(permissions);
        }
        Ok(published)
    }
}
