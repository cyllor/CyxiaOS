//! CPU3-owned capabilities and custody for the signed directory client.

use super::{
    CACHE_PAGES, CUSTODY, CachedPage, E_AUTH, E_CONFLICT, E_STALE, EAGAIN, FILE_CAP_REVISION,
    FILE_FSYNC, FILE_READ, FILE_WRITE, FSYNC, FileVersion, INPUT_BYTES, IpcError, Job, Object,
    READ, REPLY_BYTES, REPLY_HEADER, REQUEST_HEADER, ReadState, Request, SecurityError, Sha256,
    StoppedStack, WORK_HEADER, WRITE,
    durable::{self, NAMESPACE_BYTES, NamespaceResolve, ResultBody},
    errno, live_epoch, next_cap, persistent_op, reply_header, word, write_work_target, writes_open,
};
use core::sync::atomic::Ordering;
use cyxia_kernel_core::security::{
    cap_record_v3::check_selector_lineage, file_service_v4::transactions::NamespaceTarget,
};
use sha2::Digest;

pub(super) const CREATE: u16 = 1;
pub(super) const OPEN: u16 = 2;
pub(super) const CLOSE: u16 = 6;
pub(super) const MKDIR: u16 = 7;
pub(super) const UNLINK: u16 = 9;
pub(super) const TRAVERSE: u32 = 1 << 14;
const ADD: u32 = (1 << 10) | TRAVERSE;
const REMOVE: u32 = (1 << 11) | TRAVERSE;
pub(super) const E_BUSY: i64 = IpcError::Busy as i64;
const CHILD_CAPS: usize = 4;

const fn operation(op: u16) -> bool {
    matches!(op, CREATE | OPEN | MKDIR | UNLINK)
}

#[derive(Clone, Copy)]
struct Handle {
    cap: u64,
    parent: u64,
    object: Object,
    rights: u32,
    directory: bool,
    size: u64,
    write_seq: u64,
}

impl Handle {
    fn version(self) -> FileVersion {
        FileVersion {
            inode: self.object.inode,
            generation: self.object.generation,
            size: self.size,
            write_seq: self.write_seq,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Resolution {
    cap: u64,
    bytes: [u8; NAMESPACE_BYTES],
    len: usize,
}

pub(super) struct NamespaceJob {
    pub(super) target: NamespaceTarget,
    slot: Option<usize>,
    pub(super) committed: Option<Object>,
}

impl NamespaceJob {
    pub(super) fn verify_committed_object(&self, object: Object) -> bool {
        if let Some(removed) = self.target.removed() {
            object.inode == removed.inode
                && object.generation == removed.generation
                && removed.acl_generation.checked_add(1) == Some(object.acl_generation)
        } else {
            object.inode != 0
                && object.inode != self.target.parent().object().inode
                && object.generation != 0
                && object.acl_generation != 0
        }
    }
}

pub(super) struct Namespace {
    children: [Option<Handle>; CHILD_CAPS],
    resolving: Option<Resolution>,
    closed: Option<(u64, u64, u64)>,
}

impl Namespace {
    pub(super) const fn new() -> Self {
        Self {
            children: [None; CHILD_CAPS],
            resolving: None,
            closed: None,
        }
    }

    pub(super) fn discard_other_resolution(
        &mut self,
        cap: u64,
        request: Request<'_>,
        frame: &[u8],
    ) -> Result<(), i64> {
        let Some(pending) = self.resolving else {
            return Ok(());
        };
        if operation(request.op) && request.request_id == word(&pending.bytes, 16) {
            return if cap == pending.cap && frame == &pending.bytes[..pending.len] {
                Ok(())
            } else {
                Err(E_CONFLICT)
            };
        }
        // Only resolution was queued. Its complete read-only result can
        // be discarded before attending to an unrelated request.
        let _ = durable::receive().ok_or(EAGAIN)?;
        self.resolving = None;
        Ok(())
    }

    fn unique_handle(&self, cap: u64) -> Result<Handle, SecurityError> {
        let mut matches = self.children.iter().flatten().filter(|h| h.cap == cap);
        let handle = matches.next().copied().ok_or(SecurityError::Stale)?;
        if matches.next().is_some() {
            return Err(SecurityError::Conflict);
        }
        Ok(handle)
    }

    fn handle(&self, root: u64, cap: u64) -> Option<Handle> {
        // The stopped client's CPU3 owner resolves its live table, not a
        // copied authorization. A broken chain cannot authorize new work.
        check_selector_lineage(root, cap, |id| self.unique_handle(id).map(|h| h.parent)).ok()?;
        self.unique_handle(cap).ok()
    }

    pub(super) fn owns_live_handle(&self, object: Object) -> bool {
        // A live descendant retains its parent selector. CLOSE cannot
        // release that parent while any of its descendants remain open.
        self.children.iter().flatten().any(|handle| {
            handle.object.inode == object.inode && handle.object.generation == object.generation
        })
    }

    pub(super) fn update_file(&mut self, object: Object, version: FileVersion) {
        for handle in self.children.iter_mut().flatten() {
            if handle.object == object {
                handle.size = version.size;
                handle.write_seq = version.write_seq;
            }
        }
    }

    pub(super) fn publish(
        &mut self,
        job: &mut Job,
        epoch: u64,
        stack: StoppedStack,
        output: u64,
    ) -> Result<(), i64> {
        let namespace = job.namespace.as_ref().ok_or(E_CONFLICT)?;
        let object = if job.operation == OPEN {
            namespace.target.target()
        } else {
            namespace.committed.ok_or(E_CONFLICT)?
        };
        let mut reply: [u8; REPLY_HEADER] = job.response[..REPLY_HEADER].try_into().unwrap();
        reply[72..80].copy_from_slice(&object.generation.to_le_bytes());
        if let Some(slot) = namespace.slot {
            if self.children[slot].is_some() {
                return Err(E_CONFLICT);
            }
            let (revision, cap) = next_cap(epoch).map_err(errno)?;
            reply[64..72].copy_from_slice(&cap.to_le_bytes());
            if job.operation == OPEN {
                let digest = Sha256::digest(reply);
                reply[80..112].copy_from_slice(&digest);
            }
            let opened = job.operation == OPEN;
            let handle = Handle {
                cap,
                parent: job.cap,
                object,
                rights: namespace.target.requested_rights().ok_or(E_CONFLICT)?,
                directory: job.operation == MKDIR || opened && namespace.target.object_kind() == 2,
                size: if opened { namespace.target.size() } else { 0 },
                write_seq: if opened {
                    namespace.target.durable_write_seq()
                } else {
                    0
                },
            };
            // The stopped client receives the selector before it can use
            // it. A failed copy leaves the reserved slot empty for retry.
            stack.copy_out(output, &reply)?;
            self.children[slot] = Some(handle);
            FILE_CAP_REVISION.store(revision, Ordering::Relaxed);
        } else {
            stack.copy_out(output, &reply)?;
        }
        job.response[..REPLY_HEADER].copy_from_slice(&reply);
        job.client_copied = true;
        Ok(())
    }
}

impl ReadState {
    pub(super) fn select_file(&mut self, cap: u64, op: u16) -> Result<(), i64> {
        let required = match op {
            READ => FILE_READ,
            WRITE => FILE_WRITE,
            FSYNC => FILE_FSYNC,
            _ => return Err(E_AUTH),
        } as u32;
        if !self.grant.directory {
            return if cap == self.cap && self.view.rights & required == required {
                Ok(())
            } else {
                Err(E_AUTH)
            };
        }
        let handle = self
            .namespace
            .handle(self.cap, cap)
            .filter(|handle| !handle.directory && handle.rights & required == required)
            .ok_or(E_AUTH)?;
        if self.view.cap != cap {
            if self.view.dirty() {
                return Err(E_BUSY);
            }
            if self.fetching.is_some() {
                // A prefetch completes with no visible effect; a new
                // handle must never consume the former handle's page.
                let _ = durable::receive().ok_or(EAGAIN)?;
                self.fetching = None;
            }
            self.view.cap = cap;
            self.view.acl_generation = handle.object.acl_generation;
            self.view.rights = handle.rights;
            self.view.cache = [CachedPage::EMPTY; CACHE_PAGES];
            self.view.committed = handle.version();
            self.view.len = handle.size as usize;
            self.view.write_seq = handle.write_seq;
        }
        Ok(())
    }

    fn directory_cap(&self, cap: u64, required: u32) -> Result<Object, i64> {
        if cap == self.cap {
            if self.root_rights & required != required {
                return Err(E_AUTH);
            }
            return Ok(Object {
                inode: self.grant.inode as u16,
                generation: self.grant.inode_generation,
                acl_generation: self.grant.acl_generation,
            });
        }
        self.namespace
            .handle(self.cap, cap)
            .filter(|handle| handle.directory && handle.rights & required == required)
            .map(|handle| handle.object)
            .ok_or(E_AUTH)
    }

    pub(super) fn start_namespace(
        &mut self,
        stack: StoppedStack,
        cap: u64,
        request: Request<'_>,
        frame: &[u8],
    ) -> Result<(), i64> {
        let durable_job = persistent_op(request.op);
        let required = match request.op {
            OPEN => TRAVERSE,
            CREATE | MKDIR => ADD,
            UNLINK => REMOVE,
            _ => return Err(E_AUTH),
        };
        let parent = self.directory_cap(cap, required)?;
        if durable_job {
            let key = self.ticket.ok_or(E_STALE)?;
            if key.request_id() != Some(request.request_id) {
                return Err(E_STALE);
            }
            if self.namespace.resolving.is_none() && !writes_open() {
                return Err(EAGAIN);
            }
        } else if request.request_id <= self.volatile_hi {
            return Err(E_STALE);
        }
        if matches!(request.op, CREATE | MKDIR) {
            let policy = self.grant.creation.ok_or(E_AUTH)?;
            let name_len =
                usize::from(u16::from_le_bytes(request.payload[..2].try_into().unwrap()));
            let offset = 2 + name_len;
            let rights =
                u32::from_le_bytes(request.payload[offset..offset + 4].try_into().unwrap());
            policy.initial_acl(request.op, rights).map_err(errno)?;
        }
        let slot = if request.op == UNLINK {
            None
        } else {
            next_cap(self.epoch).map_err(errno)?;
            Some(
                self.namespace
                    .children
                    .iter()
                    .position(Option::is_none)
                    .ok_or(E_BUSY)?,
            )
        };
        if self.issue.is_some() || self.query.is_some() || self.acknowledging.is_some() {
            return Err(EAGAIN);
        }
        let mut current = Resolution {
            cap,
            bytes: [0; NAMESPACE_BYTES],
            len: frame.len(),
        };
        current.bytes[..frame.len()].copy_from_slice(frame);
        let target = if let Some(pending) = self.namespace.resolving {
            if pending != current {
                return Err(E_CONFLICT);
            }
            let result = durable::receive().ok_or(EAGAIN)?;
            self.namespace.resolving = None;
            let ResultBody::ResolvedNamespace(target) = result.map_err(|error| {
                if error == SecurityError::Busy {
                    E_BUSY
                } else {
                    errno(error)
                }
            })?
            else {
                return Err(E_CONFLICT);
            };
            if target.parent().object() != parent
                || target.required_rights() != u64::from(required)
                || !target.matches_request(cap, frame)
            {
                return Err(E_CONFLICT);
            }
            target
        } else {
            durable::send(durable::Command::ResolveNamespace(NamespaceResolve {
                caller: self.receipt_caller(),
                live_view_epoch: live_epoch(),
                parent,
                cap,
                frame: current.bytes,
                len: current.len,
            }))
            .map_err(errno)?;
            self.namespace.resolving = Some(current);
            return Err(EAGAIN);
        };
        if target.removed().is_some_and(|object| {
            self.namespace.owns_live_handle(object)
                || !self
                    .execution
                    .mutation_allowed(object.inode, object.generation)
        }) || target.removed_directory_nonempty()
        {
            return Err(E_BUSY);
        }
        if durable_job && !writes_open() {
            return Err(EAGAIN);
        }
        let context = self
            .issuer
            .issue(self.grant.principal.id, self.owner.id)
            .map_err(errno)?;
        let dispatch = self.dispatch_hi.checked_add(1).ok_or(E_STALE)?;
        let mut work = [0; WORK_HEADER + NAMESPACE_BYTES - REQUEST_HEADER];
        work[..REQUEST_HEADER].copy_from_slice(&frame[..REQUEST_HEADER]);
        work[24..32].copy_from_slice(&context.auth_context_id.to_le_bytes());
        work[44..48].copy_from_slice(&(request.payload.len() as u32).to_le_bytes());
        write_work_target(&mut work, target.target(), self.owner.generation);
        let end = WORK_HEADER + request.payload.len();
        work[WORK_HEADER..end].copy_from_slice(request.payload);
        self.queue
            .as_mut()
            .ok_or(E_STALE)?
            .send(stack.actor, self.epoch, dispatch, &work[..end])
            .map_err(|error| error as i64)?;
        self.dispatch_hi = dispatch;
        if !durable_job {
            self.volatile_hi = request.request_id;
        }
        let mut retained = [0; INPUT_BYTES];
        retained[..frame.len()].copy_from_slice(frame);
        let mut response = [0; REPLY_BYTES];
        response[..REPLY_HEADER].copy_from_slice(&reply_header(
            request.request_id,
            self.owner.generation,
            0,
        ));
        self.job = Some(Job {
            context,
            frame: retained,
            frame_len: frame.len(),
            operation: request.op,
            cap,
            namespace: Some(NamespaceJob {
                target,
                slot,
                committed: None,
            }),
            client_copied: false,
            frozen: [0; 32],
            request_id: request.request_id,
            dispatch,
            response,
            response_len: REPLY_HEADER,
            delivered: false,
            admission: None,
            durable_evidence: None,
            durable_error: None,
            receipt: None,
            fsynced: None,
            terminal_evidence: None,
        });
        CUSTODY[0].fetch_add(1, Ordering::Release);
        Err(EAGAIN)
    }

    pub(super) fn close_namespace(
        &mut self,
        stack: StoppedStack,
        output: u64,
        cap: u64,
        id: u64,
    ) -> Result<(), i64> {
        if let Some((old_id, old_cap, generation)) = self.namespace.closed
            && id == old_id
        {
            if cap != old_cap {
                return Err(E_CONFLICT);
            }
            let mut reply = reply_header(id, self.owner.generation, 0);
            reply[72..80].copy_from_slice(&generation.to_le_bytes());
            return stack.copy_out(output, &reply);
        }
        let at = self
            .namespace
            .children
            .iter()
            .position(|slot| slot.is_some_and(|handle| handle.cap == cap))
            .ok_or(E_AUTH)?;
        let object = self.namespace.children[at].ok_or(E_CONFLICT)?.object;
        if !self
            .execution
            .mutation_allowed(object.inode, object.generation)
        {
            return Err(E_BUSY);
        }
        if id <= self.volatile_hi {
            return Err(E_STALE);
        }
        if self.job.is_some()
            || self
                .namespace
                .children
                .iter()
                .flatten()
                .any(|handle| handle.parent == cap)
            || self.view.cap == cap && self.view.dirty()
        {
            return Err(E_BUSY);
        }
        let generation = self.namespace.children[at]
            .ok_or(E_CONFLICT)?
            .object
            .generation;
        let mut reply = reply_header(id, self.owner.generation, 0);
        reply[72..80].copy_from_slice(&generation.to_le_bytes());
        stack.copy_out(output, &reply)?;
        if self.view.cap == cap {
            self.view.cap = 0;
            self.view.cache = [CachedPage::EMPTY; CACHE_PAGES];
        }
        self.namespace.children[at] = None;
        self.namespace.closed = Some((id, cap, generation));
        self.volatile_hi = id;
        Ok(())
    }
}
