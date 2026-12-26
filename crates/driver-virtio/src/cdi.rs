//! Kernel-local CDI v1 for an exclusive, single-request block service.
//! Keys live only in the current boot. The caller holds the session and passes
//! its existing staging grant; request fields never establish new authority.
pub use crate::reset::BlockResetBackend;
use crate::{
    Error, Platform, Transport,
    block::{BatchedBlock, Operation, SECTOR_BYTES},
    queue::{BatchMemory, QueueBinding, Token},
};
use cyxia_contracts::{Generation, RedemptionId, TaskId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockRequestKeyV1 {
    binding: QueueBinding,
    holder: TaskId,
    holder_generation: Generation,
    grant: RedemptionId,
    sequence: u64,
}

impl BlockRequestKeyV1 {
    /// The service rechecks its currently held staging grant before publication.
    pub fn grant(self) -> RedemptionId {
        self.grant
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestStatus {
    Prepared,
    Pending,
    Completed(Operation),
    Rejected(Error),
    Unknown(Error),
}

/// Only a checked completion can be read back as a receipt. The submit ID
/// includes the original queue, slot and slot generation. Report payload
/// bytes only, excluding the device status byte. This is not a wire format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockReceiptV1 {
    pub key: BlockRequestKeyV1,
    pub submit_id: Token,
    pub operation: Operation,
    pub deadline_ns: u64,
    pub transferred_bytes: usize,
    /// Local observations preserved across delivery retries for this key.
    pub timing: crate::queue::CompletionTiming,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockShutdownV1(QueueBinding);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockShutdownStatus {
    Draining,
    Unknown(BlockRequestKeyV1),
    Stopped {
        backend: BlockResetBackend,
        observed_ns: u64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockRecoveryV1 {
    pub key: BlockRequestKeyV1,
    pub operation: Operation,
    pub original_token: Token,
    pub backend: BlockResetBackend,
    /// Only hardware cessation is observed. The original operation stays unknown.
    pub reset: Result<u64, Error>,
}

struct Request {
    operation: Operation,
    deadline_ns: u64,
    // Fixed-size canonical input. Compare the actual bytes on replay, without
    // accepting a caller-supplied digest or revisiting device-owned DMA pages.
    write_data: Option<[u8; SECTOR_BYTES]>,
}

impl Request {
    fn matches(&self, operation: Operation, data: &[u8; SECTOR_BYTES], deadline_ns: u64) -> bool {
        self.operation == operation
            && self.deadline_ns == deadline_ns
            && self
                .write_data
                .as_ref()
                .is_none_or(|original| original == data)
    }
}

struct Entry {
    key: BlockRequestKeyV1,
    request: Option<Request>,
    token: Option<Token>,
    timing: Option<crate::queue::CompletionTiming>,
    status: RequestStatus,
}

struct StoppedRequest {
    entry: Entry,
    receipt: BlockRecoveryV1,
}

pub struct BlockSessionV1 {
    device: Option<BatchedBlock>,
    holder: TaskId,
    generation: Generation,
    last_issued: u64,
    closed: Option<Error>,
    closing: bool,
    entry: Option<Entry>,
    stopped: Option<StoppedRequest>,
}

impl BlockSessionV1 {
    pub fn attach(
        transport: Transport,
        memory: &'static mut BatchMemory,
        holder: TaskId,
        generation: Generation,
        p: &impl Platform,
    ) -> Result<Self, Error> {
        let device = BatchedBlock::attach(transport, memory, p)?;
        Ok(Self::from_new_device(device, holder, generation))
    }

    pub(crate) fn from_new_device(
        device: BatchedBlock,
        holder: TaskId,
        generation: Generation,
    ) -> Self {
        Self {
            device: Some(device),
            holder,
            generation,
            last_issued: 0,
            closed: None,
            closing: false,
            entry: None,
            stopped: None,
        }
    }

    pub fn sectors(&self) -> u64 {
        self.device.as_ref().map_or(0, BatchedBlock::sectors)
    }

    pub fn read_only(&self) -> bool {
        self.stopped.is_some() || self.device.as_ref().is_none_or(BatchedBlock::read_only)
    }

    /// Reserve one local request for the caller's current grant. A sequence
    /// cannot repeat, even after rejection or pre-submission cancellation.
    pub fn next_key(&mut self, grant: RedemptionId) -> Result<BlockRequestKeyV1, Error> {
        if self.closing {
            return Err(Error::Device);
        }
        if let Some(error) = self.closed {
            return Err(error);
        }
        if self.entry.is_some() {
            return Err(Error::Busy);
        }
        let sequence = self.last_issued.checked_add(1).ok_or(Error::Exhausted)?;
        let key = BlockRequestKeyV1 {
            binding: self.device.as_ref().ok_or(Error::Device)?.binding(),
            holder: self.holder,
            holder_generation: self.generation,
            grant,
            sequence,
        };
        self.entry = Some(Entry {
            key,
            request: None,
            token: None,
            timing: None,
            status: RequestStatus::Prepared,
        });
        self.last_issued = sequence;
        Ok(key)
    }

    pub fn query(&self, key: BlockRequestKeyV1) -> Result<RequestStatus, Error> {
        self.entry
            .as_ref()
            .filter(|entry| entry.key == key)
            .or_else(|| self.stopped_request(key).map(|stopped| &stopped.entry))
            .map(|entry| entry.status)
            .ok_or(Error::Response)
    }

    fn stopped_request(&self, key: BlockRequestKeyV1) -> Option<&StoppedRequest> {
        self.stopped
            .as_ref()
            .filter(|stopped| stopped.entry.key == key)
    }

    /// Bind the operation, stable input and original absolute deadline before
    /// attempting admission. A pre-admission Busy can retry this same record.
    pub fn prepare(
        &mut self,
        key: BlockRequestKeyV1,
        operation: Operation,
        data: &[u8; SECTOR_BYTES],
        deadline_ns: u64,
    ) -> Result<RequestStatus, Error> {
        if let Some(stopped) = self.stopped_request(key) {
            let original = stopped.entry.request.as_ref().ok_or(Error::Response)?;
            return original
                .matches(operation, data, deadline_ns)
                .then_some(stopped.entry.status)
                .ok_or(Error::Response);
        }
        let entry = self
            .entry
            .as_mut()
            .filter(|entry| entry.key == key)
            .ok_or(Error::Response)?;
        if let Some(request) = &entry.request {
            if !request.matches(operation, data, deadline_ns) {
                return Err(Error::Response);
            }
        } else {
            entry.request = Some(Request {
                operation,
                deadline_ns,
                write_data: matches!(operation, Operation::Write(_)).then(|| *data),
            });
            if self.stopped.is_some()
                && !matches!(operation, Operation::Read(_))
                && entry.status == RequestStatus::Prepared
            {
                entry.status = RequestStatus::Rejected(Error::Unsupported);
            }
        }
        Ok(entry.status)
    }

    pub fn submit(
        &mut self,
        key: BlockRequestKeyV1,
        operation: Operation,
        data: &[u8; SECTOR_BYTES],
        deadline_ns: u64,
        p: &impl Platform,
    ) -> Result<RequestStatus, Error> {
        self.prepare(key, operation, data, deadline_ns)?;
        self.publish(key, p)
    }

    pub fn publish(
        &mut self,
        key: BlockRequestKeyV1,
        p: &impl Platform,
    ) -> Result<RequestStatus, Error> {
        if let Some(stopped) = self.stopped_request(key) {
            return Ok(stopped.entry.status);
        }
        let entry = self
            .entry
            .as_mut()
            .filter(|entry| entry.key == key)
            .ok_or(Error::Response)?;
        if entry.status != RequestStatus::Prepared {
            return Ok(entry.status);
        }
        let request = entry.request.as_ref().ok_or(Error::Response)?;
        if p.now_ns() >= request.deadline_ns {
            entry.status = RequestStatus::Rejected(Error::Timeout);
            return Ok(entry.status);
        }
        let input = request.write_data.as_ref().unwrap_or(&[0; SECTOR_BYTES]);
        let device = self.device.as_mut().ok_or(Error::Device)?;
        if key.binding != device.binding() {
            return Err(Error::Response);
        }
        let result = device.begin_recorded(request.operation, input, true, p, |token| {
            entry.token = Some(token);
        });
        entry.status = match result {
            Ok(_) => RequestStatus::Pending,
            Err(error) if entry.token.is_some() => {
                self.closed = Some(error);
                device.fence_for_recovery();
                RequestStatus::Unknown(error)
            }
            Err(Error::Busy) => return Err(Error::Busy),
            Err(error) => RequestStatus::Rejected(error),
        };
        Ok(entry.status)
    }

    /// Deliver a verified read again until ACK. Expiry ends this wait. A later
    /// poll can still establish a completion until the backend fences the queue.
    pub fn poll(
        &mut self,
        key: BlockRequestKeyV1,
        output: &mut [u8; SECTOR_BYTES],
        p: &impl Platform,
    ) -> Result<Option<Operation>, Error> {
        if let Some(stopped) = self.stopped_request(key) {
            return match stopped.entry.status {
                RequestStatus::Unknown(error) => Err(error),
                _ => Err(Error::Response),
            };
        }
        let device = self.device.as_mut().ok_or(Error::Device)?;
        let entry = self
            .entry
            .as_mut()
            .filter(|entry| entry.key == key)
            .ok_or(Error::Response)?;
        match entry.status {
            RequestStatus::Prepared => return Err(Error::Busy),
            RequestStatus::Rejected(error) | RequestStatus::Unknown(error) => return Err(error),
            RequestStatus::Completed(operation) => {
                if matches!(operation, Operation::Read(_)) {
                    device.copy_retained_read(
                        entry.token.ok_or(Error::Response)?,
                        operation,
                        output,
                    )?;
                }
                return Ok(Some(operation));
            }
            RequestStatus::Pending => {}
        }
        let request = entry.request.as_ref().ok_or(Error::Response)?;
        let error = match device.poll_retained(p) {
            Ok(Some(done))
                if done.binding == key.binding
                    && Some(done.token) == entry.token
                    && done.operation == request.operation =>
            {
                if matches!(done.operation, Operation::Read(_)) {
                    device.copy_retained_read(done.token, done.operation, output)?;
                }
                entry.timing = Some(done.timing);
                entry.status = RequestStatus::Completed(done.operation);
                return Ok(Some(done.operation));
            }
            Ok(Some(_)) => Error::Response,
            Ok(None) if p.now_ns() >= request.deadline_ns => return Err(Error::Timeout),
            Ok(None) => return Ok(None),
            Err(error) => error,
        };
        entry.status = RequestStatus::Unknown(error);
        self.closed = Some(error);
        device.fence_for_recovery();
        Err(error)
    }

    pub fn receipt(&self, key: BlockRequestKeyV1) -> Result<BlockReceiptV1, Error> {
        let RequestStatus::Completed(operation) = self.query(key)? else {
            return Err(Error::Busy);
        };
        let entry = self.entry.as_ref().ok_or(Error::Response)?;
        let request = entry.request.as_ref().ok_or(Error::Response)?;
        let submit_id = entry.token.ok_or(Error::Response)?;
        let device = self.device.as_ref().ok_or(Error::Device)?;
        if key.binding != device.binding()
            || request.operation != operation
            || !device.retains_completion(submit_id, operation)
        {
            return Err(Error::Response);
        }
        Ok(BlockReceiptV1 {
            key,
            submit_id,
            operation,
            deadline_ns: request.deadline_ns,
            timing: entry.timing.ok_or(Error::Response)?,
            transferred_bytes: if operation == Operation::Flush {
                0
            } else {
                SECTOR_BYTES
            },
        })
    }

    pub fn acknowledge(&mut self, key: BlockRequestKeyV1) -> Result<(), Error> {
        let receipt = self.receipt(key)?;
        self.device
            .as_mut()
            .ok_or(Error::Device)?
            .acknowledge_bound(key.binding, receipt.submit_id, receipt.operation)?;
        self.entry = None;
        Ok(())
    }

    /// Only a request that never reserved a hardware chain can be withdrawn.
    pub fn cancel(&mut self, key: BlockRequestKeyV1) -> Result<(), Error> {
        match self.query(key)? {
            RequestStatus::Prepared | RequestStatus::Rejected(_) => {
                self.entry = None;
                Ok(())
            }
            _ => Err(Error::Busy),
        }
    }

    /// Close admission before inspecting outstanding work. Prepared requests
    /// never reached the queue and can be cancelled. Already-published work
    /// keeps its original poll, delivery and recovery rights.
    pub fn begin_shutdown(&mut self) -> Result<BlockShutdownV1, Error> {
        let binding = self.device.as_ref().ok_or(Error::Device)?.binding();
        self.closing = true;
        if let Some(entry) = &mut self.entry
            && entry.status == RequestStatus::Prepared
        {
            entry.status = RequestStatus::Rejected(Error::Device);
        }
        Ok(BlockShutdownV1(binding))
    }

    /// The exclusive recovery owner performs at most one bounded transport
    /// stop. Neither reset nor a timeout can retire an unknown operation.
    pub fn poll_shutdown(
        &mut self,
        ticket: BlockShutdownV1,
        p: &impl Platform,
    ) -> Result<BlockShutdownStatus, Error> {
        let device = self.device.as_mut().ok_or(Error::Device)?;
        if !self.closing || ticket.0 != device.binding() {
            return Err(Error::Response);
        }
        if let Some(entry) = &self.entry {
            return Ok(match entry.status {
                RequestStatus::Unknown(_) => BlockShutdownStatus::Unknown(entry.key),
                _ => BlockShutdownStatus::Draining,
            });
        }
        let observed_ns = device.stop_drained(p)?;
        if let Some(previous) = &self.stopped {
            return Ok(BlockShutdownStatus::Unknown(previous.entry.key));
        }
        Ok(BlockShutdownStatus::Stopped {
            backend: device.reset_backend(),
            observed_ns,
        })
    }

    /// Stop new submissions after the owning service has failed. Retain the
    /// original key and chain when DMA or its outcome is still outstanding.
    pub fn abandon(&mut self, error: Error) {
        let reason = *self.closed.get_or_insert(error);
        if let Some(entry) = &mut self.entry {
            match entry.status {
                RequestStatus::Prepared => entry.status = RequestStatus::Rejected(reason),
                RequestStatus::Pending => {
                    entry.status = RequestStatus::Unknown(reason);
                    if let Some(device) = self.device.as_mut() {
                        device.fence_for_recovery();
                    }
                }
                _ => {}
            }
        }
    }

    /// A single attempt scoped to the original MMIO protocol.
    pub fn recover_mmio(
        &mut self,
        key: BlockRequestKeyV1,
        p: &impl Platform,
    ) -> Result<BlockRecoveryV1, Error> {
        self.recover_on(key, p, true)
    }

    /// Fence and observe a stop on the owning transport. Querying the same
    /// recovery again returns its recorded outcome without issuing another reset.
    pub fn recover(
        &mut self,
        key: BlockRequestKeyV1,
        p: &impl Platform,
    ) -> Result<BlockRecoveryV1, Error> {
        self.recover_on(key, p, false)
    }

    fn recover_on(
        &mut self,
        key: BlockRequestKeyV1,
        p: &impl Platform,
        mmio_only: bool,
    ) -> Result<BlockRecoveryV1, Error> {
        if let Some(stopped) = self.stopped_request(key) {
            let mut receipt = stopped.receipt;
            if mmio_only && receipt.backend != BlockResetBackend::ModernMmio {
                receipt.reset = Err(Error::Unsupported);
            }
            return Ok(receipt);
        }
        if !matches!(self.query(key)?, RequestStatus::Unknown(_)) {
            return Err(Error::Busy);
        }
        let entry = self.entry.as_ref().ok_or(Error::Response)?;
        let original_token = entry.token.ok_or(Error::Response)?;
        let operation = entry.request.as_ref().ok_or(Error::Response)?.operation;
        let device = self.device.as_mut().ok_or(Error::Device)?;
        if key.binding != device.binding() {
            return Err(Error::Response);
        }
        let backend = device.reset_backend();
        let supported = !mmio_only || backend == BlockResetBackend::ModernMmio;
        if supported {
            device.stop_failed_block(p);
        }
        let custody = device.terminal_custody().ok_or(Error::Device)?;
        let retained =
            custody.requests[usize::from(original_token.slot())].ok_or(Error::Response)?;
        if retained.token != original_token || retained.operation != operation {
            return Err(Error::Response);
        }
        Ok(BlockRecoveryV1 {
            key,
            operation,
            original_token,
            backend,
            reset: if supported {
                custody.reset.ok_or(Error::Device)?
            } else {
                Err(Error::Unsupported)
            },
        })
    }

    /// Establish a new queue generation for independent inspection of the media.
    /// The original key keeps its bytes, deadline and UNKNOWN outcome; the
    /// recovery session cannot publish a write or FLUSH under any key.
    pub fn rebind_for_reads(
        &mut self,
        key: BlockRequestKeyV1,
        p: &impl Platform,
    ) -> Result<(), Error> {
        if self.closing {
            return Err(Error::Device);
        }
        if self.stopped_request(key).is_some() {
            return self.closed.map_or(Ok(()), Err);
        }
        if self.stopped.is_some() {
            return Err(Error::Busy);
        }
        let receipt = self.recover(key, p)?;
        receipt.reset?;
        let device = self.device.take().ok_or(Error::Device)?;
        self.stopped = Some(StoppedRequest {
            entry: self.entry.take().ok_or(Error::Response)?,
            receipt,
        });
        match device.rebind_stopped(p) {
            Ok(rebound) => {
                self.device = Some(rebound);
                self.closed = None;
                Ok(())
            }
            Err(error) => {
                self.closed = Some(error);
                Err(error)
            }
        }
    }
}
