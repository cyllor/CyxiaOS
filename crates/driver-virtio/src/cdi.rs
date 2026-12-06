//! Kernel-local CDI v1 for an exclusive, single-request block service.
//! Keys live only in the current boot. The caller holds the session and passes
//! its existing staging grant; request fields never establish new authority.
use crate::{
    Error, Platform, Transport,
    block::{BatchedBlock, Operation, SECTOR_BYTES},
    queue::{BatchMemory, Token},
    transport::InstanceId,
};
use cyxia_contracts::{Generation, RedemptionId, TaskId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockRequestKeyV1 {
    queue_instance: InstanceId,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockRecoveryV1 {
    pub key: BlockRequestKeyV1,
    pub operation: Operation,
    pub original_token: Token,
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
    status: RequestStatus,
}

pub struct BlockSessionV1 {
    device: BatchedBlock,
    holder: TaskId,
    generation: Generation,
    last_issued: u64,
    closed: Option<Error>,
    entry: Option<Entry>,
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
            device,
            holder,
            generation,
            last_issued: 0,
            closed: None,
            entry: None,
        }
    }

    pub fn sectors(&self) -> u64 {
        self.device.sectors()
    }

    pub fn read_only(&self) -> bool {
        self.device.read_only()
    }

    /// Reserve one local request for the caller's current grant. A sequence
    /// cannot repeat, even after rejection or pre-submission cancellation.
    pub fn next_key(&mut self, grant: RedemptionId) -> Result<BlockRequestKeyV1, Error> {
        if let Some(error) = self.closed {
            return Err(error);
        }
        if self.entry.is_some() {
            return Err(Error::Busy);
        }
        let sequence = self.last_issued.checked_add(1).ok_or(Error::Exhausted)?;
        let key = BlockRequestKeyV1 {
            queue_instance: self.device.queue_instance(),
            holder: self.holder,
            holder_generation: self.generation,
            grant,
            sequence,
        };
        self.entry = Some(Entry {
            key,
            request: None,
            token: None,
            status: RequestStatus::Prepared,
        });
        self.last_issued = sequence;
        Ok(key)
    }

    pub fn query(&self, key: BlockRequestKeyV1) -> Result<RequestStatus, Error> {
        self.entry
            .as_ref()
            .filter(|entry| entry.key == key)
            .map(|entry| entry.status)
            .ok_or(Error::Response)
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
        let result = self
            .device
            .begin_recorded(request.operation, input, true, p, |token| {
                entry.token = Some(token);
            });
        entry.status = match result {
            Ok(_) => RequestStatus::Pending,
            Err(error) if entry.token.is_some() => {
                self.closed = Some(error);
                self.device.fence_for_recovery();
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
                    self.device.copy_retained_read(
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
        let error = match self.device.poll_retained(p) {
            Ok(Some(done))
                if Some(done.token) == entry.token && done.operation == request.operation =>
            {
                if matches!(done.operation, Operation::Read(_)) {
                    self.device
                        .copy_retained_read(done.token, done.operation, output)?;
                }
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
        self.device.fence_for_recovery();
        Err(error)
    }

    pub fn acknowledge(&mut self, key: BlockRequestKeyV1) -> Result<(), Error> {
        let entry = self
            .entry
            .as_ref()
            .filter(|entry| entry.key == key)
            .ok_or(Error::Response)?;
        if !matches!(entry.status, RequestStatus::Completed(_)) {
            return Err(Error::Busy);
        }
        self.device
            .acknowledge(entry.token.ok_or(Error::Response)?)?;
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

    /// Stop new submissions after the owning service has failed. Retain the
    /// original key and chain when DMA or its outcome is still outstanding.
    pub fn abandon(&mut self, error: Error) {
        let reason = *self.closed.get_or_insert(error);
        if let Some(entry) = &mut self.entry {
            match entry.status {
                RequestStatus::Prepared => entry.status = RequestStatus::Rejected(reason),
                RequestStatus::Pending => {
                    entry.status = RequestStatus::Unknown(reason);
                    self.device.fence_for_recovery();
                }
                _ => {}
            }
        }
    }

    /// A single attempt, using the backend's actual MMIO stop procedure.
    pub fn recover_mmio(
        &mut self,
        key: BlockRequestKeyV1,
        p: &impl Platform,
    ) -> Result<BlockRecoveryV1, Error> {
        if !matches!(self.query(key)?, RequestStatus::Unknown(_)) {
            return Err(Error::Busy);
        }
        let entry = self.entry.as_ref().ok_or(Error::Response)?;
        let original_token = entry.token.ok_or(Error::Response)?;
        let operation = entry.request.as_ref().ok_or(Error::Response)?.operation;
        self.device.stop_failed_mmio(p);
        let custody = self.device.terminal_custody().ok_or(Error::Device)?;
        let retained =
            custody.requests[usize::from(original_token.slot())].ok_or(Error::Response)?;
        if retained.token != original_token || retained.operation != operation {
            return Err(Error::Response);
        }
        Ok(BlockRecoveryV1 {
            key,
            operation,
            original_token,
            reset: custody.reset.ok_or(Error::Device)?,
        })
    }
}
