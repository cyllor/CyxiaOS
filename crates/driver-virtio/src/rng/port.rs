// SPDX-License-Identifier: GPL-2.0-or-later
//! Fixed Linux v6.6 virtio-rng request/read/remove semantics on a native queue.
//! One device-writable buffer stays posted, or retained until its last byte is
//! consumed. The foreground caller supplies an absolute wait deadline.
use crate::{
    Error, Platform, Transport,
    queue::{BatchBacking, BatchMemory, BatchQueue, NotifyStats, Token},
};

pub struct PortRng {
    transport: Transport,
    queue: BatchQueue,
    token: Option<Token>,
    bytes: [u8; 64],
    cursor: usize,
    end: usize,
    payload_copy_bytes: u64,
    closed: bool,
    stopped: Option<Result<u64, Error>>,
}

impl PortRng {
    pub fn probe(
        transport: Transport,
        memory: &'static mut BatchMemory,
        platform: &impl Platform,
    ) -> Result<Self, Error> {
        Self::probe_backing(transport, BatchBacking::fresh(memory), platform)
    }
    fn probe_backing(
        mut transport: Transport,
        memory: BatchBacking,
        platform: &impl Platform,
    ) -> Result<Self, Error> {
        transport.negotiate_port_rng(platform)?;
        let mut queue = BatchQueue::configure_backing(&mut transport, memory, 0, platform)?;
        transport.start(platform)?;
        queue.set_completion_interrupts(false, platform);
        let mut driver = Self {
            transport,
            queue,
            token: None,
            bytes: [0; 64],
            cursor: 0,
            end: 0,
            payload_copy_bytes: 0,
            closed: false,
            stopped: None,
        };
        driver.post(platform)?;
        Ok(driver)
    }

    fn post(&mut self, platform: &impl Platform) -> Result<(), Error> {
        let token = self.queue.enqueue(
            &mut self.transport,
            &[],
            self.bytes.len(),
            true,
            true,
            platform,
        )?;
        self.token = Some(token);
        self.cursor = 0;
        self.end = 0;
        Ok(())
    }

    fn read_once(&mut self, out: &mut [u8], platform: &impl Platform) -> Result<usize, Error> {
        let token = self.token.ok_or(Error::Response)?;
        if self.end == 0 {
            let Some(done) = self
                .queue
                .poll(&mut self.transport, &mut self.bytes, platform)?
            else {
                return Ok(0);
            };
            self.payload_copy_bytes = self.payload_copy_bytes.saturating_add(done.len as u64);
            if done.token != token || done.len == 0 || done.len > self.bytes.len() {
                return Err(Error::Response);
            }
            self.end = done.len;
        }
        let n = out.len().min(self.end - self.cursor);
        let range = self.cursor..self.cursor + n;
        out[..n].copy_from_slice(&self.bytes[range.clone()]);
        self.payload_copy_bytes = self.payload_copy_bytes.saturating_add(n as u64);
        self.bytes[range].fill(0);
        self.cursor += n;
        if self.cursor == self.end {
            self.queue.release(token)?;
            self.token = None;
            // A later refill error cannot invalidate bytes already completed
            // and copied. Return the valid prefix and fence all future reads.
            if self.post(platform).is_err() {
                self.closed = true;
                self.queue.poison(&mut self.transport, platform);
            }
        }
        Ok(n)
    }

    /// A nonblocking call collects at most one completion. With a deadline,
    /// return the available prefix on expiry, or Timeout if nothing arrived.
    pub fn read(
        &mut self,
        out: &mut [u8],
        deadline_ns: Option<u64>,
        platform: &impl Platform,
    ) -> Result<usize, Error> {
        if self.closed {
            return Err(Error::Device);
        }
        if out.is_empty() {
            return Ok(0);
        }
        let mut copied = 0;
        loop {
            match self.read_once(&mut out[copied..], platform) {
                Ok(n) => copied += n,
                Err(e) => {
                    self.closed = true;
                    self.bytes.fill(0);
                    self.queue.poison(&mut self.transport, platform);
                    return Err(e);
                }
            }
            if self.closed || copied == out.len() || deadline_ns.is_none() {
                return Ok(copied);
            }
            if deadline_ns.is_some_and(|deadline| platform.now_ns() >= deadline) {
                return if copied == 0 {
                    Err(Error::Timeout)
                } else {
                    Ok(copied)
                };
            }
            core::hint::spin_loop();
        }
    }

    pub fn stats(&self) -> NotifyStats {
        self.queue.stats()
    }
    /// CPU copies of valid entropy payload, excluding DMA and buffer clearing.
    pub fn payload_copy_bytes(&self) -> u64 {
        self.payload_copy_bytes
    }

    /// Fence submissions before observing reset. The descriptor's backing is
    /// permanently pinned, including when the hardware cannot confirm stop.
    pub fn remove(&mut self, platform: &impl Platform) -> Result<u64, Error> {
        if let Some(result) = self.stopped {
            return result;
        }
        self.closed = true;
        self.bytes.fill(0);
        self.queue.fence();
        let result = self
            .transport
            .check_registered_rng(cyxia_contracts::virtio::Deployment::PORT_RUST_RNG)
            .and_then(|_| {
                self.transport
                    .observe_mmio_reset(4, &[0], platform, || Ok(()))
            });
        self.stopped = Some(result);
        result
    }

    /// Keep the physical claim. Only a stopped instance may transfer its pinned
    /// queue to a fresh generation; probe rechecks registration and live identity.
    pub fn reprobe(mut self, platform: &impl Platform) -> Result<Self, Error> {
        self.remove(platform)?;
        let memory = self.queue.into_stopped_backing(&self.transport);
        Self::probe_backing(self.transport, memory, platform)
    }
}
