// Host-only PCI fixture using the same register model as driver-virtio.
// Register readback here supplies no physical DMA stop evidence.
include!("../../crates/driver-virtio/tests/pci_transport.rs");
use cyxia_driver_virtio::{
    block::{BatchedBlock, BlockCompletion},
    queue::Token,
};
use std::io::BufRead;

fn queue() -> (BatchedBlock, BlockBoard, usize) {
    let (common, notify, isr, config) = registers();
    let common = Box::leak(common);
    common.0[4..8].copy_from_slice(&(1u32 | (1 << 9)).to_le_bytes());
    common.0[18..20].copy_from_slice(&1u16.to_le_bytes());
    common.0[24..26].copy_from_slice(&16u16.to_le_bytes());
    let config = Box::leak(config);
    config.0[..8].copy_from_slice(&4096u64.to_le_bytes());
    let resources = PciRegions {
        device_id: 2,
        common: region(common, 56),
        notify: region(Box::leak(notify), 64),
        isr: region(Box::leak(isr), 1),
        device: Some(region(config, 8)),
        notify_multiplier: 4,
    };
    let board = BlockBoard {
        common: resources.common.base,
        clock: Cell::new(0),
        allow_reset: Cell::new(true),
        current_binding: Cell::new(true),
        wrong_selector: Cell::new(false),
    };
    // SAFETY: independent, permanently allocated register and ring pages.
    let transport = unsafe { Transport::attach_pci(resources) }.unwrap();
    let memory = Box::leak(Box::new(BatchMemory::zeroed()));
    let base = memory as *mut BatchMemory as usize;
    let device = BatchedBlock::attach_writable_exact(transport, memory, 4096, &board).unwrap();
    (device, board, base)
}

fn latest_head(base: usize) -> u16 {
    let avail = base + 4096;
    // SAFETY: the synchronous begin has published one descriptor chain.
    unsafe {
        let n = u16::from_le(read_volatile((avail + 2) as *const u16));
        assert!(n > 0);
        let at = avail + 4 + 2 * usize::from((n - 1) % 16);
        u16::from_le(read_volatile(at as *const u16))
    }
}

// Replay the actual published head. Only reads return data before status.
fn used(base: usize, head: u16, read: bool) {
    assert!(head < 16 && head % 2 == 0);
    let slot = usize::from(head / 2);
    let used = base + 8192;
    // SAFETY: only this host thread advances these fixed-size split rings.
    // Check the driver-supplied descriptor before writing to its backing.
    unsafe {
        let response = u64::from_le(read_volatile((base + slot * 32 + 16) as *const u64)) as usize;
        assert_eq!(response, base + (11 + slot) * 4096);
        let bytes = if read { 512 } else { 0 };
        if read {
            std::ptr::write_bytes(response as *mut u8, 0x5c, bytes);
        }
        write_volatile((response + bytes) as *mut u8, 0);
        let n = u16::from_le(read_volatile((used + 2) as *const u16));
        let at = used + 4 + usize::from(n % 16) * 8;
        write_volatile(at as *mut u32, u32::from(head).to_le());
        write_volatile((at + 4) as *mut u32, (bytes as u32 + 1).to_le());
        write_volatile((used + 2) as *mut u16, (n + 1).to_le());
    }
}

fn rebind() {
    let (mut session, old, board, base) = pci_pending_flush();
    let prior = session.recover(old, &board).unwrap();
    session.rebind_for_reads(old, &board).unwrap();
    assert_eq!(board.read16(28), 1);
    let key = session.next_key(RedemptionId::new(8).unwrap()).unwrap();
    session
        .submit(key, Operation::Read(3), &[0; 512], u64::MAX, &board)
        .unwrap();
    used(base, latest_head(base), true);
    let mut data = [0; 512];
    session.poll(key, &mut data, &board).unwrap().unwrap();
    let receipt = session.receipt(key).unwrap();
    session.acknowledge(key).unwrap();
    println!(
        "{:?} {} {} {} {} {:?} {:?} {:?}",
        receipt.operation,
        receipt.transferred_bytes,
        receipt.key == key,
        prior.original_token != receipt.submit_id,
        data == [0x5c; 512],
        session.receipt(key).unwrap_err(),
        session.query(old).unwrap(),
        session.acknowledge(old).unwrap_err()
    );
}

fn reset(allow: bool) {
    let (mut session, key, board, _) = pci_pending_flush();
    board.allow_reset.set(allow);
    let close = session.begin_shutdown().unwrap();
    let record = session.recover(key, &board).unwrap();
    assert_eq!(record.backend, BlockResetBackend::ModernPci);
    assert_eq!(record.operation, Operation::Flush);
    board.allow_reset.set(!allow);
    let reset = match record.reset {
        Ok(_) => "Observed".to_string(),
        Err(e) => format!("{e:?}"),
    };
    println!(
        "{reset} {:?} {:?} {:?} {} {}",
        session.query(key).unwrap(),
        session.acknowledge(key).unwrap_err(),
        session.receipt(key).unwrap_err(),
        session.recover(key, &board) == Ok(record),
        session.poll_shutdown(close, &board) == Ok(BlockShutdownStatus::Unknown(key))
    );
}

fn main() {
    let mut queues = [queue(), queue()];
    let mut submitted = Vec::<(Token, Operation)>::new();
    let mut receipts = Vec::<Option<BlockCompletion>>::new();
    let mut heads = Vec::new();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let op = fields.next().unwrap();
        let q: usize = fields.next().unwrap().parse().unwrap();
        let index: usize = fields.next().unwrap().parse().unwrap();
        if op == "rebind" {
            rebind();
            continue;
        }
        if op == "reset" {
            reset(q == 1);
            continue;
        }
        let (device, board, base) = &mut queues[q];
        let result = match op {
            "submit" => {
                assert_eq!(submitted.len(), index);
                let operation = if index % 3 == 2 {
                    Operation::Flush
                } else {
                    Operation::Write(7)
                };
                let t = device
                    .begin(operation, &[index as u8; 512], true, true, board)
                    .unwrap();
                submitted.push((t, operation));
                heads.push(latest_head(*base));
                receipts.push(None);
                format!("slot={}/{}", t.slot(), t.generation())
            }
            "complete" => {
                used(*base, heads[index], false);
                let c = device.poll(&mut [0; 512], board).unwrap().unwrap();
                let id = submitted
                    .iter()
                    .position(|r| *r == (c.token, c.operation))
                    .unwrap();
                receipts[id] = Some(c);
                format!("receipt={id}")
            }
            "ack" => {
                let status = if let Some(c) = receipts[index] {
                    device.acknowledge_completion(c)
                } else {
                    device.acknowledge(submitted[index].0)
                };
                status.map_or_else(|e| format!("{e:?}"), |_| "Ok".to_string())
            }
            "fence" => {
                device.fence_for_recovery();
                "Fenced".to_string()
            }
            "probe" => format!(
                "{:?}",
                device
                    .begin(Operation::Flush, &[0; 512], true, true, board)
                    .unwrap_err()
            ),
            _ => panic!("unexpected action"),
        };
        let (pending, completed) = device.retained_requests();
        let mut verified = 0u64;
        for (id, &(token, operation)) in submitted.iter().enumerate() {
            if device.retains_completion(token, operation) {
                verified |= 1 << id;
            }
        }
        let terminal = match device.terminal_custody() {
            None => "-".to_string(),
            Some(table) => {
                let mut mask = 0u64;
                for r in table.requests.into_iter().flatten() {
                    let id = submitted
                        .iter()
                        .position(|s| *s == (r.token, r.operation))
                        .unwrap();
                    assert_eq!(r.completed, verified & (1 << id) != 0);
                    mask |= 1 << id;
                }
                mask.to_string()
            }
        };
        println!(
            "{result} {} {pending} {completed} {verified} {terminal} {}",
            device.free(),
            device.notify_stats().descriptors
        );
    }
}
