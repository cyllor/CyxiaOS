//! Replace only the sector device and clock. The service, grant ledger, RAMFS,
//! CRC, commit protocol, recovery, and public checkpoint calls are production.
#![allow(dead_code)]
extern crate self as cyxia_driver_virtio;
pub use driver::{Error, Platform, Transport, block, cdi, queue, snapshot};
use std::{
    cell::{RefCell, UnsafeCell},
    rc::Rc,
};

type Sector = [u8; 512];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeviceEvent {
    Read(usize),
    Write(usize),
    Flush(bool),
}
#[derive(Default)]
struct Disk {
    sectors: Vec<Sector>,
    writes: usize,
    flushes: usize,
    reads: usize,
    requests: usize,
    events: Vec<DeviceEvent>,
    fail_flush: Option<usize>,
}

// Emulate only the device side. The kernel uses the real transport, CDI
// request owner, VirtIO split ring, readback, credit and FLUSH validation.
mod virtio_platform {
    use super::*;
    use std::ptr::{read_volatile, write_volatile};

    struct Bus {
        registers: Box<UnsafeCell<[u32; 128]>>,
        disk: Rc<RefCell<Disk>>,
        returned: u16,
    }

    thread_local! {
        static BUS: RefCell<Option<Bus>> = const { RefCell::new(None) };
    }

    impl Bus {
        fn register(&self, offset: usize) -> *mut u32 {
            self.registers.get().cast::<u32>().wrapping_add(offset / 4)
        }

        fn read(&self, offset: usize) -> u32 {
            unsafe { u32::from_le(read_volatile(self.register(offset))) }
        }

        fn write(&self, offset: usize, value: u32) {
            unsafe { write_volatile(self.register(offset), value.to_le()) }
        }

        fn ring(&self, offset: usize) -> usize {
            let address = u64::from(self.read(offset)) | (u64::from(self.read(offset + 4)) << 32);
            usize::try_from(address).unwrap()
        }

        fn barrier(&mut self) {
            match self.read(0x70) {
                0 => {
                    self.write(0x44, 0);
                    self.returned = 0;
                }
                3 => self.write(0x10, if self.read(0x14) == 1 { 1 } else { 1 << 9 }),
                15 if self.read(0x44) == 1 => self.complete(),
                _ => {}
            }
        }

        fn complete(&mut self) {
            let desc = self.ring(0x80);
            let avail = self.ring(0x90);
            let used = self.ring(0xa0);
            let size = u16::try_from(self.read(0x38)).unwrap();
            // The fixture maps the pinned rings into this process. Only
            // published descriptors are owned by this emulated device.
            unsafe {
                let word = |p| u16::from_le(read_volatile(p as *const u16));
                let dword = |p| u32::from_le(read_volatile(p as *const u32));
                let address =
                    |p| usize::try_from(u64::from_le(read_volatile(p as *const u64))).unwrap();
                let published = word(avail + 2);
                assert!(published.wrapping_sub(self.returned) <= size);
                while self.returned != published {
                    let i = usize::from(self.returned % size);
                    let head = word(avail + 4 + 2 * i);
                    let header = desc + usize::from(head) * 16;
                    assert_eq!(word(header + 12), 1);
                    let response = desc + usize::from(word(header + 14)) * 16;
                    assert_eq!(word(response + 12), 2);
                    let request = address(header);
                    let output = address(response);
                    let sector = address(request + 8);
                    let writable = dword(response + 8) as usize;
                    let mut disk = self.disk.borrow_mut();
                    let mut status = 0u8;
                    disk.requests += 1;
                    match dword(request) {
                        0 => {
                            assert_eq!((dword(header + 8), writable), (16, 513));
                            std::ptr::copy_nonoverlapping(
                                disk.sectors[sector].as_ptr(),
                                output as *mut u8,
                                512,
                            );
                            disk.reads += 1;
                            disk.events.push(DeviceEvent::Read(sector));
                        }
                        1 => {
                            assert_eq!((dword(header + 8), writable), (528, 1));
                            std::ptr::copy_nonoverlapping(
                                (request + 16) as *const u8,
                                disk.sectors[sector].as_mut_ptr(),
                                512,
                            );
                            disk.writes += 1;
                            disk.events.push(DeviceEvent::Write(sector));
                        }
                        4 => {
                            assert_eq!((dword(header + 8), writable), (16, 1));
                            if disk.fail_flush == Some(disk.flushes + 1) {
                                status = 1;
                                disk.events.push(DeviceEvent::Flush(false));
                            } else {
                                disk.flushes += 1;
                                disk.events.push(DeviceEvent::Flush(true));
                            }
                        }
                        other => panic!("unexpected VirtIO block request {other}"),
                    }
                    write_volatile((output + writable - 1) as *mut u8, status);
                    write_volatile((used + 4 + 8 * i) as *mut u32, u32::from(head).to_le());
                    write_volatile((used + 8 + 8 * i) as *mut u32, (writable as u32).to_le());
                    self.returned = self.returned.wrapping_add(1);
                    write_volatile((used + 2) as *mut u16, self.returned.to_le());
                }
            }
        }
    }

    pub fn device(disk: Rc<RefCell<Disk>>) -> Transport {
        let bus = Bus {
            registers: Box::new(UnsafeCell::new([0; 128])),
            returned: 0,
            disk,
        };
        bus.write(0x00, 0x7472_6976);
        bus.write(0x04, 2);
        bus.write(0x08, 2);
        bus.write(0x34, 16);
        bus.write(0x100, bus.disk.borrow().sectors.len() as u32);
        let base = bus.register(0) as usize;
        BUS.with(|cell| cell.replace(Some(bus)));
        // The boot fixture drops the prior session before replacing the bus.
        unsafe { Transport::attach(base, 0x200).unwrap() }
    }

    pub struct Board;
    unsafe impl Platform for Board {
        fn physical(&self, address: usize, _: usize) -> Result<u64, Error> {
            Ok(address as u64)
        }
        unsafe fn sync(&self, _: usize, _: usize) {}
        fn barrier(&self) {
            BUS.with(|cell| cell.borrow_mut().as_mut().unwrap().barrier());
        }
        fn now_ms(&self) -> u64 {
            static CLOCK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
            CLOCK.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
        }
    }
}
const HIGH: u64 = 0;
fn log(_: &[u8]) {}
mod storage;

use cyxia_ai_fs::{FileSystem, Path};
use cyxia_posix::Errno;
use cyxia_shell::Shell;

fn boot(disk: &Rc<RefCell<Disk>>) -> Shell {
    boot_with_audit(disk).0
}
fn boot_with_audit(disk: &Rc<RefCell<Disk>>) -> (Shell, String) {
    storage::reboot();
    storage::init_transports([virtio_platform::device(Rc::clone(disk))]);
    let mut shell = Shell::new();
    let mut audit = String::new();
    for _ in 0..100 {
        if !storage::recovering() {
            return (shell, audit);
        }
        storage::poll(&mut shell, &mut audit);
    }
    panic!("recovery did not finish");
}
fn finish(shell: &mut Shell, generation: u64) -> Result<u64, Errno> {
    for _ in 0..100 {
        match storage::checkpoint_complete(generation) {
            Err(Errno::Again) => storage::poll(shell, &mut String::new()),
            result => return result,
        }
    }
    panic!("checkpoint did not finish");
}
fn blank_disk() -> Rc<RefCell<Disk>> {
    Rc::new(RefCell::new(Disk {
        sectors: vec![[0; 512]; snapshot::REQUIRED_SECTORS as usize],
        ..Disk::default()
    }))
}
fn completed(progress: (u64, u64, u64, bool, bool, Option<usize>)) -> u64 {
    progress.0 + progress.1 + progress.2
}
fn poll_turn(shell: &mut Shell, disk: &RefCell<Disk>) -> (u64, usize) {
    let done = completed(storage::test_progress());
    let requests = disk.borrow().requests;
    storage::poll(shell, &mut String::new());
    let done = completed(storage::test_progress()) - done;
    let started = disk.borrow().requests - requests;
    assert!(done <= 1, "one step completed {done} requests");
    assert!(started <= 1, "one step initiated {started} requests");
    (done, started)
}
fn expect_reuse(shell: &mut Shell, disk: &RefCell<Disk>, expected: u64) {
    let before = (disk.borrow().writes, disk.borrow().flushes);
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(expected));
    assert_eq!(storage::checkpoint_complete(expected), Ok(expected));
    storage::poll(shell, &mut String::new());
    let mut out = String::new();
    for &byte in b"storage checkpoint\r" {
        shell.input(byte, &mut out).unwrap();
    }
    storage::poll(shell, &mut out);
    assert!(out.contains(&format!(
        "STORAGE_CHECKPOINT_UNCHANGED generation={expected} flushes="
    )));
    assert_eq!((disk.borrow().writes, disk.borrow().flushes), before);
}

#[test]
fn only_an_unchanged_durable_image_satisfies_a_caller() {
    let disk = blank_disk();
    let mut shell = boot(&disk);
    let path = Path::resolve(Path::ROOT, "/data").unwrap();
    // Even a pristine filesystem must write a first image on a blank disk.
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(1));
    assert_eq!(storage::checkpoint_complete(1), Err(Errno::Again));
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Err(Errno::Busy));
    assert_eq!(finish(&mut shell, 1), Ok(1));
    assert_eq!((disk.borrow().writes, disk.borrow().flushes), (2, 2));
    expect_reuse(&mut shell, &disk, 1);

    shell.fs_mut().write(path, b"old", false).unwrap();
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(2));
    shell.fs_mut().write(path, b"new", false).unwrap();
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Err(Errno::Busy));
    assert_eq!(finish(&mut shell, 2), Ok(2));
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(3));
    assert_eq!(finish(&mut shell, 3), Ok(3));

    let mut shell = boot(&disk);
    let mut data = [0; 3];
    assert_eq!(shell.fs_mut().read(path, &mut data), Ok(3));
    assert_eq!(data, *b"new");
    expect_reuse(&mut shell, &disk, 3);

    shell.fs_mut().set_mode(path, 0o400).unwrap();
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(4));
    let inode = shell.fs_mut().pin(path).unwrap();
    shell.fs_mut().set_inode_mode(inode, 0o600).unwrap();
    assert_eq!(finish(&mut shell, 4), Ok(4));
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(5));
    assert_eq!(finish(&mut shell, 5), Ok(5));
    let mut shell = boot(&disk);
    assert_eq!(shell.fs_mut().stat(path).unwrap().mode, 0o600);
    expect_reuse(&mut shell, &disk, 5);
    // Equal revisions across different objects do not guarantee equal bytes.
    let mut unrelated = FileSystem::new();
    unrelated.write(path, b"xyz", false).unwrap();
    unrelated.write(path, b"xyz", false).unwrap();
    assert_eq!(
        unrelated.status().revision,
        shell.fs_mut().status().revision
    );
    assert_eq!(storage::start_checkpoint(&mut unrelated), Ok(6));
}

#[test]
fn a_turn_completes_at_most_one_request_then_initiates_at_most_one() {
    let disk = blank_disk();
    let mut shell = boot(&disk);
    let path = Path::resolve(Path::ROOT, "/turn").unwrap();
    shell.fs_mut().write(path, &[0x5a; 513], false).unwrap();
    disk.borrow_mut().events.clear();
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(1));
    let length = storage::test_progress().5.expect("commit payload length");
    let sectors = length.div_ceil(512);
    assert!(sectors >= 2);

    let mut turns = 0;
    let mut continued = 0;
    loop {
        turns += 1;
        let (done, started) = poll_turn(&mut shell, &disk);
        if done == 1 && started == 1 {
            continued += 1;
        }
        match storage::checkpoint_complete(1) {
            Err(Errno::Again) => assert!(turns < 100, "checkpoint did not finish"),
            Ok(generation) => {
                assert_eq!(generation, 1);
                break;
            }
            Err(error) => panic!("unexpected checkpoint result {error:?}"),
        }
    }
    assert!(turns > 1);
    assert!(
        continued > 0,
        "no turn completed one request and initiated the next"
    );
    assert!(
        storage::test_progress().4,
        "checkpoint completion is not ready"
    );

    // Payload sectors, FLUSH, header sector, FLUSH: no reordering or extra I/O.
    let events = disk.borrow().events.clone();
    assert_eq!(events.len(), sectors + 3);
    for sector in 0..sectors {
        assert_eq!(events[sector], DeviceEvent::Write(sector + 1));
    }
    assert_eq!(events[sectors], DeviceEvent::Flush(true));
    assert_eq!(events[sectors + 1], DeviceEvent::Write(0));
    assert_eq!(events[sectors + 2], DeviceEvent::Flush(true));
}

#[test]
fn a_failed_final_flush_never_acknowledges_the_staged_generation() {
    let disk = blank_disk();
    let mut shell = boot(&disk);
    disk.borrow_mut().fail_flush = Some(2);
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(1));
    let mut failed = false;
    for _ in 0..100 {
        let (done, started) = poll_turn(&mut shell, &disk);
        match storage::checkpoint_complete(1) {
            Err(Errno::Again) => {}
            Err(Errno::Io) => {
                assert_eq!(done, 0, "the failed completion was not acknowledged");
                assert_eq!(
                    started, 0,
                    "a failed poll must not initiate another request"
                );
                failed = true;
                break;
            }
            Err(error) => panic!("unexpected checkpoint result {error:?}"),
            Ok(generation) => panic!("failed flush acknowledged {generation}"),
        }
    }
    assert!(failed, "checkpoint failure was not observed");
    assert_eq!(
        disk.borrow().events.last(),
        Some(&DeviceEvent::Flush(false))
    );
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Err(Errno::Io));
    assert_eq!(disk.borrow().flushes, 1);
}

#[test]
fn read_only_rebind_checks_prior_media_without_replacing_live_files_or_replaying_writes() {
    let disk = blank_disk();
    let mut shell = boot(&disk);
    let path = Path::resolve(Path::ROOT, "/document").unwrap();
    shell.fs_mut().write(path, b"old", false).unwrap();
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(1));
    assert_eq!(finish(&mut shell, 1), Ok(1));
    shell.fs_mut().write(path, b"new", false).unwrap();
    disk.borrow_mut().fail_flush = Some(4);
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(2));
    assert_eq!(finish(&mut shell, 2), Err(Errno::Io));
    let (writes, flushes) = (disk.borrow().writes, disk.borrow().flushes);
    let mut audit = String::new();
    for _ in 0..50 {
        storage::poll(&mut shell, &mut audit);
    }
    assert!(
        audit.contains("STORAGE_VERIFIED_READ_ONLY generation=1"),
        "{audit}"
    );
    assert_eq!(storage::checkpoint_complete(2), Err(Errno::Io));
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Err(Errno::Rofs));
    let mut data = [0; 3];
    assert_eq!(shell.fs_mut().read(path, &mut data), Ok(3));
    assert_eq!(data, *b"new");
    assert_eq!(
        (disk.borrow().writes, disk.borrow().flushes),
        (writes, flushes)
    );
}

fn assert_unreachable_history(disk: &Rc<RefCell<Disk>>, generation: u64) {
    disk.borrow_mut().events.clear();
    let (mut blocked, audit) = boot_with_audit(disk);
    assert!(storage::recovery_required(), "{audit}");
    assert!(
        audit.contains("STORAGE_RECOVERY_REQUIRED reason=header_history"),
        "{audit}"
    );
    assert_eq!(blocked.fs_mut().status().nodes, 0);
    assert_eq!(storage::start_checkpoint(blocked.fs_mut()), Err(Errno::Io));
    assert_eq!(storage::checkpoint_complete(generation), Err(Errno::Io));
    assert_eq!(
        disk.borrow().events,
        [
            DeviceEvent::Read(0),
            DeviceEvent::Read(snapshot::SLOT_SECTORS as usize)
        ]
    );
}

#[test]
fn recovery_requires_a_reachable_slot_history_before_reading_payload() {
    let disk = blank_disk();
    let mut shell = boot(&disk);
    let path = Path::resolve(Path::ROOT, "/file").unwrap();
    let stride = snapshot::SLOT_SECTORS as usize;
    for generation in 1..=3 {
        shell
            .fs_mut()
            .write(path, &[generation as u8], false)
            .unwrap();
        assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(generation));
        assert_eq!(finish(&mut shell, generation), Ok(generation));

        // Both header and payload CRCs remain valid after a whole-slot swap.
        disk.borrow_mut().sectors.rotate_left(stride);
        assert_unreachable_history(&disk, generation);
        disk.borrow_mut().sectors.rotate_right(stride);

        // Losing either header cannot make generation 2 or 3 a first save.
        // In particular, losing 3 must not silently roll the filesystem back to 2.
        for retained in 2..=generation {
            let peer = retained as usize % 2 * stride;
            let saved = disk.borrow().sectors[peer];
            disk.borrow_mut().sectors[peer].fill(0);
            assert_unreachable_history(&disk, retained);
            disk.borrow_mut().sectors[peer] = saved;
        }

        // Real writer layouts: first save, newer slot 1, then newer slot 0.
        let (restored, audit) = boot_with_audit(&disk);
        shell = restored;
        assert!(audit.contains(&format!("STORAGE_RECOVERED generation={generation} ")));
        let mut data = [0];
        assert_eq!(shell.fs_mut().read(path, &mut data), Ok(1));
        assert_eq!(data, [generation as u8]);
    }
}

#[test]
fn newest_payload_crc_failure_requires_recovery_not_older_slot() {
    let disk = blank_disk();
    let mut shell = boot(&disk);
    let path = Path::resolve(Path::ROOT, "/file").unwrap();
    for (generation, contents) in [(1, b'a'), (2, b'b')] {
        shell.fs_mut().write(path, &[contents], false).unwrap();
        assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(generation));
        assert_eq!(finish(&mut shell, generation), Ok(generation));
    }
    // Damage generation two's payload without disturbing its valid header.
    disk.borrow_mut().sectors[snapshot::SLOT_SECTORS as usize + 1][0] ^= 0xff;
    let before = (disk.borrow().writes, disk.borrow().flushes);
    let (mut shell, audit) = boot_with_audit(&disk);
    assert!(storage::recovery_required());
    assert!(!storage::recovering());
    assert!(audit.contains("STORAGE_RECOVERY_REQUIRED reason=payload_crc"), "{audit}");
    assert!(!audit.contains("STORAGE_RECOVERED"), "{audit}");
    assert_eq!(shell.fs_mut().status().nodes, 0);
    assert_eq!(storage::checkpoint_complete(2), Err(Errno::Io));
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Err(Errno::Io));
    // Terminal means terminal: further foreground polls must not retry the
    // older slot, allocate a staging grant or touch the disk.
    let settled = (disk.borrow().writes, disk.borrow().flushes, disk.borrow().requests);
    let mut polls = String::new();
    for _ in 0..16 {
        storage::poll(&mut shell, &mut polls);
    }
    assert!(storage::recovery_required());
    assert!(!storage::recovering());
    assert!(!polls.contains("STORAGE_RECOVERED") && !polls.contains("STORAGE_DURABLE"), "{polls}");
    assert_eq!(
        (disk.borrow().writes, disk.borrow().flushes, disk.borrow().requests),
        settled
    );
    assert_eq!((disk.borrow().writes, disk.borrow().flushes), before);
}

#[test]
fn failed_attach_is_terminal_before_normal_service() {
    // A present but undersized block device becomes Phase::Failed.
    // `recovering()` is false for that phase, so the boot entry must also
    // consult `recovery_required()`; this is the gate the shell/runtime use.
    let disk = Rc::new(RefCell::new(Disk {
        sectors: vec![[0; 512]; 8],
        ..Disk::default()
    }));
    storage::reboot();
    storage::init_transports([virtio_platform::device(Rc::clone(&disk))]);
    assert!(storage::recovery_required());
    assert!(!storage::recovering());
    let mut shell = Shell::new();
    let mut audit = String::new();
    for _ in 0..16 {
        storage::poll(&mut shell, &mut audit);
    }
    assert!(storage::recovery_required());
    assert!(!storage::recovering());
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Err(Errno::Io));
    assert_eq!(disk.borrow().writes, 0);
    assert_eq!(disk.borrow().flushes, 0);
}

fn storage_status(shell: &mut Shell) -> String {
    let mut out = String::new();
    for &byte in b"storage status\r" {
        shell.input(byte, &mut out).unwrap();
    }
    for _ in 0..4 {
        storage::poll(shell, &mut out);
        if let Some(line) = out
            .lines()
            .rev()
            .find(|line| line.contains("STORAGE_STATUS "))
        {
            let at = line.find("STORAGE_STATUS ").expect("storage status marker");
            return line[at..].to_string();
        }
    }
    panic!("checkpoint counter harness did not observe STORAGE_STATUS: {out:?}");
}

fn storage_ai_status() -> String {
    let mut out = String::new();
    storage::ai_status(&mut out);
    out.lines()
        .find(|line| line.starts_with("AI_DOMAIN "))
        .expect("checkpoint counter harness did not observe AI_DOMAIN")
        .to_string()
}

fn emit_counter_sample(label: &str, polls: u64, shell: &mut Shell, disk: &RefCell<Disk>) {
    let (writes, flushes) = {
        let disk = disk.borrow();
        (disk.writes, disk.flushes)
    };
    println!(
        "ARCHOPT_T10_SAMPLE label={label} polls={polls} disk_writes={writes} disk_flushes={flushes}"
    );
    println!("ARCHOPT_T10_STATUS {}", storage_status(shell));
    println!("ARCHOPT_T10_AI {}", storage_ai_status());
}

fn advance_checkpoint(shell: &mut Shell, generation: u64) -> u64 {
    let mut polls = 0u64;
    loop {
        match storage::checkpoint_complete(generation) {
            Err(Errno::Again) => {
                storage::poll(shell, &mut String::new());
                polls = polls.checked_add(1).expect("foreground poll count");
                assert!(polls < 100_000, "checkpoint poll budget exceeded");
            }
            result => {
                assert_eq!(result, Ok(generation));
                return polls;
            }
        }
    }
}

/// Emit existing storage counters for success, unchanged and rejected checkpoint
/// attempts. This is a host-fixture counter exercise, not native timing evidence.
#[test]
fn archopt_t10_checkpoint_counter_report() {
    let disk = blank_disk();
    let mut shell = boot(&disk);
    emit_counter_sample("boot", 0, &mut shell, &disk);

    let path = Path::resolve(Path::ROOT, "/archopt-t10").unwrap();
    shell
        .fs_mut()
        .write(path, b"checkpoint counter measurement v1", false)
        .unwrap();
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(1));
    let fresh_polls = advance_checkpoint(&mut shell, 1);
    emit_counter_sample("fresh", fresh_polls, &mut shell, &disk);

    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(1));
    assert_eq!(storage::checkpoint_complete(1), Ok(1));
    emit_counter_sample("unchanged", 0, &mut shell, &disk);

    shell
        .fs_mut()
        .write(path, b"checkpoint counter measurement v2", false)
        .unwrap();
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Ok(2));
    assert_eq!(storage::start_checkpoint(shell.fs_mut()), Err(Errno::Busy));
    let mut rejection = String::new();
    for &byte in b"storage checkpoint\r" {
        shell.input(byte, &mut rejection).unwrap();
    }
    storage::poll(&mut shell, &mut rejection);
    assert!(
        rejection.contains("STORAGE_CHECKPOINT_REJECT Commit"),
        "counter harness did not observe a rejected checkpoint: {rejection:?}"
    );
    let busy_polls = 1 + advance_checkpoint(&mut shell, 2);
    emit_counter_sample("busy_rejected", busy_polls, &mut shell, &disk);
}
