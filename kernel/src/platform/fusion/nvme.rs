//! Read-only boot disk discovery on Fusion. One synchronous command at a
//! time. No write opcode, no user-provided LBA, no firmware storage calls.
use super::io::*;
use cyxia_arch_aarch64::timer;
static mut MEMORY: Pages<5> = Pages([[0; 4096]; 5]);
fn page(i: usize) -> usize {
    assert!(i < 5);
    core::ptr::addr_of_mut!(MEMORY) as usize + i * 4096
}
struct Queue {
    base: usize,
    id: usize,
    tail: u32,
    phase: u32,
}
impl Queue {
    fn new(base: usize, id: usize) -> Self {
        Self {
            base,
            id,
            tail: 0,
            phase: 1,
        }
    }
    fn issue(
        &mut self,
        opcode: u32,
        ns: u32,
        prp: usize,
        cdw10: u32,
        cdw11: u32,
    ) -> Result<(), u32> {
        let i = self.tail as usize;
        let sq = page(2 * self.id) + i * 64;
        let cq = page(2 * self.id + 1) + i * 16;
        let db = self.base + 0x1000 + self.id * 8;
        for j in 0..16 {
            write(sq + j * 4, 0)
        }
        write(sq, opcode | (self.tail << 16));
        write(sq + 4, ns);
        put64(sq + 24, pa(page(prp)));
        write(sq + 40, cdw10);
        write(sq + 44, cdw11);
        barrier();
        let next = (self.tail + 1) % 16;
        write(db, next);
        let until = timeout(500);
        while read(cq + 12) >> 16 & 1 != self.phase {
            if timer::ticks() >= until {
                return Err(0x51000000 | opcode);
            }
            core::hint::spin_loop();
        }
        barrier();
        let v = read(cq + 12);
        if v & 65535 != self.tail || v >> 17 != 0 || read(cq + 8) >> 16 != self.id as u32 {
            return Err(0x52000000 | (opcode << 16) | (v >> 17));
        }
        write(db + 4, next);
        self.tail = next;
        if next == 0 {
            self.phase ^= 1
        }
        Ok(())
    }
    fn read_sector(&mut self, lba: u32) -> Result<[u8; 512], u32> {
        self.issue(2, 1, 4, lba, 0)?;
        // SAFETY: completion transfers this pinned page back to CPU0.
        Ok(unsafe { (page(4) as *const [u8; 512]).read_volatile() })
    }
}
fn le(s: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(s[i..i + 4].try_into().unwrap())
}
fn inspect(base: usize) -> Result<u64, u32> {
    write(base + 12, u32::MAX);
    write(base + 36, (15 << 16) | 15);
    put64(base + 40, pa(page(0)));
    put64(base + 48, pa(page(1)));
    barrier();
    write(base + 20, 0x460001);
    wait(base + 28, 3, 1)?;
    let mut admin = Queue::new(base, 0);
    admin.issue(6, 1, 4, 0, 0)?;
    let info = page(4);
    let lba = ((read(info + 24) >> 16) & 15) as usize;
    let sectors = read(info);
    if read(info + 4) != 0
        || !matches!(sectors, 65536 | 2097152)
        || read(info + 128 + 4 * lba) & 0xffffff != 0x90000
    {
        return Err(0x53000000);
    }
    admin.issue(5, 0, 3, 15 << 16 | 1, 1)?;
    admin.issue(1, 0, 2, 15 << 16 | 1, 1 << 16 | 1)?;
    let mut disk = Queue::new(base, 1);
    let mbr = disk.read_sector(0)?;
    if mbr[510..] != [85, 170]
        || mbr[450] != 0xef
        || le(&mbr, 454) != 2048
        || le(&mbr, 458) != 63488
    {
        return Err(0x54000000);
    }
    let boot = disk.read_sector(2048)?;
    if &boot[43..54] != b"CYXIAOS    " || boot[510..] != [85, 170] {
        return Err(0x55000000);
    }
    let size = le(&mbr, 474);
    let browser =
        if mbr[466] == 0xda && le(&mbr, 470) == 65536 && size > 0 && size <= sectors - 65536 {
            let header = disk.read_sector(65536)?;
            if &header[..8] != b"CYXSTART" || le(&header, 8) != 5 || size != 1_021_964_288 / 512 {
                return Err(0x56000000);
            }
            size
        } else {
            0
        };
    Ok(sectors as u64 | ((browser as u64) << 32))
}
pub(super) fn read_boot() -> Result<u64, u32> {
    let base = pci(3, 0x07f015ad, 0x010802, 0x3fc00000)?;
    let result = discover(base);
    disable_master(3);
    result
}
fn discover(base: usize) -> Result<u64, u32> {
    if read(base) & 65535 < 15 || read(base + 4) & 0xf000f != 0 {
        return Err(0x50000000);
    }
    write(base + 20, 0);
    wait(base + 28, 1, 0)?;
    let result = inspect(base);
    write(base + 20, 0);
    wait(base + 28, 1, 0)?;
    result
}
