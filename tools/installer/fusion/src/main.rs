//! Firmware-hosted CyxiaOS desktop for Fusion ARM64, independent of the virt BSP.
#![no_std]
#![no_main]

mod desktop;
use core::fmt::{self, Write};
use cyxia_ai_fs::{FileSystem, checkpoint::MAX_BYTES};
use cyxia_driver_virtio::snapshot::{self, Choice, Commit, Header, SLOT_SECTORS, Step};
use cyxia_shell::Shell;

unsafe extern "C" {
    fn initialize(image: usize, table: usize) -> bool;
    fn stop_mouse();
    fn color(attr: usize);
    fn clear_screen();
    fn display(text: *const u16);
    fn key() -> u16;
    fn transfer(sector: u64, bytes: *mut u8, length: usize, write: bool) -> bool;
    fn flush_state() -> bool;
    fn reset_vm(shutdown: bool);
}

struct Console;
impl Write for Console {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let mut chars = [0u16; 128];
        let mut count = 0;
        for unit in text.encode_utf16() {
            chars[count] = if unit == 0 { 0xfffd } else { unit };
            count += 1;
            if count == 127 {
                // SAFETY: NUL-terminated buffer borrowed only for synchronous output.
                unsafe { display(chars.as_ptr()) };
                count = 0;
            }
        }
        if count != 0 {
            chars[count] = 0;
            unsafe { display(chars.as_ptr()) };
        }
        Ok(())
    }
}

fn io(sector: u64, data: &mut [u8], write: bool) -> Result<(), ()> {
    // SAFETY: firmware copies the exact bounded slice synchronously.
    unsafe { transfer(sector, data.as_mut_ptr(), data.len(), write) }
        .then_some(())
        .ok_or(())
}

type Active = Option<(usize, Header)>;

fn restore(fs: &mut FileSystem, buf: &mut [u8]) -> Result<Active, ()> {
    let mut sectors = [[0; 512]; 2];
    io(0, &mut sectors[0], false)?;
    io(SLOT_SECTORS, &mut sectors[1], false)?;
    let headers = sectors.map(|s| Header::decode(&s).ok());
    match snapshot::classify(headers, sectors.map(|s| s == [0; 512])) {
        Choice::Empty => Ok(None),
        Choice::RecoveryRequired => Err(()),
        Choice::Candidate { slot, header } => {
            let payload = buf.get_mut(..header.length).ok_or(())?;
            io(slot as u64 * SLOT_SECTORS + 1, payload, false)?;
            header.verify(payload).map_err(|_| ())?;
            fs.restore_snapshot(payload).map_err(|_| ())?;
            fs.bind_snapshot_generation(header.generation);
            Ok(Some((slot, header)))
        }
    }
}

fn save(fs: &mut FileSystem, buf: &mut [u8], active: Active) -> Result<Active, ()> {
    let length = fs.write_snapshot(buf).map_err(|_| ())?;
    let mut commit = Commit::new(active, &buf[..length]).map_err(|_| ())?;
    buf[length..length.next_multiple_of(512)].fill(0);
    loop {
        let step = commit.step();
        match step {
            Step::Payload { sector, offset } => io(sector, &mut buf[offset..offset + 512], true)?,
            Step::Header { sector } => io(sector, &mut commit.header.encode(), true)?,
            Step::PayloadFlush | Step::HeaderFlush => {
                // SAFETY: original volume stays open throughout this foreground call.
                if !unsafe { flush_state() } {
                    return Err(());
                }
            }
            Step::Done => break,
        }
        commit.complete(step).map_err(|_| ())?;
    }
    fs.bind_snapshot_generation(commit.header.generation);
    Ok(Some((commit.slot, commit.header)))
}

fn read_line(buf: &mut [u8]) -> Option<&str> {
    let mut n = 0;
    let mut invalid = false;
    loop {
        // SAFETY: this loop is the only consumer of the initialized console.
        match unsafe { key() } {
            0 => return None,
            13 | 10 => {
                let _ = write!(Console, "\r\n");
                if invalid {
                    return Some("");
                }
                return core::str::from_utf8(&buf[..n]).ok();
            }
            8 if n > 0 => {
                n -= 1;
                let _ = write!(Console, "\x08 \x08");
            }
            8 => (),
            c @ 32..=126 if n < buf.len() && !invalid => {
                buf[n] = c as u8;
                n += 1;
                let _ = Console.write_char(c as u8 as char);
            }
            _ if !invalid => {
                invalid = true;
                let _ = write!(Console, " [invalid input, line discarded]");
            }
            _ => (),
        }
    }
}

fn run(shell: &mut Shell, buf: &mut [u8], storage: bool) -> fmt::Result {
    let mut active = if storage {
        restore(shell.fs_mut(), buf)
    } else {
        Err(())
    };
    if desktop::run(shell, buf, &mut active)? {
        return Ok(());
    }
    // Firmware lacking a usable graphics mode retains the text interface.
    unsafe { clear_screen() };
    // SAFETY: EFI owns the console and its protocol stays live until reset.
    unsafe { color(11) };
    write!(
        Console,
        "\r\n  CyxiaOS    /    ARM64    /    VMware Fusion\r\n"
    )?;
    unsafe { color(7) };
    write!(
        Console,
        "  UEFI shell  |  Local files and AI policy  |  Type help for commands\r\n\r\n"
    )?;
    match active {
        Ok(Some((_, h))) => write!(Console, "  Restored checkpoint {}.\r\n", h.generation)?,
        Ok(None) => write!(Console, "  New filesystem. Use save before shutdown.\r\n")?,
        Err(_) => write!(
            Console,
            "  Storage unavailable or damaged. RAM only, saving disabled.\r\n"
        )?,
    }
    let mut line = [0; 1152];
    loop {
        unsafe { color(10) };
        write!(Console, "cyxia> ")?;
        unsafe { color(15) };
        let Some(cmd) = read_line(&mut line) else {
            return Err(fmt::Error);
        };
        let cmd = cmd.trim();
        match cmd {
            "clear" => unsafe { clear_screen() },
            "poweroff" | "reboot" => {
                // SAFETY: final operation, no further volume access.
                unsafe { reset_vm(cmd == "poweroff") };
                return Err(fmt::Error);
            }
            _ => execute(cmd, shell, buf, &mut active, &mut Console)?,
        }
    }
}

fn execute(
    cmd: &str,
    shell: &mut Shell,
    buf: &mut [u8],
    active: &mut Result<Active, ()>,
    out: &mut impl Write,
) -> fmt::Result {
    match cmd {
        "help" => write!(
            out,
            "  pwd  cd  ls  mkdir  touch  write  append  cat  stat  rm  rmdir  df\r\n  ai status | ai cache | ai train | ai apply | ai rollback\r\n  save | storage status | clear | reboot | poweroff\r\n  Example: write /hello Welcome to CyxiaOS\r\n"
        )?,
        "save" | "storage checkpoint" => {
            *active = active.and_then(|a| save(shell.fs_mut(), buf, a));
            match active {
                Ok(Some((_, h))) => write!(out, "Checkpoint {} saved.\r\n", h.generation)?,
                _ => write!(
                    out,
                    "Save unavailable or uncertain. Further writes disabled.\r\n"
                )?,
            }
        }
        "storage status" => match active {
            Ok(a) => write!(
                out,
                "CYXDATA.BIN  generation={}\r\n",
                a.map_or(0, |(_, h)| h.generation)
            )?,
            Err(_) => write!(out, "Storage disabled.\r\n")?,
        },
        "" => (),
        _ => match cmd.split_ascii_whitespace().next() {
            Some(
                "pwd" | "cd" | "ls" | "mkdir" | "touch" | "write" | "append" | "cat" | "stat"
                | "rm" | "rmdir" | "df",
            ) => shell.execute(cmd, out)?,
            Some("ai")
                if matches!(
                    cmd,
                    "ai status" | "ai cache" | "ai train" | "ai apply" | "ai rollback"
                ) =>
            {
                shell.execute(cmd, out)?
            }
            _ => write!(out, "Unsupported in the UEFI shell. Type help.\r\n")?,
        },
    }
    Ok(())
}

#[unsafe(no_mangle)]
extern "efiapi" fn efi_main(image: usize, table: usize) -> usize {
    static mut SHELL: Shell = Shell::new();
    static mut BUFFER: [u8; MAX_BYTES.next_multiple_of(512)] = [0; MAX_BYTES.next_multiple_of(512)];
    // SAFETY: single EFI application entry, no interrupts or callbacks reenter Rust.
    // Static allocation keeps the RAMFS and snapshot off the firmware stack.
    unsafe {
        let storage = initialize(image, table);
        let _ = run(&mut *(&raw mut SHELL), &mut *(&raw mut BUFFER), storage);
        stop_mouse();
    }
    (1usize << 63) | 7
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    let _ = write!(
        Console,
        "\r\nCyxiaOS stopped. Restart the virtual machine.\r\n"
    );
    loop {
        core::hint::spin_loop()
    }
}
