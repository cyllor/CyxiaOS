use core::fmt::{self, Write};
use core::sync::atomic::Ordering;
use cyxia_contracts::{PhysAddr, UartResource};

// Statically reserved boot memory, separate from future CPU-model and user grants.
static mut SHELL: cyxia_shell::Shell = cyxia_shell::Shell::new();
const _: () = assert!(core::mem::size_of::<cyxia_ai_runtime::Runtime>() < 256 * 1024);
const _: () = assert!(core::mem::size_of::<cyxia_shell::Shell>() < if cfg!(feature = "v0303-desktop-chrome-selftest") { 2 * 1024 * 1024 } else { 768 * 1024 });

struct Output {
    bytes: [u8; 96],
    len: usize,
}
impl Output {
    fn flush(&mut self) {
        if self.len != 0 {
            super::log(&self.bytes[..self.len]);
            self.len = 0;
        }
    }
}
impl Write for Output {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            self.bytes[self.len] = byte;
            self.len += 1;
            // Supervisor launch/exit records must reach the console before a
            // newly dispatched process writes through its direct console path.
            if self.len == self.bytes.len() || byte == b'\n' {
                self.flush();
            }
        }
        Ok(())
    }
}
struct Devices;
impl cyxia_ai_runtime::DeviceIo for Devices {
    fn uart_write(&mut self, data: &[u8]) -> Result<usize, cyxia_ai_runtime::IoError> {
        // One framed UART record; the receiver only accepts complete CRC-checked records.
        super::try_log(data).map_err(cyxia_ai_runtime::IoError::from)?;
        Ok(data.len())
    }
    fn timer_read(&mut self) -> Result<u64, cyxia_ai_runtime::IoError> {
        Ok(cyxia_arch_aarch64::timer::ticks())
    }
}
fn halt_if_recovery_required(out: &mut Output) {
    if !super::storage::recovery_required() {
        return;
    }
    let _ = writeln!(
        out,
        "STORAGE_RECOVERY_REQUIRED EIO normal_service=blocked diagnostic=unavailable"
    );
    out.flush();
    // Protected read-only diagnostics are not implemented. Never enter the
    // shell or accept ordinary file service while recovery is required.
    super::halt();
}
// Use the desktop's foreground owner and its IRQ path. No nested EL0 entry.
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
#[path = "../arch/aarch64/smp/browser_start.rs"]
mod browser_start;
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
pub(crate) use browser_start::RESERVED_TASK_IDS;
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
use cyxia_arch_aarch64::{mmu, timer, user};
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
use cyxia_contracts::BootInfo;
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
fn phys(va: u64) -> u64 {
    crate::machine::kernel_address::ram_pa(va, 1).expect("pinned browser table")
}
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
pub(crate) fn report(label: &str, a: u64, b: u64, c: u64) {
    let mut out = Output {
        bytes: [0; 96],
        len: 0,
    };
    writeln!(out, "{label} a={a} b={b} c={c}").unwrap();
}

pub fn run(info: &cyxia_contracts::BootInfo) -> ! {
    // CPU0 enters once. Interrupt handlers never access the shell or UART RX.
    let shell = unsafe { &mut *core::ptr::addr_of_mut!(SHELL) };
    #[cfg(not(feature = "fusion-cosmic"))]
    let mut uart = unsafe {
        cyxia_driver_pl011::Pl011::attach(UartResource {
            base: PhysAddr(super::UART.load(Ordering::Relaxed)),
            len: 4096,
        })
    }
    .unwrap();
    let mut out = Output {
        bytes: [0; 96],
        len: 0,
    };
    shell
        .runtime_mut()
        .bind_devices(info.uart.is_some(), info.timer_irq.is_some())
        .unwrap();
    let mut devices = Devices;
    #[cfg(any(feature = "openssh-server", feature = "v0303-desktop-chrome-selftest"))]
    {
        let transport = crate::virtio_platform::find_transport(
            info,
            cyxia_contracts::virtio::NativeDevice::Network,
        )
        .ok();
        if let Err(error) = crate::network::init_transport(transport) {
            writeln!(out, "OPENSSH_NETWORK_UNAVAILABLE error={error:?}\r").unwrap();
        }
    }
    // Recover committed data before any shell input or EL0 process can create
    // handles. Each turn checks one block completion, with IRQs still enabled.
    while super::storage::recovering() {
        super::storage::poll(shell, &mut out);
        out.flush();
        cyxia_arch_aarch64::timer::idle();
    }
    halt_if_recovery_required(&mut out);
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    {
        crate::wayland_session::prepare(shell.fs_mut()).expect("private guest Wayland directory");
        super::log(b"SESSION_RUNTIME_READY path=/run/user/1000 mode=0700 uid=1000\n");
    }
    shell.banner(&mut out).unwrap();
    out.flush();
    use super::user::DispatchTurn;
    #[cfg(feature = "fusion-cosmic")]
    let mut startup = crate::graphics::Startup::new();
    let mut turn = |dispatch| {
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        let mut serial_toggle = false;
        #[cfg(feature = "graphics")]
        super::graphics::poll();
        // Bounded drain; timer interrupts continue to preempt command handling.
        #[cfg(feature = "fusion-cosmic")]
        if let Some(command) = startup.next() {
            for &byte in command { shell.input(byte, &mut out).unwrap(); }
        }
        #[cfg(not(feature = "fusion-cosmic"))]
        for _ in 0..64 {
            match uart.try_read() {
                // Ctrl-] launches after display readiness. The Wayland harness
                // sends it again after observing the page to request teardown.
                #[cfg(any(
                    feature = "v0303-browser-x11-selftest",
                    feature = "v0303-browser-wayland-selftest"
                ))]
                Ok(Some(0x1d)) => serial_toggle = true,
                Ok(Some(byte)) => shell.input(byte, &mut out).unwrap(),
                Ok(None) => break,
                Err(_) => {
                    shell.input_error();
                    break;
                }
            }
        }
        out.flush();
        // Elapsed monotonic milliseconds, including periods skipped by IRQ rearming.
        let now = cyxia_kernel_core::time::ticks_to_ns(
            cyxia_arch_aarch64::timer::ticks(),
            cyxia_arch_aarch64::timer::frequency(),
        )
        .unwrap()
        .0 / 1_000_000;
        if let Err(error) = shell.runtime_mut().tick(now, &mut devices) {
            writeln!(out, "resource runtime fault: {error:?}\r").unwrap();
            out.flush();
            super::halt();
        }
        #[cfg(feature = "v0303-desktop-chrome-selftest")]
        let _ = crate::network::poll_turn(now);
        super::user::poll(shell, &mut out, dispatch);
        super::storage::poll(shell, &mut out);
        halt_if_recovery_required(&mut out);
        super::ai::poll(shell, &mut out);
        out.flush();
        super::interrupts::TEST_PROGRESS
            .foreground
            .fetch_add(1, Ordering::Relaxed);
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        {
            serial_toggle
        }
    };
    loop {
        #[cfg(not(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        )))]
        turn(DispatchTurn::Standalone);
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        {
            let launch = turn(DispatchTurn::Standalone);
            #[cfg(feature = "fusion-cosmic")]
            let launch = launch || crate::graphics::launch_requested();
            // The dock can start the single browser instance. Once running,
            // only the harness's serial Ctrl-] may request teardown via turn.
            #[cfg(feature = "v0303-desktop-chrome-selftest")]
            let launch = launch || super::user::BROWSER_REQUEST.swap(false, Ordering::Acquire);
            if launch {
                // The outer executor needs its turn back even when only
                // one desktop runner is ready.
                browser_start::run(info, &mut |early| turn(DispatchTurn::Shared { early }));
                #[cfg(feature = "fusion-chromium-internet")]
                {
                    // Clicks while the window was open are not launch requests
                    // for the next session. CPU0 has not polled new input yet.
                    let _ = crate::graphics::launch_requested();
                    super::user::BROWSER_REQUEST.store(false, Ordering::Release);
                }
            }
        }
        // Keep dispatching ready workers without donating a tick to WFI.
        // Each turn still services input, device completions and timers.
        #[cfg(feature = "cosmic-session")]
        if super::user::runnable() {
            continue;
        }
        cyxia_arch_aarch64::timer::idle();
    }
}
