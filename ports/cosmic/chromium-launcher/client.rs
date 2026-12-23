//! Launch the fixed, offline Chromium test image from an embedded COSMIC dock surface.
use std::{
    fs::File,
    io::Write,
    os::fd::{AsFd, FromRawFd},
};
use wayland_client::{
    Connection, Dispatch, QueueHandle, WEnum, delegate_noop,
    globals::{GlobalListContents, registry_queue_init},
    protocol::{
        wl_buffer, wl_compositor, wl_keyboard, wl_pointer, wl_registry, wl_seat, wl_shm,
        wl_shm_pool, wl_surface,
    },
};
use wayland_protocols::xdg::shell::client::{xdg_surface, xdg_toplevel, xdg_wm_base};

const ICON: usize = 48;
const PAD: usize = 8;
const WIDTH: i32 = (ICON + 2 * PAD) as i32;
const HEIGHT: i32 = WIDTH;
const STRIDE: i32 = WIDTH * 4;

struct Launcher {
    surface: wl_surface::WlSurface,
    buffer: wl_buffer::WlBuffer,
    configured: bool,
}

impl Launcher {
    fn commit(&self) {
        self.surface.attach(Some(&self.buffer), 0, 0);
        self.surface.damage(0, 0, WIDTH, HEIGHT);
        self.surface.commit();
        eprintln!("CHROMIUM_DOCK_READY");
    }
}

fn activate() {
    // No user-supplied path, arguments or pointers. This private ioctl on the
    // inherited panel log pipe is accepted only for the pinned launcher.
    const OPEN_CHROMIUM: libc::c_int = 0x4359;
    // SAFETY: the request takes no data and cannot dereference the zero argument.
    if unsafe { libc::ioctl(libc::STDERR_FILENO, OPEN_CHROMIUM, 0_usize) } < 0 {
        eprintln!("Chromium activation failed: {}", std::io::Error::last_os_error());
    }
}

fn buffer(shm: &wl_shm::WlShm, q: &QueueHandle<Launcher>) -> wl_buffer::WlBuffer {
    // SAFETY: the pointer references a static NUL-terminated name. A successful
    // call returns a fresh descriptor whose only Rust owner is file.
    let fd = unsafe { libc::memfd_create(c"chromium-dock".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0, "memfd_create: {}", std::io::Error::last_os_error());
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.set_len((STRIDE * HEIGHT) as u64).unwrap();
    let mut icon = *include_bytes!("chromium.bgra");
    for px in icon.chunks_exact_mut(4) {
        let alpha = u16::from(px[3]);
        for channel in &mut px[..3] {
            *channel = ((u16::from(*channel) * alpha + 127) / 255) as u8;
        }
    }
    let mut pixels = [0; (STRIDE * HEIGHT) as usize];
    for (row, data) in icon.chunks_exact(4 * ICON).enumerate() {
        let start = (row + PAD) * STRIDE as usize + 4 * PAD;
        pixels[start..start + data.len()].copy_from_slice(data);
    }
    file.write_all(&pixels).unwrap();
    let pool = shm.create_pool(file.as_fd(), STRIDE * HEIGHT, q, ());
    let result = pool.create_buffer(0, WIDTH, HEIGHT, STRIDE, wl_shm::Format::Argb8888, q, ());
    pool.destroy();
    result
}

fn main() {
    assert!(
        std::env::var_os("WAYLAND_SOCKET").is_some(),
        "COSMIC panel socket required"
    );
    let connection = Connection::connect_to_env().unwrap();
    let (globals, mut queue) = registry_queue_init::<Launcher>(&connection).unwrap();
    let q = queue.handle();
    let compositor: wl_compositor::WlCompositor = globals.bind(&q, 1..=4, ()).unwrap();
    let wm: xdg_wm_base::XdgWmBase = globals.bind(&q, 1..=1, ()).unwrap();
    let shm: wl_shm::WlShm = globals.bind(&q, 1..=1, ()).unwrap();
    // A single fixed seat. v7 lets Smithay send the sealed keymap fd.
    let _seat: wl_seat::WlSeat = globals.bind(&q, 1..=7, ()).unwrap();
    let surface = compositor.create_surface(&q, ());
    let xdg = wm.get_xdg_surface(&surface, &q, ());
    let top = xdg.get_toplevel(&q, ());
    top.set_title("Chromium".into());
    top.set_app_id("org.cyxia.Chromium".into());
    let buffer = buffer(&shm, &q);
    let mut app = Launcher {
        surface,
        buffer,
        configured: false,
    };
    app.surface.commit();
    loop {
        queue.blocking_dispatch(&mut app).unwrap();
    }
}

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for Launcher {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

delegate_noop!(Launcher: ignore wl_compositor::WlCompositor);
delegate_noop!(Launcher: ignore wl_shm::WlShm);
delegate_noop!(Launcher: ignore wl_shm_pool::WlShmPool);
delegate_noop!(Launcher: ignore wl_buffer::WlBuffer);
delegate_noop!(Launcher: ignore wl_surface::WlSurface);
delegate_noop!(Launcher: ignore xdg_toplevel::XdgToplevel);

impl Dispatch<xdg_wm_base::XdgWmBase, ()> for Launcher {
    fn event(
        _: &mut Self,
        wm: &xdg_wm_base::XdgWmBase,
        event: xdg_wm_base::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let xdg_wm_base::Event::Ping { serial } = event {
            wm.pong(serial);
        }
    }
}

impl Dispatch<xdg_surface::XdgSurface, ()> for Launcher {
    fn event(
        app: &mut Self,
        xdg: &xdg_surface::XdgSurface,
        event: xdg_surface::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let xdg_surface::Event::Configure { serial } = event {
            xdg.ack_configure(serial);
            if !app.configured {
                app.configured = true;
                app.commit();
            } else {
                app.surface.commit();
            }
        }
    }
}

impl Dispatch<wl_seat::WlSeat, ()> for Launcher {
    fn event(
        _: &mut Self,
        seat: &wl_seat::WlSeat,
        event: wl_seat::Event,
        _: &(),
        _: &Connection,
        q: &QueueHandle<Self>,
    ) {
        if let wl_seat::Event::Capabilities {
            capabilities: WEnum::Value(caps),
        } = event
        {
            if caps.contains(wl_seat::Capability::Keyboard) {
                seat.get_keyboard(q, ());
            }
            if caps.contains(wl_seat::Capability::Pointer) {
                seat.get_pointer(q, ());
            }
        }
    }
}

impl Dispatch<wl_keyboard::WlKeyboard, ()> for Launcher {
    fn event(
        app: &mut Self,
        _: &wl_keyboard::WlKeyboard,
        event: wl_keyboard::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_keyboard::Event::Key {
            key,
            state: WEnum::Value(state),
            ..
        } = event
        {
            if matches!(key, 28 | 57) && state == wl_keyboard::KeyState::Pressed && app.configured {
                activate();
            }
        }
    }
}

impl Dispatch<wl_pointer::WlPointer, ()> for Launcher {
    fn event(
        app: &mut Self,
        _: &wl_pointer::WlPointer,
        event: wl_pointer::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_pointer::Event::Button {
            button,
            state: WEnum::Value(state),
            ..
        } = event
        {
            if button == 272 && state == wl_pointer::ButtonState::Pressed && app.configured {
                activate();
            }
        }
    }
}
