//! One xdg toplevel, two immutable wl_shm buffers and an input round trip.
//! The host checks the actual displayed pixels independently via QMP.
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

const WIDTH: i32 = 320;
const HEIGHT: i32 = 240;
const STRIDE: i32 = WIDTH * 4;

struct Probe {
    surface: wl_surface::WlSurface,
    buffers: [wl_buffer::WlBuffer; 2],
    click: bool,
    key: bool,
    configured: bool,
}

impl Probe {
    fn commit(&self) {
        let index = usize::from(self.click && self.key);
        self.surface.attach(Some(&self.buffers[index]), 0, 0);
        self.surface.damage(0, 0, WIDTH, HEIGHT);
        self.surface.commit();
        println!("WAYLAND_COMMIT buffer={index}");
    }
}

fn buffer(shm: &wl_shm::WlShm, q: &QueueHandle<Probe>, rgb: [u8; 3]) -> wl_buffer::WlBuffer {
    // SAFETY: the pointer references a static NUL-terminated name. A successful
    // call returns a fresh descriptor whose only Rust owner is file.
    let fd = unsafe { libc::memfd_create(c"wayland-control".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0, "memfd_create: {}", std::io::Error::last_os_error());
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.set_len((STRIDE * HEIGHT) as u64).unwrap();
    let [r, g, b] = rgb;
    let row = [b, g, r, 255].repeat(WIDTH as usize);
    for _ in 0..HEIGHT {
        file.write_all(&row).unwrap();
    }
    let pool = shm.create_pool(file.as_fd(), STRIDE * HEIGHT, q, ());
    let result = pool.create_buffer(0, WIDTH, HEIGHT, STRIDE, wl_shm::Format::Xrgb8888, q, ());
    pool.destroy();
    result
}

fn main() {
    // SAFETY: getuid takes no arguments and has no memory preconditions.
    let uid = unsafe { libc::getuid() };
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap();
    let display = std::env::var("WAYLAND_DISPLAY").unwrap();
    assert_eq!(
        (uid, runtime.as_str(), display.as_str()),
        (1000, "/run/user/1000", "wayland-1")
    );
    println!("WAYLAND_CLIENT_BEGIN uid={uid} display={display} runtime={runtime}");
    let connection = Connection::connect_to_env().unwrap();
    let (globals, mut queue) = registry_queue_init::<Probe>(&connection).unwrap();
    let q = queue.handle();
    let count = globals.contents().with_list(|list| list.len());
    println!("WAYLAND_ROUNDTRIP_ACK count={count}");
    let compositor: wl_compositor::WlCompositor = globals.bind(&q, 1..=4, ()).unwrap();
    let wm: xdg_wm_base::XdgWmBase = globals.bind(&q, 1..=1, ()).unwrap();
    let shm: wl_shm::WlShm = globals.bind(&q, 1..=1, ()).unwrap();
    // A single fixed seat. v7 lets Smithay send the sealed keymap fd.
    let _seat: wl_seat::WlSeat = globals.bind(&q, 7..=7, ()).unwrap();
    let surface = compositor.create_surface(&q, ());
    let xdg = wm.get_xdg_surface(&surface, &q, ());
    let top = xdg.get_toplevel(&q, ());
    top.set_title("Cyxia Wayland Control".into());
    top.set_app_id("org.cyxia.WaylandControl".into());
    let buffers = [
        buffer(&shm, &q, [17, 92, 181]),
        buffer(&shm, &q, [28, 193, 73]),
    ];
    let mut probe = Probe {
        surface,
        buffers,
        click: false,
        key: false,
        configured: false,
    };
    probe.surface.commit();
    loop {
        queue.blocking_dispatch(&mut probe).unwrap();
    }
}

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for Probe {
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

delegate_noop!(Probe: ignore wl_compositor::WlCompositor);
delegate_noop!(Probe: ignore wl_shm::WlShm);
delegate_noop!(Probe: ignore wl_shm_pool::WlShmPool);
delegate_noop!(Probe: ignore wl_buffer::WlBuffer);
delegate_noop!(Probe: ignore wl_surface::WlSurface);
delegate_noop!(Probe: ignore xdg_toplevel::XdgToplevel);

impl Dispatch<xdg_wm_base::XdgWmBase, ()> for Probe {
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

impl Dispatch<xdg_surface::XdgSurface, ()> for Probe {
    fn event(
        probe: &mut Self,
        xdg: &xdg_surface::XdgSurface,
        event: xdg_surface::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let xdg_surface::Event::Configure { serial } = event {
            xdg.ack_configure(serial);
            println!("WAYLAND_XDG_CONFIGURE serial={serial}");
            if !probe.configured {
                probe.configured = true;
                probe.commit();
            } else {
                probe.surface.commit();
            }
        }
    }
}

impl Dispatch<wl_seat::WlSeat, ()> for Probe {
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

impl Dispatch<wl_keyboard::WlKeyboard, ()> for Probe {
    fn event(
        probe: &mut Self,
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
            println!("WAYLAND_KEYBOARD key={key} state={state:?}");
            if key == 30 && state == wl_keyboard::KeyState::Pressed && probe.click && !probe.key {
                probe.key = true;
                probe.commit();
            }
        }
    }
}

impl Dispatch<wl_pointer::WlPointer, ()> for Probe {
    fn event(
        probe: &mut Self,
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
            println!("WAYLAND_POINTER button={button} state={state:?}");
            if button == 272 && state == wl_pointer::ButtonState::Pressed {
                probe.click = true;
            }
        }
    }
}
