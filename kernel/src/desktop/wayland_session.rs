//! Private session for the single-user CPU0 Wayland trial. The compositor
//! chooses its own server socket. Clients target the first Smithay listener.
use cyxia_ai_fs::{Error, FileSystem, Kind, Path};
use cyxia_posix::{Errno, credentials::Credentials};

const UID: u32 = 1000;
const RUNTIME: &str = "/run/user/1000";
const ROOTS: [(&str, u32, u16); 3] = [
    ("/run", 0, 0o755),
    ("/run/user", 0, 0o755),
    (RUNTIME, UID, 0o700),
];

fn check(fs: &FileSystem, path: Path, owner: u32, mode: u16) -> Result<(), Errno> {
    let entry = fs.stat(path)?;
    if entry.kind != Kind::Directory {
        return Err(Errno::Notdir);
    }
    if entry.uid != owner || entry.gid != owner || entry.mode != mode {
        return Err(Errno::Access);
    }
    Ok(())
}

/// Only run after storage recovery, before any guest process. Never adopt
/// an existing directory with the wrong owner or relax its access mode.
pub fn prepare(fs: &mut FileSystem) -> Result<(), Errno> {
    for (name, owner, mode) in ROOTS {
        let path = Path::resolve(Path::ROOT, name)?;
        if matches!(fs.stat(path), Err(Error::NotFound)) {
            fs.mkdir(path)?;
            fs.set_mode(path, mode)?;
            fs.set_owner(path, owner, owner)?;
        }
        check(fs, path, owner, mode)?;
    }
    // A stale socket or lock must never silently move this trial to another
    // display. Keep the files intact for diagnosis.
    for name in ["/run/user/1000/wayland-1", "/run/user/1000/wayland-1.lock"] {
        match fs.stat(Path::resolve(Path::ROOT, name)?) {
            Ok(_) => return Err(Errno::Exist),
            Err(Error::NotFound) => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

/// Launch-time checks leave an active compositor's lock and socket alone.
pub fn validate(fs: &FileSystem) -> Result<(), Errno> {
    for (name, owner, mode) in ROOTS {
        check(fs, Path::resolve(Path::ROOT, name)?, owner, mode)?;
    }
    Ok(())
}

/// Apply before building the Linux stack so AT_UID/GID and SO_PEERCRED agree.
pub fn configure(credentials: &mut Credentials) -> Result<(), Errno> {
    credentials.set_groups(&[])?;
    credentials.setgid(UID)?;
    credentials.setuid(UID)
}

pub fn environment(image: &str) -> &'static [&'static [u8]] {
    macro_rules! entries {
        ($($value:literal),+) => {
            &[
                b"PATH=/bin",
                b"LANG=en_US.UTF-8",
                b"TZ=UTC",
                b"HOME=/run/user/1000",
                b"XDG_RUNTIME_DIR=/run/user/1000",
                b"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
                b"DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/user/1000/bus",
                b"XDG_DATA_DIRS=/usr/share",
                b"XDG_CONFIG_HOME=/run/user/1000/.config",
                b"XDG_STATE_HOME=/run/user/1000/s",
                b"RUST_LOG=warn",
                b"XDG_SESSION_TYPE=wayland",
                b"XDG_CURRENT_DESKTOP=COSMIC",
                $($value),+
            ]
        };
    }
    if matches!(image, "cosmic-comp" | "cosmic-session") {
        // Rust workers share the 48 MiB heap with Mesa's scanout buffers.
        // The main thread retains its 2 MiB executable stack.
        entries!(b"COSMIC_BACKEND=cyxia", b"RUST_MIN_STACK=1048576")
    } else {
        entries!(b"WAYLAND_DISPLAY=wayland-1")
    }
}
