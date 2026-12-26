//! Read-only decoding of the Chromium native-owner kLaunch snapshot.
//! A matching envelope proves neither an OFD grant nor a launch. Only the
//! scheduler may release a purified, registered root with the pinned profile.
use super::{CHILD, MAGIC, PID, Registration};

type Result<T> = core::result::Result<T, i64>;
pub(in super::super) const KEYS: [u32; 4] = [2, 100, 3, 7];
// The in-memory image already authenticated by the kernel is the only
// allowed target. This literal is never resolved through procfs.
const EXE: &[u8] = b"/proc/self/exe";

pub(in super::super) struct Launch<'a> {
    pub(in super::super) role: u64,
    pub(in super::super) arguments: &'a [u8],
    // Mojo, V8 snapshot (absent for GPU), field-trial and pseudonymization salt. These numbers
    // still have to resolve to the exact permitted live open descriptions.
    pub(in super::super) files: [u64; 4],
    pub(in super::super) handshake: [u64; 3],
    pub(in super::super) network_pipe: Option<u64>,
}

fn word(message: &[u8; 4096], i: usize) -> u64 {
    u64::from_le_bytes(message[i * 8..i * 8 + 8].try_into().unwrap())
}

impl Registration {
    pub(in super::super) fn inspect_launch<'a>(
        &self,
        root: u64,
        buf: &'a [u8; 4096],
    ) -> Result<Launch<'a>> {
        let role = word(buf, 24);
        let fork = role == 2;
        if !self.alive(root)
            || !self.entered
            || word(buf, 0) != MAGIC
            || word(buf, 1) != 1
            || word(buf, 2) != 3
            || !self.sequence.fresh(word(buf, 3))
            || buf[32..104] != self.identity
            || word(buf, 13) | word(buf, 14) != 0
            || buf[128..176] != [0; 48]
            || !matches!(
                (self.pid, role, word(buf, 25)),
                (PID, 3 | 4, 0) | (CHILD, 2, 1)
            )
            || buf[208..256] != [0; 48]
        {
            return Err(-13);
        }
        let bytes = word(buf, 15) as usize;
        let argc = word(buf, 22) as usize;
        let count = match role {
            2 => 8,
            // TEST-ONLY T14: Chrome adds a metrics-shmem descriptor to its
            // GPU and NetworkService launches (role 3 count 6). The
            // StorageService utility launches with the original 5 descriptors.
            3 => {
                let n = word(buf, 23) as usize;
                if cfg!(feature = "v0303-browser-wayland-chrome-selftest") {
                    if !matches!(n, 5 | 6) {
                        return Err(-22);
                    }
                } else if n != 5 {
                    return Err(-22);
                }
                n
            }
            4 => {
                let n = word(buf, 23) as usize;
                if cfg!(feature = "v0303-browser-wayland-chrome-selftest") {
                    // TEST-ONLY T14: disabling PassHistogramSharedMemoryOnLaunch
                    // drops the histogram descriptor -> 3 (mojo, field, salt).
                    if !matches!(n, 3 | 4) {
                        return Err(-22);
                    }
                } else if n != 3 {
                    return Err(-22);
                }
                n
            }
            _ => return Err(-13),
        };
        if word(buf, 23) != count as u64
            || !(2..=256).contains(&argc)
            || !(count * 32 + 1..=4096 - 256).contains(&bytes)
            || buf[256 + bytes..].iter().any(|&b| b != 0)
        {
            return Err(-22);
        }

        // Exec destinations are POSIX fds (key + 3). Fork preserves fd
        // numbers. The extra global key 1 is the existing sandbox backchannel
        // at fd 4. The last three slots are the PID oracle and both pipe ends.
        let mut fds = [0; 8];
        for i in 0..count {
            let j = 32 + 4 * i;
            let packed = word(buf, j);
            let fd = packed & 0xffff_ffff;
            let (kind, dest) = if role == 4 {
                #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
                {
                    (0, if count == 4 { [5, 7, 6, 10][i] } else { [5, 6, 10][i] })
                }
                #[cfg(not(feature = "v0303-browser-wayland-chrome-selftest"))]
                { (0, [5, 6, 10][i]) }
            } else if role == 3 {
                // The sandbox directory pipe owns key 100, so the V8
                // snapshot shifts to key 101 only for NetworkService.
                #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
                {
                    if count == 6 {
                        (0, [5, 103, 104, 7, 6, 10][i])
                    } else {
                        // StorageService: mojo=5, backchannel=103,
                        // snapshot/file=7, field=6, salt=10.
                        (0, [5, 103, 7, 6, 10][i])
                    }
                }
                #[cfg(not(feature = "v0303-browser-wayland-chrome-selftest"))]
                { (0, [5, 103, 104, 6, 10][i]) }
            } else if i < 4 {
                (
                    u64::from(fork),
                    u64::from(KEYS[i]) + if fork { 0 } else { 3 },
                )
            } else if i == 4 {
                (1, 1)
            } else {
                ((i - 3) as u64, 0)
            };
            if !(3..256).contains(&fd)
                || fds[..i].contains(&fd)
                || packed >> 32 != dest
                || word(buf, j + 1) != (1 << 32) | kind
                || word(buf, j + 2) | word(buf, j + 3) != 0
                || fork && (if i == 4 { fd != 4 } else { fd <= 4 })
            {
                return Err(-13);
            }
            fds[i] = fd;
        }
        let arguments = &buf[256 + count * 32..256 + bytes];
        let argv = arguments.strip_suffix(&[0]).ok_or(-22i64)?;
        let mut args = argv.split(|&b| b == 0);
        check_arguments(role, argc, &mut args)?;
        if args.next().is_some() {
            return Err(-22);
        }
        Ok(Launch {
            role,
            arguments,
            files: if role == 4 {
                #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
                {
                    if count == 4 {
                        [fds[0], 0, fds[2], fds[3]]
                    } else {
                        [fds[0], 0, fds[1], fds[2]]
                    }
                }
                #[cfg(not(feature = "v0303-browser-wayland-chrome-selftest"))]
                { [fds[0], 0, fds[1], fds[2]] }
            } else if role == 3 {
                #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
                {
                    if count == 6 {
                        [fds[0], fds[2], fds[4], fds[5]]
                    } else {
                        [fds[0], fds[2], fds[3], fds[4]]
                    }
                }
                #[cfg(not(feature = "v0303-browser-wayland-chrome-selftest"))]
                { [fds[0], fds[2], fds[3], fds[4]] }
            } else {
                [fds[0], fds[1], fds[2], fds[3]]
            },
            handshake: if cfg!(feature = "v0303-browser-wayland-chrome-selftest") && role != 2 {
                [0; 3]  // Chrome's extra metrics descriptor used slot 5 for role 3.
            } else {
                [fds[5], fds[6], fds[7]]
            },
            network_pipe: (role == 3).then_some(fds[1]),
        })
    }
}

// Used for both native-owner argv and the browser's fork Pickle. The type
// and subtype are claims to compare, never credentials for a new process.
pub(in super::super) fn check_arguments<'a>(
    role: u64,
    argc: usize,
    args: &mut impl Iterator<Item = &'a [u8]>,
) -> Result<()> {
    if !(2..=256).contains(&argc) || args.next() != Some(EXE) {
        return Err(-13);
    }
    let expected: &[u8] = match role {
        2 => b"renderer",
        3 => b"utility",
        4 => b"gpu-process",
        _ => return Err(-13),
    };
    let mut typed = false;
    let mut network = false;
    let mut sandbox = false;
    for _ in 1..argc {
        let arg = args.next().ok_or(-22i64)?;
        let switch = arg.strip_prefix(b"--").ok_or(-13i64)?;
        if !switch.iter().all(u8::is_ascii_graphic) {
            return Err(-13);
        }
        let mut parts = switch.splitn(2, |&b| b == b'=');
        let key = parts.next().unwrap();
        let value = parts.next();
        match key {
            b"type" if !typed && value == Some(expected) => typed = true,
            b"utility-sub-type"
                if role == 3 && !network && value == Some(b"network.mojom.NetworkService") =>
            {
                network = true
            }
            b"service-sandbox-type" if role == 3 && !sandbox && value == Some(b"network") => {
                sandbox = true
            }
            #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
            b"utility-sub-type" if role==3 && !network && value==Some(b"storage.mojom.StorageService") => network=true,
            #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
            b"service-sandbox-type" if role==3 && !sandbox && matches!(value,Some(b"utility"|b"none")) => sandbox=true,
            // TEST-ONLY T14: Chrome's embedder appends --enable-crash-reporter
            // to every child command line; bound it to the empty unbranded value.
            #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
            b"enable-crash-reporter" if value.is_none_or(|v| v == b",".as_slice()) => {}
            // TEST-ONLY T14: injected on the browser command line and
            // propagated by Chrome; V5 has no fork for the syscall broker.
            #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
            b"no-sandbox" | b"disable-gpu-sandbox" if value.is_none() => {}
            b""
            | b"service-sandbox-type"
            | b"type"
            | b"utility-sub-type"
            | b"no-sandbox"
            | b"single-process"
            | b"no-zygote"
            | b"no-zygote-sandbox"
            | b"disable-seccomp-filter-sandbox"
            | b"disable-setuid-sandbox"
            | b"disable-namespace-sandbox"
            | b"disable-gpu-sandbox"
            | b"disable-web-security"
            | b"disable-site-isolation-trials"
            | b"in-process-gpu"
            | b"renderer-cmd-prefix"
            | b"utility-cmd-prefix"
            | b"zygote-cmd-prefix"
            | b"renderer-startup-dialog"
            | b"gpu-startup-dialog"
            | b"js-flags"
            | b"enable-crash-reporter" => return Err(-13),
            _ => {}
        }
    }
    if !typed || network != (role == 3) || sandbox != network {
        return Err(-13);
    }
    Ok(())
}

// base::Pickle uses a 32-bit payload length and four-byte aligned fields.
struct Pickle<'a>(&'a [u8]);
impl<'a> Pickle<'a> {
    fn integer(&mut self) -> Option<u32> {
        let (value, rest) = self.0.split_at_checked(4)?;
        self.0 = rest;
        Some(u32::from_le_bytes(value.try_into().ok()?))
    }
    fn string(&mut self, unit: usize) -> Option<&'a [u8]> {
        let length = (self.integer()? as usize).checked_mul(unit)?;
        let (bytes, rest) = self.0.split_at_checked(length.checked_add(3)? & !3)?;
        if bytes[length..].iter().any(|&v| v != 0) {
            return None;
        }
        self.0 = rest;
        Some(&bytes[..length])
    }
}

// PassNetworkContextParentDirs serializes exactly one shell profile path.
// HOME=/tmp, XDG_CONFIG_HOME is absent, and there is no data-dir override.
pub(in super::super) fn network_directories(message: &[u8]) -> bool {
    let mut p = Pickle(message);
    if p.integer().map(|n| n as usize) != Some(p.0.len()) {
        return false;
    }
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    {
        // Chrome passes DIR_USER_DATA plus its cache dir (~/.cache/chromium);
        // V5 must accept the bounded list, still rooted at /tmp only.
        let mut count = 0usize;
        while let Some(dir) = p.string(1) {
            if count == 0 && dir != b"/tmp/.config/chromium" {
                return false;
            }
            if count > 0 && !(dir.starts_with(b"/tmp/") && !dir.windows(3).any(|w| w == b"..")) {
                return false;
            }
            count += 1;
            if count > 4 {
                return false;
            }
        }
        count >= 1 && p.0.is_empty()
    }
    #[cfg(not(feature = "v0303-browser-wayland-chrome-selftest"))]
    {
        p.string(1) == Some(b"/tmp/.config/content_shell") && p.0.is_empty()
    }
}

pub(in super::super) fn check_fork_packet(
    message: &[u8],
    arguments: &mut [u8; 4096],
) -> Result<usize> {
    let mut p = Pickle(message);
    if message.len() > 4096
        || p.integer().map(|n| n as usize) != Some(p.0.len())
        || p.integer() != Some(0)
        || p.string(1) != Some(b"renderer")
    {
        return Err(-22);
    }
    let argc = p.integer().ok_or(-22i64)? as usize;
    let mut n = 0;
    // Each string has a 4-byte length in this bounded Pickle, so replacing
    // that prefix with one trailing NUL cannot outgrow the packet.
    let mut args = core::iter::from_fn(|| p.string(1)).inspect(|arg| {
        arguments[n..n + arg.len()].copy_from_slice(arg);
        n += arg.len();
        arguments[n] = 0;
        n += 1;
    });
    check_arguments(2, argc, &mut args)?;
    // Reject unsupported background extension roles before handing a
    // packet to the zygote. A failed child-side fork ends its session.
    #[cfg(feature = "fusion-chromium-internet")]
    if arguments[..n]
        .split(|&b| b == 0)
        .any(|arg| arg == b"--extension-process")
    {
        return Err(-13);
    }
    let timezone = p.string(2).ok_or(-22i64)?;
    if timezone.is_empty()
        || timezone.len() > 256
        || !timezone
            .chunks_exact(2)
            .all(|pair| pair[0].is_ascii_graphic() && pair[1] == 0)
        || p.integer() != Some(5)
        || KEYS.iter().any(|&key| p.integer() != Some(key))
        || !p.0.is_empty()
    {
        return Err(-22);
    }
    Ok(n)
}

// A plan borrows the original kernel snapshot. No guest address or fd lookup
// is retained across a scheduling point.
pub(in super::super) struct ExecPlan<'a> {
    pub(in super::super) pid: u64,
    pub(in super::super) role: u64,
    pub(in super::super) arguments: &'a [u8],
    pub(in super::super) files: [u64; 4],
    pub(in super::super) handshake: [u64; 3],
    pub(in super::super) network_pipe: Option<u64>,
    pub(in super::super) mojo: u64,
    parent_root: u64,
    source: &'a [u8; 4096],
}

pub(super) struct ExecBinding {
    pub(super) role: u64,
    pub(super) committed: bool,
    parent: u64,
    sequence: u64,
    mojo: u64,
    installed: bool,
    fork_prepared: bool,
}

impl Registration {
    pub(in super::super) fn can_offer(&self, root: u64) -> bool {
        self.alive(root) && self.entered && self.pid == PID
    }

    pub(in super::super) fn exec_plan<'a>(
        &self,
        root: u64,
        source: &'a [u8; 4096],
        mojo: u64,
    ) -> Result<ExecPlan<'a>> {
        let launch = self.inspect_launch(root, source)?;
        let pid = match launch.role {
            2 => self.next_renderer().ok_or(-13i64)?,
            3 => super::NETWORK,
            4 => super::GRAPHICS,
            _ => return Err(-13),
        };
        if mojo == 0 || (launch.role != 2 && self.launched & (1 << launch.role) != 0) {
            return Err(-13);
        }
        Ok(ExecPlan {
            pid,
            role: launch.role,
            arguments: launch.arguments,
            files: launch.files,
            handshake: launch.handshake,
            network_pipe: launch.network_pipe,
            parent_root: root,
            source,
            mojo,
        })
    }

    // Never generated from argv[0], role or a caller-provided pid alone.
    // A provisional registration cannot service even kQuery until commit.
    pub(in super::super) fn exec_registration(
        &self,
        plan: &ExecPlan<'_>,
        root: u64,
        nonce: u64,
    ) -> Result<Self> {
        let checked = self.exec_plan(plan.parent_root, plan.source, plan.mojo)?;
        if root == self.root
            || nonce.to_le_bytes() == self.identity[16..24]
            || checked.pid != plan.pid
            || checked.files != plan.files
            || checked.handshake != plan.handshake
            || checked.network_pipe != plan.network_pipe
            || checked.role != plan.role
            || checked.arguments != plan.arguments
        {
            return Err(-13);
        }
        let mut child = Self::new(
            root,
            self.identity[40..].try_into().unwrap(),
            nonce,
            plan.pid,
        )
        .ok_or(-13i64)?;
        child.exec = Some(ExecBinding {
            parent: self.root,
            role: plan.role,
            sequence: word(plan.source, 3),
            mojo: plan.mojo,
            installed: false,
            fork_prepared: false,
            committed: false,
        });
        Ok(child)
    }

    pub(in super::super) fn mark_installed(&mut self, plan: &ExecPlan<'_>) -> Result<()> {
        let binding = self.exec.as_mut().ok_or(-13i64)?;
        if self.pid != plan.pid
            || binding.parent != plan.parent_root
            || binding.sequence != word(plan.source, 3)
            || binding.role != plan.role
            || binding.mojo != plan.mojo
            || binding.installed
            || binding.committed
        {
            return Err(-13);
        }
        binding.installed = true;
        Ok(())
    }

    pub(in super::super) fn fork_reply(
        &mut self,
        plan: &ExecPlan<'_>,
        reply: &mut [u8; 4096],
    ) -> Result<()> {
        let binding = self.exec.as_mut().ok_or(-13i64)?;
        if !super::renderer(self.pid)
            || plan.pid != self.pid
            || binding.role != 2
            || plan.role != 2
            || binding.parent != plan.parent_root
            || binding.sequence != word(plan.source, 3)
            || binding.mojo != plan.mojo
            || !binding.installed
            || binding.committed
            || binding.fork_prepared
            || *reply != *plan.source
        {
            return Err(-13);
        }
        // The forked native owner's request sequence was cloned with its
        // address space. A fresh child session replaces only its identity.
        self.sequence.inherit(binding.sequence);
        reply[32..104].copy_from_slice(&self.identity);
        binding.fork_prepared = true;
        Ok(())
    }

    pub(in super::super) fn mojo_handle(&self) -> Option<u64> {
        self.exec
            .as_ref()
            .filter(|e| e.committed && self.alive(self.root))
            .map(|e| e.mojo)
    }

    pub(in super::super) fn commit_exec(
        &mut self,
        root: u64,
        plan: &ExecPlan<'_>,
        child: &mut Self,
        reply: &mut [u8; 4096],
    ) -> Result<()> {
        let checked = self.exec_plan(root, plan.source, plan.mojo)?;
        let binding = child.exec.as_mut().ok_or(-13i64)?;
        if binding.parent != root
            || root != plan.parent_root
            || root == child.root
            || child.pid != checked.pid
            || checked.pid != plan.pid
            || checked.role != binding.role
            || checked.role != plan.role
            || checked.files != plan.files
            || checked.handshake != plan.handshake
            || checked.network_pipe != plan.network_pipe
            || checked.arguments != plan.arguments
            || !binding.installed
            || binding.fork_prepared != (plan.role == 2)
            || binding.committed
            || binding.mojo != plan.mojo
            || child.identity[40..] != self.identity[40..]
            || binding.sequence != word(plan.source, 3)
            || *reply != *plan.source
        {
            return Err(-13);
        }
        self.sequence.record(binding.sequence);
        self.launched |= 1 << launch_bit(binding.role, child.pid);
        binding.committed = true;
        reply[168..176].copy_from_slice(&child.pid.to_le_bytes());
        Ok(())
    }
}

use cyxia_posix::process_identity::{ExitStatus, WNOWAIT};

fn launch_bit(role: u64, pid: u64) -> u64 {
    if role == 2 {
        2 + super::renderer_slot(pid).expect("validated renderer") as u64
    } else {
        role
    }
}

impl Registration {
    pub(in super::super) fn alive(&self, root: u64) -> bool {
        root == self.root
            && !self.exit.is_reaped()
            && !self.exit.is_zombie()
            && self.exec.as_ref().is_none_or(|e| e.committed)
    }

    // A PID selects a candidate only. The scheduler supplies the registered
    // caller and child roots from their protected slots, never from EL0.
    pub(in super::super) fn direct_child(&self, root: u64, child: &Self, child_root: u64) -> bool {
        if !self.alive(root)
            || !self.entered
            || root == child_root
            || child.root != child_root
            || self.identity[40..] != child.identity[40..]
            || self.identity[16..24] == child.identity[16..24]
            || child.exit.is_reaped()
        {
            return false;
        }
        let role = match (self.pid, child.pid) {
            (PID, CHILD) => 1,
            (PID, super::GRAPHICS) => 4,
            (PID, super::NETWORK) => 3,
            (CHILD, pid) if super::renderer(pid) => 2,
            _ => return false,
        };
        self.launched & (1 << launch_bit(role, child.pid)) != 0
            && match child.exec.as_ref() {
                Some(e) => e.committed && e.parent == root && e.role == role,
                None => role == 1,
            }
    }

    // A successful consuming wait is the only transition out of zombie
    // custody. A failed copy-out or WNOWAIT cannot make a root available.
    #[cfg(feature = "fusion-chromium-internet")]
    pub(in super::super) fn reaped_renderer(&self, child: &Self, root: u64) -> bool {
        self.pid == CHILD
            && self.entered
            && self.alive(self.root)
            && child.root == root
            && child.exit.is_reaped()
            && child.identity[40..] == self.identity[40..]
            && child.exec.as_ref().is_some_and(|e| {
                e.committed && e.role == 2 && e.parent == self.root
            })
            && super::renderer(child.pid)
            && self.launched & (1 << launch_bit(2, child.pid)) != 0
    }

    #[cfg(feature = "fusion-chromium-internet")]
    pub(in super::super) fn replace_renderer(
        &mut self,
        child: &Self,
        root: u64,
        fresh: u32,
    ) -> Result<()> {
        if !self.reaped_renderer(child, root)
            || !(0x1000_0000..0x4000_0000).contains(&fresh)
            || u64::from(fresh) <= child.pid
            || super::actor_slot(fresh.into()).is_some()
        {
            return Err(-13);
        }
        let index = super::renderer_slot(child.pid).ok_or(-13i64)?;
        super::REPLACEMENTS[index].store(fresh, core::sync::atomic::Ordering::Release);
        self.launched &= !(1 << (index + 2));
        Ok(())
    }

    pub(in super::super) fn record_exit(&mut self, root: u64, status: ExitStatus) -> Result<()> {
        if !self.alive(root) || self.pid == PID {
            return Err(-13);
        }
        self.exit
            .record_exit(status)
            .map_err(|e| -(e as i64))?;
        self.entered = false;
        self.resource_bound = false;
        Ok(())
    }

    pub(in super::super) fn exit_status(&mut self, consume: bool) -> Result<Option<ExitStatus>> {
        self.exit
            .reap(if consume { 0 } else { WNOWAIT })
            .map_err(|e| -(e as i64))
    }
}
