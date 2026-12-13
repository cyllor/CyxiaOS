//! Per-root browser launch registrations. Wayland adds two private exec roots and a renderer fork.
//! Each protected registration expires with its root. The fd is only a locator.
pub(super) const PID: u64 = 258;
pub(super) const CHILD: u64 = 260;
// A reserved process slot alone cannot grant launch authority.
#[cfg(feature = "v0303-browser-wayland-selftest")]
pub(super) const GRAPHICS: u64 = 384;
#[cfg(feature = "v0303-browser-wayland-selftest")]
pub(super) const NETWORK: u64 = 448;
#[cfg(feature = "v0303-browser-wayland-selftest")]
pub(super) const RENDERER: u64 = 512;
#[cfg(feature = "v0303-browser-wayland-selftest")]
pub(super) const ACTORS: [u64; 5] = [PID, CHILD, GRAPHICS, NETWORK, RENDERER];
#[cfg(not(feature = "v0303-browser-wayland-selftest"))]
pub(super) const ACTORS: [u64; 2] = [PID, CHILD];
#[cfg(feature = "v0303-browser-wayland-selftest")]
#[path = "roles.rs"]
pub(super) mod roles;
#[cfg(feature = "v0303-browser-wayland-selftest")]
pub(super) use roles::ExecPlan;
#[cfg(feature = "v0303-browser-wayland-selftest")]
#[path = "memory_owner.rs"]
pub(super) mod memory_owner;

pub(super) const USER: u32 = 1000;
pub(super) const ENDPOINT: u64 = 1023;
pub(super) const REQUEST: u64 = 0xd0005943;
const MAGIC: u64 = 0x4359_584f_574e_5231;
pub(super) struct Registration {
    root: u64,
    pub(super) pid: u64,
    identity: [u8; 72],
    last: u64,
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    entered: bool,
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    resource_bound: bool,
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    launched: u8,
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    exec: Option<roles::ExecBinding>,
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    exit: cyxia_posix::process_identity::ExitReceipt,
}
impl Registration {
    // Only the kernel installs this after authenticating the volume and
    // committing both PT_LOAD plans, the initial stack and the private root.
    pub(super) fn install(root: u64, manifest: [u8; 32], nonce: u64, pid: u64) -> Option<Self> {
        if !matches!(pid, PID | CHILD) {
            return None;
        }
        Self::new(root, manifest, nonce, pid)
    }
    fn new(root: u64, manifest: [u8; 32], nonce: u64, pid: u64) -> Option<Self> {
        if root == 0 || root & 4095 != 0 || nonce == 0 || manifest == [0; 32] {
            return None;
        }
        let mut identity = [0; 72];
        // Owner, owner generation, session, authority generation, manifest
        // generation. The root and all three generations live for one boot.
        for (w, v) in identity.chunks_exact_mut(8).zip([pid, 1, nonce, 1, 1]) {
            w.copy_from_slice(&v.to_le_bytes());
        }
        identity[40..].copy_from_slice(&manifest);
        Some(Self {
            pid,
            root,
            identity,
            last: 0,
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            entered: false,
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            resource_bound: false,
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            launched: 0,
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            exec: None,
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            exit: cyxia_posix::process_identity::ExitReceipt::new(),
        })
    }
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pub(super) fn ready_zygote(&self) -> bool {
        self.alive(self.root) && self.entered && self.pid == CHILD && self.launched == 0
    }
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pub(super) fn graphics_active(&self, root: u64) -> bool {
        self.pid == GRAPHICS && self.entered && self.alive(root)
    }
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    fn resource_role(&self, root: u64) -> Option<u64> {
        let binding = self.exec.as_ref()?;
        (self.entered
            && self.alive(root)
            && binding.committed
            && matches!((self.pid, binding.role), (NETWORK, 3) | (GRAPHICS, 4)))
        .then_some(binding.role)
    }
    #[cfg(feature = "v0303-browser-wayland-selftest")]
    pub(super) fn resource_bound(&self, root: u64) -> bool {
        self.resource_bound && self.resource_role(root).is_some()
    }
    // Match the entire native_owner_protocol.h kLaunch message. There
    // is no arbitrary child executable or inherited ambient authority.
    // A role not enrolled in this trial can be refused *before* staging.
    // Return the protocol's definitive kRejected. An ambiguous error after
    // taking custody must never be turned into a retryable rejection.
    #[cfg(any(
        feature = "v0303-browser-x11-selftest",
        feature = "v0303-browser-wayland-selftest"
    ))]
    pub(super) fn reject_unenrolled(
        &mut self,
        root: u64,
        buf: &mut [u8; 4096],
    ) -> Result<Option<(u64, u64)>, i64> {
        let word = |i: usize| u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap());
        let (role, kind, seq) = (word(24), word(25), word(3));
        if role == 1 {
            return Ok(None);
        }
        if self.root != root
            || word(0) != MAGIC
            || word(1) != 1
            || word(2) != 3
            || seq <= self.last
            || buf[32..104] != self.identity
            || word(13) | word(14) != 0
            || word(15) > 4096 - 256
            || buf[128..176] != [0; 48]
            || !matches!((self.pid, role, kind), (PID, 3 | 4, 0) | (CHILD, 2, 1))
        {
            return Err(-13);
        }
        self.last = seq;
        buf[104..112].copy_from_slice(&1u64.to_le_bytes());
        buf[112..120].copy_from_slice(&(-13i64).to_le_bytes());
        Ok(Some((role, seq)))
    }
    pub(super) fn child_request(&mut self, root: u64, buf: &[u8; 4096]) -> Result<[u64; 2], i64> {
        const ARGS: &[u8] = b"/app/out/CyxiaOSArm64/content_shell\0--type=zygote\0";
        let word = |i: usize| u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap());
        let valid = self.pid == PID
            && self.root == root
            && word(0) == MAGIC
            && word(1) == 1
            && word(2) == 3
            && word(3) > self.last
            && buf[32..104] == self.identity
            && word(13) == 0
            && word(14) == 0
            && word(15) == (64 + ARGS.len()) as u64
            && buf[128..176] == [0; 48]
            && word(22) == 2
            && word(23) == 2
            && word(24) == 1
            && buf[200..256] == [0; 56]
            && word(32) >> 32 == 4
            && word(36) >> 32 == 3
            && word(33) == 1 << 32
            && word(37) == 1 << 32
            && word(34) | word(35) | word(38) | word(39) == 0
            && buf[320..].starts_with(ARGS)
            && buf[320 + ARGS.len()..].iter().all(|&b| b == 0);
        if !valid {
            return Err(-13);
        }
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        {
            if !self.can_offer(root) || self.launched & 2 != 0 {
                return Err(-13);
            }
            self.launched |= 2;
        }
        self.last = word(3);
        Ok([word(32) as u32 as u64, word(36) as u32 as u64])
    }
    pub(super) fn handle(&mut self, root: u64, buf: &mut [u8; 4096]) -> Result<(u64, u64), i64> {
        let word = |i: usize| u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap());
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        if !self.alive(root) {
            return Err(-13);
        }
        let op = word(2);
        let seq = word(3);
        if self.root != root || word(0) != MAGIC || word(1) != 1 || seq <= self.last {
            return Err(-13);
        }
        // Only a committed renderer can enter as a Zygote child. The
        // payload, output slots, launch and writer parameters must be empty.
        if buf[104..176].iter().chain(&buf[192..]).any(|&b| b != 0) {
            return Err(-13);
        }
        let role = word(22);
        let kind = word(23);
        let expected = u64::from(self.pid == CHILD);
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        let expected = match self.exec.as_ref() {
            Some(binding) if binding.committed => binding.role,
            Some(_) => return Err(-13),
            None => expected,
        };
        // ShellMainDelegate::ZygoteForked is the mandatory first renderer
        // entry. SandboxLinux then rechecks the same identity as kInitial.
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        let entry_kind = u64::from(expected == 2 && !self.entered);
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        let entry_kind = 0;
        match op {
            1 if role == 0 && kind == 0 && buf[32..104] == [0; 72] => {
                buf[32..104].copy_from_slice(&self.identity)
            }
            // kResourcePolicy only latches the role's existing restrictions.
            // No broker-supplied path, descriptor or extra right is accepted.
            #[cfg(feature = "v0303-browser-wayland-selftest")]
            2 if kind == 2
                && self.resource_role(root) == Some(role)
                && buf[32..104] == self.identity =>
            {
                self.resource_bound = true;
            }
            // Another entry probe for this same registered role
            // revalidates the identity and never creates a new session.
            2 if role == expected && kind == entry_kind && buf[32..104] == self.identity => {
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                {
                    self.entered = true;
                }
            }
            _ => return Err(-13),
        }
        self.last = seq;
        Ok((op, seq))
    }
}
