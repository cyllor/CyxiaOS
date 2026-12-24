//! Bounded FDT v17 parser. Unknown nodes are skipped, required resources fail closed.
use cyxia_contracts::*;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdtError {
    Header,
    Bounds,
    Structure,
    String,
    Cells,
    Capacity,
    Overlap,
    Missing,
    Unsupported,
}
fn word(b: &[u8], at: usize) -> Result<u32, FdtError> {
    let x = b
        .get(at..at.checked_add(4).ok_or(FdtError::Bounds)?)
        .ok_or(FdtError::Bounds)?;
    Ok(u32::from_be_bytes(x.try_into().unwrap()))
}
fn wide(b: &[u8], at: usize) -> Result<u64, FdtError> {
    Ok(((word(b, at)? as u64) << 32) | word(b, at + 4)? as u64)
}
fn align(x: usize) -> Result<usize, FdtError> {
    x.checked_add(3).map(|x| x & !3).ok_or(FdtError::Bounds)
}
fn zstr(b: &[u8], at: usize) -> Result<(&[u8], usize), FdtError> {
    let tail = b.get(at..).ok_or(FdtError::String)?;
    let n = tail.iter().position(|x| *x == 0).ok_or(FdtError::String)?;
    Ok((&tail[..n], at + n + 1))
}
#[derive(Clone, Copy)]
struct Node<'a> {
    name: &'a [u8],
    compat: &'a [u8],
    reg: &'a [u8],
    irq: &'a [u8],
    device_type: &'a [u8],
    enable_method: &'a [u8],
    method: &'a [u8],
    timer_clock: Option<u32>,
    cpu_child: bool,
    seen: u16,
    irq_parent: u32,
    phandle: u32,
    linux_phandle: u32,
    irq_cells: u32,
    ac: u32,
    sc: u32,
    pac: u32,
    psc: u32,
    reserved: bool,
    nonempty_ranges: bool,
    child_seen: bool,
    enabled: bool,
    direct: bool,
}
impl Node<'_> {
    const EMPTY: Self = Self {
        name: &[],
        compat: &[],
        reg: &[],
        irq: &[],
        device_type: &[],
        enable_method: &[],
        method: &[],
        timer_clock: None,
        cpu_child: false,
        seen: 0,
        irq_parent: 0,
        phandle: 0,
        linux_phandle: 0,
        irq_cells: 0,
        ac: 2,
        sc: 1,
        pac: 2,
        psc: 1,
        reserved: false,
        nonempty_ranges: false,
        child_seen: false,
        enabled: true,
        direct: false,
    };
}
fn has(list: &[u8], s: &[u8]) -> bool {
    list.split(|x| *x == 0).any(|x| x == s)
}
fn number(b: &[u8], cells: u32) -> Result<u64, FdtError> {
    match cells {
        1 => Ok(word(b, 0)? as u64),
        2 => wide(b, 0),
        _ => Err(FdtError::Cells),
    }
}
fn regions(
    node: Node<'_>,
    mut put: impl FnMut(u64, u64) -> Result<(), FdtError>,
) -> Result<(), FdtError> {
    if !(1..=2).contains(&node.pac) || !(1..=2).contains(&node.psc) {
        return Err(FdtError::Cells);
    }
    let stride = ((node.pac + node.psc) * 4) as usize;
    if node.reg.is_empty() || !node.reg.len().is_multiple_of(stride) {
        return Err(FdtError::Cells);
    }
    for chunk in node.reg.chunks(stride) {
        let a = number(chunk, node.pac)?;
        let n = number(&chunk[node.pac as usize * 4..], node.psc)?;
        if n == 0 || a.checked_add(n).is_none() {
            return Err(FdtError::Bounds);
        };
        put(a, n)?;
    }
    Ok(())
}
fn push(
    list: &mut [MemoryRegion],
    count: &mut usize,
    a: u64,
    n: u64,
    kind: RegionKind,
) -> Result<(), FdtError> {
    if n == 0 || a.checked_add(n).is_none() {
        return Err(FdtError::Bounds);
    }
    let r = MemoryRegion {
        start: PhysAddr(a),
        len: n,
        kind,
    };
    if list[..*count].iter().any(|x| x.overlaps(r)) {
        return Err(FdtError::Overlap);
    }
    if *count == list.len() {
        return Err(FdtError::Capacity);
    };
    list[*count] = r;
    *count += 1;
    Ok(())
}
// Only root-controller SPI descriptors are supported on this board. Keep the
// polling-device identities local to validation; this does not register IRQs.
fn spi_irq(n: Node<'_>, irq_root: u32) -> Result<u32, FdtError> {
    if !n.direct
        || irq_root == 0
        || n.irq_parent != irq_root
        || n.seen & 512 != 0
        || n.irq.len() != 12
        || word(n.irq, 0)? != 0
        || word(n.irq, 4)? > 987
        || !matches!(word(n.irq, 8)?, 1 | 4)
    {
        return Err(FdtError::Unsupported);
    }
    Ok(word(n.irq, 4)? + 32)
}
fn finish(
    n: Node<'_>,
    info: &mut BootInfo,
    irq_root: u32,
    peripheral_irqs: &mut [Option<u32>; 2],
    actual_timer_hz: Option<u64>,
) -> Result<(), FdtError> {
    if !n.enabled {
        return Ok(());
    }
    // This fixed platform interprets reservations as physical addresses; it
    // does not implement address translation for reserved-memory buses.
    if n.nonempty_ranges {
        return Err(FdtError::Unsupported);
    }
    // Reserved-memory children must never be interpreted as allocatable RAM
    // or registered MMIO devices just because of their node name/compatible.
    if n.reserved {
        // No dynamic reservation allocator is supported. An enabled child
        // without a nonempty static reg must not silently become free RAM.
        if n.reg.is_empty() {
            return Err(FdtError::Unsupported);
        }
        regions(n, |a, l| {
            push(
                &mut info.reserved,
                &mut info.reserved_count,
                a,
                l,
                RegionKind::Reserved,
            )
        })?;
        return Ok(());
    }
    // One enabled node cannot identify two distinct supported resource classes.
    // Aliases within one class and unknown compatibility fallbacks remain valid.
    let claims =
        u8::from(n.device_type == b"cpu\0" || (n.cpu_child && n.name.starts_with(b"cpu@")))
            + u8::from(has(n.compat, b"arm,psci-0.2") || has(n.compat, b"arm,psci-1.0"))
            + u8::from(n.name.starts_with(b"memory@"))
            + u8::from(has(n.compat, b"arm,pl011"))
            + u8::from(has(n.compat, b"arm,pl031"))
            + u8::from(has(n.compat, b"arm,cortex-a15-gic"))
            + u8::from(has(n.compat, b"virtio,mmio"))
            + u8::from(has(n.compat, b"arm,armv8-timer"));
    if claims > 1 {
        return Err(FdtError::Unsupported);
    }
    if n.device_type == b"cpu\0" || (n.cpu_child && n.name.starts_with(b"cpu@")) {
        if !n.cpu_child
            || n.device_type != b"cpu\0"
            || n.psc != 0
            || !(1..=2).contains(&n.pac)
            || n.reg.len() != n.pac as usize * 4
        {
            return Err(FdtError::Unsupported);
        }
        let affinity = number(n.reg, n.pac)?;
        if affinity & !0x0000_00ff_00ff_ffff != 0 {
            return Err(FdtError::Unsupported);
        }
        if info.cpus[..info.cpu_count]
            .iter()
            .any(|c| c.affinity == affinity)
        {
            return Err(FdtError::Overlap);
        }
        if info.cpu_count == info.cpus.len() {
            return Err(FdtError::Capacity);
        }
        if !n.enable_method.is_empty() && n.enable_method != b"psci\0" {
            return Err(FdtError::Unsupported);
        }
        info.cpus[info.cpu_count] = CpuResource {
            affinity,
            psci: n.enable_method == b"psci\0",
        };
        info.cpu_count += 1;
    } else if has(n.compat, b"arm,psci-0.2") || has(n.compat, b"arm,psci-1.0") {
        if !n.direct || info.psci.is_some() {
            return Err(FdtError::Unsupported);
        }
        info.psci = Some(match n.method {
            b"hvc\0" => PsciConduit::Hvc,
            b"smc\0" => PsciConduit::Smc,
            _ => return Err(FdtError::Unsupported),
        });
    } else if let Some(unit) = n.name.strip_prefix(b"memory@") {
        if !n.direct || n.device_type != b"memory\0" || unit.is_empty() {
            return Err(FdtError::Unsupported);
        }
        // The unit address identifies the first physical reg tuple. Never
        // admit a different range based on an ambiguous node identity.
        let mut address = 0u64;
        for &byte in unit {
            let digit = if byte.is_ascii_digit() {
                byte - b'0'
            } else if (b'a'..=b'f').contains(&byte) {
                byte - b'a' + 10
            } else if (b'A'..=b'F').contains(&byte) {
                byte - b'A' + 10
            } else {
                return Err(FdtError::Unsupported);
            };
            address = address
                .checked_mul(16)
                .and_then(|v| v.checked_add(u64::from(digit)))
                .ok_or(FdtError::Unsupported)?;
        }
        let mut first = true;
        regions(n, |a, l| {
            if first && a != address {
                return Err(FdtError::Unsupported);
            }
            first = false;
            push(&mut info.ram, &mut info.ram_count, a, l, RegionKind::Ram)
        })?;
    } else if has(n.compat, b"arm,pl011") {
        if !n.direct {
            return Err(FdtError::Unsupported);
        }
        if info.uart.is_some() {
            return Err(FdtError::Overlap);
        }
        peripheral_irqs[0] = Some(spi_irq(n, irq_root)?);
        let mut count = 0;
        regions(n, |a, l| {
            count += 1;
            if count > 1 || l < 0x1000 {
                return Err(FdtError::Unsupported);
            }
            info.uart = Some(UartResource {
                base: PhysAddr(a),
                len: l,
            });
            Ok(())
        })?;
    } else if has(n.compat, b"arm,pl031") {
        if info.rtc.is_some() || !n.direct {
            return Err(FdtError::Unsupported);
        }
        peripheral_irqs[1] = Some(spi_irq(n, irq_root)?);
        regions(n, |a, len| {
            if info.rtc.is_some() || len < 4096 || !a.is_multiple_of(4096) {
                return Err(FdtError::Unsupported);
            }
            info.rtc = Some(RtcResource {
                base: PhysAddr(a),
                len,
            });
            Ok(())
        })?;
    } else if has(n.compat, b"arm,cortex-a15-gic") {
        // The fixed GICv2 profile accepts only the actual root interrupt
        // controller, not an unrelated node with matching register ranges.
        if !n.direct
            || irq_root == 0
            || (n.phandle != irq_root && n.linux_phandle != irq_root)
            || n.seen & 4096 == 0
            || n.irq_cells != 3
        {
            return Err(FdtError::Unsupported);
        }
        if info.gic.is_some() {
            return Err(FdtError::Overlap);
        }
        let mut regs = [(0, 0); 2];
        let mut i = 0;
        regions(n, |a, l| {
            if i >= 2 || l < 0x1000 {
                return Err(FdtError::Unsupported);
            }
            regs[i] = (a, l);
            i += 1;
            Ok(())
        })?;
        if i != 2 {
            return Err(FdtError::Missing);
        }
        info.gic = Some(GicResource {
            distributor: PhysAddr(regs[0].0),
            distributor_len: regs[0].1,
            cpu: PhysAddr(regs[1].0),
            cpu_len: regs[1].1,
        });
    } else if has(n.compat, b"virtio,mmio") {
        // This board profile supports root-level resources only: no silent bus translation.
        let irq = spi_irq(n, irq_root)?;
        let mut resource = None;
        regions(n, |a, len| {
            if resource.is_some() || len < 0x200 || !a.is_multiple_of(0x200) {
                return Err(FdtError::Unsupported);
            }
            resource = Some(VirtioMmioResource {
                base: PhysAddr(a),
                len,
                irq,
            });
            Ok(())
        })?;
        if info.virtio_count == info.virtio.len() {
            return Err(FdtError::Capacity);
        }
        info.virtio[info.virtio_count] = resource.ok_or(FdtError::Missing)?;
        info.virtio_count += 1;
    } else if has(n.compat, b"arm,armv8-timer") {
        // The optional DTB frequency describes the hardware, not a second clock authority.
        if let Some(declared) = n.timer_clock
            && (declared == 0
                || actual_timer_hz.is_some_and(|actual| actual != u64::from(declared)))
        {
            return Err(FdtError::Unsupported);
        }
        if !n.direct
            || irq_root == 0
            || n.irq_parent != irq_root
            || n.seen & 512 != 0
            || info.timer_irq.is_some()
            || n.irq.len() < 24
            || !n.irq.len().is_multiple_of(12)
        {
            return Err(FdtError::Unsupported);
        }
        // GIC binding order: secure physical, non-secure physical, virtual, hypervisor.
        // CNTP is the non-secure physical timer, wired to PPI 14 (INTID 30)
        // on this fixed virt/GICv2 profile. A different in-range PPI is not it.
        if word(n.irq, 16)? != 14 || word(n.irq, 20)? & 15 != 4 {
            return Err(FdtError::Unsupported);
        }
        // Validate all supplied descriptors, including the ones not consumed.
        // Keep the binding's CPU mask bits; their platform policy is separate.
        for descriptor in n.irq.chunks_exact(12) {
            let flags = word(descriptor, 8)?;
            let sense = flags & 15;
            if word(descriptor, 0)? != 1
                || word(descriptor, 4)? > 15
                || flags & !0xff0f != 0
                || !matches!(sense, 1 | 2 | 4 | 8)
            {
                return Err(FdtError::Unsupported);
            }
        }
        info.timer_irq = Some(if cfg!(feature = "virtual-timer") {
            // CNTV is the third descriptor in the Arm timer binding.
            // The virt board routes it to level-high PPI 11 (INTID 27).
            if n.irq.len() < 36 || word(n.irq, 28)? != 11 || word(n.irq, 32)? & 15 != 4 {
                return Err(FdtError::Unsupported);
            }
            27
        } else {
            30
        });
    }
    Ok(())
}
// A small immutable lookup table keeps the property scan bounded. Keep the
// direct-call proof of the linked EL1 image separate from Rust source shape:
// a slice-pattern match can be lowered to an indirect jump table.
#[inline(never)]
fn property_bit(name: &[u8]) -> u16 {
    const PROPERTIES: &[(&[u8], u16)] = &[
        (b"reg", 1),
        (b"compatible", 2),
        (b"device_type", 4),
        (b"enable-method", 8),
        (b"method", 16),
        (b"#address-cells", 32),
        (b"#size-cells", 64),
        (b"status", 128),
        (b"interrupts", 256),
        (b"interrupts-extended", 512),
        (b"interrupt-parent", 1024),
        (b"phandle", 2048),
        (b"interrupt-controller", 4096),
        (b"#interrupt-cells", 8192),
        (b"linux,phandle", 16384),
    ];
    for &(property, bit) in PROPERTIES {
        if name == property {
            return bit;
        }
    }
    0
}

pub fn parse_fdt(blob: &[u8]) -> Result<BootInfo, FdtError> {
    parse_fdt_inner(blob, None)
}

/// Production admission: require a nonzero hardware clock and agreement with
/// the optional architectural timer frequency description, if supplied.
pub fn parse_fdt_with_timer_frequency(
    blob: &[u8],
    actual_timer_hz: u64,
) -> Result<BootInfo, FdtError> {
    if actual_timer_hz == 0 {
        return Err(FdtError::Unsupported);
    }
    parse_fdt_inner(blob, Some(actual_timer_hz))
}

fn parse_fdt_inner(blob: &[u8], actual_timer_hz: Option<u64>) -> Result<BootInfo, FdtError> {
    if blob.len() < 40
        || word(blob, 0)? != 0xd00dfeed
        || word(blob, 20)? != 17
        || word(blob, 24)? > 17
    {
        return Err(FdtError::Header);
    }
    let total = word(blob, 4)? as usize;
    if !(40..=0x200000).contains(&total) || total > blob.len() {
        return Err(FdtError::Bounds);
    }
    let b = &blob[..total];
    let so = word(b, 8)? as usize;
    let st = word(b, 12)? as usize;
    let ro = word(b, 16)? as usize;
    let sl = word(b, 36)? as usize;
    let tl = word(b, 32)? as usize;
    let se = so.checked_add(sl).ok_or(FdtError::Bounds)?;
    let te = st.checked_add(tl).ok_or(FdtError::Bounds)?;
    if so < 40
        || st < 40
        || ro < 40
        || !so.is_multiple_of(4)
        || !ro.is_multiple_of(8)
        || se > total
        || te > total
        || so < te && st < se
    {
        return Err(FdtError::Bounds);
    }
    let mut info = BootInfo {
        dtb_len: total,
        ..BootInfo::EMPTY
    };
    let mut ri = ro;
    loop {
        if ri >= so.min(st) {
            return Err(FdtError::Bounds);
        }
        let a = wide(b, ri)?;
        let n = wide(b, ri + 8)?;
        ri += 16;
        if ri > so.min(st) {
            return Err(FdtError::Bounds);
        }
        if a == 0 && n == 0 {
            break;
        }
        push(
            &mut info.reserved,
            &mut info.reserved_count,
            a,
            n,
            RegionKind::Reserved,
        )?;
    }
    let s = &b[so..se];
    let strings = &b[st..te];
    let mut stack = [Node::EMPTY; 32];
    let mut depth = 0usize;
    let mut p = 0;
    let mut root_seen = false;
    let mut reserved_container_seen = false;
    let mut ended = false;
    let mut irq_root = 0;
    let mut controller_seen = false;
    let mut peripheral_irqs = [None; 2];
    while p < s.len() {
        let token = word(s, p)?;
        p += 4;
        match token {
            1 => {
                if depth == 32 {
                    return Err(FdtError::Capacity);
                }
                let (name, next) = zstr(s, p)?;
                p = align(next)?;
                // The fixed profile has at most one root reserved-memory
                // container. Reject ambiguous identities instead of treating
                // their children as unrelated nodes and losing reservations.
                if name.starts_with(b"reserved-memory@") {
                    return Err(FdtError::Structure);
                }
                if name == b"reserved-memory" {
                    if depth != 1 || reserved_container_seen {
                        return Err(FdtError::Structure);
                    }
                    reserved_container_seen = true;
                }
                if depth == 0 {
                    if root_seen || !name.is_empty() {
                        return Err(FdtError::Structure);
                    }
                    root_seen = true;
                    stack[0] = Node::EMPTY;
                } else {
                    let parent = &mut stack[depth - 1];
                    parent.child_seen = true;
                    let node = Node {
                        irq_parent: parent.irq_parent,
                        pac: parent.ac,
                        psc: parent.sc,
                        reserved: parent.reserved || parent.name == b"reserved-memory",
                        enabled: parent.enabled,
                        direct: depth == 1,
                        cpu_child: parent.direct && parent.name == b"cpus",
                        ..Node::EMPTY
                    };
                    stack[depth] = node;
                }
                stack[depth].name = name;
                depth += 1;
            }
            2 => {
                if depth == 0 {
                    return Err(FdtError::Structure);
                }
                depth -= 1;
                let n = stack[depth];
                if n.phandle != 0 && n.linux_phandle != 0 && n.phandle != n.linux_phandle {
                    return Err(FdtError::Unsupported);
                }
                // Phandles identify nodes, even disabled ones. Only one node
                // may own the referenced controller identity. No unbounded map.
                if irq_root != 0 && (n.phandle == irq_root || n.linux_phandle == irq_root) {
                    if controller_seen {
                        return Err(FdtError::Overlap);
                    }
                    controller_seen = true;
                }
                finish(
                    n,
                    &mut info,
                    irq_root,
                    &mut peripheral_irqs,
                    actual_timer_hz,
                )?;
            }
            3 => {
                if depth == 0 {
                    return Err(FdtError::Structure);
                }
                let len = word(s, p)? as usize;
                let nameoff = word(s, p + 4)? as usize;
                p += 8;
                let end = p.checked_add(len).ok_or(FdtError::Bounds)?;
                let v = s.get(p..end).ok_or(FdtError::Bounds)?;
                p = align(end)?;
                let (name, _) = zstr(strings, nameoff)?;
                let n = &mut stack[depth - 1];
                if n.child_seen {
                    return Err(FdtError::Structure);
                }
                // Track ranges only for reservation descriptions. Keep the
                // existing interpretation of unrelated unknown bus nodes.
                if name == b"ranges" && (n.reserved || n.name == b"reserved-memory") {
                    if n.seen & 32768 != 0 {
                        return Err(FdtError::Structure);
                    }
                    n.seen |= 32768;
                    n.nonempty_ranges = !v.is_empty();
                    continue;
                }
                // Defer interpretation to the timer node's finish step. Other
                // device clock properties are outside this parser's authority.
                if name == b"clock-frequency" {
                    n.timer_clock = Some(if n.timer_clock.is_none() && len == 4 {
                        word(v, 0)?
                    } else {
                        0
                    });
                    continue;
                }
                let bit = property_bit(name);
                if bit != 0 && n.seen & bit != 0 {
                    return Err(FdtError::Structure);
                }
                n.seen |= bit;
                if bit == 32 {
                    if len != 4 {
                        return Err(FdtError::Cells);
                    }
                    n.ac = word(v, 0)?;
                } else if bit == 64 {
                    if len != 4 {
                        return Err(FdtError::Cells);
                    }
                    n.sc = word(v, 0)?;
                } else if bit == 2 {
                    if v.last() != Some(&0) {
                        return Err(FdtError::String);
                    }
                    n.compat = v;
                } else if bit & (4 | 8 | 16) != 0 {
                    if v.last() != Some(&0) || v[..v.len() - 1].contains(&0) {
                        return Err(FdtError::String);
                    }
                    if bit == 4 {
                        n.device_type = v;
                    } else if bit == 8 {
                        n.enable_method = v;
                    } else {
                        n.method = v;
                    }
                } else if bit == 1 {
                    n.reg = v;
                } else if bit == 256 {
                    n.irq = v;
                } else if bit & (1024 | 2048 | 16384 | 8192) != 0 {
                    if len != 4 {
                        return Err(FdtError::Cells);
                    }
                    let value = word(v, 0)?;
                    if bit != 8192 && matches!(value, 0 | u32::MAX) {
                        return Err(FdtError::Unsupported);
                    }
                    if bit == 1024 {
                        n.irq_parent = value;
                        if depth == 1 {
                            irq_root = value;
                        }
                    } else if bit == 2048 {
                        n.phandle = value;
                    } else if bit == 16384 {
                        n.linux_phandle = value;
                    } else {
                        n.irq_cells = value;
                    }
                } else if bit == 4096 {
                    if len != 0 {
                        return Err(FdtError::Cells);
                    }
                } else if bit == 128 {
                    // status is one nonempty string, not a string-list.
                    // Validate even below disabled ancestors; malformed or
                    // unsupported descriptions must not silently free RAM.
                    let status = v.strip_suffix(&[0]).ok_or(FdtError::String)?;
                    if status.is_empty() || status.contains(&0) || !status.is_ascii() {
                        return Err(FdtError::String);
                    }
                    match status {
                        b"okay" | b"ok" => {}
                        b"disabled" => n.enabled = false,
                        _ => return Err(FdtError::Unsupported),
                    }
                }
            }
            4 => {}
            9 => {
                if depth != 0 || !root_seen || p != s.len() {
                    return Err(FdtError::Structure);
                }
                ended = true;
                break;
            }
            _ => return Err(FdtError::Structure),
        }
    }
    if !ended
        || !controller_seen
        || info.ram_count == 0
        || info.uart.is_none()
        || info.gic.is_none()
        || info.timer_irq.is_none()
    {
        return Err(FdtError::Missing);
    }
    let mut pages = 0u64;
    for r in &info.ram[..info.ram_count] {
        if !r.start.0.is_multiple_of(4096) || !r.len.is_multiple_of(4096) {
            return Err(FdtError::Bounds);
        }
        pages = pages.checked_add(r.len / 4096).ok_or(FdtError::Capacity)?;
    }
    if pages > crate::RAM_MIB * 256 {
        return Err(FdtError::Capacity);
    }
    let u = info.uart.unwrap();
    let g = info.gic.unwrap();
    let dev = [
        (u.base.0, u.len),
        (g.distributor.0, g.distributor_len),
        (g.cpu.0, g.cpu_len),
        info.rtc.map(|r| (r.base.0, r.len)).unwrap_or((0, 0)),
    ];
    for (i, (a, l)) in dev.iter().enumerate() {
        if *l == 0 {
            continue;
        }
        let r = MemoryRegion {
            start: PhysAddr(*a),
            len: *l,
            kind: RegionKind::Device,
        };
        if !a.is_multiple_of(4096)
            || info.ram[..info.ram_count]
                .iter()
                .chain(info.reserved[..info.reserved_count].iter())
                .any(|x| x.overlaps(r))
        {
            return Err(FdtError::Overlap);
        }
        for (b, n) in &dev[..i] {
            if r.overlaps(MemoryRegion {
                start: PhysAddr(*b),
                len: *n,
                kind: RegionKind::Device,
            }) {
                return Err(FdtError::Overlap);
            }
        }
    }
    if peripheral_irqs[0].is_some() && peripheral_irqs[0] == peripheral_irqs[1] {
        return Err(FdtError::Overlap);
    }
    for (index, v) in info.virtio[..info.virtio_count].iter().enumerate() {
        let r = MemoryRegion {
            start: v.base,
            len: v.len,
            kind: RegionKind::Device,
        };
        if info.ram[..info.ram_count]
            .iter()
            .chain(info.reserved[..info.reserved_count].iter())
            .any(|x| x.overlaps(r))
            || dev.iter().any(|(a, n)| {
                r.overlaps(MemoryRegion {
                    start: PhysAddr(*a),
                    len: *n,
                    kind: RegionKind::Device,
                })
            })
            || peripheral_irqs.contains(&Some(v.irq))
            || info.virtio[..index].iter().any(|x| {
                x.irq == v.irq
                    || r.overlaps(MemoryRegion {
                        start: x.base,
                        len: x.len,
                        kind: RegionKind::Device,
                    })
            })
        {
            return Err(FdtError::Overlap);
        }
        // Match the existing virtio_platform::VIRTIO_MMIO mapping window.
        // Retain overlap classification before rejecting out-of-window spans.
        if v.base.0 < 0x0a00_0000
            || v.base
                .0
                .checked_add(v.len)
                .is_none_or(|end| end > 0x0a20_0000)
        {
            return Err(FdtError::Unsupported);
        }
    }
    // Bootstrap maps fixed device apertures and the native UART/GIC drivers
    // require these identities. Validate the entire DTB span before use.
    let fits = |base: u64, len: u64, start: u64, end: u64| {
        base >= start && base.checked_add(len).is_some_and(|limit| limit <= end)
    };
    if u.base.0 != 0x0900_0000
        || !fits(u.base.0, u.len, 0x0900_0000, 0x0920_0000)
        || g.distributor.0 != 0x0800_0000
        || !fits(g.distributor.0, g.distributor_len, 0x0800_0000, 0x0820_0000)
        || g.cpu.0 != 0x0801_0000
        || !fits(g.cpu.0, g.cpu_len, 0x0800_0000, 0x0820_0000)
        || info.rtc.is_some_and(|r| {
            r.base.0 != 0x0901_0000 || !fits(r.base.0, r.len, 0x0900_0000, 0x0920_0000)
        })
    {
        return Err(FdtError::Unsupported);
    }
    Ok(info)
}
