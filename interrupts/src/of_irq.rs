// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Devicetree interrupt translation: Linux `drivers/of/irq.c`
//! `of_irq_parse_one` (`interrupts-extended`, else `interrupts` with the
//! node's interrupt parent) and `of_irq_parse_raw`, followed through every
//! `interrupt-map` nexus (a PCI host bridge, an intermediate interrupt
//! router, a bridge with its own map) and every map-less node in between
//! (`of_irq_find_parent`: `interrupt-parent`, else the DT parent, until a
//! node with `#interrupt-cells`) to the node that is an
//! `interrupt-controller` without a map; `of_irq_parse_pci`
//! (`drivers/pci/of.c`) for PCI INTx; plus the GIC SPI decode of the result
//! (`gic_irq_domain_translate`: type 0 = SPI, flags 1 = edge rising, 4 =
//! level high).
//!
//! Arch-neutral and allocation-free over a flattened blob, so the smokes run
//! on both architectures. A flat blob has no node handles, so a node is
//! named by its position in the tree walk ([`NodeId`]) and found again by
//! walking.
//! `interrupt-map-pass-thru` is not part of Linux's interrupt-map parsing
//! (only `<list>-map` lists such as `gpio-map` have it), so it is ignored
//! here as there.

use narf_firmware_fdt as fdt;

/// Cells carried per unit address / specifier (`MAX_PHANDLE_ARGS` is 16;
/// PCI uses 3 + 1, the GIC 3).
const MAX_CELLS: usize = 8;
/// Nexus hops followed before giving up (`of_irq_parse_raw` loops until a
/// controller; a cycle in a broken tree must still end).
const MAX_HOPS: usize = 16;

/// A fully translated interrupt (`struct of_phandle_args`): the phandle of
/// the node the walk ended at (`out_irq->np`; 0 when it has none) and its
/// specifier.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OfIrq {
    pub controller: u32,
    pub args: [u32; MAX_CELLS],
    pub count: usize,
}

/// A devicetree node: its position in the tree walk (`walk_nodes` order,
/// 1-based; 0 is the root). A flat blob has no node handles; this one stays
/// valid for the blob it came from.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NodeId(u32);

impl NodeId {
    const ROOT: NodeId = NodeId(0);

    /// The node at `segments` below the root (`["pcie@10000000",
    /// "pci@0,0"]`); the root for an empty slice.
    pub fn by_path(blob: &[u8], segments: &[&str]) -> Option<Self> {
        if segments.is_empty() {
            return Some(Self::ROOT);
        }
        let mut n = 0u32;
        let mut found = None;
        fdt::walk_nodes(blob, |path, _| {
            n += 1;
            if found.is_none() && path.matches(segments) {
                found = Some(NodeId(n));
            }
        });
        found
    }

    /// The node at a full DT path (`"/soc/gpio@7e200000"`; `"/"` is
    /// the root), the shape the bus DT-match probe hands drivers.
    pub fn by_path_str(blob: &[u8], path: &str) -> Option<Self> {
        if path == "/" {
            return Some(Self::ROOT);
        }
        let mut segments = [""; fdt::MAX_PATH_DEPTH];
        let mut count = 0usize;
        for segment in path.split('/').filter(|s| !s.is_empty()) {
            if count >= segments.len() {
                return None;
            }
            segments[count] = segment;
            count += 1;
        }
        if count == 0 {
            return None;
        }
        Self::by_path(blob, &segments[..count])
    }

    /// `of_get_parent`.
    fn parent(self, blob: &[u8]) -> Option<Self> {
        if self == Self::ROOT {
            return None;
        }
        let mut n = 0u32;
        let mut at_depth = [0u32; fdt::MAX_PATH_DEPTH + 1];
        let mut found = None;
        fdt::walk_nodes(blob, |path, _| {
            n += 1;
            let d = usize::from(path.depth());
            if d > fdt::MAX_PATH_DEPTH {
                return;
            }
            at_depth[d] = n;
            if n == self.0 {
                found = Some(NodeId(if d <= 1 { 0 } else { at_depth[d - 1] }));
            }
        });
        found
    }
}

/// What `of_irq_parse_raw` reads off one node.
#[derive(Copy, Clone, Debug)]
struct Nexus {
    id: NodeId,
    address_cells: Option<u32>,
    interrupt_cells: Option<u32>,
    controller: bool,
    /// One of `of_irq_imap_abusers`: a controller whose `interrupt-map` is
    /// its own business.
    imap_abuser: bool,
    phandle: Option<u32>,
    interrupt_parent: Option<u32>,
    /// `of_device_is_available`: no `status`, or `okay` / `ok`.
    available: bool,
    /// `interrupt-map` as (offset, length) within the blob.
    map: Option<(usize, usize)>,
    mask: [u32; MAX_CELLS * 2],
    mask_len: usize,
}

/// `of_irq_imap_abusers`.
const IMAP_ABUSERS: [&str; 8] = [
    "CBEA,platform-spider-pic",
    "sti,platform-spider-pic",
    "realtek,rtl-intc",
    "fsl,ls1021a-extirq",
    "fsl,ls1043a-extirq",
    "fsl,ls1088a-extirq",
    "renesas,rza1-irqc",
    "pasemi,rootbus",
];

fn cell(raw: &[u8], index: usize) -> Option<u32> {
    let c = raw.get(index * 4..index * 4 + 4)?;
    Some(u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

fn offset_in(blob: &[u8], value: &[u8]) -> usize {
    (value.as_ptr() as usize).wrapping_sub(blob.as_ptr() as usize)
}

fn nexus(blob: &[u8], id: NodeId, props: fdt::PropIter<'_>) -> Nexus {
    let mut n = Nexus {
        id,
        address_cells: fdt::prop_u32(props, "#address-cells"),
        interrupt_cells: fdt::prop_u32(props, "#interrupt-cells"),
        controller: false,
        imap_abuser: false,
        phandle: fdt::prop_phandle(props),
        interrupt_parent: fdt::prop_interrupt_parent(props),
        available: matches!(fdt::node_status(props), fdt::Status::Okay),
        map: None,
        mask: [0; MAX_CELLS * 2],
        mask_len: 0,
    };
    for (name, value) in props {
        match name {
            "interrupt-controller" => n.controller = true,
            "compatible" => {
                n.imap_abuser |= IMAP_ABUSERS
                    .iter()
                    .any(|c| fdt::compatible_matches(value, c));
            }
            "interrupt-map" => n.map = Some((offset_in(blob, value), value.len())),
            "interrupt-map-mask" => {
                n.mask_len = 0;
                for i in 0..(value.len() / 4).min(MAX_CELLS * 2) {
                    n.mask[i] = cell(value, i).unwrap_or(u32::MAX);
                    n.mask_len = i + 1;
                }
            }
            _ => {}
        }
    }
    n
}

/// The node at `id`.
fn node(blob: &[u8], id: NodeId) -> Option<Nexus> {
    if id == NodeId::ROOT {
        return Some(nexus(blob, NodeId::ROOT, fdt::root_props(blob)?));
    }
    let mut n = 0u32;
    let mut found = None;
    fdt::walk_nodes(blob, |_, props| {
        n += 1;
        if n == id.0 {
            found = Some(nexus(blob, id, props));
        }
    });
    found
}

/// `of_find_node_by_phandle`.
fn by_phandle(blob: &[u8], phandle: u32) -> Option<Nexus> {
    if phandle == 0 {
        return None;
    }
    if let Some(root) = fdt::root_props(blob) {
        if fdt::prop_phandle(root) == Some(phandle) {
            return Some(nexus(blob, NodeId::ROOT, root));
        }
    }
    let mut n = 0u32;
    let mut found = None;
    fdt::walk_nodes(blob, |_, props| {
        n += 1;
        if found.is_none() && fdt::prop_phandle(props) == Some(phandle) {
            found = Some(nexus(blob, NodeId(n), props));
        }
    });
    found
}

/// `of_irq_find_parent(child)`: the node named by `interrupt-parent`, else
/// the DT parent, repeated until a node with `#interrupt-cells`.
fn find_parent(blob: &[u8], child: &Nexus) -> Option<Nexus> {
    let mut child = *child;
    for _ in 0..MAX_HOPS {
        let p = match child.interrupt_parent {
            Some(ph) => by_phandle(blob, ph)?,
            None => node(blob, child.id.parent(blob)?)?,
        };
        if p.interrupt_cells.is_some() {
            return Some(p);
        }
        child = p;
    }
    None
}

fn is_pci(props: fdt::PropIter<'_>) -> bool {
    props.into_iter().any(|(name, value)| {
        name == "device_type" && value.split(|b| *b == 0).next() == Some(b"pci")
    })
}

/// The host bridge of PCI `domain`: a `device_type = "pci"` node with no
/// PCI ancestor whose `linux,pci-domain` matches (an untagged one only when
/// it is the only host bridge).
fn host_bridge(blob: &[u8], domain: u16) -> Option<Nexus> {
    let mut bridges = 0usize;
    let mut tagged: Option<Nexus> = None;
    let mut untagged: Option<Nexus> = None;
    let mut pci_anc = [false; fdt::MAX_PATH_DEPTH + 1];
    let mut n = 0u32;
    fdt::walk_nodes(blob, |path, props| {
        n += 1;
        let depth = usize::from(path.depth());
        if depth == 0 || depth > fdt::MAX_PATH_DEPTH {
            return;
        }
        let pci = is_pci(props);
        if pci && !pci_anc[depth - 1] {
            bridges += 1;
            match fdt::prop_u32(props, "linux,pci-domain") {
                Some(d) if d == u32::from(domain) => tagged = Some(nexus(blob, NodeId(n), props)),
                Some(_) => {}
                None => untagged = Some(nexus(blob, NodeId(n), props)),
            }
        }
        pci_anc[depth] = pci_anc[depth - 1] || pci;
    });
    tagged.or(untagged.filter(|_| bridges == 1))
}

/// `struct of_phandle_args` while it is being translated.
#[derive(Copy, Clone)]
struct Args {
    np: Nexus,
    args: [u32; MAX_CELLS],
    count: usize,
}

impl Args {
    fn done(&self) -> OfIrq {
        OfIrq {
            controller: self.np.phandle.unwrap_or(0),
            args: self.args,
            count: self.count,
        }
    }
}

/// `of_irq_parse_raw(addr, out_irq)`. The cursor starts at `out.np` (or the
/// first node above it with `#interrupt-cells`, whose count must equal
/// `out.count`); its `#address-cells` comes from it or the nearest DT
/// ancestor that has one (2 without). At each node: an
/// `interrupt-controller` with no `interrupt-map` (or one of
/// `of_irq_imap_abusers`) ends the walk; a node with no map continues at
/// `of_irq_find_parent` with the same specifier; otherwise the (address,
/// specifier) pair is compared with each map entry under
/// `interrupt-map-mask` (`!((match ^ entry) & mask)`), the entry's parent
/// must be available and have `#interrupt-cells` (its `#address-cells`
/// defaults to 0), and a match continues at that parent with the entry's
/// parent unit address and specifier; an entry that maps a node to itself
/// ends the walk there.
fn parse_raw(blob: &[u8], addr: Option<&[u32]>, mut out: Args) -> Option<OfIrq> {
    let mut ipar = out.np;
    let mut intsize;
    let mut hops = 0;
    loop {
        if let Some(n) = ipar.interrupt_cells {
            intsize = n as usize;
            break;
        }
        ipar = find_parent(blob, &ipar)?;
        hops += 1;
        if hops > MAX_HOPS {
            return None;
        }
    }
    if out.count != intsize || intsize > MAX_CELLS {
        return None;
    }
    // The "old linux trick": #address-cells of the cursor or an ancestor.
    let mut addrsize = 2usize;
    let mut old = Some(ipar);
    while let Some(o) = old {
        if let Some(a) = o.address_cells {
            addrsize = a as usize;
            break;
        }
        old = o.id.parent(blob).and_then(|p| node(blob, p));
    }
    if addrsize + intsize > MAX_CELLS * 2 {
        return None;
    }
    let mut match_array = [0u32; MAX_CELLS * 2];
    for (i, slot) in match_array.iter_mut().take(addrsize).enumerate() {
        *slot = addr.and_then(|a| a.get(i).copied()).unwrap_or(0);
    }
    match_array[addrsize..addrsize + intsize].copy_from_slice(&out.args[..intsize]);
    let mut have_addr = addr.is_some();

    for _ in 0..MAX_HOPS {
        if ipar.controller && (ipar.map.is_none() || ipar.imap_abuser) {
            return Some(out.done());
        }
        if addrsize != 0 && !have_addr {
            return None;
        }
        let Some((offset, length)) = ipar.map else {
            ipar = find_parent(blob, &ipar)?;
            continue;
        };
        let raw = blob.get(offset..offset.checked_add(length)?)?;
        let mut imaplen = raw.len() / 4;
        let mask = |i: usize| {
            if i < ipar.mask_len {
                ipar.mask[i]
            } else {
                u32::MAX
            }
        };
        let mut at = 0usize;
        let mut hit = None;
        while imaplen > addrsize + intsize + 1 {
            let mut matched = true;
            for (i, &m) in match_array.iter().enumerate().take(addrsize + intsize) {
                matched &= (m ^ cell(raw, at + i)?) & mask(i) == 0;
            }
            at += addrsize + intsize;
            imaplen -= addrsize + intsize;
            // of_irq_parse_imap_parent.
            let parent = by_phandle(blob, cell(raw, at)?)?;
            let new_int = parent.interrupt_cells? as usize;
            let new_addr = parent.address_cells.unwrap_or(0) as usize;
            if new_addr + new_int > MAX_CELLS * 2
                || new_int > MAX_CELLS
                || imaplen - 1 < new_addr + new_int
            {
                return None;
            }
            let parent_at = at + 1;
            at = parent_at + new_addr + new_int;
            imaplen -= 1 + new_addr + new_int;
            if matched && parent.available {
                hit = Some((parent, parent_at, new_addr, new_int));
                break;
            }
        }
        let (newpar, parent_at, new_addr, new_int) = hit?;
        let mut m = [0u32; MAX_CELLS * 2];
        for (i, slot) in m.iter_mut().take(new_addr + new_int).enumerate() {
            *slot = cell(raw, parent_at + i)?;
        }
        match_array = m;
        out.np = newpar;
        out.count = new_int;
        out.args = [0; MAX_CELLS];
        out.args[..new_int].copy_from_slice(&m[new_addr..new_addr + new_int]);
        intsize = new_int;
        addrsize = new_addr;
        have_addr = true;
        if newpar.id == ipar.id {
            // "interrupt-map entry to self".
            return Some(out.done());
        }
        ipar = newpar;
    }
    None
}

/// `of_parse_phandle_with_args(device, "interrupts-extended",
/// "#interrupt-cells", index)`: entry `index` of `<phandle spec...>*`, each
/// specifier as long as its controller's `#interrupt-cells` (a zero phandle
/// is an empty entry).
fn interrupts_extended(blob: &[u8], value: &[u8], index: usize) -> Option<Args> {
    let count = value.len() / 4;
    let mut at = 0usize;
    let mut cur = 0usize;
    while at < count {
        let ph = cell(value, at)?;
        at += 1;
        if ph == 0 {
            if cur == index {
                return None;
            }
            cur += 1;
            continue;
        }
        let np = by_phandle(blob, ph)?;
        let n = np.interrupt_cells? as usize;
        if n > MAX_CELLS || at + n > count {
            return None;
        }
        if cur == index {
            let mut args = [0u32; MAX_CELLS];
            for (i, slot) in args.iter_mut().take(n).enumerate() {
                *slot = cell(value, at + i)?;
            }
            return Some(Args { np, args, count: n });
        }
        at += n;
        cur += 1;
    }
    None
}

/// `of_irq_parse_one(device, index, out_irq)`: the device's `reg` (up to 3
/// cells) is the unit address; `interrupts-extended` entry `index` if the
/// node has one, else `interrupts` entry `index` sized by the
/// `#interrupt-cells` of `of_irq_find_parent(device)`; then
/// `of_irq_parse_raw`.
pub fn of_irq_parse_one(blob: &[u8], device: NodeId, index: usize) -> Option<OfIrq> {
    let dev = node(blob, device)?;
    let mut addr_buf = [0u32; 3];
    let mut extended = None;
    let mut interrupts = None;
    let mut read = |props: fdt::PropIter<'_>| {
        for (name, value) in props {
            match name {
                "reg" => {
                    for (i, slot) in addr_buf.iter_mut().enumerate() {
                        *slot = cell(value, i).unwrap_or(0);
                    }
                }
                "interrupts-extended" => extended = Some((offset_in(blob, value), value.len())),
                "interrupts" => interrupts = Some((offset_in(blob, value), value.len())),
                _ => {}
            }
        }
    };
    if device == NodeId::ROOT {
        read(fdt::root_props(blob)?);
    } else {
        let mut n = 0u32;
        fdt::walk_nodes(blob, |_, props| {
            n += 1;
            if n == device.0 {
                read(props);
            }
        });
    }
    parse_one_with(blob, dev, addr_buf, extended, interrupts, index)
}

fn parse_one_with(
    blob: &[u8],
    dev: Nexus,
    addr_buf: [u32; 3],
    extended: Option<(usize, usize)>,
    interrupts: Option<(usize, usize)>,
    index: usize,
) -> Option<OfIrq> {
    let slice = |(o, l): (usize, usize)| blob.get(o..o.checked_add(l)?);
    let from_extended = extended
        .and_then(slice)
        .and_then(|v| interrupts_extended(blob, v, index));
    let out = match from_extended {
        Some(a) => a,
        None => {
            let p = find_parent(blob, &dev)?;
            let intsize = p.interrupt_cells? as usize;
            if intsize > MAX_CELLS {
                return None;
            }
            let v = slice(interrupts?)?;
            let mut args = [0u32; MAX_CELLS];
            for (i, slot) in args.iter_mut().take(intsize).enumerate() {
                *slot = cell(v, index * intsize + i)?;
            }
            Args {
                np: p,
                args,
                count: intsize,
            }
        }
    };
    parse_raw(blob, Some(&addr_buf), out)
}

/// The devicetree node of the function at `devfn` directly below the PCI
/// host bridge `bridge` (`pci_device_to_OF_node` for a root-bus function,
/// `of_pci_find_child_device`: a child whose `reg` devfn matches).
fn pci_device_node(blob: &[u8], bridge: &Nexus, devfn: u8) -> Option<NodeId> {
    let mut n = 0u32;
    let mut in_bridge = false;
    let mut bridge_depth = 0u8;
    let mut found = None;
    fdt::walk_nodes(blob, |path, props| {
        n += 1;
        let d = path.depth();
        if n == bridge.id.0 {
            in_bridge = true;
            bridge_depth = d;
            return;
        }
        if in_bridge && d <= bridge_depth {
            in_bridge = false;
        }
        if !in_bridge || found.is_some() || d != bridge_depth + 1 {
            return;
        }
        for (name, value) in props {
            if name == "reg"
                && cell(value, 0).is_some_and(|hi| (hi >> 8) & 0xff == u32::from(devfn))
            {
                found = Some(NodeId(n));
            }
        }
    });
    found
}

/// `of_irq_parse_pci` for the function at `devfn` on the root bus `bus` of
/// PCI `domain` with INTx `pin` (1..=4; a function behind bridges without
/// devicetree nodes is swizzled to its root port first,
/// `pci_swizzle_interrupt_pin`): a devicetree node of the function is
/// parsed with `of_irq_parse_one(dn, 0)` first; otherwise the function's own
/// `interrupt-map` (with the pin swizzled by its slot) or the host bridge's
/// is entered with the unit address `<bus << 16 | devfn << 8, 0, 0>` and
/// specifier `<pin>`, and every further nexus is followed to the
/// controller.
pub fn pci_intx(blob: &[u8], domain: u16, bus: u8, devfn: u8, pin: u8) -> Option<OfIrq> {
    if !(1..=4).contains(&pin) {
        return None;
    }
    let bridge = host_bridge(blob, domain)?;
    let dn = pci_device_node(blob, &bridge, devfn).and_then(|id| node(blob, id));
    if let Some(dn) = dn.as_ref() {
        if let Some(irq) = of_irq_parse_one(blob, dn.id, 0) {
            return Some(irq);
        }
    }
    let (ppnode, pin) = match dn {
        Some(dn) if dn.map.is_some() => (dn, ((pin - 1 + (devfn >> 3)) % 4) + 1),
        _ => (bridge, pin),
    };
    let laddr = [u32::from(bus) << 16 | u32::from(devfn) << 8, 0, 0];
    let mut args = [0u32; MAX_CELLS];
    args[0] = u32::from(pin);
    parse_raw(
        blob,
        Some(&laddr),
        Args {
            np: ppnode,
            args,
            count: 1,
        },
    )
}

/// Whether `phandle` is an Arm GIC (`gic_dt::version_for_compatible`).
pub fn is_gic(blob: &[u8], phandle: u32) -> bool {
    let mut gic = false;
    fdt::for_phandle(blob, phandle, |_, props, _| {
        for (name, value) in props {
            if name == "compatible" && crate::gic_dt::version_for_compatible(value).is_some() {
                gic = true;
            }
        }
    });
    gic
}

/// A GIC `#interrupt-cells = <3>` specifier as an SPI: `(INTID, level)`
/// (type 0, INTID 32 + number; flags 1 = edge rising, 4 = level high, the
/// only SPI senses the distributor has).
pub fn gic_spi(irq: &OfIrq) -> Option<(u32, bool)> {
    if irq.count != 3 || irq.args[0] != 0 || irq.args[1] > 987 {
        return None;
    }
    let intid = 32 + irq.args[1];
    match irq.args[2] & 0xf {
        1 => Some((intid, false)),
        4 => Some((intid, true)),
        _ => None,
    }
}

/// Linux `irq_of_parse_and_map(device, index)` restricted to the
/// controller NARF can actually deliver: parse through every
/// `interrupt-parent` / `interrupt-map` nexus, then require the final
/// controller to be a supported GIC and its specifier a GIC SPI.
/// A legacy cascaded controller (the BCM2835 `intc`, two cells) is
/// refused rather than misread as an SPI: bind it through
/// [`resolve_armctrl`] / `bcm2835_intc::request_child` instead.
/// Returns `(INTID, level)`.
pub fn resolve_gic_spi(blob: &[u8], device: NodeId, index: usize) -> Option<(u32, bool)> {
    let irq = of_irq_parse_one(blob, device, index)?;
    if !is_gic(blob, irq.controller) {
        return None;
    }
    gic_spi(&irq)
}

/// [`resolve_gic_spi`] for the node at a full DT `path`
/// (`"/soc/gpio@7e200000"`, the bus DT-match probe contract).
pub fn resolve_gic_spi_by_path(blob: &[u8], path: &str, index: usize) -> Option<(u32, bool)> {
    resolve_gic_spi(blob, NodeId::by_path_str(blob, path)?, index)
}

/// Whether `phandle` is a BCM2835/BCM2836 ARMCTRL legacy
/// controller (`crate::bcm2835_intc::DT_COMPATIBLE`).
pub fn is_armctrl(blob: &[u8], phandle: u32) -> bool {
    let mut armctrl = false;
    fdt::for_phandle(blob, phandle, |_, props, _| {
        for (name, value) in props {
            if name == "compatible"
                && crate::bcm2835_intc::DT_COMPATIBLE
                    .iter()
                    .any(|c| fdt::compatible_matches(value, c))
            {
                armctrl = true;
            }
        }
    });
    armctrl
}

/// Resolve interrupt `index` of `device` to an ARMCTRL hwirq:
/// parse through the interrupt-parent chain, require the final
/// controller to be ARMCTRL, and translate its two-cell
/// specifier with Linux `armctrl_xlate` range checks. This is
/// the cascade counterpart of [`resolve_gic_spi`], which keeps
/// refusing these specifiers.
pub fn resolve_armctrl(blob: &[u8], device: NodeId, index: usize) -> Option<u32> {
    let irq = of_irq_parse_one(blob, device, index)?;
    if irq.count != 2 || !is_armctrl(blob, irq.controller) {
        return None;
    }
    crate::bcm2835_intc::xlate(irq.args[0], irq.args[1])
}

/// [`resolve_armctrl`] for the node at a full DT `path`.
pub fn resolve_armctrl_by_path(blob: &[u8], path: &str, index: usize) -> Option<u32> {
    resolve_armctrl(blob, NodeId::by_path_str(blob, path)?, index)
}

/// Whether `phandle` is a BCM2835/BCM2711 AUX interrupt
/// controller (`crate::bcm2835_aux_intc::DT_COMPATIBLE`).
pub fn is_aux_intc(blob: &[u8], phandle: u32) -> bool {
    let mut aux = false;
    fdt::for_phandle(blob, phandle, |_, props, _| {
        for (name, value) in props {
            if name == "compatible"
                && fdt::compatible_matches(value, crate::bcm2835_aux_intc::DT_COMPATIBLE)
            {
                aux = true;
            }
        }
    });
    aux
}

/// Resolve interrupt `index` of `device` to an AUX
/// hwirq (mini-UART 0, SPI1 1, SPI2 2): parse through
/// the interrupt-parent chain, require the final
/// controller to be the AUX intc, and translate its
/// one-cell specifier with Linux
/// `bcm2835_aux_irq_xlate` range checks. The cascade
/// counterpart of [`resolve_gic_spi`] /
/// [`resolve_armctrl`], which keep refusing these
/// specifiers.
pub fn resolve_aux(blob: &[u8], device: NodeId, index: usize) -> Option<u32> {
    let irq = of_irq_parse_one(blob, device, index)?;
    if irq.count != 1 || !is_aux_intc(blob, irq.controller) {
        return None;
    }
    crate::bcm2835_aux_intc::xlate(irq.args[0])
}

/// [`resolve_aux`] for the node at a full DT `path`.
pub fn resolve_aux_by_path(blob: &[u8], path: &str, index: usize) -> Option<u32> {
    resolve_aux(blob, NodeId::by_path_str(blob, path)?, index)
}

/// Why [`request_of_gic_spi`] did not bind.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RequestError {
    /// No such node, no interrupt at `index`, or it does not resolve
    /// to a GIC SPI (see [`resolve_gic_spi`]).
    NoIrq,
    /// The SPI's shared line refused (`request_irq` errno inside).
    Line(crate::shared_intx::Error),
}

/// `irq_of_parse_and_map` + `request_irq(irq, handler, IRQF_SHARED,
/// name, cookie)` for the DT node at `path`: resolve interrupt
/// `index` through its interrupt-parent chain / interrupt-map to a
/// GIC SPI, reserve that SPI's dispatch vector, install `handler`,
/// and (unless `no_autoen`, Linux `IRQF_NO_AUTOEN`) unmask the line.
/// The returned line must be kept for the binding's lifetime.
///
/// # Safety
/// The GIC is initialized (initcall order: interrupt controller
/// before device probes), and `handler`/`cookie` stay valid while
/// the returned line lives; with `no_autoen == false` the handler
/// quiesces its device before returning `Handled`.
pub unsafe fn request_of_gic_spi(
    blob: &[u8],
    path: &str,
    index: usize,
    name: &'static str,
    cookie: u64,
    handler: crate::dispatch::SyncHandler,
    no_autoen: bool,
) -> Result<crate::shared_intx::SharedLine, RequestError> {
    let (intid, level) = resolve_gic_spi_by_path(blob, path, index).ok_or(RequestError::NoIrq)?;
    // SAFETY: caller contract; `intid` is where this node's
    // interrupt resolves in the boot tree.
    let line = unsafe {
        crate::shared_intx::SharedLine::get_spi(
            intid,
            crate::shared_intx::Trigger {
                level,
                active_low: false,
            },
        )
    }
    .map_err(RequestError::Line)?;
    if no_autoen {
        line.request_irq_no_autoen(name, cookie, handler)
    } else {
        line.request_irq(name, cookie, handler)
    }
    .map_err(RequestError::Line)?;
    Ok(line)
}

#[path = "of_irq_tests.rs"]
mod tests;
