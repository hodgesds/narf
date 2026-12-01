//! Devicetree interrupt translation for PCI INTx: Linux
//! `drivers/of/irq.c` `of_irq_parse_raw` as `of_irq_parse_pci`
//! (`drivers/pci/of.c`) starts it, followed through every
//! `interrupt-map` nexus (a PCI host bridge, an intermediate interrupt
//! router, a bridge with its own map) to the node that is an
//! `interrupt-controller`, plus the GIC SPI decode of the result
//! (`gic_irq_domain_translate`: type 0 = SPI, flags 1 = edge rising,
//! 4 = level high).
//!
//! Arch-neutral and allocation-free over a flattened blob, so the smokes run
//! on both architectures. Not followed: `interrupts-extended`, a nexus
//! without `interrupt-map` (Linux then climbs `interrupt-parent`, which a
//! PCI host bridge never needs), and `interrupt-map-pass-thru`.

use narf_firmware_fdt as fdt;

/// Cells carried per unit address / specifier (PCI uses 3 + 1, the GIC 3).
const MAX_CELLS: usize = 8;
/// Nexus hops followed before giving up (`of_irq_parse_raw` loops until a
/// controller; a cycle in a broken tree must still end).
const MAX_HOPS: usize = 8;

/// A fully translated interrupt (`struct of_phandle_args`): the controller
/// node's phandle and its specifier.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OfIrq {
    pub controller: u32,
    pub args: [u32; MAX_CELLS],
    pub count: usize,
}

/// What `of_irq_parse_raw` reads off one node.
#[derive(Copy, Clone, Debug, Default)]
struct Nexus {
    address_cells: Option<u32>,
    interrupt_cells: Option<u32>,
    controller: bool,
    /// `interrupt-map` as (offset, length) within the blob.
    map: Option<(usize, usize)>,
    mask: [u32; MAX_CELLS * 2],
    mask_len: usize,
}

fn cell(raw: &[u8], index: usize) -> Option<u32> {
    let c = raw.get(index * 4..index * 4 + 4)?;
    Some(u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

fn nexus(blob: &[u8], props: fdt::PropIter<'_>) -> Nexus {
    let mut n = Nexus {
        address_cells: fdt::prop_u32(props, "#address-cells"),
        interrupt_cells: fdt::prop_u32(props, "#interrupt-cells"),
        ..Nexus::default()
    };
    for (name, value) in props {
        match name {
            "interrupt-controller" => n.controller = true,
            "interrupt-map" => {
                let offset = (value.as_ptr() as usize).wrapping_sub(blob.as_ptr() as usize);
                n.map = Some((offset, value.len()));
            }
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

fn by_phandle(blob: &[u8], phandle: u32) -> Option<Nexus> {
    let mut found = None;
    fdt::for_phandle(blob, phandle, |_, props, _| {
        found = Some(nexus(blob, props));
    });
    found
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
    fdt::walk_nodes(blob, |path, props| {
        let depth = usize::from(path.depth());
        if depth == 0 || depth > fdt::MAX_PATH_DEPTH {
            return;
        }
        let pci = is_pci(props);
        if pci && !pci_anc[depth - 1] {
            bridges += 1;
            match fdt::prop_u32(props, "linux,pci-domain") {
                Some(d) if d == u32::from(domain) => tagged = Some(nexus(blob, props)),
                Some(_) => {}
                None => untagged = Some(nexus(blob, props)),
            }
        }
        pci_anc[depth] = pci_anc[depth - 1] || pci;
    });
    tagged.or(untagged.filter(|_| bridges == 1))
}

/// `of_irq_parse_raw(addr, out_irq)` from `start`: at each nexus the
/// (address, specifier) pair is masked with `interrupt-map-mask` and
/// matched against `interrupt-map`; a match continues at the entry's parent
/// with the entry's parent unit address and specifier, until the parent is
/// an `interrupt-controller`.
fn parse_raw(
    blob: &[u8],
    start: Nexus,
    mut addr: [u32; MAX_CELLS],
    mut spec: [u32; MAX_CELLS],
    mut controller_phandle: Option<u32>,
) -> Option<OfIrq> {
    let mut ipar = start;
    for _ in 0..MAX_HOPS {
        let intsize = ipar.interrupt_cells? as usize;
        if intsize > MAX_CELLS {
            return None;
        }
        // "Now check if cursor is an interrupt-controller and if it is
        // then we are done" (a controller's own map is not followed).
        if ipar.controller {
            return Some(OfIrq {
                controller: controller_phandle?,
                args: spec,
                count: intsize,
            });
        }
        let addrsize = ipar.address_cells.unwrap_or(2) as usize;
        if addrsize > MAX_CELLS {
            return None;
        }
        let (offset, length) = ipar.map?;
        let raw = blob.get(offset..offset.checked_add(length)?)?;
        let count = raw.len() / 4;
        let mask = |i: usize| {
            if i < ipar.mask_len {
                ipar.mask[i]
            } else {
                u32::MAX
            }
        };
        let mut at = 0;
        let mut next = None;
        while at + addrsize + intsize < count {
            let mut matches = true;
            for (i, &a) in addr.iter().enumerate().take(addrsize) {
                matches &= cell(raw, at + i)? == a & mask(i);
            }
            for (i, &s) in spec.iter().enumerate().take(intsize) {
                matches &= cell(raw, at + addrsize + i)? == s & mask(addrsize + i);
            }
            let phandle = cell(raw, at + addrsize + intsize)?;
            let parent = by_phandle(blob, phandle)?;
            let new_addr = parent.address_cells.unwrap_or(0) as usize;
            let new_int = parent.interrupt_cells? as usize;
            if new_addr > MAX_CELLS || new_int > MAX_CELLS {
                return None;
            }
            let parent_at = at + addrsize + intsize + 1;
            let end = parent_at + new_addr + new_int;
            if end > count {
                return None;
            }
            if matches {
                let mut a = [0u32; MAX_CELLS];
                let mut s = [0u32; MAX_CELLS];
                for (i, slot) in a.iter_mut().take(new_addr).enumerate() {
                    *slot = cell(raw, parent_at + i)?;
                }
                for (i, slot) in s.iter_mut().take(new_int).enumerate() {
                    *slot = cell(raw, parent_at + new_addr + i)?;
                }
                next = Some((parent, phandle, a, s));
                break;
            }
            at = end;
        }
        let (parent, phandle, a, s) = next?;
        ipar = parent;
        addr = a;
        spec = s;
        controller_phandle = Some(phandle);
    }
    None
}

/// `of_irq_parse_pci` + `of_irq_parse_raw` for the function at `devfn` on
/// the root bus `bus` of PCI `domain` with INTx `pin` (1..=4; a function
/// behind bridges is swizzled to its root port first,
/// `pci_swizzle_interrupt_pin`): the host bridge's map is entered with the
/// unit address `<bus << 16 | devfn << 8, 0, 0>` and specifier `<pin>`, and
/// every further nexus is followed to the controller.
pub fn pci_intx(blob: &[u8], domain: u16, bus: u8, devfn: u8, pin: u8) -> Option<OfIrq> {
    if !(1..=4).contains(&pin) {
        return None;
    }
    let bridge = host_bridge(blob, domain)?;
    let mut addr = [0u32; MAX_CELLS];
    addr[0] = u32::from(bus) << 16 | u32::from(devfn) << 8;
    let mut spec = [0u32; MAX_CELLS];
    spec[0] = u32::from(pin);
    parse_raw(blob, bridge, addr, spec, None)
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

#[path = "of_irq_tests.rs"]
mod tests;
