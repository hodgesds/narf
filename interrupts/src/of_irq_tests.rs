// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `of_irq_parse_raw` for PCI INTx (`interrupts/of_irq`): a single host
//! bridge map to the GIC, a two-hop map through an intermediate nexus (a
//! router with its own `#address-cells` and mask), an edge SPI, and the
//! failure cases. Expected values follow Linux `drivers/of/irq.c` and the
//! GIC binding (`arm,gic-v3.yaml`: type 0 SPI, flags 1 edge / 4 level).

extern crate alloc;

use alloc::vec::Vec;

use narf_firmware_fdt as fdt;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::{gic_spi, is_gic, pci_intx};

/// One raspi4b GIC-400 resolution case: DT path, interrupt index, and the
/// expected `(SPI vector, level-triggered)` result (`None` = refused).
type GicSpiCase = (&'static str, usize, Option<(u32, bool)>);

struct Node<'a> {
    name: &'a str,
    props: Vec<(&'a str, Vec<u8>)>,
    children: Vec<Node<'a>>,
}

fn emit(s: &mut Vec<u8>, strings: &mut Vec<u8>, node: &Node<'_>) {
    s.extend_from_slice(&fdt::FDT_BEGIN_NODE.to_be_bytes());
    s.extend_from_slice(node.name.as_bytes());
    s.push(0);
    while s.len() % 4 != 0 {
        s.push(0);
    }
    for (name, value) in &node.props {
        let off = strings.len() as u32;
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
        s.extend_from_slice(&fdt::FDT_PROP.to_be_bytes());
        s.extend_from_slice(&(value.len() as u32).to_be_bytes());
        s.extend_from_slice(&off.to_be_bytes());
        s.extend_from_slice(value);
        while s.len() % 4 != 0 {
            s.push(0);
        }
    }
    for child in &node.children {
        emit(s, strings, child);
    }
    s.extend_from_slice(&fdt::FDT_END_NODE.to_be_bytes());
}

fn build(children: Vec<Node<'_>>) -> Vec<u8> {
    build_with_root(Vec::new(), children)
}

fn build_with_root<'a>(props: Vec<(&'a str, Vec<u8>)>, children: Vec<Node<'a>>) -> Vec<u8> {
    let mut s = Vec::new();
    let mut strings = Vec::new();
    emit(
        &mut s,
        &mut strings,
        &Node {
            name: "",
            props,
            children,
        },
    );
    s.extend_from_slice(&fdt::FDT_END.to_be_bytes());
    let off_struct = 40u32 + 16;
    let off_strings = off_struct + s.len() as u32;
    let total = off_strings + strings.len() as u32;
    let mut out = Vec::new();
    for v in [
        fdt::FDT_MAGIC,
        total,
        off_struct,
        off_strings,
        40,
        17,
        16,
        0,
        strings.len() as u32,
        s.len() as u32,
    ] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&s);
    out.extend_from_slice(&strings);
    out
}

fn cells(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|c| c.to_be_bytes()).collect()
}

const GIC: u32 = 1;
const ROUTER: u32 = 2;

fn gic() -> Node<'static> {
    Node {
        name: "intc@8000000",
        props: alloc::vec![
            ("compatible", b"arm,gic-v3\0".to_vec()),
            ("interrupt-controller", Vec::new()),
            ("#interrupt-cells", cells(&[3])),
            ("#address-cells", cells(&[2])),
            ("phandle", cells(&[GIC])),
        ],
        children: Vec::new(),
    }
}

/// A host bridge whose `interrupt-map` is `map` (mask `0x1800 0 0 7`).
fn bridge(map: &[u32]) -> Node<'static> {
    Node {
        name: "pcie@10000000",
        props: alloc::vec![
            ("device_type", b"pci\0".to_vec()),
            ("#address-cells", cells(&[3])),
            ("#interrupt-cells", cells(&[1])),
            ("interrupt-map-mask", cells(&[0x1800, 0, 0, 7])),
            ("interrupt-map", cells(map)),
        ],
        children: Vec::new(),
    }
}

fn smoke_interrupts_of_irq_pci_intx_single_and_multi_hop() -> TestResult {
    // QEMU virt shape: slot 0..1 x INTA..INTB straight to GIC SPIs, level.
    #[rustfmt::skip]
    let direct = build(alloc::vec![gic(), bridge(&[
        0x0000, 0, 0, 1, GIC, 0, 0, 0, 3, 4,
        0x0000, 0, 0, 2, GIC, 0, 0, 0, 4, 4,
        0x0800, 0, 0, 1, GIC, 0, 0, 0, 4, 4,
        0x0800, 0, 0, 2, GIC, 0, 0, 0, 5, 1,
    ])]);
    // Slot 1 (devfn 0x08), INTA: SPI 4, level.
    let Some(irq) = pci_intx(&direct, 0, 0, 0x08, 1) else {
        return TestResult::Fail("a direct host-bridge map must resolve");
    };
    if irq.controller != GIC
        || !is_gic(&direct, irq.controller)
        || gic_spi(&irq) != Some((36, true))
    {
        return TestResult::Fail("direct map must give GIC SPI 4 (INTID 36) level");
    }
    // Slot 1, INTB: an edge SPI is kept edge.
    match pci_intx(&direct, 0, 0, 0x08, 2).as_ref().and_then(gic_spi) {
        Some((37, false)) => {}
        _ => return TestResult::Fail("flags 1 must be an edge SPI"),
    }
    // The bus number is masked off (0x1800 keeps only the slot bits).
    if pci_intx(&direct, 0, 1, 0x00, 1).as_ref().and_then(gic_spi) != Some((35, true)) {
        return TestResult::Fail("interrupt-map-mask must drop the bus number");
    }
    if pci_intx(&direct, 0, 0, 0x10, 1).is_some() || pci_intx(&direct, 0, 0, 0x08, 5).is_some() {
        return TestResult::Fail("an unmapped slot or pin must not resolve");
    }

    // Two hops: the host bridge maps INTx to a router nexus (#address-cells
    // 1, #interrupt-cells 1, its own mask), whose map reaches the GIC.
    let router = Node {
        name: "irq-router@0",
        props: alloc::vec![
            ("#address-cells", cells(&[1])),
            ("#interrupt-cells", cells(&[1])),
            ("interrupt-map-mask", cells(&[0, 0xff])),
            (
                "interrupt-map",
                cells(&[0, 7, GIC, 0, 0, 0, 20, 4, 0, 8, GIC, 0, 0, 0, 21, 1,])
            ),
            ("phandle", cells(&[ROUTER])),
        ],
        children: Vec::new(),
    };
    #[rustfmt::skip]
    let nested = build(alloc::vec![gic(), router, bridge(&[
        0x0000, 0, 0, 1, ROUTER, 0, 7,
        0x0000, 0, 0, 2, ROUTER, 0, 8,
    ])]);
    if pci_intx(&nested, 0, 0, 0x00, 1).as_ref().and_then(gic_spi) != Some((52, true))
        || pci_intx(&nested, 0, 0, 0x00, 2).as_ref().and_then(gic_spi) != Some((53, false))
    {
        return TestResult::Fail("a nested map must be followed to the GIC (of_irq_parse_raw)");
    }
    // A router entry that names a missing specifier ends the walk.
    if pci_intx(&nested, 0, 0, 0x00, 3).is_some() {
        return TestResult::Fail("an unmatched nexus entry must not resolve");
    }
    // A PPI (type 1) or an unknown sense is not an SPI.
    let ppi = super::OfIrq {
        controller: GIC,
        args: [1, 9, 4, 0, 0, 0, 0, 0],
        count: 3,
    };
    if gic_spi(&ppi).is_some() {
        return TestResult::Fail("a PPI specifier is not a PCI INTx SPI");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts",
    smoke_interrupts_of_irq_pci_intx_single_and_multi_hop
);

/// `of_irq_parse_one` and the rest of `of_irq_parse_raw`: `interrupts` with
/// the interrupt parent found by climbing to the root's `interrupt-parent`
/// (`of_irq_find_parent`), `interrupts-extended`, a controller whose
/// `interrupt-map` takes precedence, the XOR mask compare, an unavailable
/// map parent, and a PCI function's own devicetree node
/// (`of_irq_parse_pci`).
fn smoke_interrupts_of_irq_parse_one_and_parent_climbing() -> TestResult {
    use super::{of_irq_parse_one, NodeId};
    const MUX: u32 = 3;
    const OFF: u32 = 4;
    let dev = |name: &'static str, props: Vec<(&'static str, Vec<u8>)>| Node {
        name,
        props,
        children: Vec::new(),
    };
    let soc = Node {
        name: "soc",
        props: alloc::vec![
            ("#address-cells", cells(&[1])),
            ("#size-cells", cells(&[1]))
        ],
        children: alloc::vec![
            // No interrupt-parent anywhere below the root: climb to it.
            dev(
                "uart@1000",
                alloc::vec![
                    ("reg", cells(&[0x1000, 0x100])),
                    ("interrupts", cells(&[0, 9, 4]))
                ]
            ),
            dev(
                "dma@2000",
                alloc::vec![
                    ("reg", cells(&[0x2000, 0x100])),
                    (
                        "interrupts-extended",
                        cells(&[GIC, 0, 10, 4, GIC, 0, 11, 1])
                    ),
                ]
            ),
            // A controller with an interrupt-map: the map wins (not an
            // of_irq_imap_abusers compatible).
            dev(
                "mux@3000",
                alloc::vec![
                    ("interrupt-controller", Vec::new()),
                    ("#interrupt-cells", cells(&[1])),
                    ("#address-cells", cells(&[0])),
                    ("interrupt-map-mask", cells(&[0xf])),
                    (
                        "interrupt-map",
                        cells(&[2, OFF, 0, 0xf2, GIC, 0, 0, 0, 12, 4])
                    ),
                    ("phandle", cells(&[MUX])),
                ]
            ),
            dev(
                "off-intc",
                alloc::vec![
                    ("interrupt-controller", Vec::new()),
                    ("#interrupt-cells", cells(&[1])),
                    ("status", b"disabled\0".to_vec()),
                    ("phandle", cells(&[OFF])),
                ]
            ),
            dev(
                "muxed@4000",
                alloc::vec![
                    ("reg", cells(&[0x4000, 0x100])),
                    ("interrupt-parent", cells(&[MUX])),
                    ("interrupts", cells(&[2])),
                ]
            ),
        ],
    };
    let root_props = alloc::vec![("interrupt-parent", cells(&[GIC]))];
    let blob = build_with_root(root_props, alloc::vec![gic(), soc]);
    let parse = |path: &[&str], index| {
        NodeId::by_path(&blob, path)
            .and_then(|n| of_irq_parse_one(&blob, n, index))
            .as_ref()
            .and_then(gic_spi)
    };
    if parse(&["soc", "uart@1000"], 0) != Some((41, true)) {
        return TestResult::Fail("interrupts must use the root's interrupt-parent");
    }
    if parse(&["soc", "dma@2000"], 1) != Some((43, false))
        || parse(&["soc", "dma@2000"], 0) != Some((42, true))
        || parse(&["soc", "dma@2000"], 2).is_some()
    {
        return TestResult::Fail("interrupts-extended entry index differs from Linux");
    }
    // The mux's first entry targets a disabled controller: skipped; the
    // second (XOR-masked, the entry's high bits outside 0xf) matches.
    if parse(&["soc", "muxed@4000"], 0) != Some((44, true)) {
        return TestResult::Fail("a controller's interrupt-map must take precedence");
    }

    // A PCI function with its own node: of_irq_parse_one(dn, 0) first.
    let fn_node = dev(
        "ethernet@2,0",
        alloc::vec![
            ("reg", cells(&[0x1000, 0, 0, 0, 0])),
            ("interrupts-extended", cells(&[GIC, 0, 30, 4])),
        ],
    );
    let mut b = bridge(&[0x10_0000, 0, 0, 1, GIC, 0, 0, 0, 3, 4]);
    b.children.push(fn_node);
    let pci = build(alloc::vec![gic(), b]);
    if pci_intx(&pci, 0, 0, 0x10, 1).as_ref().and_then(gic_spi) != Some((62, true)) {
        return TestResult::Fail("a PCI function's own node must be parsed first");
    }
    // A function without a node falls back to the host bridge map, whose
    // entry carries bus bits the mask drops (match ^ entry) & mask.
    if pci_intx(&pci, 0, 0, 0x00, 1).as_ref().and_then(gic_spi) != Some((35, true)) {
        return TestResult::Fail("interrupt-map compare is (match ^ entry) & mask");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts",
    smoke_interrupts_of_irq_parse_one_and_parent_climbing
);

/// Raspi4b/BCM2711 shape (tracker #3565): root `interrupt-parent`
/// names the GIC-400, `/soc` inherits it, and the platform devices
/// the Pi lanes merged carry the specifiers their fixtures pin —
/// GENET `<0 157 4> <0 158 4>`, GPIO `<0 113 4> <0 114 4>`, EMMC2
/// `<0 126 4>`, PCIe `<0 148 4>`. `resolve_gic_spi_by_path` must
/// give INTID = 32 + SPI, level. The legacy Arasan host's
/// `<2 30>` under the BCM2835 intc (two cells, not a GIC) must be
/// refused, not misread. A PCIe `interrupt-map` nexus (INTx pin to
/// GIC) must still follow through `pci_intx`.
fn smoke_interrupts_of_irq_raspi4b_gic400_binding() -> TestResult {
    use super::resolve_gic_spi_by_path;
    const INTC: u32 = 5;
    let dev = |name: &'static str, props: Vec<(&'static str, Vec<u8>)>| Node {
        name,
        props,
        children: Vec::new(),
    };
    let gic400 = Node {
        name: "interrupt-controller@40041000",
        props: alloc::vec![
            ("compatible", b"arm,gic-400\0".to_vec()),
            ("interrupt-controller", Vec::new()),
            ("#interrupt-cells", cells(&[3])),
            ("#address-cells", cells(&[2])),
            ("phandle", cells(&[GIC])),
        ],
        children: Vec::new(),
    };
    let legacy = dev(
        "interrupt-controller@7e00b200",
        alloc::vec![
            ("compatible", b"brcm,bcm2836-armctrl-ic\0".to_vec()),
            ("interrupt-controller", Vec::new()),
            ("#interrupt-cells", cells(&[2])),
            ("phandle", cells(&[INTC])),
        ],
    );
    let soc = Node {
        name: "soc",
        props: alloc::vec![
            ("#address-cells", cells(&[1])),
            ("#size-cells", cells(&[1])),
            ("ranges", Vec::new()),
        ],
        children: alloc::vec![
            dev(
                "ethernet@7d580000",
                alloc::vec![("interrupts", cells(&[0, 157, 4, 0, 158, 4]))]
            ),
            dev(
                "gpio@7e200000",
                alloc::vec![("interrupts", cells(&[0, 113, 4, 0, 114, 4]))]
            ),
            dev(
                "mmc@7e340000",
                alloc::vec![("interrupts", cells(&[0, 126, 4]))]
            ),
            dev(
                "mmc@7e300000",
                alloc::vec![
                    ("interrupt-parent", cells(&[INTC])),
                    ("interrupts", cells(&[2, 30])),
                ]
            ),
        ],
    };
    let mut pcie = bridge(&[0x0000, 0, 0, 1, GIC, 0, 0, 0, 111, 4]);
    pcie.name = "pcie@7d500000";
    pcie.props.push(("interrupts", cells(&[0, 148, 4])));
    let root_props = alloc::vec![("interrupt-parent", cells(&[GIC]))];
    let blob = build_with_root(root_props, alloc::vec![gic400, legacy, soc, pcie]);
    let cases: [GicSpiCase; 8] = [
        ("/soc/ethernet@7d580000", 0, Some((189, true))),
        ("/soc/ethernet@7d580000", 1, Some((190, true))),
        ("/soc/gpio@7e200000", 0, Some((145, true))),
        ("/soc/gpio@7e200000", 1, Some((146, true))),
        ("/soc/mmc@7e340000", 0, Some((158, true))),
        ("/pcie@7d500000", 0, Some((180, true))),
        // Legacy two-cell intc specifier: refused, not an SPI.
        ("/soc/mmc@7e300000", 0, None),
        ("/soc/ethernet@7d580000", 2, None),
    ];
    for (path, index, want) in cases {
        if resolve_gic_spi_by_path(&blob, path, index) != want {
            return TestResult::Fail("raspi4b GIC-400 resolution differs from the DT specifiers");
        }
    }
    // INTx through the PCIe node's interrupt-map nexus to the GIC.
    if pci_intx(&blob, 0, 0, 0x00, 1).as_ref().and_then(gic_spi) != Some((143, true)) {
        return TestResult::Fail("PCIe interrupt-map INTx must reach the GIC-400");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_interrupts_of_irq_raspi4b_gic400_binding);
