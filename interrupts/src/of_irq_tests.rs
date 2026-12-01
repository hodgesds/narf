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
    let mut s = Vec::new();
    let mut strings = Vec::new();
    emit(
        &mut s,
        &mut strings,
        &Node {
            name: "",
            props: Vec::new(),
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
