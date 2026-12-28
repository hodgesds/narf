// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Follows Linux arch/x86/pci/acpi.c (pci_acpi_scan_root: the host bridge's
// node from acpi_get_node), arch/x86/include/asm/pci.h (__pcibus_to_node:
// the root's sysdata node, shared by every bus below it) and
// include/linux/device.h (dev_to_node), at ~/git/linux ecd997b0189a.

//! NUMA node of PCI devices: Linux `pcibus_to_node` / `dev_to_node`.
//!
//! A PCI function belongs to the node of its host bridge: the ACPI scan
//! reads the `_PXM` of each PCI root (`pci_acpi_scan_root` →
//! `acpi_get_node`), the platform glue translates it through SRAT and
//! publishes it here per root bus ([`set_pci_root_node`]), and every bus
//! below that root inherits it (x86 `__pcibus_to_node` reads the root's
//! `pci_sysdata`). Without SRAT, `_PXM`, or on a non-PCI device the node is
//! `NUMA_NO_NODE` (`None`).
//!
//! LINUX-GAP: x86 `x86_pci_root_bus_node` (the AMD northbridge bus-range
//! fallback when `_PXM` is absent) is not implemented.

use narf_lib::sync::IrqSafeSpinLock;

use crate::device::{BusDevice, BusKind};

/// `(segment, root bus, node)` of each PCI root with a node.
static ROOT_NODES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u16, u8, u32)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Record the node of the host bridge whose root bus is `segment:bus`
/// (`pci_acpi_scan_root`'s `sd->node`); `None` is `NUMA_NO_NODE`.
pub fn set_pci_root_node(segment: u16, bus: u8, node: Option<u32>) {
    let mut roots = ROOT_NODES.lock();
    roots.retain(|&(s, b, _)| (s, b) != (segment, bus));
    if let Some(node) = node {
        roots.push((segment, bus, node));
    }
}

/// `pcibus_to_node(bus)` of root bus `segment:bus`.
pub fn pcibus_to_node(segment: u16, bus: u8) -> Option<u32> {
    ROOT_NODES
        .lock()
        .iter()
        .find(|&&(s, b, _)| (s, b) == (segment, bus))
        .map(|&(_, _, n)| n)
}

/// The root bus above PCI function `device`: the bus of the topmost
/// function on its upstream-bridge chain.
fn root_bus(device: &BusDevice) -> Option<(u16, u8)> {
    let mut top = *device;
    // Bounded like `devfn_path`: a cyclic bridge chain cannot hang.
    for _ in 0..256 {
        match crate::pci::upstream_bridge(&top) {
            Some(up) => top = up,
            None => break,
        }
    }
    match top.kind {
        BusKind::Pcie { addr, .. } => Some((addr.segment, addr.bus)),
        _ => None,
    }
}

/// `dev_to_node(&pdev->dev)`: the node of the host bridge `device` sits
/// under (`pcibus_to_node(pdev->bus)`); `None` is `NUMA_NO_NODE`.
pub fn dev_to_node(device: &BusDevice) -> Option<u32> {
    let (segment, bus) = root_bus(device)?;
    pcibus_to_node(segment, bus)
}

fn smoke_bus_numa_root_node_is_inherited() -> narf_kernel_test::TestResult {
    use crate::addr::{BusAddr, PcieAddr};
    use crate::device::DeviceId;
    use narf_kernel_test::TestResult;
    use narf_memory::PhysAddr;
    // A segment no machine here has: nothing is registered on it, so the
    // function is its own root-bus function.
    let (seg, bus) = (0xfffe, 0x40);
    let addr = PcieAddr::new(seg, bus, 3, 1);
    let dev = BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor: 0,
            device: 0,
            class: 0,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: PhysAddr::new(0),
        },
    };
    if dev_to_node(&dev).is_some() {
        return TestResult::Fail("a root without _PXM is NUMA_NO_NODE");
    }
    set_pci_root_node(seg, bus, Some(1));
    set_pci_root_node(seg, bus + 1, Some(0));
    let r = (dev_to_node(&dev), pcibus_to_node(seg, bus + 1));
    set_pci_root_node(seg, bus, Some(3));
    let replaced = dev_to_node(&dev);
    set_pci_root_node(seg, bus, None);
    set_pci_root_node(seg, bus + 1, None);
    if r != (Some(1), Some(0)) || replaced != Some(3) {
        return TestResult::Fail("pcibus_to_node must name the root's node");
    }
    if dev_to_node(&dev).is_some() || pcibus_to_node(seg, bus + 1).is_some() {
        return TestResult::Fail("a cleared root must be NUMA_NO_NODE again");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("bus/numa", smoke_bus_numa_root_node_is_inherited);

/// Sparse ACPI proximity domains (for example 16/17) need a dense node id
/// before any mask-indexed table touches them (audit defect 1). Admission
/// refuses empty domains and capacity overflow, and reuses an existing
/// mapping so hotplug re-scans are idempotent rather than renumbering live
/// nodes.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProximityRemapInput {
    /// proximity domain.
    pub proximity_domain: u32,
    /// dense id.
    pub dense_id: u32,
    /// max nodes.
    pub max_nodes: u32,
    /// already mapped.
    pub already_mapped: bool,
    /// has memory.
    pub has_memory: bool,
    /// has cpus.
    pub has_cpus: bool,
}

/// Outcome of the proximity-domain dense remap admission core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProximityRemapDecision {
    /// AssignDense.
    AssignDense,
    /// ReuseExisting.
    ReuseExisting,
    /// RefuseCapacity.
    RefuseCapacity,
    /// RefuseEmptyDomain.
    RefuseEmptyDomain,
}

/// Decide the numa proximity remap outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_proximity_remap(input: ProximityRemapInput) -> ProximityRemapDecision {
    if input.already_mapped {
        return ProximityRemapDecision::ReuseExisting;
    }
    if input.dense_id >= input.max_nodes {
        return ProximityRemapDecision::RefuseCapacity;
    }
    if !input.has_memory && !input.has_cpus {
        return ProximityRemapDecision::RefuseEmptyDomain;
    }
    ProximityRemapDecision::AssignDense
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn proximity_remap_decision_code(decision: ProximityRemapDecision) -> u32 {
    match decision {
        ProximityRemapDecision::AssignDense => 0,
        ProximityRemapDecision::ReuseExisting => 1,
        ProximityRemapDecision::RefuseCapacity => 2,
        ProximityRemapDecision::RefuseEmptyDomain => 3,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn proximity_remap_is_refusal(decision: ProximityRemapDecision) -> bool {
    matches!(
        decision,
        ProximityRemapDecision::RefuseCapacity | ProximityRemapDecision::RefuseEmptyDomain
    )
}

#[cfg(feature = "kernel-test")]
mod proximity_remap_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_proximity_remap_wave3700() -> TestResult {
        if decide_proximity_remap(ProximityRemapInput {
            proximity_domain: 16,
            dense_id: 0,
            max_nodes: 16,
            already_mapped: true,
            has_memory: true,
            has_cpus: false,
        }) != ProximityRemapDecision::ReuseExisting
        {
            return TestResult::Fail("numa-proximity-remap decision wrong");
        }
        if decide_proximity_remap(ProximityRemapInput {
            proximity_domain: 16,
            dense_id: 16,
            max_nodes: 16,
            already_mapped: false,
            has_memory: true,
            has_cpus: false,
        }) != ProximityRemapDecision::RefuseCapacity
        {
            return TestResult::Fail("numa-proximity-remap decision wrong");
        }
        if decide_proximity_remap(ProximityRemapInput {
            proximity_domain: 17,
            dense_id: 1,
            max_nodes: 16,
            already_mapped: false,
            has_memory: false,
            has_cpus: false,
        }) != ProximityRemapDecision::RefuseEmptyDomain
        {
            return TestResult::Fail("numa-proximity-remap decision wrong");
        }
        if decide_proximity_remap(ProximityRemapInput {
            proximity_domain: 17,
            dense_id: 1,
            max_nodes: 16,
            already_mapped: false,
            has_memory: true,
            has_cpus: true,
        }) != ProximityRemapDecision::AssignDense
        {
            return TestResult::Fail("numa-proximity-remap decision wrong");
        }
        if proximity_remap_decision_code(ProximityRemapDecision::AssignDense) != 0 {
            return TestResult::Fail("numa-proximity-remap decision code wrong");
        }
        if !proximity_remap_is_refusal(ProximityRemapDecision::RefuseCapacity) {
            return TestResult::Fail("numa-proximity-remap refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/src", smoke_proximity_remap_wave3700);
}
