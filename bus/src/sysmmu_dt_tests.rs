// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixtures for GS201 SysMMU DT discovery (#5735): inventory
//! cross-check, completeness-gated registry, consumer
//! `iommus` resolution and fault-SPI routing over a
//! panther-shaped tree fragment. No silicon.

extern crate alloc;

use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_io::sysmmu::GroupId;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::{
    consumer_iommus, discover, fault_route, registry_from_discovery, ConsumerIommus, Error,
};

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// DPU L0/L1 v8 unit + PCIe CH0 unit + three consumers.
fn panther_fragment(dpu_spi0: u32) -> Vec<u8> {
    let one = be(&[1]);
    let zero = be(&[0]);
    let reg_dpu = be(&[0x1c10_0000, 0x1_0000]);
    let reg_pcie = be(&[0x1186_0000, 0x1_0000]);
    let irq_dpu = be(&[0, dpu_spi0, 4, 0, 0x119, 4]);
    let irq_pcie = be(&[0, 0x196, 4]);
    let ph_dpu = be(&[0x61]);
    let ph_pcie = be(&[0x62]);
    let pd = be(&[0x70, 1]);
    let iommus_dpu = be(&[0x61]);
    let iommus_mixed = be(&[0x61, 0x62]);
    let iommus_unknown = be(&[0x99]);
    build_rooted(
        &[("#address-cells", &one[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "sysmmu@1C100000",
                props: &[
                    ("compatible", b"samsung,sysmmu-v8\0" as &[u8]),
                    ("reg", &reg_dpu[..]),
                    ("interrupts", &irq_dpu[..]),
                    ("#iommu-cells", &zero[..]),
                    ("port-name", b"DPU L0/L1\0" as &[u8]),
                    ("power-domains", &pd[..]),
                    ("phandle", &ph_dpu[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "sysmmu@11860000",
                props: &[
                    ("compatible", b"samsung,pcie-sysmmu\0" as &[u8]),
                    ("reg", &reg_pcie[..]),
                    ("interrupts", &irq_pcie[..]),
                    ("#iommu-cells", &zero[..]),
                    ("port-name", b"PCIe_CH0\0" as &[u8]),
                    ("phandle", &ph_pcie[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "decon@1C200000",
                props: &[("iommus", &iommus_dpu[..])],
                children: &[],
            },
            TreeNode {
                name: "mixed@0",
                props: &[("iommus", &iommus_mixed[..])],
                children: &[],
            },
            TreeNode {
                name: "lost@0",
                props: &[("iommus", &iommus_unknown[..])],
                children: &[],
            },
        ],
    )
}

fn smoke_sysmmu_dt_discovery() -> TestResult {
    let blob = panther_fragment(0x118);
    let discovery = match discover(&blob) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("fragment discovery refused"),
    };
    if discovery.units.len() != 2 || !discovery.unknown_bases.is_empty() {
        return TestResult::Fail("discovered unit set wrong");
    }
    // 31 inventory units, 2 described: 29 missing, incomplete,
    // and the registry refuses partial knowledge.
    if discovery.missing.len() != 29 || discovery.is_complete() {
        return TestResult::Fail("missing-unit accounting wrong");
    }
    match registry_from_discovery(&discovery) {
        Err(Error::IncompleteDiscovery {
            discovered: 2,
            unknown: 0,
        }) => {}
        _ => return TestResult::Fail("partial discovery built a registry"),
    }
    let dpu = &discovery.units[0];
    if dpu.base != 0x1c10_0000 || !dpu.has_power_domain || dpu.spis != [0x118, 0x119] {
        return TestResult::Fail("dpu unit decode wrong");
    }
    // Consumer resolution: group, mixed refusal, unknown refusal.
    if consumer_iommus(&blob, &discovery, "/decon@1C200000")
        != Ok(ConsumerIommus::Group(GroupId::Dpu))
    {
        return TestResult::Fail("decon iommus did not resolve to DPU group");
    }
    if consumer_iommus(&blob, &discovery, "/mixed@0") != Err(Error::MixedGroups) {
        return TestResult::Fail("mixed-group iommus accepted");
    }
    if consumer_iommus(&blob, &discovery, "/lost@0") != Err(Error::UnknownIommuPhandle) {
        return TestResult::Fail("unknown iommus phandle accepted");
    }
    if consumer_iommus(&blob, &discovery, "/sysmmu@1C100000") != Err(Error::NoIommus) {
        return TestResult::Fail("unit without iommus resolved as consumer");
    }
    // Fault routing: both v8 SPIs to the unit, PCIe SPI to its
    // unit, unclaimed SPI nowhere.
    match fault_route(0x119) {
        Some(u) if u.base == 0x1c10_0000 => {}
        _ => return TestResult::Fail("dpu fault spi misrouted"),
    }
    match fault_route(0x196) {
        Some(u) if u.pcie_channel == Some(0) => {}
        _ => return TestResult::Fail("pcie fault spi misrouted"),
    }
    if fault_route(0x3ff).is_some() {
        return TestResult::Fail("unclaimed spi routed");
    }
    // Inventory disagreement fails discovery closed.
    let lying = panther_fragment(0x117);
    if discover(&lying) != Err(Error::InventoryMismatch) {
        return TestResult::Fail("spi/inventory mismatch accepted");
    }
    TestResult::Pass
}
kernel_test_in!("bus/sysmmu-dt", smoke_sysmmu_dt_discovery);

/// Two-unit fragment with one knob turned per refusal case:
/// PCIe phandle/SPI, DPU power-domain presence, and an optional
/// extra v8 unit at `extra_base` (duplicate or unknown base).
fn variant_fragment(
    pcie_phandle: u32,
    pcie_spi: u32,
    dpu_power_domain: bool,
    extra_base: Option<u32>,
) -> Vec<u8> {
    let one = be(&[1]);
    let zero = be(&[0]);
    let reg_dpu = be(&[0x1c10_0000, 0x1_0000]);
    let reg_pcie = be(&[0x1186_0000, 0x1_0000]);
    let reg_extra = be(&[extra_base.unwrap_or(0), 0x1_0000]);
    let irq_dpu = be(&[0, 0x118, 4, 0, 0x119, 4]);
    let irq_pcie = be(&[0, pcie_spi, 4]);
    let irq_extra = be(&[0, 0x300, 4, 0, 0x301, 4]);
    let ph_dpu = be(&[0x61]);
    let ph_pcie = be(&[pcie_phandle]);
    let ph_extra = be(&[0x63]);
    let pd = be(&[0x70, 1]);
    let mut dpu_props: Vec<(&str, &[u8])> = alloc::vec![
        ("compatible", b"samsung,sysmmu-v8\0" as &[u8]),
        ("reg", &reg_dpu[..]),
        ("interrupts", &irq_dpu[..]),
        ("#iommu-cells", &zero[..]),
        ("port-name", b"DPU L0/L1\0" as &[u8]),
        ("phandle", &ph_dpu[..]),
    ];
    if dpu_power_domain {
        dpu_props.push(("power-domains", &pd[..]));
    }
    let pcie_props: Vec<(&str, &[u8])> = alloc::vec![
        ("compatible", b"samsung,pcie-sysmmu\0" as &[u8]),
        ("reg", &reg_pcie[..]),
        ("interrupts", &irq_pcie[..]),
        ("#iommu-cells", &zero[..]),
        ("port-name", b"PCIe_CH0\0" as &[u8]),
        ("phandle", &ph_pcie[..]),
    ];
    let extra_props: Vec<(&str, &[u8])> = alloc::vec![
        ("compatible", b"samsung,sysmmu-v8\0" as &[u8]),
        ("reg", &reg_extra[..]),
        ("interrupts", &irq_extra[..]),
        ("#iommu-cells", &zero[..]),
        ("port-name", b"EXTRA\0" as &[u8]),
        ("phandle", &ph_extra[..]),
    ];
    let mut nodes = alloc::vec![
        TreeNode {
            name: "sysmmu@1C100000",
            props: &dpu_props,
            children: &[],
        },
        TreeNode {
            name: "sysmmu@11860000",
            props: &pcie_props,
            children: &[],
        },
    ];
    if extra_base.is_some() {
        nodes.push(TreeNode {
            name: "sysmmu@extra",
            props: &extra_props,
            children: &[],
        });
    }
    build_rooted(
        &[("#address-cells", &one[..]), ("#size-cells", &one[..])],
        &nodes,
    )
}

fn smoke_sysmmu_dt_inventory_validation() -> TestResult {
    // Baseline variant is accepted (knobs at inventory values).
    if discover(&variant_fragment(0x62, 0x196, true, None)).is_err() {
        return TestResult::Fail("baseline variant refused");
    }
    // Duplicate base refuses discovery outright.
    if discover(&variant_fragment(0x62, 0x196, true, Some(0x1c10_0000)))
        != Err(Error::DuplicateUnit)
    {
        return TestResult::Fail("duplicate base accepted");
    }
    // Duplicate phandle: consumer iommus would be ambiguous.
    if discover(&variant_fragment(0x61, 0x196, true, None)) != Err(Error::DuplicatePhandle) {
        return TestResult::Fail("duplicate phandle accepted");
    }
    // SPI shared with the DPU unit: fault routing ambiguous.
    // (Checked before inventory mismatch, so this is exact.)
    if discover(&variant_fragment(0x62, 0x118, true, None)) != Err(Error::DuplicateSpi) {
        return TestResult::Fail("duplicate spi accepted");
    }
    // Inventory says DPU has a power domain; DT omitting it is a
    // mismatch, not a detail to wave through.
    if discover(&variant_fragment(0x62, 0x196, false, None)) != Err(Error::InventoryMismatch) {
        return TestResult::Fail("power-domain mismatch accepted");
    }
    // Unknown base is reported by name and blocks the registry:
    // a unit nobody blocks may still be translating.
    let blob = variant_fragment(0x62, 0x196, true, Some(0x1fff_0000));
    let discovery = match discover(&blob) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("unknown-base discovery refused outright"),
    };
    if discovery.unknown_bases != [0x1fff_0000] || discovery.is_complete() {
        return TestResult::Fail("unknown base not reported");
    }
    match registry_from_discovery(&discovery) {
        Err(Error::IncompleteDiscovery {
            discovered: 3,
            unknown: 1,
        }) => {}
        _ => return TestResult::Fail("unknown unit built a registry"),
    }
    TestResult::Pass
}
kernel_test_in!("bus/sysmmu-dt", smoke_sysmmu_dt_inventory_validation);
