// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IOMMU groups of PCI functions (`/sys/kernel/iommu_groups/`, the
//! per-function `iommu_group` link).
//!
//! Linux: `pci_device_group`, `get_pci_alias_group`,
//! `get_pci_function_alias_group`, `iommu_group_alloc` (lowest free id
//! from an IDA), `iommu_group_show_type`, `iommu_group_show_resv_regions`
//! and `iommu_insert_resv_region` (`drivers/iommu/iommu.c`),
//! `pci_for_each_dma_alias`, `pci_acs_enabled`, `pci_acs_path_enabled`,
//! `pci_acs_flags_enabled` (`drivers/pci/search.c`, `drivers/pci/pci.c`),
//! and the vendor `get_resv_regions` (`amd_iommu_get_resv_regions`,
//! `intel_iommu_get_resv_regions`).
//!
//! Groups exist while an IOMMU translates DMA: NARF's
//! [`narf_io::iommu::IommuMode::PerDomain`]. In identity mode NARF leaves
//! the IOMMU hardware as firmware configured it and isolates nothing, which
//! is Linux with the IOMMU driver off — no groups, an empty
//! `iommu_groups/` directory.

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::BusDevice;
use crate::pci_cfg::{self, port_type};

/// `REQ_ACS_FLAGS`: Source Validation, P2P Request Redirect, P2P
/// Completion Redirect, Upstream Forwarding.
const REQ_ACS_FLAGS: u16 = 0x0001 | 0x0004 | 0x0008 | 0x0010;
/// `PCI_ACS_EC`: P2P Egress Control (never assumed hard-wired).
const ACS_EC: u16 = 0x0020;

static GROUPS: IrqSafeSpinLock<Option<narf_lib::tcb_arena::TcbVec<(BusAddr, u32)>>> =
    IrqSafeSpinLock::new(None);

/// Whether the platform has IOMMU groups (see module doc).
pub fn groups_active() -> bool {
    narf_io::iommu::mode() == narf_io::iommu::IommuMode::PerDomain
}

/// `pci_acs_flags_enabled`: features the ACS capability lacks are
/// hard-wired enabled, except Egress Control.
fn acs_flags_enabled(d: &BusDevice, flags: u16) -> bool {
    let Some(ctrl) = crate::pci_cap_ext::acs_control(d) else {
        return false;
    };
    let cap = crate::pci_cap_ext::acs_capability(d).unwrap_or(0);
    let flags = flags & (cap | ACS_EC);
    ctrl & flags == flags
}

/// `pci_acs_enabled`.
// LINUX-GAP: `pci_dev_specific_acs_enabled` quirks (chipset root ports
// whose isolation is known without an ACS capability) are not applied;
// such ports group their children more coarsely than Linux does.
fn acs_enabled(d: &BusDevice, flags: u16) -> bool {
    let Some(ty) = pci_cfg::pcie_type(d) else {
        return false;
    };
    match ty {
        port_type::PCIE_BRIDGE | port_type::PCI_BRIDGE | port_type::RC_EC => false,
        port_type::DOWNSTREAM | port_type::ROOT_PORT => acs_flags_enabled(d, flags),
        port_type::ENDPOINT | port_type::UPSTREAM | port_type::LEG_END | port_type::RC_END => {
            if crate::pci::is_multifunction(d) {
                acs_flags_enabled(d, flags)
            } else {
                true
            }
        }
        _ => true,
    }
}

/// `pci_acs_path_enabled(start, NULL, flags)`: `start` and every bridge
/// above it up to the root bus.
fn acs_path_enabled(start: &BusDevice, flags: u16) -> bool {
    let mut d = *start;
    for _ in 0..256 {
        if !acs_enabled(&d, flags) {
            return false;
        }
        match crate::pci::upstream_bridge(&d) {
            Some(parent) => d = parent,
            None => return true,
        }
    }
    false
}

/// `pci_for_each_dma_alias` reduced to its last alias: the topmost
/// conventional-PCI / PCIe-to-PCI bridge above `d` (the requester every
/// function behind it is seen as), else `d`.
// LINUX-GAP: `dma_alias_mask` quirks (functions that also issue DMA with
// another requester ID) are not modelled.
fn dma_alias_root(d: &BusDevice) -> BusDevice {
    let mut result = *d;
    let mut cur = *d;
    for _ in 0..256 {
        let Some(bridge) = crate::pci::upstream_bridge(&cur) else {
            break;
        };
        match pci_cfg::pcie_type(&bridge) {
            Some(port_type::ROOT_PORT | port_type::UPSTREAM | port_type::DOWNSTREAM) => {}
            // PCI_EXP_TYPE_PCI_BRIDGE, PCI_EXP_TYPE_PCIE_BRIDGE and
            // conventional bridges all alias their secondary side.
            _ => result = bridge,
        }
        cur = bridge;
    }
    result
}

fn group_of(groups: &[(BusAddr, u32)], addr: BusAddr) -> Option<u32> {
    groups.iter().find(|(a, _)| *a == addr).map(|(_, g)| *g)
}

/// `get_pci_function_alias_group`: a group of a non-ACS-isolated sibling
/// function of a multifunction device.
fn function_alias_group(groups: &[(BusAddr, u32)], d: &BusDevice) -> Option<u32> {
    if !crate::pci::is_multifunction(d) || acs_enabled(d, REQ_ACS_FLAGS) {
        return None;
    }
    let a = pci_cfg::pcie_addr(d)?;
    crate::registry::devices().into_iter().find_map(|t| {
        let ta = pci_cfg::pcie_addr(&t)?;
        if ta == a
            || ta.segment != a.segment
            || ta.bus != a.bus
            || ta.device != a.device
            || acs_enabled(&t, REQ_ACS_FLAGS)
        {
            return None;
        }
        group_of(groups, t.addr)
    })
}

/// `iommu_group_alloc`: the lowest id no group uses (`ida_alloc`).
fn alloc_id(groups: &[(BusAddr, u32)]) -> u32 {
    let mut id = 0;
    while groups.iter().any(|(_, g)| *g == id) {
        id += 1;
    }
    id
}

/// The SMMU StreamID firmware assigns `d`, when it assigns one.
/// Only segment 0 has a 16-bit requester ID.
fn stream_id(d: &BusDevice) -> Option<u32> {
    let a = pci_cfg::pcie_addr(d)?;
    if a.segment != 0 {
        return None;
    }
    narf_io::smmuv3::sid_for(narf_io::iommu::Bdf::new(a.bus, a.device, a.function))
}

/// `pci_device_group` for one function against the groups assigned so far.
fn device_group(groups: &[(BusAddr, u32)], d: &BusDevice) -> u32 {
    // Requesters firmware maps onto one SMMU StreamID are
    // indistinguishable to the IOMMU (Linux groups them likewise:
    // one `iommu_fwspec` stream, one group). They must share the
    // default domain, or the second attach would have to overwrite
    // the shared STE — the backend now refuses that, so grouping
    // is what makes shared-SID devices usable at all.
    if let Some(sid) = stream_id(d) {
        let devices = crate::registry::devices();
        for (addr, id) in groups {
            if let Some(other) = devices.iter().find(|t| t.addr == *addr) {
                if stream_id(other) == Some(sid) {
                    return *id;
                }
            }
        }
    }
    // The DMA alias chain: an alias already in a group decides.
    let mut pdev = dma_alias_root(d);
    if let Some(g) = group_of(groups, pdev.addr) {
        return g;
    }
    // Up to the first ACS-isolated bridge.
    for _ in 0..256 {
        let Some(bridge) = crate::pci::upstream_bridge(&pdev) else {
            break;
        };
        if acs_path_enabled(&bridge, REQ_ACS_FLAGS) {
            break;
        }
        pdev = bridge;
        if let Some(g) = group_of(groups, pdev.addr) {
            return g;
        }
    }
    if let Some(g) = group_of(groups, pdev.addr) {
        return g;
    }
    if let Some(g) = function_alias_group(groups, &pdev) {
        return g;
    }
    alloc_id(groups)
}

/// Push one assignment down to `narf_io`, whose default domains are
/// group-keyed (#4016). Segment != 0 has no 16-bit requester ID and
/// is refused on the DMA path already, so it is not registered.
fn sync_member(addr: BusAddr, group: u32) {
    if let BusAddr::Pcie(a) = addr {
        if a.segment == 0 {
            narf_io::iommu::register_group_member(
                narf_io::iommu::Bdf::new(a.bus, a.device, a.function),
                group,
            );
        }
    }
}

fn ensure(
    g: &mut Option<narf_lib::tcb_arena::TcbVec<(BusAddr, u32)>>,
) -> &mut narf_lib::tcb_arena::TcbVec<(BusAddr, u32)> {
    g.get_or_insert_with(|| {
        let mut groups = narf_lib::tcb_arena::TcbVec::new();
        for d in crate::registry::devices() {
            if pci_cfg::pcie_addr(&d).is_none() {
                continue;
            }
            let id = device_group(&groups, &d);
            groups.push((d.addr, id));
        }
        for (addr, id) in &groups {
            sync_member(*addr, *id);
        }
        groups
    })
}

/// The function's group id, `None` without IOMMU groups.
pub fn group_id(d: &BusDevice) -> Option<u32> {
    if !groups_active() {
        return None;
    }
    let mut g = GROUPS.lock();
    let groups = ensure(&mut g);
    group_of(groups, d.addr)
}

/// Every group id with its member functions, ascending.
pub fn groups() -> Vec<(u32, Vec<BusDevice>)> {
    if !groups_active() {
        return Vec::new();
    }
    let assignment = {
        let mut g = GROUPS.lock();
        ensure(&mut g).clone()
    };
    let devices = crate::registry::devices();
    let mut out: Vec<(u32, Vec<BusDevice>)> = Vec::new();
    for (addr, id) in assignment {
        let Some(d) = devices.iter().find(|d| d.addr == addr) else {
            continue;
        };
        match out.iter_mut().find(|(g, _)| *g == id) {
            Some((_, members)) => members.push(*d),
            None => out.push((id, alloc::vec![*d])),
        }
    }
    out.sort_by_key(|(g, _)| *g);
    out
}

/// A function joined the bus (rescan): give it a group.
pub(crate) fn add_device(d: &BusDevice) {
    if pci_cfg::pcie_addr(d).is_none() {
        return;
    }
    let mut g = GROUPS.lock();
    let Some(groups) = g.as_mut() else {
        return;
    };
    if group_of(groups, d.addr).is_none() {
        let id = device_group(groups, d);
        groups.push((d.addr, id));
        sync_member(d.addr, id);
    }
}

/// A function left the bus; its group id is freed with the last member.
pub(crate) fn remove_device(addr: BusAddr) {
    if let Some(groups) = GROUPS.lock().as_mut() {
        groups.retain(|(a, _)| *a != addr);
    }
    if let BusAddr::Pcie(a) = addr {
        if a.segment == 0 {
            narf_io::iommu::unregister_group_member(narf_io::iommu::Bdf::new(
                a.bus, a.device, a.function,
            ));
        }
    }
}

/// `iommu_group_show_type`: the default domain's type. Per-domain mode
/// gives every function a translated `IOMMU_DOMAIN_DMA` domain with
/// synchronous invalidation ("DMA", not the flush-queue "DMA-FQ").
pub fn type_show() -> &'static str {
    match narf_io::iommu::mode() {
        narf_io::iommu::IommuMode::PerDomain => "DMA",
        narf_io::iommu::IommuMode::Identity => "identity",
        narf_io::iommu::IommuMode::Blocked => "blocked",
        narf_io::iommu::IommuMode::Disabled => "unknown",
    }
}

/// `iommu_group_store_type`: `-EPERM` while a member has a driver; the
/// current type (or `auto`, which is it) is accepted unchanged.
// LINUX-GAP: NARF cannot switch a group between translated and identity
// domains at runtime; "identity" and "DMA-FQ" are -EINVAL.
pub fn type_store(members: &[BusDevice], buf: &[u8]) -> Result<(), crate::PciOpError> {
    let text = core::str::from_utf8(buf).map_err(|_| crate::PciOpError::Invalid)?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    if !matches!(text, "identity" | "DMA" | "DMA-FQ" | "auto") {
        return Err(crate::PciOpError::Invalid);
    }
    if members.is_empty()
        || members
            .iter()
            .any(|d| crate::pci_driver_core::bound_driver(d.addr).is_some())
    {
        return Err(crate::PciOpError::Permission);
    }
    if text == type_show() || text == "auto" {
        Ok(())
    } else {
        Err(crate::PciOpError::Invalid)
    }
}

/// `enum iommu_resv_type` order as `iommu_insert_resv_region` compares it.
// NARF has no aarch64 IOMMU backend (SMMU), so only x86 adds the MSI and
// HyperTransport windows.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
enum ResvType {
    Direct,
    Reserved,
    Msi,
}

impl ResvType {
    fn name(self) -> &'static str {
        match self {
            ResvType::Direct => "direct",
            ResvType::Reserved => "reserved",
            ResvType::Msi => "msi",
        }
    }
}

/// `iommu_insert_resv_region`: keep the list sorted by start (then type)
/// and merge overlapping or adjacent regions of the same type.
fn insert(list: &mut Vec<(u64, u64, ResvType)>, start: u64, end: u64, ty: ResvType) {
    list.push((start, end, ty));
    list.sort_by(|a, b| a.0.cmp(&b.0).then(a.2.cmp(&b.2)));
    let mut merged: Vec<(u64, u64, ResvType)> = Vec::new();
    for (s, e, t) in list.drain(..) {
        if let Some(top) = merged.iter_mut().rev().find(|m| m.2 == t) {
            if s <= top.1.saturating_add(1) && s >= top.0 {
                top.1 = top.1.max(e);
                continue;
            }
        }
        merged.push((s, e, t));
    }
    merged.sort_by(|a, b| a.0.cmp(&b.0).then(a.2.cmp(&b.2)));
    *list = merged;
}

/// `iommu_group_show_resv_regions`: `"0x%016llx 0x%016llx %s\n"` per
/// region of the group's members — the backend's identity (unity / RMRR / RMR)
/// ranges as "direct", the page of the interrupt doorbell as "msi", what a virtio IOMMU says of its endpoints as "msi" or
/// "reserved", the x86 interrupt window as "msi", and on AMD-Vi the
/// HyperTransport window as "reserved".
pub fn reserved_regions(members: &[BusDevice]) -> String {
    let mut list: Vec<(u64, u64, ResvType)> = Vec::new();
    if let Some(hw) = narf_io::iommu::backend() {
        for d in members {
            let Some(bdf) = crate::pci::requester_id(d) else {
                continue;
            };
            for m in hw.direct_mappings(narf_io::iommu::Bdf(bdf)) {
                // The doorbell of the interrupts is Linux's software-mapped
                // window, which it calls "msi" too.
                let ty = if narf_io::iommu::msi_page() == Some(m) {
                    ResvType::Msi
                } else {
                    ResvType::Direct
                };
                if m.end > m.start {
                    insert(&mut list, m.start, m.end - 1, ty);
                }
            }
            for range in hw
                .reserved_ranges(narf_io::iommu::Bdf(bdf))
                .unwrap_or_default()
            {
                let ty = if range.msi {
                    ResvType::Msi
                } else {
                    ResvType::Reserved
                };
                insert(&mut list, range.start, range.last, ty);
            }
            #[cfg(target_arch = "x86_64")]
            {
                insert(&mut list, 0xfee0_0000, 0xfeef_ffff, ResvType::Msi);
                if hw.format() == narf_io::iommu::PageTableFormat::AmdV1 {
                    insert(
                        &mut list,
                        0xfd_0000_0000,
                        0xff_ffff_ffff,
                        ResvType::Reserved,
                    );
                }
            }
        }
    }
    let mut out = String::new();
    for (s, e, t) in list {
        out.push_str(&alloc::format!("0x{s:016x} 0x{e:016x} {}\n", t.name()));
    }
    out
}
