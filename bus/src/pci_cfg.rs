// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Crate-internal config-space accessors for registered PCI functions.
//!
//! The sysfs-facing PCI state (`pci_link`, `pci_reset`, `iommu_group`,
//! `vgaarb`, `pci_slot`, …) reads fabric metadata of functions the caller
//! holds no capability for, exactly as [`crate::pci::upstream_bridge`] and
//! [`crate::pci_cap_ext`]'s `acs_control` do. Every access goes through the
//! ECAM mapping [`crate::ecam`] owns; an unmapped window reads as `None`
//! (never as a fabricated all-ones value) and writes to it are dropped.
//! `narf_arch::mmio` brackets each access with the compiler fences the
//! config-space rule requires.
//!
//! Linux: `pci_read_config_{byte,word,dword}` / `pcie_capability_read_*`
//! (`drivers/pci/access.c`).

use crate::device::{BusDevice, BusKind};

/// PCI Express capability ID (`PCI_CAP_ID_EXP`).
pub(crate) const CAP_ID_EXP: u8 = 0x10;
/// Power Management capability ID (`PCI_CAP_ID_PM`).
pub(crate) const CAP_ID_PM: u8 = 0x01;
/// Advanced Features capability ID (`PCI_CAP_ID_AF`).
pub(crate) const CAP_ID_AF: u8 = 0x13;

/// PCIe capability register offsets (`PCI_EXP_*`).
pub(crate) mod exp {
    pub const FLAGS: u64 = 0x02;
    pub const DEVCAP: u64 = 0x04;
    pub const DEVCTL: u64 = 0x08;
    pub const DEVSTA: u64 = 0x0a;
    pub const LNKCAP: u64 = 0x0c;
    pub const LNKCTL: u64 = 0x10;
    pub const LNKSTA: u64 = 0x12;
    pub const SLTCAP: u64 = 0x14;
    pub const SLTCTL: u64 = 0x18;
    pub const SLTSTA: u64 = 0x1a;
    pub const RTCTL: u64 = 0x1c;
    pub const RTSTA: u64 = 0x20;
    pub const DEVCAP2: u64 = 0x24;
    pub const DEVCTL2: u64 = 0x28;
    pub const LNKCAP2: u64 = 0x2c;
    pub const LNKCTL2: u64 = 0x30;
    pub const SLTCTL2: u64 = 0x38;

    /// `PCI_EXP_FLAGS_SLOT`: Slot Implemented.
    pub const FLAGS_SLOT: u16 = 0x0100;
    /// `PCI_EXP_DEVCAP_FLR`.
    pub const DEVCAP_FLR: u32 = 1 << 28;
    /// `PCI_EXP_DEVCTL_BCR_FLR`.
    pub const DEVCTL_BCR_FLR: u16 = 0x8000;
    /// `PCI_EXP_DEVCAP2_LTR`: Latency Tolerance Reporting supported.
    pub const DEVCAP2_LTR: u32 = 0x0000_0800;
    /// `PCI_EXP_DEVCTL2_LTR_EN`.
    pub const DEVCTL2_LTR_EN: u16 = 0x0400;
    /// `PCI_EXP_DEVSTA_TRPND`: Transactions Pending.
    pub const DEVSTA_TRPND: u16 = 0x0020;
    /// `PCI_EXP_SLTCAP_HPC`: Hot-Plug Capable.
    pub const SLTCAP_HPC: u32 = 0x0000_0040;
    /// `PCI_EXP_SLTCAP_PSN`: Physical Slot Number.
    pub const SLTCAP_PSN: u32 = 0xfff8_0000;
}

/// PCIe Device/Port Type values (`PCI_EXP_TYPE_*`).
pub(crate) mod port_type {
    pub const ENDPOINT: u8 = 0x0;
    pub const LEG_END: u8 = 0x1;
    pub const ROOT_PORT: u8 = 0x4;
    pub const UPSTREAM: u8 = 0x5;
    pub const DOWNSTREAM: u8 = 0x6;
    pub const PCI_BRIDGE: u8 = 0x7;
    pub const PCIE_BRIDGE: u8 = 0x8;
    pub const RC_END: u8 = 0x9;
    pub const RC_EC: u8 = 0xa;
}

fn ptr(device: &BusDevice, off: u64) -> Option<u64> {
    let BusKind::Pcie { cfg_phys, .. } = device.kind else {
        return None;
    };
    if off >= 4096 {
        return None;
    }
    crate::ecam::ptr_for(cfg_phys, off).map(|p| p as u64)
}

pub(crate) fn read8(device: &BusDevice, off: u64) -> Option<u8> {
    let va = ptr(device, off)?;
    // SAFETY: `va` is inside the function's mapped 4 KiB ECAM window.
    Some(unsafe { narf_arch::mmio::read8(va) })
}

pub(crate) fn read16(device: &BusDevice, off: u64) -> Option<u16> {
    if off & 1 != 0 {
        return None;
    }
    let va = ptr(device, off)?;
    // SAFETY: mapped ECAM window, naturally aligned.
    Some(unsafe { narf_arch::mmio::read16(va) })
}

pub(crate) fn read32(device: &BusDevice, off: u64) -> Option<u32> {
    if off & 3 != 0 {
        return None;
    }
    let va = ptr(device, off)?;
    // SAFETY: mapped ECAM window, naturally aligned.
    Some(unsafe { narf_arch::mmio::read32(va) })
}

pub(crate) fn write8(device: &BusDevice, off: u64, value: u8) {
    if let Some(va) = ptr(device, off) {
        // SAFETY: mapped ECAM window.
        unsafe { narf_arch::mmio::write8(va, value) }
    }
}

pub(crate) fn write16(device: &BusDevice, off: u64, value: u16) {
    if off & 1 != 0 {
        return;
    }
    if let Some(va) = ptr(device, off) {
        // SAFETY: mapped ECAM window, naturally aligned.
        unsafe { narf_arch::mmio::write16(va, value) }
    }
}

pub(crate) fn write32(device: &BusDevice, off: u64, value: u32) {
    if off & 3 != 0 {
        return;
    }
    if let Some(va) = ptr(device, off) {
        // SAFETY: mapped ECAM window, naturally aligned.
        unsafe { narf_arch::mmio::write32(va, value) }
    }
}

/// Linux `pci_find_capability`: the standard capability list, bounded to
/// 48 hops (`PCI_FIND_CAP_TTL`) so a looping list cannot hang the walk.
pub(crate) fn find_cap(device: &BusDevice, id: u8) -> Option<u64> {
    let status = read16(device, 0x06)?;
    if status == u16::MAX || status & 0x0010 == 0 {
        return None;
    }
    let header = read8(device, 0x0e)? & 0x7f;
    let mut pos = u64::from(read8(device, if header == 2 { 0x14 } else { 0x34 })?);
    for _ in 0..48 {
        pos &= !3;
        if pos < 0x40 {
            return None;
        }
        let word = read16(device, pos)?;
        if word & 0xff == 0xff {
            return None;
        }
        if (word & 0xff) as u8 == id {
            return Some(pos);
        }
        pos = u64::from(word >> 8);
    }
    None
}

/// Linux `pci_find_ext_capability`: the extended capability list, bounded to
/// the entries the 4 KiB window can hold. Offset 0 never holds one.
pub(crate) fn find_ext_cap(device: &BusDevice, id: u16) -> Option<u64> {
    let mut pos = 0x100u64;
    for _ in 0..(4096 - 256) / 8 {
        let header = read32(device, pos)?;
        if header == 0 || header == u32::MAX {
            return None;
        }
        if header & 0xffff == u32::from(id) {
            return Some(pos);
        }
        pos = u64::from(header >> 20) & !3;
        if pos < 0x100 {
            return None;
        }
    }
    None
}

/// The PCI Express capability offset (`pdev->pcie_cap`), `None` for a
/// conventional PCI function.
pub(crate) fn pcie_cap(device: &BusDevice) -> Option<u64> {
    find_cap(device, CAP_ID_EXP)
}

/// `pci_pcie_type`: the Device/Port Type field of the PCIe Flags.
pub(crate) fn pcie_type(device: &BusDevice) -> Option<u8> {
    let cap = pcie_cap(device)?;
    Some(((read16(device, cap + exp::FLAGS)? >> 4) & 0xf) as u8)
}

/// `pcie_downstream_port`: the function sits above its link.
pub(crate) fn is_downstream_port(device: &BusDevice) -> bool {
    matches!(
        pcie_type(device),
        Some(port_type::ROOT_PORT | port_type::DOWNSTREAM | port_type::PCIE_BRIDGE)
    )
}

/// `pcie_cap_version`.
fn pcie_cap_version(device: &BusDevice, cap: u64) -> u16 {
    read16(device, cap + exp::FLAGS).map_or(0, |f| f & 0xf)
}

/// Linux `pcie_capability_reg_implemented` for the registers the sysfs
/// projection reads: link registers only on the port types that have a
/// link, slot registers only on ports with a slot, root registers only on
/// root ports / event collectors, and the `*2` registers only from
/// capability version 2.
fn reg_implemented(device: &BusDevice, cap: u64, reg: u64) -> bool {
    let Some(flags) = read16(device, cap + exp::FLAGS) else {
        return false;
    };
    let ty = ((flags >> 4) & 0xf) as u8;
    let v2 = pcie_cap_version(device, cap) > 1;
    let has_link = matches!(
        ty,
        port_type::ENDPOINT
            | port_type::LEG_END
            | port_type::ROOT_PORT
            | port_type::UPSTREAM
            | port_type::DOWNSTREAM
            | port_type::PCI_BRIDGE
            | port_type::PCIE_BRIDGE
    );
    let has_slot =
        (ty == port_type::ROOT_PORT || ty == port_type::DOWNSTREAM) && flags & exp::FLAGS_SLOT != 0;
    let has_root = ty == port_type::ROOT_PORT || ty == port_type::RC_EC;
    match reg {
        exp::FLAGS | exp::DEVCAP | exp::DEVCTL | exp::DEVSTA => true,
        exp::LNKCAP | exp::LNKCTL | exp::LNKSTA => has_link,
        exp::SLTCAP | exp::SLTCTL | exp::SLTSTA => has_slot,
        exp::RTCTL | exp::RTSTA => has_root,
        exp::DEVCTL2 => v2,
        exp::LNKCAP2 | exp::LNKCTL2 => v2 && has_link,
        exp::SLTCTL2 => v2 && has_slot,
        _ => false,
    }
}

/// `pcie_capability_read_word`: 0 for a register the function does not
/// implement (Linux clears `*val` then), `None` without a PCIe capability
/// or a mapped window.
pub(crate) fn pcie_read16(device: &BusDevice, reg: u64) -> Option<u16> {
    let cap = pcie_cap(device)?;
    if !reg_implemented(device, cap, reg) {
        return Some(0);
    }
    read16(device, cap + reg)
}

/// `pcie_capability_read_dword`.
pub(crate) fn pcie_read32(device: &BusDevice, reg: u64) -> Option<u32> {
    let cap = pcie_cap(device)?;
    if !reg_implemented(device, cap, reg) {
        return Some(0);
    }
    read32(device, cap + reg)
}

/// `pcie_capability_write_word`: dropped for an unimplemented register.
pub(crate) fn pcie_write16(device: &BusDevice, reg: u64, value: u16) {
    let Some(cap) = pcie_cap(device) else {
        return;
    };
    if reg_implemented(device, cap, reg) {
        write16(device, cap + reg, value);
    }
}

/// `pci_is_bridge`: a type-1 (PCI-to-PCI) or type-2 (CardBus) header.
pub(crate) fn is_bridge(device: &BusDevice) -> bool {
    read8(device, 0x0e).is_some_and(|h| h != u8::MAX && matches!(h & 0x7f, 1 | 2))
}

/// The function's PCIe address, `None` for a non-PCIe transport.
pub(crate) fn pcie_addr(device: &BusDevice) -> Option<crate::PcieAddr> {
    match device.kind {
        BusKind::Pcie { addr, .. } => Some(addr),
        _ => None,
    }
}

/// Linux `pci_name`: `"%04x:%02x:%02x.%d"`.
pub fn pci_name(addr: crate::PcieAddr) -> alloc::string::String {
    alloc::format!(
        "{:04x}:{:02x}:{:02x}.{}",
        addr.segment,
        addr.bus,
        addr.device,
        addr.function
    )
}

/// The registered function named `name` (`bus_find_device_by_name` on the
/// PCI bus).
pub fn find_by_name(name: &str) -> Option<BusDevice> {
    let name = name.trim_end_matches('\n');
    crate::registry::devices()
        .into_iter()
        .find(|d| pcie_addr(d).is_some_and(|a| pci_name(a) == name))
}

/// The functions below `bridge` (every registered function whose bus lies
/// in the bridge's secondary..=subordinate range on the same segment).
pub(crate) fn subordinates(bridge: &BusDevice) -> alloc::vec::Vec<BusDevice> {
    let Some(addr) = pcie_addr(bridge) else {
        return alloc::vec::Vec::new();
    };
    let Some((secondary, subordinate)) = crate::pci::bridge_bus_range(bridge) else {
        return alloc::vec::Vec::new();
    };
    if secondary == 0 || subordinate < secondary {
        return alloc::vec::Vec::new();
    }
    crate::registry::devices()
        .into_iter()
        .filter(|d| {
            pcie_addr(d).is_some_and(|a| {
                a.segment == addr.segment && a != addr && a.bus >= secondary && a.bus <= subordinate
            })
        })
        .collect()
}
