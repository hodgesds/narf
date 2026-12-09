// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux PCI resource lines past the ROM: drivers/pci/pci-sysfs.c
// (resource_show), drivers/pci/probe.c (pci_read_bridge_bases,
// pci_read_bridge_windows, pci_read_bridge_io, pci_read_bridge_mmio,
// pci_read_bridge_mmio_pref), drivers/pci/iov.c (sriov_init) and
// include/linux/pci.h (PCI_IOV_RESOURCES, PCI_BRIDGE_RESOURCES).
// Linux kernel credits: see LICENSES.md.

//! The `resource` lines after the six BARs and the ROM: the six SR-IOV VF
//! BAR resources (`PCI_IOV_RESOURCES`, every function) and, for a bridge
//! (a function with a subordinate bus), its four windows
//! (`PCI_BRIDGE_RESOURCES`). `resource_show` prints `PCI_BRIDGE_RESOURCES`
//! (13) lines for an endpoint and `DEVICE_COUNT_RESOURCE` (17) for a
//! bridge. The windows come from the bridge's base / limit registers, read
//! once when the file is created; nothing is written.

use alloc::format;
use alloc::string::String;

use narf_bus::pci_resources::{
    IORESOURCE_IO, IORESOURCE_MEM, IORESOURCE_MEM_64, IORESOURCE_PREFETCH,
};

use super::pci_config_read;

const ZERO_LINE: &str = "0x0000000000000000 0x0000000000000000 0x0000000000000000\n";

/// `PCI_SRIOV_NUM_BARS`.
const IOV_LINES: usize = 6;
/// `PCI_BRIDGE_RESOURCE_NUM`.
const BRIDGE_LINES: usize = 4;

/// `PCI_IO_RANGE_TYPE_MASK` / `PCI_IO_RANGE_TYPE_32`.
const IO_RANGE_TYPE_MASK: u8 = 0x0f;
const IO_RANGE_TYPE_32: u8 = 0x01;
/// `PCI_MEMORY_RANGE_TYPE_MASK` / `PCI_PREF_RANGE_TYPE_MASK`.
const RANGE_TYPE_MASK: u16 = 0x0f;
/// `PCI_PREF_RANGE_TYPE_64`.
const PREF_RANGE_TYPE_64: u16 = 0x01;

fn read<const N: usize>(cfg: narf_memory::PhysAddr, offset: usize) -> Option<[u8; N]> {
    let mut buf = [0u8; N];
    (pci_config_read(cfg, offset, &mut buf) == N).then_some(buf)
}

fn byte(cfg: narf_memory::PhysAddr, offset: usize) -> Option<u8> {
    read::<1>(cfg, offset).map(|b| b[0])
}

fn word(cfg: narf_memory::PhysAddr, offset: usize) -> Option<u16> {
    read::<2>(cfg, offset).map(u16::from_le_bytes)
}

fn dword(cfg: narf_memory::PhysAddr, offset: usize) -> Option<u32> {
    read::<4>(cfg, offset).map(u32::from_le_bytes)
}

/// A window as `resource_show` prints it: `None` for a window the bridge
/// lacks or that is disabled (`IORESOURCE_UNSET | IORESOURCE_DISABLED`
/// prints as zeros).
type Window = Option<(u64, u64, u64)>;

/// `pci_read_bridge_io`.
fn io_window(cfg: narf_memory::PhysAddr) -> Window {
    // pci_read_bridge_windows: the bridge has an I/O window when its I/O
    // base register is nonzero. LINUX-GAP: Linux writes 0xe0f0 to a zero
    // register to test for one; NARF writes nothing, so a window whose
    // registers read zero is taken as absent. Its only Linux outcome on x86
    // is the same zero line (`pcibios_allocate_bridge_resources` drops a
    // window starting at 0).
    if word(cfg, 0x1c)? == 0 {
        return None;
    }
    let (base_lo, limit_lo) = (byte(cfg, 0x1c)?, byte(cfg, 0x1d)?);
    let mut base = u64::from(base_lo & !IO_RANGE_TYPE_MASK) << 8;
    let mut limit = u64::from(limit_lo & !IO_RANGE_TYPE_MASK) << 8;
    if base_lo & IO_RANGE_TYPE_MASK == IO_RANGE_TYPE_32 {
        base |= u64::from(word(cfg, 0x30)?) << 16;
        limit |= u64::from(word(cfg, 0x32)?) << 16;
    }
    let flags = u64::from(base_lo & IO_RANGE_TYPE_MASK) | IORESOURCE_IO;
    // `io_window_1k` (one Intel quirk) is not modelled: 4 KiB granularity.
    (base <= limit && base != 0).then_some((base, limit + 0xfff, flags))
}

/// `pci_read_bridge_mmio`.
fn mem_window(cfg: narf_memory::PhysAddr) -> Window {
    let (base_lo, limit_lo) = (word(cfg, 0x20)?, word(cfg, 0x22)?);
    let base = u64::from(base_lo & !RANGE_TYPE_MASK) << 16;
    let limit = u64::from(limit_lo & !RANGE_TYPE_MASK) << 16;
    let flags = u64::from(base_lo & RANGE_TYPE_MASK) | IORESOURCE_MEM;
    // x86's `pcibios_allocate_bridge_resources` drops a window starting at
    // bus address 0 (start, end and flags zeroed). NARF applies that rule
    // on every architecture.
    (base <= limit && base != 0).then_some((base, limit + 0xf_ffff, flags))
}

/// `pci_read_bridge_mmio_pref`.
fn pref_window(cfg: narf_memory::PhysAddr) -> Window {
    // LINUX-GAP: as for the I/O window, a zero register is taken as no
    // prefetchable window without Linux's write test.
    if dword(cfg, 0x24)? == 0 {
        return None;
    }
    let (base_lo, limit_lo) = (word(cfg, 0x24)?, word(cfg, 0x26)?);
    let mut base = u64::from(base_lo & !RANGE_TYPE_MASK) << 16;
    let mut limit = u64::from(limit_lo & !RANGE_TYPE_MASK) << 16;
    let wide = base_lo & RANGE_TYPE_MASK == PREF_RANGE_TYPE_64;
    if wide {
        let (base_hi, limit_hi) = (dword(cfg, 0x28)?, dword(cfg, 0x2c)?);
        // Base above limit: the upper halves are not in use.
        if base_hi <= limit_hi {
            base |= u64::from(base_hi) << 32;
            limit |= u64::from(limit_hi) << 32;
        }
    }
    let mut flags = u64::from(base_lo & RANGE_TYPE_MASK) | IORESOURCE_MEM | IORESOURCE_PREFETCH;
    if wide {
        flags |= IORESOURCE_MEM_64;
    }
    (base <= limit && base != 0).then_some((base, limit + 0xf_ffff, flags))
}

fn line(window: Window) -> String {
    match window {
        Some((start, end, flags)) => format!("0x{start:016x} 0x{end:016x} 0x{flags:016x}\n"),
        None => String::from(ZERO_LINE),
    }
}

/// The lines `resource_show` prints after the ROM for `device`.
///
/// LINUX-GAP: `sriov_init` sizes an SR-IOV function's VF BARs at
/// enumeration; NARF sizes them only when a driver enables SR-IOV, so the
/// six VF BAR lines print as unassigned. A CardBus bridge's windows are
/// not read (zeros). Windows Linux later reassigns are shown as firmware
/// programmed them.
pub(super) fn after_rom(device: &narf_bus::BusDevice) -> String {
    let mut out = ZERO_LINE.repeat(IOV_LINES);
    let narf_bus::BusKind::Pcie { cfg_phys, .. } = device.kind else {
        return out;
    };
    match byte(cfg_phys, 0x0e).map(|h| h & 0x7f) {
        Some(1) => {
            out.push_str(&line(io_window(cfg_phys)));
            out.push_str(&line(mem_window(cfg_phys)));
            out.push_str(&line(pref_window(cfg_phys)));
            out.push_str(ZERO_LINE);
        }
        Some(2) => out.push_str(&ZERO_LINE.repeat(BRIDGE_LINES)),
        _ => {}
    }
    out
}
