// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! EDAC memory-controller drivers over `narf_memory::edac`: `amd64_edac`
//! (Zen unified memory controllers) and `igen6_edac` (Intel client SoCs
//! with in-band ECC). Each registers a controller only when ECC is on, and
//! feeds the errors the machine-check poller finds into the EDAC counters
//! through `mce_core`'s decoder chain.

use core::fmt::Write;

pub mod amd64;
pub mod igen6;

/// Cfg-space access to a host-side PCI function found through
/// `narf_bus::devices()` (the root complex / host bridge, which no driver
/// claims).
pub(crate) fn pci_function(
    vendor: u16,
    bus: u8,
    device: u8,
    function: u8,
) -> Option<(narf_bus::BusDevice, narf_memory::PhysAddr)> {
    narf_bus::devices().into_iter().find_map(|d| match d.kind {
        narf_bus::BusKind::Pcie { addr, cfg_phys }
            if d.id.vendor == vendor
                && addr.segment == 0
                && addr.bus == bus
                && addr.device == device
                && addr.function == function =>
        {
            Some((d, cfg_phys))
        }
        _ => None,
    })
}

/// A config-space read of `width` bytes (1, 2 or 4) at `off`.
pub(crate) fn cfg_read(cfg: narf_memory::PhysAddr, off: u64, width: u8) -> Option<u32> {
    let p = narf_bus::ecam::ptr_for(cfg, off)?;
    narf_bus::ecam::ptr_for(cfg, off + u64::from(width) - 1)?;
    // SAFETY: both ends of the access lie in the function's mapped,
    // naturally aligned ECAM window (callers pass aligned offsets).
    Some(unsafe {
        match width {
            1 => u32::from(core::ptr::read_volatile(p)),
            2 => u32::from(core::ptr::read_volatile(p as *const u16)),
            _ => core::ptr::read_volatile(p as *const u32),
        }
    })
}

/// A 16-bit config-space write at `off`.
pub(crate) fn cfg_write16(cfg: narf_memory::PhysAddr, off: u64, v: u16) -> bool {
    let (Some(p), Some(_)) = (
        narf_bus::ecam::ptr_for(cfg, off),
        narf_bus::ecam::ptr_for(cfg, off + 1),
    ) else {
        return false;
    };
    // SAFETY: as in `cfg_read`; a host-bridge register the caller owns.
    unsafe { core::ptr::write_volatile(p as *mut u16, v) };
    true
}

/// `edac_mc_printk`'s output for the error lines the core formats.
pub(crate) fn log(line: &str) {
    let _ = writeln!(narf_console::Writer, "{line}");
}

fn now_ns() -> u64 {
    narf_time::wall::monotonic_ns()
}

pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Device, "amd64-edac", || {
        amd64::init();
        InitResult::Ok
    });
    narf_init::register(Stage::Device, "igen6-edac", || {
        igen6::init();
        InitResult::Ok
    });
}
