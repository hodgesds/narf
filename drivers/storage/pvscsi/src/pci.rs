// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2008-2014, VMware, Inc. All Rights Reserved.
// Linux sources for this file:
// - drivers/scsi/vmw_pvscsi.c (pvscsi_probe) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/vmw_pvscsi.c
// Modified 2026-12-22: rewritten in Rust for NARF's bus and interrupt APIs.
// Linux kernel credits: see LICENSES.md.

//! PCI probe: the register BAR, DMA mask and interrupt vector.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_bus::{BarKind, BusAddr, BusDevice, BusDeviceCap, MmioRegion, ProbeError};
use narf_capabilities::{Cap, Write};
use narf_drivers_storage_core::scsi_disk::Attachment;
use narf_interrupts::dispatch::install_handler_named_domain;
use narf_power::pci_intx::Intx;
use narf_power::pci_pm::{EcamSleepIo, PciSleepIo};

use crate::adapter::{self, isr, Adapter, IrqMode, Regs};
use crate::ring;

pub const PCI_VENDOR_VMWARE: u16 = 0x15AD;
pub const PCI_DEVICE_PVSCSI: u16 = 0x07C0;

struct Function {
    bar: MmioRegion,
    /// Configuration header, MSI and MSI-X across a suspend: Linux's PCI
    /// core keeps them for a driver without power management of its own.
    config: EcamSleepIo,
}

impl Regs for Function {
    fn read32(&self, off: u64) -> u32 {
        // SAFETY: probe checked the BAR holds every PVSCSI register, and
        // none has a read side effect the driver does not intend.
        unsafe { self.bar.read32(off) }
    }
    fn write32(&self, off: u64, val: u32) {
        // SAFETY: as above; the driver owns the function.
        unsafe { self.bar.write32(off, val) }
    }
    fn save(&self) {
        let _ = self.config.save_state();
    }
    fn restore(&self) {
        let _ = self.config.restore_state();
    }
}

/// The first memory BAR large enough for the register space.
fn find_bar(device: &BusDevice) -> Option<MmioRegion> {
    (0..6).find_map(|i| {
        // SAFETY: probe owns the device; the registers tolerate mapping.
        let r = unsafe { narf_bus::map_bar(device, i) }.ok()?;
        (r.kind != BarKind::Io && r.len >= ring::MEM_SPACE_SIZE).then_some(r)
    })
}

/// MSI-X, then MSI, then INTx, as Linux asks `pci_alloc_irq_vectors`. The
/// device's interrupts are masked, so nothing arrives before the caller
/// enables them; the handler goes in before the vector is routed.
fn setup_irq(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice, a: &Arc<Adapter>) -> IrqMode {
    let cookie = Arc::into_raw(Arc::clone(a)) as u64;
    if msix(cap, device, cookie).is_some() || msi(cap, device, cookie).is_some() {
        return IrqMode::Message;
    }
    let action = narf_interrupts::IrqAction {
        name: "pvscsi",
        cookie,
        handler: isr,
        domain: narf_lib::id::DomainId::DRIVER_1,
    };
    if let Some(line) = Intx::request(cap, device, action) {
        // The adapter stays for good, and so does its handler.
        core::mem::forget(line);
        return IrqMode::Line;
    }
    IrqMode::Polled
}

fn msix(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice, cookie: u64) -> Option<u8> {
    let mut table = narf_bus::enable_msix(cap, device).ok()?;
    let v = narf_interrupts::vector::alloc().ok()?;
    install_handler_named_domain(v, "pvscsi", cookie, isr, 10);
    table.alloc_vector()?;
    // SAFETY: we hold the device cap and own the table; the handler is in.
    unsafe { table.activate_vector(0, v, None) }.ok()?;
    // SAFETY: a config write to the capability just found.
    unsafe { table.enable() }.ok()?;
    // The table handle lives as long as the adapter: for good.
    core::mem::forget(table);
    Some(v)
}

#[cfg(target_arch = "x86_64")]
fn msi(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice, cookie: u64) -> Option<u8> {
    let mut cfg = narf_bus::msi::enable_msi(cap, device, 1).ok()?;
    let v = narf_interrupts::vector::alloc().ok()?;
    install_handler_named_domain(v, "pvscsi", cookie, isr, 10);
    // SAFETY: we own the function's config space; the vector is ours.
    let _ = unsafe { narf_bus::msi::activate_msi(&mut cfg, v, None) }.ok()?;
    // SAFETY: as above.
    unsafe { narf_bus::msi::enable(&cfg) }.ok()?;
    Some(v)
}

#[cfg(not(target_arch = "x86_64"))]
fn msi(_: &Cap<BusDeviceCap, Write>, _: &BusDevice, _: u64) -> Option<u8> {
    None
}

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    let BusAddr::Pcie(pci) = device.addr else {
        return Err(ProbeError::BadDevice);
    };
    // A live adapter must not be reset by a repeated probe.
    if adapter::installed(pci) {
        return Ok(());
    }
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::BUS_MASTER,
    )
    .map_err(|_| ProbeError::BadDevice)?;
    let bar = find_bar(&device).ok_or(ProbeError::BadDevice)?;
    let mut dma = narf_bus::dma::configure(&device).map_err(|_| ProbeError::BadDevice)?;
    dma.dma_set_mask_and_coherent(u64::MAX)
        .or_else(|_| dma.dma_set_mask_and_coherent(u64::from(u32::MAX)))
        .map_err(|_| ProbeError::BadDevice)?;
    let at = Attachment {
        pci,
        pci_id: (device.id.vendor, device.id.device),
        host_no: narf_block::scsi_device::alloc_host_numbers(1),
        host_name: "VMware PVSCSI Host Adapter",
        proc_name: "vmw_pvscsi",
        emulated: false,
        unique_id: 0,
        sysfs_parent: narf_filesystem::sysfs::block_host::pci_path(pci),
    };
    let function = Function {
        bar,
        config: EcamSleepIo::new(cap, device),
    };
    let a =
        Adapter::bring_up(Box::new(function), dma, Some(at)).map_err(|_| ProbeError::BadDevice)?;
    let mode = setup_irq(&cap, &device, &a);
    a.enable_irq(mode);
    let _ = writeln!(
        narf_console::Writer,
        "  pvscsi: {} commands, {} targets, {mode:?} interrupts, hot-plug {}",
        a.depth(),
        a.max_targets(),
        if a.has_msg_ring() { "on" } else { "off" }
    );
    adapter::install(&a);
    a.scan();
    Ok(())
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "pvscsi",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: PCI_VENDOR_VMWARE,
            device: PCI_DEVICE_PVSCSI,
        },
        probe,
    });
}
