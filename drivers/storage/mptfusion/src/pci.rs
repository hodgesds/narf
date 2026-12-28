// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 1999-2008 LSI Corporation
// Linux sources for this file:
// - drivers/message/fusion/mptbase.c (mpt_attach, mpt_mapresources,
//   mpt_detect_bound_ports, mpt_get_product_name) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptbase.c
// - drivers/message/fusion/{mptspi,mptsas}.c (probe, id tables) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptsas.c
// Modified 2026-12-24: rewritten in Rust for NARF; message signalled
// interrupts are the fallback where no line is routed.
// Linux kernel credits: see LICENSES.md.

//! PCI probe: registers, DMA mask, interrupts, and the other function of a
//! dual chip.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_bus::pci::cmd;
use narf_bus::{BarKind, BusAddr, BusDevice, BusDeviceCap, MmioRegion, PcieAddr, ProbeError};
use narf_capabilities::{Cap, Write};
use narf_drivers_storage_core::scsi_disk::Attachment;
use narf_interrupts::install_handler_named_domain;
use narf_power::pci_intx::Intx;
use narf_power::pci_pm::{EcamSleepIo, PciSleepIo};

use crate::adapter::{isr, Adapter, Chip, IrqMode, Place};
use crate::ioc::{Model, Regs, DEV_53C1030, DEV_53C1035, DEV_SAS1064, DEV_SAS1078, MODELS};
use crate::mpi::reg;
use crate::units;

pub const VENDOR_LSI: u16 = 0x1000;
pub const VENDOR_ATTO: u16 = 0x117C;

struct Function {
    bar: MmioRegion,
    /// First port and number of ports.
    ports: Option<(u16, u64)>,
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    /// Configuration header, MSI and MSI-X across a suspend.
    config: EcamSleepIo,
}

impl Function {
    fn command(&self, bit: u16, on: bool) {
        const COMMAND: u16 = 4;
        let Ok(v) = narf_bus::pci::read_config16(&self.cap, &self.device, COMMAND) else {
            return;
        };
        let new = if on { v | bit } else { v & !bit };
        if new != v {
            let _ = narf_bus::pci::write_config16(&self.cap, &self.device, COMMAND, new);
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn port(&self, off: u64) -> Option<u16> {
        let (base, len) = self.ports?;
        (off + 4 <= len).then(|| base + off as u16)
    }
}

impl Regs for Function {
    fn read32(&self, off: u64) -> u32 {
        if off + 4 > self.bar.len {
            return u32::MAX;
        }
        // SAFETY: within the BAR; the only register with a read side effect
        // is the reply queue, which the driver reads to consume it.
        unsafe { self.bar.read32(off) }
    }
    fn write32(&self, off: u64, val: u32) {
        if off + 4 > self.bar.len {
            return;
        }
        // SAFETY: as above; the driver owns the function.
        unsafe { self.bar.write32(off, val) }
    }
    #[cfg(target_arch = "x86_64")]
    fn port_read32(&self, off: u64) -> u32 {
        // SAFETY: a port of the function's own.
        self.port(off)
            .map_or(u32::MAX, |p| unsafe { narf_arch::x86_64::io_port::inl(p) })
    }
    #[cfg(target_arch = "x86_64")]
    fn port_write32(&self, off: u64, val: u32) {
        if let Some(p) = self.port(off) {
            // SAFETY: as above.
            unsafe { narf_arch::x86_64::io_port::outl(p, val) }
        }
    }
    // Elsewhere there are no ports, and no board of these without flash.
    #[cfg(not(target_arch = "x86_64"))]
    fn port_read32(&self, _: u64) -> u32 {
        u32::MAX
    }
    #[cfg(not(target_arch = "x86_64"))]
    fn port_write32(&self, _: u64, _: u32) {}
    fn decode_ports(&self, on: bool) {
        self.command(cmd::IO_SPACE, on && self.ports.is_some());
    }
    fn bus_master(&self, on: bool) {
        self.command(cmd::BUS_MASTER, on);
    }
    fn save(&self) {
        let _ = self.config.save_state();
    }
    fn restore(&self) {
        let _ = self.config.restore_state();
    }
}

/// The first memory BAR with the registers in it, and the first port BAR.
fn find_bars(device: &BusDevice) -> Option<(MmioRegion, Option<(u16, u64)>)> {
    let bar = (0..6).find_map(|i| {
        // SAFETY: probe owns the device; the registers tolerate mapping.
        let r = unsafe { narf_bus::map_bar(device, i) }.ok()?;
        (r.kind != BarKind::Io && r.len >= reg::SPACE).then_some(r)
    })?;
    let ports = (0..6).find_map(|i| {
        // SAFETY: probe owns the device.
        let b = unsafe { narf_bus::read_bar(device, i) }.ok()?;
        let base = u16::try_from(b.phys.raw()).ok().filter(|b| *b != 0)?;
        (b.kind == BarKind::Io).then(|| (base, b.size.min(0x1_0000 - u64::from(base))))
    });
    Some((bar, ports))
}

/// The controller's interrupts are masked, so nothing arrives before the
/// caller enables them. Linux leaves message signalled ones off by default;
/// here they are for machines where no line is routed.
fn setup_irq(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice, a: &Arc<Adapter>) -> IrqMode {
    let cookie = Arc::into_raw(Arc::clone(a)) as u64;
    let action = narf_interrupts::IrqAction {
        name: a.name(),
        cookie,
        handler: isr,
        domain: narf_lib::id::DomainId::DRIVER_1,
    };
    if let Some(line) = Intx::request(cap, device, action) {
        // The adapter stays for good, and so does its handler.
        core::mem::forget(line);
        return IrqMode::Line;
    }
    if msi(cap, device, a.name(), cookie).is_some() {
        return IrqMode::Message;
    }
    IrqMode::Polled
}

#[cfg(target_arch = "x86_64")]
fn msi(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    name: &'static str,
    cookie: u64,
) -> Option<u8> {
    let mut cfg = narf_bus::msi::enable_msi(cap, device, 1).ok()?;
    let v = narf_interrupts::vector::alloc().ok()?;
    // The handler goes in before the vector is routed.
    install_handler_named_domain(v, name, cookie, isr, 10);
    // SAFETY: we own the function's config space; the vector is ours.
    let _ = unsafe { narf_bus::msi::activate_msi(&mut cfg, v, None) }.ok()?;
    // SAFETY: as above.
    unsafe { narf_bus::msi::enable(&cfg) }.ok()?;
    Some(v)
}

#[cfg(not(target_arch = "x86_64"))]
fn msi(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    name: &'static str,
    cookie: u64,
) -> Option<u8> {
    let mut table = narf_bus::enable_msix(cap, device).ok()?;
    let v = narf_interrupts::vector::alloc().ok()?;
    install_handler_named_domain(v, name, cookie, isr, 10);
    table.alloc_vector()?;
    // SAFETY: we hold the device cap and own the table; the handler is in.
    unsafe { table.activate_vector(0, v, None) }.ok()?;
    // SAFETY: a config write to the capability just found.
    unsafe { table.enable() }.ok()?;
    // The table handle lives as long as the adapter: for good.
    core::mem::forget(table);
    Some(v)
}

/// The chip's stepping, by its PCI revision (`mpt_get_product_name`).
pub(crate) fn stepping(device: u16, revision: u8) -> &'static str {
    let steps: &[(u8, &str)] = match device {
        DEV_53C1030 => &[
            (0x00, "A0"),
            (0x01, "B0"),
            (0x03, "B1"),
            (0x07, "B2"),
            (0x08, "C0"),
            (0x80, "T A0"),
            (0x83, "T A2"),
            (0x87, "T A3"),
            (0xC1, "A A1"),
        ],
        DEV_53C1035 => &[(0x03, "A2"), (0x04, "B0")],
        DEV_SAS1064 => &[(0x00, "A1"), (0x01, "A2"), (0x02, "A3"), (0x03, "A4")],
        DEV_SAS1078 => &[
            (0x00, "A0"),
            (0x01, "B0"),
            (0x02, "C0"),
            (0x03, "C1"),
            (0x04, "C2"),
        ],
        // The 1064E, and all of the 1068.
        _ => &[
            (0x00, "A0"),
            (0x01, "B0"),
            (0x02, "B1"),
            (0x04, "B2"),
            (0x08, "B3"),
        ],
    };
    steps
        .iter()
        .find(|(r, _)| *r == revision)
        .map_or("", |(_, s)| s)
}

/// The function before this one, if both are of the same chip.
fn peer_of(pci: PcieAddr, model: &Model) -> Option<Arc<Adapter>> {
    let function = pci.function.checked_sub(1)?;
    units::installed(PcieAddr { function, ..pci }).filter(|p| p.ioc().model == *model)
}

/// Rev. A and B of the 53C1030 get split transactions on PCI-X wrong.
fn chip_fixes(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice, revision: u8) {
    const PCIX_COMMAND: u16 = 0x6A;
    const C0: u8 = 0x08;
    if device.id.device != DEV_53C1030 || revision >= C0 {
        return;
    }
    if let Ok(v) = narf_bus::pci::read_config8(cap, device, PCIX_COMMAND) {
        let _ = narf_bus::pci::write_config8(cap, device, PCIX_COMMAND, v & 0x8F);
    }
}

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    let BusAddr::Pcie(pci) = device.addr else {
        return Err(ProbeError::BadDevice);
    };
    // A live adapter must not be reset by a repeated probe.
    if units::installed(pci).is_some() {
        return Ok(());
    }
    let model = MODELS
        .into_iter()
        .find(|m| m.device == device.id.device)
        .ok_or(ProbeError::BadDevice)?;
    narf_bus::pci::set_command(&cap, &device, cmd::MEM_SPACE | cmd::BUS_MASTER)
        .map_err(|_| ProbeError::BadDevice)?;
    let (bar, ports) = find_bars(&device).ok_or(ProbeError::BadDevice)?;
    let mut dma = narf_bus::dma::configure(&device).map_err(|_| ProbeError::BadDevice)?;
    dma.dma_set_mask_and_coherent(u64::MAX)
        .or_else(|_| dma.dma_set_mask_and_coherent(u64::from(u32::MAX)))
        .map_err(|_| ProbeError::BadDevice)?;
    let revision = narf_bus::pci::read_config8(&cap, &device, 8).unwrap_or(0);
    chip_fixes(&cap, &device, revision);
    let at = Attachment {
        pci,
        pci_id: (device.id.vendor, device.id.device),
        host_no: narf_block::scsi_device::alloc_host_numbers(1),
        host_name: if model.sas {
            "MPT SAS Host"
        } else {
            "MPT SPI Host"
        },
        proc_name: if model.sas { "mptsas" } else { "mptspi" },
        emulated: false,
        unique_id: 0,
        sysfs_parent: narf_filesystem::sysfs::block_host::pci_path(pci),
    };
    let atto = device.id.vendor == VENDOR_ATTO;
    let peer = peer_of(pci, &model);
    let place = Place {
        attachment: Some(at),
        atto,
        chip: peer.as_ref().map_or_else(Chip::new, |p| p.chip()),
        peer,
    };
    let function = Function {
        bar,
        ports,
        config: EcamSleepIo::new(cap, device),
        cap,
        device,
    };
    let a = Adapter::bring_up(Box::new(function), model, dma, place).map_err(|e| {
        let _ = writeln!(
            narf_console::Writer,
            "  {}: {}: cannot be brought up: {e:?}",
            if model.sas { "mptsas" } else { "mptspi" },
            model.name
        );
        ProbeError::BadDevice
    })?;
    let mode = setup_irq(&cap, &device, &a);
    a.enable_irq(mode);
    let facts = a.ioc().facts();
    let [major, minor, unit, dev] = facts.version();
    let _ = writeln!(
        narf_console::Writer,
        "  {}: {} {} {}, firmware {major}.{minor}.{unit}.{dev}, {} commands, {mode:?} interrupts",
        a.name(),
        model.name,
        stepping(model.device, revision),
        a.board_name(),
        a.queue_depth(),
    );
    units::install(&a);
    if !a.ioc().port().initiator {
        let _ = writeln!(
            narf_console::Writer,
            "  {}: not a SCSI initiator, nothing to scan",
            a.name()
        );
        return Ok(());
    }
    a.first_scan();
    Ok(())
}

pub fn register_pci_driver() {
    // `Ioc::make_ready`: the BIOS has often used the adapter already.
    narf_bus::register_pci_reset_declaration("mptfusion", narf_bus::ResetDeclaration::DriverResets);
    let ids = MODELS.map(|m| (VENDOR_LSI, m.device));
    for (vendor, device) in ids.into_iter().chain([(VENDOR_ATTO, DEV_53C1030)]) {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: "mptfusion",
            kind: narf_bus::MatchKind::VendorDevice { vendor, device },
            probe,
        });
    }
}
