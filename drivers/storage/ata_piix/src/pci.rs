// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2003-2005 Red Hat Inc
// Copyright 2003-2005 Jeff Garzik
// Linux sources for this file:
// - drivers/ata/ata_piix.c (piix_init_one, piix_init_sata_map,
//   piix_init_pcs, piix_init_sidpr, piix_disable_ahci)
// - drivers/ata/libata-sff.c (ata_pci_bmdma_init,
//   ata_pci_sff_activate_host) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/tree/v6.8/drivers/ata
// Modified 2026-12-22: rewritten in Rust for NARF's bus and interrupt APIs.
// Linux kernel credits: see LICENSES.md.

//! PCI probe: port ranges, SATA port map, interrupts, power management.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_bus::{Bar, BarKind, BusAddr, BusDevice, BusDeviceCap, PortClaim, PortRegion, ProbeError};
use narf_capabilities::{Cap, Write};
use narf_interrupts::shared_intx::{SharedLine, Trigger};
use narf_interrupts::IrqStatus;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_power::pci_intx::Intx;

use crate::channel::{Channel, Host};
use crate::chip::{self, Config, Model, Slot};
use crate::disk::{self, Place};
use crate::sff::{pause_ms, Io, Scr};

/// Where the standard says the compatibility-mode channels are.
const LEGACY: [(u16, u16, u8); 2] = [(0x1F0, 0x3F6, 14), (0x170, 0x376, 15)];
/// Size of the SATA register window in BAR 5.
const SIDPR_LEN: u64 = 16;
/// Ports of a channel's command block, and of its bus master registers.
const COMMAND_LEN: u32 = 8;
const BUS_MASTER_LEN: u32 = 8;

// ── register access ───────────────────────────────────────────────

struct Function {
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
}

/// Configuration space of the function.
struct ConfigSpace(Arc<Function>);

impl Config for ConfigSpace {
    fn read32(&self, off: u16) -> u32 {
        narf_bus::pci::read_config32(&self.0.cap, &self.0.device, off).unwrap_or(u32::MAX)
    }
    fn write32(&self, off: u16, val: u32) {
        let _ = narf_bus::pci::write_config32(&self.0.cap, &self.0.device, off, val);
    }
    fn read16(&self, off: u16) -> u16 {
        narf_bus::pci::read_config16(&self.0.cap, &self.0.device, off).unwrap_or(u16::MAX)
    }
    fn write16(&self, off: u16, val: u16) {
        let _ = narf_bus::pci::write_config16(&self.0.cap, &self.0.device, off, val);
    }
    fn read8(&self, off: u16) -> u8 {
        narf_bus::pci::read_config8(&self.0.cap, &self.0.device, off).unwrap_or(u8::MAX)
    }
    fn write8(&self, off: u16, val: u8) {
        let _ = narf_bus::pci::write_config8(&self.0.cap, &self.0.device, off, val);
    }
}

/// The index/data window onto the SATA registers, shared by both channels.
struct Sidpr {
    ports: PortRegion,
    lock: IrqSafeSpinLock<()>,
}

impl Sidpr {
    fn select(&self, port: u8, r: Scr) {
        // SAFETY: the port range is the function's BAR 5, which it owns.
        unsafe { self.ports.write32(0, u32::from(port) << 8 | r as u32) }
    }
    fn read(&self, port: u8, r: Scr) -> u32 {
        let _g = self.lock.lock();
        self.select(port, r);
        // SAFETY: as above.
        unsafe { self.ports.read32(4) }
    }
    fn write(&self, port: u8, r: Scr, v: u32) {
        let _g = self.lock.lock();
        self.select(port, r);
        // SAFETY: as above.
        unsafe { self.ports.write32(4, v) }
    }
}

/// One channel's I/O ports.
struct Ports {
    command: PortRegion,
    /// The one port of status and control.
    control: PortRegion,
    bus_master: Option<PortRegion>,
    /// The data register takes 32-bit accesses.
    wide: bool,
    sidpr: Option<(Arc<Sidpr>, u8)>,
    /// The compatibility ranges, which no BAR of the function holds.
    _legacy: Option<[PortClaim; 2]>,
}

// SAFETY argument for every port access below: the ranges come from the
// function's BARs or are the compatibility ranges it decodes, and this
// driver instance holds them.
impl Io for Ports {
    fn read(&self, reg: u8) -> u8 {
        // SAFETY: see above.
        unsafe { self.command.read8(u16::from(reg)) }
    }
    fn write(&self, reg: u8, v: u8) {
        // SAFETY: see above.
        unsafe { self.command.write8(u16::from(reg), v) }
    }
    fn alt_status(&self) -> u8 {
        // SAFETY: see above.
        unsafe { self.control.read8(0) }
    }
    fn control(&self, v: u8) {
        // SAFETY: see above.
        unsafe { self.control.write8(0, v) }
    }
    fn data_in(&self, buf: &mut [u8]) {
        let wide = if self.wide { buf.len() & !3 } else { 0 };
        let (a, b) = buf.split_at_mut(wide);
        for c in a.chunks_exact_mut(4) {
            // SAFETY: see above.
            c.copy_from_slice(&unsafe { self.command.read32(0) }.to_le_bytes());
        }
        for c in b.chunks_exact_mut(2) {
            // SAFETY: see above.
            c.copy_from_slice(&unsafe { self.command.read16(0) }.to_le_bytes());
        }
    }
    fn data_out(&self, buf: &[u8]) {
        let wide = if self.wide { buf.len() & !3 } else { 0 };
        let (a, b) = buf.split_at(wide);
        for c in a.chunks_exact(4) {
            // SAFETY: see above.
            unsafe {
                self.command
                    .write32(0, u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            };
        }
        for c in b.chunks_exact(2) {
            // SAFETY: see above.
            unsafe { self.command.write16(0, u16::from_le_bytes([c[0], c[1]])) };
        }
    }

    fn has_dma(&self) -> bool {
        self.bus_master.is_some()
    }
    fn dma_command(&self) -> u8 {
        // SAFETY: see above.
        self.bus_master.map_or(0, |b| unsafe { b.read8(0) })
    }
    fn set_dma_command(&self, v: u8) {
        if let Some(b) = self.bus_master {
            // SAFETY: see above.
            unsafe { b.write8(0, v) }
        }
    }
    fn dma_status(&self) -> u8 {
        // SAFETY: see above.
        self.bus_master.map_or(0, |b| unsafe { b.read8(2) })
    }
    fn set_dma_status(&self, v: u8) {
        if let Some(b) = self.bus_master {
            // SAFETY: see above.
            unsafe { b.write8(2, v) }
        }
    }
    fn set_prd(&self, table: u32) {
        if let Some(b) = self.bus_master {
            // SAFETY: see above.
            unsafe { b.write32(4, table) }
        }
    }

    fn scr(&self, dev: u8, r: Scr) -> Option<u32> {
        let (s, channel) = self.sidpr.as_ref()?;
        Some(s.read(2 * channel + dev, r))
    }
    fn set_scr(&self, dev: u8, r: Scr, v: u32) {
        if let Some((s, channel)) = &self.sidpr {
            s.write(2 * channel + dev, r, v);
        }
    }
}

/// I/O BAR `idx`, if it has an address. It is not held yet: the BARs of a
/// channel in compatibility mode mean nothing.
fn io_bar(device: &BusDevice, idx: u8) -> Option<Bar> {
    // SAFETY: probe owns the function, which is idle.
    let b = unsafe { narf_bus::read_bar(device, idx) }.ok()?;
    (b.kind == BarKind::Io && b.phys.raw() != 0).then_some(b)
}

/// The command and the control block of a channel in native mode. The one
/// port of the control block that counts is at offset 2.
fn native_ports(device: &BusDevice, command: &Bar, control: &Bar) -> Option<[PortRegion; 2]> {
    let command = narf_bus::hold_io_bar(device, command).ok()?;
    let control = narf_bus::hold_io_bar(device, control).ok()?;
    Some([command.subregion(0, COMMAND_LEN)?, control.subregion(2, 1)?])
}

/// The ranges of a channel in compatibility mode, which the first driver that
/// asks has for itself.
fn legacy_ports(channel: usize) -> Option<[PortClaim; 2]> {
    let (command, control, _) = LEGACY[channel];
    Some([
        narf_bus::claim_ports(command, COMMAND_LEN, "ata_piix").ok()?,
        narf_bus::claim_ports(control, 1, "ata_piix").ok()?,
    ])
}

// ── the function ──────────────────────────────────────────────────

/// One PIIX/ICH IDE function.
pub struct Controller {
    pub pci: narf_bus::PcieAddr,
    pub channels: Vec<Arc<Channel>>,
    function: Arc<Function>,
    model: Model,
    /// The configuration header across a suspend.
    saved: IrqSafeSpinLock<Option<narf_bus::pci::SavedPciConfig>>,
}

impl core::fmt::Debug for Controller {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Controller")
            .field("pci", &self.pci)
            .field("channels", &self.channels)
            .finish_non_exhaustive()
    }
}

static CONTROLLERS: SharedRegistryLock<Vec<Arc<Controller>>> = SharedRegistryLock::new(Vec::new());

/// Every installed controller.
pub fn controllers() -> Vec<Arc<Controller>> {
    CONTROLLERS.lock().clone()
}

/// The interrupt handler; `cookie` is a leaked `Arc<Controller>`. It looks
/// at both channels: they share a line in native mode, and with one each a
/// look at the other costs one register read.
fn isr(cookie: u64) -> IrqStatus {
    // SAFETY: the reference was leaked for this handler at installation.
    let c = unsafe { &*(cookie as *const Controller) };
    let mut ours = false;
    for ch in &c.channels {
        ours |= ch.engine.service();
    }
    if ours {
        IrqStatus::Handled
    } else {
        IrqStatus::None
    }
}

/// The handler for `c`, keeping a reference to it for good.
fn irq_action(c: &Arc<Controller>) -> narf_interrupts::IrqAction {
    narf_interrupts::IrqAction {
        name: "ata_piix",
        cookie: Arc::into_raw(Arc::clone(c)) as u64,
        handler: isr,
        domain: narf_lib::id::DomainId::DRIVER_1,
    }
}

/// Take the ISA interrupts of the channels in compatibility mode, which may
/// be shared like any other.
fn request_isa(c: &Arc<Controller>) -> bool {
    c.channels.iter().all(|ch| {
        let (gsi, trigger) = isa_gsi(LEGACY[usize::from(ch.no)].2);
        // SAFETY: the MADT is parsed before PCI probe, and the interrupt is
        // the one the channel is hard-wired to.
        let Ok(line) = (unsafe { SharedLine::get_gsi(gsi, trigger) }) else {
            return false;
        };
        let taken = line.request_irq(irq_action(c)).is_ok();
        // The controller stays for good, and so does its handler.
        core::mem::forget(line);
        taken
    })
}

/// The global interrupt and trigger mode of ISA interrupt `irq`.
fn isa_gsi(irq: u8) -> (u32, Trigger) {
    let mut o = [narf_acpi::IsaOverride::default(); narf_acpi::MAX_ISA_OVERRIDES];
    let n = narf_acpi::copy_isa_overrides(&mut o);
    match o[..n].iter().find(|o| o.bus == 0 && o.source == irq) {
        Some(o) => (
            o.gsi,
            Trigger {
                level: o.flags >> 2 & 3 == 3,
                active_low: o.flags & 3 == 3,
            },
        ),
        None => (
            u32::from(irq),
            Trigger {
                level: false,
                active_low: false,
            },
        ),
    }
}

fn request_intx(c: &Arc<Controller>) -> bool {
    let f = &c.function;
    match Intx::request(&f.cap, &f.device, irq_action(c)) {
        Some(line) => {
            core::mem::forget(line);
            true
        }
        None => false,
    }
}

/// ICH6R answers to two drivers: make sure its AHCI side is off
/// (`piix_disable_ahci`).
fn disable_ahci(device: &BusDevice) -> Result<(), ProbeError> {
    const GHC: u64 = 0x04;
    const AE: u32 = 1 << 31;
    // SAFETY: probe owns the function.
    let Ok(m) = (unsafe { narf_bus::map_bar(device, 5) }) else {
        return Ok(());
    };
    if m.kind == BarKind::Io || m.len < 64 {
        return Ok(());
    }
    // SAFETY: the global control register lies within the mapped BAR.
    unsafe {
        let v = m.read32(GHC);
        if v & AE != 0 {
            m.write32(GHC, v & !AE);
            if m.read32(GHC) & AE != 0 {
                return Err(ProbeError::BadDevice);
            }
        }
    }
    Ok(())
}

/// Clevo's M570U disables the CD-ROM channel through a bit the datasheet
/// calls unused (`piix_iocfg_bit18_quirk`).
fn bit18_quirk(cfg: &dyn Config, iocfg: u32) {
    use narf_firmware_smbios::{boot_table, DmiField, DmiIdent};
    if iocfg & 1 << 18 == 0 {
        return;
    }
    let Some(id) = boot_table().map(DmiIdent::decode) else {
        return;
    };
    let has = |f, want: &[u8]| {
        id.get(f)
            .is_some_and(|v| v.windows(want.len()).any(|w| w == want))
    };
    if has(DmiField::SysVendor, b"Clevo Co.") && has(DmiField::ProductName, b"M570U") {
        cfg.write32(chip::IOCFG, iocfg & !(1 << 18));
    }
}

/// The SATA register window, if it is there and works
/// (`piix_init_sidpr`).
fn sidpr(device: &BusDevice, model: Model, map: &[Slot; 4]) -> Option<Arc<Sidpr>> {
    // Samsung's DB-P70 reports a link on a port that has none.
    let db_p70 = device.id.device == 0x2920
        && (device.id.subsystem_vendor, device.id.subsystem_id) == (0x144D, 0xB049);
    if !model.has_sidpr() || db_p70 || map.contains(&Slot::Ide) {
        return None;
    }
    let bar = io_bar(device, 5)?;
    if bar.size != SIDPR_LEN {
        return None;
    }
    let s = Sidpr {
        ports: narf_bus::hold_io_bar(device, &bar).ok()?,
        lock: IrqSafeSpinLock::new(()),
    };
    // It does not work everywhere: try it by turning link power management
    // off, which is wanted anyway.
    let c = s.read(0, Scr::Control);
    if c & 0xF00 != 0x300 {
        s.write(0, Scr::Control, c | 0x300);
        if s.read(0, Scr::Control) & 0xF00 != 0x300 {
            return None;
        }
    }
    Some(Arc::new(s))
}

/// Read the SATA port map and switch the ports on.
fn sata_map(cfg: &dyn Config, model: Model) -> Result<Option<[Slot; 4]>, ProbeError> {
    let Some(db) = model.map_db() else {
        return Ok(None);
    };
    let map = db.select(cfg.read8(chip::ICH5_PMR));
    if map.contains(&Slot::Reserved) {
        return Err(ProbeError::Other("ata_piix: invalid port map"));
    }
    let pcs = cfg.read16(chip::ICH5_PCS);
    if pcs | db.port_enable != pcs {
        cfg.write16(chip::ICH5_PCS, pcs | db.port_enable);
        pause_ms(150);
    }
    Ok(Some(map))
}

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    use narf_bus::pci::cmd;
    let BusAddr::Pcie(pci) = device.addr else {
        return Err(ProbeError::BadDevice);
    };
    let id = device.id;
    let model = chip::model(id.device, id.subsystem_vendor, id.subsystem_id)
        .ok_or(ProbeError::NotForThisDriver)?;
    // In AHCI mode the function belongs to the AHCI driver.
    if id.class >> 8 == 0x0106 {
        return Err(ProbeError::NotForThisDriver);
    }
    if controllers().iter().any(|c| c.pci == pci) {
        return Ok(());
    }
    if id.device == 0x2652 {
        disable_ahci(&device)?;
    }
    let bars: Vec<_> = (0..5).map(|i| io_bar(&device, i)).collect();
    let mut dma = narf_bus::dma::configure(&device).map_err(|_| ProbeError::BadDevice)?;
    dma.dma_set_mask_and_coherent(u64::from(u32::MAX))
        .map_err(|_| ProbeError::BadDevice)?;
    narf_bus::pci::set_command(&cap, &device, cmd::IO_SPACE | cmd::BUS_MASTER)
        .map_err(|_| ProbeError::BadDevice)?;
    if model.check_intx() {
        let _ = narf_bus::pci::clear_command(&cap, &device, cmd::INTX_DISABLE);
    }

    let function = Arc::new(Function { device, cap });
    let cfg = ConfigSpace(Arc::clone(&function));
    let device = &function.device;
    let iocfg = cfg.read32(chip::IOCFG);
    let map = sata_map(&cfg, model)?;
    let window = map.as_ref().and_then(|m| sidpr(device, model, m));
    bit18_quirk(&cfg, iocfg);

    // Each channel is native or in compatibility mode by itself; the
    // interrupts are the function's only when both are native.
    let native = |c: usize| id.class >> (2 * c) & 1 != 0;
    let legacy_irq = id.class >> 8 == 0x0101 && !(native(0) && native(1));
    let info = chip::channels(model, map);
    let host = Arc::new(Host::new(Box::new(cfg), iocfg, dma.clone()));
    let bus_master = bars[4]
        .as_ref()
        .and_then(|bar| narf_bus::hold_io_bar(device, bar).ok());
    let mut channels = Vec::new();
    for c in 0..2usize {
        let legacy = id.class >> 8 == 0x0101 && !native(c);
        if !legacy && (bars[2 * c].is_none() || bars[2 * c + 1].is_none()) {
            continue;
        }
        // The firmware switches off channels that are not wired.
        let enable = if c == 0 { 0x40 } else { 0x42 };
        if !info[c].model.is_sata() && host.cfg.read16(enable) & 0x8000 == 0 {
            continue;
        }
        let claims = if legacy { legacy_ports(c) } else { None };
        let ranges = match (&claims, &bars[2 * c], &bars[2 * c + 1]) {
            (Some([command, control]), _, _) => Some([command.region(), control.region()]),
            (None, Some(command), Some(control)) if !legacy => {
                native_ports(device, command, control)
            }
            _ => None,
        };
        // Another driver has the ports, and the bus said which one.
        let Some([command, control]) = ranges else {
            continue;
        };
        let ports = Ports {
            command,
            control,
            bus_master: bus_master.and_then(|b| b.subregion(8 * c as u16, BUS_MASTER_LEN)),
            wide: !model.pio16_only(),
            sidpr: window.clone().map(|w| (w, c as u8)),
            _legacy: claims,
        };
        let cable = chip::cable(
            info[c].model,
            c as u8,
            iocfg,
            (id.device, id.subsystem_vendor, id.subsystem_id),
        );
        let ch = Channel::new(
            Arc::clone(&host),
            c as u8,
            info[c],
            cable,
            bus_master.is_some(),
            Box::new(ports),
        )
        .map_err(|_| ProbeError::NoMemory)?;
        channels.push(Arc::new(ch));
    }
    let c = Arc::new(Controller {
        pci,
        channels,
        function: Arc::clone(&function),
        model,
        saved: IrqSafeSpinLock::new(None),
    });
    // Without a bus master every command runs with interrupts masked.
    let routed = if bus_master.is_none() {
        false
    } else if legacy_irq {
        request_isa(&c)
    } else {
        request_intx(&c)
    };
    let _ = writeln!(
        narf_console::Writer,
        "  ata_piix: {model:?}, {} channels, {} interrupts{}",
        c.channels.len(),
        match (routed, legacy_irq) {
            (false, _) => "no",
            (true, true) => "ISA",
            (true, false) => "INTx",
        },
        if window.is_some() {
            ", SATA link control"
        } else {
            ""
        }
    );
    install(&c);
    // libata numbers both ports of a function, present or not.
    let (print_id, host_no) = narf_filesystem::sysfs::block_host::alloc_ata_ports(2);
    for ch in &c.channels {
        ch.scan();
        disk::publish(
            ch,
            &dma,
            &Place {
                pci,
                pci_id: (id.vendor, id.device),
                print_id: print_id + u32::from(ch.no),
                host_no: host_no + u32::from(ch.no),
                channel: ch.no,
            },
        );
    }
    Ok(())
}

// ── power management ──────────────────────────────────────────────

fn install(c: &Arc<Controller>) {
    CONTROLLERS.lock().push(Arc::clone(c));
    narf_power::device_pm::register_device_pm("ata_piix", suspend_all, resume_all);
    narf_power::system::register_shutdown_hook("ata_piix", shutdown_all);
}

fn all_channels() -> Vec<Arc<Channel>> {
    controllers()
        .iter()
        .flat_map(|c| c.channels.iter().cloned())
        .collect()
}

fn suspend_all() -> Result<(), narf_power::device_pm::DeviceSuspendError> {
    let all = all_channels();
    for (i, ch) in all.iter().enumerate().rev() {
        if ch.quiesce(false).is_err() {
            // The fan-out does not resume a driver that failed.
            for done in &all[i + 1..] {
                done.resume();
            }
            return Err(narf_power::device_pm::DeviceSuspendError::Busy);
        }
    }
    for c in controllers() {
        let f = &c.function;
        *c.saved.lock() = narf_bus::pci::save_config(&f.cap, &f.device).ok();
    }
    Ok(())
}

fn resume_all() -> Result<(), narf_power::device_pm::DeviceSuspendError> {
    let mut ok = true;
    for c in controllers() {
        let f = &c.function;
        let saved = c.saved.lock().take();
        if let Some(saved) = saved {
            ok &= narf_bus::pci::restore_config(&f.cap, &f.device, &saved).is_ok();
        }
        ok &= sata_map(&ConfigSpace(Arc::clone(f)), c.model).is_ok();
        for ch in &c.channels {
            ch.resume();
        }
    }
    if ok {
        Ok(())
    } else {
        Err(narf_power::device_pm::DeviceSuspendError::DriverError)
    }
}

fn shutdown_all() {
    for ch in all_channels().iter().rev() {
        let _ = ch.quiesce(true);
    }
}

pub fn register_pci_driver() {
    for (device, _) in chip::IDS {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: "ata_piix",
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: 0x8086,
                device: *device,
            },
            probe,
        });
    }
}
