// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2005 David Brownell
// Copyright (C) 2008 Secret Lab Technologies Ltd.
// Linux sources for portions of this file:
// - drivers/spi/spi.c (GPL-2.0-or-later): spi_register_controller,
//   of_register_spi_devices, of_spi_parse_dt, acpi_register_spi_devices,
//   acpi_spi_add_resource, spi_add_device, spi_setup, spi_match_device.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/spi/spi.c
//   Original authors: David Brownell, Grant Likely, Mika Westerberg
// Modified for NARF (Rust rewrite). 2026-12-22.
// Linux kernel credits: see LICENSES.md.

//! SPI devices and the drivers that bind them.
//!
//! A device on a SPI bus cannot be probed for: firmware has to say what
//! sits behind each chip select. When a controller registers
//! ([`crate::registry::register_unique`]), [`register_devices`] creates a
//! [`SpiClient`] (`struct spi_device`) for
//!
//! - every enabled child of the controller's Devicetree node
//!   (`of_register_spi_devices`), and
//! - every present ACPI device whose `SpiSerialBus` resource names the
//!   controller's companion (`acpi_register_spi_devices`),
//!
//! and offers it to the registered [`SpiDriver`]s. A driver registering
//! later is offered the devices already there, so neither order matters.
//! Matching is `spi_match_device`: the Devicetree `compatible` strings,
//! then the ACPI IDs (with `PRP0001` devices matched on their `_DSD`
//! `compatible`), then the driver's ID table against the modalias.
//!
//! A bound driver talks to its device through [`SpiClient::claim`], an
//! exclusive [`SpiDevice`] session whose every transaction programs the
//! device's own chip select, mode and clock under the controller's
//! [`BusLock`]. Several devices can therefore share one bus.
//!
//! A probe that needs a provider which has not registered yet returns
//! [`narf_bus::ProbeError::Other`]; the device stays unbound and is offered
//! again by [`probe_deferred`], which every `narf_bus::probe_all_dt` walk
//! runs.
//!
//! LINUX-GAP: one chip select per device; no controller here drives an
//! active-high chip select, so such a device is refused; no dual, quad or
//! octal lanes (dropped, as `spi_setup` drops modes a controller lacks);
//! `cs-gpios` and the CS setup and hold delays are not driven; no `_DEP`
//! wait; no Apple `_DSM` properties; bus numbers count up and ignore the `spi<N>`
//! alias; devices are not removed again.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_aml::acpi_scan::AcpiDevice;
use narf_aml::resource::ResourceItem;
use narf_aml::serial_bus::{self, AcpiIdentity, AcpiIrq, SerialBusKind};
use narf_bus::of_bus::{OfChild, OfNode};
use narf_bus::ProbeError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::registry::{self, BusLock};
use crate::spidev::{mode, spi_mode_of};
use crate::{SpiBus, SpiClaimError, SpiDevice, SpiDeviceConfig, SpiError, SpiMode, SpiWiring};

/// What the firmware says about one device (`struct spi_device` before
/// `spi_add_device`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpiBoardInfo {
    /// `spi->modalias`.
    pub modalias: String,
    pub cs: u8,
    /// `spi->max_speed_hz`; 0 when the firmware gives none.
    pub max_speed_hz: u32,
    /// `spi->mode`: [`crate::spidev::mode`] bits.
    pub mode: u32,
    /// `spi->bits_per_word`; 0 means 8.
    pub bits_per_word: u8,
    /// `spi->cs_inactive`: the least time chip select stays high between
    /// transactions.
    pub cs_inactive_ns: u32,
    pub firmware: SpiFirmware,
}

/// The firmware node a device came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpiFirmware {
    Of {
        node: OfNode,
        compatible: Vec<String>,
    },
    Acpi {
        /// `acpi_dev_name(adev)`.
        name: String,
        handle: String,
        identity: AcpiIdentity,
        irq: Option<AcpiIrq>,
    },
}

/// One device on a SPI bus (`struct spi_device`).
#[derive(Debug)]
pub struct SpiClient {
    bus: Arc<dyn SpiBus>,
    lock: Arc<BusLock>,
    name: String,
    info: SpiBoardInfo,
    /// The bound driver's name.
    driver: IrqSafeSpinLock<Option<&'static str>>,
    /// A probe is running or a driver is bound.
    busy: AtomicBool,
    /// A driver was turned away while `busy` was set: offer the device
    /// again.
    again: AtomicBool,
    /// A probe is waiting for a provider ([`ProbeError::Other`]).
    waiting: AtomicBool,
    /// A [`SpiDevice`] session is open.
    claimed: Arc<AtomicBool>,
}

impl SpiClient {
    /// `dev_name(&spi->dev)`: `spi-<ACPI name>` or `spi<bus>.<cs>`.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn bus(&self) -> &Arc<dyn SpiBus> {
        &self.bus
    }

    pub fn info(&self) -> &SpiBoardInfo {
        &self.info
    }

    pub fn cs(&self) -> u8 {
        self.info.cs
    }

    pub fn modalias(&self) -> &str {
        &self.info.modalias
    }

    /// The device's Devicetree node.
    pub fn of_node(&self) -> Option<&OfNode> {
        match &self.info.firmware {
            SpiFirmware::Of { node, .. } => Some(node),
            SpiFirmware::Acpi { .. } => None,
        }
    }

    /// The device's ACPI companion.
    pub fn acpi_handle(&self) -> Option<&str> {
        match &self.info.firmware {
            SpiFirmware::Acpi { handle, .. } => Some(handle),
            SpiFirmware::Of { .. } => None,
        }
    }

    /// The interrupt an ACPI device's `_CRS` names. A Devicetree driver
    /// resolves `interrupts` from [`Self::of_node`] itself.
    pub fn acpi_irq(&self) -> Option<&AcpiIrq> {
        match &self.info.firmware {
            SpiFirmware::Acpi { irq, .. } => irq.as_ref(),
            SpiFirmware::Of { .. } => None,
        }
    }

    /// The name of the driver bound to the device.
    pub fn driver(&self) -> Option<&'static str> {
        *self.driver.lock()
    }

    /// The device's directory below `/sys/devices`, for the devices a
    /// driver creates under it.
    pub fn sysfs_path(&self) -> Option<String> {
        crate::sysfs::device_path(self)
    }

    /// `spi_max_message_size(spi)`.
    pub fn max_message_size(&self) -> usize {
        self.bus.max_message_size()
    }

    /// Open the exclusive session a bound driver talks through. `Busy`
    /// while another session is open; `Unsupported` on a controller that
    /// cannot keep chip select low across a whole transaction.
    pub fn claim(&self) -> Result<Box<dyn SpiDevice>, SpiClaimError> {
        self.claim_with_mode(spi_mode_of(self.info.mode))
    }

    /// [`Self::claim`] in `mode` instead of the firmware's, for a driver
    /// that sets `spi->mode` before `spi_setup`.
    pub fn claim_with_mode(&self, mode: SpiMode) -> Result<Box<dyn SpiDevice>, SpiClaimError> {
        if self.claimed.swap(true, Ordering::AcqRel) {
            return Err(SpiClaimError::Busy);
        }
        let session = ClaimGuard(self.claimed.clone());
        let config = SpiDeviceConfig {
            mode,
            freq_hz: self.info.max_speed_hz,
            cs: self.info.cs,
            wiring: SpiWiring::SeparateData,
            post_cs_delay_ns: self.info.cs_inactive_ns,
        };
        if !self.bus.supports_messages() {
            return Err(SpiClaimError::Unsupported);
        }
        let mut device = MessageDevice {
            bus: self.bus.clone(),
            lock: self.lock.clone(),
            config,
            _session: session,
        };
        // spi_setup(): a clock or chip select the controller cannot do
        // fails here, not in the middle of a transfer.
        device.setup().map_err(SpiClaimError::Bus)?;
        Ok(Box::new(device))
    }
}

/// Clears [`SpiClient::claimed`] when the session goes.
#[derive(Debug)]
struct ClaimGuard(Arc<AtomicBool>);

impl Drop for ClaimGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The [`SpiDevice`] of a [`SpiClient`] on a controller that runs whole
/// messages.
#[derive(Debug)]
struct MessageDevice {
    bus: Arc<dyn SpiBus>,
    lock: Arc<BusLock>,
    config: SpiDeviceConfig,
    _session: ClaimGuard,
}

impl MessageDevice {
    /// Program chip select, mode and clock. The caller holds the bus.
    fn select(&self) -> Result<(), SpiError> {
        self.bus.set_mode(self.config.mode)?;
        self.bus.set_freq(self.config.freq_hz)?;
        self.bus.set_cs(self.config.cs)
    }

    fn setup(&mut self) -> Result<(), SpiError> {
        let lock = self.lock.clone();
        let _bus = lock.lock();
        self.select()
    }
}

impl SpiDevice for MessageDevice {
    fn transaction(&mut self, write: &[u8], read: &mut [u8]) -> Result<(), SpiError> {
        if write.len().saturating_add(read.len()) > self.bus.max_message_size() {
            return Err(SpiError::BufferTooLarge);
        }
        let _bus = self.lock.lock();
        // Another device may have used the bus since.
        self.select()?;
        let done = self.bus.write_then_read(write, read);
        let settle = self.config.post_cs_delay_ns;
        if settle != 0 {
            narf_time::busy_wait_cycles(narf_time::ns_to_cycles(u64::from(settle)));
        }
        done
    }
}

// ── Drivers ─────────────────────────────────────────────────────────

/// Probe for one matched device.
pub type SpiProbeFn = fn(client: &Arc<SpiClient>) -> Result<(), ProbeError>;

/// One SPI driver (`struct spi_driver`).
#[derive(Copy, Clone)]
pub struct SpiDriver {
    /// Driver name; the registration key.
    pub name: &'static str,
    /// `of_match_table`.
    pub of_match: &'static [&'static str],
    /// `acpi_match_table`.
    pub acpi_match: &'static [&'static str],
    /// `id_table`, compared with [`SpiClient::modalias`]. Empty: the
    /// modalias has to equal `name`.
    pub id_table: &'static [&'static str],
    pub probe: SpiProbeFn,
}

impl core::fmt::Debug for SpiDriver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SpiDriver")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl SpiDriver {
    /// `spi_match_device`.
    pub fn matches(&self, info: &SpiBoardInfo) -> bool {
        let by_firmware = match &info.firmware {
            SpiFirmware::Of { compatible, .. } => compatible
                .iter()
                .any(|c| self.of_match.contains(&c.as_str())),
            SpiFirmware::Acpi { identity, .. } => identity.matches(self.acpi_match, self.of_match),
        };
        by_firmware
            || if self.id_table.is_empty() {
                info.modalias == self.name
            } else {
                self.id_table.contains(&info.modalias.as_str())
            }
    }
}

static DRIVERS: IrqSafeSpinLock<Vec<SpiDriver>> = IrqSafeSpinLock::new(Vec::new());
static CLIENTS: IrqSafeSpinLock<Vec<Arc<SpiClient>>> = IrqSafeSpinLock::new(Vec::new());

/// `spi_register_driver`: register (or replace, keyed by name) a driver
/// and offer it the devices no driver has.
pub fn register_driver(driver: SpiDriver) {
    narf_bus::register_deferred_probe("spi", probe_deferred);
    {
        let mut drivers = DRIVERS.lock();
        match drivers.iter_mut().find(|d| d.name == driver.name) {
            Some(slot) => *slot = driver,
            None => drivers.push(driver),
        }
    }
    for client in clients() {
        attach(&client, &[driver]);
    }
}

/// Every device, in creation order.
pub fn clients() -> Vec<Arc<SpiClient>> {
    CLIENTS.lock().clone()
}

/// The device at chip select `cs` of the bus named `bus`.
pub fn find_client(bus: &str, cs: u8) -> Option<Arc<SpiClient>> {
    CLIENTS
        .lock()
        .iter()
        .find(|c| c.bus.name() == bus && c.info.cs == cs)
        .cloned()
}

/// Offer every device whose probe waits for a provider to the drivers again
/// (`deferred_probe_work_func`). Returns how many bound.
pub fn probe_deferred() -> usize {
    let drivers = DRIVERS.lock().clone();
    clients()
        .iter()
        .filter(|c| c.waiting.swap(false, Ordering::AcqRel) && attach(c, &drivers))
        .count()
}

/// `device_attach`: probe the drivers that match, in registration order,
/// until one takes the device. No lock is held across a probe; a driver
/// that arrives during one is offered the device after it. A probe must not
/// register drivers or retry deferred ones itself.
fn attach(client: &Arc<SpiClient>, drivers: &[SpiDriver]) -> bool {
    let mut offer = drivers.to_vec();
    loop {
        if client.busy.swap(true, Ordering::SeqCst) {
            // Someone else is probing or has bound the device. Leave word
            // for them, then look again: a prober that gave up before it
            // could see the word has cleared `busy` by now.
            client.again.store(true, Ordering::SeqCst);
            if client.busy.load(Ordering::SeqCst) {
                return false;
            }
            continue;
        }
        if probe(client, &offer) {
            return true;
        }
        client.busy.store(false, Ordering::SeqCst);
        if !client.again.swap(false, Ordering::SeqCst) {
            return false;
        }
        offer = DRIVERS.lock().clone();
    }
}

/// Try the drivers that match. The caller holds `busy`.
fn probe(client: &Arc<SpiClient>, drivers: &[SpiDriver]) -> bool {
    for driver in drivers.iter().filter(|d| d.matches(&client.info)) {
        match (driver.probe)(client) {
            Ok(()) => {
                *client.driver.lock() = Some(driver.name);
                return true;
            }
            Err(ProbeError::NotForThisDriver) => {}
            Err(e) => {
                if matches!(e, ProbeError::Other(_)) {
                    client.waiting.store(true, Ordering::Release);
                }
                let _ = writeln!(
                    narf_console::Writer,
                    "  {}: {}: probe failed ({:?})",
                    driver.name,
                    client.name,
                    e
                );
            }
        }
    }
    false
}

// ── Adding devices ──────────────────────────────────────────────────

/// Why [`add_device`] refused a device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AddError {
    /// The bus is not registered.
    NoBus,
    /// `-EINVAL`: the controller has no such chip select.
    InvalidCs,
    /// `-EINVAL`: mode bits the controller lacks.
    UnsupportedMode,
    /// `-EINVAL`: a word size the controller lacks.
    UnsupportedWordSize,
    /// `-EBUSY`: another device has the chip select.
    CsInUse,
}

/// Mode bits `spi_setup` drops with a warning when the controller lacks
/// them: the device still works on one data line.
const LANE_MODES: u32 =
    mode::TX_DUAL | mode::TX_QUAD | mode::TX_OCTAL | mode::RX_DUAL | mode::RX_QUAD | mode::RX_OCTAL;

/// `spi_add_device` and the `spi_setup` it runs: check `info` against the
/// controller, create the device and offer it to the drivers.
pub fn add_device(
    bus: &Arc<dyn SpiBus>,
    mut info: SpiBoardInfo,
) -> Result<Arc<SpiClient>, AddError> {
    let (nr, lock) = registry::entry(bus.name()).ok_or(AddError::NoBus)?;
    if info.cs >= bus.num_chipselect() {
        return Err(AddError::InvalidCs);
    }
    info.mode &= !(LANE_MODES & !bus.mode_bits());
    if info.mode & !bus.mode_bits() != 0 {
        return Err(AddError::UnsupportedMode);
    }
    match info.bits_per_word {
        0 => info.bits_per_word = 8,
        8 => {}
        _ => return Err(AddError::UnsupportedWordSize),
    }
    let limit = bus.max_speed_hz();
    if limit != 0 && (info.max_speed_hz == 0 || info.max_speed_hz > limit) {
        info.max_speed_hz = limit;
    }
    let name = match &info.firmware {
        SpiFirmware::Acpi { name, .. } => format!("spi-{name}"),
        SpiFirmware::Of { .. } => format!("spi{nr}.{}", info.cs),
    };
    let client = Arc::new(SpiClient {
        bus: bus.clone(),
        lock,
        name,
        info,
        driver: IrqSafeSpinLock::new(None),
        busy: AtomicBool::new(false),
        again: AtomicBool::new(false),
        waiting: AtomicBool::new(false),
        claimed: Arc::new(AtomicBool::new(false)),
    });
    {
        let mut clients = CLIENTS.lock();
        // spi_dev_check(): one device per chip select.
        if clients
            .iter()
            .any(|c| c.bus.name() == bus.name() && c.info.cs == client.info.cs)
        {
            return Err(AddError::CsInUse);
        }
        clients.push(client.clone());
    }
    crate::sysfs::device_added(&client);
    let drivers = DRIVERS.lock().clone();
    attach(&client, &drivers);
    Ok(client)
}

/// `spi_register_controller`'s last step: create a device for every
/// Devicetree child and every ACPI device behind `bus`. Runs AML; call it
/// with no spinlock held.
pub fn register_devices(bus: &Arc<dyn SpiBus>) {
    if let Some(path) = bus.of_node() {
        if let Some(blob) = narf_bus::of_bus::boot_blob() {
            register_of_devices(bus, blob, &path);
        }
    }
    if bus.acpi_companion().is_some() {
        register_acpi_devices(bus, &acpi_devices());
    }
}

// ── Devicetree ──────────────────────────────────────────────────────

/// Why a Devicetree child makes no device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OfError {
    /// No `compatible`: "cannot find modalias".
    NoCompatible,
    /// "has no valid 'reg' property".
    BadReg,
    /// `parallel-memories`, which needs a multi-CS controller.
    ParallelMemories,
}

/// `of_spi_parse_dt_cs_delay` in nanoseconds. Linux keeps values above
/// `U16_MAX` in whole microseconds, rounded up.
fn cs_delay_ns(child: &OfChild, name: &str) -> u32 {
    match child.u32(name) {
        Some(ns) if ns > u32::from(u16::MAX) => ns.div_ceil(1000).saturating_mul(1000),
        Some(ns) => ns,
        None => 0,
    }
}

/// `of_spi_parse_dt`.
pub fn parse_of_child(child: &OfChild) -> Result<SpiBoardInfo, OfError> {
    let modalias = String::from(child.alias().ok_or(OfError::NoCompatible)?);
    let mut bits = 0;
    for (name, bit) in [
        ("spi-cpha", mode::CPHA),
        ("spi-cpol", mode::CPOL),
        ("spi-3wire", mode::THREE_WIRE),
        ("spi-lsb-first", mode::LSB_FIRST),
        ("spi-cs-high", mode::CS_HIGH),
    ] {
        if child.flag(name) {
            bits |= bit;
        }
    }
    bits |= match child.u32("spi-tx-bus-width") {
        Some(2) => mode::TX_DUAL,
        Some(4) => mode::TX_QUAD,
        Some(8) => mode::TX_OCTAL,
        _ => 0,
    };
    bits |= match child.u32("spi-rx-bus-width") {
        Some(2) => mode::RX_DUAL,
        Some(4) => mode::RX_QUAD,
        Some(8) => mode::RX_OCTAL,
        _ => 0,
    };
    if child.flag("parallel-memories") {
        return Err(OfError::ParallelMemories);
    }
    let cs = child
        .u32("reg")
        .and_then(|cs| u8::try_from(cs).ok())
        .ok_or(OfError::BadReg)?;
    Ok(SpiBoardInfo {
        modalias,
        cs,
        max_speed_hz: child.u32("spi-max-frequency").unwrap_or(0),
        mode: bits,
        bits_per_word: 0,
        cs_inactive_ns: cs_delay_ns(child, "spi-cs-inactive-delay-ns"),
        firmware: SpiFirmware::Of {
            node: child.node.clone(),
            compatible: child.compatible.clone(),
        },
    })
}

/// `of_register_spi_devices`: a device per enabled child of the
/// controller node at `path` in `blob`.
pub fn register_of_devices(bus: &Arc<dyn SpiBus>, blob: &'static [u8], path: &str) {
    for child in narf_bus::of_bus::available_children(blob, path) {
        let info = match parse_of_child(&child) {
            Ok(info) => info,
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  spi: {}: no device ({:?})",
                    child.node.path,
                    e
                );
                continue;
            }
        };
        report(&child.node.path, add_device(bus, info));
    }
}

// ── ACPI ────────────────────────────────────────────────────────────

/// One ACPI device `acpi_spi_device_alloc` accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpiSpiDevice {
    /// The controller's companion the `SpiSerialBus` names.
    pub controller: String,
    /// `DeviceSelection`, before the controller's translation.
    pub device_selection: u16,
    pub max_speed_hz: u32,
    /// [`crate::spidev::mode`] bits.
    pub mode: u32,
    pub bits_per_word: u8,
    pub name: String,
    pub handle: String,
    pub irq: Option<AcpiIrq>,
}

/// `acpi_spi_add_resource` over every resource of `dev`, with `resolve`
/// standing in for `acpi_get_handle`. `None` for a device Linux makes no
/// SPI device for: absent, left to a platform driver, no `SpiSerialBus`,
/// one that names a missing or a second controller, or a connection speed
/// of 0.
pub fn lookup(
    dev: &AcpiDevice,
    items: &[ResourceItem],
    resolve: impl Fn(&str, &str) -> Option<String>,
) -> Option<AcpiSpiDevice> {
    if !enumerable(dev) {
        return None;
    }
    let handle = dev.handle.as_deref()?;
    let mut found: Option<AcpiSpiDevice> = None;
    for item in items {
        let ResourceItem::SpiSerialBus {
            device_selection,
            device_polarity_high,
            data_bit_length,
            clock_phase,
            clock_polarity,
            connection_speed,
            resource_source,
            ..
        } = item
        else {
            continue;
        };
        let controller = resolve(handle, resource_source)?;
        if found.as_ref().is_some_and(|f| f.controller != controller) {
            return None;
        }
        // Mode bits accumulate; the other fields come from the last one.
        let mut bits = found.as_ref().map_or(0, |f| f.mode);
        if *clock_phase == 1 {
            bits |= mode::CPHA;
        }
        if *clock_polarity == 1 {
            bits |= mode::CPOL;
        }
        if *device_polarity_high {
            bits |= mode::CS_HIGH;
        }
        found = Some(AcpiSpiDevice {
            controller,
            device_selection: *device_selection,
            max_speed_hz: *connection_speed,
            mode: bits,
            bits_per_word: *data_bit_length,
            name: dev.name.clone(),
            handle: String::from(handle),
            irq: serial_bus::irq_from_resources(items),
        });
    }
    found.filter(|f| f.max_speed_hz != 0)
}

fn enumerable(dev: &AcpiDevice) -> bool {
    serial_bus::enumerated_by_parent(dev) && serial_bus::status_present(dev)
}

/// An [`AcpiSpiDevice`] with what drivers match it on.
pub type AcpiSpiEntry = (AcpiSpiDevice, AcpiIdentity);

/// The devices of `scanned` with a usable `SpiSerialBus`. Runs `_CRS`, and
/// `_DSD` for a `PRP0001` device.
pub fn acpi_devices_of(scanned: &[AcpiDevice]) -> Vec<AcpiSpiEntry> {
    scanned
        .iter()
        .filter(|dev| enumerable(dev))
        .filter_map(|dev| {
            let items = narf_aml::prt_crs::evaluate_crs_for(dev.handle.as_deref()?).ok()?;
            let found = lookup(dev, &items, serial_bus::resolve_resource_source)?;
            Some((found, AcpiIdentity::of(dev)))
        })
        .collect()
}

static ACPI_DEVICES: IrqSafeSpinLock<Option<Arc<Vec<AcpiSpiEntry>>>> = IrqSafeSpinLock::new(None);

/// [`acpi_devices_of`] the machine, evaluated on the first call only.
fn acpi_devices() -> Arc<Vec<AcpiSpiEntry>> {
    if let Some(found) = ACPI_DEVICES.lock().clone() {
        return found;
    }
    let found = Arc::new(acpi_devices_of(&narf_aml::acpi_scan::acpi_bus_scan()));
    ACPI_DEVICES.lock().get_or_insert(found).clone()
}

/// `acpi_register_spi_devices`: a device per entry of `devices` behind
/// `bus`'s companion that no bus core has created yet.
pub fn register_acpi_devices(bus: &Arc<dyn SpiBus>, devices: &[AcpiSpiEntry]) {
    let Some(companion) = bus.acpi_companion() else {
        return;
    };
    for (dev, identity) in devices.iter().filter(|(d, _)| d.controller == companion) {
        // ctlr->fw_translate_cs()
        let Some(cs) = bus.translate_acpi_cs(dev.device_selection) else {
            continue;
        };
        if !serial_bus::set_enumerated(&dev.handle, SerialBusKind::Spi) {
            continue;
        }
        let added = add_device(
            bus,
            SpiBoardInfo {
                modalias: String::from(identity.modalias()),
                cs,
                max_speed_hz: dev.max_speed_hz,
                mode: dev.mode,
                bits_per_word: dev.bits_per_word,
                cs_inactive_ns: 0,
                firmware: SpiFirmware::Acpi {
                    name: dev.name.clone(),
                    handle: dev.handle.clone(),
                    identity: identity.clone(),
                    irq: dev.irq.clone(),
                },
            },
        );
        report(&dev.handle, added);
    }
}

fn report(node: &str, added: Result<Arc<SpiClient>, AddError>) {
    let _ = match added {
        Ok(client) => writeln!(
            narf_console::Writer,
            "  {}: {} at {} cs {}, driver {}",
            client.name,
            client.info.modalias,
            client.bus.name(),
            client.info.cs,
            client.driver().unwrap_or("none")
        ),
        Err(e) => writeln!(narf_console::Writer, "  spi: {node}: no device ({e:?})"),
    };
}

// ── Test support ────────────────────────────────────────────────────

/// Test-only: the drivers, the devices and the ACPI scan, taken out so a
/// smoke starts empty.
#[doc(hidden)]
#[derive(Debug)]
pub struct TestState {
    acpi: Option<Arc<Vec<AcpiSpiEntry>>>,
    drivers: Vec<SpiDriver>,
    clients: Vec<Arc<SpiClient>>,
}

/// Test-only: empty the driver and device lists and forget the ACPI scan.
#[doc(hidden)]
pub fn __take_for_test() -> TestState {
    let clients = core::mem::take(&mut *CLIENTS.lock());
    drop_devices(&clients);
    TestState {
        acpi: ACPI_DEVICES.lock().take(),
        drivers: core::mem::take(&mut *DRIVERS.lock()),
        clients,
    }
}

/// Test-only: put back what [`__take_for_test`] took, dropping what the
/// smoke added.
#[doc(hidden)]
pub fn __restore_for_test(state: TestState) {
    drop_devices(&__take_for_test().clients);
    for client in &state.clients {
        if let Some(handle) = client.acpi_handle() {
            serial_bus::set_enumerated(handle, SerialBusKind::Spi);
        }
        crate::sysfs::device_added(client);
    }
    *ACPI_DEVICES.lock() = state.acpi;
    *DRIVERS.lock() = state.drivers;
    *CLIENTS.lock() = state.clients;
}

fn drop_devices(clients: &[Arc<SpiClient>]) {
    for client in clients {
        if let Some(handle) = client.acpi_handle() {
            serial_bus::clear_enumerated(handle, SerialBusKind::Spi);
        }
        crate::sysfs::device_removed(client);
    }
}

#[cfg(feature = "kernel-test")]
#[path = "client_tests.rs"]
mod tests;
