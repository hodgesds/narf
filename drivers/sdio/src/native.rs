// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Standard PCI SDHCI ownership and SDIO function-driver dispatch.
//! Vendor-specific register interfaces and multi-slot quirks are gated.

use crate::{
    card::{Card, Config, FunctionInfo},
    pio::Registers,
};
use alloc::vec::Vec;
use narf_bus::{BusDevice, BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};
use narf_lib::sync::IrqSafeSpinLock;

mod acpi;
pub use acpi::probe_acpi;

/// The owned aperture behind its Linux host front-end profile
/// (`sdhci::port`); the generic profile is an exact passthrough.
pub type NativeRegisters = crate::sdhci::port::Ported<Aperture>;
pub type NativeCard = Card<NativeRegisters>;

/// Private aperture + retained live PCI authority. Every register access
/// checks revocation; the first failure permanently closes this adapter.
pub struct Mmio {
    region: MmioRegion,
    authority: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    gone: bool,
    identity: crate::pio::HostIdentity,
    /// This owner bound the oneshot INTx line and cleared INTx-disable.
    intx: bool,
    source_live: alloc::sync::Arc<crate::source::Lifetime>,
    source_intx: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
    /// This owner granted host DMA and set (read back) bus mastering.
    dma: bool,
    source_dma: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
}
impl core::fmt::Debug for Mmio {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SdhciMmio")
            .field("gone", &self.gone)
            .finish_non_exhaustive()
    }
}
fn invoke<T>(cap: &Cap<BusDeviceCap, Write>, operation: impl FnOnce() -> T) -> Result<T, CapError> {
    struct Operation<F>(F);
    impl<T, F: FnOnce() -> T> CapOp<BusDeviceCap, Write> for Operation<F> {
        type Output = T;
        fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
            Ok(self.0())
        }
    }
    cap.invoke(Operation(operation))
}
impl Drop for Mmio {
    fn drop(&mut self) {
        self.source_live.retire();
    }
}
impl Mmio {
    fn close(&mut self) {
        self.source_live.deny();
        self.gone = true;
    }
    fn access<T>(
        &mut self,
        offset: u32,
        width: u32,
        operation: impl FnOnce(&MmioRegion) -> T,
    ) -> Option<T> {
        if self.gone
            || !self.source_live.current()
            || offset % width != 0
            || u64::from(offset)
                .checked_add(u64::from(width))
                .is_none_or(|end| end > self.region.len)
        {
            self.close();
            return None;
        }
        let (intx, dma) = (self.intx, self.dma);
        match invoke(&self.authority, || {
            let command = narf_bus::pci::read_command(&self.authority, &self.device).ok()?;
            if !command_live(command, intx, dma) {
                return None;
            }
            Some(operation(&self.region))
        }) {
            Ok(Some(value)) => Some(value),
            _ => {
                self.close();
                None
            }
        }
    }
}
impl Registers for Mmio {
    fn source(&self) -> Option<crate::source::Source> {
        if self.gone || !self.source_live.current() {
            return None;
        }
        Some(crate::source::Source::pci(
            self.authority,
            self.device,
            self.source_live.clone(),
            self.source_intx.clone(),
            self.source_dma.clone(),
        ))
    }
    fn enable_intx(&mut self) -> bool {
        if self.gone || !self.source_live.current() || self.intx {
            return false;
        }
        let cleared = invoke(&self.authority, || {
            use narf_bus::pci::cmd::INTX_DISABLE;
            narf_bus::pci::clear_command(&self.authority, &self.device, INTX_DISABLE).ok()?;
            narf_bus::pci::read_command(&self.authority, &self.device).ok()
        });
        match cleared {
            Ok(Some(command)) if command_live(command, true, self.dma) => {
                self.intx = true;
                self.source_intx
                    .store(true, core::sync::atomic::Ordering::Release);
                true
            }
            _ => {
                self.close();
                false
            }
        }
    }
    fn host_identity(&self) -> Option<crate::pio::HostIdentity> {
        Some(self.identity)
    }
    /// sdhci-pci-core.c `sdhci_pci_enable_dma`: `pci_set_master` (after
    /// `sdhci_set_dma_mask`; NARF masks per allocation). Refused for a
    /// vendor whose Linux `pci_ids` entries carry fixes this crate does
    /// not model ([`dma_quirk_vendor`]); the host then stays PIO.
    fn enable_dma(&mut self) -> Option<narf_io::DmaDevice> {
        if self.gone || !self.source_live.current() || self.dma {
            return None;
        }
        if dma_quirk_vendor(self.device.id.vendor) {
            return None;
        }
        let device = narf_bus::dma::configure(&self.device).ok()?;
        let set = invoke(&self.authority, || {
            use narf_bus::pci::cmd::BUS_MASTER;
            narf_bus::pci::set_command(&self.authority, &self.device, BUS_MASTER).ok()?;
            narf_bus::pci::read_command(&self.authority, &self.device).ok()
        });
        match set {
            Ok(Some(command)) if command_live(command, self.intx, true) => {
                self.dma = true;
                self.source_dma
                    .store(true, core::sync::atomic::Ordering::Release);
                Some(device)
            }
            _ => {
                // Unknown bus-master state: close; the drop path still
                // tries to clear it.
                self.dma = true;
                self.close();
                None
            }
        }
    }
    /// Clear bus mastering with readback. Attempted even on a closed
    /// adapter while the authority is current: it is the safe direction.
    fn disable_dma(&mut self) -> bool {
        if !self.dma {
            return true;
        }
        let cleared = invoke(&self.authority, || {
            use narf_bus::pci::cmd::BUS_MASTER;
            narf_bus::pci::clear_command(&self.authority, &self.device, BUS_MASTER).ok()?;
            narf_bus::pci::read_command(&self.authority, &self.device).ok()
        });
        match cleared {
            Ok(Some(command))
                if command != u16::MAX && command & narf_bus::pci::cmd::BUS_MASTER == 0 =>
            {
                self.dma = false;
                self.source_dma
                    .store(false, core::sync::atomic::Ordering::Release);
                true
            }
            _ => {
                self.close();
                false
            }
        }
    }
    /// sdhci-pci-core.c `sdhci_pci_probe_slot`: `pm_caps =
    /// MMC_PM_KEEP_POWER`, plus `MMC_PM_WAKE_SDIO_IRQ` when
    /// `device_can_wakeup` — set by `pci.c::pci_pm_init` when the PM
    /// capability's `PME_Support` field is non-zero. ACPI-only wake
    /// capability is not modelled. Arming PME/the GPE route for a sleep
    /// state is the system-PM owner's (`narf-power` `pci_wake`).
    fn pm_caps(&mut self) -> crate::sdio::function::PmFlags {
        use crate::sdio::function::PmFlags;
        if self.gone || !self.source_live.current() {
            return PmFlags::NONE;
        }
        let device = self.device;
        let pme = invoke(&self.authority, || {
            // SAFETY: bounded standard capability walk over this exact
            // retained live function's configuration window.
            let Ok(Some(offset)) = (unsafe {
                narf_bus::pci_cap::find_cap(&device, narf_bus::pci_cap::id::POWER_MGMT)
            }) else {
                return false;
            };
            // PMC is the upper half of the first dword; `PME_Support` is
            // PMC[15:11] (`PCI_PM_CAP_PME_MASK`).
            u16::try_from(offset).ok().is_some_and(|offset| {
                narf_bus::pci::read_config32(&self.authority, &device, offset)
                    .is_ok_and(|dword| dword != u32::MAX && (dword >> 27) & 0x1f != 0)
            })
        })
        .unwrap_or(false);
        if pme {
            PmFlags::KEEP_POWER.union(PmFlags::WAKE_SDIO_IRQ)
        } else {
            PmFlags::KEEP_POWER
        }
    }
    fn read8(&mut self, offset: u32) -> u8 {
        self.access(offset, 1, |region| {
            // SAFETY: complete exact-width extent and current PCI invocation.
            unsafe { region.read8(u64::from(offset)) }
        })
        .unwrap_or(u8::MAX)
    }
    fn read16(&mut self, offset: u32) -> u16 {
        self.access(offset, 2, |region| {
            // SAFETY: complete aligned extent and current PCI invocation.
            unsafe { region.read16(u64::from(offset)) }
        })
        .unwrap_or(u16::MAX)
    }
    fn read32(&mut self, offset: u32) -> u32 {
        self.access(offset, 4, |region| {
            // SAFETY: complete aligned extent and current PCI invocation.
            unsafe { region.read32(u64::from(offset)) }
        })
        .unwrap_or(u32::MAX)
    }
    fn write8(&mut self, offset: u32, value: u8) {
        let _ = self.access(offset, 1, |region| {
            // SAFETY: complete exact-width extent and current PCI invocation.
            unsafe { region.write8(u64::from(offset), value) }
        });
    }
    fn write16(&mut self, offset: u32, value: u16) {
        let _ = self.access(offset, 2, |region| {
            // SAFETY: complete aligned extent and current PCI invocation.
            unsafe { region.write16(u64::from(offset), value) }
        });
    }
    fn write32(&mut self, offset: u32, value: u32) {
        let _ = self.access(offset, 4, |region| {
            // SAFETY: complete aligned extent and current PCI invocation.
            unsafe { region.write32(u64::from(offset), value) }
        });
    }
}

/// Whole-card ownership goes to a matching function driver (typically F1).
/// It may access related F0/F2 functions without parallel window owners.
#[derive(Clone, Copy, Debug)]
pub struct FunctionDriver {
    pub name: &'static str,
    pub vendor: u16,
    pub device: u16,
    pub function: u8,
    pub probe: fn(NativeCard),
}
static DRIVERS: IrqSafeSpinLock<Vec<FunctionDriver>> = IrqSafeSpinLock::new(Vec::new());
static CLAIMED: IrqSafeSpinLock<Vec<narf_bus::BusAddr>> = IrqSafeSpinLock::new(Vec::new());

#[derive(Clone, Copy, Eq, PartialEq)]
enum Claim {
    New,
    Existing,
    Full,
}
fn claim_once(claims: &mut Vec<narf_bus::BusAddr>, address: narf_bus::BusAddr) -> Claim {
    if claims.contains(&address) {
        return Claim::Existing;
    }
    if claims.len() == 32 {
        return Claim::Full;
    }
    claims.push(address);
    Claim::New
}

/// Drop a claim recorded by `claim_once` after a failed initialization,
/// so the host can be probed again instead of staying claimed forever.
/// Returns `true` when the address was claimed (and is now released).
fn release_claim(claims: &mut Vec<narf_bus::BusAddr>, address: narf_bus::BusAddr) -> bool {
    match claims.iter().position(|claimed| *claimed == address) {
        Some(index) => {
            claims.remove(index);
            true
        }
        None => false,
    }
}

/// Live owner command state: decode on, bus mastering exactly as this
/// owner's DMA grant says (off for PIO), and INTx-disable set unless this
/// owner bound its oneshot INTx line (then it must be clear).
fn command_live(command: u16, intx: bool, dma: bool) -> bool {
    use narf_bus::pci::cmd::{BUS_MASTER, INTX_DISABLE, MEM_SPACE};
    let mut expected = if intx {
        MEM_SPACE
    } else {
        MEM_SPACE | INTX_DISABLE
    };
    if dma {
        expected |= BUS_MASTER;
    }
    command != u16::MAX && command & (BUS_MASTER | MEM_SPACE | INTX_DISABLE) == expected
}

/// PCI vendors with Linux `sdhci-pci-core.c` `pci_ids` entries (Ricoh,
/// ENE, Marvell, JMicron, SysKonnect, VIA, Intel, O2 Micro, Arasan,
/// Synopsys, Genesys Logic, Realtek). Their per-device fixes include
/// `SDHCI_QUIRK_BROKEN_DMA`/`BROKEN_ADMA`, `32BIT_ADMA_SIZE`,
/// `NO_ENDATTR_IN_NOPDESC`, `BROKEN_64_BIT_DMA` and vendor DMA ops that
/// this crate does not carry, so the whole vendor stays PIO. AMD's class
/// match (`sdhci_amd`) changes reset/tuning only and keeps generic DMA.
pub fn dma_quirk_vendor(vendor: u16) -> bool {
    matches!(
        vendor,
        0x1180
            | 0x1524
            | 0x11ab
            | 0x197b
            | 0x1148
            | 0x1106
            | 0x8086
            | 0x1217
            | 0x16e6
            | 0x16c3
            | 0x17a0
            | 0x10ec
    )
}

/// Disable inherited DMA and decode before enabling the owned register
/// aperture. Readback must establish each transition before the next one.
fn configure_pio(
    activate: bool,
    mut update: impl FnMut(u16, u16) -> Result<u16, ()>,
) -> Result<(), ()> {
    use narf_bus::pci::cmd::{BUS_MASTER, INTX_DISABLE, MEM_SPACE};
    let mask = BUS_MASTER | MEM_SPACE | INTX_DISABLE;
    if update(BUS_MASTER | MEM_SPACE, INTX_DISABLE)? & mask != INTX_DISABLE {
        return Err(());
    }
    if activate {
        activate_pio(update)?;
    }
    Ok(())
}

/// Decode may be enabled only after sizing/mapping the owned control BAR.
fn activate_pio(mut update: impl FnMut(u16, u16) -> Result<u16, ()>) -> Result<(), ()> {
    use narf_bus::pci::cmd::{BUS_MASTER, INTX_DISABLE, MEM_SPACE};
    if update(0, MEM_SPACE)? & (BUS_MASTER | MEM_SPACE | INTX_DISABLE) != MEM_SPACE | INTX_DISABLE {
        return Err(());
    }
    Ok(())
}

pub fn register_function_driver(driver: FunctionDriver) -> bool {
    if driver.function == 0 || driver.function > 7 {
        return false;
    }
    let mut drivers = DRIVERS.lock();
    if drivers.len() == 16 || drivers.iter().any(|d| d.name == driver.name) {
        return false;
    }
    drivers.push(driver);
    true
}

/// Remove a function driver registered by [`register_function_driver`], by its
/// unique `name`. Returns `true` if one was removed. Used by the loadable-module
/// SDIO host to drop a module's matches before its text is unmapped.
pub fn unregister_function_driver(name: &str) -> bool {
    let mut drivers = DRIVERS.lock();
    match drivers.iter().position(|d| d.name == name) {
        Some(pos) => {
            drivers.remove(pos);
            true
        }
        None => false,
    }
}

/// Test-only: whether a function driver with `name` is registered.
#[cfg(feature = "kernel-test")]
pub fn registered_function_driver(name: &str) -> bool {
    DRIVERS.lock().iter().any(|d| d.name == name)
}
fn matching_driver(card: &NativeCard) -> Option<FunctionDriver> {
    DRIVERS.lock().iter().copied().find(|driver| {
        card.function(driver.function)
            .is_some_and(|FunctionInfo { vendor, device, .. }| {
                vendor == driver.vendor && device == driver.device
            })
    })
}

/// Decode the standard PCI SLOT_INFO byte (0x40). This profile supports
/// one slot; a multi-slot function needs independent per-slot ownership.
pub fn slot_bar(slot_info: u8) -> Option<u8> {
    let slots = ((slot_info >> 4) & 7) + 1;
    let bar = slot_info & 7;
    if slots == 1 && bar < 6 {
        Some(bar)
    } else {
        None
    }
}

/// Register both standard PCI interfaces: 0=PIO, 1=DMA-capable standard
/// registers. Both use PIO; interface 2 is vendor-specific and is excluded.
pub fn register_pci_driver() {
    for (name, prog_if) in [("sdhci-pio", 0), ("sdhci-standard", 1)] {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name,
            kind: narf_bus::MatchKind::ClassFull {
                class: 8,
                subclass: 5,
                prog_if,
            },
            probe,
        });
    }
    // Back `narf_bus::module_sdio` so a loadable `.ko` can register an SDIO
    // function-driver match. Idempotent.
    crate::module::install();
}

/// Map a card-initialisation outcome onto the bus arbitration
/// contract (bus spec §9.3). The PCI device is always an SD *host
/// controller* (class 08:05); whether it belongs to this stack
/// depends on the card behind it, which only initialisation can
/// reveal — so the non-SDIO outcomes are declines, not failures:
///
/// - `NoCard`: the slot is empty. This stack has nothing to
///   drive; declining (instead of the vacuous `Ok(())` claim this
///   replaces) leaves the host to the storage SDHCI driver, which
///   owns empty and memory-card hosts.
/// - `Unsupported`: initialisation proved the inserted card is
///   not an SDIO card — CMD5 answered with zero functions or the
///   memory-present bit set, i.e. a memory card (see
///   `card::Card::start`). Decline so `probe_all` falls through
///   to the storage driver.
///
/// Anything else is a genuine initialisation failure on a host
/// this stack was prepared to own: `BadDevice`, which ends the
/// match attempts for the device.
fn init_error_to_probe_error(e: crate::card::Error) -> narf_bus::ProbeError {
    match e {
        crate::card::Error::NoCard | crate::card::Error::Unsupported => {
            narf_bus::ProbeError::NotForThisDriver
        }
        _ => narf_bus::ProbeError::BadDevice,
    }
}

/// Bus-dispatch entry. No borrowed MMIO/DMA handle escapes. Initialization
/// and callback execute without registry locks held. An unclaimed card is
/// powered down; no network device is published by this host driver.
pub fn probe(
    device: BusDevice,
    authority: Cap<BusDeviceCap, Write>,
) -> Result<(), narf_bus::ProbeError> {
    let class = device.id.class;
    if class != 0x080500 && class != 0x080501 {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    authority
        .check_live()
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let address = device.addr;
    let claim = claim_once(&mut CLAIMED.lock(), address);
    if claim == Claim::Existing {
        return Ok(());
    }
    let result = probe_claimed(device, authority, claim);
    if result.is_err() && claim == Claim::New {
        // Initialization failed: drop the claim so the failure is not
        // reboot-only — a later probe may retry this host.
        release_claim(&mut CLAIMED.lock(), address);
    }
    result
}

/// Probe body for a host this call claimed (`Claim::New`) or that was
/// turned away at the claim limit (`Claim::Full`, parked only). Split
/// from `probe` so every error return funnels through the caller's
/// claim-release path.
fn probe_claimed(
    device: BusDevice,
    authority: Cap<BusDeviceCap, Write>,
    claim: Claim,
) -> Result<(), narf_bus::ProbeError> {
    invoke(&authority, || {
        configure_pio(false, |clear, set| {
            if clear != 0 {
                narf_bus::pci::clear_command(&authority, &device, clear).map_err(|_| ())?;
            }
            narf_bus::pci::set_command(&authority, &device, set).map_err(|_| ())?;
            narf_bus::pci::read_command(&authority, &device).map_err(|_| ())
        })
    })
    .map_err(|_| narf_bus::ProbeError::BadDevice)?
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // Even an extra unclaimed function has inherited DMA parked. Existing
    // owners returned before any PCI/MMIO access and are never reset here.
    if claim == Claim::Full {
        return Err(narf_bus::ProbeError::Other("SDHCI host limit"));
    }
    let info = invoke(&authority, || {
        narf_bus::pci::read_config32(&authority, &device, 0x40)
    })
    .map_err(|_| narf_bus::ProbeError::BadDevice)?
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let bar = slot_bar(info as u8).ok_or(narf_bus::ProbeError::NotForThisDriver)?;
    // SAFETY: exclusive bus dispatcher authority; BME disabled before BAR sizing.
    let region = invoke(&authority, || {
        // SAFETY: exclusive current PCI invocation; inherited DMA remains off.
        unsafe { narf_bus::map_bar_control(&device, bar) }
    })
    .map_err(|_| narf_bus::ProbeError::BadDevice)?
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    if region.len < 0x100 {
        return Err(narf_bus::ProbeError::BadDevice);
    }
    invoke(&authority, || {
        activate_pio(|_, set| {
            narf_bus::pci::set_command(&authority, &device, set).map_err(|_| ())?;
            narf_bus::pci::read_command(&authority, &device).map_err(|_| ())
        })
    })
    .map_err(|_| narf_bus::ProbeError::BadDevice)?
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // Oneshot INTx for the card interrupt (x86_64 `_PRT`/IOAPIC), routed
    // masked. INTx-disable is cleared only after the card initialized, so
    // a failed probe leaves the function parked; polling is the fallback.
    let interrupt = bind_intx(&device, &authority);
    // sdhci_pci_ids: a Linux per-device fixes object selects its profile;
    // every other standard host keeps the generic passthrough.
    let profile = crate::sdhci::port::pci(
        device.id.vendor,
        device.id.device,
        device.id.subsystem_vendor,
        device.id.subsystem_id,
    )
    .unwrap_or(crate::sdhci::port::Profile::GENERIC);
    let config = Config {
        non_removable: profile.non_removable,
        ..Config::default()
    };
    let mmio = Mmio {
        region,
        authority,
        device,
        gone: false,
        source_live: crate::source::Lifetime::new(),
        source_intx: alloc::sync::Arc::new(core::sync::atomic::AtomicBool::new(false)),
        dma: false,
        source_dma: alloc::sync::Arc::new(core::sync::atomic::AtomicBool::new(false)),
        identity: crate::pio::HostIdentity {
            address: device.addr,
            id: device.id,
        },
        intx: false,
    };
    let mut card = match Card::initialize(
        crate::sdhci::port::Ported::new(Aperture::Pci(mmio), profile, None),
        config,
    ) {
        Ok(card) => card,
        Err(e) => return Err(init_error_to_probe_error(e)),
    };
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: "sdhci-pio".into(),
        kind: narf_drivers::BoundKind::Other,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Other.default_domain(),
    });
    if let Some((line, subscriber)) = interrupt {
        let _ = card.attach_interrupt(line, subscriber);
    }
    if let Some(driver) = matching_driver(&card) {
        (driver.probe)(card);
    }
    Ok(())
}

type Bound = (
    alloc::boxed::Box<dyn crate::card::InterruptLine>,
    alloc::sync::Arc<crate::card::Subscriber>,
);
/// The host function's INTx pin routed through the root `_PRT` (as e1000 and
/// xHCI do) to an exclusive GSI, bound as a masked oneshot line. A bridged
/// function, a named link entry or a shared/live GSI keeps polling.
#[cfg(target_arch = "x86_64")]
fn bind_intx(device: &BusDevice, authority: &Cap<BusDeviceCap, Write>) -> Option<Bound> {
    let pin = invoke(authority, || {
        narf_bus::pci::read_intx_pin(authority, device)
    })
    .ok()?
    .ok()?;
    if !(1..=4).contains(&pin) {
        return None;
    }
    let narf_bus::BusKind::Pcie { addr, .. } = device.kind else {
        return None;
    };
    if addr.bus != 0 {
        return None;
    }
    let route = narf_aml::irq_routing::route_for("\\_SB.PCI0", addr.device, pin - 1)?;
    if route.entry.source.is_some() {
        return None;
    }
    let subscriber = alloc::sync::Arc::new(crate::card::Subscriber::default());
    let notified = subscriber.clone();
    // SAFETY: MADT/IOAPIC initialization precedes PCI probe, and this probe
    // exclusively owns the claimed host function whose pin routes here.
    let line = unsafe {
        narf_interrupts::oneshot::Line::bind_exclusive(
            route.entry.source_index,
            "sdhci-card",
            alloc::sync::Arc::new(move || notified.notify()),
        )
    }
    .ok()?;
    Some((alloc::boxed::Box::new(line), subscriber))
}
/// aarch64: the root-bus function's INTx pin resolved through the PCIe host
/// bridge's devicetree `interrupt-map` (Linux `of_irq_parse_and_map_pci`
/// without bridge swizzle) to a level-high GIC SPI, bound as a masked
/// oneshot line. Bridged functions, edge or non-SPI parents keep polling.
#[cfg(target_arch = "aarch64")]
fn bind_intx(device: &BusDevice, authority: &Cap<BusDeviceCap, Write>) -> Option<Bound> {
    /// Same bound the bus devicetree matcher applies to the boot DTB.
    const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
    let pin = invoke(authority, || {
        narf_bus::pci::read_intx_pin(authority, device)
    })
    .ok()?
    .ok()?;
    let narf_bus::BusKind::Pcie { addr, .. } = device.kind else {
        return None;
    };
    if addr.bus != 0 {
        return None;
    }
    let dtb = narf_bus::registry::boot_dtb()?;
    // SAFETY: the boot DTB is identity/direct-mapped for the kernel lifetime.
    let blob = unsafe { narf_firmware_fdt::discover(dtb.raw() as usize, MAX_DTB_SIZE) }?;
    let devfn = (addr.device << 3) | addr.function;
    let route = narf_firmware_fdt::pci::intx_route(blob, addr.segment, addr.bus, devfn, pin)?;
    let (intid, level) = narf_firmware_fdt::pci::gic_spi(&route)?;
    if !level {
        return None;
    }
    let subscriber = alloc::sync::Arc::new(crate::card::Subscriber::default());
    let notified = subscriber.clone();
    // SAFETY: the GIC is initialized before PCI probe, and this probe
    // exclusively owns the claimed host function whose INTx resolves here.
    let line = unsafe {
        narf_interrupts::oneshot::Line::bind_spi(
            intid,
            "sdhci-card",
            alloc::sync::Arc::new(move || notified.notify()),
        )
    }
    .ok()?;
    Some((alloc::boxed::Box::new(line), subscriber))
}
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn bind_intx(_: &BusDevice, _: &Cap<BusDeviceCap, Write>) -> Option<Bound> {
    None
}

#[cfg(feature = "kernel-test")]
#[path = "native_publication_tests.rs"]
mod publication_tests;

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn smoke_sdhci_native_revocation_blocks_configuration_and_mmio() -> TestResult {
        let address = narf_bus::PcieAddr::new(0xfffe, 0xfa, 0x1c, 2);
        let identity = crate::pio::HostIdentity {
            address: narf_bus::BusAddr::Pcie(address),
            id: narf_bus::DeviceId {
                vendor: 0x1abc,
                device: 0x1234,
                class: 0x080500,
                subsystem_vendor: 0x1234,
                subsystem_id: 0x5678,
            },
        };
        let device = BusDevice {
            addr: identity.address,
            id: identity.id,
            kind: narf_bus::BusKind::Pcie {
                addr: address,
                cfg_phys: narf_memory::PhysAddr::new(0),
            },
        };
        let authority = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
        authority.revoke();
        let region = MmioRegion {
            phys: narf_memory::PhysAddr::new(0),
            virt: 0,
            len: 256,
            kind: narf_bus::BarKind::Mmio32 {
                prefetchable: false,
            },
        };
        let mut io = Mmio {
            region,
            authority,
            device,
            gone: false,
            source_live: crate::source::Lifetime::new(),
            source_intx: alloc::sync::Arc::new(core::sync::atomic::AtomicBool::new(false)),
            dma: false,
            source_dma: alloc::sync::Arc::new(core::sync::atomic::AtomicBool::new(false)),
            identity,
            intx: false,
        };
        let original = io
            .source()
            .unwrap()
            .retain_controller(&crate::source::Lifetime::new())
            .unwrap()
            .retain_card(&crate::source::Lifetime::new())
            .unwrap();
        let mut published = false;
        if original.invoke(|| published = true).is_ok() || published {
            return TestResult::Fail("revoked native PCI source supplied final copy authority");
        }
        let mut entered = false;
        if io
            .access(0x10, 4, |_| {
                entered = true;
                0
            })
            .is_some()
            || entered
            || !io.gone
            || io.read32(0x10) != u32::MAX
        {
            return TestResult::Fail(
                "revoked SDHCI owner reached PCI configuration or invalid MMIO",
            );
        }
        if original.current().is_ok() || io.source().is_some() {
            return TestResult::Fail("failed native MMIO owner retained copied source");
        }
        io.write8(0x29, 0);
        io.write16(0x2c, 0);
        io.write32(0x38, 0);
        if io.host_identity() != Some(identity) {
            return TestResult::Fail("SDHCI immutable host identity changed with authority");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/sdio/native",
        smoke_sdhci_native_revocation_blocks_configuration_and_mmio
    );
    fn smoke_sdhci_pio_parking_and_duplicate_ownership() -> TestResult {
        use narf_bus::pci::cmd::{BUS_MASTER, INTX_DISABLE, MEM_SPACE};
        let mut calls = Vec::new();
        let mut value = BUS_MASTER | MEM_SPACE;
        if configure_pio(true, |clear, set| {
            value = (value & !clear) | set;
            calls.push((clear, set, value));
            Ok(value)
        })
        .is_err()
            || calls
                != alloc::vec![
                    (BUS_MASTER | MEM_SPACE, INTX_DISABLE, INTX_DISABLE),
                    (0, MEM_SPACE, MEM_SPACE | INTX_DISABLE)
                ]
        {
            return TestResult::Fail("PIO decode enabled before DMA/decode parking readback");
        }
        // Per-access liveness follows the owner's INTx binding exactly.
        if !command_live(MEM_SPACE | INTX_DISABLE, false, false)
            || command_live(MEM_SPACE, false, false)
            || !command_live(MEM_SPACE, true, false)
            || command_live(MEM_SPACE | INTX_DISABLE, true, false)
            || command_live(MEM_SPACE | BUS_MASTER, true, false)
            || command_live(u16::MAX, true, false)
            // A DMA grant requires bus mastering and nothing else changes.
            || !command_live(MEM_SPACE | BUS_MASTER, true, true)
            || !command_live(MEM_SPACE | BUS_MASTER | INTX_DISABLE, false, true)
            || command_live(MEM_SPACE, true, true)
            || command_live(u16::MAX, false, true)
        {
            return TestResult::Fail("MMIO liveness ignores the owner's INTx binding");
        }
        for stale in [BUS_MASTER | INTX_DISABLE, MEM_SPACE | INTX_DISABLE, 0] {
            let mut calls = 0;
            if configure_pio(true, |_, _| {
                calls += 1;
                Ok(stale)
            })
            .is_ok()
                || calls != 1
            {
                return TestResult::Fail("bad parking readback reached enable phase");
            }
        }
        let address = narf_bus::BusAddr::Pcie(narf_bus::PcieAddr::new(0, 1, 2, 0));
        let mut claims = Vec::new();
        if claim_once(&mut claims, address) != Claim::New
            || claim_once(&mut claims, address) != Claim::Existing
            || claims.len() != 1
        {
            return TestResult::Fail("repeat BDF did not retain original owner");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/sdio/native",
        smoke_sdhci_pio_parking_and_duplicate_ownership
    );

    fn smoke_sdhci_failed_init_releases_host_claim() -> TestResult {
        let address = narf_bus::BusAddr::Pcie(narf_bus::PcieAddr::new(0, 4, 0, 0));
        let other = narf_bus::BusAddr::Pcie(narf_bus::PcieAddr::new(0, 5, 0, 0));
        let mut claims = Vec::new();
        if claim_once(&mut claims, address) != Claim::New
            || release_claim(&mut claims, other)
            || claims.len() != 1
        {
            return TestResult::Fail("releasing a foreign address dropped a live claim");
        }
        if !release_claim(&mut claims, address) || !claims.is_empty() {
            return TestResult::Fail("failed init did not release the host claim");
        }
        if claim_once(&mut claims, address) != Claim::New || claims.len() != 1 {
            return TestResult::Fail("retry after a failed init cannot re-claim the host");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/sdio/native",
        smoke_sdhci_failed_init_releases_host_claim
    );

    fn smoke_sdhci_pci_slot_contract() -> TestResult {
        for (value, expected) in [
            (0, Some(0)),
            (3, Some(3)),
            (5, Some(5)),
            (6, None),
            (0x10, None),
            (0x70, None),
        ] {
            if slot_bar(value) != expected {
                return TestResult::Fail("PCI SLOT_INFO decoder drift");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/sdio/native", smoke_sdhci_pci_slot_contract);

    fn smoke_sdhci_init_error_maps_to_arbitration() -> TestResult {
        // The arbitration contract (issue #824, bus spec §9.3): a
        // host whose slot is empty or whose card proved to be a
        // memory card is *declined*, so probe_all falls through to
        // the storage SDHCI driver; a genuine initialisation
        // failure on an SDIO host stays a terminal BadDevice.
        if init_error_to_probe_error(crate::card::Error::NoCard)
            != narf_bus::ProbeError::NotForThisDriver
            || init_error_to_probe_error(crate::card::Error::Unsupported)
                != narf_bus::ProbeError::NotForThisDriver
        {
            return TestResult::Fail("non-SDIO host was not declined to the storage driver");
        }
        if init_error_to_probe_error(crate::card::Error::Cis) != narf_bus::ProbeError::BadDevice
            || init_error_to_probe_error(crate::card::Error::Response)
                != narf_bus::ProbeError::BadDevice
        {
            return TestResult::Fail("genuine init failure lost its terminal BadDevice");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/sdio/native",
        smoke_sdhci_init_error_maps_to_arbitration
    );
}

// ── Platform (non-PCI) SDHCI owner (#2984) ──────────────────────
//
// Linux shape: `sdhci-pltfm.c` + `sdhci-iproc.c` — a platform/DT
// driver owns the MMIO aperture, clock and supplies, and hands
// the MMC core a host; the SDIO function driver (CYW43439) only
// ever sees the card. That owner is here: a DT match over the
// `sdhci_iproc_of_match` compatibles (`sdhci::port::OF_IPROC`),
// parsing `reg` (translated through ancestor `ranges`), `clocks`,
// `vmmc-supply`/`vqmmc-supply` and `broken-cd` from the node,
// enabling clock + rails before touching the host, ioremapping
// the aperture, and dispatching the initialized card to the same
// function-driver registry the PCI host uses.
//
// Arbitration with the storage SDHCI host, which claims the same
// compatibles: a probe that finds no card or a memory card
// declines (`NotForThisDriver`) and the DT match registry offers
// the node to the next claimant; the storage driver likewise
// declines the Pi 4 Wi-Fi host (`brcm,bcm2835-sdhci` with an
// enabled `brcm,bcm2711-emmc2` sibling) to this stack. Card
// interrupt/OOB wake stays polled (the bridge already polls
// without a host line); WL_REG_ON/reset sequencing is board
// firmware state on the Pi-class boards this binds, exactly as
// the storage host treats its rails.

/// Owned platform aperture: the DT node's register window,
/// ioremapped once at probe. Bounds-checked like the PCI
/// aperture; no DMA grant (PIO), no INTx (polled).
pub struct PlatformMmio {
    region: MmioRegion,
    base_clock_hz: Option<u32>,
    gone: bool,
}

impl core::fmt::Debug for PlatformMmio {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PlatformSdhciMmio")
            .field("gone", &self.gone)
            .finish_non_exhaustive()
    }
}

impl PlatformMmio {
    fn access<T>(
        &mut self,
        offset: u32,
        width: u32,
        op: impl FnOnce(&MmioRegion) -> T,
    ) -> Option<T> {
        if self.gone
            || offset % width != 0
            || u64::from(offset)
                .checked_add(u64::from(width))
                .is_none_or(|end| end > self.region.len)
        {
            self.gone = true;
            return None;
        }
        Some(op(&self.region))
    }
}

impl Registers for PlatformMmio {
    fn base_clock_hz(&mut self) -> Option<u32> {
        self.base_clock_hz
    }
    fn read8(&mut self, offset: u32) -> u8 {
        self.access(offset, 1, |r| {
            // SAFETY: complete aligned extent inside the owned window.
            unsafe { r.read8(u64::from(offset)) }
        })
        .unwrap_or(u8::MAX)
    }
    fn read16(&mut self, offset: u32) -> u16 {
        self.access(offset, 2, |r| {
            // SAFETY: complete aligned extent inside the owned window.
            unsafe { r.read16(u64::from(offset)) }
        })
        .unwrap_or(u16::MAX)
    }
    fn read32(&mut self, offset: u32) -> u32 {
        self.access(offset, 4, |r| {
            // SAFETY: complete aligned extent inside the owned window.
            unsafe { r.read32(u64::from(offset)) }
        })
        .unwrap_or(u32::MAX)
    }
    fn write8(&mut self, offset: u32, value: u8) {
        let _ = self.access(offset, 1, |r| {
            // SAFETY: complete aligned extent inside the owned window.
            unsafe { r.write8(u64::from(offset), value) }
        });
    }
    fn write16(&mut self, offset: u32, value: u16) {
        let _ = self.access(offset, 2, |r| {
            // SAFETY: complete aligned extent inside the owned window.
            unsafe { r.write16(u64::from(offset), value) }
        });
    }
    fn write32(&mut self, offset: u32, value: u32) {
        let _ = self.access(offset, 4, |r| {
            // SAFETY: complete aligned extent inside the owned window.
            unsafe { r.write32(u64::from(offset), value) }
        });
    }
}

/// The owned aperture behind a native card, whichever host
/// produced it. Function drivers see one card type.
pub enum Aperture {
    Pci(Mmio),
    Platform(PlatformMmio),
}

impl core::fmt::Debug for Aperture {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Aperture::Pci(m) => f.debug_tuple("Pci").field(m).finish(),
            Aperture::Platform(m) => f.debug_tuple("Platform").field(m).finish(),
        }
    }
}

macro_rules! aperture_delegate {
    ($self:ident, $method:ident $(, $arg:expr)*) => {
        match $self {
            Aperture::Pci(m) => m.$method($($arg),*),
            Aperture::Platform(m) => m.$method($($arg),*),
        }
    };
}

impl Registers for Aperture {
    fn host_identity(&self) -> Option<crate::pio::HostIdentity> {
        aperture_delegate!(self, host_identity)
    }
    fn source(&self) -> Option<crate::source::Source> {
        aperture_delegate!(self, source)
    }
    fn read8(&mut self, offset: u32) -> u8 {
        aperture_delegate!(self, read8, offset)
    }
    fn read16(&mut self, offset: u32) -> u16 {
        aperture_delegate!(self, read16, offset)
    }
    fn read32(&mut self, offset: u32) -> u32 {
        aperture_delegate!(self, read32, offset)
    }
    fn write8(&mut self, offset: u32, value: u8) {
        aperture_delegate!(self, write8, offset, value)
    }
    fn write16(&mut self, offset: u32, value: u16) {
        aperture_delegate!(self, write16, offset, value)
    }
    fn write32(&mut self, offset: u32, value: u32) {
        aperture_delegate!(self, write32, offset, value)
    }
    fn enable_intx(&mut self) -> bool {
        aperture_delegate!(self, enable_intx)
    }
    fn pm_caps(&mut self) -> crate::sdio::function::PmFlags {
        aperture_delegate!(self, pm_caps)
    }
    fn enable_dma(&mut self) -> Option<narf_io::DmaDevice> {
        aperture_delegate!(self, enable_dma)
    }
    fn disable_dma(&mut self) -> bool {
        aperture_delegate!(self, disable_dma)
    }
    fn base_clock_hz(&mut self) -> Option<u32> {
        aperture_delegate!(self, base_clock_hz)
    }
    fn clock_changed(&mut self, hz: u32) {
        aperture_delegate!(self, clock_changed, hz)
    }
}

/// MMIO bases of platform hosts this owner bound, so candidate
/// descriptions (CYW43439 `HostPort::PlatformSdhci`) can tell a
/// described aperture from an owned, live one.
static PLATFORM_BOUND: IrqSafeSpinLock<Vec<u64>> = IrqSafeSpinLock::new(Vec::new());
/// Clock/supply handles held enabled for the life of each bound
/// platform host.
static PLATFORM_POWER: IrqSafeSpinLock<Vec<PlatformPower>> = IrqSafeSpinLock::new(Vec::new());

struct PlatformPower {
    clock: Option<narf_clk::Clock>,
    vmmc: Option<narf_regulator::Regulator>,
    vqmmc: Option<narf_regulator::Regulator>,
}

impl core::fmt::Debug for PlatformPower {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PlatformPower").finish_non_exhaustive()
    }
}

/// Whether the platform owner bound a host at `mmio_base`.
pub fn platform_bound(mmio_base: u64) -> bool {
    PLATFORM_BOUND.lock().contains(&mmio_base)
}

/// Register the DT platform driver. The Stage::Device
/// `probe_all_dt` walk binds enabled nodes; registration is
/// keyed by name, so repeat calls replace, never duplicate.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "sdhci-platform",
        compatible: &PLATFORM_COMPATIBLE,
        probe: dt_probe,
    });
}

/// `sdhci_iproc_of_match` compatibles, in Linux table order.
pub const PLATFORM_COMPATIBLE: [&str; 5] = [
    "brcm,bcm2835-sdhci",
    "brcm,bcm2711-emmc2",
    "brcm,sdhci-iproc-cygnus",
    "brcm,sdhci-iproc",
    "brcm,bcm7211a0-sdhci",
];

struct DtHost {
    profile: crate::sdhci::port::Profile,
    reg: u64,
    reg_size: u64,
    clock: Option<(u32, u32)>,
    vmmc_supply: Option<u32>,
    vqmmc_supply: Option<u32>,
    broken_cd: bool,
}

fn parse_dt_host(blob: &[u8], path: &str) -> Option<DtHost> {
    use narf_firmware_fdt as fdt;
    let mut found = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() {
            return;
        }
        let mut full = alloc::string::String::new();
        for i in 0..node_path.depth() as usize {
            full.push('/');
            full.push_str(node_path.segment(i).unwrap_or(""));
        }
        if full != path || fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let mut profile = None;
        let mut reg = None;
        let mut clock = None;
        let mut vmmc_supply = None;
        let mut vqmmc_supply = None;
        let mut broken_cd = false;
        for (name, value) in props {
            match name {
                "compatible" => {
                    fdt::for_each_compatible_string(value, |c| {
                        if profile.is_none() {
                            profile = crate::sdhci::port::of(c);
                        }
                    });
                }
                "reg" => reg = translator.translate_reg(cells, value, 0),
                "clocks" if value.len() >= 4 => {
                    let phandle = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                    let specifier = if value.len() >= 8 {
                        u32::from_be_bytes([value[4], value[5], value[6], value[7]])
                    } else {
                        0
                    };
                    clock = Some((phandle, specifier));
                }
                "vmmc-supply" => {
                    vmmc_supply =
                        narf_regulator::dt_supply_phandle([("vmmc-supply", value)], "vmmc")
                }
                "vqmmc-supply" => {
                    vqmmc_supply =
                        narf_regulator::dt_supply_phandle([("vqmmc-supply", value)], "vqmmc")
                }
                "broken-cd" => broken_cd = true,
                _ => {}
            }
        }
        if let (Some(profile), Some((reg, reg_size))) =
            (profile, reg.filter(|(_, size)| *size >= 0x100))
        {
            found = Some(DtHost {
                profile,
                reg,
                reg_size,
                clock,
                vmmc_supply,
                vqmmc_supply,
                broken_cd,
            });
        }
    });
    found
}

fn enable_supply(
    blob: &[u8],
    phandle: Option<u32>,
) -> Result<Option<narf_regulator::Regulator>, narf_bus::ProbeError> {
    let Some(phandle) = phandle else {
        return Ok(None);
    };
    narf_regulator::register_dt_fixed_regulators(blob);
    let rail = narf_regulator::lookup(phandle).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    rail.enable().map_err(|_| narf_bus::ProbeError::BadDevice)?;
    Ok(Some(rail))
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    use core::fmt::Write as _;
    let host = parse_dt_host(blob, path).ok_or(narf_bus::ProbeError::NotForThisDriver)?;
    if platform_bound(host.reg) {
        return Ok(());
    }
    // Clock: resolve + prepare/enable when a provider exists; a
    // deferred resolution keeps firmware clock state (Pi 4
    // CPRMAN), as the storage host does. The rate, when known,
    // is the platform base clock (`sdhci_pltfm_clk_get_max_clock`).
    narf_clk::register_dt_fixed_clocks(blob);
    let clock = host
        .clock
        .and_then(|(phandle, specifier)| narf_clk::lookup_recorded(phandle, specifier).ok())
        .filter(|clock| clock.prepare_enable().is_ok());
    let base_clock_hz = clock
        .as_ref()
        .and_then(|c| c.rate().ok())
        .and_then(|hz| u32::try_from(hz).ok())
        .filter(|hz| *hz != 0);
    // Supplies: a declared rail that cannot resolve/enable fails
    // the probe rather than running the host unpowered.
    let vmmc = enable_supply(blob, host.vmmc_supply)?;
    let vqmmc = match enable_supply(blob, host.vqmmc_supply) {
        Ok(rail) => rail,
        Err(e) => {
            if let Some(rail) = &vmmc {
                let _ = rail.disable();
            }
            return Err(e);
        }
    };
    // SAFETY: the DT node is this driver's exclusive claim (the
    // match registry binds a node at most once) and `reg` is the
    // firmware-described register window.
    let region = unsafe {
        narf_memory::ioremap::ioremap(
            host.reg,
            host.reg_size,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let mmio = PlatformMmio {
        region: MmioRegion {
            phys: narf_memory::PhysAddr::new(host.reg),
            virt: region.va(),
            len: host.reg_size,
            kind: narf_bus::BarKind::Mmio32 {
                prefetchable: false,
            },
        },
        base_clock_hz,
        gone: false,
    };
    let config = Config {
        non_removable: host.profile.non_removable || host.broken_cd,
        ..Config::default()
    };
    let card = match Card::initialize(
        crate::sdhci::port::Ported::new(Aperture::Platform(mmio), host.profile, base_clock_hz),
        config,
    ) {
        Ok(card) => card,
        Err(e) => {
            if let Some(clock) = &clock {
                clock.disable_unprepare();
            }
            if let Some(rail) = &vmmc {
                let _ = rail.disable();
            }
            if let Some(rail) = &vqmmc {
                let _ = rail.disable();
            }
            // No card / memory card: decline to the storage host.
            return Err(init_error_to_probe_error(e));
        }
    };
    PLATFORM_POWER
        .lock()
        .push(PlatformPower { clock, vmmc, vqmmc });
    PLATFORM_BOUND.lock().push(host.reg);
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: "sdhci-platform".into(),
        kind: narf_drivers::BoundKind::Other,
        pci_vid: None,
        pci_did: None,
        domain: narf_drivers::BoundKind::Other.default_domain(),
    });
    let _ = writeln!(
        narf_console::Writer,
        "  sdhci-platform: bound {} at {:#x} ({})",
        path,
        host.reg,
        host.profile.name
    );
    if let Some(driver) = matching_driver(&card) {
        (driver.probe)(card);
    }
    Ok(())
}
