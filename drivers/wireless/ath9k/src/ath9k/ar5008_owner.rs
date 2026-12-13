// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath9k/. See LICENSES.md.

//! AR5416 PCI (`0x0023`), AR5418 PCIe (`0x0024`) and AR9160 PCI (`0x0027`)
//! probe and dual-band 20 MHz legacy station owner (AR5008 PHY ops).
//!
//! `pci.c::ath_pci_probe` → `hw.c::ath9k_hw_init` order: the chip is
//! identified through its legacy-format `AR_SREV`, external radio
//! (`ar9002_hw_rf_claim`) and `ar5416_eeprom_def` map with the effective
//! three-chain masks (`identity::identify_ar5008`: `fixup_chainmask` and the
//! CB71 GPIO 0 strap), prepared inactive for the initial primary
//! (`phy::ar5008::prepare` with the device-lifetime `iniAddac` copy), and
//! admitted only by a signer-verified `N54A` (AR5416/AR5418) or `N60A`
//! (AR9160) board record bound to that exact map, radio, preparation and
//! three-chain closed-loop def power plan (with the live `AR_PHY_TPCRG5`
//! overlap below EEPROM minor 2). Calibration (`calibration::ar5008`) runs
//! under `Grant::ceiling` and the dual-band host permission for the bands
//! the map's `opCapFlags` enable; the shared native MAC/packet/station/
//! interface owners then carry the three-chain profile
//! (`mac::Profile::ar5008`: no FASTCLOCK, so 5 GHz is the 40 MHz OFDM clock).
//!
//! Every retune, recovery and resume is a full generation reset: the
//! power-on reset, then the `ATH9K_RESET_WARM` that `hw.c::ath9k_hw_chip_reset`
//! selects below AR9280 with TX/RX stopped and the chip awake (its COLD
//! branch for `chip_fullsleep` after resume is subsumed by the preceding
//! power-on reset). This owner never uses `ath9k_hw_do_fastcc`; Linux's
//! `ath9k_hw_reset` falls back to the same full reset whenever fast channel
//! change is not taken. The target's own
//! signed record and dual-band permission are proven before the old
//! generation is retired. Every BAR access of a generation happens under
//! `CONTROL` or the station mutex and the MSI handler never touches the
//! BAR. DFS, NO_IR and indoor-only 5 GHz channels are refused by
//! `Permission::from_domain_dual`. HT stays AR9285-only.
use super::pcie_pm;
use super::{
    admission, calibration, channels,
    chips::{Chip, Revision},
    identity, interface, mac, packet, packet_native, phy, station, BringUpError, RetainedRadio,
    CONTROL,
};
#[cfg(feature = "module")]
use crate::ath9k::platform::compat::{
    narf_bus, narf_capabilities, narf_console, narf_lib, narf_net, narf_power, narf_scheduler,
    narf_time,
};
// The singleton reservation probe takes and remove releases.
use super::CLAIMED_ADDRESS;
use alloc::{boxed::Box, sync::Arc};
use core::fmt::Write as _;
use narf_bus::{BusDevice, BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, Write};
use narf_lib::{mutex::Mutex, sync::IrqSafeSpinLock};
use phy::ar5008::{DEVID_AR5416_PCI, DEVID_AR5416_PCIE, DEVID_AR9160_PCI};

/// `AR5416_OPFLAGS_11A` / `AR5416_OPFLAGS_11G` in the map's `opCapFlags`.
const OPFLAGS_11A: u8 = 0x01;
const OPFLAGS_11G: u8 = 0x02;
/// Live `AR_PHY_TPCRG5` (PD gain overlap in bits 0..3).
const TPCRG5: u64 = 0xa26c;
/// Terminal-generation and calibration-timer poll interval (the AR9285
/// supervisor's); `calibration::ar5008::Periodic` owns the Linux
/// `ath_ani_calibrate` intervals.
const SUPERVISE_NS: u64 = 500_000_000;
/// (PCI device, unique bus-match name). `hw.h::AR5416_DEVID_PCI`,
/// `AR5416_DEVID_PCIE` and `AR9160_DEVID_PCI`.
pub(super) const DEVICES: [(u16, &str); 3] = [
    (DEVID_AR5416_PCI, "ath9k-ar5416"),
    (DEVID_AR5416_PCIE, "ath9k-ar5418"),
    (DEVID_AR9160_PCI, "ath9k-ar9160"),
];

/// Console label of the part.
fn label(device: u16) -> &'static str {
    match device {
        DEVID_AR5416_PCI => "AR5416",
        DEVID_AR5416_PCIE => "AR5418",
        _ => "AR9160",
    }
}

/// The initial primary the signed record and calibration bind: channel 1
/// when the map enables 2.4 GHz (`AR5416_OPFLAGS_11G`), else channel 36
/// (`AR5416_OPFLAGS_11A` only); a map with neither is refused by
/// `phy::ar5008::tune` before any write.
fn initial_primary(image: &[u8]) -> u16 {
    if image[6] & OPFLAGS_11G != 0 || image[6] & OPFLAGS_11A == 0 {
        2412
    } else {
        5180
    }
}

pub(super) struct Owner {
    mmio: MmioRegion,
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    chip: Chip,
    revision: Revision,
    /// `ar9002_hw_rf_claim` external radio revision.
    radio_rev: identity::Radio,
    identity: identity::Identity,
    image: Box<[u8]>,
    /// Linux `ah->aspm_enabled`: only the PCIe AR5418 with upstream ASPM,
    /// read at probe (`pci.c::ath_pci_aspm_init`).
    aspm: bool,
    /// Live `AR_PHY_TPCRG5` overlap after preparation (used below minor 2;
    /// INI-defined, so every generation must read the same value).
    overlap: u8,
    /// The device-lifetime `ah->iniAddac` copy (`ath9k_hw_def_set_addac`
    /// edits it in place per band on AR9160).
    addac: phy::ar5008::Addac,
    /// Inactive preparation of the current physical generation.
    prepared: phy::ar5008::Prepared,
    /// Primary of the current generation; its record is `grant`.
    primary: u16,
    grant: Arc<admission::Grant>,
    radio: calibration::ar5008::Calibration,
    station: Option<RetainedRadio>,
    attempted: bool,
    /// Physical generation; bumped by each successful warm reset.
    generation: u32,
    removed: bool,
    /// System suspend parked the chip in FULL_SLEEP; only resume reopens it.
    suspended: bool,
    /// Retirement could not prove DMA stopped; the address stays reserved.
    pinned: bool,
}
pub(super) type Shared = Arc<Mutex<Owner>>;
static OWNER: IrqSafeSpinLock<Option<Shared>> = IrqSafeSpinLock::new(None);

/// The preparation `phy::ar5008::prepare` produces at `frequency`: the
/// band's tune (refused for a band the map's `opCapFlags` lack) and the
/// revision tables' INI row count.
fn prepared_at(o: &Owner, frequency: u16) -> Result<phy::ar5008::Prepared, BringUpError> {
    let tables = phy::ar5008::tables(&o.revision).ok_or(BringUpError::UnsupportedRevision)?;
    Ok(phy::ar5008::Prepared {
        tune: phy::ar5008::tune(&o.identity, &o.image, frequency)?,
        ini_writes: phy::ar5008::ini_rows(&tables),
    })
}

/// The signed `N54A`/`N60A` record keyed to `frequency` (its identity binds
/// the channel, band, radio, effective masks, three-chain closed-loop def
/// plan and the shared map/preparation).
fn record(o: &Owner, frequency: u16) -> Result<Arc<admission::Grant>, BringUpError> {
    let prepared = prepared_at(o, frequency)?;
    let facts = admission::Facts::new_ar5008(
        &o.device.id,
        &o.revision,
        o.radio_rev.analog_rev,
        &o.identity,
        &prepared,
        &o.image,
        frequency,
        o.overlap,
    )?;
    admission::Source::Registered.load(facts)
}

/// Every 2.4 GHz and 5 GHz primary (`channels::bit`) whose band the map's
/// `opCapFlags` enable and whose record verifies, plus the current primary.
fn admitted_mask(o: &Owner) -> u64 {
    let primary = channels::bit(o.primary).map_or(0, |bit| 1 << bit);
    (0..channels::CHANNEL_BITS)
        .filter(|bit| {
            channels::bit_frequency(*bit).is_some_and(|frequency| record(o, frequency).is_ok())
        })
        .fold(primary, |mask, bit| mask | 1 << bit)
}

/// `ath9k_hw_def_set_power_cal_table`: below minor 2 the PD gain overlap is
/// the live `AR_PHY_TPCRG5` field, otherwise the map's `pdGainOverlap`.
fn live_overlap(
    io: &mut impl identity::RegisterIo,
    o_identity: &identity::Identity,
) -> Result<u8, BringUpError> {
    if phy::ar9280::minor(o_identity) >= 2 {
        return Ok(0);
    }
    let value = io.read32(TPCRG5);
    if value == u32::MAX || !io.authorized() {
        return Err(BringUpError::DeviceGone);
    }
    Ok((value & 0xf) as u8)
}

fn matches(id: &narf_bus::DeviceId) -> Option<Chip> {
    if id.vendor != 0x168c || !DEVICES.iter().any(|(device, _)| *device == id.device) {
        return None;
    }
    Chip::for_device(id.device).filter(|chip| matches!(chip, Chip::Ar5416 | Chip::Ar9160))
}

fn bad(device: u16, stage: &str, error: BringUpError) -> narf_bus::ProbeError {
    let _ = writeln!(
        narf_console::Writer,
        "  ath9k: {} {} failed: {:?}",
        label(device),
        stage,
        error
    );
    narf_bus::ProbeError::BadDevice
}

#[cfg(feature = "builtin")]
pub(super) fn probe(
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
) -> Result<(), narf_bus::ProbeError> {
    if matches(&device.id).is_none() {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    // Same singleton reservation as AR9285, before any hardware access.
    let previous = {
        let mut claimed = CLAIMED_ADDRESS.lock();
        let previous = *claimed;
        if previous.is_none() {
            *claimed = Some(device.addr);
        }
        previous
    };
    let occupied = previous.is_some();
    narf_drivers_wireless_ath_core::qualcomm_pci::park(&device, &cap, false, previous)?;
    if occupied {
        return Err(narf_bus::ProbeError::Other(
            "ath9k singleton already owns another radio",
        ));
    }
    let mmio = narf_drivers_wireless_ath_core::qualcomm_pci::map_bar_control(&device, &cap, 0)?;
    let result = bring_up(device, cap, mmio);
    if result.is_ok() {
        // PCI bus PM behind the synchronous chip suspend (no WoW here).
        narf_power::pci_pm::register_sync_pci_pm(
            "ath9k-ar5008",
            cap,
            device,
            pm_suspend,
            pm_resume,
            alloc::sync::Arc::new(|| false),
        );
    }
    result
}

/// Everything after the bus binding reserved the address, parked the
/// function and mapped BAR0: the same in both builds. Built in, [`probe`]
/// binds through `narf_bus`; in the module, `pci_kabi.rs` binds through
/// the KABI and calls this.
pub(super) fn bring_up(
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    mmio: MmioRegion,
) -> Result<(), narf_bus::ProbeError> {
    let Some(chip) = matches(&device.id) else {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    };
    let id = device.id.device;
    if mmio.len < phy::REQUIRED_BAR {
        return Err(narf_bus::ProbeError::BadDevice);
    }
    // `ath_pci_aspm_init`: only the PCIe AR5418 can have `aspm_enabled`.
    let aspm = id == DEVID_AR5416_PCIE
        && pcie_pm::enabled(&device, &cap).map_err(|e| bad(id, "PCIe ASPM read", e))?;
    let mut io = identity::Registers::new(mmio, cap);
    let (revision, identity, radio_rev, image) =
        identity::identify_ar5008(&mut io, chip, id).map_err(|e| bad(id, "identification", e))?;
    let tables = phy::ar5008::tables(&revision)
        .ok_or_else(|| bad(id, "INI selection", BringUpError::UnsupportedRevision))?;
    let mut addac = phy::ar5008::Addac::new(&tables);
    let primary = initial_primary(&image);
    let prepared = phy::ar5008::prepare(
        &mut io, &revision, &identity, &image, id, primary, &mut addac,
    )
    .map_err(|e| bad(id, "baseband preparation", e))?;
    let overlap = live_overlap(&mut io, &identity).map_err(|e| bad(id, "TPCRG5 overlap", e))?;
    let facts = admission::Facts::new_ar5008(
        &device.id,
        &revision,
        radio_rev.analog_rev,
        &identity,
        &prepared,
        &image,
        primary,
        overlap,
    )
    .map_err(|e| bad(id, "admission facts", e))?;
    let request = facts.request();
    let grant = match admission::Source::Registered.load(facts) {
        Ok(grant) => grant,
        Err(_) => {
            // Unprovisioned or foreign record: stay parked and unadmitted
            // (WARM reset + FULL_SLEEP; AR5416 keeps the RTC out of reset).
            let _ = identity::sleep_ar5008(mmio, cap, chip, false);
            let _ = writeln!(
                narf_console::Writer,
                "  ath9k: {} MAC {:02x?} unadmitted; signed board record {} absent or invalid",
                label(id),
                identity.mac,
                request.filename
            );
            return Err(narf_bus::ProbeError::Other(
                "ath9k AR5008 board admission record absent or invalid",
            ));
        }
    };
    let _ = writeln!(
        narf_console::Writer,
        "  ath9k: {} rev {} radio {:#x} MAC {:02x?}, EEPROM {:#x}, chains {:#x}/{:#x}; admitted, calibration pending",
        label(id),
        revision.mac_rev,
        radio_rev.analog_rev,
        identity.mac,
        identity.eeprom_version,
        identity.rx_chainmask,
        identity.tx_chainmask
    );
    #[cfg(feature = "builtin")]
    let vendor = device.id.vendor;
    let device_id = device.id.device;
    let owner = Arc::new(Mutex::new(Owner {
        mmio,
        device,
        cap,
        chip,
        revision,
        radio_rev,
        identity,
        image,
        aspm,
        overlap,
        addac,
        prepared,
        primary,
        grant,
        radio: calibration::ar5008::Calibration::default(),
        station: None,
        attempted: false,
        generation: 0,
        removed: false,
        suspended: false,
        pinned: false,
    }));
    *OWNER.lock() = Some(owner.clone());
    #[cfg(feature = "builtin")]
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from(
            DEVICES
                .iter()
                .find(|(device, _)| *device == device_id)
                .map_or("ath9k-ar5008", |(_, name)| name),
        ),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(vendor),
        pci_did: Some(device_id),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });
    narf_scheduler::spawn(async move {
        let mut result = Err(BringUpError::Policy);
        for attempt in 0..120 {
            if attempt > 0 {
                narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(500_000_000)).await;
            }
            result = {
                let _control = CONTROL.lock().await;
                initialize(&owner).await
            };
            if !matches!(result, Err(BringUpError::Policy)) {
                break;
            }
        }
        match result {
            Ok(report) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "ath9k: {} {} MHz native station published: IQ {:?} NF {:?} dBm",
                    label(device_id),
                    report.frequency_mhz,
                    report.iq,
                    report.measured_noise_dbm
                );
                supervise(owner).await;
            }
            Err(error) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "ath9k: {} bring-up closed: {:?}",
                    label(device_id),
                    error
                );
            }
        }
    });
    Ok(())
}

/// Calibrate under the signed ceiling, then compose the native owners.
async fn initialize(owner: &Mutex<Owner>) -> Result<calibration::ar5008::Report, BringUpError> {
    let domain =
        crate::ath9k::platform::regdb::ensure_domain().map_err(|_| BringUpError::Policy)?;
    if narf_net::trusted_net_authority().is_none() {
        return Err(BringUpError::Policy);
    }
    let mut o = owner.lock().await;
    if o.removed || o.attempted || o.radio.state() != calibration::State::New {
        return Err(BringUpError::BadState);
    }
    let host = calibration::Permission::from_domain_dual(&domain, o.primary)?;
    let grant = o.grant.clone();
    let permission = host.with_ceiling(grant.invoke(|| Ok(grant.ceiling(host.budget())))?);
    let command = identity::invoke(&o.cap, || narf_bus::pci::read_command(&o.cap, &o.device))
        .map_err(|_| BringUpError::DeviceGone)?
        .map_err(|_| BringUpError::DeviceGone)?;
    let mask = narf_bus::pci::cmd::BUS_MASTER
        | narf_bus::pci::cmd::MEM_SPACE
        | narf_bus::pci::cmd::INTX_DISABLE;
    if command & mask != (narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::INTX_DISABLE) {
        return Err(BringUpError::BadState);
    }
    let mut io = identity::Registers::new(o.mmio, o.cap);
    let image = o.image.clone();
    let identity = o.identity;
    let (chip, rx, aspm, tune) = (o.chip, o.identity.rx_chainmask, o.aspm, o.prepared.tune);
    let label = label(o.device.id.device);
    let report = {
        // SAFETY: probe or the last warm reset identified this AR5416/AR9160
        // and ran its complete inactive preparation for `tune`; PCI parking
        // was verified above and no packet DMA exists. The async mutex
        // serializes the whole attempt.
        let future = unsafe {
            o.radio
                .run(&mut io, chip, &identity, &image, tune, rx, aspm, permission)
        };
        let mut future = core::pin::pin!(future);
        core::future::poll_fn(|cx| {
            if crate::ath9k::platform::regdb::snapshot()
                .is_none_or(|d| !permission.current_dual_in(&d))
            {
                return core::task::Poll::Ready(Err(BringUpError::Policy));
            }
            grant
                .invoke(|| Ok(core::future::Future::poll(future.as_mut(), cx)))
                .unwrap_or(core::task::Poll::Ready(Err(BringUpError::Policy)))
        })
        .await?
    };
    // The attempt is retained before any MAC mutation.
    o.attempted = true;
    let station = compose(&mut o, report).map_err(|error| {
        let _ = writeln!(
            narf_console::Writer,
            "ath9k: {} native station composition closed: {:?}",
            label,
            error
        );
        BringUpError::BadState
    })?;
    drop(o);
    interface::publish(station).map_err(|error| {
        let _ = writeln!(
            narf_console::Writer,
            "ath9k: {} native station publication closed: {:?}",
            label,
            error
        );
        BringUpError::BadState
    })?;
    Ok(report)
}

fn compose(
    o: &mut Owner,
    report: calibration::ar5008::Report,
) -> Result<RetainedRadio, packet::Error> {
    let noise = report.noise_dbm[0].ok_or(packet::Error::State)?;
    let mac = o.identity.mac;
    let channel_mask = admitted_mask(o);
    let tune = o.prepared.tune;
    // `ath9k_hw_fill_cap_info`: CB71 is the PCI AR5416 whose map lacks
    // `AR5416_OPFLAGS_11A`; its RX mask is the GPIO 0 strap.
    let cb71 = o.device.id.device == DEVID_AR5416_PCI && o.image[6] & OPFLAGS_11A == 0;
    let profile = mac::Profile::ar5008(
        o.identity.rx_chainmask,
        o.identity.tx_chainmask,
        tune.is_5ghz(),
        o.chip == Chip::Ar9160,
        cb71,
    );
    // SAFETY: same sole calibrated AR5416/AR9160 function, cap and BAR; the
    // signed grant bounded calibration and no packet DMA was published.
    let native = unsafe {
        packet_native::Native::new_ar5008(
            o.device,
            o.cap,
            o.mmio,
            report,
            o.grant.clone(),
            &o.identity,
            &o.image,
            profile,
            tune,
            o.overlap,
            channel_mask,
        )
    }?;
    mac::prepare_chip(&native, &o.image, mac, profile)?;
    let _ = native.arm_msi();
    // SAFETY: complete parked MAC/key-cache/queue preparation succeeded on
    // this same non-cloneable native adapter; prepare does not start DMA.
    let packet = unsafe { packet::Packet::prepare(native, mac) }?;
    // `channels` routes this generation's retunes (either band) to
    // `transition`; HT40 requests fail closed (no AR5008 HT owner).
    let station =
        super::retain_packet_station(alloc::boxed::Box::new(packet), mac, noise, o.generation);
    o.station = Some(station.clone());
    Ok(station)
}

/// Driver-owned warm transition for `channels`: the retained AR5008 owner
/// is reset to `frequency` only while `generation` is still current.
pub(super) fn transition(
    frequency: u16,
    generation: u32,
) -> Option<impl core::future::Future<Output = Result<(), BringUpError>> + Send + 'static> {
    let owner = OWNER.lock().clone()?;
    Some(async move {
        reset(&owner, Some(frequency), Some(generation))
            .await
            .map(|_| ())
    })
}

/// Warm generation reset (Linux `ath_reset` / `ath9k_hw_reset`; power-on
/// then the `ATH9K_RESET_WARM` `ath9k_hw_set_reset` that
/// `ath9k_hw_chip_reset` selects below AR9280 once DMA is stopped):
/// `selected` retunes to another primary, `None` repeats the current one
/// (recovery and resume). The target's signed record and host permission
/// are proven before the old generation is retired; its DMA stop must then
/// be proven and bus mastering must be off before the function is reset.
/// Revision, radio, effective masks and the factory map must match the
/// probe, the inactive preparation (with the retained `iniAddac`) must
/// equal the record's, the live TPCRG5 overlap must equal the probe's, and
/// calibration plus composition publish a fresh generation. A failed reset
/// leaves a fresh, un-calibrated owner; old station authorities never
/// reopen.
async fn reset(
    owner: &Mutex<Owner>,
    selected: Option<u16>,
    expected: Option<u32>,
) -> Result<calibration::ar5008::Report, BringUpError> {
    let _control = CONTROL.lock().await;
    {
        let mut o = owner.lock().await;
        if o.removed || o.pinned || o.suspended {
            return Err(BringUpError::DeviceGone);
        }
        if expected.is_some_and(|generation| generation != o.generation) {
            return Err(BringUpError::BadState);
        }
        let target = selected.unwrap_or(o.primary);
        if selected.is_some() {
            let domain =
                crate::ath9k::platform::regdb::ensure_domain().map_err(|_| BringUpError::Policy)?;
            calibration::Permission::from_domain_dual(&domain, target)?;
        }
        // An absent, unsigned or foreign record for the target never
        // retires the current generation.
        let grant = record(&o, target)?;
        if !retire(&mut o).await {
            return Err(BringUpError::BadState);
        }
        let command = identity::invoke(&o.cap, || narf_bus::pci::read_command(&o.cap, &o.device))
            .map_err(|_| BringUpError::DeviceGone)?
            .map_err(|_| BringUpError::DeviceGone)?;
        if command == u16::MAX || command & narf_bus::pci::cmd::BUS_MASTER != 0 {
            o.pinned = true;
            return Err(BringUpError::BadState);
        }
        // From here the old calibration/packet state is gone regardless of
        // outcome.
        o.radio = calibration::ar5008::Calibration::default();
        o.attempted = true;
        let mut io = identity::Registers::new(o.mmio, o.cap);
        let (revision, identity, radio_rev, image) =
            identity::identify_ar5008(&mut io, o.chip, o.device.id.device)?;
        if revision != o.revision
            || radio_rev != o.radio_rev
            || identity != o.identity
            || image != o.image
        {
            return Err(BringUpError::BadIdentity);
        }
        let device = o.device.id.device;
        let mut addac = o.addac;
        let prepared = phy::ar5008::prepare(
            &mut io, &revision, &identity, &image, device, target, &mut addac,
        )?;
        // Linux edits `iniAddac` in place on every reset that reaches it.
        o.addac = addac;
        if prepared != prepared_at(&o, target)? || live_overlap(&mut io, &identity)? != o.overlap {
            return Err(BringUpError::BadState);
        }
        o.prepared = prepared;
        o.primary = target;
        o.grant = grant;
        o.generation = o.generation.checked_add(1).ok_or(BringUpError::BadState)?;
        o.attempted = false;
    }
    initialize(owner).await
}

/// Rejoin supervisor and `link.c::ath_ani_calibrate` cadence. A terminal
/// station generation (disassociation, link loss, fatal interrupt or failed
/// DMA) is followed by a warm generation reset into a fresh passive
/// station, exactly as the AR9280 supervisor does; a pinned or removed
/// owner is never followed. Every tick the live station runs the due
/// `calibration::ar5008::Periodic` (`ar9002_hw_calibrate`) steps: on AR9160
/// the multi-sample IQ per-calibration (one `ar9002_hw_iqcal_collect` per
/// short tick, 64 samples, 30 s timeout) while not `caldone` and the 20 min
/// `ath9k_hw_reset_calvalid` restart (AR5416 has no list: `caldone` from
/// the first run), and every `ATH_LONG_CALINTERVAL` the three-chain NF
/// history/load/restart. No temperature step (closed-loop maps), no PA
/// calibration, and ADC gain/DC are HT40-only. A failed calibration closes
/// the generation, which is then reset.
async fn supervise(owner: Shared) {
    let mut failures = 0u32;
    loop {
        narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(SUPERVISE_NS)).await;
        let station = {
            let o = owner.lock().await;
            if o.removed || o.pinned {
                return;
            }
            if o.suspended {
                continue;
            }
            match o.station.clone() {
                Some(station) => station,
                None => continue,
            }
        };
        let terminal = {
            let Some(mut radio) = station.try_lock() else {
                continue;
            };
            if radio.terminal() {
                true
            } else {
                // The native periodic owner decides which of the long,
                // short and restart calibrations are due at this tick.
                match radio.long_calibration() {
                    Ok(_) | Err(station::Error::Transport(packet::Error::Busy)) => {}
                    Err(error) => {
                        // The generation is now closed; the next tick resets.
                        let _ = writeln!(
                            narf_console::Writer,
                            "ath9k: AR5008 periodic calibration closed: {:?}",
                            error
                        );
                    }
                }
                false
            }
        };
        if !terminal {
            continue;
        }
        drop(station);
        match reset(&owner, None, None).await {
            Ok(_) => {
                failures = 0;
                let generation = owner.lock().await.generation;
                let _ = writeln!(
                    narf_console::Writer,
                    "ath9k: AR5008 station generation {} published after reset",
                    generation
                );
            }
            Err(error) => {
                failures += 1;
                let _ = writeln!(
                    narf_console::Writer,
                    "ath9k: AR5008 generation reset closed: {:?}",
                    error
                );
                // Bounded retries; a pinned or removed owner never resets.
                if failures >= 3
                    || matches!(error, BringUpError::DeviceGone | BringUpError::BadState)
                {
                    return;
                }
            }
        }
    }
}

/// `ath_pci_remove`: withdraw, stop and reclaim DMA, then release the
/// singleton address; an unproven stop keeps it reserved.
pub(super) fn remove(device: BusDevice, _cap: Cap<BusDeviceCap, Write>) {
    #[cfg(feature = "builtin")]
    narf_power::device_pm::unregister_device_pm("ath9k-ar5008");
    let Some(owner) = OWNER.lock().clone() else {
        return;
    };
    narf_scheduler::spawn(async move {
        let _control = CONTROL.lock().await;
        let mut o = owner.lock().await;
        if o.device.addr != device.addr {
            return;
        }
        o.removed = true;
        let reclaimed = retire(&mut o).await;
        // ieee80211_unregister_hw: the netdev leaves with the device.
        interface::unpublish();
        drop(o);
        let mut retained = OWNER.lock();
        if retained.as_ref().is_some_and(|r| Arc::ptr_eq(r, &owner)) {
            *retained = None;
        }
        drop(retained);
        if reclaimed {
            let mut claimed = CLAIMED_ADDRESS.lock();
            if *claimed == Some(device.addr) {
                *claimed = None;
            }
        }
        let _ = writeln!(
            narf_console::Writer,
            "ath9k: AR5008 removed; DMA {}",
            if reclaimed {
                "reclaimed"
            } else {
                "pinned, address quarantined"
            }
        );
    });
}

async fn retire(o: &mut Owner) -> bool {
    let Some(station) = o.station.take() else {
        return !o.pinned;
    };
    interface::retire(&station);
    let reclaimed = station.lock().await.retire();
    if !reclaimed {
        o.pinned = true;
    }
    reclaimed
}

/// `ath_pci_suspend`: retire the station and its DMA, then the
/// `ath9k_hw_disable` COLD reset, `ath9k_hw_configpcipowersave(ah, true)`
/// (`pcie_pm::configure_ar5008` D3 word, ASPM AR5418 only) and FULL_SLEEP,
/// which keeps the AR5416 RTC out of reset (`identity::sleep_ar5008`). A generation reset in flight
/// holds `CONTROL` and reports Busy.
pub(super) fn pm_suspend() -> Result<(), narf_power::device_pm::DeviceSuspendError> {
    use narf_power::device_pm::DeviceSuspendError;
    let _control = CONTROL.try_lock().ok_or(DeviceSuspendError::Busy)?;
    let Some(owner) = OWNER.lock().clone() else {
        return Ok(());
    };
    let mut o = owner.try_lock().ok_or(DeviceSuspendError::Busy)?;
    if o.removed {
        return Ok(());
    }
    if o.pinned {
        return Err(DeviceSuspendError::DriverError);
    }
    if let Some(station) = o.station.clone() {
        let mut radio = station.try_lock().ok_or(DeviceSuspendError::Busy)?;
        interface::retire(&station);
        if !radio.retire() {
            o.pinned = true;
            return Err(DeviceSuspendError::DriverError);
        }
    }
    o.station = None;
    // No later initialization reuses this calibration or generation; only
    // resume's generation reset re-identifies the chip.
    o.radio = calibration::ar5008::Calibration::default();
    o.attempted = true;
    o.suspended = true;
    // `ath_pci_suspend` returns 0: `ath9k_hw_disable` is void and
    // `ath9k_hw_setpower(FULL_SLEEP)`'s result is ignored. The owner is
    // marked suspended, so a chip that does not reach FULL_SLEEP is
    // logged, not failed; the PM core resumes only devices whose suspend
    // succeeded, and resume's generation reset re-proves the chip.
    if let Err(error) = identity::sleep_ar5008(o.mmio, o.cap, o.chip, o.aspm) {
        let _ = writeln!(
            narf_console::Writer,
            "ath9k: AR5008 chip sleep for suspend failed: {:?}; resume resets it",
            error
        );
    }
    Ok(())
}

/// `pci.c::ath_pci_resume`: re-disable PCI RETRY_TIMEOUT (config 0x41) that
/// suspend reset, then a warm generation reset (power-on reset, identical
/// revision/radio/identity/map, INI/PLL/RF and board values, three-chain TX
/// power, calibration) republishes the station at the retained primary.
/// `pm_resume`'s synchronous half plus the reset work it schedules
/// (`super::PmResumeWork`); `None` when there is nothing to resume.
pub(super) fn pm_resume_work(
) -> Result<Option<super::PmResumeWork>, narf_power::device_pm::DeviceSuspendError> {
    use narf_power::device_pm::DeviceSuspendError;
    let Some(owner) = OWNER.lock().clone() else {
        return Ok(None);
    };
    {
        let mut o = owner.try_lock().ok_or(DeviceSuspendError::Busy)?;
        if !o.suspended || o.removed {
            return Ok(None);
        }
        let (cap, device) = (o.cap, o.device);
        let value = identity::invoke(&cap, || narf_bus::pci::read_config32(&cap, &device, 0x40))
            .map_err(|_| DeviceSuspendError::DriverError)?
            .map_err(|_| DeviceSuspendError::DriverError)?;
        if value & 0xff00 != 0 {
            identity::invoke(&cap, || {
                narf_bus::pci::write_config32(&cap, &device, 0x40, value & 0xffff_00ff)
            })
            .map_err(|_| DeviceSuspendError::DriverError)?
            .map_err(|_| DeviceSuspendError::DriverError)?;
        }
        o.suspended = false;
    }
    Ok(Some(alloc::boxed::Box::pin(async move {
        match reset(&owner, None, None).await {
            Ok(_report) => Ok(()),
            Err(error) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "ath9k: AR5008 resume reset closed: {:?}",
                    error
                );
                Err(())
            }
        }
    })))
}

#[cfg(feature = "builtin")]
pub(super) fn pm_resume() -> Result<(), narf_power::device_pm::DeviceSuspendError> {
    if let Some(work) = pm_resume_work()? {
        narf_scheduler::spawn(async move {
            let _ = work.await;
        });
    }
    Ok(())
}
