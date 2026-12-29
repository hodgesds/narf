// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! AMD ACP 6.3 SoundWire binding: the ACP's SDW manager instances,
//! bound for the SoundWire configurations of 1022:15e2 rev 0x63 that
//! [`crate::acp63`] leaves unbound (its probe requires the PDM mux;
//! SoundWire-only pin configurations decline there and this driver is
//! the next candidate under the candidate-walking probe dispatcher
//! (bus/src/driver_match.rs `probe_all`, on main — PR #852 was SDHCI
//! probe arbitration, unrelated — see audio spec §3.2).
//!
//! The manager register model and the immediate-command framing are
//! the ACP SDW manager's, as in Linux `drivers/soundwire/amd_manager.c`
//! / `amd_manager.h` (the same model the excised ACP6 codec-link
//! scaffold encoded; this module is self-contained and does not depend
//! on it). The generic bus logic — enumeration, register access,
//! stream setup — lives in [`crate::soundwire`].
//!
//! Scope notes, stated plainly:
//! - Only the SDW0 manager instance is bound (the instance the ACP
//!   pin configurations wire to the codec link on Phoenix laptops).
//! - Pin configurations where PDM and SoundWire coexist are composed
//!   by the PDM probe, not by this probe: `probe` still declines them
//!   (the PDM driver owns the function then), but after claiming the
//!   function the PDM probe calls `bind_composed`, which runs the
//!   manager init + enumeration on the already-powered block and
//!   publishes any codecs found alongside the PDM capture card
//!   (#871). SDW presence on a PDM wiring is determined by
//!   enumeration alone — there is no SDW pin bit to consult.
//! - Enumerated codecs are published as sound cards with the
//!   profile their identity selects (`soundwire::profile_for`:
//!   RT711/RT1316 vendor profiles, generic otherwise), and the
//!   vendor codecs run their attach-time init
//!   (`soundwire_rt711::io_init` / `soundwire_rt1316::io_init`)
//!   before any card is published. The ACP SDW DMA engine that
//!   moves PCM payload between host memory and the manager lives in
//!   [`crate::acp63_sdw_dma`] and is installed on each card at probe.

use crate::acp63_sdw_dma::AcpSdwDmaFactory;
use crate::soundwire::{
    profile_for, Bus, CodecCard, Peripheral, SdwError, StreamConfig, Transport, BROADCAST_DEV_NUM,
    RT711_CODEC_PROFILE,
};
use crate::{soundwire_rt1316, soundwire_rt711};
use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use narf_bus::{BusDevice, BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, Write};
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::Deadline;

// ACP function registers shared with the PDM path (offsets as in
// `crate::acp63`, which owns the PDM binding of the same function).
const RESET: u64 = 0x1000;
const CONTROL: u64 = 0x1004;
const ZSC: u64 = 0x1014;
const POWER_CONTROL: u64 = 0x1024;
const POWER_STATUS: u64 = 0x1028;
const PIN_CONFIG: u64 = 0x1440;

/// ACP SoundWire manager registers (instance-relative; the SDW0
/// instance base is BAR0 + `MANAGER_OFFSET`). Names follow Linux
/// `amd_manager.h`'s `ACP_SW_*` registers.
mod regs {
    /// SDW0 manager base offset within BAR0 (`SDW_MANAGER_REG_OFFSET`).
    pub const MANAGER_OFFSET: u64 = 0xC00;
    /// `ACP_SW_EN` — write 1 to enable the manager.
    pub const SW_EN: u64 = 0x3000;
    /// `ACP_SW_EN_STATUS` — nonzero once the manager is enabled.
    pub const SW_EN_STATUS: u64 = 0x3004;
    /// `ACP_SW_FRAMESIZE` — `(rows_idx << 3) | cols_idx`.
    pub const SW_FRAMESIZE: u64 = 0x3008;
    /// `ACP_SW_BUS_RESET_CTRL` — bus reset handshake (1 = request,
    /// reads 2 = done, write 0 = clear).
    pub const SW_BUS_RESET_CTRL: u64 = 0x3188;
    /// `ACP_SW_IMM_CMD_UPPER_WORD`.
    pub const SW_IMM_CMD_UPPER: u64 = 0x3230;
    /// `ACP_SW_IMM_CMD_LOWER_QWORD`.
    pub const SW_IMM_CMD_LOWER: u64 = 0x3234;
    /// `ACP_SW_IMM_RESP_UPPER_WORD`.
    pub const SW_IMM_RESP_UPPER: u64 = 0x3238;
    /// `ACP_SW_IMM_RESP_LOWER_QWORD`: bit 0 = ACK
    /// (`AMD_SDW_MCP_RESP_ACK`), bits [14:7] carry the read data byte.
    pub const SW_IMM_RESP_LOWER: u64 = 0x323C;
    /// `ACP_SW_IMM_CMD_STS` — bit 0 = IMM_RES_VALID, bit 1 =
    /// IMM_CMD_BUSY. Writing IMM_RES_VALID clears the valid bit.
    pub const SW_IMM_CMD_STS: u64 = 0x3240;
    /// `ACP_SW_STATE_CHANGE_STATUS_MASK_0TO7`.
    pub const SW_IRQ_MASK_0TO7: u64 = 0x3264;
    /// `ACP_SW_STATE_CHANGE_STATUS_MASK_8TO11`.
    pub const SW_IRQ_MASK_8TO11: u64 = 0x3268;
    /// `ACP_SW_ERROR_INTR_MASK`.
    pub const SW_ERROR_INTR_MASK: u64 = 0x3270;

    pub const BUS_RESET_REQ: u32 = 1;
    pub const BUS_RESET_DONE: u32 = 2;
    pub const BUS_RESET_CLEAR: u32 = 0;
    pub const IMM_RES_VALID: u32 = 1;
    pub const IMM_CMD_BUSY: u32 = 2;
    pub const RESP_ACK: u32 = 1;
    /// `AMD_SDW_MCP_CMD_COMMAND` values (upper word bits [14:12]).
    pub const MCP_CMD_READ: u32 = 2 << 12;
    pub const MCP_CMD_WRITE: u32 = 3 << 12;
    /// State-change IRQ masks (all categories), from `amd_manager.h`.
    pub const IRQ_MASK_0TO7: u32 = 0x7777_7777;
    pub const IRQ_MASK_8TO11: u32 = 0x000C_7777;
    pub const IRQ_ERROR_MASK: u32 = 0xFF;
    /// Default frame shape (`AMD_SDW_DEFAULT_ROWS/COLS`): 50 rows ×
    /// 10 columns. Linux's `amd_sdw_set_frameshape` encodes the shape
    /// as spec Table B4 indices; index 0 is the 50×10 entry.
    pub const DEFAULT_ROWS: u32 = 50;
    pub const DEFAULT_COLS: u32 = 10;
}

/// Pack one immediate command into the manager's two-word format
/// (`amd_sdw_ctl_word_prep`): upper = device [11:8] | command
/// [14:12] | register address high byte [7:0]; lower = register
/// address low byte [31:24] | write data [14:7].
fn imm_words(dev: u8, addr: u32, write: Option<u8>) -> (u32, u32) {
    let command = if write.is_some() {
        regs::MCP_CMD_WRITE
    } else {
        regs::MCP_CMD_READ
    };
    let upper = ((dev as u32 & 0xF) << 8) | command | ((addr >> 8) & 0xFF);
    let data = match write {
        Some(data) => data as u32,
        None => 0,
    };
    let lower = ((addr & 0xFF) << 24) | (data << 7);
    (upper, lower)
}

fn wait(predicate: impl FnMut() -> bool) -> bool {
    narf_scheduler::responsive_spin_until(predicate, Deadline::after_ms(100))
}

/// The ACP SDW0 manager as a [`Transport`]: immediate commands over
/// the manager's IMM_CMD register pair, with every poll bounded and
/// every failure mapped to a closed [`SdwError`].
#[derive(Debug)]
pub struct AcpSdwTransport {
    mmio: MmioRegion,
}

impl AcpSdwTransport {
    /// Wrap the ACP function's BAR0. The caller owns the function
    /// (probe claimed it) and has powered the ACP up.
    pub fn new(mmio: MmioRegion) -> Self {
        Self { mmio }
    }

    fn read_mgr(&self, offset: u64) -> u32 {
        // SAFETY: The transport owns the probed ACP function's BAR0;
        // manager offsets are fixed and inside the validated window
        // (probe checked the BAR covers the manager register block).
        unsafe { self.mmio.read32(regs::MANAGER_OFFSET + offset) }
    }

    fn write_mgr(&self, offset: u64, value: u32) {
        // SAFETY: Same ownership as `read_mgr`.
        unsafe { self.mmio.write32(regs::MANAGER_OFFSET + offset, value) }
    }

    fn wait_mgr(&self, offset: u64, predicate: impl Fn(u32) -> bool) -> bool {
        wait(|| predicate(self.read_mgr(offset)))
    }

    /// Enable the manager, reset the bus, program the default frame
    /// shape and unmask state-change/error interrupts. Mirrors
    /// `amd_init_sdw_manager` + `amd_enable_sdw_manager` +
    /// `amd_enable_sdw_interrupts`.
    pub fn init_manager(&self) -> Result<(), SdwError> {
        self.write_mgr(regs::SW_EN, 1);
        if !self.wait_mgr(regs::SW_EN_STATUS, |value| value != 0) {
            return Err(SdwError::Timeout);
        }
        self.bus_reset()?;
        // The manager comes out of bus reset disabled on this
        // hardware; cycle EN before programming the frame shape.
        self.write_mgr(regs::SW_EN, 0);
        if !self.wait_mgr(regs::SW_EN_STATUS, |value| value == 0) {
            return Err(SdwError::Timeout);
        }
        self.write_mgr(regs::SW_EN, 1);
        if !self.wait_mgr(regs::SW_EN_STATUS, |value| value != 0) {
            return Err(SdwError::Timeout);
        }
        self.write_mgr(regs::SW_FRAMESIZE, 0);
        self.write_mgr(regs::SW_IRQ_MASK_0TO7, regs::IRQ_MASK_0TO7);
        self.write_mgr(regs::SW_IRQ_MASK_8TO11, regs::IRQ_MASK_8TO11);
        self.write_mgr(regs::SW_ERROR_INTR_MASK, regs::IRQ_ERROR_MASK);
        Ok(())
    }

    /// Disable the manager (used when a probe declines after init).
    pub fn disable_manager(&self) {
        self.write_mgr(regs::SW_EN, 0);
        let _ = self.wait_mgr(regs::SW_EN_STATUS, |value| value == 0);
    }
}

impl Transport for AcpSdwTransport {
    fn xfer(&self, dev: u8, addr: u32, write: Option<u8>) -> Result<Option<u8>, SdwError> {
        if dev > BROADCAST_DEV_NUM {
            return Err(SdwError::InvalidDevice);
        }
        if addr > 0xFFFF {
            return Err(SdwError::InvalidAddress);
        }
        // No previous command may be outstanding or unacknowledged.
        if !self.wait_mgr(regs::SW_IMM_CMD_STS, |value| {
            value & (regs::IMM_RES_VALID | regs::IMM_CMD_BUSY) == 0
        }) {
            return Err(SdwError::Timeout);
        }
        let (upper, lower) = imm_words(dev, addr, write);
        self.write_mgr(regs::SW_IMM_CMD_UPPER, upper);
        self.write_mgr(regs::SW_IMM_CMD_LOWER, lower);
        if !self.wait_mgr(regs::SW_IMM_CMD_STS, |value| {
            value & regs::IMM_RES_VALID != 0
        }) {
            return Err(SdwError::Timeout);
        }
        // The response upper word carries no byte for register-sized
        // commands; read it anyway so the pair is drained in order.
        let _ = self.read_mgr(regs::SW_IMM_RESP_UPPER);
        let resp_lower = self.read_mgr(regs::SW_IMM_RESP_LOWER);
        self.write_mgr(regs::SW_IMM_CMD_STS, regs::IMM_RES_VALID);
        if !self.wait_mgr(regs::SW_IMM_CMD_STS, |value| {
            value & regs::IMM_RES_VALID == 0
        }) {
            return Err(SdwError::Timeout);
        }
        if resp_lower & regs::RESP_ACK == 0 {
            // The command completed on the wire; nobody acknowledged
            // it (no peripheral there, or a NAK).
            return Err(SdwError::NoResponse);
        }
        Ok(match write {
            Some(_) => None,
            None => Some(((resp_lower >> 7) & 0xFF) as u8),
        })
    }

    fn bus_reset(&self) -> Result<(), SdwError> {
        self.write_mgr(regs::SW_BUS_RESET_CTRL, regs::BUS_RESET_REQ);
        if !self.wait_mgr(regs::SW_BUS_RESET_CTRL, |value| {
            value == regs::BUS_RESET_DONE
        }) {
            return Err(SdwError::Timeout);
        }
        self.write_mgr(regs::SW_BUS_RESET_CTRL, regs::BUS_RESET_CLEAR);
        if !self.wait_mgr(regs::SW_BUS_RESET_CTRL, |value| value == 0) {
            return Err(SdwError::Timeout);
        }
        Ok(())
    }

    fn frame_shape(&self) -> (u32, u32) {
        (regs::DEFAULT_ROWS, regs::DEFAULT_COLS)
    }
}

/// Power the ACP up and reset it, mirroring the first half of
/// `acp63::Controller::init` (the PDM driver performs the same steps
/// when it probes first and declines, leaving the block in sleep, so
/// this binding cannot assume the state it finds).
fn power_up(mmio: MmioRegion) -> Result<(), narf_bus::ProbeError> {
    use narf_bus::ProbeError;
    // SAFETY: Probe has exclusively claimed this function and its BAR;
    // fixed offsets are inside the ACP register window.
    let state = unsafe { mmio.read32(POWER_STATUS) };
    if state == u32::MAX {
        return Err(ProbeError::BadDevice);
    }
    if state != 0 {
        if state & 3 != 1 {
            // SAFETY: Same ownership as above.
            unsafe {
                mmio.write32(POWER_CONTROL, 1);
            }
        }
        // SAFETY: Same ownership as above.
        if !wait(|| unsafe { mmio.read32(POWER_STATUS) } == 0) {
            return Err(ProbeError::BadDevice);
        }
    }
    // SAFETY: Same ownership as above.
    unsafe {
        mmio.write32(CONTROL, 1);
        mmio.write32(ZSC, 0);
        mmio.write32(RESET, 1);
    }
    // SAFETY: Same ownership as above.
    if !wait(|| unsafe { mmio.read32(RESET) } & 0x10001 != 0) {
        return Err(ProbeError::BadDevice);
    }
    // SAFETY: Same ownership as above.
    unsafe {
        mmio.write32(RESET, 0);
    }
    // SAFETY: Same ownership as above.
    if !wait(|| unsafe { mmio.read32(RESET) } == 0) {
        return Err(ProbeError::BadDevice);
    }
    Ok(())
}

#[derive(Debug)]
struct Bound {
    cards: Vec<Arc<CodecCard<AcpSdwTransport>>>,
    capture_card: u32,
    /// Firmware tuning for a lone RT1316, for each init of it.
    bq_params: Vec<u8>,
}

static BOUND: IrqSafeSpinLock<Option<Bound>> = IrqSafeSpinLock::new(None);

/// Whether the ACP SoundWire binding has probed and published cards.
pub fn is_probed() -> bool {
    BOUND
        .lock()
        .as_ref()
        .is_some_and(|bound| !bound.cards.is_empty())
}

/// Number of SDW codec cards this binding has published.
pub fn published_cards() -> usize {
    BOUND.lock().as_ref().map_or(0, |bound| bound.cards.len())
}

/// The first published SDW card with a capture endpoint, if any.
pub fn capture_card() -> Option<u32> {
    BOUND.lock().as_ref().map(|bound| bound.capture_card)
}

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    use narf_bus::ProbeError;
    let revision =
        narf_bus::pci::read_config32(&cap, &device, 8).map_err(|_| ProbeError::BadDevice)? as u8;
    if device.id.vendor != crate::acp63::VENDOR
        || device.id.device != crate::acp63::DEVICE
        || device.id.class != 0x048000
        || revision != crate::acp63::REVISION
    {
        return Err(ProbeError::NotForThisDriver);
    }
    if BOUND.lock().is_some() || crate::acp63::is_probed() {
        // Already bound, or the PDM driver owns the function (a
        // coexisting PDM+SDW wiring composes through the PDM probe,
        // #871 — this probe still declines it).
        return Err(ProbeError::NotForThisDriver);
    }
    crate::native_pci::power_on(&device, &cap)?;
    narf_bus::pci::prepare_memory_probe(&cap, &device)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let dma =
        narf_bus::dma::configure_masked(&device, u64::MAX).map_err(|_| ProbeError::BadDevice)?;
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| ProbeError::BadDevice)?;
    // SAFETY: Bus probing has exclusively claimed this function and its BAR.
    let mmio = unsafe { narf_bus::bar::map_bar(&device, 0) }.map_err(|_| ProbeError::BadDevice)?;
    // The DMA engine programs the per-stream ATU scratch PTE table
    // as well as the manager block; a BAR covering one but not the
    // other binds a card whose streams could never move samples, so
    // fail closed.
    if mmio.len < regs::MANAGER_OFFSET + regs::SW_ERROR_INTR_MASK + 4
        || mmio.len < crate::acp63_sdw_dma::SDW_PTE_TABLE_END
    {
        return Err(ProbeError::BadDevice);
    }
    power_up(mmio)?;
    // SAFETY: The ACP is powered and reset; PIN_CONFIG is a fixed
    // register inside the validated window.
    if crate::acp63::pin_config_has_pdm(unsafe { mmio.read32(PIN_CONFIG) }) {
        // PDM wiring present: the PDM binding owns this configuration
        // (it declined only on firmware grounds; SDW coexistence on a
        // PDM mux composes through the PDM probe, #871, not a silent
        // claim here).
        return Err(ProbeError::NotForThisDriver);
    }
    let bq_params = crate::native_firmware::rt1316_bq_params(&device);
    let cards = compose_cards(mmio, &bq_params, &dma)?;
    *BOUND.lock() = Some(register_cards(cards, bq_params, device.addr));
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: "acp63-sdw".into(),
        kind: narf_drivers::BoundKind::Audio,
        pci_vid: Some(crate::acp63::VENDOR),
        pci_did: Some(crate::acp63::DEVICE),
        domain: narf_drivers::BoundKind::Audio.default_domain(),
    });
    narf_power::device_pm::register_device_pm_in_domain(
        "acp63-sdw",
        narf_drivers_sound::domain::SOUND,
        pm_suspend,
        pm_resume,
    );
    Ok(())
}

/// Initialise the SDW0 manager on `mmio` and build one codec card per
/// enumerated peripheral, without publishing anything. Shared by the
/// standalone probe and by the PDM probe's composed bind, so a codec
/// bound either way behaves identically. On any failure the manager
/// is disabled and no card is returned (fail closed); an empty
/// enumeration is `NotForThisDriver`, not an error — the caller
/// decides whether that means "decline" (standalone probe) or
/// "PDM-only" (composed bind).
fn compose_cards(
    mmio: MmioRegion,
    bq_params: &[u8],
    dma: &narf_io::DmaDevice,
) -> Result<Vec<Arc<CodecCard<AcpSdwTransport>>>, narf_bus::ProbeError> {
    use narf_bus::ProbeError;
    if mmio.len < regs::MANAGER_OFFSET + regs::SW_ERROR_INTR_MASK + 4
        || mmio.len < crate::acp63_sdw_dma::SDW_PTE_TABLE_END
    {
        return Err(ProbeError::BadDevice);
    }
    let transport = AcpSdwTransport::new(mmio);
    if transport.init_manager().is_err() {
        // Leave no powered-but-dead manager behind, mirroring the
        // empty-enumeration path below (disable waits are ignored,
        // so this is safe on a stuck manager).
        transport.disable_manager();
        return Err(ProbeError::BadDevice);
    }
    let mut bus = Bus::new(transport);
    let enumerated = match bus.enumerate() {
        Ok(found) => found.to_vec(),
        Err(_) => {
            bus.transport().disable_manager();
            return Err(ProbeError::BadDevice);
        }
    };
    if enumerated.is_empty() {
        // Fail closed: no codec answered, publish nothing.
        bus.transport().disable_manager();
        return Err(ProbeError::NotForThisDriver);
    }
    // Attach-time vendor init, before any card is published: a
    // codec whose init fails is not published half-initialised.
    if init_codecs(&bus, bq_params).is_err() {
        bus.transport().disable_manager();
        return Err(ProbeError::BadDevice);
    }
    // Generic-profile stream parameters for the manager's default
    // clocking: 50×10 frame = 500 bit-slots per frame at a 4.8 MHz
    // bus clock is 9600 frames/s, so a 48 kHz sample lands every
    // 100 slots. The word length matches the card's S16LE profile.
    let stream = StreamConfig {
        word_length: 16,
        sample_interval: 100,
        // 4.8 MHz bus clock, double-data-rate: curr_dr_freq is
        // 9.6 MHz, the RT711 clock-select table entry 0x3.
        dr_freq_hz: 9_600_000,
    };
    let shared = Arc::new(IrqSafeSpinLock::new(bus));
    let mut cards = Vec::new();
    for (pair, peripheral) in enumerated.into_iter().enumerate() {
        let profile = profile_for(&peripheral.id);
        let mut card = CodecCard::new(shared.clone(), peripheral.dev_num, profile, stream);
        // SDW0 exposes three TX + three RX DMA channels (Linux
        // stream ids 0..=2 / 3..=5); card `pair` owns TX`pair` /
        // RX`pair` (#1337). A fourth codec has no DMA channel left:
        // bind it engine-less (payload reports BadState, as generic
        // transports do) rather than failing the whole manager.
        if pair < 3 {
            card.set_payload_engine(Arc::new(AcpSdwDmaFactory::new(
                mmio,
                pair as u8,
                dma.clone(),
            )));
        }
        cards.push(Arc::new(card));
    }
    Ok(cards)
}

/// [`init_codec`] for every enumerated peripheral.
/// Firmware BQ parameters tune one amp; with several RT1316s
/// enumerated there is no way to know which one they belong
/// to, so they are applied only to a lone RT1316.
fn init_codecs<T: Transport>(bus: &Bus<T>, bq_params: &[u8]) -> Result<(), SdwError> {
    let rt1316_count = bus
        .peripherals()
        .iter()
        .filter(|p| p.id.mfg_id == crate::soundwire::REALTEK_MFG_ID && p.id.part_id == 0x1316)
        .count();
    let params: &[u8] = if rt1316_count == 1 { bq_params } else { &[] };
    bus.peripherals()
        .iter()
        .try_for_each(|peripheral| init_codec(bus, peripheral, params))
}

/// Linux's poll budget for the RT711 DAC DC-offset calibration
/// (500 iterations ~10 ms apart, ~5 s); see `init_codec`.
const RT711_CALIBRATION_TIMEOUT_MS: u64 = 5_000;

/// Run an enumerated peripheral's vendor attach-time init, if it
/// has one (RT711: `soundwire_rt711::io_init` +
/// `soundwire_rt711::rt711_calibration`; RT1316:
/// `soundwire_rt1316::io_init` + firmware BQ parameters).
/// Unknown codecs need none: the generic conversation is all
/// they get. Jack-detect arming (`soundwire_rt711::jack_init`)
/// runs in the jack service task, the consumer that reports to
/// the card's ALSA jack controls (Linux `set_jack` →
/// `jack_init`).
fn init_codec<T: Transport>(
    bus: &Bus<T>,
    peripheral: &Peripheral,
    bq_params: &[u8],
) -> Result<(), SdwError> {
    match (peripheral.id.mfg_id, peripheral.id.part_id) {
        (crate::soundwire::REALTEK_MFG_ID, 0x0711) => {
            soundwire_rt711::io_init(bus, peripheral.dev_num)?;
            // DAC DC-offset calibration, right after `io_init`:
            // Linux's first-init path runs `rt711_calibration`
            // synchronously at the end of `io_init`
            // (`first_hw_init`; later inits, after a sleep, defer it
            // to `calibration_work`, which the resume here does not).
            // The poll budget is Linux's: 500 iterations ~10 ms apart
            // (~5 s). A calibration failure does not fail the
            // bind: Linux ignores the return too (the codec still
            // binds, uncalibrated) — the depop write and power-D3
            // already ran inside `rt711_calibration` even on
            // timeout.
            let _ = soundwire_rt711::rt711_calibration(
                bus,
                peripheral.dev_num,
                RT711_CALIBRATION_TIMEOUT_MS,
            );
            Ok(())
        }
        (crate::soundwire::REALTEK_MFG_ID, 0x1316) => {
            soundwire_rt1316::io_init(bus, peripheral.dev_num)?;
            // Firmware BQ tuning, after the blind-write init:
            // Linux applies it at component probe once the first
            // hw init has run (`rt1316_apply_bq_params`). Empty
            // parameters are the no-property case and write
            // nothing.
            soundwire_rt1316::apply_bq_params(bus, peripheral.dev_num, bq_params)
        }
        _ => Ok(()),
    }
}

/// Publish `cards` through the sound registry under the standard SDW
/// card identity, returning the `Bound` record the caller stores. The
/// registry assigns distinct indices itself (`index: 0` below is
/// overwritten); the first card's index becomes the capture card.
fn register_cards(
    cards: Vec<Arc<CodecCard<AcpSdwTransport>>>,
    bq_params: Vec<u8>,
    addr: narf_bus::BusAddr,
) -> Bound {
    let mut capture_card = None;
    let mut registered = Vec::new();
    let mut indices = Vec::new();
    for card in cards {
        let profile = card.profile();
        let info = narf_drivers_sound::CardInfo {
            index: 0,
            driver: "acp63-sdw",
            id: "ACP63SDW",
            name: "AMD ACP 6.3 SoundWire Codec",
            playback_count: u32::from(profile.sink.is_some()),
            capture_count: u32::from(profile.source.is_some())
                + u32::from(profile.source2.is_some()),
        };
        let index = narf_drivers_sound::register_hardware_card_at(info, card.clone(), Some(addr));
        indices.push(index);
        if capture_card.is_none() {
            capture_card = Some(index);
        }
        // RT711 cards get a jack service task: the manager has
        // no alert IRQ route for slave interrupts, so the task
        // polls SCP INT1 on the tree's 2 ms audio service cadence
        // (HDA stream service, ACP PDM service) and runs the 250 ms
        // deferred jack detection on impl-def alerts, reporting
        // plug/unplug and headset buttons to the card's ALSA jack
        // controls.
        if profile == RT711_CODEC_PROFILE {
            spawn_rt711_jack_service(Arc::downgrade(&card), index);
        }
        registered.push(card);
    }
    crate::sleep::pause_streams_for_sleep("acp63-sdw", indices);
    Bound {
        cards: registered,
        capture_card: capture_card.unwrap_or(0),
        bq_params,
    }
}

/// The manager is off for a system sleep, or did not come back from one.
static ASLEEP: AtomicBool = AtomicBool::new(false);
/// How often the codecs were initialised again after a sleep.
static RESUMES: AtomicU32 = AtomicU32::new(0);

/// `amd_suspend` in its power-off mode: the manager goes off, and the jack
/// services keep away from the registers. Nothing without a bound codec.
pub(crate) fn suspend() {
    let bus = BOUND
        .lock()
        .as_ref()
        .and_then(|bound| bound.cards.first())
        .map(|card| card.bus());
    if let Some(bus) = bus {
        let bus = bus.lock();
        ASLEEP.store(true, Ordering::Release);
        bus.transport().disable_manager();
    }
}

/// `amd_resume_runtime` in that mode: the manager and every codec again, on a
/// powered and reset block. The jack services then arm their detection anew.
pub(crate) fn resume() -> Result<(), SdwError> {
    if !ASLEEP.load(Ordering::Acquire) {
        return Ok(());
    }
    let bound = BOUND.lock().as_ref().and_then(|bound| {
        let card = bound.cards.first()?;
        Some((card.bus(), bound.bq_params.clone()))
    });
    if let Some((bus, bq_params)) = bound {
        let mut bus = bus.lock();
        restart_bus(&mut bus, &bq_params)?;
        RESUMES.fetch_add(1, Ordering::AcqRel);
        ASLEEP.store(false, Ordering::Release);
    }
    Ok(())
}

/// Bring the manager up and find the same codecs under the same numbers.
fn restart_bus(bus: &mut Bus<AcpSdwTransport>, bq_params: &[u8]) -> Result<(), SdwError> {
    let before = bus.peripherals().to_vec();
    let again = bus.transport().init_manager().and_then(|()| {
        if bus.enumerate()? != before.as_slice() {
            return Err(SdwError::Transport);
        }
        init_codecs(bus, bq_params)
    });
    if again.is_err() {
        bus.transport().disable_manager();
    }
    again
}

type PmResult = Result<(), narf_power::device_pm::DevicePmError>;

/// The sleep of a function that only this binding drives. Next to a PDM
/// capture card, that driver's callbacks run [`suspend`] and [`resume`].
fn pm_suspend() -> PmResult {
    suspend();
    Ok(())
}

fn pm_resume() -> PmResult {
    let mmio = BOUND
        .lock()
        .as_ref()
        .and_then(|bound| bound.cards.first())
        .map(|card| card.bus())
        .map(|bus| bus.lock().transport().mmio);
    let powered = mmio.map_or(Ok(()), power_up).is_ok();
    if powered && resume().is_ok() {
        Ok(())
    } else {
        Err(narf_power::device_pm::DeviceSuspendError::DriverError)
    }
}

/// ALSA jack type bits for a detected jack state (Linux
/// `rt711->jack_type`: headphone, headset, or 0).
fn jack_type_bits(state: soundwire_rt711::JackState) -> u32 {
    use crate::soundwire::{JACK_HEADPHONE, JACK_MICROPHONE};
    match state {
        soundwire_rt711::JackState::Out => 0,
        soundwire_rt711::JackState::Headphone => JACK_HEADPHONE,
        soundwire_rt711::JackState::Headset => JACK_HEADPHONE | JACK_MICROPHONE,
    }
}

/// Report one jack status to the card's controls, notifying
/// control subscribers on a real transition (Linux
/// `snd_soc_jack_report`).
fn report_jack(card: &CodecCard<AcpSdwTransport>, card_index: u32, status: u32) {
    if card.report_jack_status(status) {
        narf_drivers_sound::control_changed(card_index, crate::soundwire::JACK_SENSE_CONTROL);
        narf_drivers_sound::control_changed(card_index, crate::soundwire::JACK_BUTTON_CONTROL);
    }
}

/// Service loop for one RT711 codec: the ALSA jack consumer.
/// Arms jack detection (`jack_init`, JD1 — the AMD legacy
/// machine driver's quirk; the codec's own default wiring),
/// consumes SCP INT1 alerts, runs the 250 ms deferred jack
/// detection on the impl-def bit, and reports jack type plus
/// headset buttons to the card's jack controls (Linux
/// `sdw_handle_slave_alerts` → `rt711_interrupt_callback` →
/// `rt711_jack_detect_handler` / `rt711_btn_check_handler` →
/// `snd_soc_jack_report`). A reported button is immediately
/// followed by its release report and a 200 ms re-check, as in
/// Linux, so a held button re-reports and a released one stops.
///
/// The ACP manager has no alert IRQ route for slave interrupts,
/// so the loop polls on the tree's 2 ms audio service cadence
/// (HDA stream service, ACP PDM service), exactly as a controller
/// without an interrupt route keeps its service loop. The
/// impl-def unmask (Linux programs INTMASK1 from
/// `scp_int1_mask` at slave init) and `jack_init` are retried
/// until they stick, so a transport hiccup at probe time does
/// not lose jack detection permanently; a failed alert read
/// just skips the tick. The task ends when the card is dropped.
fn spawn_rt711_jack_service(card: Weak<CodecCard<AcpSdwTransport>>, card_index: u32) {
    // Built-in domain scoping (#4011 S4): audio service tasks
    // declare DRIVER_3, the census domain for audio/input. Audit:
    // the loop services its own controller/codec over MMIO and the
    // sound core's FRAME-heap card state; no foreign tagged heap,
    // private slot or confined BPF window, and sleeping is between
    // polls, so the per-poll scope never spans it.
    narf_scheduler::spawn_in_domain(
        async move {
            let mut detector = soundwire_rt711::JackDetector::new();
            let mut unmasked = false;
            let mut jack_armed = false;
            let mut btn_recheck: Option<Deadline> = None;
            let mut resumes = RESUMES.load(Ordering::Acquire);
            loop {
                narf_time::SleepUntil::new(Deadline::after_ms(2).as_instant()).await;
                let Some(card) = card.upgrade() else {
                    break;
                };
                let dev_num = card.dev_num();
                // One bus-locked step: arm/unmask, service the alert,
                // and run any button reads the outcome calls for.
                // Returns the statuses to report, in order, and
                // whether to (re-)arm the button re-check.
                let (reports, recheck) = {
                    let bus = card.bus();
                    let bus = bus.lock();
                    if ASLEEP.load(Ordering::Acquire) {
                        continue;
                    }
                    let now = RESUMES.load(Ordering::Acquire);
                    if now != resumes {
                        // The codec was reset: as after its first init.
                        resumes = now;
                        detector = soundwire_rt711::JackDetector::new();
                        unmasked = false;
                        jack_armed = false;
                        btn_recheck = None;
                    }
                    if !unmasked {
                        unmasked = bus.enable_impl_def_interrupt(dev_num).is_ok();
                    }
                    if !jack_armed {
                        jack_armed =
                            soundwire_rt711::jack_init(&bus, dev_num, soundwire_rt711::JdSrc::Jd1)
                                .is_ok();
                        if jack_armed {
                            // Linux `jack_init` schedules the first
                            // jack detection 250 ms out.
                            detector.arm();
                        }
                    }
                    let mut reports = [None, None];
                    let mut recheck = false;
                    let outcome = soundwire_rt711::service_interrupt(&bus, dev_num, &mut detector);
                    if let Ok(soundwire_rt711::JackDetectOutcome::Done(Ok(state))) = outcome {
                        // Button events only exist on a headset
                        // (Linux reads them when the jack is, or
                        // becomes, a headset); a failed button read
                        // reports the jack type alone.
                        let buttons = if state == soundwire_rt711::JackState::Headset {
                            soundwire_rt711::button_detect(&bus, dev_num).unwrap_or(0)
                        } else {
                            0
                        };
                        let jack_type = jack_type_bits(state);
                        reports[0] = Some(jack_type | buttons);
                        if buttons != 0 {
                            // Button released, then re-check in
                            // 200 ms (Linux jack handler tail).
                            reports[1] = Some(jack_type);
                            recheck = true;
                        }
                    } else if btn_recheck.is_some_and(|deadline| deadline.expired()) {
                        btn_recheck = None;
                        if detector.last_state() == Some(soundwire_rt711::JackState::Headset) {
                            if let Ok(buttons) = soundwire_rt711::button_check(&bus, dev_num) {
                                let jack_type = jack_type_bits(soundwire_rt711::JackState::Headset);
                                reports[0] = Some(jack_type | buttons);
                                if buttons != 0 {
                                    reports[1] = Some(jack_type);
                                    recheck = true;
                                }
                            }
                        }
                    }
                    (reports, recheck)
                };
                for status in reports.into_iter().flatten() {
                    report_jack(&card, card_index, status);
                }
                if recheck {
                    btn_recheck = Some(Deadline::after_ms(soundwire_rt711::BUTTON_CHECK_DEFER_MS));
                }
            }
        },
        narf_lib::id::DomainId::DRIVER_3,
    );
}

/// Bind SoundWire codecs on an ACP function the PDM probe already
/// owns (#871): the block is already powered and reset by
/// `acp63::Controller::init`, so this skips the standalone probe's
/// power-on, BAR mapping, power-up, and both ownership/pin declines.
/// SDW presence is determined by enumeration alone — there is no SDW
/// pin bit to consult, and a PDM pin value must not veto the bind.
/// On failure (no codecs, stuck manager) nothing is published and the
/// error tells the PDM probe the outcome is PDM-only, not an error.
/// Declines when this binding already bound (idempotence guard).
pub(crate) fn bind_composed(
    mmio: MmioRegion,
    device: &BusDevice,
) -> Result<(), narf_bus::ProbeError> {
    use narf_bus::ProbeError;
    if BOUND.lock().is_some() {
        return Err(ProbeError::NotForThisDriver);
    }
    let dma =
        narf_bus::dma::configure_masked(device, u64::MAX).map_err(|_| ProbeError::BadDevice)?;
    let bq_params = crate::native_firmware::rt1316_bq_params(device);
    let cards = compose_cards(mmio, &bq_params, &dma)?;
    let addr = device.addr;
    *BOUND.lock() = Some(register_cards(cards, bq_params, addr));
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: "acp63-sdw".into(),
        kind: narf_drivers::BoundKind::Audio,
        pci_vid: Some(crate::acp63::VENDOR),
        pci_did: Some(crate::acp63::DEVICE),
        domain: narf_drivers::BoundKind::Audio.default_domain(),
    });
    Ok(())
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "acp63-sdw",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: crate::acp63::VENDOR,
            device: crate::acp63::DEVICE,
        },
        probe,
    });
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::soundwire::regs as sdw;
    use alloc::{boxed::Box, collections::BTreeMap};
    use core::sync::atomic::{AtomicBool, Ordering};
    use narf_io::{alloc_coherent, DmaBuffer};
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::id::DomainId;

    static MODEL: IrqSafeSpinLock<usize> = IrqSafeSpinLock::new(0);
    static REGISTERED: AtomicBool = AtomicBool::new(false);

    /// A modelled ACP SDW manager + one modelled peripheral, living in
    /// a fake BAR window. The pump plays the hardware: it mirrors EN
    /// into EN_STATUS, completes the bus-reset handshake, and answers
    /// IMM commands from the peripheral model.
    struct Model {
        mmio: MmioRegion,
        cpu: usize,
        present: bool,
        en_stuck: bool,
        id: [u8; 6],
        assigned: Option<u8>,
        regs: BTreeMap<u32, u8>,
        responded: bool,
        valid_seen: bool,
        last_upper: u32,
        last_lower: u32,
    }

    impl Model {
        fn read(&self, offset: u64) -> u32 {
            // SAFETY: Fixture owns the fake MMIO allocation for the
            // whole test; offsets are the manager/function registers.
            unsafe { self.mmio.read32(offset) }
        }
        fn write(&self, offset: u64, value: u32) {
            // SAFETY: Same ownership as `read`.
            unsafe { self.mmio.write32(offset, value) }
        }
        fn mgr(&self, offset: u64) -> u64 {
            regs::MANAGER_OFFSET + offset
        }
        /// Answer a pending IMM command, if one is written and no
        /// response is outstanding.
        fn answer_imm(&mut self) {
            if self.responded {
                // Retire a completed response on the pump pass after
                // the transport has had a pass to observe it (the
                // transport's clear write is indistinguishable in a
                // plain memory model, so retirement is pump-timed).
                if self.valid_seen {
                    self.write(self.mgr(regs::SW_IMM_CMD_STS), 0);
                    self.responded = false;
                    self.valid_seen = false;
                } else {
                    self.valid_seen = true;
                }
                return;
            }
            let upper = self.read(self.mgr(regs::SW_IMM_CMD_UPPER));
            if upper & 0x3000 == 0 {
                return;
            }
            let lower = self.read(self.mgr(regs::SW_IMM_CMD_LOWER));
            self.last_upper = upper;
            self.last_lower = lower;
            let dev = ((upper >> 8) & 0xF) as u8;
            let addr = ((upper & 0xFF) << 8) | ((lower >> 24) & 0xFF);
            let is_write = upper & regs::MCP_CMD_WRITE == regs::MCP_CMD_WRITE;
            let mut ack = false;
            let mut data = 0u8;
            if self.present {
                if dev == 0 && self.assigned.is_none() {
                    if is_write && addr == sdw::SCP_DEVNUMBER {
                        self.assigned = Some(((lower >> 7) & 0xF) as u8);
                        ack = true;
                    } else if !is_write && (sdw::SCP_DEVID_0..sdw::SCP_DEVID_0 + 6).contains(&addr)
                    {
                        data = self.id[(addr - sdw::SCP_DEVID_0) as usize];
                        ack = true;
                    }
                } else if Some(dev) == self.assigned {
                    if is_write {
                        self.regs.insert(addr, ((lower >> 7) & 0xFF) as u8);
                        ack = true;
                    } else if addr == sdw::SCP_DEVNUMBER {
                        data = dev;
                        ack = true;
                    } else if (sdw::SCP_DEVID_0..sdw::SCP_DEVID_0 + 6).contains(&addr) {
                        data = self.id[(addr - sdw::SCP_DEVID_0) as usize];
                        ack = true;
                    } else {
                        data = self.regs.get(&addr).copied().unwrap_or(0);
                        ack = true;
                    }
                }
            }
            let resp = if ack {
                regs::RESP_ACK | ((data as u32) << 7)
            } else {
                0
            };
            self.write(self.mgr(regs::SW_IMM_RESP_UPPER), 0);
            self.write(self.mgr(regs::SW_IMM_RESP_LOWER), resp);
            self.write(self.mgr(regs::SW_IMM_CMD_UPPER), 0);
            self.write(self.mgr(regs::SW_IMM_CMD_LOWER), 0);
            self.write(self.mgr(regs::SW_IMM_CMD_STS), regs::IMM_RES_VALID);
            self.responded = true;
        }
    }

    fn pump() {
        let pointer = MODEL.lock();
        if *pointer == 0 {
            return;
        }
        // SAFETY: Fixture owns the fake MMIO/DMA allocations until all
        // test leases are dropped.
        let model = unsafe { &mut *(*pointer as *mut Model) };
        if model.cpu != narf_lib::percpu::current_cpu() {
            return;
        }
        if !model.en_stuck {
            let en = model.read(model.mgr(regs::SW_EN));
            model.write(model.mgr(regs::SW_EN_STATUS), en);
        }
        if model.read(model.mgr(regs::SW_BUS_RESET_CTRL)) == regs::BUS_RESET_REQ {
            model.write(model.mgr(regs::SW_BUS_RESET_CTRL), regs::BUS_RESET_DONE);
        }
        model.answer_imm();
    }

    struct Fixture {
        model: Box<Model>,
        _memory: DmaBuffer,
    }

    impl Fixture {
        fn new(present: bool, en_stuck: bool) -> Self {
            let memory = alloc_coherent(0x11000, DomainId::DRIVER_3)
                .unwrap_or_else(|_| panic!("fake BAR allocation"));
            let mmio = MmioRegion {
                phys: memory.phys_addr(),
                virt: memory.cpu_mut_ptr::<u8>() as u64,
                len: memory.len() as u64,
                kind: narf_bus::bar::BarKind::Mmio32 {
                    prefetchable: false,
                },
            };
            let mut fixture = Self {
                model: Box::new(Model {
                    mmio,
                    cpu: narf_lib::percpu::current_cpu(),
                    present,
                    en_stuck,
                    id: [0x10, 0x02, 0x5D, 0x07, 0x11, 0x00],
                    assigned: None,
                    regs: BTreeMap::new(),
                    responded: false,
                    valid_seen: false,
                    last_upper: 0,
                    last_lower: 0,
                }),
                _memory: memory,
            };
            *MODEL.lock() = &mut *fixture.model as *mut Model as usize;
            if !REGISTERED.swap(true, Ordering::AcqRel) {
                narf_scheduler::sleep_pumps::register_device_model(pump);
            }
            fixture
        }
        fn transport(&self) -> AcpSdwTransport {
            AcpSdwTransport::new(self.model.mmio)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            *MODEL.lock() = 0;
        }
    }

    fn manager_init_and_imm_framing() -> TestResult {
        let fixture = Fixture::new(true, false);
        let transport = fixture.transport();
        if transport.init_manager() != Ok(()) {
            return TestResult::Fail("manager init failed");
        }
        if fixture.model.read(regs::MANAGER_OFFSET + regs::SW_EN) != 1
            || fixture
                .model
                .read(regs::MANAGER_OFFSET + regs::SW_FRAMESIZE)
                != 0
            || fixture
                .model
                .read(regs::MANAGER_OFFSET + regs::SW_IRQ_MASK_0TO7)
                != regs::IRQ_MASK_0TO7
            || fixture
                .model
                .read(regs::MANAGER_OFFSET + regs::SW_IRQ_MASK_8TO11)
                != regs::IRQ_MASK_8TO11
            || fixture
                .model
                .read(regs::MANAGER_OFFSET + regs::SW_ERROR_INTR_MASK)
                != regs::IRQ_ERROR_MASK
        {
            return TestResult::Fail("manager init register state");
        }
        // A DevID_0 read at the enumeration address: exact IMM words.
        if transport.xfer(0, sdw::SCP_DEVID_0, None) != Ok(Some(0x10)) {
            return TestResult::Fail("DevID read failed");
        }
        if fixture.model.last_upper != regs::MCP_CMD_READ
            || fixture.model.last_lower != (sdw::SCP_DEVID_0 << 24)
        {
            return TestResult::Fail("read IMM framing mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("audio/acp63-sdw", manager_init_and_imm_framing);

    fn imm_write_framing_and_enumeration() -> TestResult {
        let fixture = Fixture::new(true, false);
        let transport = fixture.transport();
        if transport.init_manager() != Ok(()) {
            return TestResult::Fail("manager init failed");
        }
        // The DEVNUMBER assignment write, framed exactly.
        if transport.xfer(0, sdw::SCP_DEVNUMBER, Some(1)) != Ok(None) {
            return TestResult::Fail("DEVNUMBER write failed");
        }
        if fixture.model.last_upper != regs::MCP_CMD_WRITE
            || fixture.model.last_lower != ((sdw::SCP_DEVNUMBER << 24) | (1 << 7))
        {
            return TestResult::Fail("write IMM framing mismatch");
        }
        // The peripheral now answers at 1 and no longer at 0.
        if transport.xfer(1, sdw::SCP_DEVID_0, None) != Ok(Some(0x10)) {
            return TestResult::Fail("assigned peripheral unreachable");
        }
        if transport.xfer(0, sdw::SCP_DEVID_0, None) != Err(SdwError::NoResponse) {
            return TestResult::Fail("enumeration address must be empty after assignment");
        }
        TestResult::Pass
    }
    kernel_test_in!("audio/acp63-sdw", imm_write_framing_and_enumeration);

    fn bus_enumeration_over_acp_transport() -> TestResult {
        let fixture = Fixture::new(true, false);
        let transport = fixture.transport();
        if transport.init_manager() != Ok(()) {
            return TestResult::Fail("manager init failed");
        }
        let mut bus = Bus::new(transport);
        match bus.enumerate() {
            Ok(found) => {
                if found.len() != 1
                    || found[0].dev_num != 1
                    || found[0].id.mfg_id != 0x025D
                    || found[0].id.part_id != 0x0711
                {
                    return TestResult::Fail("enumeration over ACP transport mismatch");
                }
            }
            Err(_) => return TestResult::Fail("enumeration over ACP transport failed"),
        }
        TestResult::Pass
    }
    kernel_test_in!("audio/acp63-sdw", bus_enumeration_over_acp_transport);

    /// After a sleep the manager and the codec start from their reset. The
    /// codec gets its number and its registers back; another codec does not.
    fn restart_after_a_sleep_finds_the_same_codec() -> TestResult {
        let mut fixture = Fixture::new(true, false);
        let mut bus = Bus::new(fixture.transport());
        if bus.transport().init_manager().is_err()
            || bus.enumerate().is_err()
            || init_codecs(&bus, &[]).is_err()
        {
            return TestResult::Fail("first bring-up failed");
        }
        bus.transport().disable_manager();
        fixture.model.assigned = None;
        fixture.model.regs.clear();
        if restart_bus(&mut bus, &[]).is_err() {
            return TestResult::Fail("the bus did not come back");
        }
        if fixture.model.assigned != Some(1)
            || fixture.model.regs.get(&0x3721).copied() != Some(0xc0)
        {
            return TestResult::Fail("the codec was not initialised again");
        }
        fixture.model.assigned = None;
        fixture.model.id[4] ^= 1;
        if restart_bus(&mut bus, &[]) != Err(SdwError::Transport) {
            return TestResult::Fail("another codec must not take the old one's cards");
        }
        if fixture
            .model
            .read(regs::MANAGER_OFFSET + regs::SW_EN_STATUS)
            != 0
        {
            return TestResult::Fail("the manager must be off after a failure");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "audio/acp63-sdw",
        restart_after_a_sleep_finds_the_same_codec
    );

    fn absent_peripheral_and_stuck_manager_fail_closed() -> TestResult {
        let fixture = Fixture::new(false, false);
        let transport = fixture.transport();
        if transport.init_manager() != Ok(()) {
            return TestResult::Fail("manager init failed");
        }
        if transport.xfer(0, sdw::SCP_DEVID_0, None) != Err(SdwError::NoResponse) {
            return TestResult::Fail("absent peripheral must not ACK");
        }
        let mut bus = Bus::new(transport);
        match bus.enumerate() {
            Ok([]) => {}
            _ => return TestResult::Fail("absent peripheral must enumerate empty"),
        }
        drop(bus);
        drop(fixture);
        let fixture = Fixture::new(true, true);
        let transport = fixture.transport();
        if transport.init_manager() != Err(SdwError::Timeout) {
            return TestResult::Fail("stuck manager enable must time out");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "audio/acp63-sdw",
        absent_peripheral_and_stuck_manager_fail_closed
    );

    fn composed_bind_publishes_codecs_despite_pdm_pin_config() -> TestResult {
        let fixture = Fixture::new(true, false);
        // The shared BAR window as the PDM probe leaves it: block
        // powered, PDM pin value present. The composed bind must not
        // consult the pin value and must not disturb the block.
        fixture.model.write(POWER_STATUS, 0);
        fixture.model.write(CONTROL, 1);
        fixture.model.write(PIN_CONFIG, 4);
        let cards = match compose_cards(fixture.model.mmio, &[], &narf_io::DmaDevice::coherent()) {
            Ok(cards) => cards,
            Err(_) => return TestResult::Fail("composed bind failed with answering codec"),
        };
        if cards.len() != 1 {
            return TestResult::Fail("composed bind must yield exactly one card");
        }
        if fixture.model.assigned != Some(1) {
            return TestResult::Fail("enumeration did not assign device 1");
        }
        // The enumerated codec is an RT711, so compose ran its
        // attach-time init: the pin widget, a config default, the
        // final power-D3 write and the last index write must have
        // landed on the peripheral model. SET verbs below 0x4fff go out
        // at their own address (Linux rt711_sdw_write), so the HP pin
        // widget is 0x3721 and the AFG power state 0x3501; the 0xbxxx
        // addresses are the GET verbs, which nothing writes. The
        // data-low byte at 0x84a0 is 0x03, not the 0x49 low byte of
        // the INLINE_CMD_CTL index write: the DAC DC-offset
        // calibration's depop write (FSM_CTL = 0x3) is the last
        // VENDOR_REG index write and overwrites that address.
        if fixture.model.regs.get(&0x3721).copied() != Some(0xc0)
            || fixture.model.regs.get(&0x4f12).copied() != Some(0x91)
            || fixture.model.regs.get(&0x3501).copied() != Some(0x03)
            || fixture.model.regs.get(&0x84a0).copied() != Some(0x03)
        {
            return TestResult::Fail("RT711 attach-time init did not land");
        }
        if fixture.model.read(POWER_STATUS) != 0
            || fixture.model.read(CONTROL) != 1
            || fixture.model.read(RESET) != 0
            || fixture.model.read(PIN_CONFIG) != 4
        {
            return TestResult::Fail("composed bind disturbed PDM block registers");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "audio/acp63-sdw",
        composed_bind_publishes_codecs_despite_pdm_pin_config
    );

    fn composed_bind_runs_rt711_dc_offset_calibration() -> TestResult {
        let fixture = Fixture::new(true, false);
        fixture.model.write(POWER_STATUS, 0);
        fixture.model.write(CONTROL, 1);
        fixture.model.write(PIN_CONFIG, 4);
        let cards = match compose_cards(fixture.model.mmio, &[], &narf_io::DmaDevice::coherent()) {
            Ok(cards) => cards,
            Err(_) => return TestResult::Fail("composed bind failed with answering codec"),
        };
        if cards.len() != 1 {
            return TestResult::Fail("composed bind must yield exactly one card");
        }
        // DAC DC-offset calibration ran during attach: the trigger
        // write behind NID 0x58 (data-high 0x7458 carries the
        // 0x8000 trigger's high byte, data-low 0x84d8 its low
        // byte), the FSM_CTL index select (0x85a0 = 0x6f, the last
        // VENDOR_REG index written), the depop-mode write
        // (FSM_CTL = 0x3 at data-low 0x84a0), and power D3
        // (0x3501 = 0x03). The model answers index reads with
        // zero, so the trigger bit reads clear on the first poll
        // and calibration completes; the timeout and
        // still-depop-still-D3 paths are proven at the profile
        // level (`calibration_timeout_still_depops`).
        if fixture.model.regs.get(&0x7458).copied() != Some(0x80)
            || fixture.model.regs.get(&0x84d8).copied() != Some(0x00)
            || fixture.model.regs.get(&0x85a0).copied() != Some(0x6f)
            || fixture.model.regs.get(&0x84a0).copied() != Some(0x03)
            || fixture.model.regs.get(&0x3501).copied() != Some(0x03)
        {
            return TestResult::Fail("RT711 DC-offset calibration did not run at attach");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "audio/acp63-sdw",
        composed_bind_runs_rt711_dc_offset_calibration
    );

    fn composed_bind_empty_bus_fails_closed() -> TestResult {
        let fixture = Fixture::new(false, false);
        if !matches!(
            compose_cards(fixture.model.mmio, &[], &narf_io::DmaDevice::coherent()),
            Err(narf_bus::ProbeError::NotForThisDriver)
        ) {
            return TestResult::Fail("empty bus must decline composed bind");
        }
        // Manager disabled again: no powered-but-dead manager left behind.
        if fixture.model.read(regs::MANAGER_OFFSET + regs::SW_EN) != 0 {
            return TestResult::Fail("empty bus must disable the manager");
        }
        TestResult::Pass
    }
    kernel_test_in!("audio/acp63-sdw", composed_bind_empty_bus_fails_closed);

    fn composed_bind_stuck_manager_fails_closed() -> TestResult {
        let fixture = Fixture::new(true, true);
        if !matches!(
            compose_cards(fixture.model.mmio, &[], &narf_io::DmaDevice::coherent()),
            Err(narf_bus::ProbeError::BadDevice)
        ) {
            return TestResult::Fail("stuck manager must fail composed bind");
        }
        if fixture.model.read(regs::MANAGER_OFFSET + regs::SW_EN) != 0 {
            return TestResult::Fail("stuck manager must be disabled");
        }
        TestResult::Pass
    }
    kernel_test_in!("audio/acp63-sdw", composed_bind_stuck_manager_fails_closed);
}
