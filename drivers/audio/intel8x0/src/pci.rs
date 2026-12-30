// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2000 Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/intel8x0.c (snd_intel8x0_pcm, snd_intel8x0_init,
//   __snd_intel8x0_probe) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/intel8x0.c
// Modified 2026-12-24: rewritten in Rust for NARF's bus and sound APIs.
// Modified 2026-12-26: retain requester-scoped DMA contexts for audio rings.
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.

//! PCI probe, and the sound card.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_bus::{BusAddr, BusDevice, BusDeviceCap, ProbeError};
use narf_capabilities::{Cap, Write};
use narf_drivers_audio_core::cyclic::{self, Engine};
use narf_drivers_audio_core::native_pci::power_on;
use narf_drivers_audio_core::pci_card::{Cards, Line, PciCard, RegisterIo, Window};
use narf_drivers_sound::format::HwParams;
use narf_drivers_sound::hardware::{ControlWire, PcmCapabilities, PcmDevice, PcmHardware};
use narf_drivers_sound::mixer::{ControlId, ControlInfo, ControlValue};
use narf_drivers_sound::{CardInfo, SoundError};
use narf_interrupts::IrqStatus;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::pci_pm::{EcamSleepIo, PciSleepIo};

use crate::chip::Chip;
use crate::link::{Function, Registers};
use crate::regs::{self, Family, DEVICES, INTEL_440MX};

const DRIVER: &str = "snd_intel8x0";
/// nForce configuration register with the digital output's interrupt.
const NFORCE_CONFIG: u16 = 0x4c;
const NFORCE_SPDIF_INTERRUPT: u32 = 0x0100_0000;

struct PciFunction {
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    config: EcamSleepIo,
}

impl Function for PciFunction {
    fn spdif_interrupt(&self, on: bool) {
        let (cap, device) = (&self.cap, &self.device);
        if let Ok(old) = narf_bus::pci::read_config32(cap, device, NFORCE_CONFIG) {
            let bit = if on { NFORCE_SPDIF_INTERRUPT } else { 0 };
            let new = old & !NFORCE_SPDIF_INTERRUPT | bit;
            let _ = narf_bus::pci::write_config32(cap, device, NFORCE_CONFIG, new);
        }
    }
    fn save(&self) {
        let _ = self.config.save_state();
    }
    fn restore(&self) {
        let _ = self.config.restore_state();
    }
}

/// A PCM device: its number, its streams, and what its name ends in.
#[derive(Copy, Clone, Debug)]
pub struct Pcm {
    pub number: u32,
    pub playback: Option<usize>,
    pub capture: Option<usize>,
    pub suffix: Option<&'static str>,
}

/// The card's devices, with the numbers they have on Linux: alsa-lib's
/// configuration knows where the digital output is. Those without a
/// converter are left out.
pub fn devices(chip: &Chip) -> Vec<Pcm> {
    let input = |number, stream, suffix| Pcm {
        number,
        playback: None,
        capture: Some(stream),
        suffix: Some(suffix),
    };
    let digital = |number, stream| Pcm {
        number,
        playback: Some(stream),
        capture: None,
        suffix: Some("IEC958"),
    };
    let mut all = alloc::vec![
        Pcm {
            number: 0,
            playback: Some(regs::PCM_OUT),
            capture: Some(regs::PCM_IN),
            suffix: None,
        },
        input(1, regs::MIC, "MIC ADC"),
    ];
    match chip.family() {
        Family::Ich4 => {
            all.push(input(2, regs::ICH4_MIC2, "MIC2 ADC"));
            all.push(input(3, regs::ICH4_PCM_IN2, "ADC2"));
            all.push(digital(4, regs::ICH4_SPDIF));
        }
        Family::Nforce | Family::Ali => all.push(digital(2, regs::SPDIF)),
        Family::Intel | Family::Sis => {}
    }
    for pcm in &mut all {
        pcm.playback = pcm.playback.filter(|s| chip.has_stream(*s));
        pcm.capture = pcm.capture.filter(|s| chip.has_stream(*s));
    }
    all.retain(|pcm| pcm.playback.is_some() || pcm.capture.is_some());
    all
}

/// A sound card.
#[derive(Debug)]
pub struct Card {
    pub chip: Arc<Chip>,
    name: &'static str,
    long_name: IrqSafeSpinLock<String>,
    pcms: Vec<Pcm>,
    index: AtomicU32,
}

impl Card {
    pub fn new(chip: Arc<Chip>, name: &'static str) -> Self {
        Self {
            pcms: devices(&chip),
            chip,
            name,
            long_name: IrqSafeSpinLock::new(name.to_string()),
            index: AtomicU32::new(0),
        }
    }

    fn pcm(&self, device: u32) -> Option<&Pcm> {
        self.pcms.iter().find(|p| p.number == device)
    }

    fn stream(&self, capture: bool, device: u32) -> Option<usize> {
        let pcm = self.pcm(device)?;
        if capture {
            pcm.capture
        } else {
            pcm.playback
        }
    }

    pub fn info(&self) -> CardInfo {
        let count = |f: fn(&Pcm) -> Option<usize>| self.pcms.iter().filter_map(f).count() as u32;
        CardInfo {
            index: 0,
            driver: self.chip.family().driver_name(self.chip.own_spdif()),
            // One small string for each card that is ever probed.
            id: narf_drivers_sound::card_id_from_name(self.name).leak(),
            name: self.name,
            playback_count: count(|p| p.playback),
            capture_count: count(|p| p.capture),
        }
    }
}

impl PcmDevice for Card {
    fn capabilities(&self, capture: bool) -> PcmCapabilities {
        self.device_capabilities(capture, 0)
    }

    fn device_capabilities(&self, capture: bool, device: u32) -> PcmCapabilities {
        match self.stream(capture, device) {
            Some(s) => self.chip.limits(s).capabilities(
                self.chip.stream_formats(s),
                self.chip.stream_rates(s),
                self.chip.stream_channels(s),
            ),
            None => PcmCapabilities::fixed(self.default_params(capture)),
        }
    }

    fn supports(&self, _capture: bool, _device: u32, params: &HwParams) -> bool {
        self.chip.supports(params)
    }

    fn sample_bits(&self, _capture: bool, _device: u32, params: &HwParams) -> Option<u32> {
        (params.format.bytes_per_sample() == 4).then_some(20)
    }

    fn open(&self, capture: bool, device: u32) -> Result<Box<dyn PcmHardware>, SoundError> {
        let stream = self
            .stream(capture, device)
            .ok_or(SoundError::NoSuchDevice)?;
        cyclic::open(&self.chip, stream)
    }

    fn noninterleaved(&self) -> bool {
        false
    }

    fn pcm_devices(&self, capture: bool) -> Option<Vec<u32>> {
        let pcms = self.pcms.iter();
        Some(
            pcms.filter(|p| if capture { p.capture } else { p.playback }.is_some())
                .map(|p| p.number)
                .collect(),
        )
    }

    fn pcm_name(&self, _capture: bool, device: u32) -> Option<String> {
        Some(match self.pcm(device)?.suffix {
            Some(suffix) => format!("{} - {suffix}", self.name),
            None => self.name.to_string(),
        })
    }

    fn long_name(&self) -> Option<String> {
        Some(self.long_name.lock().clone())
    }

    fn mixer_name(&self) -> Option<String> {
        Some(self.chip.bus.mixer_name().to_string())
    }

    fn components(&self) -> Option<String> {
        Some(self.chip.bus.components().to_string())
    }

    fn proc_files(&self) -> Vec<String> {
        let mut files = alloc::vec!["intel8x0".to_string()];
        files.extend(self.chip.bus.proc_files());
        files
    }

    fn proc_text(&self, name: &str) -> Option<String> {
        if name == "intel8x0" {
            return Some(self.chip.proc_text());
        }
        self.chip.bus.proc_text(name)
    }

    fn controls(&self) -> Vec<ControlId> {
        self.chip.bus.controls().collect()
    }
    fn control_info(&self, id: ControlId) -> Result<ControlInfo, SoundError> {
        self.chip.bus.control_info(id)
    }
    fn control_items(&self, id: ControlId) -> Vec<&'static str> {
        self.chip.bus.control_items(id)
    }
    fn control_wire(&self, id: ControlId) -> Option<ControlWire> {
        self.chip.bus.control_wire(id)
    }
    fn has_fixed_tlv(&self, id: ControlId) -> bool {
        self.chip.bus.control_tlv(id).is_ok()
    }
    fn control_tlv(&self, id: ControlId) -> Result<Vec<u32>, SoundError> {
        self.chip.bus.control_tlv(id)
    }
    fn get_control(&self, id: ControlId) -> Result<ControlValue, SoundError> {
        self.chip.bus.get_control(id)
    }
    fn set_control(&self, id: ControlId, value: ControlValue) -> Result<(), SoundError> {
        self.chip.bus.set_control(id, value)
    }
}

impl PciCard for Card {
    fn index(&self) -> u32 {
        self.index.load(Ordering::Acquire)
    }
    fn suspend(&self) {
        self.chip.suspend();
    }
    fn resume(&self) -> bool {
        self.chip.resume()
    }
    fn disconnect(&self) {
        self.chip.disconnect();
    }
}

// ── probe ───────────────────────────────────────────────────────────

static CARDS: Cards<Card, Chip> = Cards::new("intel8x0");

/// Every card of this driver.
pub fn cards() -> Vec<Arc<Card>> {
    CARDS.all()
}

fn isr(cookie: u64) -> IrqStatus {
    // SAFETY: probe installs this with a `Line<Chip>`.
    unsafe { Line::<Chip>::chip(cookie) }.interrupt()
}

/// The codecs' and the controller's registers: ICH4 and later have them in
/// memory too.
fn windows(device: &BusDevice, family: Family) -> Option<(Option<Window>, Window)> {
    // SAFETY: probe owns the function.
    let map = |index| unsafe { Window::map(device, index) };
    if family == Family::Ali {
        return Some((None, map(0)?));
    }
    let either = |memory, ports| map(memory).filter(Window::is_memory).or_else(|| map(ports));
    Some((Some(either(2, 0)?), either(3, 1)?))
}

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    let BusAddr::Pcie(at) = device.addr else {
        return Err(ProbeError::BadDevice);
    };
    let (vendor, id) = (device.id.vendor, device.id.device);
    let &(_, _, family, name) = DEVICES
        .iter()
        .find(|(v, d, ..)| (*v, *d) == (vendor, id))
        .ok_or(ProbeError::NotForThisDriver)?;
    if CARDS.has(at) {
        return Ok(());
    }
    power_on(&device, &cap)?;
    narf_bus::pci::prepare_memory_probe(&cap, &device)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let (codecs, io) = windows(&device, family).ok_or(ProbeError::BadDevice)?;
    let command = narf_bus::pci::cmd::BUS_MASTER
        | narf_bus::pci::cmd::MEM_SPACE
        | narf_bus::pci::cmd::IO_SPACE;
    let dma = narf_bus::dma::configure_masked(&device, u64::from(u32::MAX))
        .map_err(|_| ProbeError::BadDevice)?;
    narf_bus::pci::set_command(&cap, &device, command).map_err(|_| ProbeError::BadDevice)?;
    let function = PciFunction {
        config: EcamSleepIo::new(cap, device),
        device,
        cap,
    };
    let mut registers = Registers::new(
        family,
        (device.id.subsystem_vendor, device.id.subsystem_id),
        codecs.map(|w| Box::new(w) as Box<dyn RegisterIo>),
        Box::new(io),
        Box::new(function),
    );
    registers.dma = dma;
    let chip = Chip::bring_up(registers, (vendor, id) == INTEL_440MX).map_err(|error| {
        let _ = writeln!(narf_console::Writer, "intel8x0: {name}: {error:?}");
        ProbeError::Other("no working AC'97 codec")
    })?;
    let chip = Arc::new(chip);
    let line = Line::request(&cap, &device, DRIVER, &chip, isr);

    let card = narf_lib::sync::shared_arc(Card::new(chip, name));
    let codec = card.chip.bus.short_name();
    let long_name = format!("{name} with {codec} at irq {}", line.number());
    card.long_name.lock().clone_from(&long_name);
    let index =
        narf_drivers_sound::register_hardware_card_at(card.info(), card.clone(), Some(device.addr));
    card.index.store(index, Ordering::Release);
    let _ = writeln!(
        narf_console::Writer,
        "  intel8x0: {long_name}, {} channels, clock {}, {} controls",
        card.chip.stream_channels(regs::PCM_OUT).len() * 2,
        card.chip.clock(),
        card.chip.bus.len()
    );
    CARDS.add(at, card, line);
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: DRIVER.into(),
        kind: narf_drivers::BoundKind::Audio,
        pci_vid: Some(vendor),
        pci_did: Some(id),
        domain: narf_drivers::BoundKind::Audio.default_domain(),
    });
    Ok(())
}

fn remove(device: BusDevice, _: Cap<BusDeviceCap, Write>) {
    if let BusAddr::Pcie(at) = device.addr {
        CARDS.remove(at);
    }
}

pub fn register_pci_driver() {
    narf_bus::driver_match::register_remove(DRIVER, remove);
    for &(vendor, device, ..) in DEVICES {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: DRIVER,
            kind: narf_bus::MatchKind::VendorDevice { vendor, device },
            probe,
        });
    }
}

#[cfg(feature = "kernel-test")]
pub(crate) fn live_test() -> Result<bool, &'static str> {
    narf_drivers_audio_core::pci_card::live_test(&CARDS, probe)
}
