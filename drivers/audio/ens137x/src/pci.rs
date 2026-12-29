// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>,
//                  Thomas Sailer <sailer@ife.ee.ethz.ch>
// Linux sources for this file:
// - sound/pci/ens1370.c (snd_ensoniq_pcm, snd_ensoniq_pcm2,
//   snd_ensoniq_create, __snd_audiopci_probe) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ens1370.c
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
use narf_drivers_audio_core::pci_card::{Cards, Line, PciCard, Window};
use narf_drivers_sound::format::{ChannelCount, HwParams, SampleFormat, SampleRate};
use narf_drivers_sound::hardware::{ControlWire, PcmCapabilities, PcmDevice, PcmHardware};
use narf_drivers_sound::mixer::{ControlId, ControlInfo, ControlValue};
use narf_drivers_sound::{CardInfo, SoundError};
use narf_interrupts::IrqStatus;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::pci_pm::{EcamSleepIo, PciSleepIo};

use crate::chip::Chip;
use crate::link::{Platform, Registers};
use crate::regs::{Identity, ADC, DAC1, DAC2, DEVICES};

const NAME: &str = "Ensoniq AudioPCI";
const DRIVER: &str = "snd_ens137x";
/// PCI configuration: the revision.
const PCI_REVISION: u16 = 0x08;

impl Platform for EcamSleepIo {
    fn save(&self) {
        let _ = self.save_state();
    }
    fn restore(&self) {
        let _ = self.restore_state();
    }
    fn sleep_ms(&self, ms: u64) {
        narf_drivers_audio_ac97::sleep_ms(ms);
    }
}

/// A sound card.
#[derive(Debug)]
pub struct Card {
    pub chip: Arc<Chip>,
    long_name: IrqSafeSpinLock<String>,
    index: AtomicU32,
}

impl Card {
    pub fn new(chip: Arc<Chip>) -> Self {
        Self {
            chip,
            long_name: IrqSafeSpinLock::new(NAME.to_string()),
            index: AtomicU32::new(0),
        }
    }

    /// The first device has the ADC too. Its DAC is the one with the front
    /// output: DAC2 on the ES1370 and DAC1 on the others.
    fn stream(&self, capture: bool, device: u32) -> Option<usize> {
        match (capture, device) {
            (true, 0) => Some(ADC),
            (false, 0 | 1) => Some(if (device == 0) == self.chip.is_es1370() {
                DAC2
            } else {
                DAC1
            }),
            _ => None,
        }
    }

    pub fn info(&self) -> CardInfo {
        CardInfo {
            index: 0,
            driver: if self.chip.is_es1370() {
                "ENS1370"
            } else {
                "ENS1371"
            },
            id: "AudioPCI",
            name: NAME,
            playback_count: 2,
            capture_count: 1,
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
                Chip::formats(),
                self.chip.rates(),
                Chip::channels(),
            ),
            None => PcmCapabilities::fixed(self.default_params(capture)),
        }
    }

    fn default_params(&self, _capture: bool) -> HwParams {
        HwParams {
            format: SampleFormat::S16LE,
            // The ES1370 does not do 48 kHz.
            rate: if self.chip.is_es1370() {
                SampleRate::R44100
            } else {
                SampleRate::R48000
            },
            channels: ChannelCount::Stereo,
            period_size: 1024,
            periods: 4,
        }
    }

    fn supports(&self, capture: bool, device: u32, params: &HwParams) -> bool {
        self.stream(capture, device)
            .is_some_and(|s| self.chip.supports(s, params))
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
        Some(if capture {
            alloc::vec![0]
        } else {
            alloc::vec![0, 1]
        })
    }

    fn pcm_name(&self, _capture: bool, device: u32) -> Option<String> {
        let what = match device {
            0 => "DAC2/ADC",
            1 => "DAC1",
            _ => return None,
        };
        Some(format!("{} {what}", self.chip.chip_name()))
    }

    fn long_name(&self) -> Option<String> {
        Some(self.long_name.lock().clone())
    }

    fn mixer_name(&self) -> Option<String> {
        Some(self.chip.mixer.name().to_string())
    }

    fn components(&self) -> Option<String> {
        Some(self.chip.mixer.components().to_string())
    }

    fn proc_files(&self) -> Vec<String> {
        let mut files = alloc::vec!["audiopci".to_string()];
        files.extend(self.chip.mixer.proc_files());
        files
    }

    fn proc_text(&self, name: &str) -> Option<String> {
        if name == "audiopci" {
            return Some(self.chip.proc_text());
        }
        self.chip.mixer.proc_text(name)
    }

    fn controls(&self) -> Vec<ControlId> {
        self.chip.mixer.controls()
    }
    fn control_info(&self, id: ControlId) -> Result<ControlInfo, SoundError> {
        self.chip.mixer.control_info(id)
    }
    fn control_items(&self, id: ControlId) -> Vec<&'static str> {
        self.chip.mixer.control_items(id)
    }
    fn control_wire(&self, id: ControlId) -> Option<ControlWire> {
        self.chip.mixer.control_wire(id)
    }
    fn has_fixed_tlv(&self, id: ControlId) -> bool {
        self.chip.mixer.control_tlv(id).is_ok()
    }
    fn control_tlv(&self, id: ControlId) -> Result<Vec<u32>, SoundError> {
        self.chip.mixer.control_tlv(id)
    }
    fn get_control(&self, id: ControlId) -> Result<ControlValue, SoundError> {
        self.chip.get_control(id)
    }
    fn set_control(&self, id: ControlId, value: ControlValue) -> Result<(), SoundError> {
        self.chip.set_control(id, value)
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

static CARDS: Cards<Card, Chip> = Cards::new("ens137x");

/// Every card of this driver.
pub fn cards() -> Vec<Arc<Card>> {
    CARDS.all()
}

fn isr(cookie: u64) -> IrqStatus {
    // SAFETY: probe installs this with a `Line<Chip>`.
    unsafe { Line::<Chip>::chip(cookie) }.interrupt()
}

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    let BusAddr::Pcie(at) = device.addr else {
        return Err(ProbeError::BadDevice);
    };
    let (vendor, id) = (device.id.vendor, device.id.device);
    if !DEVICES.contains(&(vendor, id)) {
        return Err(ProbeError::NotForThisDriver);
    }
    if CARDS.has(at) {
        return Ok(());
    }
    power_on(&device, &cap)?;
    narf_bus::pci::prepare_memory_probe(&cap, &device)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // SAFETY: probe owns the function.
    let io = unsafe { Window::map(&device, 0) }.ok_or(ProbeError::BadDevice)?;
    let command = narf_bus::pci::cmd::BUS_MASTER
        | narf_bus::pci::cmd::MEM_SPACE
        | narf_bus::pci::cmd::IO_SPACE;
    let dma = narf_bus::dma::configure_masked(&device, u64::from(u32::MAX))
        .map_err(|_| ProbeError::BadDevice)?;
    narf_bus::pci::set_command(&cap, &device, command).map_err(|_| ProbeError::BadDevice)?;
    let identity = Identity {
        vendor,
        device: id,
        revision: narf_bus::pci::read_config8(&cap, &device, PCI_REVISION)
            .map_err(|_| ProbeError::BadDevice)?,
        board: (device.id.subsystem_vendor, device.id.subsystem_id),
    };
    let port = io.address();
    let platform = Box::new(EcamSleepIo::new(cap, device));
    let mut registers = Registers::new(Box::new(io), platform, identity);
    registers.dma = dma;
    let chip = Chip::bring_up(registers).map_err(|e| {
        let _ = writeln!(narf_console::Writer, "ens137x: {identity:x?}: {e:?}");
        ProbeError::Other("the card did not come up")
    })?;
    let chip = Arc::new(chip);
    let driver = if chip.is_es1370() {
        "snd_ens1370"
    } else {
        "snd_ens1371"
    };
    let line = Line::request(&cap, &device, driver, &chip, isr);

    let card = narf_lib::sync::shared_arc(Card::new(chip));
    let info = card.info();
    let irq = line.number();
    let long_name = format!("{NAME} {} at {port:#x}, irq {irq}", info.driver);
    card.long_name.lock().clone_from(&long_name);
    let index =
        narf_drivers_sound::register_hardware_card_at(info, card.clone(), Some(device.addr));
    card.index.store(index, Ordering::Release);
    let _ = writeln!(
        narf_console::Writer,
        "  ens137x: {long_name}, {}, {} controls",
        card.chip.mixer.name(),
        card.chip.mixer.controls().len()
    );
    CARDS.add(at, card, line);
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: driver.into(),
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
    for &(vendor, device) in DEVICES {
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
