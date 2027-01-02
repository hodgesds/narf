// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-drivers-sound — sound card registry, PCM substream model,
//! mixer surface, and the ALSA/filesystem bridges.
//!
//! This crate is the card-level surface the native audio engines
//! register into: `narf-audio` owns the actual HDA controller and
//! ACP 6.3 engines (PCI probe, CORB/RIRB, codec runtime) and
//! registers hardware PCM/mixer backends here; userspace reaches
//! the cards through the ALSA ioctl bridge (`alsa`) and the
//! devfs/procfs/sysfs bridges.
//!
//! Modules:
//!
//! - card registry (this file) — `SoundCard` publication, probe
//!   finalisation, suspend/resume quiesce hooks.
//! - `hda::streams`     — Stream descriptors + Buffer Descriptor
//!   List entry types the PCM model is built on.
//! - `pcm`              — PCM substream model (open/hw_params/prepare/
//!   trigger/pointer/close).
//! - `mixer`            — ALSA-style mixer control surface (volume,
//!   mute, jack-sense).
//! - `format`           — Sample formats (S16/S24/S32 LE,
//!   44.1/48/96/192 kHz).
//! - `hardware`         — Hardware PCM backend registration.
//! - `dummy`            — Opt-in virtual card (Linux snd-dummy),
//!   registered only on `snd_dummy.enable=1`.
//! - `alsa`             — Linux ALSA ioctl/mmap compatibility bridge.
//! - `devfs_bridge` / `procfs_bridge` / `sysfs_bridge` — filesystem
//!   publication of the card registry.
//!
//! ## What this crate is for
//!
//! Without this surface, the laptop speakers + mic + headphone jack
//! are dead. The boot chime, system beep, and any userspace audio
//! goes nowhere.
//!
//! ## Relationship to other audio code in NARF
//!
//! - `narf-audio` owns the active native HDA and ACP 6.3 engines and
//!   registers hardware PCM/mixer backends here. This crate formerly
//!   carried its own HDA controller/codec models; they were never
//!   wired to a caller and were excised in #783. The Realtek codec
//!   fixup tables they held were rescued into
//!   `narf_audio::hda::quirks`, staged for the codec-fixup work in
//!   #776.
//! - The ALSA bridge in `alsa` is the live Linux-compatibility
//!   surface; the file bridges expose the same registry to
//!   devfs/procfs/sysfs.
//! - USB Audio Class is a separate driver under `drivers/usb/` and is
//!   not in this scope.
//!
//! ## Linux source citations (post-2026-05-20 relicense)
//!
//! - `sound/core/pcm_native.c` — `snd_pcm_kernel_ioctl`,
//!   `snd_pcm_hw_params`, `snd_pcm_trigger`.
//! - `sound/hda/codecs/realtek/realtek.c` + per-`alc<N>.c` — the
//!   historical source of the Realtek fixup tables now staged in
//!   `narf_audio::hda::quirks` (`alc269_quirks[]`, per-chip
//!   `alc<N>_setup_*` coef sequences).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

mod alsa;
pub mod aoc_machine;
pub mod aoc_panther;
pub mod cs35l41_spi;
pub mod devfs_bridge;
pub mod display_audio;
pub mod domain;
pub mod dummy;
pub mod format;
pub mod hardware;
pub mod hda;
pub mod mixer;
pub mod pcm;
pub mod procfs_bridge;
pub mod sysfs_bridge;

mod tests;

#[cfg(feature = "kernel-test")]
mod e2e_tests;

#[cfg(feature = "kernel-test")]
mod namespace_tests;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::format::{HwParams, SampleFormat};
use crate::mixer::{ControlId, ControlValue, MixerError};

// ── Card / device identity ──────────────────────────────────────────

/// Per-card info reported by [`list_cards`]. Mirrors ALSA's
/// `snd_card` summary — index + an opaque driver string + a
/// human-readable id ("HDA Intel PCH", "HDA AMD Phoenix",
/// "HDA AMD Renoir").
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CardInfo {
    /// Stable card index assigned at probe time. The bring-up path
    /// uses `0` for the first probed controller, `1` for the second,
    /// etc.
    pub index: u32,
    /// Driver identifier (e.g. `"hda-intel"`). Maps to the
    /// `azx_driver_name` field in Linux's `azx_driver[]` table.
    pub driver: &'static str,
    /// Short id for the card. ALSA exposes this through `sysfs` as
    /// `card<N>/id`. We surface the same string.
    pub id: &'static str,
    /// Long human-readable name including PCI subsystem when known.
    pub name: &'static str,
    /// Number of PCM playback substreams on this card.
    pub playback_count: u32,
    /// Number of PCM capture substreams on this card.
    pub capture_count: u32,
}

/// Errors returned by the public surface. Mirrors ALSA's
/// `-EINVAL`/`-EBUSY`/`-ENODEV` distinctions.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SoundError {
    /// No card with the given index is registered. Maps to `-ENODEV`.
    NoSuchCard,
    /// No device on the card matches the substream selector. Maps to
    /// `-ENODEV` (within an existing card).
    NoSuchDevice,
    /// All substreams on the target device are claimed. Maps to
    /// `-EBUSY`.
    DeviceBusy,
    /// Hardware-params combo isn't supported by the codec or
    /// controller. Maps to `-EINVAL`.
    InvalidParams,
    /// Caller called an operation in the wrong state (e.g.
    /// `write` before `prepare`). Maps to `-EPIPE` (xrun).
    BadState,
    /// DMA buffer allocation failed. Maps to `-ENOMEM`.
    NoMemory,
    /// Mixer control look-up failed. Maps to `-ENOENT`.
    NoSuchControl,
    /// Mixer value out of range. Maps to `-ERANGE`.
    OutOfRange,
}

impl From<MixerError> for SoundError {
    fn from(e: MixerError) -> Self {
        match e {
            MixerError::NoSuchControl => SoundError::NoSuchControl,
            MixerError::OutOfRange => SoundError::OutOfRange,
            MixerError::ReadOnly => SoundError::BadState,
        }
    }
}

// ── Card registry ──────────────────────────────────────────────────

/// A registered sound card: identity plus the hardware PCM backend
/// a native engine (`narf-audio`) registered for it.
#[derive(Debug)]
pub struct SoundCard {
    info: CardInfo,
    /// Index of the owning controller in the native engine's own
    /// registry. This crate never owns controller MMIO state, so the
    /// card entry doesn't own hardware directly.
    controller_index: usize,
    hardware: Option<alloc::sync::Arc<dyn hardware::PcmDevice>>,
    parent: Option<narf_bus::BusAddr>,
}

impl SoundCard {
    pub fn info(&self) -> &CardInfo {
        &self.info
    }

    pub fn controller_index(&self) -> usize {
        self.controller_index
    }
}

static CARD_REGISTRY: narf_lib::sync::SharedRegistryLock<Vec<SoundCard>> =
    narf_lib::sync::SharedRegistryLock::new(Vec::new());

static NEXT_CARD_INDEX: AtomicUsize = AtomicUsize::new(0);

// Serialize publication with teardown and bridge initialization. Never invoke
// a PCM backend while holding this lock or CARD_REGISTRY.
static CARD_PUBLICATION: narf_lib::sync::IrqSafeSpinLock<()> =
    narf_lib::sync::IrqSafeSpinLock::new(());
static FILESYSTEM_READY: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Register a probed controller as a card. Called from a native
/// engine's probe path (`narf-audio` HDA/ACP) after the controller
/// is brought out of reset and its codecs enumerated.
pub fn register_card(
    driver: &'static str,
    id: &'static str,
    name: &'static str,
    controller_index: usize,
    playback_count: u32,
    capture_count: u32,
) -> u32 {
    let _publication = CARD_PUBLICATION.lock();
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    assert!(
        playback_count <= 8 && capture_count <= 8,
        "ALSA static PCM minor limit"
    );
    let index = NEXT_CARD_INDEX.fetch_add(1, Ordering::AcqRel) as u32;
    let info = CardInfo {
        index,
        driver: shared_name(driver),
        id: shared_name(id),
        name: shared_name(name),
        playback_count,
        capture_count,
    };
    let card = SoundCard {
        info: info.clone(),
        controller_index,
        hardware: None,
        parent: None,
    };
    CARD_REGISTRY.lock().push(card);
    publish_card(&info, None);
    index
}

/// Publish a physical card whose PCM operations reach owned DMA and MMIO.
pub fn register_hardware_card(
    info: CardInfo,
    hardware: alloc::sync::Arc<dyn hardware::PcmDevice>,
) -> u32 {
    register_hardware_card_at(info, hardware, None)
}

/// Register a hardware card beneath its actual bus device in sysfs.
pub fn register_hardware_card_at(
    mut info: CardInfo,
    hardware: alloc::sync::Arc<dyn hardware::PcmDevice>,
    parent: Option<narf_bus::BusAddr>,
) -> u32 {
    let _publication = CARD_PUBLICATION.lock();
    // The registry's own copies: every domain reads the card list.
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    narf_memory::debug_assert_shared(&*hardware);
    let hardware = domain::card(hardware);
    info.driver = shared_name(info.driver);
    info.id = shared_name(info.id);
    info.name = shared_name(info.name);
    assert!(
        info.playback_count <= 8 && info.capture_count <= 8,
        "ALSA static PCM minor limit"
    );
    let index = NEXT_CARD_INDEX.fetch_add(1, Ordering::AcqRel) as u32;
    info.index = index;
    // The backend's own PCM numbering, when it has one for exactly the
    // card's PCM count (Linux HDA: analog 0, 2, ..., HDMI 3, 7, 8, ...).
    // Devices above 7 take the card block's spare minors (see
    // `sysfs_bridge::pcm_playback_minor`): 8 for playback, 6 for capture.
    let numbering = |capture: bool, count: u32| {
        let limit = if capture { 14 } else { 16 };
        hardware
            .pcm_devices(capture)
            .filter(|devices| devices.len() == count as usize && devices.iter().all(|d| *d < limit))
    };
    let playback = numbering(false, info.playback_count);
    let capture = numbering(true, info.capture_count);
    if playback.is_some() || capture.is_some() {
        PCM_DEVICES.lock().push(CardPcmDevices {
            card: index,
            playback: playback.unwrap_or_else(|| (0..info.playback_count).collect()),
            capture: capture.unwrap_or_else(|| (0..info.capture_count).collect()),
        });
    }
    {
        let mut cards = CARD_REGISTRY.lock();
        info.id = unique_card_id(info.id, &cards);
        cards.push(SoundCard {
            info: info.clone(),
            controller_index: index as usize,
            hardware: Some(hardware),
            parent,
        });
    }
    publish_card(&info, parent);
    index
}

/// `name` as every domain can read it: itself, or a shared copy if the
/// driver made it up in its own memory. A card's name stays for good.
fn shared_name(name: &'static str) -> &'static str {
    if name.is_empty() || narf_memory::is_shared(name.as_bytes()) {
        name
    } else {
        narf_lib::shared_alloc::shared_static_str(name)
    }
}

/// The PCM device numbers a backend reported for one card at registration.
struct CardPcmDevices {
    card: u32,
    playback: Vec<u32>,
    capture: Vec<u32>,
}

static PCM_DEVICES: narf_lib::sync::SharedRegistryLock<Vec<CardPcmDevices>> =
    narf_lib::sync::SharedRegistryLock::new(Vec::new());

/// A card's PCM device numbers in one direction: the backend's own
/// (`PcmDevice::pcm_devices`, recorded at registration), else `0..count`.
/// devfs, sysfs, procfs, the control device's PCM_NEXT_DEVICE / PCM_INFO
/// and the PCM open all go through it.
pub fn pcm_devices(card: &CardInfo, capture: bool) -> Vec<u32> {
    let recorded = PCM_DEVICES
        .lock()
        .iter()
        .find(|devices| devices.card == card.index)
        .map(|devices| {
            if capture {
                devices.capture.clone()
            } else {
                devices.playback.clone()
            }
        });
    recorded.unwrap_or_else(|| {
        let count = if capture {
            card.capture_count
        } else {
            card.playback_count
        };
        (0..count).collect()
    })
}

/// Whether HW_REFINE offers the card's PCMs non-interleaved access
/// (`PcmDevice::noninterleaved`; every card without a backend does).
pub(crate) fn pcm_noninterleaved(card: u32) -> bool {
    match card_hardware(card) {
        Some(hardware) => hardware.noninterleaved(),
        None => true,
    }
}

/// A PCM device's `snd_pcm` id and name: the backend's own
/// (`PcmDevice::pcm_name`, Linux HDA "HDMI 0", ...), else the card's id and
/// name.
pub(crate) fn pcm_names(
    card: &CardInfo,
    device: u32,
    capture: bool,
) -> (alloc::string::String, alloc::string::String) {
    match card_hardware(card.index).and_then(|h| h.pcm_name(capture, device)) {
        Some(name) => (name.clone(), name),
        None => (card.id.into(), card.name.into()),
    }
}

/// The id Linux derives from a card's short name when its driver sets none
/// (sound/core/init.c `retrieve_id_from_card_name`, `copy_valid_id_string`):
/// the last word's letters and digits, after the name's first letter if it
/// starts with a digit. "Intel 82801AA-ICH" is "I82801AAICH".
pub fn card_id_from_name(name: &str) -> alloc::string::String {
    let word = name
        .rsplit(char::is_whitespace)
        .find(|word| word.starts_with(|c: char| c.is_ascii_alphanumeric()))
        .unwrap_or(name)
        .trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    let first = name.chars().next().filter(char::is_ascii_alphabetic);
    word.starts_with(|c: char| c.is_ascii_digit())
        .then_some(first.unwrap_or('D'))
        .into_iter()
        .chain(word.chars().filter(char::is_ascii_alphanumeric))
        .take(15)
        .collect()
}

/// Linux `snd_card_set_id_no_lock` (sound/core/init.c): "Default" for an
/// empty id or one starting with "card" (it would shadow the proc
/// directories), then `_1`, `_2`, ... (hex, as Linux prints it) until no
/// registered card has the id, kept within ALSA's 15 characters. Two
/// generic HDA controllers become "Generic" and "Generic_1".
fn unique_card_id(id: &'static str, cards: &[SoundCard]) -> &'static str {
    let base = if id.is_empty() || id.starts_with("card") {
        "Default"
    } else {
        id
    };
    let taken = |candidate: &str| cards.iter().any(|c| c.info.id == candidate);
    if !taken(base) {
        return base;
    }
    // SNDRV_CARDS suffixes at most.
    for n in 1..=32u32 {
        let suffix = alloc::format!("_{:X}", n);
        let mut keep = base.len().min(15 - suffix.len());
        while !base.is_char_boundary(keep) {
            keep -= 1;
        }
        let candidate = alloc::format!("{}{}", &base[..keep], suffix);
        if !taken(&candidate) {
            return alloc::boxed::Box::leak(candidate.into_boxed_str());
        }
    }
    base
}

/// The backend of a hardware card (`None` for a registry-only card).
pub(crate) fn card_hardware(index: u32) -> Option<alloc::sync::Arc<dyn hardware::PcmDevice>> {
    CARD_REGISTRY
        .lock()
        .iter()
        .find(|c| c.info.index == index)
        .and_then(|c| c.hardware.clone())
}

fn publish_card(info: &CardInfo, parent: Option<narf_bus::BusAddr>) {
    if !FILESYSTEM_READY.load(Ordering::Acquire) {
        return;
    }
    procfs_bridge::register_card_procfs(info);
    sysfs_bridge::register_card_sysfs_at(info, parent);
}

/// Remove a native card during driver teardown. Existing stream leases keep
/// their hardware alive until they have stopped DMA.
pub fn unregister_hardware_card(index: u32) {
    let _settle = narf_filesystem::sysfs::SettleRemovals::after_unlock();
    let _publication = CARD_PUBLICATION.lock();
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    let removed = {
        let mut cards = CARD_REGISTRY.lock();
        cards
            .iter()
            .position(|c| c.info.index == index && c.hardware.is_some())
            .map(|pos| cards.remove(pos))
    };
    if let Some(card) = removed {
        let streams = unpublish_card(&card.info);
        PCM_DEVICES.lock().retain(|devices| devices.card != index);
        // Stopping a stream and a backend's Drop can quiesce hardware. Release
        // the publication lock before either.
        drop(_publication);
        alsa::disconnect(streams);
        drop(card);
    }
}

#[must_use = "programs may be waiting on the card's streams"]
fn unpublish_card(info: &CardInfo) -> Vec<alloc::sync::Arc<alsa::Pcm>> {
    let streams = alsa::remove_card(info.index);
    sysfs_bridge::unregister_card_sysfs(info);
    devfs_bridge::remove_card_node_metadata(info);
    narf_filesystem::procfs::unregister_proc(&alloc::format!("asound/card{}", info.index));
    streams
}

/// List every probed sound card. Mirrors `cat /proc/asound/cards`.
pub fn list_cards() -> Vec<CardInfo> {
    CARD_REGISTRY
        .lock()
        .iter()
        .map(|c| c.info.clone())
        .collect()
}

/// Look up a card by index.
pub fn card_count() -> usize {
    CARD_REGISTRY.lock().len()
}

/// Reset registry for tests.
pub fn __reset_for_test() {
    let _publication = CARD_PUBLICATION.lock();
    let cards = core::mem::take(&mut *CARD_REGISTRY.lock());
    let mut streams = Vec::new();
    for card in &cards {
        streams.extend(unpublish_card(&card.info));
    }
    PCM_DEVICES.lock().clear();
    NEXT_CARD_INDEX.store(0, Ordering::SeqCst);
    drop(_publication);
    alsa::disconnect(streams);
    drop(cards);
}

// ── Public stream API ───────────────────────────────────────────────

/// Playback stream — an opened PCM playback substream. The handle
/// owns the stream descriptor + its BDL until `close`.
#[derive(Debug)]
pub struct PlaybackStream {
    pub(crate) card: u32,
    pub(crate) device: u32,
    pub(crate) substream: crate::pcm::PcmSubstream,
}

impl PlaybackStream {
    pub fn card(&self) -> u32 {
        self.card
    }
    pub fn device(&self) -> u32 {
        self.device
    }
    /// Configure hardware parameters. Must be called before `prepare`.
    pub fn hw_params(&mut self, params: HwParams) -> Result<(), SoundError> {
        self.substream.hw_params(params)
    }
    /// Prepare the stream — install BDL, program SDxFMT/SDxCBL/SDxLVI.
    pub fn prepare(&mut self) -> Result<(), SoundError> {
        self.substream.prepare()
    }
    /// Start DMA — set SDxCTL.RUN. Stream begins shifting samples to
    /// the codec on the next BDL period.
    pub fn start(&mut self) -> Result<(), SoundError> {
        self.substream.trigger_start()
    }
    /// Stop DMA — clear SDxCTL.RUN.
    pub fn stop(&mut self) -> Result<(), SoundError> {
        self.substream.trigger_stop()
    }
    /// Stream position in frames since `start`. Reads SDxLPIB or the
    /// DMA position buffer (whichever the chip implements).
    pub fn pointer(&self) -> u64 {
        self.substream.pointer()
    }
    /// Write `frames` worth of PCM samples into the cyclic buffer at
    /// the current write pointer. Returns the number of frames the
    /// driver was able to absorb (may be less than requested if the
    /// cyclic buffer is full).
    pub fn write(&mut self, samples: &[u8]) -> Result<usize, SoundError> {
        self.substream.write(samples)
    }
    /// Drain remaining samples and stop. Blocks until the position
    /// catches up to the last write pointer.
    pub fn drain(&mut self) -> Result<(), SoundError> {
        self.substream.drain()
    }
}

/// Capture stream — same shape as `PlaybackStream` but consuming the
/// input direction. PCM data is copied *out* of the cyclic buffer.
#[derive(Debug)]
pub struct CaptureStream {
    pub(crate) card: u32,
    pub(crate) device: u32,
    pub(crate) substream: crate::pcm::PcmSubstream,
}

impl CaptureStream {
    pub fn card(&self) -> u32 {
        self.card
    }
    pub fn device(&self) -> u32 {
        self.device
    }
    pub fn hw_params(&mut self, params: HwParams) -> Result<(), SoundError> {
        self.substream.hw_params(params)
    }
    pub fn prepare(&mut self) -> Result<(), SoundError> {
        self.substream.prepare()
    }
    pub fn start(&mut self) -> Result<(), SoundError> {
        self.substream.trigger_start()
    }
    pub fn stop(&mut self) -> Result<(), SoundError> {
        self.substream.trigger_stop()
    }
    pub fn pointer(&self) -> u64 {
        self.substream.pointer()
    }
    /// Read available capture frames into `out`. Returns the number
    /// of bytes actually copied.
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, SoundError> {
        self.substream.read(out)
    }
}

/// Open a playback substream. Picks the first free playback stream
/// descriptor on the named card's controller. Returns
/// `SoundError::NoSuchCard` / `DeviceBusy` per ALSA conventions.
pub fn open_playback(card: u32, device: u32) -> Result<PlaybackStream, SoundError> {
    let registry = CARD_REGISTRY.lock();
    let _card = registry
        .iter()
        .find(|c| c.info.index == card)
        .ok_or(SoundError::NoSuchCard)?;
    if !pcm_devices(&_card.info, false).contains(&device) {
        return Err(SoundError::NoSuchDevice);
    }
    let controller_index = _card.controller_index;
    let hardware = _card.hardware.clone();
    drop(registry);
    let mut substream = crate::pcm::PcmSubstream::new_playback(controller_index, device)?;
    if let Some(hardware) = hardware {
        substream.hardware = Some(hardware.open(false, device)?);
    }
    Ok(PlaybackStream {
        card,
        device,
        substream,
    })
}

/// Open a capture substream — picks the first free input stream
/// descriptor on the named card's controller.
pub fn open_capture(card: u32, device: u32) -> Result<CaptureStream, SoundError> {
    let registry = CARD_REGISTRY.lock();
    let _card = registry
        .iter()
        .find(|c| c.info.index == card)
        .ok_or(SoundError::NoSuchCard)?;
    if !pcm_devices(&_card.info, true).contains(&device) {
        return Err(SoundError::NoSuchDevice);
    }
    let controller_index = _card.controller_index;
    let hardware = _card.hardware.clone();
    drop(registry);
    let mut substream = crate::pcm::PcmSubstream::new_capture(controller_index, device)?;
    if let Some(hardware) = hardware {
        substream.hardware = Some(hardware.open(true, device)?);
    }
    Ok(CaptureStream {
        card,
        device,
        substream,
    })
}

/// Baseline format chosen by the physical backend for this direction.
pub fn default_hw_params(card: u32, capture: bool) -> Result<HwParams, SoundError> {
    let hardware = CARD_REGISTRY
        .lock()
        .iter()
        .find(|c| c.info.index == card)
        .ok_or(SoundError::NoSuchCard)?
        .hardware
        .clone();
    Ok(hardware.map_or(
        HwParams {
            format: SampleFormat::S16LE,
            rate: SampleRate::R48000,
            channels: ChannelCount::Stereo,
            period_size: 1024,
            periods: 4,
        },
        |h| h.default_params(capture),
    ))
}

// ── Mixer access ────────────────────────────────────────────────────

/// Open the mixer for a card. The returned `Mixer` references the
/// card's codec capability cache and routes get/set through codec
/// verbs at call time.
pub fn mixer(card: u32) -> Result<Mixer, SoundError> {
    let registry = CARD_REGISTRY.lock();
    let c = registry
        .iter()
        .find(|c| c.info.index == card)
        .ok_or(SoundError::NoSuchCard)?;
    let controller_index = c.controller_index;
    let hardware = c.hardware.clone();
    drop(registry);
    Ok(Mixer {
        card,
        controller_index,
        hardware,
    })
}

/// ALSA-equivalent mixer handle.
#[derive(Debug)]
pub struct Mixer {
    card: u32,
    controller_index: usize,
    hardware: Option<alloc::sync::Arc<dyn hardware::PcmDevice>>,
}

impl Mixer {
    pub fn control_info(&self, id: ControlId) -> Result<crate::mixer::ControlInfo, SoundError> {
        if let Some(hardware) = &self.hardware {
            return hardware.control_info(id);
        }
        crate::mixer::info(self.controller_index, id).map_err(SoundError::from)
    }
    pub fn card(&self) -> u32 {
        self.card
    }

    /// List every control on the card. Returns IDs that
    /// `get_control_value`/`set_control_value` accept.
    pub fn list_controls(&self) -> Vec<ControlId> {
        if let Some(hardware) = &self.hardware {
            return hardware.controls();
        }
        crate::mixer::list_for_controller(self.controller_index)
    }

    /// A control's ALSA id placement (`snd_ctl_elem_id`
    /// device/index/name), when the backend places it
    /// elsewhere than device 0, index 0 under its kind's name.
    pub fn control_wire(&self, id: ControlId) -> Option<hardware::ControlWire> {
        self.hardware
            .as_ref()
            .and_then(|hardware| hardware.control_wire(id))
    }

    /// Whether a control has TLV words.
    pub fn has_tlv(&self, id: ControlId) -> bool {
        id.kind.has_tlv() || self.hardware.as_ref().is_some_and(|h| h.has_fixed_tlv(id))
    }

    /// The items of an enumerated control.
    pub fn control_items(&self, id: ControlId) -> Vec<&'static str> {
        self.hardware
            .as_ref()
            .map_or(Vec::new(), |hardware| hardware.control_items(id))
    }

    /// A TLV-carrying control's current TLV words.
    pub fn control_tlv(&self, id: ControlId) -> Result<Vec<u32>, SoundError> {
        match &self.hardware {
            Some(hardware) if self.has_tlv(id) => hardware.control_tlv(id),
            _ => Err(SoundError::NoSuchControl),
        }
    }

    /// Read a control's current value.
    pub fn get_control_value(&self, id: ControlId) -> Result<ControlValue, SoundError> {
        if let Some(hardware) = &self.hardware {
            return hardware.get_control(id);
        }
        crate::mixer::get(self.controller_index, id).map_err(SoundError::from)
    }

    /// Write a control. Range-checks against the control's
    /// `info.value_max` and emits the underlying codec verb.
    pub fn set_control_value(&self, id: ControlId, val: ControlValue) -> Result<(), SoundError> {
        let previous = self.get_control_value(id)?;
        if let Some(hardware) = &self.hardware {
            hardware.set_control(id, val)?;
        } else {
            crate::mixer::set(self.controller_index, id, val).map_err(SoundError::from)?;
        }
        if previous != val {
            crate::alsa::control_changed(self.card, id);
        }
        Ok(())
    }
}

/// Tell control-device subscribers that a control a backend owns changed
/// on its own (jack sense, ELD), not through `set_control_value`.
pub fn control_changed(card: u32, id: ControlId) {
    crate::alsa::control_changed(card, id);
}

/// Format helper re-export so callers don't have to import the
/// `format` submodule directly for the common case.
pub use crate::format::{ChannelCount, SampleRate};

/// Query constraints without claiming or reprogramming an endpoint.
pub fn pcm_capabilities(card: u32, capture: bool) -> Result<hardware::PcmCapabilities, SoundError> {
    pcm_capabilities_of(card, None, capture)
}

/// [`pcm_capabilities`] of one PCM device.
pub fn pcm_device_capabilities(
    card: u32,
    device: u32,
    capture: bool,
) -> Result<hardware::PcmCapabilities, SoundError> {
    pcm_capabilities_of(card, Some(device), capture)
}

fn pcm_capabilities_of(
    card: u32,
    device: Option<u32>,
    capture: bool,
) -> Result<hardware::PcmCapabilities, SoundError> {
    let hardware = CARD_REGISTRY
        .lock()
        .iter()
        .find(|c| c.info.index == card)
        .ok_or(SoundError::NoSuchCard)?
        .hardware
        .clone();
    if let Some(hardware) = hardware {
        return Ok(match device {
            Some(device) => hardware.device_capabilities(capture, device),
            None => hardware.capabilities(capture),
        });
    }
    Ok(hardware::PcmCapabilities {
        formats: alloc::vec![
            SampleFormat::S16LE,
            SampleFormat::S24LE,
            SampleFormat::S32LE
        ],
        rates: alloc::vec![SampleRate::R44100, SampleRate::R48000, SampleRate::R96000],
        channels: alloc::vec![ChannelCount::Mono, ChannelCount::Stereo],
        period_frames: (32, 8192),
        period_bytes: hardware::PcmCapabilities::ANY_BYTES,
        periods: (2, 32),
        buffer_bytes: (256, 256 * 1024),
        period_byte_alignment: 1,
        batch: false,
    })
}

/// Probe-time entry point. Called by a native engine's probe path
/// once the controller is fully brought up.
pub fn finalize_probe(
    driver: &'static str,
    id: &'static str,
    name: &'static str,
    controller_index: usize,
    playback_count: u32,
    capture_count: u32,
) -> u32 {
    register_card(
        driver,
        id,
        name,
        controller_index,
        playback_count,
        capture_count,
    )
}

/// Sample-format / rate / channel quick-check used by tests.
pub fn supported_format(fmt: SampleFormat, rate: SampleRate, channels: ChannelCount) -> bool {
    crate::format::supported(fmt, rate, channels)
}

// ── VFS bridge initcall ─────────────────────────────────────────────────

/// Register all sound-driver VFS bridges.
///
/// Called once from the kernel's filesystem initcall sequence after the
/// first HDA controller is probed.  Idempotent — safe to call again
/// (replaces the existing delegates with fresh instances that still read
/// from the same live `CARD_REGISTRY`).
///
/// Install devfs/procfs before announcing complete sysfs card graphs to udev.
pub fn sound_fs_initcall() {
    let _publication = CARD_PUBLICATION.lock();
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    narf_filesystem::uevent::begin_boot_udevd_replay();
    FILESYSTEM_READY.store(true, Ordering::Release);
    crate::devfs_bridge::register_devfs_snd();
    crate::procfs_bridge::register_procfs_asound();
    let cards: Vec<_> = CARD_REGISTRY
        .lock()
        .iter()
        .map(|card| (card.info.clone(), card.parent))
        .collect();
    for (info, parent) in cards {
        crate::sysfs_bridge::register_card_sysfs_at(&info, parent);
    }
}

// ── Test support ────────────────────────────────────────────────────────

/// Helpers used by `devfs_bridge` and `sysfs_bridge` unit tests to
/// drive `FsFuture` without a full async executor.
pub mod tests_support {
    /// Synchronously poll `fut` with a no-op waker.
    ///
    /// `FsFuture` values produced by the bridge `FileOps` impls do not yield
    /// to the executor. They are ready at once, or as soon as the pump, which
    /// looks at every stream on every idle CPU, has let go of the stream's
    /// lock. So polling again is enough, and nothing needs to be woken.
    pub fn poll_once<T>(fut: impl core::future::Future<Output = T>) -> T {
        use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn raw_waker() -> RawWaker {
            unsafe fn no_clone(_: *const ()) -> RawWaker {
                raw_waker()
            }
            unsafe fn no_op(_: *const ()) {}
            const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
            RawWaker::new(core::ptr::null(), &VTAB)
        }
        // SAFETY: `raw_waker()` builds a `RawWaker` whose vtable functions
        // satisfy the `Waker` contract: `clone` returns an equivalent
        // `RawWaker`, and `wake`/`wake_by_ref`/`drop` are no-ops. The data
        // pointer is null and is never dereferenced by any vtable function,
        // so there is no aliasing or lifetime hazard.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut cx = Context::from_waker(&waker);
        let mut boxed = alloc::boxed::Box::pin(fut);
        let patience = narf_time::Deadline::after_ms(1000);
        loop {
            match boxed.as_mut().poll(&mut cx) {
                Poll::Ready(v) => return v,
                Poll::Pending if !patience.expired() => core::hint::spin_loop(),
                Poll::Pending => panic!("poll_once: future is pending"),
            }
        }
    }
}

/// Quiesce open ALSA streams before a native card enters a power transition.
/// RESUME restores their previous state after the driver restores the device.
pub async fn suspend_hardware_card(card: u32) -> Result<(), narf_filesystem::FsError> {
    alsa::suspend_card(card).await
}
