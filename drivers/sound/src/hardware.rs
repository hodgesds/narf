// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Hardware backends for the PCM card registry. The stream owns its DMA until
//! the device has acknowledged STOP; a failed stop must retain that storage.

use crate::{format::HwParams, SoundError};
use alloc::boxed::Box;

/// A control's place in the ALSA id space (`snd_ctl_elem_id`) beside its
/// numid and its kind's interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlWire {
    /// `id.device`: the PCM device of a PCM-interface control.
    pub device: u32,
    /// `id.index`: tells apart same-named controls (one IEC958 set per PCM).
    pub index: u32,
    /// A name other than the kind's own ("HDMI/DP,pcm=7 Jack").
    pub name: Option<alloc::string::String>,
    /// An interface other than the kind's own (`snd_ctl_elem_iface_t`).
    pub iface: Option<u32>,
}

/// One independently claimable PCM endpoint on a physical card.
pub trait PcmDevice: Send + Sync + core::fmt::Debug {
    fn control_info(
        &self,
        id: crate::mixer::ControlId,
    ) -> Result<crate::mixer::ControlInfo, SoundError> {
        if !self.controls().contains(&id) {
            return Err(SoundError::NoSuchControl);
        }
        // A byte or integer-array control's element count is its current
        // length (Linux hdmi_eld_ctl_info reports the live ELD size; the
        // channel map has one element per slot).
        let channels = if id.kind.is_bytes() || id.kind == crate::mixer::ControlKind::ChannelMap {
            match self.get_control(id)? {
                crate::mixer::ControlValue::Bytes { len, .. }
                | crate::mixer::ControlValue::Integers { len, .. } => len,
                _ => 0,
            }
        } else if id.kind.is_boolean()
            || id.kind.is_iec958()
            || id.kind == crate::mixer::ControlKind::JackButton
        {
            1
        } else {
            2
        };
        let (value_max, step) = match id.kind {
            k if k.is_bytes() || k.is_iec958() => (0, 0),
            // SNDRV_CHMAP_LAST; Linux hdmi_chmap_ctl_info leaves the step 0.
            crate::mixer::ControlKind::ChannelMap => (36, 0),
            // The SND_JACK_BTN_0..3 mask, all four buttons held.
            crate::mixer::ControlKind::JackButton => (0x7800, 1),
            k if k.is_boolean() => (1, 1),
            _ => (87, 1),
        };
        Ok(crate::mixer::ControlInfo {
            id,
            name: id.kind.name(),
            value_min: 0,
            value_max,
            step,
            channels,
            is_boolean: id.kind.is_boolean(),
            is_read_only: id.kind.is_read_only(),
        })
    }
    /// The TLV words of a control whose kind `has_tlv`, container header
    /// included, computed at read time like a Linux TLV callback.
    fn control_tlv(&self, _: crate::mixer::ControlId) -> Result<alloc::vec::Vec<u32>, SoundError> {
        Err(SoundError::NoSuchControl)
    }
    /// Whether a control has TLV words although its kind does not always:
    /// a fixed dB scale (`SNDRV_CTL_ELEM_ACCESS_TLV_READ` alone).
    fn has_fixed_tlv(&self, _: crate::mixer::ControlId) -> bool {
        false
    }
    /// The items of an enumerated control, in value order.
    fn control_items(&self, _: crate::mixer::ControlId) -> alloc::vec::Vec<&'static str> {
        alloc::vec::Vec::new()
    }
    /// Side-effect-free constraints for ALSA parameter negotiation. Backends
    /// override this to describe every supported hardware configuration.
    fn capabilities(&self, capture: bool) -> PcmCapabilities {
        PcmCapabilities::fixed(self.default_params(capture))
    }
    /// [`Self::capabilities`] of one PCM device, for a backend whose PCMs
    /// differ (Linux HDA: each HDMI PCM follows its own pin's ELD).
    fn device_capabilities(&self, capture: bool, _device: u32) -> PcmCapabilities {
        self.capabilities(capture)
    }
    /// Whether the hardware takes this combination, when its rates, formats
    /// and channel counts do not all go together (AC'97 has its double
    /// rates in stereo only). The period sizes in `params` mean nothing.
    fn supports(&self, _capture: bool, _device: u32, _params: &HwParams) -> bool {
        true
    }
    /// How many bits of a sample the hardware uses, when fewer than its
    /// format has.
    fn sample_bits(&self, _capture: bool, _device: u32, _params: &HwParams) -> Option<u32> {
        None
    }
    fn controls(&self) -> alloc::vec::Vec<crate::mixer::ControlId> {
        alloc::vec::Vec::new()
    }
    /// Linux `card->longname` (the second `/proc/asound/cards` line, the
    /// control CARD_INFO `longname`), when the backend knows one. The card
    /// name stands in otherwise.
    fn long_name(&self) -> Option<alloc::string::String> {
        None
    }
    /// Linux `card->mixername` (control CARD_INFO `mixername`): the codec's
    /// vendor and chip name on HDA. The card name stands in otherwise.
    fn mixer_name(&self) -> Option<alloc::string::String> {
        None
    }
    /// Linux `card->components` (control CARD_INFO `components`): one
    /// "HDA:vendor,subsystem,revision" word per codec on HDA, which UCM and
    /// PipeWire's `alsa.components` read. Empty otherwise.
    fn components(&self) -> Option<alloc::string::String> {
        None
    }
    /// A PCM device's `snd_pcm` id and name (PCM_INFO, `/proc/asound`),
    /// when it has its own: Linux HDA names HDMI PCMs "HDMI 0", "HDMI 1",
    /// ... The card's id and name stand in otherwise.
    fn pcm_name(&self, _capture: bool, _device: u32) -> Option<alloc::string::String> {
        None
    }
    /// Whether HW_REFINE offers non-interleaved access for this device
    /// (`SNDRV_PCM_INFO_NONINTERLEAVED`; the sound core de-interleaves
    /// planar transfers itself). Linux HDA offers interleaved access only
    /// (`azx_pcm_hw`).
    fn noninterleaved(&self) -> bool {
        true
    }
    /// The card's PCM device numbers in one direction, when they are not
    /// `0..count` (Linux HDA numbers its PCMs through `get_empty_pcm_device`:
    /// analog 0, 2, 4, 5, HDMI 3, 7, 8, 9, 10, ...). The list must hold
    /// exactly the card's PCM count for that direction.
    fn pcm_devices(&self, _capture: bool) -> Option<alloc::vec::Vec<u32>> {
        None
    }
    /// Where a control sits in the ALSA id space (`snd_ctl_elem_id`), when
    /// that is not device 0, index 0 under the kind's own name: Linux
    /// creates one HDMI jack, ELD, IEC958 set and channel map per PCM, told
    /// apart by the PCM device, the element index or the jack's name.
    fn control_wire(&self, _id: crate::mixer::ControlId) -> Option<ControlWire> {
        None
    }
    /// One `/proc/asound/cardN/codec#A` body per codec address, rendered by
    /// the codec driver (Linux `print_codec_info`). Empty for a backend
    /// without HDA codecs.
    fn codec_proc(&self) -> alloc::vec::Vec<(u8, alloc::string::String)> {
        alloc::vec::Vec::new()
    }
    /// Files under `/proc/asound/cardN/` that this driver writes itself
    /// ("intel8x0", "codec97#0/ac97#0-0"). A card with any of them has no
    /// `codec#A` files, which are HDA's.
    fn proc_files(&self) -> alloc::vec::Vec<alloc::string::String> {
        alloc::vec::Vec::new()
    }
    /// The present text of one of [`Self::proc_files`].
    fn proc_text(&self, _name: &str) -> Option<alloc::string::String> {
        None
    }
    fn get_control(
        &self,
        _: crate::mixer::ControlId,
    ) -> Result<crate::mixer::ControlValue, SoundError> {
        Err(SoundError::NoSuchControl)
    }
    fn set_control(
        &self,
        _: crate::mixer::ControlId,
        _: crate::mixer::ControlValue,
    ) -> Result<(), SoundError> {
        Err(SoundError::NoSuchControl)
    }
    fn default_params(&self, _capture: bool) -> HwParams {
        use crate::format::{ChannelCount, SampleFormat, SampleRate};
        HwParams {
            format: SampleFormat::S16LE,
            rate: SampleRate::R48000,
            channels: ChannelCount::Stereo,
            period_size: 1024,
            periods: 4,
        }
    }
    fn open(&self, capture: bool, device: u32) -> Result<Box<dyn PcmHardware>, SoundError>;
}

/// Finite format/rate/channel sets plus integer DMA geometry constraints.
#[derive(Clone, Debug)]
pub struct PcmCapabilities {
    pub formats: alloc::vec::Vec<crate::format::SampleFormat>,
    pub rates: alloc::vec::Vec<crate::format::SampleRate>,
    pub channels: alloc::vec::Vec<crate::format::ChannelCount>,
    pub period_frames: (u32, u32),
    /// The same in bytes, for hardware that counts those: what it allows in
    /// frames depends on the format and the channels.
    pub period_bytes: (u32, u32),
    pub periods: (u32, u32),
    pub buffer_bytes: (u32, u32),
    pub period_byte_alignment: u32,
    /// The hardware pointer moves in whole transfer blocks (e.g. VirtIO
    /// message completions) rather than per frame. ALSA reports
    /// `SNDRV_PCM_INFO_BATCH | SNDRV_PCM_INFO_BLOCK_TRANSFER` so PipeWire
    /// and PulseAudio keep an extra period of headroom.
    pub batch: bool,
}

impl PcmCapabilities {
    /// [`Self::period_bytes`] of hardware that has no such limit.
    pub const ANY_BYTES: (u32, u32) = (1, u32::MAX);

    pub fn fixed(params: HwParams) -> Self {
        Self {
            formats: alloc::vec![params.format],
            rates: alloc::vec![params.rate],
            channels: alloc::vec![params.channels],
            period_frames: (params.period_size, params.period_size),
            period_bytes: Self::ANY_BYTES,
            periods: (params.periods, params.periods),
            buffer_bytes: (params.buffer_bytes() as u32, params.buffer_bytes() as u32),
            period_byte_alignment: 1,
            batch: false,
        }
    }
}

/// Exclusive stream lease. Implementations quiesce DMA in Drop.
pub trait PcmHardware: Send + core::fmt::Debug {
    fn configure(&mut self, params: HwParams) -> Result<(), SoundError>;
    fn prepare(&mut self) -> Result<(), SoundError>;
    fn start(&mut self) -> Result<(), SoundError>;
    fn stop(&mut self) -> Result<(), SoundError>;
    fn pointer(&self) -> u64;
    fn write(&mut self, samples: &[u8]) -> Result<usize, SoundError>;
    fn read(&mut self, out: &mut [u8]) -> Result<usize, SoundError>;
    fn drain(&mut self) -> Result<(), SoundError>;
    /// Freeze/restart DMA without discarding queued samples or frame position.
    /// Backends whose STOP preserves their queue can use this default.
    fn pause(&mut self, paused: bool) -> Result<(), SoundError> {
        if paused {
            self.stop()
        } else {
            self.start()
        }
    }
    /// Discard queued application frames without stopping DMA or changing position.
    fn reset(&mut self) -> Result<(), SoundError> {
        Ok(())
    }
    /// Allow the ALSA layer to own underrun policy for cyclic playback.
    fn free_running(&mut self, _enabled: bool) -> Result<(), SoundError> {
        Ok(())
    }
    /// Refresh already-submitted playback slots. The offset is an absolute
    /// frame position; implementations wrap it by their buffer capacity.
    fn overwrite(&mut self, _frame: u64, _samples: &[u8]) -> Result<(), SoundError> {
        Err(SoundError::InvalidParams)
    }
}
