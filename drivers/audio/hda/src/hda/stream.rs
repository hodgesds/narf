// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! PCM leases with real DMA ownership, backpressure and bounded STOP/drain.
use super::*;
use crate::native_pcm::Ring;
use alloc::{boxed::Box, sync::Arc};
use narf_drivers_sound::{
    format::{pack_sdfmt, ChannelCount, HwParams, SampleFormat, SampleRate},
    hardware::{PcmDevice, PcmHardware},
    SoundError,
};

pub(super) fn default_params() -> HwParams {
    HwParams {
        format: SampleFormat::S16LE,
        rate: SampleRate::R48000,
        channels: ChannelCount::Stereo,
        period_size: 1024,
        periods: 4,
    }
}
#[derive(Debug)]
pub(super) struct Stream {
    pub ring: Option<Ring>,
    index: u8,
    capture: bool,
    pub(super) claimed: bool,
    last_position: u32,
    last_sample: u64,
}
impl Stream {
    pub fn new(index: u8, capture: bool) -> Self {
        Self {
            ring: None,
            index,
            capture,
            claimed: false,
            last_position: 0,
            last_sample: 0,
        }
    }
    pub(super) fn stop(&mut self, dev: &IntelHda) -> Result<(), SoundError> {
        let sd = sd_base(self.index);
        // SAFETY: stream descriptor is within the validated GCAP register range.
        unsafe {
            dev.bar0.write8(sd, dev.bar0.read8(sd) & !0x1e);
        }
        // SAFETY: Stream lock serializes access; fixed registers lie within the controller's validated mapping.
        if !super::runtime::wait(|| unsafe { dev.bar0.read8(sd) } & 2 == 0, 100) {
            // A stream that will not stop fails its own operation only: the
            // command transport is unaffected (Linux snd_hdac_stream_stop).
            return Err(SoundError::BadState);
        }
        if let Some(ring) = self.ring.as_mut() {
            ring.running = false;
            ring.prepared = false;
        }
        Ok(())
    }
    /// hdmi_chmap_ctl_put's substream check: `None` with no open stream,
    /// `Some(prepared)` while open, set up or prepared, busy once running.
    pub(super) fn chmap_state(&self) -> Result<Option<bool>, SoundError> {
        if !self.claimed {
            return Ok(None);
        }
        match self.ring.as_ref() {
            Some(ring) if ring.running || ring.xrun => Err(SoundError::DeviceBusy),
            ring => Ok(Some(ring.is_some_and(|r| r.prepared))),
        }
    }
    fn configure(&mut self, dev: &IntelHda, params: HwParams) -> Result<(), SoundError> {
        let rates = if self.capture {
            let analog = dev.supported_rates[1].clone();
            if analog.is_empty() {
                alloc::vec![SampleRate::R48000]
            } else {
                analog
            }
        } else {
            dev.playback_rates()
        };
        if !matches!(params.format, SampleFormat::S16LE | SampleFormat::S32LE)
            || !rates.contains(&params.rate)
            || !(self.capture && params.channels == ChannelCount::Stereo
                || !self.capture && dev.playback_channels().contains(&params.channels))
        {
            return Err(SoundError::InvalidParams);
        }
        self.stop(dev)?;
        let mut ring = Ring::new_for(&dev.dma, params, dev.dma_mask())?;
        ring.noncoherent = dev.noncoherent;
        // SAFETY: Controller owns this live BAR; fixed register offsets are inside the validated window.
        if unsafe { dev.bar0.read16(REG_GCAP) } & 1 == 0
            && (ring.data.dma_addr().raw() >> 32 != 0 || ring.bdl.dma_addr().raw() >> 32 != 0)
        {
            return Err(SoundError::NoMemory);
        }
        self.ring = Some(ring);
        Ok(())
    }
    fn prepare(&mut self, dev: &IntelHda) -> Result<(), SoundError> {
        self.stop(dev)?;
        let ring = self.ring.as_mut().ok_or(SoundError::BadState)?;
        let sd = sd_base(self.index);
        // SAFETY: Stream lock serializes access; fixed registers lie within the controller's validated mapping.
        unsafe {
            dev.bar0.write8(sd, 1);
        }
        // SAFETY: Stream lock serializes access; fixed registers lie within the controller's validated mapping.
        if !super::runtime::wait(|| unsafe { dev.bar0.read8(sd) } & 1 != 0, 100) {
            return Err(SoundError::BadState);
        }
        super::runtime::delay_us(3);
        // SAFETY: Stream lock serializes access; fixed registers lie within the controller's validated mapping.
        unsafe {
            dev.bar0.write8(sd, 0);
        }
        // SAFETY: Stream lock serializes access; fixed registers lie within the controller's validated mapping.
        if !super::runtime::wait(|| unsafe { dev.bar0.read8(sd) } & 1 == 0, 100) {
            return Err(SoundError::BadState);
        }
        ring.reset();
        self.last_position = 0;
        let mut format = pack_sdfmt(ring.params.format, ring.params.rate, ring.params.channels);
        // Cap the bits field at the width configure_paths resolved
        // from the codec's AC_PAR_PCM word (Linux
        // snd_hdac_calc_stream_format), matching the converter
        // format word; an S32_LE stream on a 24-bit codec is 24.
        let bps =
            dev.stream_bps[usize::from(self.capture)].load(core::sync::atomic::Ordering::Acquire);
        format =
            (format & !(0b111 << 4)) | (IntelHda::fmt_bits_capped(ring.params.format, bps) << 4);
        // IEC 61937 to a GPU port: SDnFMT TYPE, as azx_pcm_prepare's
        // snd_hdac_spdif_stream_format sets it.
        if !self.capture && !dev.hdmi.lock().is_empty() && dev.stream_non_pcm() {
            format |= 0x8000;
        }
        // SAFETY: Stream lock serializes access; fixed registers lie within the controller's validated mapping.
        unsafe {
            dev.bar0.write8(sd + SD_STS, 0x1c);
            dev.bar0.write32(sd + SD_CBL, ring.bytes as u32);
            dev.bar0
                .write16(sd + SD_LVI, (ring.params.periods - 1) as u16);
            dev.bar0.write16(sd + SD_FMT, format);
            dev.bar0
                .write32(sd + SD_BDPL, ring.bdl.dma_addr().raw() as u32);
            dev.bar0
                .write32(sd + SD_BDPU, (ring.bdl.dma_addr().raw() >> 32) as u32);
            // Write the tag byte without touching the adjacent W1C status byte.
            dev.bar0
                .write8(sd + 2, if self.capture { 2 << 4 } else { 1 << 4 });
        }
        Ok(())
    }
    fn start(&mut self, dev: &IntelHda) -> Result<(), SoundError> {
        let ring = self.ring.as_mut().ok_or(SoundError::BadState)?;
        // No queued-data requirement: a prepared ring with nothing
        // written yet starts DMA on the reset-zeroed buffer (silence),
        // and the restart sequence (fresh prepare, then start) must
        // not need a preceding write. The other guards still apply.
        if !ring.prepared || ring.running || ring.xrun {
            return Err(SoundError::BadState);
        }
        let sd = sd_base(self.index);
        self.last_sample = narf_time::now_cycles();
        // SAFETY: Stream lock serializes access; fixed registers lie within the controller's validated mapping.
        unsafe {
            if dev.irq_vector.is_some() {
                // Playback and capture have separate stream locks; serialize
                // their updates to this shared controller enable register.
                let _control = dev.irq_control.lock();
                dev.bar0
                    .write32(REG_INTCTL, dev.bar0.read32(REG_INTCTL) | (1 << self.index));
            }
            dev.bar0.write8(sd, SDCTL_RUN as u8 | 0x1c);
        }
        // SAFETY: Stream lock serializes access; fixed registers lie within the controller's validated mapping.
        if !super::runtime::wait(|| unsafe { dev.bar0.read8(sd) } & 2 != 0, 100) {
            return Err(SoundError::BadState);
        }
        ring.running = true;
        // The service task tracks the position of running streams only.
        dev.kick_service();
        Ok(())
    }
    /// Whether this stream's DMA engine runs.
    pub fn is_running(&self) -> bool {
        self.ring.as_ref().is_some_and(|r| r.running)
    }
    pub fn update(&mut self, dev: &IntelHda) {
        let Some(ring) = self.ring.as_mut() else {
            return;
        };
        if !ring.running {
            return;
        }
        // SAFETY: Stream lock serializes access; fixed registers lie within the controller's validated mapping.
        let position = unsafe { dev.bar0.read32(sd_base(self.index) + SD_LPIB) };
        // LPIB counts "from 0 to the value in CBL and then wraps to 0" (HDA
        // spec, SDnLPIB): CBL itself ends a lap. Linux azx_get_position reads
        // any position at or past the buffer size as 0.
        let position = if position >= ring.bytes as u32 {
            0
        } else {
            position
        };
        let now = narf_time::now_cycles();
        // One trip around the ring at the stream's own rate.
        let wrap_ns = ring.bytes as u64 * 1_000_000_000
            / (u64::from(ring.params.rate.hz()) * ring.frame_bytes as u64);
        // A stream that is not free-running stops when a whole lap passes
        // unsampled: its queued data cannot be told from a replay.
        if !ring.free_running
            && now.wrapping_sub(self.last_sample) >= narf_time::wall::ns_to_cycles(wrap_ns)
        {
            ring.xrun = true;
            let _ = self.stop(dev);
            return;
        }
        let mut delta =
            ((position + ring.bytes as u32 - self.last_position) % ring.bytes as u32) as u64;
        if ring.free_running {
            let elapsed = now.wrapping_sub(self.last_sample);
            let wrap_cycles = narf_time::wall::ns_to_cycles(wrap_ns).max(1);
            let expected = (elapsed as u128 * ring.bytes as u128 / wrap_cycles as u128) as u64;
            delta += (expected.saturating_sub(delta) + ring.bytes as u64 / 2) / ring.bytes as u64
                * ring.bytes as u64;
        }
        self.last_position = position;
        self.last_sample = now;
        ring.hardware += delta;
        // Clear retired playback samples before the controller can wrap over them.
        if !self.capture && !ring.free_running {
            for byte in ring.hardware.saturating_sub(delta)..ring.hardware {
                // SAFETY: Only retired playback bytes are cleared; modulo bounds every DMA-buffer offset.
                unsafe {
                    ring.data
                        .cpu_mut_ptr::<u8>()
                        .add((byte % ring.bytes as u64) as usize)
                        .write_volatile(0);
                }
            }
            ring.sync(
                (ring.hardware.saturating_sub(delta) % ring.bytes as u64) as usize,
                delta.min(ring.bytes as u64) as usize,
            );
        }
        if (self.capture && ring.hardware.saturating_sub(ring.application) > ring.bytes as u64)
            || (!self.capture && !ring.free_running && ring.hardware >= ring.application)
        {
            // Playback at the queued end is stopped; drain can report completion.
            // A subsequent write requires prepare, avoiding stale cyclic replay.
            ring.xrun = true;
            let _ = self.stop(dev);
        }
    }
}

#[derive(Debug)]
pub(super) struct Card(pub Arc<IntelHda>);
impl PcmDevice for Card {
    fn capabilities(&self, capture: bool) -> narf_drivers_sound::hardware::PcmCapabilities {
        self.capabilities_for(capture, *self.0.active_pcm.lock())
    }
    fn device_capabilities(
        &self,
        capture: bool,
        device: u32,
    ) -> narf_drivers_sound::hardware::PcmCapabilities {
        let slot = if capture {
            None
        } else {
            self.0.pcm_slot(device)
        };
        self.capabilities_for(capture, slot)
    }
    fn pcm_devices(&self, capture: bool) -> Option<alloc::vec::Vec<u32>> {
        if capture || self.0.hdmi.lock().is_empty() {
            return None;
        }
        Some(self.0.pcm_layout().into_iter().map(|(d, _)| d).collect())
    }
    fn control_wire(
        &self,
        id: narf_drivers_sound::mixer::ControlId,
    ) -> Option<narf_drivers_sound::hardware::ControlWire> {
        use narf_drivers_sound::{hardware::ControlWire, mixer::ControlKind};
        // Linux's per-PCM HDMI controls: the jack named after the PCM
        // device (generic_hdmi_build_jack), the ELD and the channel map on
        // the PCM's device (hdmi_create_eld_ctl, snd_pcm_add_chmap_ctls),
        // the IEC958 set at the PCM's index (snd_hda_create_dig_out_ctls).
        let pcm = super::hdmi::hdmi_pcm_of(id.index);
        let device = super::hdmi::hdmi_pcm_device(pcm);
        let wire = |device: u32, index: u32, name: Option<alloc::string::String>| ControlWire {
            device,
            index,
            name,
            iface: None,
        };
        match id.kind {
            ControlKind::HdmiJack => {
                let name = alloc::format!("HDMI/DP,pcm={} Jack", device);
                Some(wire(0, 0, Some(name)))
            }
            ControlKind::Eld | ControlKind::ChannelMap => Some(wire(device, 0, None)),
            ControlKind::Iec958ConMask
            | ControlKind::Iec958ProMask
            | ControlKind::Iec958Default
            | ControlKind::Iec958Switch => Some(wire(0, pcm as u32, None)),
            _ => None,
        }
    }
    fn controls(&self) -> alloc::vec::Vec<narf_drivers_sound::mixer::ControlId> {
        self.0.mixer_controls()
    }
    fn long_name(&self) -> Option<alloc::string::String> {
        let name = self.0.long_name.lock().clone();
        (!name.is_empty()).then_some(name)
    }
    fn mixer_name(&self) -> Option<alloc::string::String> {
        self.0.mixer_name()
    }
    fn codec_proc(&self) -> alloc::vec::Vec<(u8, alloc::string::String)> {
        self.0.codec_proc()
    }
    fn components(&self) -> Option<alloc::string::String> {
        self.0.components()
    }
    fn noninterleaved(&self) -> bool {
        // azx_pcm_hw: SNDRV_PCM_INFO_INTERLEAVED, never NONINTERLEAVED.
        false
    }
    fn pcm_name(&self, capture: bool, device: u32) -> Option<alloc::string::String> {
        // patch_hdmi: "HDMI %d" by PCM index.
        match self.0.pcm_slot(device).filter(|_| !capture)? {
            super::hdmi::PcmSlot::Hdmi(pcm) => Some(alloc::format!("HDMI {}", pcm)),
            _ => None,
        }
    }
    fn get_control(
        &self,
        id: narf_drivers_sound::mixer::ControlId,
    ) -> Result<narf_drivers_sound::mixer::ControlValue, SoundError> {
        // JackSense reads send pin-sense verbs; wake a parked
        // controller first so the read is live, not a timeout.
        self.0.ensure_active().map_err(|_| SoundError::BadState)?;
        self.0.get_mixer(id)
    }
    fn control_tlv(
        &self,
        id: narf_drivers_sound::mixer::ControlId,
    ) -> Result<alloc::vec::Vec<u32>, SoundError> {
        if !self.controls().contains(&id)
            || id.kind != narf_drivers_sound::mixer::ControlKind::ChannelMap
        {
            return Err(SoundError::NoSuchControl);
        }
        // Linux returns -ENODEV for a layout pairwise remapping cannot carry.
        self.0
            .chmap_tlv(super::hdmi::hdmi_pcm_of(id.index))
            .ok_or(SoundError::NoSuchDevice)
    }
    fn set_control(
        &self,
        id: narf_drivers_sound::mixer::ControlId,
        value: narf_drivers_sound::mixer::ControlValue,
    ) -> Result<(), SoundError> {
        // Mixer changes send verbs (volume, mute, SPDIF, chmap);
        // a parked controller cannot take them, and volume keys
        // are used with no stream playing — so wake first.
        self.0.ensure_active().map_err(|_| SoundError::BadState)?;
        self.0.set_mixer(id, value)
    }
    fn open(&self, capture: bool, device: u32) -> Result<Box<dyn PcmHardware>, SoundError> {
        // Playback opens one PCM of `pcm_layout` (an HDMI PCM drives its
        // own pin only); capture has the one PCM at device 0.
        let slot = if capture {
            None
        } else {
            self.0.pcm_slot(device)
        };
        if (capture && (device != 0 || self.0.input.lock().is_none()))
            || (!capture && (self.0.outputs.is_empty() || slot.is_none()))
        {
            return Err(SoundError::NoSuchDevice);
        }
        // Linux azx_pcm_open takes a power reference (snd_hda_power_up_pm)
        // before the codec's own open and holds it until close: the
        // autosuspend may have parked the controller, and the pin sense
        // below needs live command rings.
        self.0.power_up().map_err(|_| SoundError::BadState)?;
        let opened = self.claim(capture, slot);
        if opened.is_err() {
            self.0.power_down();
        }
        opened
    }
}
impl Card {
    /// The playback or capture constraints of one PCM (`slot`, or every
    /// HDMI port when `None`).
    fn capabilities_for(
        &self,
        capture: bool,
        slot: Option<super::hdmi::PcmSlot>,
    ) -> narf_drivers_sound::hardware::PcmCapabilities {
        use narf_drivers_sound::hardware::PcmCapabilities;
        // Only what this codec's converters can configure. A fixed list made
        // HW_REFINE advertise a format HW_PARAMS rejected; see
        // `query_supported_formats`. An empty query result falls back to the
        // driver's own default format rather than offering nothing at all.
        let mut formats = self.0.supported_formats[usize::from(capture)].clone();
        // An HDMI sink without 20/24-bit LPCM takes S16_LE only.
        let limits = self.0.hdmi_limits_for(slot);
        if !capture && limits.is_some_and(|(_, s32, _)| !s32) {
            formats.retain(|f| *f != SampleFormat::S32LE);
        }
        if formats.is_empty() {
            formats.push(default_params().format);
        }
        PcmCapabilities {
            formats,
            rates: if capture {
                let analog = self.0.supported_rates[1].clone();
                if analog.is_empty() {
                    alloc::vec![SampleRate::R48000]
                } else {
                    analog
                }
            } else {
                self.0.playback_rates_for(slot)
            },
            channels: if capture {
                alloc::vec![ChannelCount::Stereo]
            } else {
                self.0.playback_channels_for(slot)
            },
            period_frames: (16, 32768),
            period_bytes: PcmCapabilities::ANY_BYTES,
            periods: (2, 256),
            buffer_bytes: (4096, 256 * 1024),
            period_byte_alignment: 128,
            batch: false,
        }
    }

    /// The rest of `open` once the power reference is held: the HDMI sense
    /// and the stream claim.
    fn claim(
        &self,
        capture: bool,
        slot: Option<super::hdmi::PcmSlot>,
    ) -> Result<Box<dyn PcmHardware>, SoundError> {
        // Constraints come from the sinks attached now (Linux hdmi_pcm_open
        // reads the pin's ELD at open).
        if !capture {
            self.0
                .refresh_hdmi(false)
                .map_err(|_| SoundError::BadState)?;
        }
        let mut state = self.0.streams[usize::from(capture)].lock();
        if state.claimed {
            return Err(SoundError::DeviceBusy);
        }
        state.stop(&self.0)?;
        state.ring.take();
        state.claimed = true;
        if !capture {
            *self.0.active_pcm.lock() = slot;
        }
        Ok(Box::new(Pcm {
            dev: self.0.clone(),
            capture,
        }))
    }
}
#[derive(Debug)]
struct Pcm {
    dev: Arc<IntelHda>,
    capture: bool,
}
impl PcmHardware for Pcm {
    fn configure(&mut self, params: HwParams) -> Result<(), SoundError> {
        // A parked controller cannot take verbs or program streams.
        self.dev.ensure_active().map_err(|_| SoundError::BadState)?;
        if !self.capture {
            self.dev.latch_non_pcm();
        }
        self.dev.streams[usize::from(self.capture)]
            .lock()
            .configure(&self.dev, params)?;
        if self.dev.configure_paths(self.capture, params).is_err() {
            // configure() stopped the engine; the new BDL has not been
            // published. A failed codec setup must not leave a startable ring.
            self.dev.streams[usize::from(self.capture)]
                .lock()
                .ring
                .take();
            return Err(SoundError::InvalidParams);
        }
        Ok(())
    }
    fn prepare(&mut self) -> Result<(), SoundError> {
        // A parked controller cannot take verbs or program streams.
        self.dev.ensure_active().map_err(|_| SoundError::BadState)?;
        // GPU ports take the IEC958 non-audio bit at prepare, as Linux's
        // snd_hda_hdmi_generic_pcm_prepare does: redo the codec setup with
        // it before the controller's format.
        if !self.capture && !self.dev.hdmi.lock().is_empty() {
            let params = self.dev.streams[0]
                .lock()
                .ring
                .as_ref()
                .map(|r| r.params)
                .ok_or(SoundError::BadState)?;
            self.dev.latch_non_pcm();
            self.dev
                .configure_paths(false, params)
                .map_err(|_| SoundError::InvalidParams)?;
        }
        self.dev.streams[usize::from(self.capture)]
            .lock()
            .prepare(&self.dev)?;
        if !self.capture {
            self.dev.refresh_jacks().map_err(|_| SoundError::BadState)?;
        }
        Ok(())
    }
    fn start(&mut self) -> Result<(), SoundError> {
        // A parked controller cannot program streams.
        self.dev.ensure_active().map_err(|_| SoundError::BadState)?;
        self.dev.streams[usize::from(self.capture)]
            .lock()
            .start(&self.dev)
    }
    fn stop(&mut self) -> Result<(), SoundError> {
        // A stop (PipeWire's DROP on an idle sink) leaves the controller up:
        // the open PCM holds its power reference until close.
        self.dev.streams[usize::from(self.capture)]
            .lock()
            .stop(&self.dev)
    }
    fn pause(&mut self, paused: bool) -> Result<(), SoundError> {
        let mut state = self.dev.streams[usize::from(self.capture)].lock();
        if !paused {
            return state.start(&self.dev);
        }
        state.update(&self.dev);
        let index = state.index;
        // SAFETY: the stream lock owns this validated descriptor. Only RUN
        // is cleared; BDL, position and all buffered samples remain intact.
        unsafe {
            self.dev
                .bar0
                .write8(sd_base(index), self.dev.bar0.read8(sd_base(index)) & !2);
        }
        // SAFETY: same descriptor range and serialization as above.
        if !super::runtime::wait(
            // SAFETY: the validated controller mapping and stream lock remain live.
            || unsafe { self.dev.bar0.read8(sd_base(index)) } & 2 == 0,
            100,
        ) {
            return Err(SoundError::BadState);
        }
        state.ring.as_mut().ok_or(SoundError::BadState)?.running = false;
        Ok(())
    }
    fn reset(&mut self) -> Result<(), SoundError> {
        let mut state = self.dev.streams[usize::from(self.capture)].lock();
        state.update(&self.dev);
        let ring = state.ring.as_mut().ok_or(SoundError::BadState)?;
        ring.application = ring.hardware;
        Ok(())
    }
    fn free_running(&mut self, enabled: bool) -> Result<(), SoundError> {
        self.dev.streams[usize::from(self.capture)]
            .lock()
            .ring
            .as_mut()
            .ok_or(SoundError::BadState)?
            .free_running = enabled;
        Ok(())
    }
    fn overwrite(&mut self, frame: u64, data: &[u8]) -> Result<(), SoundError> {
        if self.capture {
            return Err(SoundError::BadState);
        }
        self.dev.streams[0]
            .lock()
            .ring
            .as_mut()
            .ok_or(SoundError::BadState)?
            .overwrite(frame, data)
    }
    fn pointer(&self) -> u64 {
        let mut state = self.dev.streams[usize::from(self.capture)].lock();
        state.update(&self.dev);
        state
            .ring
            .as_ref()
            .map_or(0, |r| r.hardware / r.frame_bytes as u64)
    }
    fn write(&mut self, data: &[u8]) -> Result<usize, SoundError> {
        if self.capture {
            return Err(SoundError::BadState);
        }
        let mut state = self.dev.streams[0].lock();
        state.update(&self.dev);
        state.ring.as_mut().ok_or(SoundError::BadState)?.write(data)
    }
    fn read(&mut self, data: &mut [u8]) -> Result<usize, SoundError> {
        if !self.capture {
            return Err(SoundError::BadState);
        }
        let mut state = self.dev.streams[1].lock();
        state.update(&self.dev);
        let ring = state.ring.as_mut().ok_or(SoundError::BadState)?;
        let original = ring.application;
        let count = ring.read(data)?;
        state.update(&self.dev);
        let ring = state.ring.as_mut().ok_or(SoundError::BadState)?;
        if ring.xrun || ring.hardware.saturating_sub(original) > ring.bytes as u64 {
            ring.xrun = true;
            let _ = state.stop(&self.dev);
            return Err(SoundError::BadState);
        }
        Ok(count)
    }
    fn drain(&mut self) -> Result<(), SoundError> {
        if self.capture {
            return self.stop();
        }
        let mut error = false;
        let done = super::runtime::wait(
            || {
                let mut state = self.dev.streams[0].lock();
                state.update(&self.dev);
                let Some(ring) = state.ring.as_ref() else {
                    error = true;
                    return true;
                };
                if ring.hardware >= ring.application {
                    return true;
                }
                if ring.xrun || !ring.running {
                    error = true;
                    return true;
                }
                false
            },
            2000,
        );
        self.stop()?;
        if done && !error {
            Ok(())
        } else {
            Err(SoundError::BadState)
        }
    }
}
impl Drop for Pcm {
    fn drop(&mut self) {
        let mut state = self.dev.streams[usize::from(self.capture)].lock();
        if state.stop(&self.dev).is_ok() {
            state.ring.take();
        }
        let slot = if self.capture {
            None
        } else {
            self.dev.active_pcm.lock().take()
        };
        state.claimed = false;
        drop(state);
        if let Some(super::hdmi::PcmSlot::Hdmi(pcm)) = slot {
            self.dev.reset_chmap(pcm);
        }
        // azx_pcm_close: snd_hda_power_down_pm. The autosuspend parks the
        // controller once the delay passes with no reference held.
        self.dev.power_down();
    }
}

/// Play a complete buffer, observing DMA progress and stopping at its end.
pub fn play_buffer(data: &[u8]) -> Result<usize, SoundError> {
    if data.is_empty() {
        return Ok(0);
    }
    let dev = super::runtime::controller().ok_or(SoundError::NoSuchCard)?;
    // The card's first playback PCM (an HDMI-only card has no device 0).
    let device = dev.pcm_layout().first().map_or(0, |(device, _)| *device);
    let mut stream = Card(dev).open(false, device)?;
    stream.configure(default_params())?;
    stream.prepare()?;
    let mut written = stream.write(data)?;
    stream.start()?;
    while written < data.len() {
        let mut result = Ok(0);
        let advanced = super::runtime::wait(
            || {
                result = stream.write(&data[written..]);
                !matches!(result, Ok(0))
            },
            1000,
        );
        if !advanced {
            return Err(SoundError::BadState);
        }
        written += result?;
    }
    stream.drain()?;
    Ok(written)
}
impl IntelHda {
    pub fn load_period(&self, samples: &[i16]) -> usize {
        if self.stream_counts().1 == 0 {
            return 0;
        }
        let mut state = self.streams[0].lock();
        if state.claimed || state.stop(self).is_err() {
            return 0;
        }
        if state.configure(self, default_params()).is_err() || state.prepare(self).is_err() {
            return 0;
        }
        drop(state);
        if self.configure_paths(false, default_params()).is_err() {
            return 0;
        }
        let n = samples.len().min(2048) & !1;
        let bytes: alloc::vec::Vec<u8> =
            samples[..n].iter().flat_map(|s| s.to_le_bytes()).collect();
        self.streams[0]
            .lock()
            .ring
            .as_mut()
            .and_then(|r| r.write(&bytes).ok())
            .unwrap_or(0)
            / 2
    }
    /// # Safety
    /// Caller owns the controller; legacy playback must not overlap a PCM lease.
    pub unsafe fn start_output(&self) -> bool {
        if self.stream_counts().1 == 0 {
            return false;
        }
        let mut state = self.streams[0].lock();
        !state.claimed && state.start(self).is_ok()
    }
    /// # Safety
    /// Same ownership requirement as start_output.
    pub unsafe fn stop_output(&self) -> bool {
        if self.stream_counts().1 == 0 {
            return false;
        }
        let mut state = self.streams[0].lock();
        !state.claimed && state.stop(self).is_ok()
    }
    /// # Safety
    /// The controller mapping must be live.
    pub unsafe fn output_position(&self) -> u32 {
        if self.stream_counts().1 == 0 {
            return 0;
        }
        // SAFETY: Controller owns this live BAR; fixed register offsets are inside the validated window.
        unsafe {
            self.bar0
                .read32(sd_base(self.output_stream_idx()) + SD_LPIB)
        }
    }
    /// # Safety
    /// The controller mapping must be live.
    pub unsafe fn output_running(&self) -> bool {
        self.streams[0]
            .lock()
            .ring
            .as_ref()
            .is_some_and(|r| r.running)
    }
    pub fn load_sine_test_tone(&self, freq: u32) -> usize {
        const SIN: [i16; 16] = [
            0, 6269, 11585, 15136, 16383, 15136, 11585, 6269, 0, -6269, -11585, -15136, -16383,
            -15136, -11585, -6269,
        ];
        let samples: alloc::vec::Vec<i16> = (0..1024)
            .flat_map(|i| {
                let s = SIN[((i as u64 * freq as u64 * 16 / 48000) & 15) as usize];
                [s, s]
            })
            .collect();
        self.load_period(&samples)
    }
    /// # Safety
    /// Caller owns the output controller and intends audible playback.
    pub unsafe fn play_test_tone(&self, freq: u32) -> Result<(), HdaError> {
        // SAFETY: Controller owns this live BAR; fixed register offsets are inside the validated window.
        if self.load_sine_test_tone(freq) == 0 || !unsafe { self.start_output() } {
            return Err(HdaError::NoOutputStream);
        }
        Ok(())
    }
}
