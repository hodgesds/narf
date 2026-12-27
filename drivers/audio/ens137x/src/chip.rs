// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>,
//                  Thomas Sailer <sailer@ife.ee.ethz.ch>
// Linux sources for this file:
// - sound/pci/ens1370.c (PCM part, interrupt handler, power management)
//   (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ens1370.c
// Modified 2026-12-24: rewritten in Rust, with streams that survive a
// Modified 2026-12-26: retain requester-scoped DMA contexts for audio rings.
// system sleep, and one rate for the two converters that share a clock.
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.

//! The three channels, DAC1, DAC2 and the ADC, each of which plays or
//! records one buffer in circles.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_drivers_audio_core::cyclic::{self, Engine, Limits, Stream, Trigger};
use narf_drivers_audio_core::native_pcm::Ring;
use narf_drivers_sound::format::{ChannelCount, HwParams, SampleFormat, SampleRate};
use narf_drivers_sound::mixer::{ControlId, ControlValue};
use narf_drivers_sound::SoundError;
use narf_interrupts::IrqStatus;
use narf_io::{dma_alloc_coherent, DmaBuffer};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::link::{divisor, Registers};
use crate::mixer::Mixer;
use crate::regs::{self, control, status, Channel, ADC, CHANNEL, CHANNELS, DAC1, DAC2};

/// Why a card did not come up.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChipError {
    /// The registers read as if nothing was there.
    Dead,
    NoMemory,
    Codec(narf_drivers_audio_ac97::Error),
}

#[derive(Debug)]
pub struct Chip {
    pub regs: Arc<Registers>,
    pub mixer: Mixer,
    streams: [IrqSafeSpinLock<Stream>; CHANNELS],
    /// The rates that DAC2 and the ADC are set to on an ES1370, where they
    /// have one clock; 0 for none.
    clocked: IrqSafeSpinLock<[u32; CHANNELS]>,
    /// The ES1370 writes samples of no channel here.
    phantom: Option<DmaBuffer>,
}

const FIXED_RATES: [SampleRate; 4] = [
    SampleRate::R5512,
    SampleRate::R11025,
    SampleRate::R22050,
    SampleRate::R44100,
];

impl Chip {
    /// Start the chip and bring its codec up. The interrupt handler goes in
    /// afterwards.
    pub fn bring_up(regs: Registers) -> Result<Self, ChipError> {
        let regs = Arc::new(regs);
        if regs.io.read32(regs::CONTROL) == u32::MAX {
            return Err(ChipError::Dead);
        }
        let phantom = if regs.id.is_es1370() {
            let buffer = dma_alloc_coherent(&regs.dma, 4096, DomainId::DRIVER_0)
                .map_err(|_| ChipError::NoMemory)?;
            Some(buffer)
        } else {
            None
        };
        regs.start(phantom_address(phantom.as_ref()));
        let mixer = match Mixer::bring_up(&regs) {
            Ok(mixer) => mixer,
            Err(error) => {
                regs.stop();
                return Err(ChipError::Codec(error));
            }
        };
        Ok(Self {
            regs,
            mixer,
            streams: CHANNEL
                .each_ref()
                .map(|c| IrqSafeSpinLock::new(Stream::new(c.capture))),
            clocked: IrqSafeSpinLock::new([0; CHANNELS]),
            phantom,
        })
    }

    pub fn is_es1370(&self) -> bool {
        self.regs.id.is_es1370()
    }

    /// The name that Linux gives the chip: every later one is an "ES1371".
    pub fn chip_name(&self) -> &'static str {
        if self.is_es1370() {
            "ES1370"
        } else {
            "ES1371"
        }
    }

    /// The rates of every channel. The ES1370's divisor makes others too,
    /// but none exactly that the sound core knows.
    pub fn rates(&self) -> Vec<SampleRate> {
        if self.is_es1370() {
            return FIXED_RATES.to_vec();
        }
        alloc::vec![
            SampleRate::R5512,
            SampleRate::R8000,
            SampleRate::R11025,
            SampleRate::R16000,
            SampleRate::R22050,
            SampleRate::R32000,
            SampleRate::R44100,
            SampleRate::R48000,
        ]
    }

    pub fn formats() -> Vec<SampleFormat> {
        alloc::vec![SampleFormat::U8, SampleFormat::S16LE]
    }

    pub fn channels() -> Vec<ChannelCount> {
        alloc::vec![ChannelCount::Mono, ChannelCount::Stereo]
    }

    pub fn supports(&self, index: usize, params: &HwParams) -> bool {
        !self.is_es1370() || clock_is_free(&self.clocked.lock(), index, params.rate.hz())
    }

    // ── streams ─────────────────────────────────────────────────────

    /// Point a halted channel at its buffer, `from` bytes in.
    fn program(&self, index: usize, ring: &Ring, from: usize) {
        let channel: &Channel = &CHANNEL[index];
        let io = &self.regs.io;
        let params = &ring.params;
        let mode = u32::from(params.format == SampleFormat::S16LE) << 1
            | u32::from(params.channels.count() == 2);
        let mut s = self.regs.shared();
        if s.asleep {
            // Waking up comes here again.
            return;
        }
        s.control &= !channel.enable;
        if index == DAC1 && !self.is_es1370() {
            // Compressed streams on the digital output must not be
            // resampled, not even to the same rate.
            s.control &= !control::BYPASS_DAC1;
            if params.rate == SampleRate::R48000 {
                s.control |= control::BYPASS_DAC1;
            }
        }
        io.write32(regs::CONTROL, s.control);
        io.write32(regs::MEM_PAGE, channel.page);
        // The buffer is below 4 GiB: see `limits`.
        io.write32(channel.frame, ring.data.dma_addr_at(0).raw() as u32);
        // In words of four bytes: how far it is, and the last one.
        let at = (from / 4) as u32;
        io.write32(channel.size, at << 16 | (ring.bytes / 4 - 1) as u32);
        s.serial &= !(channel.clear | channel.pause | 3 << channel.mode_shift);
        s.serial |= channel.interrupt | mode << channel.mode_shift;
        if index == DAC2 {
            s.serial |= (1 + (mode >> 1)) << regs::DAC2_END_SHIFT;
        }
        io.write32(regs::SERIAL, s.serial);
        io.write32(channel.count, params.period_size - 1);
        if index == DAC1 && self.is_es1370() {
            let rate = FIXED_RATES.iter().position(|r| *r == params.rate);
            s.control &= !control::DAC1_RATE_MASK;
            s.control |= (rate.unwrap_or(0) as u32) << control::DAC1_RATE_SHIFT;
        }
        io.write32(regs::CONTROL, s.control);
    }

    /// Where a channel is in its buffer, in bytes.
    fn place(&self, index: usize) -> usize {
        let channel = &CHANNEL[index];
        // The page register is everyone's.
        let _shared = self.regs.shared();
        self.regs.io.write32(regs::MEM_PAGE, channel.page);
        (self.regs.io.read32(channel.size) >> 16) as usize * 4
    }

    pub fn interrupt(&self) -> IrqStatus {
        let pending = {
            let s = self.regs.shared();
            if s.asleep {
                return IrqStatus::None;
            }
            let pending = self.regs.io.read32(regs::STATUS);
            if pending & status::INTERRUPT == 0 {
                return IrqStatus::None;
            }
            // Off and on again is how an interrupt is acknowledged.
            let quiet = CHANNEL
                .iter()
                .filter(|c| pending & c.pending != 0)
                .fold(s.serial, |serial, c| serial & !c.interrupt);
            self.regs.io.write32(regs::SERIAL, quiet);
            self.regs.io.write32(regs::SERIAL, s.serial);
            pending
        };
        for index in [DAC2, ADC, DAC1] {
            if pending & CHANNEL[index].pending != 0 {
                cyclic::interrupt(self, index);
            }
        }
        IrqStatus::Handled
    }

    // ── mixer ───────────────────────────────────────────────────────

    pub fn set_control(&self, id: ControlId, value: ControlValue) -> Result<(), SoundError> {
        let playing = [DAC1, DAC2]
            .iter()
            .any(|i| self.streams[*i].lock().is_open());
        self.mixer.set_control(&self.regs, id, value, playing)
    }

    pub fn get_control(&self, id: ControlId) -> Result<ControlValue, SoundError> {
        self.mixer.get_control(&self.regs, id)
    }

    /// `/proc/asound/cardN/audiopci`.
    pub fn proc_text(&self) -> String {
        let bits = self.regs.shared().control;
        let on = |bit| if bits & bit != 0 { "on" } else { "off" };
        let mut out = alloc::format!(
            "Ensoniq AudioPCI {}\n\nJoystick enable  : {}\n",
            self.chip_name(),
            on(control::JOYSTICK_ON)
        );
        if self.is_es1370() {
            let _ = writeln!(out, "MIC +5V bias     : {}", on(control::XCTL1));
            let _ = writeln!(out, "Line In to AOUT  : {}", on(control::XCTL0));
        } else {
            let port = 0x200 + (bits >> control::JOYSTICK_PORT_SHIFT & 3) * 8;
            let _ = writeln!(out, "Joystick port    : {port:#x}");
        }
        out
    }

    // ── sleep ───────────────────────────────────────────────────────

    pub fn suspend(&self) {
        for i in 0..CHANNELS {
            // The sound core pauses its own. Whatever still runs is told
            // that it lost its place.
            if self.streams[i].lock().ring().is_some_and(|r| r.running) {
                cyclic::stop(self, i);
            }
        }
        self.mixer.suspend(&self.regs);
        self.regs.stop();
        self.regs.platform.save();
    }

    /// Everything off, and hands off from here on: programs may still have
    /// streams open (`snd_ensoniq_free`).
    pub fn disconnect(&self) {
        self.regs.stop();
        // For the streams themselves: their channels are off.
        for i in 0..CHANNELS {
            cyclic::stop(self, i);
        }
        self.mixer.disconnect();
    }

    /// False if the chip does not answer.
    pub fn resume(&self) -> bool {
        self.regs.platform.restore();
        if self.regs.io.read32(regs::CONTROL) == u32::MAX {
            return false;
        }
        self.regs.start(phantom_address(self.phantom.as_ref()));
        self.mixer.resume(&self.regs);
        if self.regs.id.is_late() {
            let playing = [DAC1, DAC2]
                .iter()
                .any(|i| self.streams[*i].lock().is_open());
            let s = self.regs.shared();
            let bits = if playing {
                s.spdif_stream
            } else {
                s.spdif_default
            };
            self.regs.io.write32(regs::CHANNEL_STATUS, bits);
        }
        for i in 0..CHANNELS {
            let hz = self.streams[i].lock().ring().map(|r| r.params.rate.hz());
            let Some(hz) = hz else {
                continue;
            };
            if !self.is_es1370() {
                self.regs.set_rate(i, hz);
            }
            let s = self.streams[i].lock();
            if let Some(ring) = s.ring().filter(|r| r.prepared && !r.running) {
                // Go on where it was paused.
                self.program(i, ring, s.position());
            }
        }
        true
    }
}

/// Whether channel `index` can run at `hz` next to the one that it shares
/// a clock with. (Linux plays the second one at the first one's rate.)
fn clock_is_free(clocked: &[u32; CHANNELS], index: usize, hz: u32) -> bool {
    let other = match index {
        DAC2 => clocked[ADC],
        ADC => clocked[DAC2],
        _ => 0,
    };
    other == 0 || other == hz
}

fn phantom_address(buffer: Option<&DmaBuffer>) -> u32 {
    // Allocated below 4 GiB.
    buffer.map_or(0, |b| b.dma_addr_at(0).raw() as u32)
}

impl Engine for Chip {
    fn dma(&self) -> narf_io::DmaDevice {
        self.regs.dma.clone()
    }
    fn stream(&self, index: usize) -> &IrqSafeSpinLock<Stream> {
        &self.streams[index]
    }

    fn limits(&self, _index: usize) -> Limits {
        Limits {
            // The count of frames has 16 bits, and a frame may be a byte.
            period: (64, 64 * 1024),
            // The buffer is counted in words of four bytes.
            align: 4,
            periods: (1, 1024),
            buffer: (64, 128 * 1024),
            dma_mask: u64::from(u32::MAX),
            noncoherent: false,
        }
    }

    fn claim(&self, index: usize, open: bool) -> Result<(), SoundError> {
        if !open || !self.regs.id.is_late() || index == ADC {
            return Ok(());
        }
        let other = if index == DAC1 { DAC2 } else { DAC1 };
        if !self.streams[other].lock().is_open() {
            // What the last program said about its samples does not hold
            // for this one. (Linux means to do this too.)
            let mut s = self.regs.shared();
            s.spdif_stream = s.spdif_default;
            if !s.asleep {
                self.regs.io.write32(regs::CHANNEL_STATUS, s.spdif_stream);
            }
        }
        Ok(())
    }

    fn configure(&self, index: usize, params: &HwParams) -> Result<(), SoundError> {
        if self.regs.shared().asleep {
            return Err(SoundError::BadState);
        }
        let hz = params.rate.hz();
        if !self.rates().contains(&params.rate)
            || !Self::formats().contains(&params.format)
            || !Self::channels().contains(&params.channels)
        {
            return Err(SoundError::InvalidParams);
        }
        if !self.is_es1370() {
            self.regs.set_rate(index, hz);
        } else if index != DAC1 {
            {
                let mut clocked = self.clocked.lock();
                if !clock_is_free(&clocked, index, hz) {
                    return Err(SoundError::DeviceBusy);
                }
                clocked[index] = hz;
            }
            self.regs
                .update_control(control::DIVISOR_MASK, divisor(hz) << control::DIVISOR_SHIFT);
        }
        Ok(())
    }

    fn release(&self, index: usize) {
        self.regs.quiet(index);
        self.clocked.lock()[index] = 0;
    }

    fn prepare(&self, index: usize, ring: &Ring) -> Result<(), SoundError> {
        if self.regs.shared().asleep {
            return Err(SoundError::BadState);
        }
        self.program(index, ring, 0);
        Ok(())
    }

    fn trigger(&self, index: usize, ring: &Ring, trigger: Trigger) -> Result<(), SoundError> {
        let channel = &CHANNEL[index];
        // The ADC cannot pause: it is turned off, and told its place again.
        let restart = index == ADC && matches!(trigger, Trigger::Pause | Trigger::Resume);
        if restart && trigger == Trigger::Resume && !self.regs.shared().asleep {
            self.program(index, ring, (ring.hardware % ring.bytes as u64) as usize);
        }
        let mut s = self.regs.shared();
        if s.asleep {
            return Err(SoundError::BadState);
        }
        match trigger {
            Trigger::Start | Trigger::Resume => {
                s.control |= channel.enable;
                s.serial &= !channel.pause;
            }
            Trigger::Pause if !restart => s.serial |= channel.pause,
            Trigger::Pause | Trigger::Stop => s.control &= !channel.enable,
        }
        self.regs.io.write32(regs::SERIAL, s.serial);
        self.regs.io.write32(regs::CONTROL, s.control);
        Ok(())
    }

    fn position(&self, index: usize, _ring: &Ring) -> usize {
        self.place(index)
    }

    fn now(&self) -> u64 {
        self.regs.platform.now()
    }
}
