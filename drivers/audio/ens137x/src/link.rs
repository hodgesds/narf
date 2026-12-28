// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>,
//                  Thomas Sailer <sailer@ife.ee.ethz.ch>
// Linux sources for this file:
// - sound/pci/ens1370.c (sample rate converter, codec access,
//   snd_ensoniq_chip_init) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ens1370.c
// Modified 2026-12-24: rewritten in Rust, with waits limited by time.
// Modified 2026-12-26: retain requester-scoped DMA contexts for audio rings.
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.

//! The registers: chip start-up, the codecs, and the ES1371's sample rate
//! converter.
//!
//! The ES1371 has one rate on its link, 48000 Hz, and resamples every
//! channel in hardware. The converter's memory and the codec share a state
//! machine: a command to the codec that comes at the wrong moment of its
//! 48 kHz cycle gets lost.

use alloc::boxed::Box;

use narf_drivers_audio_ac97::{delay_us, regs as ac97, BusOps, DeviceLock};
use narf_drivers_audio_core::pci_card::RegisterIo;
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};

use crate::regs::{self, codec, control, src, status, Identity, ALL_ENABLES, CHANNEL};

/// How long the converter may be busy, and a codec take to answer. Both take
/// a few 48 kHz frames.
const ANSWER_US: u64 = 2000;
/// How long to look for the right state, which comes once in a frame. An
/// emulated chip may never show it, and takes the command all the same.
const STATE_US: u64 = 500;
/// Looks at a register before time counts: whoever polls may be held up between
/// two of them. That is longer than a frame, too.
const LOOKS: u32 = 64;
const READ_ATTEMPTS: usize = 11;

/// What the chip needs from its PCI function and from the system.
pub trait Platform: Send + Sync {
    /// Keep and put back configuration space, around a system sleep.
    fn save(&self);
    fn restore(&self);
    /// Wait, with interrupts on.
    fn sleep_ms(&self, ms: u64);
    /// The clock that the streams are measured with.
    fn now(&self) -> u64 {
        narf_time::now_cycles()
    }
}

/// The values of the registers that several streams and controls share.
#[derive(Debug)]
pub struct Shared {
    pub control: u32,
    pub serial: u32,
    pub status: u32,
    /// The digital output's channel status: for a stream that sets none, and
    /// for the present one.
    pub spdif_default: u32,
    pub spdif_stream: u32,
    /// The chip is off: only the values count.
    pub asleep: bool,
}

pub struct Registers {
    pub dma: narf_io::DmaDevice,
    pub io: Box<dyn RegisterIo>,
    pub platform: Box<dyn Platform>,
    pub id: Identity,
    shared: IrqSafeSpinLock<Shared>,
    /// Held for each use of the converter's port, codec commands included.
    converter: DeviceLock<()>,
}

impl core::fmt::Debug for Registers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Registers")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The ES1370's divisor for `hz` (`ES_1370_SRTODIV`).
pub const fn divisor(hz: u32) -> u32 {
    regs::ES1370_CLOCK / hz - 2
}

impl Registers {
    pub fn new(io: Box<dyn RegisterIo>, platform: Box<dyn Platform>, id: Identity) -> Self {
        let mut shared = Shared {
            control: 0,
            serial: 0,
            status: 0,
            spdif_default: 0,
            spdif_stream: 0,
            asleep: false,
        };
        if id.is_es1370() {
            // SERR stays on: the microphone does not work without.
            shared.control = control::CODEC_ON | divisor(8000) << control::DIVISOR_SHIFT;
        } else {
            if id.has_amplifier() {
                shared.control |= control::AMPLIFIER;
            }
            if id.is_late() {
                shared.status |= status::AC97_RESET;
            }
        }
        Self {
            dma: narf_io::DmaDevice::coherent(),
            io,
            platform,
            id,
            shared: IrqSafeSpinLock::new(shared),
            converter: DeviceLock::new(()),
        }
    }

    pub fn shared(&self) -> IrqSafeSpinLockGuard<'_, Shared> {
        self.shared.lock()
    }

    /// Change bits of the control register.
    pub fn update_control(&self, mask: u32, value: u32) {
        let mut s = self.shared();
        s.control = s.control & !mask | value;
        if !s.asleep {
            self.io.write32(regs::CONTROL, s.control);
        }
    }

    /// Change bits of the ES1373's control bits in the status register.
    pub fn update_status(&self, mask: u32, value: u32) {
        let mut s = self.shared();
        s.status = s.status & !mask | value;
        if !s.asleep {
            self.io.write32(regs::STATUS, s.status);
        }
    }

    fn poll(&self, at: u16, us: u64, mut done: impl FnMut(u32) -> bool) -> Option<u32> {
        let start = narf_time::monotonic_ns();
        let mut looks = 0;
        loop {
            // The clock first: a look after the limit still counts.
            let late = narf_time::monotonic_ns() - start > us * 1000;
            let value = self.io.read32(at);
            if done(value) {
                return Some(value);
            }
            looks += 1;
            if late && looks >= LOOKS {
                return None;
            }
            core::hint::spin_loop();
        }
    }

    // ── sample rate converter ───────────────────────────────────────

    /// The converter's register once it is not busy. A stuck converter
    /// reads as 0 (`snd_es1371_wait_src_ready`).
    fn converter_ready(&self) -> u32 {
        self.poll(regs::SRC, ANSWER_US, |v| v & src::BUSY == 0)
            .unwrap_or(0)
    }

    fn converter_state(&self, state: u32, us: u64) -> Option<u32> {
        self.poll(regs::SRC, us, |v| v & src::STATE_MASK == state)
    }

    fn converter_read(&self, at: u8) -> u16 {
        let before = self.converter_ready() & src::KEEP;
        let address = u32::from(at) << src::ADDRESS_SHIFT;
        self.io.write32(regs::SRC, before | address | src::STATE);
        let mut value = self.converter_ready();
        if value & src::STATE_MASK != src::STATE {
            value = self
                .converter_state(src::STATE, ANSWER_US)
                .unwrap_or_else(|| self.io.read32(regs::SRC));
        }
        self.io.write32(regs::SRC, before | address);
        value as u16
    }

    fn converter_write(&self, at: u8, value: u16) {
        let keep = self.converter_ready() & src::KEEP;
        let address = u32::from(at) << src::ADDRESS_SHIFT;
        self.io
            .write32(regs::SRC, keep | address | src::WRITE | u32::from(value));
    }

    /// Set the step that a channel's samples are resampled with.
    fn converter_step(&self, base: u8, step: u32) {
        let old = self.converter_read(base + src::INT_REGS);
        self.converter_write(
            base + src::INT_REGS,
            old & 0x00ff | (step >> 5) as u16 & 0xfc00,
        );
        self.converter_write(base + src::VFREQ_FRAC, step as u16 & 0x7fff);
    }

    /// Resample channel `index` from or to `hz`, which is 4000 to 48000.
    pub fn set_rate(&self, index: usize, hz: u32) {
        let _converter = self.converter.lock();
        if self.shared().asleep {
            return;
        }
        if index == regs::ADC {
            self.set_adc_rate(hz);
            return;
        }
        let (base, freeze) = if index == regs::DAC1 {
            (src::DAC1, src::FREEZE_DAC1)
        } else {
            (src::DAC2, src::FREEZE_DAC2)
        };
        let step = ((hz << 15) + 1500) / 3000;
        let others = self.converter_ready() & src::KEEP & !freeze;
        self.io.write32(regs::SRC, others | freeze);
        self.converter_step(base, step);
        let others = self.converter_ready() & src::KEEP & !freeze;
        self.io.write32(regs::SRC, others);
    }

    /// `snd_es1371_adc_rate`.
    fn set_adc_rate(&self, hz: u32) {
        let mut n = hz / 3000;
        if matches!(n, 9 | 11 | 13 | 15) {
            n -= 1;
        }
        // The filter's length, which is odd.
        let taps = (21 * n - 1) | 1;
        let (most, half) = if hz >= 24000 { (239, 0) } else { (119, 0x8000) };
        let trunc = (most - taps.min(most)) >> 1;
        self.converter_write(
            src::ADC + src::TRUNC_N,
            half | (trunc << 9) as u16 | (n << 4) as u16,
        );
        self.converter_step(src::ADC, (48000 << 15) / hz * n);
        self.converter_write(src::VOL_ADC, (n << 8) as u16);
        self.converter_write(src::VOL_ADC + 1, (n << 8) as u16);
    }

    /// Fill the converter's memory. It must have sound values before it is
    /// enabled, or it stays busy until the next power cycle.
    fn start_converter(&self) {
        {
            let _converter = self.converter.lock();
            self.converter_ready();
            self.io.write32(regs::SRC, src::DISABLE);
            for at in 0..0x80 {
                self.converter_write(at, 0);
            }
            for base in [src::DAC1, src::DAC2] {
                self.converter_write(base + src::TRUNC_N, 16 << 4);
                self.converter_write(base + src::INT_REGS, 16 << 10);
            }
            for volume in [src::VOL_ADC, src::VOL_DAC1, src::VOL_DAC2] {
                self.converter_write(volume, 1 << 12);
                self.converter_write(volume + 1, 1 << 12);
            }
        }
        for index in 0..regs::CHANNELS {
            self.set_rate(index, 22050);
        }
        let _converter = self.converter.lock();
        self.converter_ready();
        self.io.write32(regs::SRC, 0);
    }

    // ── AC'97 codec ─────────────────────────────────────────────────

    /// Give the codec a command, at the moment of the converter's cycle when
    /// it can take one. The caller holds the converter.
    fn command(&self, command: u32) -> bool {
        if self
            .poll(regs::AC97_CODEC, ANSWER_US, |v| v & codec::BUSY == 0)
            .is_none()
        {
            return false;
        }
        let before = self.converter_ready();
        self.io.write32(regs::SRC, before & src::KEEP | src::STATE);
        // From the beginning of the state, not from somewhere in it.
        let _ = self.converter_state(0, STATE_US);
        let _ = self.converter_state(src::STATE, STATE_US);
        let magic = if self.id.is_ev1938() {
            codec::EV1938
        } else {
            0
        };
        self.io.write32(regs::AC97_CODEC, command | magic);
        self.converter_ready();
        self.io.write32(regs::SRC, before);
        true
    }

    fn codec_read(&self, reg: u8) -> Option<u16> {
        let command = codec::READ | u32::from(reg & 0x7f) << codec::ADDRESS_SHIFT;
        for _ in 0..READ_ATTEMPTS {
            // Others that want the converter get their turn between two
            // attempts.
            let _converter = self.converter.lock();
            if !self.command(command) {
                return None;
            }
            let _ = self.poll(regs::AC97_CODEC, ANSWER_US, |v| v & codec::BUSY == 0);
            let ready = self.poll(regs::AC97_CODEC, ANSWER_US, |v| v & codec::READY != 0);
            if let Some(value) = ready {
                if self.id.is_ev1938() {
                    // It says so too early.
                    for _ in 0..100 {
                        let _ = self.io.read32(regs::CONTROL);
                    }
                    return Some(self.io.read32(regs::AC97_CODEC) as u16);
                }
                return Some(value as u16);
            }
        }
        None
    }

    // ── AK4531 codec ────────────────────────────────────────────────

    /// Write a register of the ES1370's codec, which cannot be read.
    pub fn ak4531_write(&self, reg: u8, value: u8) {
        if self.shared().asleep {
            return;
        }
        let ready = self.poll(regs::STATUS, 5 * ANSWER_US, |v| v & status::CODEC_BUSY == 0);
        if ready.is_some() {
            self.io
                .write16(regs::AK4531_CODEC, u16::from(reg) << 8 | u16::from(value));
        }
    }

    // ── start and stop ──────────────────────────────────────────────

    /// Bring the chip up with the shared values, but no channel running.
    /// `phantom` is the ES1370's address for stray samples
    /// (`snd_ensoniq_chip_init`).
    pub fn start(&self, phantom: u32) {
        let (control, serial, status) = {
            let mut s = self.shared();
            s.asleep = false;
            // For good: a paused stream's channel is on, and a change of
            // another bit must not start it before it has its place again.
            s.control &= !ALL_ENABLES;
            (s.control, s.serial, s.status)
        };
        let io = &self.io;
        io.write32(regs::CONTROL, control);
        io.write32(regs::SERIAL, serial);
        if self.id.is_es1370() {
            io.write32(regs::MEM_PAGE, regs::PAGE_ADC);
            io.write32(regs::PHANTOM_FRAME, phantom);
            io.write32(regs::PHANTOM_COUNT, 0);
        } else {
            io.write32(regs::LEGACY, 0);
            if self.id.is_late() {
                io.write32(regs::STATUS, status);
                // Some codecs take their time.
                self.platform.sleep_ms(20);
            }
            // A warm reset starts the link's clock.
            io.write32(regs::CONTROL, control | control::SYNC_RESET);
            let _ = io.read32(regs::CONTROL);
            delay_us(20);
            io.write32(regs::CONTROL, control);
            self.start_converter();
            // Reset the codec too.
            io.write32(
                regs::AC97_CODEC,
                u32::from(ac97::RESET) << codec::ADDRESS_SHIFT,
            );
        }
        io.write8(regs::UART_CONTROL, 0);
        io.write8(regs::UART_TEST, 0);
        io.write32(regs::STATUS, status);
    }

    /// Everything off (`snd_ensoniq_free`). The shared values stay.
    pub fn stop(&self) {
        let mut s = self.shared();
        s.asleep = true;
        s.control &= !ALL_ENABLES;
        let off = if self.id.is_es1370() {
            control::SERR_DISABLE
        } else {
            0
        };
        self.io.write32(regs::CONTROL, off);
        self.io.write32(regs::SERIAL, 0);
    }

    /// Stop `CHANNEL[index]` for good.
    pub fn quiet(&self, index: usize) {
        let channel = &CHANNEL[index];
        let mut s = self.shared();
        s.control &= !channel.enable;
        s.serial &= !(channel.interrupt | channel.pause);
        if !s.asleep {
            self.io.write32(regs::CONTROL, s.control);
            self.io.write32(regs::SERIAL, s.serial);
        }
    }
}

impl BusOps for Registers {
    fn read(&self, num: u8, reg: u8) -> u16 {
        if num != 0 || self.shared().asleep {
            return 0xffff;
        }
        self.codec_read(reg).unwrap_or(0xffff)
    }

    fn write(&self, num: u8, reg: u8, value: u16) {
        if num != 0 || self.shared().asleep {
            return;
        }
        let _converter = self.converter.lock();
        self.command(u32::from(reg & 0x7f) << codec::ADDRESS_SHIFT | u32::from(value));
    }

    /// `snd_es1371_codec_wait`.
    fn wait(&self, num: u8) -> Option<bool> {
        self.platform.sleep_ms(750);
        let _ = self.read(num, ac97::RESET);
        let _ = self.read(num, ac97::VENDOR_ID1);
        let vendor = self.read(num, ac97::VENDOR_ID2);
        self.platform.sleep_ms(50);
        Some(vendor != 0xffff)
    }
}
