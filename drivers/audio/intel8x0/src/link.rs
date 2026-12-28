// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2000 Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/intel8x0.c (snd_intel8x0_codec_*, snd_intel8x0_ali_codec_*,
//   snd_intel8x0_ich_chip_init, snd_intel8x0_ali_chip_init,
//   snd_intel8x0_chip_init) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/intel8x0.c
// Modified 2026-12-24: rewritten in Rust.
// Modified 2026-12-26: retain requester-scoped DMA contexts for audio rings.
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.

//! The controller's registers, the link's resets, and the way to the codecs.

use alloc::boxed::Box;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

use narf_drivers_audio_ac97::{delay_us, poll_ms, sleep_ms, BusOps};
use narf_drivers_audio_core::pci_card::RegisterIo;
use narf_lib::sync::IrqSafeSpinLock;

use crate::quirks;
use crate::regs::{ali, global, stream, Family};

/// The PCI function, for what is not in a BAR.
pub trait Function: Send + Sync {
    /// Let the nForce's digital output interrupt, or not.
    fn spdif_interrupt(&self, on: bool);
    /// Keep the configuration space over a sleep.
    fn save(&self);
    fn restore(&self);
    /// The clock that the streams are measured with.
    fn now(&self) -> u64 {
        narf_time::now_cycles()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinkError {
    ResetFailed,
    NoCodec,
}

pub struct Registers {
    pub dma: narf_io::DmaDevice,
    pub family: Family,
    pub subsystem: (u16, u16),
    /// The digital output has a stream of its own.
    pub own_spdif: bool,
    /// The codecs' registers, 128 bytes each. The ALi has a command port.
    codecs: Option<Box<dyn RegisterIo>>,
    pub io: Box<dyn RegisterIo>,
    pub function: Box<dyn Function>,
    /// Held to change part of a global register.
    global: IrqSafeSpinLock<()>,
    /// The ready bit of each codec by its number, and the serial input it is
    /// on.
    ready: [AtomicU32; 3],
    inputs: [AtomicU8; 3],
    /// A codec that does not answer is news: not while probing.
    report: AtomicBool,
}

impl core::fmt::Debug for Registers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Registers")
            .field("family", &self.family)
            .field("subsystem", &self.subsystem)
            .field("own_spdif", &self.own_spdif)
            .finish_non_exhaustive()
    }
}

impl Registers {
    pub fn new(
        family: Family,
        subsystem: (u16, u16),
        codecs: Option<Box<dyn RegisterIo>>,
        io: Box<dyn RegisterIo>,
        function: Box<dyn Function>,
    ) -> Self {
        Self {
            dma: narf_io::DmaDevice::coherent(),
            family,
            subsystem,
            own_spdif: family.spdif_stream().is_some() && !quirks::spdif_from_codec(subsystem),
            codecs,
            io,
            function,
            global: IrqSafeSpinLock::new(()),
            ready: [const { AtomicU32::new(0) }; 3],
            inputs: [const { AtomicU8::new(0) }; 3],
            report: AtomicBool::new(false),
        }
    }

    /// Replace the `mask` bits of a global register.
    pub fn update(&self, at: u16, mask: u32, value: u32) {
        let _held = self.global.lock();
        let old = self.io.read32(at);
        self.io.write32(at, old & !mask | value);
    }

    fn status(&self) -> u32 {
        self.io.read32(global::STATUS)
    }

    fn all_ready(&self) -> u32 {
        self.family.ready_bits().iter().fold(0, |a, b| a | b)
    }

    pub fn input(&self, codec: usize) -> u8 {
        self.inputs[codec].load(Ordering::Acquire)
    }

    fn trouble(&self, codec: u8, reg: u8, what: &str) {
        // Once: the next register will not do better.
        if self.report.swap(false, Ordering::AcqRel) {
            let _ = writeln!(
                narf_console::Writer,
                "intel8x0: codec {codec}: {what} for register {reg:#04x}"
            );
        }
    }

    /// Report codecs that stop answering from now on.
    pub fn report_troubles(&self) {
        self.report.store(true, Ordering::Release);
    }

    // ── codecs ──────────────────────────────────────────────────────

    /// Wait for the codec and for whoever else is talking to one. `ready`
    /// is the status bit of the codec.
    fn semaphore(&self, ready: u32) -> bool {
        if self.status() & ready == 0 {
            return false;
        }
        for _ in 0..=100 {
            if self.io.read8(global::SEMAPHORE) & global::SEMAPHORE_TAKEN == 0 {
                return true;
            }
            delay_us(10);
        }
        // An access to a register that the codec does not have leaves the
        // semaphore taken; this read frees it.
        let _ = self.codec_window(0);
        false
    }

    fn codec_window(&self, at: u16) -> u16 {
        self.codecs.as_ref().map_or(u16::MAX, |w| w.read16(at))
    }

    /// Whether the last codec read had no answer; clears the sign of it.
    fn timed_out(&self) -> bool {
        let status = self.status();
        let timed_out = status & global::READ_TIMEOUT != 0;
        if timed_out {
            let keep = self.family.resume_bits() | global::GPI_CHANGE;
            self.io.write32(global::STATUS, status & !keep);
        }
        timed_out
    }

    fn ali_ready(&self, bit: u8) -> bool {
        (0..0x7f).any(|_| self.io.read8(ali::CSPSR) & bit != 0)
    }

    fn ali_semaphore(&self) -> bool {
        for _ in 0..100 {
            if self.io.read32(ali::CAS) & ali::CAS_BUSY == 0 {
                break;
            }
            delay_us(1);
        }
        self.ali_ready(ali::CSPSR_CODEC_READY)
    }

    fn ali_address(num: u8, reg: u8) -> u16 {
        u16::from(reg) | if num != 0 { ali::CPR_SECONDARY } else { 0 }
    }

    /// Which codecs answer, and on which serial inputs: their count.
    pub fn find_codecs(&self) -> usize {
        if self.family == Family::Ali {
            let second = (0..100).any(|_| {
                let tags = self.io.read32(ali::RTSR);
                if tags & ali::RTSR_SECONDARY != 0 {
                    return true;
                }
                self.io.write32(ali::RTSR, tags | ali::RTSR_SECONDARY);
                delay_us(1);
                false
            });
            return 1 + usize::from(second);
        }
        let bits = self.family.ready_bits();
        let status = self.status();
        let mut found = 0;
        for (input, bit) in (0u8..).zip(bits) {
            if status & bit == 0 {
                continue;
            }
            let mut input = input;
            if self.family == Family::Ich4 {
                // The codec with this number need not be on this input: read
                // from it, and see where the answer came in.
                if self.semaphore(self.all_ready()) {
                    let _ = self.codec_window(found as u16 * 0x80);
                    let _ = self.timed_out();
                }
                input = self.io.read8(global::SDM) & global::SDM_LAST_MASK;
                if usize::from(input) >= bits.len() {
                    input = 0;
                }
            }
            self.inputs[found].store(input, Ordering::Release);
            self.ready[found].store(bits[usize::from(input)], Ordering::Release);
            found += 1;
        }
        if found == 0 {
            self.ready[0].store(bits[0], Ordering::Release);
        }
        found.max(1)
    }

    // ── resets ──────────────────────────────────────────────────────

    /// Reset the controller and the link. A probe looks for any codec, and
    /// gives others some time to follow; a resume waits for those it knows,
    /// of which there are `known`.
    pub fn reset(&self, known: Option<usize>) -> Result<(), LinkError> {
        if self.family == Family::Ali {
            self.reset_ali(known.is_none())?;
        } else {
            self.reset_ich(known)?;
            // Free the semaphore.
            let _ = self.codec_window(0);
        }
        let streams = self.family.streams();
        for s in streams {
            self.io.write8(s.base + stream::CR, 0);
        }
        for s in streams {
            self.reset_stream(s.base);
        }
        Ok(())
    }

    /// Clear a halted stream's registers.
    pub fn reset_stream(&self, base: u16) -> bool {
        self.io.write8(base + stream::CR, stream::CR_RESET);
        for _ in 0..1000 {
            if self.io.read8(base + stream::CR) & stream::CR_RESET == 0 {
                return true;
            }
            delay_us(1);
        }
        false
    }

    /// Halt every stream for good, interrupts included.
    pub fn quiet(&self) {
        let streams = self.family.streams();
        for s in streams {
            self.io.write8(s.base + stream::CR, 0);
        }
        for s in streams {
            self.reset_stream(s.base);
        }
        if self.family == Family::Nforce && self.own_spdif {
            self.function.spdif_interrupt(false);
        }
    }

    fn reset_ich(&self, known: Option<usize>) -> Result<(), LinkError> {
        let io = &self.io;
        let mut stale =
            global::READ_TIMEOUT | global::INT_MIC | global::INT_PCM_OUT | global::INT_PCM_IN;
        if self.family == Family::Nforce {
            stale |= global::INT_NVIDIA_SPDIF;
        }
        io.write32(global::STATUS, self.status() & stale);

        // Link on, two channels.
        let control = io.read32(global::CONTROL) & !(global::LINK_OFF | global::CHANNELS_MASK);
        if quirks::cold_reset(self.subsystem) {
            // The link may look awake after a codec has slept, and still not
            // carry anything.
            io.write32(global::CONTROL, control & !global::NO_COLD_RESET);
            let control = io.read32(global::CONTROL);
            delay_us(10);
            io.write32(global::CONTROL, control | global::NO_COLD_RESET);
            sleep_ms(1);
        } else {
            let kind = if control & global::NO_COLD_RESET == 0 {
                global::NO_COLD_RESET
            } else {
                global::WARM_RESET
            };
            io.write32(global::CONTROL, control | kind);
            if !poll_ms(250, || io.read32(global::CONTROL) & global::WARM_RESET == 0) {
                return Err(LinkError::ResetFailed);
            }
        }

        let all = self.all_ready();
        if let Some(known) = known {
            let expected = self.ready[..known]
                .iter()
                .fold(0, |bits, bit| bits | bit.load(Ordering::Acquire));
            // Those that stay silent are the codec code's to handle.
            let _ = poll_ms(1000, || self.status() & expected == expected);
        } else {
            // A codec that has been ready once stays so as long as the link
            // is on.
            let mut ready = 0;
            let found = poll_ms(1000, || {
                ready = self.status() & all;
                ready != 0
            });
            if !found || self.status() == u32::MAX {
                return Err(LinkError::NoCodec);
            }
            let _ = poll_ms(250, || {
                ready |= self.status() & all;
                ready == all
            });
        }

        match self.family {
            Family::Sis => {
                let unmute = io.read16(global::SIS_UNMUTE) | 1;
                io.write16(global::SIS_UNMUTE, unmute);
            }
            Family::Nforce if self.own_spdif => self.function.spdif_interrupt(true),
            _ => {}
        }
        Ok(())
    }

    fn reset_ali(&self, probing: bool) -> Result<(), LinkError> {
        let io = &self.io;
        let control = io.read32(ali::SCR);
        let kind = if control & ali::SCR_COLD_RESET == 0 {
            ali::SCR_COLD_RESET
        } else {
            ali::SCR_WARM_RESET
        };
        io.write32(ali::SCR, (control | kind) & !ali::SCR_RESET);
        if !poll_ms(500, || io.read32(ali::INTERRUPTSR) & ali::INT_GPIO == 0) && probing {
            return Err(LinkError::ResetFailed);
        }
        let _ = poll_ms(500, || {
            let tags = io.read32(ali::RTSR);
            if tags & ali::RTSR_PRIMARY == 0 {
                io.write32(ali::RTSR, tags | ali::RTSR_PRIMARY);
            }
            tags & ali::RTSR_PRIMARY != 0
        });
        io.write32(ali::SCR, ali::SCR_RESET);
        for fifo in ali::FIFOCR {
            io.write32(fifo, 0x8383_8383);
        }
        io.write32(ali::INTERFACECR, ali::IF_PCM_IN | ali::IF_PCM_OUT);
        io.write32(ali::INTERRUPTCR, 0);
        io.write32(ali::INTERRUPTSR, 0);
        Ok(())
    }

    /// Let go of the link after a failed probe, so that the next one starts
    /// with a cold reset.
    pub fn abandon(&self) {
        if self.family != Family::Ali {
            self.update(global::CONTROL, global::NO_COLD_RESET, 0);
        }
    }
}

impl BusOps for Registers {
    fn read(&self, num: u8, reg: u8) -> u16 {
        if self.family == Family::Ali {
            if self.ali_semaphore() {
                let address = Self::ali_address(num, reg) | ali::CPR_READ;
                self.io.write16(ali::CPR_ADDR, address);
                if self.ali_ready(ali::CSPSR_READ_OK) {
                    return self.io.read16(ali::SPR);
                }
            }
            self.trouble(num, reg, "no answer");
            return u16::MAX;
        }
        let ready = self
            .ready
            .get(usize::from(num))
            .map_or(0, |bit| bit.load(Ordering::Acquire));
        if !self.semaphore(ready) {
            self.trouble(num, reg, "semaphore is not ready");
            return u16::MAX;
        }
        let value = self.codec_window(u16::from(num) * 0x80 + u16::from(reg));
        if self.timed_out() {
            self.trouble(num, reg, "read timeout");
            return u16::MAX;
        }
        value
    }

    fn write(&self, num: u8, reg: u8, value: u16) {
        if self.family == Family::Ali {
            if self.ali_semaphore() {
                self.io.write16(ali::CPR, value);
                self.io.write16(ali::CPR_ADDR, Self::ali_address(num, reg));
                if self.ali_ready(ali::CSPSR_WRITE_OK) {
                    return;
                }
            }
            self.trouble(num, reg, "no answer");
            return;
        }
        let ready = self
            .ready
            .get(usize::from(num))
            .map_or(0, |bit| bit.load(Ordering::Acquire));
        if !self.semaphore(ready) {
            self.trouble(num, reg, "semaphore is not ready");
        }
        // It may still arrive: the semaphore is only a courtesy.
        if let Some(window) = &self.codecs {
            window.write16(u16::from(num) * 0x80 + u16::from(reg), value);
        }
    }
}
