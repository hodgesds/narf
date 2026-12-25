// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// The register behaviour follows the AC'97 2.3 specification and what
// Linux v6.8 sound/pci/ac97/ac97_codec.c expects of the chips.
// Linux kernel credits: see LICENSES.md.

//! A codec for tests, of this crate and of the controllers' drivers.

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::codec::BusOps;
use crate::regs::{self, ei};

struct State {
    regs: [u16; 64],
    writes: Vec<(u8, u16)>,
}

/// A codec at address 0: a register file in which each bit can be written
/// or is fixed.
pub struct Chip {
    reset: [u16; 64],
    writable: [u16; 64],
    state: IrqSafeSpinLock<State>,
}

impl core::fmt::Debug for Chip {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Chip").finish_non_exhaustive()
    }
}

const fn at(reg: u8) -> usize {
    (reg >> 1) as usize
}

impl Chip {
    /// Two channels at 48 kHz with five-bit volumes, like the STAC9700 that
    /// QEMU models.
    pub fn plain(id: u32) -> Self {
        let mut chip = Self {
            reset: [0; 64],
            writable: [0; 64],
            state: IrqSafeSpinLock::new(State {
                regs: [0; 64],
                writes: Vec::new(),
            }),
        };
        for (reg, bits, value) in [
            (regs::MASTER, 0x9f1f, 0x8000),
            (regs::MASTER_MONO, 0x801f, 0x8000),
            (regs::PC_BEEP, 0x801e, 0),
            (regs::PHONE, 0x801f, 0x8008),
            (regs::MIC, 0x805f, 0x8008),
            (regs::LINE, 0x9f1f, 0x8808),
            (regs::CD, 0x9f1f, 0x8808),
            (regs::VIDEO, 0x9f1f, 0x8808),
            (regs::AUX, 0x9f1f, 0x8808),
            (regs::PCM, 0x9f1f, 0x8808),
            (regs::REC_SEL, 0x0707, 0),
            (regs::REC_GAIN, 0x8f0f, 0x8000),
            (regs::GENERAL_PURPOSE, 0xa380, 0),
            (regs::POWERDOWN, 0xff00, 0x000f),
        ] {
            chip.reset[at(reg)] = value;
            chip.writable[at(reg)] = bits;
        }
        chip.reset[at(regs::VENDOR_ID1)] = (id >> 16) as u16;
        chip.reset[at(regs::VENDOR_ID2)] = id as u16;
        chip.power_cycle()
    }

    /// Every register can be written, so nothing a patch does is lost.
    pub fn open(id: u32) -> Self {
        let mut chip = Self::plain(id);
        for reg in 0..64 {
            let fixed = [
                at(regs::RESET),
                at(regs::EXTENDED_ID),
                at(regs::VENDOR_ID1),
                at(regs::VENDOR_ID2),
                at(regs::POWERDOWN),
            ];
            if !fixed.contains(&reg) {
                chip.writable[reg] = 0xffff;
            }
        }
        chip.with(regs::EXTENDED_ID, 0x0bcf)
            .with(regs::RESET, 0x003c)
    }

    pub fn with(mut self, reg: u8, value: u16) -> Self {
        self.reset[at(reg)] = value;
        self.power_cycle()
    }

    pub fn writable(mut self, reg: u8, bits: u16) -> Self {
        self.writable[at(reg)] = bits;
        self
    }

    /// Variable rates, surround and centre, and a digital output.
    pub fn six_channels(self) -> Self {
        self.with(
            regs::EXTENDED_ID,
            ei::VRA | ei::CDAC | ei::SDAC | ei::LDAC | ei::SPDIF,
        )
        .writable(regs::EXTENDED_STATUS, 0x7c3f)
        .writable(regs::PCM_FRONT_DAC_RATE, 0xffff)
        .writable(regs::PCM_SURR_DAC_RATE, 0xffff)
        .writable(regs::PCM_LFE_DAC_RATE, 0xffff)
        .writable(regs::PCM_LR_ADC_RATE, 0xffff)
        .writable(regs::CENTER_LFE_MASTER, 0x9f9f)
        .writable(regs::SURROUND_MASTER, 0x9f9f)
        .writable(regs::SPDIF, 0xffff)
    }

    fn power_cycle(self) -> Self {
        self.lose_power();
        self
    }

    /// Every register goes back to its reset value.
    pub fn lose_power(&self) {
        self.state.lock().regs = self.reset;
    }

    pub fn registers(&self) -> [u16; 64] {
        self.state.lock().regs
    }

    pub fn get(&self, reg: u8) -> u16 {
        self.state.lock().regs[at(reg)]
    }

    pub fn take_writes(&self) -> Vec<(u8, u16)> {
        core::mem::take(&mut self.state.lock().writes)
    }
}

impl BusOps for Chip {
    fn read(&self, num: u8, reg: u8) -> u16 {
        if num != 0 {
            return 0xffff;
        }
        self.get(reg)
    }
    fn write(&self, num: u8, reg: u8, value: u16) {
        if num != 0 {
            return;
        }
        let mut s = self.state.lock();
        s.writes.push((reg, value));
        if reg == regs::RESET {
            s.regs = self.reset;
            return;
        }
        let w = self.writable[at(reg)];
        s.regs[at(reg)] = (self.reset[at(reg)] & !w) | (value & w);
    }
}
