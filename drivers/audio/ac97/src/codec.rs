// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/ac97/ac97_codec.c (register access, snd_ac97_mixer, power
//   management) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ac97/ac97_codec.c
// - sound/pci/ac97/ac97_patch.c (ac97_update_bits_page) (GPL-2.0-or-later)
// - sound/pci/ac97/ac97_pcm.c (snd_ac97_set_rate, set_spdif_rate) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ac97/ac97_pcm.c
// Modified 2026-12-24: rewritten in Rust; modem codecs are not driven.
// Linux kernel credits: see LICENSES.md.

//! One codec: its registers and their cache, bring-up, converter rates and
//! power.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_time::Deadline;

use crate::control::{iec958, Bits, Control, Masters};
use crate::ids::{self, Entry};
use crate::patch::Build;
use crate::regs::{self, ea, ei, id, pd, sc};

/// Codec flags (`AC97_*` in `include/sound/ac97_codec.h`): what a chip does
/// differently.
pub mod flag {
    pub const HAS_PC_BEEP: u32 = 1 << 0;
    pub const AD_MULTI: u32 = 1 << 1;
    pub const CS_SPDIF: u32 = 1 << 2;
    pub const CX_SPDIF: u32 = 1 << 3;
    pub const STEREO_MUTES: u32 = 1 << 4;
    pub const DOUBLE_RATE: u32 = 1 << 5;
    pub const HAS_NO_MASTER_VOL: u32 = 1 << 6;
    pub const HAS_NO_PCM_VOL: u32 = 1 << 7;
    pub const DEFAULT_POWER_OFF: u32 = 1 << 8;
    pub const HAS_NO_REC_GAIN: u32 = 1 << 10;
    pub const HAS_NO_PHONE: u32 = 1 << 11;
    pub const HAS_NO_PC_BEEP: u32 = 1 << 12;
    pub const HAS_NO_VIDEO: u32 = 1 << 13;
    pub const HAS_NO_CD: u32 = 1 << 14;
    pub const HAS_NO_MIC: u32 = 1 << 15;
    pub const HAS_NO_TONE: u32 = 1 << 16;
    pub const HAS_NO_STD_PCM: u32 = 1 << 17;
    pub const HAS_NO_AUX: u32 = 1 << 18;
    pub const HAS_8CH: u32 = 1 << 19;
}

/// Capabilities the driver states or bring-up finds (`AC97_SCAP_*`).
pub mod scap {
    pub const AUDIO: u32 = 1 << 0;
    pub const SURROUND_DAC: u32 = 1 << 2;
    pub const CENTER_LFE_DAC: u32 = 1 << 3;
    /// Each codec has a serial input of its own.
    pub const INDEP_SDIN: u32 = 1 << 6;
    pub const INV_EAPD: u32 = 1 << 7;
    /// Only the vendor registers read back (Xbox).
    pub const DETECT_BY_VENDOR: u32 = 1 << 8;
    pub const NO_SPDIF: u32 = 1 << 9;
    pub const EAPD_LED: u32 = 1 << 10;
}

/// Sample rates as a mask: the `SNDRV_PCM_RATE_*` bits.
pub mod rate {
    pub const R5512: u32 = 1 << 0;
    pub const R8000: u32 = 1 << 1;
    pub const R11025: u32 = 1 << 2;
    pub const R16000: u32 = 1 << 3;
    pub const R22050: u32 = 1 << 4;
    pub const R32000: u32 = 1 << 5;
    pub const R44100: u32 = 1 << 6;
    pub const R48000: u32 = 1 << 7;
    pub const R64000: u32 = 1 << 8;
    pub const R88200: u32 = 1 << 9;
    pub const R96000: u32 = 1 << 10;
    /// Any rate the register holds, not only the standard ones.
    pub const CONTINUOUS: u32 = 1 << 30;
}

/// Indices of [`Codec::rates`].
pub mod conv {
    pub const FRONT_DAC: usize = 0;
    pub const SURR_DAC: usize = 1;
    pub const LFE_DAC: usize = 2;
    pub const ADC: usize = 3;
    pub const MIC_ADC: usize = 4;
    pub const SPDIF: usize = 5;
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Nothing answers at this codec address.
    NoCodec,
    /// The codec has no audio function (a modem).
    NotAudio,
    NoControl,
    ReadOnly,
    Invalid,
    /// The slots are taken by another stream.
    Busy,
}

/// How a controller reaches its codecs (`struct snd_ac97_bus_ops`).
pub trait BusOps: Send + Sync {
    /// Read register `reg` of codec `num`; all ones when it does not answer.
    fn read(&self, num: u8, reg: u8) -> u16;
    fn write(&self, num: u8, reg: u8, value: u16);
    /// Wait for a codec that was just reset, for a controller with its own
    /// way to tell. `None` probes the registers.
    fn wait(&self, _num: u8) -> Option<bool> {
        None
    }
}

/// The controller's side of the link (`struct snd_ac97_bus`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// Hertz of the bit clock's frame rate; 48000 unless the board is off.
    pub clock: u32,
    /// The controller always moves 48000 frames a second.
    pub no_vra: bool,
    /// The controller can send two frames of samples in one link frame.
    pub dra: bool,
}

impl Link {
    pub const STANDARD: Self = Self {
        clock: 48000,
        no_vra: false,
        dra: false,
    };
}

/// What the driver knows of a codec before it answers
/// (`struct snd_ac97_template`).
#[derive(Copy, Clone, Debug, Default)]
pub struct Template {
    pub num: u8,
    pub scaps: u32,
    /// The controller's PCI subsystem vendor and device.
    pub subsystem: (u16, u16),
}

/// The up to three chained codecs of an AD18xx (`spec.ad18xx`).
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct Ad18xx {
    pub unchained: [u16; 3],
    pub chained: [u16; 3],
    pub id: [u16; 3],
    pub pcmreg: [u16; 3],
    pub codec_cfg: [u16; 3],
    pub swap_mic_linein: bool,
    pub lo_as_master: bool,
}

pub struct Codec {
    ops: Arc<dyn BusOps>,
    pub num: u8,
    /// The address the codec's strapping pins give it.
    pub addr: u8,
    pub id: u32,
    pub caps: u16,
    pub ext_id: u16,
    pub flags: u32,
    pub scaps: u32,
    pub subsystem: (u16, u16),
    /// The rates each converter takes; see [`conv`].
    pub rates: [u32; 6],
    pub(crate) spdif_status: u32,
    regs: [u16; 64],
    /// Registers written, or read through the cache: those a resume restores.
    accessed: u64,
    pub(crate) link: Link,
    pub(crate) indep_surround: bool,
    pub(crate) channel_mode: u8,
    pub(crate) ad: Ad18xx,
    /// A chip variant, for the patch that needs one.
    pub(crate) dev_flags: u8,
    /// Volume resolutions that cannot be probed.
    pub(crate) res_table: &'static [(u8, u16)],
    pub(crate) build: Build,
    pub(crate) controls: Vec<Control>,
    pub(crate) masters: Masters,
    /// False from suspend to resume: writes only reach the cache.
    live: bool,
}

impl core::fmt::Debug for Codec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Codec")
            .field("num", &self.num)
            .field("id", &format_args!("{:#010x}", self.id))
            .field("controls", &self.controls.len())
            .finish_non_exhaustive()
    }
}

/// Wait at least `us` microseconds on this CPU.
pub fn delay_us(us: u64) {
    let d = Deadline::after_us(us);
    while !d.expired() {
        core::hint::spin_loop();
    }
}

/// Wait `ms` milliseconds, serving the rest of the system.
pub fn sleep_ms(ms: u64) {
    let _ = narf_scheduler::responsive_spin_until(|| false, Deadline::after_ms(ms));
}

/// Try `done` once a millisecond until it holds or `ms` have passed.
pub fn poll_ms(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let end = Deadline::after_ms(ms);
    loop {
        if done() {
            return true;
        }
        if end.expired() {
            return false;
        }
        sleep_ms(1);
    }
}

impl Codec {
    // ── registers ───────────────────────────────────────────────────

    /// Whether the chip has the register: some hang or misbehave on others
    /// (`snd_ac97_valid_reg`).
    pub(crate) fn valid_reg(&self, reg: u8) -> bool {
        match self.id {
            id::ST_AC97_ID4 if reg == regs::MASTER_TONE => false,
            id::ST_AC97_ID4 | id::ST7597 if reg == regs::CONTROL_3D || reg == 0x7a => true,
            id::ST_AC97_ID4 | id::ST7597 | id::AK4540 | id::AK4542 => {
                reg <= 0x1c || reg == 0x20 || reg == 0x26 || reg >= 0x7c
            }
            id::AD1819 | id::AD1881 | id::AD1881A => !(0x3a..=0x6e).contains(&reg),
            id::AD1885 | id::AD1886 | id::AD1886A | id::AD1887 => {
                reg == 0x5a || !(0x3c..=0x6e).contains(&reg)
            }
            id::STAC9700
            | id::STAC9704
            | id::STAC9705
            | id::STAC9708
            | id::STAC9721
            | id::STAC9744
            | id::STAC9756 => reg <= 0x3a || reg >= 0x5a,
            _ => true,
        }
    }

    fn slot(reg: u8) -> usize {
        usize::from(reg >> 1) & 63
    }

    fn touched(&self, reg: u8) -> bool {
        self.accessed & 1 << Self::slot(reg) != 0
    }

    fn touch(&mut self, reg: u8) {
        self.accessed |= 1 << Self::slot(reg);
    }

    /// The last value written, without asking the chip.
    pub(crate) fn cached(&self, reg: u8) -> u16 {
        self.regs[Self::slot(reg)]
    }

    pub(crate) fn set_cached(&mut self, reg: u8, value: u16) {
        self.regs[Self::slot(reg)] = value;
    }

    /// Write with no checks at all.
    pub(crate) fn bus_write(&mut self, reg: u8, value: u16) {
        if self.live {
            self.ops.write(self.num, reg, value);
        }
    }

    /// Write without telling the cache, for what a resume must not restore.
    pub fn write(&mut self, reg: u8, value: u16) {
        if !self.valid_reg(reg) {
            return;
        }
        // The ALC100 loses its volumes unless it is reset before each.
        if self.id & 0xffff_ff00 == id::ALC100 && (reg == regs::MASTER || reg == regs::HEADPHONE) {
            self.bus_write(regs::RESET, 0);
        }
        self.bus_write(reg, value);
    }

    pub fn read(&mut self, reg: u8) -> u16 {
        if !self.valid_reg(reg) {
            return 0;
        }
        if self.live {
            self.ops.read(self.num, reg)
        } else {
            self.cached(reg)
        }
    }

    /// The cached value, or the chip's when nothing wrote the register yet.
    pub(crate) fn read_cache(&mut self, reg: u8) -> u16 {
        if !self.touched(reg) && self.live {
            let v = self.ops.read(self.num, reg);
            self.set_cached(reg, v);
        }
        self.cached(reg)
    }

    pub fn write_cache(&mut self, reg: u8, value: u16) {
        if !self.valid_reg(reg) {
            return;
        }
        self.set_cached(reg, value);
        self.bus_write(reg, value);
        self.touch(reg);
    }

    /// Write if the value differs from the cached one; whether it did.
    pub fn update(&mut self, reg: u8, value: u16) -> bool {
        if !self.valid_reg(reg) {
            return false;
        }
        let change = self.cached(reg) != value;
        if change {
            self.set_cached(reg, value);
            self.bus_write(reg, value);
        }
        self.touch(reg);
        change
    }

    /// Change the bits in `mask`; whether they changed.
    pub fn update_bits(&mut self, reg: u8, mask: u16, value: u16) -> bool {
        if !self.valid_reg(reg) {
            return false;
        }
        let old = self.read_cache(reg);
        let new = (old & !mask) | (value & mask);
        if old != new {
            self.set_cached(reg, new);
            self.bus_write(reg, new);
        }
        self.touch(reg);
        old != new
    }

    /// Select a register page; the one that was selected.
    pub(crate) fn select_page(&mut self, page: u16) -> u16 {
        let old = self.read(regs::INT_PAGING) & regs::PAGE_MASK;
        let _ = self.update_bits(regs::INT_PAGING, regs::PAGE_MASK, page);
        old
    }

    pub(crate) fn restore_page(&mut self, page: u16) {
        let _ = self.update_bits(regs::INT_PAGING, regs::PAGE_MASK, page);
    }

    pub(crate) fn update_bits_page(&mut self, reg: u8, mask: u16, value: u16, page: u16) -> bool {
        let old = self.select_page(page);
        let changed = self.update_bits(reg, mask, value);
        self.restore_page(old);
        changed
    }

    /// The codec implements AC'97 revision 2.3, with paged registers.
    pub(crate) fn has_pages(&self) -> bool {
        self.ext_id & ei::REV_MASK >= ei::REV_23
    }

    /// Select a control's page if it has one (`snd_ac97_page_save`).
    pub(crate) fn enter_page(&mut self, b: Bits) -> Option<u16> {
        match b.page {
            Some(page) if self.has_pages() && (0x60..0x70).contains(&b.reg) => {
                Some(self.select_page(u16::from(page)))
            }
            _ => None,
        }
    }

    pub(crate) fn leave_page(&mut self, page: Option<u16>) {
        if let Some(page) = page {
            self.restore_page(page);
        }
    }

    // ── bring-up ────────────────────────────────────────────────────

    /// Reset a codec, identify it, find what it can do and build its mixer
    /// (`snd_ac97_mixer`). Everything starts muted, as in Linux.
    #[inline(never)]
    pub fn bring_up(ops: Arc<dyn BusOps>, link: Link, t: Template) -> Result<Self, Error> {
        let mut c = Self {
            ops,
            num: t.num,
            addr: t.num,
            id: 0,
            caps: 0,
            ext_id: 0,
            flags: 0,
            scaps: t.scaps,
            subsystem: t.subsystem,
            rates: [0; 6],
            spdif_status: 0,
            regs: [0; 64],
            accessed: 0,
            link,
            indep_surround: false,
            channel_mode: 0,
            ad: Ad18xx::default(),
            dev_flags: 0,
            res_table: &[],
            build: Build::GENERIC,
            controls: Vec::new(),
            masters: Masters::default(),
            live: true,
        };
        // A chip whose reset state is powered down must not be reset.
        let powered_off = |id: u32| {
            ids::lookup(ids::CODECS, id).is_some_and(|e| e.flags & flag::DEFAULT_POWER_OFF != 0)
        };
        let before = c.read_id();
        if before == 0 || before == u32::MAX || !powered_off(before) {
            c.write(regs::RESET, 0);
            c.wait_ready();
        }
        c.id = c.read_id();
        if c.scaps & scap::DETECT_BY_VENDOR == 0 && (c.id == 0 || c.id == u32::MAX) {
            return Err(Error::NoCodec);
        }
        c.flags |= ids::lookup(ids::CODECS, c.id).map_or(0, |e| e.flags);
        if c.scaps & scap::AUDIO == 0 {
            c.write_cache(regs::REC_GAIN, 0x8a06);
            if c.read(regs::REC_GAIN) & 0x7fff == 0x0a06 {
                c.scaps |= scap::AUDIO;
            }
        }
        if c.scaps & scap::AUDIO == 0 {
            return Err(Error::NotAudio);
        }
        c.caps = c.read(regs::RESET);
        c.ext_id = c.read(regs::EXTENDED_ID);
        if c.ext_id == 0xffff {
            c.ext_id = 0;
        }
        c.power_on();
        c.addr = (c.ext_id >> ei::ADDR_SHIFT) as u8;
        c.find_rates();
        c.apply_patch();
        c.build_mixer();
        c.update_power_regs();
        Ok(c)
    }

    fn read_id(&mut self) -> u32 {
        u32::from(self.read(regs::VENDOR_ID1)) << 16 | u32::from(self.read(regs::VENDOR_ID2))
    }

    /// Wait until the registers answer after a reset (`ac97_reset_wait`).
    /// A codec that never does is tried all the same.
    fn wait_ready(&mut self) {
        if let Some(ready) = self.ops.wait(self.num) {
            if !ready {
                self.note("does not respond to a reset");
            }
            return;
        }
        delay_us(50);
        let ready = poll_ms(1000, || {
            // The first reads settle the link.
            let _ = self.read(regs::RESET);
            let _ = self.read(regs::VENDOR_ID1);
            let _ = self.read(regs::VENDOR_ID2);
            if self.scaps & scap::DETECT_BY_VENDOR != 0 {
                let v = self.read(regs::VENDOR_ID1);
                return v != 0 && v != 0xffff;
            }
            // The record gain is the one volume nothing else changes.
            self.write_cache(regs::REC_GAIN, 0x8a05);
            self.read(regs::REC_GAIN) & 0x7fff == 0x0a05
        });
        if !ready {
            self.note("does not respond to a reset");
        }
    }

    fn note(&self, what: &str) {
        use core::fmt::Write as _;
        let _ = writeln!(narf_console::Writer, "  ac97: codec {} {what}", self.num);
    }

    /// Power every section up and wait for the analogue ones.
    fn power_on(&mut self) {
        self.write_cache(regs::POWERDOWN, 0);
        if self.flags & flag::DEFAULT_POWER_OFF == 0 {
            self.write_cache(regs::RESET, 0);
            delay_us(100);
            self.write_cache(regs::POWERDOWN, 0);
        }
        self.write_cache(regs::GENERAL_PURPOSE, 0);
        if !poll_ms(5000, || self.read(regs::POWERDOWN) & 0x0f == 0x0f) {
            self.note("has analogue sections that are not ready");
        }
    }

    /// Enable variable rates and find what each converter takes.
    fn find_rates(&mut self) {
        // Left and right, microphone, surround and LFE converters.
        if self.ext_id & 0x01c9 != 0 {
            let mut v = self.read(regs::EXTENDED_STATUS);
            v |= self.ext_id & (ei::CDAC | ei::SDAC | ei::LDAC);
            if !self.link.no_vra {
                v |= self.ext_id & (ei::VRA | ei::VRM);
            }
            self.write_cache(regs::EXTENDED_STATUS, v);
        }
        if self.ext_id & ei::DRA != 0 && self.link.dra {
            // Intel controllers send a double rate in slots 7 and 8; not
            // every codec takes it there.
            let _ = self.update_bits(regs::GENERAL_PURPOSE, regs::GP_DRSS_MASK, regs::GP_DRSS_78);
            if self.read(regs::GENERAL_PURPOSE) & regs::GP_DRSS_MASK == regs::GP_DRSS_78 {
                self.flags |= flag::DOUBLE_RATE;
            }
            // Away from the surround slots until a stream needs it.
            let _ = self.update_bits(regs::GENERAL_PURPOSE, regs::GP_DRSS_MASK, 0);
        }
        if self.ext_id & ei::VRA != 0 {
            self.rates[conv::FRONT_DAC] = self.probe_rates(regs::PCM_FRONT_DAC_RATE, None);
            self.rates[conv::ADC] = self.probe_rates(regs::PCM_LR_ADC_RATE, None);
        } else {
            self.rates[conv::FRONT_DAC] = rate::R48000;
            if self.flags & flag::DOUBLE_RATE != 0 {
                self.rates[conv::FRONT_DAC] |= rate::R96000;
            }
            self.rates[conv::ADC] = rate::R48000;
        }
        if self.ext_id & ei::SPDIF != 0 {
            self.rates[conv::SPDIF] = rate::R48000 | rate::R44100 | rate::R32000;
        }
        self.rates[conv::MIC_ADC] = if self.ext_id & ei::VRM != 0 {
            self.probe_rates(regs::PCM_MIC_ADC_RATE, None)
        } else {
            rate::R48000
        };
        if self.ext_id & ei::SDAC != 0 {
            self.rates[conv::SURR_DAC] =
                self.probe_rates(regs::PCM_SURR_DAC_RATE, Some(regs::PCM_FRONT_DAC_RATE));
            self.scaps |= scap::SURROUND_DAC;
        }
        if self.ext_id & ei::LDAC != 0 {
            self.rates[conv::LFE_DAC] =
                self.probe_rates(regs::PCM_LFE_DAC_RATE, Some(regs::PCM_FRONT_DAC_RATE));
            self.scaps |= scap::CENTER_LFE_DAC;
        }
    }

    /// Whether a rate register keeps `hz`. `shadow` follows it: some codecs
    /// refuse a surround rate other than the front one.
    fn takes_rate(&mut self, reg: u8, shadow: Option<u8>, hz: u32) -> bool {
        let v = (hz * self.link.clock / 48000) as u16;
        self.write_cache(reg, v);
        if let Some(shadow) = shadow {
            self.write_cache(shadow, v);
        }
        self.read(reg) == v
    }

    /// The rates one converter takes (`snd_ac97_determine_rates`).
    fn probe_rates(&mut self, reg: u8, shadow: Option<u8>) -> u32 {
        const SINGLE: [(u32, u32); 7] = [
            (8000, rate::R8000),
            (11025, rate::R11025),
            (16000, rate::R16000),
            (22050, rate::R22050),
            (32000, rate::R32000),
            (44100, rate::R44100),
            (48000, rate::R48000),
        ];
        let double = self.flags & flag::DOUBLE_RATE != 0 && reg == regs::PCM_FRONT_DAC_RATE;
        if self.link.no_vra {
            return rate::R48000 | if double { rate::R96000 } else { 0 };
        }
        let saved = self.read(reg);
        if self.ext_id & ei::DRA != 0 && reg == regs::PCM_FRONT_DAC_RATE {
            let _ = self.update_bits(regs::EXTENDED_STATUS, ea::DRA, 0);
        }
        let mut found = 0;
        if self.takes_rate(reg, shadow, 11000) {
            found |= rate::CONTINUOUS;
        }
        for (hz, bit) in SINGLE {
            if self.takes_rate(reg, shadow, hz) {
                found |= bit;
            }
        }
        if double {
            let _ = self.update_bits(regs::EXTENDED_STATUS, ea::DRA, ea::DRA);
            for (hz, bit) in [
                (64000, rate::R64000),
                (88200, rate::R88200),
                (96000, rate::R96000),
            ] {
                if self.takes_rate(reg, shadow, hz / 2) {
                    found |= bit;
                }
            }
            // Some have fixed double rates only.
            if !self.takes_rate(reg, shadow, 76100 / 2) {
                found &= !rate::CONTINUOUS;
            }
            let _ = self.update_bits(regs::EXTENDED_STATUS, ea::DRA, 0);
        }
        self.write_cache(reg, saved);
        if let Some(shadow) = shadow {
            self.write_cache(shadow, saved);
        }
        found
    }

    /// The rates the S/PDIF control register keeps.
    pub(crate) fn probe_spdif_rates(&mut self) -> u32 {
        let mut found = 0;
        for (bits, r) in [
            (sc::SPSR_44K, rate::R44100),
            (sc::SPSR_32K, rate::R32000),
            (sc::SPSR_48K, rate::R48000),
        ] {
            let _ = self.update_bits(regs::SPDIF, sc::SPSR_MASK, bits);
            if self.read(regs::SPDIF) & sc::SPSR_MASK == bits {
                found |= r;
            }
        }
        found
    }

    fn apply_patch(&mut self) {
        // The patch may correct the id, but was chosen by the first one.
        let id = self.id;
        if let Some(Entry {
            patch: Some(patch), ..
        }) = ids::lookup(ids::CODECS, id)
        {
            patch(self);
        }
    }

    /// Vendor and chip, "SigmaTel STAC9721,23" (`snd_ac97_get_name`).
    pub fn name(&self) -> String {
        ids::name(self.id)
    }

    /// The chip's name alone (`snd_ac97_get_short_name`).
    pub fn short_name(&self) -> &'static str {
        ids::short_name(self.id)
    }

    /// The card's component word, "AC97a:83847609".
    pub fn component(&self) -> String {
        alloc::format!("AC97a:{:08x}", self.id)
    }

    // ── converter rates ─────────────────────────────────────────────

    /// Set a converter's rate (`snd_ac97_set_rate`). `reg` is its rate
    /// register, or [`regs::SPDIF`] for the digital output.
    pub fn set_rate(&mut self, reg: u8, hz: u32) -> Result<(), Error> {
        let double = hz > 48000;
        if double && (self.flags & flag::DOUBLE_RATE == 0 || reg != regs::PCM_FRONT_DAC_RATE) {
            return Err(Error::Invalid);
        }
        let status = self.cached(regs::EXTENDED_STATUS);
        let fine = match reg {
            regs::PCM_MIC_ADC_RATE => status & ea::VRM != 0 || hz == 48000,
            regs::PCM_FRONT_DAC_RATE | regs::PCM_LR_ADC_RATE => {
                status & ea::VRA != 0 || hz == 48000 || hz == 96000
            }
            regs::PCM_SURR_DAC_RATE => self.scaps & scap::SURROUND_DAC != 0,
            regs::PCM_LFE_DAC_RATE => self.scaps & scap::CENTER_LFE_DAC != 0,
            regs::SPDIF => return self.set_spdif_rate(hz),
            _ => false,
        };
        if !fine {
            return Err(Error::Invalid);
        }
        let value = u16::try_from((if double { hz / 2 } else { hz }) * self.link.clock / 48000)
            .map_err(|_| Error::Invalid)?;
        let front = self.ext_id & ei::DRA != 0 && reg == regs::PCM_FRONT_DAC_RATE;
        if front {
            let _ = self.update_bits(
                regs::EXTENDED_STATUS,
                ea::DRA,
                if double { ea::DRA } else { 0 },
            );
        }
        let _ = self.update(reg, value);
        let _ = self.read(reg);
        if front {
            let _ = self.update_bits(
                regs::GENERAL_PURPOSE,
                regs::GP_DRSS_MASK,
                if double { regs::GP_DRSS_78 } else { 0 },
            );
            let _ = self.read(regs::GENERAL_PURPOSE);
        }
        Ok(())
    }

    /// Set the digital output's rate and turn it on (`set_spdif_rate`).
    pub fn set_spdif_rate(&mut self, hz: u32) -> Result<(), Error> {
        if self.ext_id & ei::SPDIF == 0 {
            return Err(Error::Invalid);
        }
        let cirrus = self.flags & flag::CS_SPDIF != 0;
        let bits = match hz {
            48000 if cirrus => Some(0),
            44100 if cirrus => Some(1 << sc::SPSR_SHIFT),
            _ if cirrus => None,
            48000 => Some(sc::SPSR_48K),
            _ if self.id == id::CM9739 => None,
            44100 => Some(sc::SPSR_44K),
            32000 => Some(sc::SPSR_32K),
            _ => None,
        };
        let Some(bits) = bits else {
            let _ = self.update_bits(regs::EXTENDED_STATUS, ea::SPDIF, 0);
            return Err(Error::Invalid);
        };
        let (reg, mask) = if cirrus {
            (regs::CSR_SPDIF, 1 << sc::SPSR_SHIFT)
        } else {
            (regs::SPDIF, sc::SPSR_MASK)
        };
        if self.read(reg) & mask != bits {
            let _ = self.update_bits(regs::EXTENDED_STATUS, ea::SPDIF, 0);
            let _ = self.update_bits(reg, mask, bits);
            let s = self.spdif_status;
            self.spdif_status = if s & iec958::PROFESSIONAL != 0 {
                (s & !iec958::PRO_FS)
                    | match hz {
                        44100 => iec958::PRO_FS_44100,
                        48000 => iec958::PRO_FS_48000,
                        _ => iec958::PRO_FS_32000,
                    }
            } else {
                (s & !(iec958::CON_FS << 24))
                    | match hz {
                        44100 => iec958::CON_FS_44100,
                        48000 => iec958::CON_FS_48000,
                        _ => iec958::CON_FS_32000,
                    } << 24
            };
        }
        let _ = self.update_bits(regs::EXTENDED_STATUS, ea::SPDIF, ea::SPDIF);
        Ok(())
    }

    // ── power ───────────────────────────────────────────────────────

    /// Clear every converter's power-down bit (`update_power_regs`).
    fn update_power_regs(&mut self) {
        if self.cached(regs::POWERDOWN) & pd::PR2 != 0 {
            let _ = self.update_bits(regs::POWERDOWN, pd::PR3, 0);
            sleep_ms(1);
            let _ = self.update_bits(regs::POWERDOWN, pd::PR2, 0);
        }
        let _ = self.update_bits(regs::POWERDOWN, pd::PR0, 0);
        let _ = self.update_bits(regs::POWERDOWN, pd::PR1, 0);
        for (cap, bits) in [
            (scap::CENTER_LFE_DAC, ea::PRI | ea::PRK),
            (scap::SURROUND_DAC, ea::PRJ),
        ] {
            let off = if self.scaps & cap != 0 { 0 } else { bits };
            let _ = self.update_bits(regs::EXTENDED_STATUS, bits, off);
        }
        let _ = self.update_bits(regs::EXTENDED_STATUS, ea::PRL, 0);
    }

    /// Mute and power down, leaving the cache as it was
    /// (`snd_ac97_powerdown`): for a suspend, and against clicks when the
    /// machine turns off. Control changes until [`Self::resume`] only reach
    /// the cache.
    pub fn suspend(&mut self) {
        if !self.live {
            return;
        }
        if let Some(suspend) = self.build.suspend {
            suspend(self);
        }
        self.write(regs::MASTER, 0x9f9f);
        self.write(regs::HEADPHONE, 0x9f9f);
        let mut ext = self.cached(regs::EXTENDED_STATUS) | ea::PRL;
        if self.scaps & scap::SURROUND_DAC != 0 {
            ext |= ea::PRJ;
        }
        if self.scaps & scap::CENTER_LFE_DAC != 0 {
            ext |= ea::PRI | ea::PRK;
        }
        self.write(regs::EXTENDED_STATUS, ext);
        // Linux starts from the extended status when the amplifier bit is a
        // LED, which powers down arbitrary sections; the register itself is
        // what was meant.
        let mut power = self.cached(regs::POWERDOWN);
        if self.scaps & scap::INV_EAPD != 0 {
            power &= !pd::EAPD;
        } else if self.scaps & scap::EAPD_LED == 0 {
            power |= pd::EAPD;
        }
        power |= pd::PR6 | pd::PR0 | pd::PR1;
        self.write(regs::POWERDOWN, power);
        delay_us(100);
        self.write(regs::POWERDOWN, power | pd::PR2);
        self.live = false;
    }

    /// Reset the chip and restore every register the driver set
    /// (`snd_ac97_resume`).
    pub fn resume(&mut self) {
        if self.live {
            return;
        }
        self.live = true;
        self.write(regs::POWERDOWN, 0);
        if self.flags & flag::DEFAULT_POWER_OFF == 0 {
            self.write(regs::RESET, 0);
            delay_us(100);
            self.write(regs::POWERDOWN, 0);
        }
        self.write(regs::GENERAL_PURPOSE, 0);
        let power = self.cached(regs::POWERDOWN);
        self.write(regs::POWERDOWN, power);
        self.bus_write(regs::MASTER, 0x8101);
        let _ = poll_ms(100, || self.read(regs::MASTER) == 0x8101);
        self.bus_write(regs::MASTER, regs::MUTE_MASK_MONO);
        if self.read(regs::MASTER) != regs::MUTE_MASK_MONO {
            sleep_ms(250);
        }
        match self.build.resume {
            Some(resume) => resume(self),
            None => {
                self.restore_status();
                self.restore_iec958();
            }
        }
    }

    /// Registers a resume restores, in order. The power register has been
    /// written already and the extended id is read-only.
    pub(crate) fn restorable(&self) -> impl Iterator<Item = u8> {
        let accessed = self.accessed;
        (2u8..0x7c)
            .step_by(2)
            .filter(|r| *r != regs::POWERDOWN && *r != regs::EXTENDED_ID)
            .filter(move |r| accessed & 1 << Self::slot(*r) != 0)
    }

    /// Write one register's cached value back, and read it to be sure the
    /// write is over.
    pub(crate) fn restore(&mut self, reg: u8) {
        let v = self.cached(reg);
        self.write(reg, v);
        let _ = self.read(reg);
    }

    /// Only registers known to exist are touched; some chips hang on others.
    pub(crate) fn restore_status(&mut self) {
        for reg in self.restorable() {
            self.restore(reg);
        }
    }

    pub(crate) fn restore_iec958(&mut self) {
        if self.ext_id & ei::SPDIF == 0 || self.cached(regs::EXTENDED_STATUS) & ea::SPDIF == 0 {
            return;
        }
        let _ = self.update_bits(regs::EXTENDED_STATUS, ea::SPDIF, 0);
        self.restore(regs::EXTENDED_STATUS);
        self.restore(if self.flags & flag::CS_SPDIF != 0 {
            regs::CSR_SPDIF
        } else {
            regs::SPDIF
        });
        let _ = self.update_bits(regs::EXTENDED_STATUS, ea::SPDIF, ea::SPDIF);
    }

    pub(crate) fn was_touched(&self, reg: u8) -> bool {
        self.touched(reg)
    }
}
