// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/ac97/ac97_pcm.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ac97/ac97_pcm.c
// Modified 2026-12-24: rewritten in Rust.
// Linux kernel credits: see LICENSES.md.

//! The link: up to four codecs, and which of them takes which slot of
//! which stream.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use crate::codec::{conv, flag, rate, scap, Codec, Error, Link};
use crate::control::{Control, Info, Value};
use crate::regs::{self, ei, slot};

pub const MAX_CODECS: usize = 4;

const FRONT: u16 = slot::PCM_LEFT | slot::PCM_RIGHT;
const SURROUND: u16 = slot::PCM_SLEFT | slot::PCM_SRIGHT;
const CENTER: u16 = slot::PCM_CENTER | slot::LFE;
/// The slots of a stereo stream at a double rate.
pub const DOUBLE_RATE_SLOTS: u16 = FRONT | SURROUND;

/// A stream the controller can move, and the slots it would like
/// (`struct ac97_pcm`).
#[derive(Copy, Clone, Debug)]
pub struct Want {
    pub capture: bool,
    /// The digital output's slots rather than the converters'.
    pub spdif: bool,
    /// No other stream may have the slots this one gets.
    pub exclusive: bool,
    pub slots: u16,
    /// The slots for a double rate; 0 for a controller without.
    pub double_slots: u16,
}

/// What a stream got.
#[derive(Copy, Clone, Debug, Default)]
pub struct Stream {
    capture: bool,
    spdif: bool,
    /// Slots by codec, at a single rate.
    by_codec: [u16; MAX_CODECS],
    /// Which slots are front, rear and centre, by codec: an index of
    /// [`rate_register`]'s table.
    layout: [u8; MAX_CODECS],
    /// The first codec takes a double rate.
    double: bool,
    /// The slots some codec takes.
    pub slots: u16,
    /// Rates every such codec takes, as [`rate`] bits.
    pub rates: u32,
    /// The slots in use, while the stream runs.
    open: u16,
}

impl Stream {
    pub fn double_rate(&self) -> bool {
        self.double
    }

    /// The slots that each codec takes at a single rate.
    pub fn slots_by_codec(&self) -> &[u16; MAX_CODECS] {
        &self.by_codec
    }

    /// The rate register behind a slot.
    fn register(&self, codec: usize, slot: u8, double: bool) -> Option<u8> {
        if self.spdif {
            return Some(regs::SPDIF);
        }
        if self.capture {
            return match slot {
                3 | 4 => Some(regs::PCM_LR_ADC_RATE),
                6 => Some(regs::PCM_MIC_ADC_RATE),
                _ => None,
            };
        }
        if double {
            return matches!(slot, 3 | 4 | 7 | 8).then_some(regs::PCM_FRONT_DAC_RATE);
        }
        rate_register(self.layout[codec], slot)
    }
}

/// The DAC behind a slot: codecs at other addresses than 0 carry the front
/// channels of their converters in other slots.
fn rate_register(layout: u8, slot: u8) -> Option<u8> {
    const F: u8 = regs::PCM_FRONT_DAC_RATE;
    const S: u8 = regs::PCM_SURR_DAC_RATE;
    const L: u8 = regs::PCM_LFE_DAC_RATE;
    // Slots 3 to 11.
    const TABLE: [[u8; 9]; 3] = [
        [F, F, 0, L, S, S, L, 0, 0],
        [0, 0, 0, S, F, F, S, L, L],
        [L, L, 0, F, 0, 0, F, S, S],
    ];
    let reg = *TABLE
        .get(usize::from(layout))?
        .get(usize::from(slot.checked_sub(3)?))?;
    (reg != 0).then_some(reg)
}

fn converter(reg: u8) -> usize {
    match reg {
        regs::PCM_FRONT_DAC_RATE => conv::FRONT_DAC,
        regs::PCM_SURR_DAC_RATE => conv::SURR_DAC,
        regs::PCM_LFE_DAC_RATE => conv::LFE_DAC,
        regs::PCM_LR_ADC_RATE => conv::ADC,
        regs::PCM_MIC_ADC_RATE => conv::MIC_ADC,
        _ => conv::SPDIF,
    }
}

fn slots_of(mask: u16) -> impl Iterator<Item = u8> {
    (3u8..12).filter(move |s| mask & 1 << s != 0)
}

/// The output slots of a codec, those its digital output can have, and its
/// layout (`get_pslots`).
fn playback_slots(c: &mut Codec) -> (u16, u16, u8) {
    let surround = c.scaps & scap::SURROUND_DAC != 0;
    let center = c.scaps & scap::CENTER_LFE_DAC != 0;
    let rev = c.ext_id & ei::REV_MASK;
    // Address mapping: automatic, or, from revision 2.2, set here.
    let mapped = rev >= ei::REV_22 || c.ext_id & ei::AMAP != 0;
    if rev >= ei::REV_22 {
        let dacs = match c.addr {
            1 | 2 => 1,
            3 => 2,
            _ => 0,
        };
        let v = c.cached(regs::EXTENDED_ID) & !ei::DACS_SLOT_MASK;
        c.write_cache(regs::EXTENDED_ID, v | dacs << ei::DACS_SLOT_SHIFT);
    }
    let third = slot::SPDIF_LEFT2 | slot::SPDIF_RIGHT2;
    let second = slot::SPDIF_LEFT1 | slot::SPDIF_RIGHT1;
    let (slots, spdif, layout) = match if mapped { c.addr } else { 0 } {
        0 => {
            let slots =
                FRONT | if surround { SURROUND } else { 0 } | if center { CENTER } else { 0 };
            let spdif = match (surround, center) {
                (false, _) => slot::SPDIF_LEFT | slot::SPDIF_RIGHT,
                (true, false) => second,
                (true, true) => third,
            };
            (slots, spdif, 0)
        }
        1 | 2 => (
            SURROUND | if surround { CENTER } else { 0 },
            if surround { third } else { second },
            1,
        ),
        _ => (CENTER, third, 2),
    };
    let has_spdif = c.ext_id & ei::SPDIF != 0;
    (slots, if has_spdif { spdif } else { 0 }, layout)
}

/// Every codec of a controller, with the streams assigned to them.
#[derive(Debug)]
pub struct Bus {
    pub link: Link,
    /// Boxed, because a bus is moved about while a card is set up.
    codecs: [Option<Box<Codec>>; MAX_CODECS],
    streams: Vec<Stream>,
    /// Slots in use by direction and codec.
    used: [[u16; MAX_CODECS]; 2],
}

/// A control: the codec, and its index there.
pub type ControlRef = (usize, usize);

impl Bus {
    pub fn new(link: Link) -> Self {
        Self {
            link,
            codecs: [const { None }; MAX_CODECS],
            streams: Vec::new(),
            used: [[0; MAX_CODECS]; 2],
        }
    }

    /// Put a codec at `at`, which need not be its number.
    pub fn insert(&mut self, at: usize, codec: Codec) {
        self.codecs[at] = Some(Box::new(codec));
    }

    pub fn codec(&self, at: usize) -> Option<&Codec> {
        self.codecs.get(at)?.as_deref()
    }

    pub fn codec_mut(&mut self, at: usize) -> Option<&mut Codec> {
        self.codecs.get_mut(at)?.as_deref_mut()
    }

    pub fn codecs(&self) -> impl Iterator<Item = &Codec> {
        self.codecs.iter().flatten().map(|c| &**c)
    }

    pub fn codecs_mut(&mut self) -> impl Iterator<Item = &mut Codec> {
        self.codecs.iter_mut().flatten().map(|c| &mut **c)
    }

    /// The board's bit clock is off by a known amount.
    pub fn set_clock(&mut self, clock: u32) {
        self.link.clock = clock;
        for c in self.codecs_mut() {
            c.link.clock = clock;
        }
    }

    // ── streams ─────────────────────────────────────────────────────

    /// Share the codecs' slots out (`snd_ac97_pcm_assign`). A stream may
    /// get fewer slots than it wants, or none.
    pub fn assign(&mut self, wants: &[Want]) {
        let mut free = [[0u16; MAX_CODECS]; 2];
        let mut spdif = [0u16; MAX_CODECS];
        let mut layout = [0u8; MAX_CODECS];
        for i in 0..MAX_CODECS {
            let Some(c) = self.codecs[i].as_mut() else {
                continue;
            };
            (free[0][i], spdif[i], layout[i]) = playback_slots(c);
            free[1][i] = FRONT | slot::MIC;
            // Codecs with a common serial input cannot both record.
            if c.scaps & scap::INDEP_SDIN == 0 {
                let before = free[1][..i].iter().fold(0, |a, s| a | s);
                free[1][i] &= !before;
            }
        }
        let mut streams: Vec<Stream> = Vec::with_capacity(wants.len());
        for want in wants {
            let stream = self.assign_one(want, &mut free, &spdif, &layout, &streams);
            streams.push(stream);
        }
        self.streams = streams;
        self.used = [[0; MAX_CODECS]; 2];
    }

    fn assign_one(
        &self,
        want: &Want,
        free: &mut [[u16; MAX_CODECS]; 2],
        spdif: &[u16; MAX_CODECS],
        layout: &[u8; MAX_CODECS],
        before: &[Stream],
    ) -> Stream {
        let dir = usize::from(want.capture);
        let mut s = Stream {
            capture: want.capture,
            spdif: want.spdif,
            ..Stream::default()
        };
        let mut rates = None;
        let mut left = want.slots;
        for i in 0..MAX_CODECS {
            let Some(codec) = self.codecs[i].as_ref().filter(|_| left != 0) else {
                continue;
            };
            let mut slots = if want.spdif && !want.capture {
                spdif[i]
            } else {
                free[dir][i]
            };
            if want.exclusive {
                slots &= left;
                for other in before.iter().filter(|o| o.capture == want.capture) {
                    slots &= !other.by_codec[i];
                }
                free[dir][i] &= !slots;
            } else {
                slots &= want.slots;
            }
            if slots == 0 {
                continue;
            }
            s.by_codec[i] = slots;
            s.layout[i] = if want.capture { 0 } else { layout[i] };
            s.slots |= slots;
            left &= !slots;
            let these = if self.link.no_vra {
                rate::R48000
            } else {
                Self::common_rates(&s, codec, i, slots, false)
            };
            rates = Some(rates.unwrap_or(u32::MAX) & these);
        }
        s.rates = rates.unwrap_or(0);
        if !want.capture && layout[0] == 0 {
            if let Some(first) = self.codecs[0].as_ref() {
                if first.flags & flag::DOUBLE_RATE != 0
                    && want.double_slots & DOUBLE_RATE_SLOTS == DOUBLE_RATE_SLOTS
                {
                    s.double = true;
                    if want.exclusive {
                        free[0][0] &= !DOUBLE_RATE_SLOTS;
                    }
                    s.rates |= if self.link.no_vra {
                        rate::R96000
                    } else {
                        Self::common_rates(&s, first, 0, DOUBLE_RATE_SLOTS, true)
                    };
                }
            }
        }
        s
    }

    /// The rates every converter behind `slots` takes (`get_rates`).
    fn common_rates(s: &Stream, codec: &Codec, i: usize, slots: u16, double: bool) -> u32 {
        const DOUBLE: u32 = rate::R64000 | rate::R88200 | rate::R96000;
        let rates = slots_of(slots).fold(u32::MAX, |rates, slot| {
            let conv = s.register(i, slot, double).map_or(conv::SPDIF, converter);
            rates & codec.rates[conv]
        });
        if double {
            rates
        } else {
            rates & !DOUBLE
        }
    }

    pub fn stream(&self, index: usize) -> Option<&Stream> {
        self.streams.get(index)
    }

    /// Take `slots` for a stream and set its converters' rate
    /// (`snd_ac97_pcm_open`). With `spdif` the digital output follows, for
    /// a stream that is on its slots too.
    pub fn open_stream(
        &mut self,
        index: usize,
        hz: u32,
        slots: u16,
        spdif: bool,
    ) -> Result<(), Error> {
        let double = hz > 48000;
        let s = *self.streams.get(index).ok_or(Error::Invalid)?;
        let dir = usize::from(s.capture);
        let mut by_codec = s.by_codec;
        if double {
            if !s.double {
                return Err(Error::Invalid);
            }
            by_codec = [DOUBLE_RATE_SLOTS, 0, 0, 0];
        }
        // Two codecs cannot send in the same slot to different places. Two
        // may be recorded from in the same slot, if the controller tells them
        // apart; only then has `assign` given it out twice.
        let taken = self.used[dir].iter().zip(&by_codec);
        let taken = taken.fold(0, |all, (used, have)| {
            all | if s.capture { used & have } else { *used }
        });
        if taken & slots != 0 {
            return Err(Error::Busy);
        }
        if by_codec.iter().fold(0, |a, b| a | b) & slots != slots {
            return Err(Error::Invalid);
        }
        if spdif {
            for c in self.codecs_mut() {
                if c.ext_id & ei::SPDIF != 0 {
                    c.set_spdif_rate(hz)?;
                }
            }
        }
        for (i, have) in by_codec.iter().enumerate() {
            let Some(codec) = self.codecs[i].as_mut() else {
                continue;
            };
            let mut done = [0u8; 9];
            for (n, slot) in slots_of(slots & have).enumerate() {
                let Some(reg) = s.register(i, slot, double) else {
                    continue;
                };
                if done.contains(&reg) {
                    continue;
                }
                done[n] = reg;
                // A converter without variable rates refuses: the stream
                // plays at the wrong speed there, as in Linux, rather than
                // not at all.
                let _ = codec.set_rate(reg, hz);
            }
            self.used[dir][i] |= slots & have;
        }
        self.streams[index].open = slots;
        Ok(())
    }

    /// Give a stream's slots back.
    pub fn close_stream(&mut self, index: usize) {
        let Some(s) = self.streams.get_mut(index) else {
            return;
        };
        let slots = core::mem::take(&mut s.open);
        for used in &mut self.used[usize::from(s.capture)] {
            *used &= !slots;
        }
    }

    // ── mixer ───────────────────────────────────────────────────────

    /// Every codec's controls. Two codecs may have the same names: Linux
    /// gives a control its codec's number as the index.
    pub fn controls(&self) -> impl Iterator<Item = (ControlRef, &Control)> {
        self.codecs.iter().enumerate().flat_map(|(c, codec)| {
            codec
                .iter()
                .flat_map(move |codec| codec.controls().iter().enumerate())
                .map(move |(i, control)| ((c, i), control))
        })
    }

    pub fn control_info(&self, (codec, index): ControlRef) -> Option<Info> {
        self.codec(codec)?.control_info(index)
    }

    pub fn get_control(&mut self, (codec, index): ControlRef) -> Result<Value, Error> {
        self.codec_mut(codec)
            .ok_or(Error::NoControl)?
            .get_control(index)
    }

    pub fn set_control(&mut self, (codec, index): ControlRef, value: Value) -> Result<bool, Error> {
        self.codec_mut(codec)
            .ok_or(Error::NoControl)?
            .set_control(index, value)
    }

    /// "AC97a:83847609 AC97a:…", for the card's component list.
    pub fn components(&self) -> String {
        let mut out = String::new();
        for c in self.codecs() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&c.component());
        }
        out
    }
}
