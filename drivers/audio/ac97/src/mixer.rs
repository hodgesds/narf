// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/ac97/ac97_codec.c (snd_ac97_mixer_build and its probes)
//   (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ac97/ac97_codec.c
// Modified 2026-12-24: rewritten in Rust around a table of controls.
// Linux kernel credits: see LICENSES.md.

//! The standard mixer: probe which volumes and switches the chip has, and
//! at what resolution, and build a control for each.

use crate::codec::{flag, scap, Codec};
use crate::control::{iec958, Bits, Db, Items, Op, Template};
use crate::regs::{self, caps, ea, ei};

const DB_4BIT: Db = Db::new(-4500, 300);
const DB_5BIT: Db = Db::new(-4650, 150);
const DB_6BIT: Db = Db::new(-9450, 150);
const DB_5BIT_12DB_MAX: Db = Db::new(-3450, 150);
const DB_REC_GAIN: Db = Db::new(0, 150);

const REC_SOURCES: Items = &[
    "Mic", "CD", "Video", "Aux", "Line", "Mix", "Mix Mono", "Phone",
];
const PATHS_3D: Items = &["pre 3D", "post 3D"];
const MONO_SOURCES: Items = &["Mix", "Mic"];
const MICS: Items = &["Mic1", "Mic2"];

pub(crate) const fn single(reg: u8, shift: u8, mask: u8, invert: bool) -> Op {
    Op::Bits(Bits::single(reg, shift, mask, invert))
}

pub(crate) const fn double(reg: u8, shift: u8, rshift: u8, mask: u8, invert: bool) -> Op {
    Op::Bits(Bits::double(reg, shift, rshift, mask, invert))
}

pub(crate) const fn choice(reg: u8, shift: u8, items: Items) -> Op {
    Op::Enum {
        reg,
        shift,
        rshift: shift,
        items,
    }
}

const TONE: [Template; 2] = [
    (
        "Tone Control - Bass",
        single(regs::MASTER_TONE, 8, 15, true),
    ),
    (
        "Tone Control - Treble",
        single(regs::MASTER_TONE, 0, 15, true),
    ),
];
const TONE_YAMAHA: [Template; 2] = [
    ("Tone Control - Bass", single(regs::MASTER_TONE, 8, 7, true)),
    (
        "Tone Control - Treble",
        single(regs::MASTER_TONE, 0, 7, true),
    ),
];

/// Channel status masks and value, for any chip with a digital output.
pub(crate) const SPDIF_STATUS: [Template; 3] = [
    ("IEC958 Playback Con Mask", Op::SpdifConMask),
    ("IEC958 Playback Pro Mask", Op::SpdifProMask),
    ("IEC958 Playback Default", Op::SpdifDefault),
];
const SPDIF_STANDARD: [Template; 2] = [
    (
        "IEC958 Playback Switch",
        single(regs::EXTENDED_STATUS, 2, 1, false),
    ),
    (
        "IEC958 Playback AC97-SPSA",
        Op::Spsa(Bits::single(
            regs::EXTENDED_STATUS,
            ea::SPSA_SHIFT as u8,
            3,
            false,
        )),
    ),
];

/// The AD18xx's switch and volume pairs, by codec of the chain.
const AD_FRONT: [Template; 2] = [
    ("PCM Playback Switch", ad_pcm(0, 15, 7, 1)),
    ("PCM Playback Volume", Op::AdPcmVolume { codec: 0 }),
];
const AD_SURROUND: [Template; 2] = [
    ("Surround Playback Switch", ad_pcm(1, 15, 7, 1)),
    ("Surround Playback Volume", Op::AdPcmVolume { codec: 1 }),
];
const AD_CENTER: [Template; 2] = [
    ("Center Playback Switch", ad_pcm(2, 15, 15, 1)),
    ("Center Playback Volume", ad_pcm(2, 8, 8, 31)),
];
const AD_LFE: [Template; 2] = [
    ("LFE Playback Switch", ad_pcm(2, 7, 7, 1)),
    ("LFE Playback Volume", ad_pcm(2, 0, 0, 31)),
];

const fn ad_pcm(codec: u8, shift: u8, rshift: u8, mask: u8) -> Op {
    Op::AdPcm {
        codec,
        shift,
        rshift,
        mask,
    }
}

/// The scale of a volume with 0 dB at the top.
fn db_for(max: u8) -> Option<Db> {
    match max {
        0x0f => Some(DB_4BIT),
        0x1f => Some(DB_5BIT),
        0x3f => Some(DB_6BIT),
        _ => None,
    }
}

impl Codec {
    pub(crate) fn add_scaled(&mut self, t: Template, db: Option<Db>) {
        let at = self.add(t);
        self.controls[at].db = db;
    }

    /// Whether the bit `mask` of a volume register is, or can be, set: the
    /// chip has the volume.
    fn has_mute(&mut self, reg: u8, mask: u16) -> bool {
        if !self.valid_reg(reg) {
            return false;
        }
        let v = self.read(reg);
        if v & mask != 0 {
            return true;
        }
        self.write_cache(reg, v | mask);
        // Twice: some chips return the last write first.
        let _ = self.read(reg);
        self.read(reg) & mask != 0
    }

    /// Whether the optional volume at `reg` exists
    /// (`snd_ac97_try_volume_mix`).
    fn has_volume(&mut self, reg: u8) -> bool {
        let there = match reg {
            _ if !self.valid_reg(reg) => return false,
            regs::MASTER_TONE => return self.caps & caps::BASS_TREBLE != 0,
            regs::HEADPHONE => return self.caps & caps::HEADPHONE != 0,
            regs::REC_GAIN_MIC => return self.caps & caps::DEDICATED_MIC != 0,
            // A register that is not zero is fixed.
            regs::CONTROL_3D => {
                return self.caps & caps::TECH_3D_MASK != 0 && self.read(reg) == 0;
            }
            regs::CENTER_LFE_MASTER => self.ext_id & ei::CDAC != 0,
            regs::SURROUND_MASTER => self.ext_id & ei::SDAC != 0,
            _ => true,
        };
        there && self.has_mute(reg, regs::MUTE_MASK_MONO)
    }

    /// The largest attenuation of each half of a volume register, low half
    /// first; 0 where there is none (`check_volume_resolution`).
    fn resolution(&mut self, reg: u8) -> (u8, u8) {
        if let Some((_, v)) = self.res_table.iter().find(|(r, _)| *r == reg) {
            return (*v as u8, (*v >> 8) as u8);
        }
        let (mut lo, mut hi) = (0, 0);
        for (bit, max) in [(0x20u16, 63u8), (0x10, 31), (0x01, 15)] {
            self.write(reg, regs::MUTE_MASK_STEREO | bit | bit << 8);
            // Twice: a STAC9704 returns what was just written.
            let _ = self.read(reg);
            let v = self.read(reg);
            if lo == 0 && v & 0x7f == bit {
                lo = max;
            }
            if hi == 0 && (v >> 8) & 0x7f == bit {
                hi = max;
            }
            if lo != 0 && hi != 0 {
                break;
            }
        }
        (lo, hi)
    }

    /// Whether a bit can be changed (`snd_ac97_try_bit`). It is put back.
    pub(crate) fn try_bit(&mut self, reg: u8, bit: u8) -> bool {
        let orig = self.read(reg);
        let flipped = orig ^ 1 << bit;
        self.write(reg, flipped);
        let got = self.read(reg);
        self.write_cache(reg, orig);
        got == flipped
    }

    /// Whether one half of the centre and LFE volume has five or six bits.
    fn half_resolution(&mut self, reg: u8, shift: u8) -> u8 {
        let v = regs::MUTE_MASK_STEREO | 0x20 << shift;
        self.write(reg, v);
        if self.read(reg) == v {
            63
        } else {
            31
        }
    }

    /// A mute switch, or two when both halves have one; it starts muted.
    fn add_mute(&mut self, name: alloc::string::String, reg: u8, check_stereo: bool) {
        if !self.valid_reg(reg) {
            return;
        }
        let v = self.read(reg);
        let mut mask = regs::MUTE_MASK_MONO;
        if check_stereo || self.flags & flag::STEREO_MUTES != 0 {
            let both = v | regs::MUTE_MASK_STEREO;
            self.write(reg, both);
            if self.read(reg) == both {
                mask = regs::MUTE_MASK_STEREO;
            }
        }
        let op = if mask == regs::MUTE_MASK_STEREO {
            double(reg, 15, 7, 1, true)
        } else {
            single(reg, 15, 1, true)
        };
        self.add_named(name, op, None);
        self.write_cache(reg, v | mask);
    }

    /// A volume of one or two channels; it starts at its quietest.
    fn add_volume(&mut self, name: alloc::string::String, reg: u8, lo: u8, hi: u8) {
        if !self.valid_reg(reg) {
            return;
        }
        let op = if hi != 0 {
            double(reg, 8, 0, lo, true)
        } else {
            single(reg, 0, lo, true)
        };
        let db = if (regs::PHONE..=regs::PCM).contains(&reg) {
            Some(DB_5BIT_12DB_MAX)
        } else {
            db_for(lo)
        };
        self.add_named(name, op, db);
        let mute = self.read(reg) & regs::MUTE_MASK_STEREO;
        self.write_cache(reg, mute | u16::from(lo) | u16::from(hi) << 8);
    }

    /// A switch and a volume, as far as the chip has them.
    fn add_mix(&mut self, prefix: &str, reg: u8, check_stereo: bool) {
        if !self.valid_reg(reg) {
            return;
        }
        if self.try_bit(reg, 15) {
            self.add_mute(alloc::format!("{prefix} Switch"), reg, check_stereo);
        }
        let (lo, hi) = self.resolution(reg);
        if lo != 0 {
            self.add_volume(alloc::format!("{prefix} Volume"), reg, lo, hi);
        }
    }

    /// Build every control of an audio codec (`snd_ac97_mixer_build`).
    pub(crate) fn build_mixer(&mut self) {
        self.build_outputs();
        self.build_inputs();
        self.build_pcm();
        self.build_capture();
        self.build_general();
        match self.build.build_3d {
            Some(build) => build(self),
            None => self.build_3d(),
        }
        self.build_spdif();
        if let Some(build) = self.build.specific {
            build(self);
        }
        if self.try_bit(regs::POWERDOWN, 15) {
            let _ = self.add(("External Amplifier", single(regs::POWERDOWN, 15, 1, true)));
            if self.scaps & scap::INV_EAPD != 0 {
                let _ = self.invert_eapd();
            }
        }
    }

    fn build_outputs(&mut self) {
        if self.has_volume(regs::MASTER) {
            if self.flags & flag::HAS_NO_MASTER_VOL != 0 {
                self.add_mute("Master Playback Switch".into(), regs::MASTER, false);
            } else {
                self.add_mix("Master Playback", regs::MASTER, false);
            }
        }
        let multi = self.flags & flag::AD_MULTI != 0;
        let clfe = regs::CENTER_LFE_MASTER;
        self.set_cached(clfe, regs::MUTE_MASK_STEREO);
        let mut quiet = 0;
        if !multi && self.has_volume(clfe) {
            let max = self.half_resolution(clfe, 0);
            let _ = self.add(("Center Playback Switch", single(clfe, 7, 1, true)));
            self.add_scaled(
                ("Center Playback Volume", single(clfe, 0, max, true)),
                db_for(max),
            );
            quiet |= u16::from(max);
            self.write_cache(clfe, regs::MUTE_MASK_STEREO | quiet);
        }
        if !multi && self.ext_id & ei::LDAC != 0 && self.has_mute(clfe, 0x0080) {
            let max = self.half_resolution(clfe, 8);
            let _ = self.add(("LFE Playback Switch", single(clfe, 15, 1, true)));
            self.add_scaled(
                ("LFE Playback Volume", single(clfe, 8, max, true)),
                db_for(max),
            );
            quiet |= u16::from(max) << 8;
            self.write_cache(clfe, regs::MUTE_MASK_STEREO | quiet);
        }
        if !multi && self.has_volume(regs::SURROUND_MASTER) {
            self.add_mix("Surround Playback", regs::SURROUND_MASTER, true);
        }
        if self.has_volume(regs::HEADPHONE) {
            self.add_mix("Headphone Playback", regs::HEADPHONE, false);
        }
        if self.has_volume(regs::MASTER_MONO) {
            self.add_mix("Master Mono Playback", regs::MASTER_MONO, false);
        }
        if self.flags & flag::HAS_NO_TONE == 0 && self.has_volume(regs::MASTER_TONE) {
            let yamaha = matches!(self.id, regs::id::YMF743 | regs::id::YMF753);
            self.add_all(if yamaha { &TONE_YAMAHA } else { &TONE });
            self.write_cache(regs::MASTER_TONE, 0x0f0f);
        }
        if self.flags & flag::HAS_NO_PC_BEEP == 0
            && (self.flags & flag::HAS_PC_BEEP != 0 || self.has_volume(regs::PC_BEEP))
        {
            let _ = self.add(("Beep Playback Switch", single(regs::PC_BEEP, 15, 1, true)));
            self.add_scaled(
                ("Beep Playback Volume", single(regs::PC_BEEP, 1, 15, true)),
                Some(DB_4BIT),
            );
            let v = self.read(regs::PC_BEEP);
            self.write_cache(regs::PC_BEEP, v | regs::MUTE_MASK_MONO | 0x1e);
        }
    }

    fn build_inputs(&mut self) {
        for (prefix, reg, missing) in [
            ("Phone Playback", regs::PHONE, flag::HAS_NO_PHONE),
            ("Mic Playback", regs::MIC, flag::HAS_NO_MIC),
            ("Line Playback", regs::LINE, 0),
            ("CD Playback", regs::CD, flag::HAS_NO_CD),
            ("Video Playback", regs::VIDEO, flag::HAS_NO_VIDEO),
            ("Aux Playback", regs::AUX, flag::HAS_NO_AUX),
        ] {
            if self.flags & missing != 0 || !self.has_volume(reg) {
                continue;
            }
            self.add_mix(prefix, reg, false);
            if reg == regs::MIC {
                let _ = self.add(("Mic Boost (+20dB)", single(regs::MIC, 6, 1, false)));
            }
        }
    }

    fn build_pcm(&mut self) {
        if self.flags & flag::AD_MULTI == 0 {
            if self.flags & flag::HAS_NO_STD_PCM != 0 {
                return;
            }
            if self.flags & flag::HAS_NO_PCM_VOL != 0 {
                self.add_mute("PCM Playback Switch".into(), regs::PCM, false);
            } else {
                self.add_mix("PCM Playback", regs::PCM, false);
            }
            return;
        }
        // Up to three chained codecs share the register.
        let init = if self.flags & flag::STEREO_MUTES != 0 {
            0x9f9f
        } else {
            0x9f1f
        };
        let pair = |c: &mut Self, codec: usize, list: &[Template; 2]| {
            let _ = c.add(list[0]);
            c.add_scaled(list[1], Some(DB_5BIT));
            c.ad.pcmreg[codec] = init;
        };
        pair(self, 0, &AD_FRONT);
        if self.scaps & scap::SURROUND_DAC != 0 {
            pair(self, 1, &AD_SURROUND);
        }
        if self.scaps & scap::CENTER_LFE_DAC != 0 {
            pair(self, 2, &AD_CENTER);
            pair(self, 2, &AD_LFE);
        }
        self.write_cache(regs::PCM, init);
    }

    fn build_capture(&mut self) {
        if self.flags & flag::HAS_NO_REC_GAIN == 0 {
            let _ = self.add((
                "Capture Source",
                Op::Enum {
                    reg: regs::REC_SEL,
                    shift: 8,
                    rshift: 0,
                    items: REC_SOURCES,
                },
            ));
            if self.try_bit(regs::REC_GAIN, 15) {
                self.add_mute("Capture Switch".into(), regs::REC_GAIN, false);
            }
            self.add_scaled(
                ("Capture Volume", double(regs::REC_GAIN, 8, 0, 15, false)),
                Some(DB_REC_GAIN),
            );
            self.write_cache(regs::REC_SEL, 0);
            self.write_cache(regs::REC_GAIN, 0);
        }
        if self.has_volume(regs::REC_GAIN_MIC) {
            let _ = self.add((
                "Mic Capture Switch",
                single(regs::REC_GAIN_MIC, 15, 1, true),
            ));
            self.add_scaled(
                (
                    "Mic Capture Volume",
                    single(regs::REC_GAIN_MIC, 0, 15, false),
                ),
                Some(DB_REC_GAIN),
            );
            self.write_cache(regs::REC_GAIN_MIC, 0);
        }
    }

    fn build_general(&mut self) {
        let gp = regs::GENERAL_PURPOSE;
        if self.try_bit(gp, 15) {
            let _ = self.add(("PCM Out Path & Mute", choice(gp, 15, PATHS_3D)));
        }
        if self.caps & caps::SIM_STEREO != 0 {
            let _ = self.add(("Simulated Stereo Enhancement", single(gp, 14, 1, false)));
        }
        if self.try_bit(gp, 13) {
            let _ = self.add(("3D Control - Switch", single(gp, 13, 1, false)));
        }
        if self.caps & caps::LOUDNESS != 0 {
            let _ = self.add(("Loudness (bass boost)", single(gp, 12, 1, false)));
        }
        if self.try_bit(gp, 9) {
            let _ = self.add(("Mono Output Select", choice(gp, 9, MONO_SOURCES)));
        }
        if self.try_bit(gp, 8) {
            let _ = self.add(("Mic Select", choice(gp, 8, MICS)));
        }
        let _ = self.update_bits(gp, !regs::GP_DRSS_MASK, 0);
    }

    fn build_3d(&mut self) {
        let reg = regs::CONTROL_3D;
        if !self.has_volume(reg) {
            return;
        }
        // Some chips have three bits a field, one bit up.
        self.write(reg, 0x0707);
        let (center, depth) = if self.read(reg) == 0x0606 {
            (single(reg, 9, 7, false), single(reg, 1, 7, false))
        } else {
            (single(reg, 8, 15, false), single(reg, 0, 15, false))
        };
        let _ = self.add(("3D Control - Center", center));
        let _ = self.add(("3D Control - Depth", depth));
        self.write_cache(reg, 0);
    }

    fn build_spdif(&mut self) {
        // The ASUS P5P800-VM does not say it has the output.
        if self.subsystem == (0x1043, 0x810f) {
            self.ext_id |= ei::SPDIF;
        }
        if self.ext_id & ei::SPDIF == 0 || self.scaps & scap::NO_SPDIF != 0 {
            return;
        }
        if let Some(build) = self.build.spdif {
            build(self);
        } else {
            self.add_all(&SPDIF_STATUS);
            self.add_all(&SPDIF_STANDARD);
            if let Some(build) = self.build.post_spdif {
                build(self);
            }
            // Consumer, PCM, no copyright, no emphasis, original, 48 kHz.
            self.write_cache(regs::SPDIF, 0x2a20);
            self.rates[crate::codec::conv::SPDIF] = self.probe_spdif_rates();
        }
        self.spdif_status = iec958::DEFAULT_CONSUMER;
    }
}
