// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/ac97/ac97_patch.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ac97/ac97_patch.c
// Modified 2026-12-24: rewritten in Rust; the Wolfson chips are in
// wolfson.rs and the Si3036 modem is not driven.
// Linux kernel credits: see LICENSES.md.

//! What each vendor's chips do beyond the standard: extra controls, digital
//! output registers of their own, and jacks that are inputs or outputs.

use crate::codec::{conv, flag, rate, scap, Codec};
use crate::control::{Bits, Db, Items, Op, Template, CHANNELS_4, CHANNELS_6, CHANNELS_8};
use crate::mixer::{choice, double, single, SPDIF_STATUS};
use crate::regs::{self, ad1986, ad198x, caps, ea, ei, id};

/// Replacements for parts of the mixer build and of power management
/// (`struct snd_ac97_build_ops`).
#[derive(Copy, Clone, Debug)]
pub(crate) struct Build {
    pub build_3d: Option<fn(&mut Codec)>,
    /// Instead of the standard digital output controls.
    pub spdif: Option<fn(&mut Codec)>,
    /// After the standard digital output controls.
    pub post_spdif: Option<fn(&mut Codec)>,
    pub specific: Option<fn(&mut Codec)>,
    /// The channel mode or another input of the jack selection changed.
    pub update_jacks: Option<fn(&mut Codec)>,
    pub suspend: Option<fn(&mut Codec)>,
    /// Instead of restoring the registers.
    pub resume: Option<fn(&mut Codec)>,
}

impl Build {
    pub const GENERIC: Self = Self {
        build_3d: None,
        spdif: None,
        post_spdif: None,
        specific: None,
        update_jacks: None,
        suspend: None,
        resume: None,
    };
}

const JACK_MODE: Template = ("Surround Jack Mode", Op::SurroundJackMode);
const MODE_4CH: Template = ("Channel Mode", Op::ChannelMode { items: CHANNELS_4 });
const MODE_6CH: Template = ("Channel Mode", Op::ChannelMode { items: CHANNELS_6 });
const MODE_8CH: Template = ("Channel Mode", Op::ChannelMode { items: CHANNELS_8 });
const SPDIF_SWITCH: &str = "IEC958 Playback Switch";
const SPDIF_IN_SWITCH: &str = "IEC958 Capture Switch";
const SPDIF_SOURCE: &str = "IEC958 Playback Source";
const LINK_OR_ADC: Items = &["AC-Link", "A/D Converter"];

const fn paged(reg: u8, shift: u8, mask: u8, invert: bool) -> Op {
    Op::Bits(Bits::paged(reg, shift, mask, invert, 0))
}

/// Which outputs the jacks carry. "Shared" boards have three jacks, and
/// surround and centre then replace the line and microphone inputs.
impl Codec {
    fn surround_on(&self) -> bool {
        self.channel_mode >= 1
    }
    fn center_on(&self) -> bool {
        self.channel_mode >= 2
    }
    fn surround_shared(&self) -> bool {
        !self.indep_surround && self.surround_on()
    }
    fn center_shared(&self) -> bool {
        !self.indep_surround && self.center_on()
    }
    fn line_in_shared(&self) -> bool {
        !self.indep_surround && !self.surround_on()
    }
    fn mic_in_shared(&self) -> bool {
        !self.indep_surround && !self.center_on()
    }

    /// Set or clear all of `mask`.
    fn set_flag(&mut self, reg: u8, mask: u16, on: bool) {
        let _ = self.update_bits(reg, mask, if on { mask } else { 0 });
    }

    fn set_flag_page0(&mut self, reg: u8, mask: u16, on: bool) {
        let _ = self.update_bits_page(reg, mask, if on { mask } else { 0 }, regs::PAGE_VENDOR);
    }

    fn select_vendor_page(&mut self) {
        let _ = self.update_bits(regs::INT_PAGING, regs::PAGE_MASK, regs::PAGE_VENDOR);
    }

    fn is_board(&self, list: &[(u16, u16)]) -> bool {
        list.contains(&self.subsystem)
    }

    /// The ALC650 exchanges the surround with the centre and LFE slots, so
    /// a six channel stream is front, surround, centre instead of front,
    /// centre, surround.
    pub fn surround_slots_swapped(&self) -> bool {
        (id::ALC650..=id::ALC650F).contains(&self.id)
            && self.cached(regs::ALC650_MULTICH) & 1 << 14 != 0
    }
}

// ── Yamaha ──────────────────────────────────────────────────────────

const YMF_SOURCE: Template = (SPDIF_SOURCE, choice(regs::YMF7X3_DIT_CTRL, 1, LINK_OR_ADC));
const YMF_MUTE: Template = ("IEC958 Mute", single(regs::YMF7X3_DIT_CTRL, 2, 1, true));

fn yamaha_3d(c: &mut Codec) {
    let _ = c.add(("3D Control - Wide", single(regs::CONTROL_3D, 9, 7, false)));
    c.write_cache(regs::CONTROL_3D, 0);
    let _ = c.add(("3D Control - Speaker", Op::YmfSpeaker));
    c.write_cache(regs::YMF7X3_3D_MODE_SEL, 0x0c00);
}

pub(crate) fn yamaha_ymf743(c: &mut Codec) {
    c.build = Build {
        build_3d: Some(yamaha_3d),
        spdif: Some(|c| {
            c.add_all(&SPDIF_STATUS);
            c.add_all(&[
                (SPDIF_SWITCH, single(regs::YMF7X3_DIT_CTRL, 0, 1, false)),
                YMF_SOURCE,
                YMF_MUTE,
            ]);
            // PCM, no copyright, no emphasis, original.
            c.write_cache(regs::YMF7X3_DIT_CTRL, 0xa201);
        }),
        ..Build::GENERIC
    };
    c.caps |= caps::BASS_TREBLE | 0x04 << 10;
    c.rates[conv::SPDIF] = rate::R48000;
    // The chip has the output but does not say so.
    c.ext_id |= ei::SPDIF;
}

/// The YMF753 has the digital output on pin 43 or 48; none is selected
/// after a reset.
pub(crate) fn yamaha_ymf753(c: &mut Codec) {
    c.build = Build {
        build_3d: Some(yamaha_3d),
        post_spdif: Some(|c| {
            c.add_all(&[
                YMF_SOURCE,
                ("IEC958 Playback Output Pin", Op::YmfSpdifPin),
                YMF_MUTE,
            ]);
        }),
        ..Build::GENERIC
    };
    c.caps |= caps::BASS_TREBLE | 0x04 << 10;
}

// ── Wolfson ─────────────────────────────────────────────────────────

pub(crate) use crate::wolfson::{
    wm9703 as wolfson03, wm9703 as wolfson05, wm9704 as wolfson04, wm9711 as wolfson11,
    wm9713 as wolfson13,
};

// ── TriTech ─────────────────────────────────────────────────────────

pub(crate) fn tritech_tr28028(c: &mut Codec) {
    c.write_cache(regs::POWERDOWN, 0x0300);
    c.write_cache(regs::POWERDOWN, 0);
    c.write_cache(regs::SURROUND_MASTER, 0);
    c.write_cache(regs::SPDIF, 0);
}

// ── SigmaTel ────────────────────────────────────────────────────────

const STAC_DEPTH: &str = "3D Control Sigmatel - Depth";

fn stac9700_3d(c: &mut Codec) {
    let _ = c.add((STAC_DEPTH, single(regs::CONTROL_3D, 2, 3, false)));
    c.write_cache(regs::CONTROL_3D, 0);
}

fn stac97xx_specific(c: &mut Codec) {
    let v = c.read(regs::SIGMATEL_ANALOG) & !0x0003;
    c.write_cache(regs::SIGMATEL_ANALOG, v);
    for (name, reg, bit) in [
        ("Sigmatel DAC 6dB Attenuate", regs::SIGMATEL_ANALOG, 1),
        ("Sigmatel ADC 6dB Attenuate", regs::SIGMATEL_ANALOG, 0),
        (
            "Sigmatel 4-Speaker Stereo Playback Switch",
            regs::SIGMATEL_DAC2INVERT,
            2,
        ),
        (
            "Surround Phase Inversion Playback Switch",
            regs::SIGMATEL_DAC2INVERT,
            3,
        ),
    ] {
        if c.try_bit(reg, bit) {
            let _ = c.add((name, single(reg, bit, 1, false)));
        }
    }
}

const STAC9700: Build = Build {
    build_3d: Some(stac9700_3d),
    specific: Some(stac97xx_specific),
    ..Build::GENERIC
};

pub(crate) fn sigmatel_stac9700(c: &mut Codec) {
    c.build = STAC9700;
}

pub(crate) fn sigmatel_stac9708(c: &mut Codec) {
    c.build = Build {
        build_3d: Some(|c| {
            c.add_all(&[
                (STAC_DEPTH, single(regs::CONTROL_3D, 0, 3, false)),
                (
                    "3D Control Sigmatel - Rear Depth",
                    single(regs::CONTROL_3D, 2, 3, false),
                ),
            ]);
            c.write_cache(regs::CONTROL_3D, 0);
        }),
        specific: Some(|c| {
            // The bit can be written, but does nothing.
            c.remove("PCM Out Path & Mute");
            c.rename_pair("Headphone Playback", "Sigmatel Surround Playback");
            let _ = c.add(("Sigmatel Output Bias Switch", Op::StacBias));
            stac97xx_specific(c);
        }),
        ..Build::GENERIC
    };
    // The surround output is where the headphone one would be.
    c.caps |= caps::HEADPHONE;
    let bias = c.read(regs::SIGMATEL_BIAS2) & 0x8000;
    let analog = c.read(regs::SIGMATEL_ANALOG);
    match (bias, analog) {
        (0, 0) => {
            c.write_cache(regs::SIGMATEL_CIC1, 0xabba);
            c.write_cache(regs::SIGMATEL_CIC2, 0x1000);
            c.write_cache(regs::SIGMATEL_BIAS1, 0xabba);
            c.write_cache(regs::SIGMATEL_BIAS2, 0x0007);
        }
        (0x8000, 0) => {
            c.write_cache(regs::SIGMATEL_CIC1, 0xabba);
            c.write_cache(regs::SIGMATEL_CIC2, 0x1001);
            c.write_cache(regs::SIGMATEL_DAC2INVERT, 0x0008);
        }
        _ => {}
    }
    c.write_cache(regs::SIGMATEL_MULTICHN, 0);
}

fn stac_bias(c: &mut Codec, cic2: u16) {
    c.write_cache(regs::SIGMATEL_CIC1, 0xabba);
    c.write_cache(regs::SIGMATEL_CIC2, cic2);
    c.write_cache(regs::SIGMATEL_BIAS1, 0xabba);
    c.write_cache(regs::SIGMATEL_BIAS2, 0x0002);
}

pub(crate) fn sigmatel_stac9721(c: &mut Codec) {
    c.build = STAC9700;
    if c.read(regs::SIGMATEL_ANALOG) == 0 {
        stac_bias(c, 0x4000);
    }
    c.write_cache(regs::SIGMATEL_MULTICHN, 0);
}

pub(crate) fn sigmatel_stac9744(c: &mut Codec) {
    c.build = STAC9700;
    stac_bias(c, 0);
    c.write_cache(regs::SIGMATEL_MULTICHN, 0);
}

pub(crate) use self::sigmatel_stac9744 as sigmatel_stac9756;

const STAC_INPUTS: Items = &[
    "Mic2 Jack",
    "Mic1 Jack",
    "Line In Jack",
    "Front Jack",
    "Rear Jack",
    "Center/LFE Jack",
    "Mute",
];
const STAC_AMP: Items = &["None", "Front Jack", "Rear Jack"];

const fn stac_select(reg: u8, shift: u8, mask: u8, items: Items) -> Op {
    Op::PagedEnum {
        reg,
        shift,
        mask,
        items,
    }
}

const STAC9758_CONTROLS: [Template; 10] = [
    ("Mic1 Jack", Op::StacOutputJack { shift: 1 }),
    ("LineIn Jack", Op::StacOutputJack { shift: 4 }),
    ("Front Jack", Op::StacOutputJack { shift: 7 }),
    ("Rear Jack", Op::StacOutputJack { shift: 10 }),
    ("Center/LFE Jack", Op::StacOutputJack { shift: 13 }),
    (
        "Mic Input Source",
        stac_select(regs::SIGMATEL_INSEL, 0, 7, STAC_INPUTS),
    ),
    (
        "Line Input Source",
        stac_select(regs::SIGMATEL_INSEL, 8, 7, STAC_INPUTS),
    ),
    (
        "Headphone Amp",
        stac_select(regs::SIGMATEL_IOMISC, 0, 3, STAC_AMP),
    ),
    (
        "Exchange Center/LFE",
        single(regs::SIGMATEL_IOMISC, 4, 1, false),
    ),
    (
        "Headphone +3dB Boost",
        single(regs::SIGMATEL_IOMISC, 8, 1, false),
    ),
];

pub(crate) fn sigmatel_stac9758(c: &mut Codec) {
    c.build = Build {
        build_3d: Some(stac9700_3d),
        specific: Some(|c| {
            stac97xx_specific(c);
            c.add_all(&STAC9758_CONTROLS);
            // DAC A goes to the front jack, and DAC B to the mixer.
            c.rename_pair("Headphone Playback", "Front Playback");
            c.rename_pair("Video Playback", "Surround Mix Playback");
        }),
        ..Build::GENERIC
    };
    // The cache holds page 0.
    c.select_vendor_page();
    // The Gateway M675 has its speakers on other pins.
    let [outsel, iomisc, insel, various] = if c.subsystem == (0x107b, 0x0601) {
        [0xfc70, 0x2102, 0x0203, 0x0041]
    } else {
        [0xd794, 0x2001, 0x0201, 0x0040]
    };
    c.write_cache(regs::SIGMATEL_OUTSEL, outsel);
    c.write_cache(regs::SIGMATEL_IOMISC, iomisc);
    c.write_cache(regs::SIGMATEL_INSEL, insel);
    c.write_cache(regs::SIGMATEL_VARIOUS, various);
    c.flags |= flag::STEREO_MUTES;
}

// ── Cirrus Logic ────────────────────────────────────────────────────

/// These chips have a digital output they do not announce, with a control
/// register at 0x68 that is not laid out as the standard's: bit 15 enables
/// it, bit 14 is "valid", and the only rates are 48 kHz (0) and 44.1 (1).
pub(crate) fn cirrus_spdif(c: &mut Codec) {
    c.build = Build {
        spdif: Some(|c| {
            c.add_all(&SPDIF_STATUS);
            let _ = c.add((SPDIF_SWITCH, single(regs::CSR_SPDIF, 15, 1, false)));
            if c.id & id::CS_MASK == id::CS4205 {
                let _ = c.add((
                    "IEC958 Playback AC97-SPSA",
                    single(regs::CSR_ACMODE, 0, 3, false),
                ));
            }
            // Consumer, PCM, no copyright, no emphasis, original, 48 kHz.
            c.write_cache(regs::CSR_SPDIF, 0x0a20);
        }),
        ..Build::GENERIC
    };
    c.flags |= flag::CS_SPDIF;
    c.rates[conv::SPDIF] = rate::R44100 | rate::R48000;
    c.ext_id |= ei::SPDIF;
    c.write_cache(regs::CSR_ACMODE, 0x0080);
}

pub(crate) fn cirrus_cs4299(c: &mut Codec) {
    // It has the beep input, but the probe does not find it.
    c.flags |= flag::HAS_PC_BEEP;
    cirrus_spdif(c);
}

// ── Conexant ────────────────────────────────────────────────────────

pub(crate) fn conexant(c: &mut Codec) {
    c.build = Build {
        spdif: Some(|c| {
            c.add_all(&SPDIF_STATUS);
            let _ = c.add((SPDIF_SWITCH, single(regs::CXR_AUDIO_MISC, 3, 1, false)));
            let v = c.read(regs::CXR_AUDIO_MISC)
                & !(regs::CXR_SPDIFEN | regs::CXR_COPYRGT | regs::CXR_SPDIF_MASK);
            c.write_cache(regs::CXR_AUDIO_MISC, v);
        }),
        ..Build::GENERIC
    };
    c.flags |= flag::CX_SPDIF;
    c.ext_id |= ei::SPDIF;
    c.rates[conv::SPDIF] = rate::R48000;
}

pub(crate) fn cx20551(c: &mut Codec) {
    let _ = c.update_bits(regs::CXR_AUDIO_MISC, 1, 1);
}

// ── Analog Devices ──────────────────────────────────────────────────

/// All three chained codecs take a write.
const AD_ALL: u16 = 0x7000;

pub(crate) fn ad1819(c: &mut Codec) {
    let v = c.read(regs::AD_SERIAL_CFG);
    c.write_cache(regs::AD_SERIAL_CFG, v | AD_ALL);
    c.res_table = &[
        (regs::PHONE, 0x9f1f),
        (regs::MIC, 0x9f1f),
        (regs::LINE, 0x9f1f),
        (regs::CD, 0x9f1f),
        (regs::VIDEO, 0x9f1f),
        (regs::AUX, 0x9f1f),
        (regs::PCM, 0x9f1f),
    ];
}

/// The select bit of the front, surround and centre codec.
const AD_SELECT: [u16; 3] = [1 << 12, 1 << 14, 1 << 13];

fn is_ad18xx(id2: u16) -> bool {
    id2 & 0xff40 == 0x5340
}

fn ad1881_unchained(c: &mut Codec, i: usize) {
    let _ = c.update_bits(regs::AD_SERIAL_CFG, AD_ALL, AD_SELECT[i]);
    c.write_cache(regs::AD_CODEC_CFG, 0);
    let id2 = c.read(regs::VENDOR_ID2);
    if is_ad18xx(id2) {
        c.ad.unchained[i] = AD_SELECT[i];
        c.ad.id[i] = id2;
        c.ad.codec_cfg[i] = 0;
    }
}

fn ad1881_chained_one(c: &mut Codec, i: usize, bits: u16) -> bool {
    let _ = c.update_bits(regs::AD_SERIAL_CFG, AD_ALL, AD_SELECT[i]);
    // Bit 2 passes the serial input on.
    c.write_cache(regs::AD_CODEC_CFG, 0x0004);
    let id2 = c.read(regs::VENDOR_ID2);
    if !is_ad18xx(id2) {
        return false;
    }
    if bits != 0 {
        c.write_cache(regs::AD_CODEC_CFG, bits);
    }
    c.ad.chained[i] = AD_SELECT[i];
    c.ad.id[i] = id2;
    c.ad.codec_cfg[i] = if bits != 0 { bits } else { 0x0004 };
    true
}

/// Look for codecs behind the one at `head`.
fn ad1881_chained(c: &mut Codec, head: usize, behind: [usize; 2]) {
    let missing = |c: &Codec, i: usize| c.ad.unchained[i] | c.ad.chained[i] == 0;
    let [a, b] = behind;
    let (look_a, look_b) = (missing(c, a), missing(c, b));
    if !look_a && !look_b {
        return;
    }
    let select = c.ad.unchained[head];
    let _ = c.update_bits(regs::AD_SERIAL_CFG, AD_ALL, select);
    c.write_cache(regs::AD_CODEC_CFG, 0x0002);
    c.ad.codec_cfg[head] = 0x0002;
    match (look_a, look_b) {
        (true, true) => {
            if ad1881_chained_one(c, a, 0x0006) {
                let _ = ad1881_chained_one(c, b, 0);
            } else if ad1881_chained_one(c, b, 0x0006) {
                let _ = ad1881_chained_one(c, a, 0);
            }
        }
        (true, false) => {
            let _ = ad1881_chained_one(c, a, 0);
        }
        _ => {
            let _ = ad1881_chained_one(c, b, 0);
        }
    }
}

const AD1881: Build = Build {
    resume: Some(ad18xx_resume),
    ..Build::GENERIC
};

/// Find up to three codecs that share one address, for front, surround and
/// centre with LFE.
pub(crate) fn ad1881(c: &mut Codec) {
    let v = c.read(regs::AD_SERIAL_CFG);
    c.write_cache(regs::AD_SERIAL_CFG, v);
    for i in 0..3 {
        ad1881_unchained(c, i);
    }
    if c.ad.unchained != [0; 3] {
        for (head, behind) in [(0, [2, 1]), (1, [0, 2]), (2, [0, 1])] {
            if c.ad.unchained[head] != 0 {
                ad1881_chained(c, head, behind);
            }
        }
        if c.ad.id[1] != 0 {
            c.flags |= flag::AD_MULTI;
            c.scaps |= scap::SURROUND_DAC;
        }
        if c.ad.id[2] != 0 {
            c.flags |= flag::AD_MULTI;
            c.scaps |= scap::CENTER_LFE_DAC;
        }
    }
    let _ = c.update_bits(regs::AD_SERIAL_CFG, AD_ALL, AD_ALL);
    if c.ad.id.iter().filter(|id| **id != 0).count() == 1 {
        c.write_cache(regs::AD_CODEC_CFG, 0);
        c.ad.codec_cfg = [0; 3];
    }
    // An AD1886 with an AD1885 answers differently from here on.
    c.ext_id = c.read(regs::EXTENDED_ID);
    if c.ad.id[0] != 0 {
        c.id = (c.id & 0xffff_0000) | u32::from(c.ad.id[0]);
    }
    c.build = AD1881;
}

fn ad_select(c: &mut Codec, i: usize) {
    let select = c.ad.unchained[i] | c.ad.chained[i];
    let _ = c.update_bits(regs::AD_SERIAL_CFG, AD_ALL, select);
}

fn ad18xx_resume(c: &mut Codec) {
    for reg in [regs::AD_MISC, regs::AD_SERIAL_CFG, regs::AD_JACK_SPDIF] {
        if c.was_touched(reg) {
            c.restore(reg);
        }
    }
    if c.flags & flag::AD_MULTI == 0 {
        c.restore_status();
        c.restore_iec958();
        return;
    }
    let present: [bool; 3] = c.ad.id.map(|id| id != 0);
    for i in (0..3).filter(|i| present[*i]) {
        ad_select(c, i);
        let cfg = c.ad.codec_cfg[i];
        c.bus_write(regs::AD_CODEC_CFG, cfg);
    }
    let _ = c.update_bits(regs::AD_SERIAL_CFG, AD_ALL, AD_ALL);
    for reg in c.restorable() {
        match reg {
            regs::PCM => {
                for i in (0..3).filter(|i| present[*i]) {
                    ad_select(c, i);
                    let v = c.ad.pcmreg[i];
                    c.bus_write(regs::PCM, v);
                }
                let _ = c.update_bits(regs::AD_SERIAL_CFG, AD_ALL, AD_ALL);
            }
            regs::AD_TEST | regs::AD_CODEC_CFG | regs::AD_SERIAL_CFG => {}
            _ => c.restore(reg),
        }
    }
    c.restore_iec958();
}

const HEADPHONE_6DB: Db = Db::new(-8850, 150);

pub(crate) fn ad1885(c: &mut Codec) {
    ad1881(c);
    // The line output of an Intel D815EEA is the headphone output.
    c.write_cache(regs::AD_MISC, 0x0404);
    c.build = Build {
        specific: Some(|c| {
            c.add_all(&[
                ("Digital Mono Direct", single(regs::AD_MISC, 11, 1, false)),
                ("Low Power Mixer", single(regs::AD_MISC, 14, 1, false)),
                ("Zero Fill DAC", single(regs::AD_MISC, 15, 1, false)),
                (
                    "Headphone Jack Sense",
                    single(regs::AD_JACK_SPDIF, 9, 1, true),
                ),
                ("Line Jack Sense", single(regs::AD_JACK_SPDIF, 8, 1, true)),
            ]);
            c.rescale("Headphone Playback Volume", HEADPHONE_6DB);
        }),
        ..AD1881
    };
}

pub(crate) fn ad1886(c: &mut Codec) {
    ad1881(c);
    // The jack sense is set wrong on a Presario 700.
    c.write_cache(regs::AD_JACK_SPDIF, 0x0010);
    c.build = Build {
        specific: Some(|c| c.rescale("Headphone Playback Volume", HEADPHONE_6DB)),
        ..AD1881
    };
}

fn ad198x_post_spdif(c: &mut Codec) {
    let _ = c.add((SPDIF_SOURCE, choice(regs::AD_SERIAL_CFG, 2, LINK_OR_ADC)));
}

const AD1981_JACK_SENSE: [Template; 2] = [
    (
        "Headphone Jack Sense",
        single(regs::AD_JACK_SPDIF, 11, 1, false),
    ),
    ("Line Jack Sense", single(regs::AD_JACK_SPDIF, 12, 1, false)),
];
const STEREO_MIC: Template = ("Stereo Mic", single(regs::AD_MISC, 6, 1, false));

/// Boards without the jack sense switches of the AD1981.
const AD1981_NO_JACKS: &[(u16, u16)] = &[
    (0x1014, 0x0523), // ThinkPad R40
    (0x1014, 0x0534), // ThinkPad X31
    (0x1014, 0x0537), // ThinkPad T41p
    (0x1014, 0x053e), // ThinkPad R40e
    (0x1014, 0x0554), // ThinkPad T42p, R50p
    (0x1014, 0x0567), // ThinkPad T43p
    (0x1014, 0x0581), // ThinkPad X41
    (0x1028, 0x0160), // Dell Dimension 2400
    (0x1043, 0x80b0), // ASUS A7V8X-MX
    (0x1179, 0x0241), // Toshiba Satellite A15
    (0x1179, 0xff10), // Toshiba P500
    (0x144d, 0xc01a), // Samsung NP-X20
];

/// Boards whose headphone jack turns the speakers off.
const AD1981_HP_SENSE: &[(u16, u16)] = &[
    (0x0e11, 0x005a), // HP nc4000, nc4010
    (0x103c, 0x0890), // HP nc6000
    (0x103c, 0x0938), // HP nc4220
    (0x103c, 0x099c), // HP nx6110
    (0x103c, 0x0944), // HP nc6220
    (0x103c, 0x0934), // HP nc8220
    (0x103c, 0x006d), // HP nx9105
    (0x103c, 0x300d), // HP Compaq dc5100
    (0x1734, 0x0088), // FSC Scenic-W
];

fn ad1981_common(c: &mut Codec) {
    ad1881(c);
    c.set_flag(regs::AD_MISC, ad198x::MSPLT, true);
    c.flags |= flag::STEREO_MUTES;
    if c.is_board(AD1981_HP_SENSE) {
        c.set_flag(regs::AD_JACK_SPDIF, 1 << 11, true);
    }
}

fn ad1981_jacks(c: &mut Codec) {
    if !c.is_board(AD1981_NO_JACKS) {
        c.add_all(&AD1981_JACK_SENSE);
    }
}

pub(crate) fn ad1981a(c: &mut Codec) {
    ad1981_common(c);
    c.build = Build {
        post_spdif: Some(ad198x_post_spdif),
        specific: Some(ad1981_jacks),
        ..AD1881
    };
}

pub(crate) fn ad1981b(c: &mut Codec) {
    ad1981_common(c);
    c.build = Build {
        post_spdif: Some(ad198x_post_spdif),
        specific: Some(|c| {
            let _ = c.add(STEREO_MIC);
            ad1981_jacks(c);
        }),
        ..AD1881
    };
}

const EXCHANGE_FRONT: &str = "Exchange Front/Surround";
const SPREAD: &str = "Spread Front to Surround and Center/LFE";
const HIGH_PASS: Template = (
    "High Pass Filter Enable",
    single(regs::AD_TEST2, 12, 1, true),
);
const HP_SENSE_10: Template = (
    "Headphone Jack Sense",
    single(regs::AD_JACK_SPDIF, 10, 1, false),
);
const LINE_SENSE_12: Template = ("Line Jack Sense", single(regs::AD_JACK_SPDIF, 12, 1, false));

fn ad1888_specific(c: &mut Codec) {
    if !c.ad.lo_as_master {
        // The front jack is on the headphone output.
        c.rename_pair("Master Playback", "Master Surround Playback");
        c.rename_pair("Headphone Playback", "Master Playback");
    }
    c.add_all(&[
        (EXCHANGE_FRONT, Op::AdLineHeadphoneSwap),
        ("V_REFOUT Enable", single(regs::AD_MISC, 2, 1, true)),
        HIGH_PASS,
        (SPREAD, single(regs::AD_MISC, 7, 1, false)),
        ("Downmix", Op::AdDownmix),
        JACK_MODE,
        MODE_6CH,
        HP_SENSE_10,
        LINE_SENSE_12,
    ]);
}

fn ad1888_update_jacks(c: &mut Codec) {
    let mut v = 0;
    // Turn an output off when its jack is an input.
    if !c.ad.lo_as_master && c.line_in_shared() {
        v |= ad198x::LODIS;
    }
    if c.mic_in_shared() {
        v |= ad198x::CLDIS;
    }
    let _ = c.update_bits(regs::AD_MISC, ad198x::LODIS | ad198x::CLDIS, v);
}

pub(crate) fn ad1888(c: &mut Codec) {
    ad1881(c);
    c.build = Build {
        post_spdif: Some(ad198x_post_spdif),
        specific: Some(ad1888_specific),
        update_jacks: Some(ad1888_update_jacks),
        resume: Some(|c| {
            ad18xx_resume(c);
            c.write_cache(regs::CODEC_CLASS_REV, 0x8080);
        }),
        ..Build::GENERIC
    };
    // The ASUS A9T uses the line output as one.
    c.ad.lo_as_master = c.subsystem == (0x1043, 0x1193);
    let mut misc = c.read(regs::AD_MISC) | ad198x::MSPLT | ad198x::AC97NC;
    if !c.ad.lo_as_master {
        misc |= ad198x::LOSEL | ad198x::HPSEL;
    }
    c.write_cache(regs::AD_MISC, misc);
    c.flags |= flag::STEREO_MUTES;
}

pub(crate) fn ad1980(c: &mut Codec) {
    ad1888(c);
    c.build = Build {
        specific: Some(|c| {
            ad1888_specific(c);
            let _ = c.add(STEREO_MIC);
        }),
        resume: Some(ad18xx_resume),
        ..c.build
    };
}

fn ad1985_update_jacks(c: &mut Codec) {
    ad1888_update_jacks(c);
    let mic = c.mic_in_shared();
    c.set_flag(regs::AD_SERIAL_CFG, 1 << 9, mic);
}

pub(crate) fn ad1985(c: &mut Codec) {
    ad1881(c);
    c.build = Build {
        post_spdif: Some(ad198x_post_spdif),
        specific: Some(|c| {
            c.rename_pair("Master Playback", "Master Surround Playback");
            c.rename_pair("Headphone Playback", "Master Playback");
            c.add_all(&[
                STEREO_MIC,
                (
                    "Exchange Center/LFE",
                    single(regs::AD_SERIAL_CFG, 3, 1, false),
                ),
                (EXCHANGE_FRONT, Op::AdLineHeadphoneSwap),
                HIGH_PASS,
                (SPREAD, single(regs::AD_MISC, 7, 1, false)),
                ("Downmix", Op::AdDownmix),
                ("V_REFOUT", Op::Ad1985Vref),
                JACK_MODE,
                MODE_6CH,
                HP_SENSE_10,
                LINE_SENSE_12,
            ]);
        }),
        update_jacks: Some(ad1985_update_jacks),
        ..AD1881
    };
    let misc = c.read(regs::AD_MISC);
    c.write_cache(
        regs::AD_MISC,
        misc | ad198x::LOSEL | ad198x::HPSEL | ad198x::MSPLT | ad198x::AC97NC,
    );
    c.flags |= flag::STEREO_MUTES;
    ad1985_update_jacks(c);
    // Revision 3 of the chip leaves the specification's revision empty.
    c.ext_id = (c.ext_id & !ei::REV_MASK) | ei::REV_23;
}

fn ad1986_update_jacks(c: &mut Codec) {
    let swapped = c.ad.swap_mic_linein;
    let mut misc = 0;
    if !c.surround_on() {
        misc |= ad1986::SODIS;
    }
    if !c.center_on() {
        misc |= ad1986::CLDIS;
    }
    if c.line_in_shared() {
        misc |= ad1986::LISEL_SURR;
    } else if swapped {
        misc |= ad1986::LISEL_MIC;
    }
    let _ = c.update_bits(
        regs::AD_MISC,
        ad1986::SODIS | ad1986::CLDIS | ad1986::LISEL_MASK,
        misc,
    );
    let mic = if c.mic_in_shared() {
        ad1986::OMS_C
    } else if swapped {
        ad1986::OMS_L
    } else {
        ad1986::OMS_M
    };
    let _ = c.update_bits(regs::AD_SERIAL_CFG, ad1986::OMS_MASK, mic);
}

pub(crate) fn ad1986(c: &mut Codec) {
    ad1881(c);
    c.build = Build {
        post_spdif: Some(ad198x_post_spdif),
        specific: Some(|c| {
            c.add_all(&[
                STEREO_MIC,
                (
                    "Exchange Center/LFE",
                    single(regs::AD_SERIAL_CFG, 3, 1, false),
                ),
                (EXCHANGE_FRONT, Op::Ad1986LineSurroundSwap),
                ("Exchange Mic/Line In", Op::Ad1986MicLineSwap),
                (SPREAD, Op::Ad1986Spread),
                ("Downmix", Op::AdDownmix),
                ("V_REFOUT", Op::Ad1986Vref),
                JACK_MODE,
                MODE_6CH,
                HP_SENSE_10,
                LINE_SENSE_12,
            ]);
        }),
        update_jacks: Some(ad1986_update_jacks),
        ..AD1881
    };
    c.flags |= flag::STEREO_MUTES;
    ad1986_update_jacks(c);
}

// ── Realtek ─────────────────────────────────────────────────────────

/// Pin 37 is the mono output.
pub(crate) fn alc203(c: &mut Codec) {
    c.set_flag(regs::ALC650_CLOCK, 0x400, true);
}

fn alc650_update_jacks(c: &mut Codec) {
    let shared = c.surround_shared();
    c.set_flag(regs::ALC650_MULTICH, 1 << 9, shared);
    // The microphone jack as centre: no bias voltage, and GPIO 0 low.
    let shared = c.center_shared();
    c.set_flag(regs::ALC650_CLOCK, 1 << 12, shared);
    c.set_flag(regs::ALC650_MULTICH, 1 << 10, shared);
    c.set_flag(regs::ALC650_GPIO_STATUS, 0x100, !shared);
}

pub(crate) fn alc650(c: &mut Codec) {
    c.build = Build {
        specific: Some(|c| {
            c.add_all(&[
                ("Duplicate Front", single(regs::ALC650_MULTICH, 0, 1, false)),
                (
                    "Surround Down Mix",
                    single(regs::ALC650_MULTICH, 1, 1, false),
                ),
                (
                    "Center/LFE Down Mix",
                    single(regs::ALC650_MULTICH, 2, 1, false),
                ),
                (
                    "Exchange Center/LFE",
                    single(regs::ALC650_MULTICH, 3, 1, false),
                ),
                (
                    "Swap Surround Slot",
                    single(regs::ALC650_MULTICH, 14, 1, false),
                ),
                JACK_MODE,
                MODE_6CH,
            ]);
            if c.ext_id & ei::SPDIF != 0 {
                c.add_all(&[
                    (SPDIF_IN_SWITCH, single(regs::ALC650_MULTICH, 11, 1, false)),
                    (
                        "Analog to IEC958 Output",
                        single(regs::ALC650_MULTICH, 12, 1, false),
                    ),
                ]);
            }
            if c.id != id::ALC650F {
                c.rescale("Master Playback Volume", Db::new(-4350, 150));
            }
        }),
        update_jacks: Some(alc650_update_jacks),
        ..Build::GENERIC
    };
    c.id = match c.read(regs::ALC650_REVISION) & 0x3f {
        0..=2 => id::ALC650,
        3..=0x0f => id::ALC650D,
        0x10..=0x1f => id::ALC650E,
        0x20..=0x2f => id::ALC650F,
        _ => c.id,
    };
    let e_or_f = matches!(c.id, id::ALC650E | id::ALC650F);
    c.dev_flags = u8::from(e_or_f);
    // Bit 15 lets the GPIO and clock registers be written.
    let v = c.read(regs::ALC650_GPIO_STATUS);
    c.write_cache(regs::ALC650_GPIO_STATUS, v | 0x8000);
    // A digital input on pin 47 from revision E, unless the pin is the
    // amplifier's, as on the ASUS A6KM.
    let v = c.read(regs::ALC650_CLOCK);
    let v = if e_or_f && c.subsystem != (0x1043, 0x1103) {
        v | 0x03
    } else {
        v & !0x03
    };
    c.write_cache(regs::ALC650_CLOCK, v);
    // Slots 3, 4, 7, 8, 6, 9; every other route off.
    c.write_cache(regs::ALC650_MULTICH, 0);
    // GPIO 0 is an output, high for the microphone's bias voltage.
    let v = c.read(regs::ALC650_GPIO_SETUP);
    c.write_cache(regs::ALC650_GPIO_SETUP, v | 0x01);
    let v = c.read(regs::ALC650_GPIO_STATUS);
    c.write_cache(regs::ALC650_GPIO_STATUS, (v | 0x100) & !0x10);
    alc_full_volume(c);
}

fn alc_full_volume(c: &mut Codec) {
    c.write_cache(regs::ALC650_SURR_DAC_VOL, 0x0808);
    c.write_cache(regs::ALC650_LFE_DAC_VOL, 0x0808);
}

fn alc655_update_jacks(c: &mut Codec) {
    let shared = c.surround_shared();
    c.set_flag_page0(regs::ALC650_MULTICH, 1 << 9, shared);
    let shared = c.center_shared();
    c.set_flag(regs::ALC650_CLOCK, 1 << 12, shared);
    c.set_flag_page0(regs::ALC650_MULTICH, 1 << 10, shared);
}

const ALC655_DUPLICATE: Template = ("Duplicate Front", paged(regs::ALC650_MULTICH, 0, 1, false));

fn alc655_spdif(c: &mut Codec) {
    if c.ext_id & ei::SPDIF != 0 {
        c.add_all(&[
            (SPDIF_IN_SWITCH, paged(regs::ALC650_MULTICH, 11, 1, false)),
            (SPDIF_SOURCE, Op::Alc655Route),
        ]);
    }
}

pub(crate) fn alc655(c: &mut Codec) {
    if c.id == id::ALC658 {
        c.dev_flags = 1;
        if c.read(regs::ALC650_REVISION) & 0x3f == 2 {
            c.id = id::ALC658D;
            c.dev_flags = 2;
        }
    }
    c.build = Build {
        specific: Some(|c| {
            c.add_all(&[ALC655_DUPLICATE, JACK_MODE, MODE_6CH]);
            alc655_spdif(c);
        }),
        update_jacks: Some(alc655_update_jacks),
        ..Build::GENERIC
    };
    c.select_vendor_page();
    // Bit 1: pin 47 is the digital input, not the speakers' amplifier.
    let mut v = c.read(regs::ALC650_CLOCK);
    if c.dev_flags != 0 {
        v &= !(1 << 1);
    } else {
        // MSI S270, LG K1 Express, MSI L725, L720 and S250.
        let amplifier = c.subsystem.0 == 0x1462
            && matches!(c.subsystem.1, 0x0131 | 0x0161 | 0x0351 | 0x0471 | 0x0061);
        v = (v & !(1 << 1)) | u16::from(!amplifier) << 1;
        // Some chips do not announce the output.
        c.ext_id |= ei::SPDIF;
    }
    c.write_cache(regs::ALC650_CLOCK, v & !(1 << 12));
    // Digital input enabled; every other route off.
    c.write_cache(regs::ALC650_MULTICH, 1 << 15);
    alc_full_volume(c);
    if c.id == id::ALC658D {
        c.set_flag(regs::ALC650_MISC, 0x0800, true);
    }
}

fn alc850_update_jacks(c: &mut Codec) {
    let surround = c.surround_shared();
    let center = c.center_shared();
    let back = c.surround_on();
    for (reg, mask, v) in [
        // Bit 4 is a 1 kΩ load and bit 5 the amplifier.
        (
            regs::ALC850_MISC1,
            0x0030,
            if surround { 1 << 5 } else { 1 << 4 },
        ),
        // The line jack: 0 line in, 2 surround.
        (
            regs::ALC850_JACK_SELECT,
            7 << 12,
            if surround { 2 << 12 } else { 0 },
        ),
        // Bit 12 turns the bias voltage off; bit 13 is the load.
        (
            regs::ALC850_MISC1,
            0x3000,
            if center { 1 << 12 } else { 1 << 13 },
        ),
        // The microphone jack: 1 microphone, 5 centre and LFE.
        (
            regs::ALC850_JACK_SELECT,
            7 << 4,
            if center { 5 << 4 } else { 1 << 4 },
        ),
        // The aux input as the back surround output.
        (regs::ALC650_MULTICH, 1 << 10, u16::from(back) << 10),
    ] {
        let _ = c.update_bits(reg, mask, v);
    }
}

pub(crate) fn alc850(c: &mut Codec) {
    c.build = Build {
        specific: Some(|c| {
            c.add_all(&[
                ALC655_DUPLICATE,
                (
                    "Mic Front Input Switch",
                    single(regs::ALC850_JACK_SELECT, 15, 1, true),
                ),
                JACK_MODE,
                MODE_8CH,
            ]);
            alc655_spdif(c);
        }),
        update_jacks: Some(alc850_update_jacks),
        ..Build::GENERIC
    };
    c.dev_flags = 0;
    c.flags |= flag::HAS_8CH;
    c.select_vendor_page();
    c.write_cache(regs::ALC650_MULTICH, 1 << 15);
    // Surround on with a 1 kΩ load and its amplifier off, front amplifier
    // on, bias voltage on, centre with a load.
    c.write_cache(
        regs::ALC850_MISC1,
        1 << 1 | 1 << 4 | 1 << 6 | 1 << 7 | 1 << 13,
    );
    // Jacks 1 to 3 are front, microphone and line; front microphone mute.
    c.write_cache(
        regs::ALC850_JACK_SELECT,
        1 << 4 | 1 << 7 | 2 << 8 | 1 << 11 | 1 << 15,
    );
    alc_full_volume(c);
}

// ── Aztech ──────────────────────────────────────────────────────────

pub(crate) fn aztech_azf3328(c: &mut Codec) {
    c.build = Build {
        specific: Some(|c| {
            // The fields of the 3D register are elsewhere.
            if let Some(center) = c.find_mut("3D Control - Center") {
                center.op = single(regs::CONTROL_3D, 1, 0x07, false);
            }
            if let Some(depth) = c.find_mut("3D Control - Depth") {
                depth.op = single(regs::CONTROL_3D, 8, 0x03, false);
            }
            c.rename_pair("Master Mono Playback", "Modem Playback");
            c.rename_pair("Headphone Playback", "FM Synth Playback");
        }),
        ..Build::GENERIC
    };
}

// ── C-Media ─────────────────────────────────────────────────────────

pub(crate) fn cm9738(c: &mut Codec) {
    c.build = Build {
        specific: Some(|c| {
            c.add_all(&[
                (
                    "Duplicate Front",
                    single(regs::CM9738_VENDOR_CTRL, 13, 1, false),
                ),
                JACK_MODE,
                MODE_4CH,
            ]);
        }),
        update_jacks: Some(|c| {
            let shared = c.surround_shared();
            c.set_flag(regs::CM9738_VENDOR_CTRL, 1 << 10, shared);
        }),
        ..Build::GENERIC
    };
    // The volume can be written but does nothing.
    c.flags |= flag::HAS_NO_PCM_VOL;
    c.write_cache(regs::PCM, 0x8000);
}

/// The digital input's switches, the same on every C-Media chip.
const CM_SPDIF_IN: [Template; 3] = [
    (
        "IEC958 Capture Valid Switch",
        single(regs::CM9739_SPDIF_CTRL, 2, 1, false),
    ),
    (
        "IEC958 Capture Monitor",
        single(regs::CM9739_SPDIF_CTRL, 3, 1, false),
    ),
    (
        SPDIF_IN_SWITCH,
        single(regs::CM9739_SPDIF_CTRL, 4, 1, false),
    ),
];

/// Pins 43 to 48 as general purpose outputs.
fn cm97xx_gpio(c: &mut Codec) {
    c.write_cache(0x70, 0x0100);
    c.write_cache(0x72, 0x0020);
}

pub(crate) fn cm9739(c: &mut Codec) {
    const SOURCES: Items = &["Analog", "Digital"];
    c.build = Build {
        specific: Some(|c| c.add_all(&[JACK_MODE, MODE_6CH])),
        post_spdif: Some(|c| {
            let _ = c.add((SPDIF_SOURCE, choice(regs::CM9739_SPDIF_CTRL, 1, SOURCES)));
            c.add_all(&CM_SPDIF_IN);
        }),
        update_jacks: Some(|c| {
            let shared = c.surround_shared();
            c.set_flag(regs::CM9739_MULTI_CHAN, 1 << 10, shared);
            let center = if c.center_shared() { 0x1000 } else { 0x2000 };
            let _ = c.update_bits(regs::CM9739_MULTI_CHAN, 0x3000, center);
        }),
        ..Build::GENERIC
    };
    // Neither volume does anything.
    c.flags |= flag::HAS_NO_MASTER_VOL | flag::HAS_NO_PCM_VOL;
    c.write_cache(regs::MASTER, 0x8000);
    c.write_cache(regs::PCM, 0x8000);
    if c.read(regs::EXTENDED_STATUS) & ea::SPCV != 0 {
        let v = c.read(regs::CM9739_SPDIF_CTRL);
        c.write_cache(regs::CM9739_SPDIF_CTRL, v | 0x01);
        c.rates[conv::SPDIF] = rate::R48000;
    } else {
        c.ext_id &= !ei::SPDIF;
        c.rates[conv::SPDIF] = 0;
    }
    // Bit 4 mutes a CM9739A when clear; bit 13 is the microphone's bias
    // voltage; bit 14 makes pin 47 the amplifier's instead of S/PDIF.
    let mut v = (c.read(regs::CM9739_MULTI_CHAN) & 1 << 4) | 1 << 3 | 1 << 13;
    if c.ext_id & ei::SPDIF == 0 {
        v |= 1 << 14;
    }
    c.write_cache(regs::CM9739_MULTI_CHAN, v);
    cm97xx_gpio(c);
    // The ASUS W1000 has no digital input.
    if c.subsystem == (0x1043, 0x1843) {
        let v = c.read(regs::CM9739_SPDIF_CTRL);
        c.write_cache(regs::CM9739_SPDIF_CTRL, v & !0x01);
        let v = c.read(regs::CM9739_MULTI_CHAN);
        c.write_cache(regs::CM9739_MULTI_CHAN, v | 1 << 14);
    }
}

/// The multichannel bits of the CM9761 78 and 82, 82 revision B, and 83.
fn cm9761_update_jacks(c: &mut Codec) {
    const SURROUND: [[u16; 2]; 3] = [[0x0008, 0], [0, 0x0008], [0, 0x0008]];
    const CENTER: [[u16; 2]; 3] = [[0, 0x1000], [0x1000, 0], [0, 0x1000]];
    const SURROUND_SHARED: [u16; 2] = [0, 0x0400];
    const CENTER_SHARED: [[u16; 2]; 3] = [[0x2000, 0x0880], [0, 0x2880], [0x2000, 0x0800]];
    let model = usize::from(c.dev_flags).min(2);
    let v = SURROUND[model][usize::from(c.surround_on())]
        | CENTER[model][usize::from(c.center_on())]
        | SURROUND_SHARED[usize::from(c.surround_shared())]
        | CENTER_SHARED[model][usize::from(c.center_shared())];
    let _ = c.update_bits(regs::CM9761_MULTI_CHAN, 0x3c88, v);
}

fn cm9761_post_spdif(c: &mut Codec) {
    const CLOCKS: Items = &["AC-Link", "SPDIF-In", "Both"];
    let _ = c.add((SPDIF_SOURCE, Op::Cm9761SpdifSource));
    c.add_all(&CM_SPDIF_IN);
    let _ = c.add((
        "DAC Clock Source",
        choice(regs::CM9761_SPDIF_CTRL, 9, CLOCKS),
    ));
}

pub(crate) fn cm9761(c: &mut Codec) {
    c.flags |= flag::HAS_NO_PCM_VOL;
    c.write_cache(regs::MASTER, 0x8808);
    c.write_cache(regs::PCM, 0x8808);
    c.dev_flags = match c.id {
        id::CM9761_82 => {
            let page = c.read(regs::INT_PAGING);
            c.write_cache(regs::INT_PAGING, (page & !regs::PAGE_MASK) | regs::PAGE_1);
            let rev_b = c.read(regs::CODEC_CLASS_REV) & 1;
            c.write_cache(regs::INT_PAGING, page);
            rev_b as u8
        }
        id::CM9761_83 => 2,
        _ => 0,
    };
    c.build = Build {
        specific: Some(|c| c.add_all(&[JACK_MODE, MODE_6CH])),
        post_spdif: Some(cm9761_post_spdif),
        update_jacks: Some(cm9761_update_jacks),
        ..Build::GENERIC
    };
    c.ext_id |= ei::SPDIF;
    // Bit 9 here would silence the analogue outputs.
    c.write_cache(regs::EXTENDED_STATUS, 0x05c0);
    c.write_cache(regs::CM9761_SPDIF_CTRL, 0x0001);
    c.rates[conv::SPDIF] = rate::R48000;
    // Bit 4 turns the front on.
    let v = c.read(regs::CM9761_MULTI_CHAN);
    c.write_cache(regs::CM9761_MULTI_CHAN, v | 1 << 4);
    cm97xx_gpio(c);
}

pub(crate) fn cm9780(c: &mut Codec) {
    const ROUTES: Items = &["Front", "Side", "Center/LFE", "Rear"];
    c.build = Build {
        specific: Some(|c| {
            c.add_all(&[
                (
                    "Side Playback Switch",
                    double(regs::CM9780_SIDE, 15, 7, 1, true),
                ),
                (
                    "Side Playback Volume",
                    double(regs::CM9780_SIDE, 8, 0, 31, false),
                ),
                (
                    "Side Playback Route",
                    choice(regs::CM9780_MULTI_CHAN, 6, ROUTES),
                ),
            ]);
        }),
        post_spdif: Some(cm9761_post_spdif),
        ..Build::GENERIC
    };
    if c.ext_id & ei::SPDIF != 0 {
        c.rates[conv::SPDIF] = rate::R48000;
        let v = c.read(regs::CM9780_SPDIF);
        c.write_cache(regs::CM9780_SPDIF, v | 0x1);
    }
}

// ── VIA ─────────────────────────────────────────────────────────────

const VT_DC_OFFSET: Template = ("DC Offset removal", single(0x5a, 10, 1, false));

pub(crate) fn vt1613(c: &mut Codec) {
    c.build = Build {
        specific: Some(|c| {
            let _ = c.add(VT_DC_OFFSET);
        }),
        ..Build::GENERIC
    };
    c.flags |= flag::HAS_NO_VIDEO;
    c.caps |= caps::HEADPHONE;
}

fn vt1616_specific(c: &mut Codec) {
    if c.try_bit(0x5a, 9) {
        let _ = c.add(VT_DC_OFFSET);
    }
    c.add_all(&[
        (
            "Alternate Level to Surround Out",
            single(0x5a, 15, 1, false),
        ),
        (
            "Downmix LFE and Center to Front",
            single(0x5a, 12, 1, false),
        ),
        ("Downmix Surround to Front", single(0x5a, 11, 1, false)),
    ]);
    // What the chip calls master is the front volume only.
    let Some(master) = c.find("Master Playback Volume") else {
        return;
    };
    let db = c.controls()[master].db;
    c.rename_pair("Master Playback", "Front Playback");
    c.add_master(
        "Master Playback Volume",
        db,
        &[
            "Front Playback Volume",
            "Surround Playback Volume",
            "Center Playback Volume",
            "LFE Playback Volume",
        ],
    );
    c.add_master(
        "Master Playback Switch",
        None,
        &[
            "Front Playback Switch",
            "Surround Playback Switch",
            "Center Playback Switch",
            "LFE Playback Switch",
        ],
    );
}

const VT1616: Build = Build {
    specific: Some(vt1616_specific),
    ..Build::GENERIC
};

pub(crate) fn vt1616(c: &mut Codec) {
    c.build = VT1616;
}

pub(crate) fn vt1617a(c: &mut Codec) {
    c.add_all(&[
        ("Center/LFE Exchange", single(0x5a, 8, 1, false)),
        ("Smart 5.1 Select", Op::Vt1617aSmart51),
    ]);
    // Turn the headphone amplifier off, for its power. On some boards
    // writing a set bit clears it.
    if c.read(0x5c) & 0x20 == 0 {
        c.write_cache(0x5c, 0x20);
    }
    c.ext_id |= ei::SPDIF;
    c.rates[conv::SPDIF] = rate::R44100 | rate::R48000;
    c.build = VT1616;
}

pub(crate) fn vt1618(c: &mut Codec) {
    const SPEAKER: Items = &["Speaker Out", "DAC Unmixed Out", "Line In", "Mic In"];
    const LINE: Items = &["Surround Out", "DAC Unmixed Out", "Line In", "Mic In"];
    const MIC: Items = &["Center LFE Out", "DAC Unmixed Out", "Line In", "Mic In"];
    let jack = |shift: u8, items: Items| Op::PagedEnum {
        reg: 0x60,
        shift,
        mask: 3,
        items,
    };
    c.add_all(&[
        ("Exchange Center/LFE", single(0x5a, 8, 1, false)),
        ("DC Offset", single(0x5a, 10, 1, false)),
        ("Soft Mute", single(0x5c, 0, 1, true)),
        ("Headphone Amp", single(0x5c, 5, 1, true)),
        ("Back Surr Volume", double(0x5e, 8, 0, 31, true)),
        ("Back Surr Switch", single(0x5e, 15, 1, true)),
        ("Speaker Jack Mode", jack(0, SPEAKER)),
        ("Line Jack Mode", jack(2, LINE)),
        ("Mic Jack Mode", jack(4, MIC)),
        ("Aux Jack Mode", Op::Vt1618AuxJack),
    ]);
}

// ── ITE ─────────────────────────────────────────────────────────────

pub(crate) fn it2646(c: &mut Codec) {
    c.build = Build {
        specific: Some(|c| {
            c.add_all(&[
                JACK_MODE,
                MODE_6CH,
                (SPDIF_IN_SWITCH, single(0x76, 11, 1, false)),
                ("Analog to IEC958 Output", single(0x76, 12, 1, false)),
                ("IEC958 Input Monitor", single(0x76, 13, 1, false)),
            ]);
        }),
        update_jacks: Some(|c| {
            let (surround, center) = (c.surround_shared(), c.center_shared());
            c.set_flag(0x76, 1 << 9, surround);
            c.set_flag(0x76, 1 << 10, center);
        }),
        ..Build::GENERIC
    };
    c.write_cache(0x5e, 0x0808);
    c.write_cache(0x7a, 0x0808);
}

// ── National Semiconductor ──────────────────────────────────────────

/// The volumes' resolution cannot be probed.
pub(crate) fn lm4550(c: &mut Codec) {
    c.res_table = &[
        (regs::MASTER, 0x1f1f),
        (regs::HEADPHONE, 0x1f1f),
        (regs::MASTER_MONO, 0x001f),
        (regs::PC_BEEP, 0x001f),
        (regs::PHONE, 0x001f),
        (regs::MIC, 0x001f),
        (regs::LINE, 0x1f1f),
        (regs::CD, 0x1f1f),
        (regs::VIDEO, 0x1f1f),
        (regs::AUX, 0x1f1f),
        (regs::PCM, 0x1f1f),
        (regs::REC_GAIN, 0x0f0f),
    ];
}
