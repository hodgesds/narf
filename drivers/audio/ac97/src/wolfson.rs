// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>
// Copyright (c) by Liam Girdwood <lrg@slimlogic.co.uk>
// Linux sources for this file:
// - sound/pci/ac97/ac97_patch.c (Wolfson WM97xx) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ac97/ac97_patch.c
// Modified 2026-12-24: control tables translated to Rust.
// Linux kernel credits: see LICENSES.md.

//! Wolfson WM97xx codecs. The WM971x keep their own mixer in the standard
//! registers, so most of the standard controls are left out for them.

use crate::codec::{flag, Codec};
use crate::control::{Items, Op, Template};
use crate::mixer::{double, single};
use crate::patch::Build;
use crate::regs;

const FRONT: [Template; 2] = [
    (
        "Front Playback Volume",
        double(regs::WM97XX_FMIXER_VOL, 8, 0, 31, true),
    ),
    (
        "Front Playback Switch",
        single(regs::WM97XX_FMIXER_VOL, 15, 1, true),
    ),
];

const REAR: [Template; 4] = [
    (
        "Rear Playback Volume",
        double(regs::WM9704_RMIXER_VOL, 8, 0, 31, true),
    ),
    (
        "Rear Playback Switch",
        single(regs::WM9704_RMIXER_VOL, 15, 1, true),
    ),
    (
        "Rear DAC Volume",
        double(regs::WM9704_RPCM_VOL, 8, 0, 31, true),
    ),
    (
        "Surround Volume",
        double(regs::SURROUND_MASTER, 8, 0, 31, true),
    ),
];

/// WM9703, WM9705, WM9707, WM9708, WM9710, WM9717.
pub(crate) fn wm9703(c: &mut Codec) {
    c.build = Build {
        specific: Some(|c| {
            c.add_all(&FRONT);
            c.write_cache(regs::WM97XX_FMIXER_VOL, 0x0808);
        }),
        ..Build::GENERIC
    };
}

pub(crate) fn wm9704(c: &mut Codec) {
    c.build = Build {
        specific: Some(|c| {
            c.add_all(&FRONT);
            c.add_all(&REAR);
            // Against noise from a DVD drive.
            c.write_cache(regs::WM9704_TEST, 0x0200);
        }),
        ..Build::GENERIC
    };
}

/// WM9711, WM9712, WM9715.
pub(crate) fn wm9711(c: &mut Codec) {
    c.build = Build {
        specific: Some(|c| {
            c.add_all(WM9711_CONTROLS);
            for (reg, v) in [
                (regs::CODEC_CLASS_REV, 0x0808),
                (regs::PCI_SVID, 0x0808),
                (regs::VIDEO, 0x0808),
                (regs::AUX, 0x0808),
                (regs::PC_BEEP, 0x0808),
                (regs::CD, 0),
            ] {
                c.write_cache(reg, v);
            }
        }),
        ..Build::GENERIC
    };
    c.flags |= flag::HAS_NO_REC_GAIN
        | flag::STEREO_MUTES
        | flag::HAS_NO_MIC
        | flag::HAS_NO_PC_BEEP
        | flag::HAS_NO_VIDEO
        | flag::HAS_NO_CD;
}

/// WM9713, WM9714.
pub(crate) fn wm9713(c: &mut Codec) {
    c.build = Build {
        specific: Some(|c| {
            c.add_all(WM9713_CONTROLS);
            for (reg, v) in [
                (regs::PC_BEEP, 0x0808),
                (regs::PHONE, 0x0808),
                (regs::MIC, 0x0808),
                (regs::LINE, 0x00da),
                (regs::CD, 0x0808),
                (regs::VIDEO, 0xd612),
                (regs::REC_GAIN, 0x1ba0),
            ] {
                c.write_cache(reg, v);
            }
        }),
        build_3d: Some(|c| c.add_all(WM9713_3D)),
        suspend: Some(|c| {
            c.write_cache(regs::EXTENDED_MID, 0xfeff);
            c.write_cache(regs::EXTENDED_MSTATUS, 0xffff);
        }),
        // Linux stops here, for boards that keep the codec powered; a
        // suspend of a PC does not.
        resume: Some(|c| {
            wm9713_power_up(c);
            c.restore_status();
        }),
        ..Build::GENERIC
    };
    c.flags |= flag::HAS_NO_REC_GAIN
        | flag::STEREO_MUTES
        | flag::HAS_NO_PHONE
        | flag::HAS_NO_PC_BEEP
        | flag::HAS_NO_VIDEO
        | flag::HAS_NO_CD
        | flag::HAS_NO_TONE
        | flag::HAS_NO_STD_PCM;
    wm9713_power_up(c);
}

/// The chip has power bits of its own in the modem registers.
fn wm9713_power_up(c: &mut Codec) {
    c.write_cache(regs::EXTENDED_MID, 0xda00);
    c.write_cache(regs::EXTENDED_MSTATUS, 0x3810);
    c.write_cache(regs::POWERDOWN, 0);
}

const WM9711_ALC_SELECT: Items = &["None", "Left", "Right", "Stereo"];
const WM9711_ALC_MIX: Items = &["Stereo", "Right", "Left", "None"];
const WM9711_OUT3_SRC: Items = &["Left", "VREF", "Left + Right", "Mono"];
const WM9711_OUT3_LRSRC: Items = &["Master Mix", "Headphone Mix"];
const WM9711_REC_ADC: Items = &["Stereo", "Left", "Right", "Mute"];
const WM9711_BASE: Items = &["Linear Control", "Adaptive Boost"];
const WM9711_REC_GAIN: Items = &["+1.5dB Steps", "+0.75dB Steps"];
const WM9711_MIC: Items = &["Mic 1", "Differential", "Mic 2", "Stereo"];
const WM9711_REC_SEL: Items = &[
    "Mic 1",
    "NC",
    "NC",
    "Master Mix",
    "Line",
    "Headphone Mix",
    "Phone Mix",
    "Phone",
];
const WM9711_NG_TYPE: Items = &["Constant Gain", "Mute"];
const WM9713_MIC_MIXER: Items = &["Stereo", "Mic 1", "Mic 2", "Mute"];
const WM9713_REC_MUX: Items = &["Stereo", "Left", "Right", "Mute"];
const WM9713_REC_SRC: Items = &[
    "Mic 1",
    "Mic 2",
    "Line",
    "Mono In",
    "Headphone Mix",
    "Master Mix",
    "Mono Mix",
    "Zh",
];
const WM9713_REC_GAIN: Items = &["+1.5dB Steps", "+0.75dB Steps"];
const WM9713_ALC_SELECT: Items = &["None", "Left", "Right", "Stereo"];
const WM9713_MONO_PGA: Items = &["Vmid", "Zh", "Mono Mix", "Inv 1"];
const WM9713_SPK_PGA: Items = &[
    "Vmid",
    "Zh",
    "Headphone Mix",
    "Master Mix",
    "Inv",
    "NC",
    "NC",
    "NC",
];
const WM9713_HP_PGA: Items = &["Vmid", "Zh", "Headphone Mix", "NC"];
const WM9713_OUT3_PGA: Items = &["Vmid", "Zh", "Inv 1", "NC"];
const WM9713_OUT4_PGA: Items = &["Vmid", "Zh", "Inv 2", "NC"];
const WM9713_DAC_INV: Items = &[
    "Off",
    "Mono Mix",
    "Master Mix",
    "Headphone Mix L",
    "Headphone Mix R",
    "Headphone Mix Mono",
    "NC",
    "Vmid",
];
const WM9713_BASE: Items = &["Linear Control", "Adaptive Boost"];
const WM9713_NG_TYPE: Items = &["Constant Gain", "Mute"];

const WM9711_CONTROLS: &[Template] = &[
    (
        "ALC Target Volume",
        single(regs::CODEC_CLASS_REV, 12, 15, false),
    ),
    ("ALC Hold Time", single(regs::CODEC_CLASS_REV, 8, 15, false)),
    (
        "ALC Decay Time",
        single(regs::CODEC_CLASS_REV, 4, 15, false),
    ),
    (
        "ALC Attack Time",
        single(regs::CODEC_CLASS_REV, 0, 15, false),
    ),
    (
        "ALC Function",
        Op::Enum {
            reg: regs::PCI_SVID,
            shift: 14,
            rshift: 14,
            items: WM9711_ALC_SELECT,
        },
    ),
    ("ALC Max Volume", single(regs::PCI_SVID, 11, 7, true)),
    ("ALC ZC Timeout", single(regs::PCI_SVID, 9, 3, true)),
    ("ALC ZC Switch", single(regs::PCI_SVID, 8, 1, false)),
    ("ALC NG Switch", single(regs::PCI_SVID, 7, 1, false)),
    (
        "ALC NG Type",
        Op::Enum {
            reg: regs::PCI_SVID,
            shift: 5,
            rshift: 5,
            items: WM9711_NG_TYPE,
        },
    ),
    ("ALC NG Threshold", single(regs::PCI_SVID, 0, 31, true)),
    ("Side Tone Switch", single(regs::VIDEO, 15, 1, true)),
    ("Side Tone Volume", single(regs::VIDEO, 12, 7, true)),
    (
        "ALC Headphone Mux",
        Op::Enum {
            reg: regs::VIDEO,
            shift: 10,
            rshift: 10,
            items: WM9711_ALC_MIX,
        },
    ),
    ("ALC Headphone Volume", single(regs::VIDEO, 7, 7, true)),
    ("Out3 Switch", single(regs::AUX, 15, 1, true)),
    ("Out3 ZC Switch", single(regs::AUX, 7, 1, false)),
    (
        "Out3 Mux",
        Op::Enum {
            reg: regs::AUX,
            shift: 9,
            rshift: 9,
            items: WM9711_OUT3_SRC,
        },
    ),
    (
        "Out3 LR Mux",
        Op::Enum {
            reg: regs::AUX,
            shift: 8,
            rshift: 8,
            items: WM9711_OUT3_LRSRC,
        },
    ),
    ("Out3 Volume", single(regs::AUX, 0, 31, true)),
    (
        "Beep to Headphone Switch",
        single(regs::PC_BEEP, 15, 1, true),
    ),
    (
        "Beep to Headphone Volume",
        single(regs::PC_BEEP, 12, 7, true),
    ),
    (
        "Beep to Side Tone Switch",
        single(regs::PC_BEEP, 11, 1, true),
    ),
    (
        "Beep to Side Tone Volume",
        single(regs::PC_BEEP, 8, 7, true),
    ),
    ("Beep to Phone Switch", single(regs::PC_BEEP, 7, 1, true)),
    ("Beep to Phone Volume", single(regs::PC_BEEP, 4, 7, true)),
    ("Aux to Headphone Switch", single(regs::CD, 15, 1, true)),
    ("Aux to Headphone Volume", single(regs::CD, 12, 7, true)),
    ("Aux to Side Tone Switch", single(regs::CD, 11, 1, true)),
    ("Aux to Side Tone Volume", single(regs::CD, 8, 7, true)),
    ("Aux to Phone Switch", single(regs::CD, 7, 1, true)),
    ("Aux to Phone Volume", single(regs::CD, 4, 7, true)),
    (
        "Phone to Headphone Switch",
        single(regs::PHONE, 15, 1, true),
    ),
    ("Phone to Master Switch", single(regs::PHONE, 14, 1, true)),
    ("Line to Headphone Switch", single(regs::LINE, 15, 1, true)),
    ("Line to Master Switch", single(regs::LINE, 14, 1, true)),
    ("Line to Phone Switch", single(regs::LINE, 13, 1, true)),
    (
        "PCM Playback to Headphone Switch",
        single(regs::PCM, 15, 1, true),
    ),
    (
        "PCM Playback to Master Switch",
        single(regs::PCM, 14, 1, true),
    ),
    (
        "PCM Playback to Phone Switch",
        single(regs::PCM, 13, 1, true),
    ),
    (
        "Capture 20dB Boost Switch",
        single(regs::REC_SEL, 14, 1, false),
    ),
    (
        "Capture to Phone Mux",
        Op::Enum {
            reg: regs::REC_SEL,
            shift: 12,
            rshift: 12,
            items: WM9711_REC_ADC,
        },
    ),
    (
        "Capture to Phone 20dB Boost Switch",
        single(regs::REC_SEL, 11, 1, true),
    ),
    (
        "Capture Select",
        Op::Enum {
            reg: regs::REC_SEL,
            shift: 8,
            rshift: 0,
            items: WM9711_REC_SEL,
        },
    ),
    (
        "3D Upper Cut-off Switch",
        single(regs::CONTROL_3D, 5, 1, true),
    ),
    (
        "3D Lower Cut-off Switch",
        single(regs::CONTROL_3D, 4, 1, true),
    ),
    (
        "Bass Control",
        Op::Enum {
            reg: regs::MASTER_TONE,
            shift: 15,
            rshift: 15,
            items: WM9711_BASE,
        },
    ),
    (
        "Bass Cut-off Switch",
        single(regs::MASTER_TONE, 12, 1, true),
    ),
    ("Tone Cut-off Switch", single(regs::MASTER_TONE, 4, 1, true)),
    (
        "Playback Attenuate (-6dB) Switch",
        single(regs::MASTER_TONE, 6, 1, false),
    ),
    ("ADC Switch", single(regs::REC_GAIN, 15, 1, true)),
    (
        "Capture Volume Steps",
        Op::Enum {
            reg: regs::REC_GAIN,
            shift: 14,
            rshift: 6,
            items: WM9711_REC_GAIN,
        },
    ),
    ("Capture Volume", double(regs::REC_GAIN, 8, 0, 63, true)),
    ("Capture ZC Switch", single(regs::REC_GAIN, 7, 1, false)),
    ("Mic 1 to Phone Switch", single(regs::MIC, 14, 1, true)),
    ("Mic 2 to Phone Switch", single(regs::MIC, 13, 1, true)),
    (
        "Mic Select Source",
        Op::Enum {
            reg: regs::MIC,
            shift: 5,
            rshift: 5,
            items: WM9711_MIC,
        },
    ),
    ("Mic 1 Volume", single(regs::MIC, 8, 31, true)),
    ("Mic 2 Volume", single(regs::MIC, 0, 31, true)),
    ("Mic 20dB Boost Switch", single(regs::MIC, 7, 1, false)),
    ("Master Left Inv Switch", single(regs::MASTER, 6, 1, false)),
    ("Master ZC Switch", single(regs::MASTER, 7, 1, false)),
    ("Headphone ZC Switch", single(regs::HEADPHONE, 7, 1, false)),
    ("Mono ZC Switch", single(regs::MASTER_MONO, 7, 1, false)),
];

const WM9713_CONTROLS: &[Template] = &[
    ("Line In Volume", double(regs::PC_BEEP, 8, 0, 31, true)),
    (
        "Line In to Headphone Switch",
        single(regs::PC_BEEP, 15, 1, true),
    ),
    (
        "Line In to Master Switch",
        single(regs::PC_BEEP, 14, 1, true),
    ),
    ("Line In to Mono Switch", single(regs::PC_BEEP, 13, 1, true)),
    ("PCM Playback Volume", double(regs::PHONE, 8, 0, 31, true)),
    (
        "PCM Playback to Headphone Switch",
        single(regs::PHONE, 15, 1, true),
    ),
    (
        "PCM Playback to Master Switch",
        single(regs::PHONE, 14, 1, true),
    ),
    (
        "PCM Playback to Mono Switch",
        single(regs::PHONE, 13, 1, true),
    ),
    ("Mic 1 Volume", single(regs::MIC, 8, 31, true)),
    ("Mic 2 Volume", single(regs::MIC, 0, 31, true)),
    ("Mic 1 to Mono Switch", single(regs::LINE, 7, 1, true)),
    ("Mic 2 to Mono Switch", single(regs::LINE, 6, 1, true)),
    ("Mic Boost (+20dB) Switch", single(regs::LINE, 5, 1, false)),
    (
        "Mic to Headphone Mux",
        Op::Enum {
            reg: regs::LINE,
            shift: 3,
            rshift: 3,
            items: WM9713_MIC_MIXER,
        },
    ),
    ("Mic Headphone Mixer Volume", single(regs::LINE, 0, 7, true)),
    ("Capture Switch", single(regs::CD, 15, 1, true)),
    (
        "Capture Volume Steps",
        Op::Enum {
            reg: regs::CD,
            shift: 14,
            rshift: 6,
            items: WM9713_REC_GAIN,
        },
    ),
    ("Capture Volume", double(regs::CD, 8, 0, 15, false)),
    ("Capture ZC Switch", single(regs::CD, 7, 1, false)),
    (
        "Capture to Headphone Mux",
        Op::Enum {
            reg: regs::VIDEO,
            shift: 14,
            rshift: 14,
            items: WM9713_REC_MUX,
        },
    ),
    (
        "Capture to Headphone Volume",
        single(regs::VIDEO, 11, 7, true),
    ),
    (
        "Capture to Mono Mux",
        Op::Enum {
            reg: regs::VIDEO,
            shift: 9,
            rshift: 9,
            items: WM9713_REC_MUX,
        },
    ),
    (
        "Capture to Mono Boost (+20dB) Switch",
        single(regs::VIDEO, 8, 1, false),
    ),
    (
        "Capture ADC Boost (+20dB) Switch",
        single(regs::VIDEO, 6, 1, false),
    ),
    (
        "Capture Select",
        Op::Enum {
            reg: regs::VIDEO,
            shift: 3,
            rshift: 0,
            items: WM9713_REC_SRC,
        },
    ),
    (
        "ALC Target Volume",
        single(regs::CODEC_CLASS_REV, 12, 15, false),
    ),
    ("ALC Hold Time", single(regs::CODEC_CLASS_REV, 8, 15, false)),
    (
        "ALC Decay Time ",
        single(regs::CODEC_CLASS_REV, 4, 15, false),
    ),
    (
        "ALC Attack Time",
        single(regs::CODEC_CLASS_REV, 0, 15, false),
    ),
    (
        "ALC Function",
        Op::Enum {
            reg: regs::PCI_SVID,
            shift: 14,
            rshift: 14,
            items: WM9713_ALC_SELECT,
        },
    ),
    ("ALC Max Volume", single(regs::PCI_SVID, 11, 7, false)),
    ("ALC ZC Timeout", single(regs::PCI_SVID, 9, 3, false)),
    ("ALC ZC Switch", single(regs::PCI_SVID, 8, 1, false)),
    ("ALC NG Switch", single(regs::PCI_SVID, 7, 1, false)),
    (
        "ALC NG Type",
        Op::Enum {
            reg: regs::PCI_SVID,
            shift: 5,
            rshift: 5,
            items: WM9713_NG_TYPE,
        },
    ),
    ("ALC NG Threshold", single(regs::PCI_SVID, 0, 31, false)),
    ("Master ZC Switch", double(regs::MASTER, 14, 6, 1, false)),
    (
        "Headphone ZC Switch",
        double(regs::HEADPHONE, 14, 6, 1, false),
    ),
    (
        "Out3/4 ZC Switch",
        double(regs::MASTER_MONO, 14, 6, 1, false),
    ),
    ("Master Right Switch", single(regs::MASTER, 7, 1, true)),
    (
        "Headphone Right Switch",
        single(regs::HEADPHONE, 7, 1, true),
    ),
    ("Out3/4 Right Switch", single(regs::MASTER_MONO, 7, 1, true)),
    (
        "Mono In to Headphone Switch",
        single(regs::MASTER_TONE, 15, 1, true),
    ),
    (
        "Mono In to Master Switch",
        single(regs::MASTER_TONE, 14, 1, true),
    ),
    ("Mono In Volume", single(regs::MASTER_TONE, 8, 31, true)),
    ("Mono Switch", single(regs::MASTER_TONE, 7, 1, true)),
    ("Mono ZC Switch", single(regs::MASTER_TONE, 6, 1, false)),
    ("Mono Volume", single(regs::MASTER_TONE, 0, 31, true)),
    ("Beep to Headphone Switch", single(regs::AUX, 15, 1, true)),
    ("Beep to Headphone Volume", single(regs::AUX, 12, 7, true)),
    ("Beep to Master Switch", single(regs::AUX, 11, 1, true)),
    ("Beep to Master Volume", single(regs::AUX, 8, 7, true)),
    ("Beep to Mono Switch", single(regs::AUX, 7, 1, true)),
    ("Beep to Mono Volume", single(regs::AUX, 4, 7, true)),
    ("Voice to Headphone Switch", single(regs::PCM, 15, 1, true)),
    ("Voice to Headphone Volume", single(regs::PCM, 12, 7, true)),
    ("Voice to Master Switch", single(regs::PCM, 11, 1, true)),
    ("Voice to Master Volume", single(regs::PCM, 8, 7, true)),
    ("Voice to Mono Switch", single(regs::PCM, 7, 1, true)),
    ("Voice to Mono Volume", single(regs::PCM, 4, 7, true)),
    (
        "Aux to Headphone Switch",
        single(regs::REC_SEL, 15, 1, true),
    ),
    (
        "Aux to Headphone Volume",
        single(regs::REC_SEL, 12, 7, true),
    ),
    ("Aux to Master Switch", single(regs::REC_SEL, 11, 1, true)),
    ("Aux to Master Volume", single(regs::REC_SEL, 8, 7, true)),
    ("Aux to Mono Switch", single(regs::REC_SEL, 7, 1, true)),
    ("Aux to Mono Volume", single(regs::REC_SEL, 4, 7, true)),
    (
        "Mono Input Mux",
        Op::Enum {
            reg: regs::REC_GAIN,
            shift: 14,
            rshift: 14,
            items: WM9713_MONO_PGA,
        },
    ),
    (
        "Master Input Mux",
        Op::Enum {
            reg: regs::REC_GAIN,
            shift: 11,
            rshift: 8,
            items: WM9713_SPK_PGA,
        },
    ),
    (
        "Headphone Input Mux",
        Op::Enum {
            reg: regs::REC_GAIN,
            shift: 6,
            rshift: 4,
            items: WM9713_HP_PGA,
        },
    ),
    (
        "Out 3 Input Mux",
        Op::Enum {
            reg: regs::REC_GAIN,
            shift: 2,
            rshift: 2,
            items: WM9713_OUT3_PGA,
        },
    ),
    (
        "Out 4 Input Mux",
        Op::Enum {
            reg: regs::REC_GAIN,
            shift: 0,
            rshift: 0,
            items: WM9713_OUT4_PGA,
        },
    ),
    (
        "Bass Control",
        Op::Enum {
            reg: regs::GENERAL_PURPOSE,
            shift: 15,
            rshift: 15,
            items: WM9713_BASE,
        },
    ),
    (
        "Bass Cut-off Switch",
        single(regs::GENERAL_PURPOSE, 12, 1, true),
    ),
    (
        "Tone Cut-off Switch",
        single(regs::GENERAL_PURPOSE, 4, 1, true),
    ),
    (
        "Playback Attenuate (-6dB) Switch",
        single(regs::GENERAL_PURPOSE, 6, 1, false),
    ),
    ("Bass Volume", single(regs::GENERAL_PURPOSE, 8, 15, true)),
    ("Tone Volume", single(regs::GENERAL_PURPOSE, 0, 15, true)),
];

const WM9713_3D: &[Template] = &[
    (
        "Inv Input Mux",
        Op::Enum {
            reg: regs::REC_GAIN_MIC,
            shift: 13,
            rshift: 10,
            items: WM9713_DAC_INV,
        },
    ),
    (
        "3D Upper Cut-off Switch",
        single(regs::REC_GAIN_MIC, 5, 1, false),
    ),
    (
        "3D Lower Cut-off Switch",
        single(regs::REC_GAIN_MIC, 4, 1, false),
    ),
    ("3D Depth", single(regs::REC_GAIN_MIC, 0, 15, true)),
];
