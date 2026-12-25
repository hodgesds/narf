// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/ac97/ac97_codec.c (control get/put callbacks) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ac97/ac97_codec.c
// - sound/pci/ac97/ac97_patch.c (vendor control callbacks) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ac97/ac97_patch.c
// - sound/pci/ac97/ac97_patch.h (AC97_SINGLE, AC97_DOUBLE, AC97_ENUM) (GPL-2.0-or-later)
// - sound/core/vmaster.c (master and follower volumes) (GPL-2.0-only)
// Modified 2026-12-24: control callbacks became an enum of register operations.
// Linux kernel credits: see LICENSES.md.

//! Mixer controls: what a control is, and how one is read and written.

use alloc::borrow::Cow;

use crate::codec::{flag, scap, Codec, Error};
use crate::regs::{self, ad1986, ad198x, ea, sc};

/// The choices of an enumerated control.
pub type Items = &'static [&'static str];

/// One or two equal fields of one register (`AC97_SINGLE`, `AC97_DOUBLE`,
/// `AC97_PAGE_SINGLE`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Bits {
    pub reg: u8,
    /// The left channel, or the only one.
    pub shift: u8,
    /// The right channel; equal to `shift` for a mono control.
    pub rshift: u8,
    pub mask: u8,
    /// The register counts attenuation: 0 is the loudest.
    pub invert: bool,
    /// The register page the field is on, for a codec with paging.
    pub page: Option<u8>,
}

impl Bits {
    pub const fn single(reg: u8, shift: u8, mask: u8, invert: bool) -> Self {
        Self::double(reg, shift, shift, mask, invert)
    }
    pub const fn double(reg: u8, shift: u8, rshift: u8, mask: u8, invert: bool) -> Self {
        Self {
            reg,
            shift,
            rshift,
            mask,
            invert,
            page: None,
        }
    }
    pub const fn paged(reg: u8, shift: u8, mask: u8, invert: bool, page: u8) -> Self {
        Self {
            reg,
            shift,
            rshift: shift,
            mask,
            invert,
            page: Some(page),
        }
    }
    const fn stereo(self) -> bool {
        self.shift != self.rshift
    }
}

/// What a control does (the get/put pair of its `snd_kcontrol_new`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// A volume, or a switch when the field is one bit.
    Bits(Bits),
    /// `AC97_ENUM_SINGLE` / `AC97_ENUM_DOUBLE`.
    Enum {
        reg: u8,
        shift: u8,
        rshift: u8,
        items: Items,
    },
    /// An enumerated field on a page of the vendor registers.
    PagedEnum {
        reg: u8,
        shift: u8,
        mask: u8,
        items: Items,
    },
    SpdifConMask,
    SpdifProMask,
    SpdifDefault,
    /// The S/PDIF slots; the output is off while they change.
    Spsa(Bits),
    /// One field of one of the AD18xx PCM registers.
    AdPcm {
        codec: u8,
        shift: u8,
        rshift: u8,
        mask: u8,
    },
    AdPcmVolume {
        codec: u8,
    },
    /// Whether surround and centre share the line and microphone jacks.
    SurroundJackMode,
    /// 2, 4, 6 or 8 channels: how many jacks are outputs.
    ChannelMode {
        items: Items,
    },
    YmfSpeaker,
    YmfSpdifPin,
    StacOutputJack {
        shift: u8,
    },
    StacBias,
    AdLineHeadphoneSwap,
    AdDownmix,
    Ad1985Vref,
    Ad1986Vref,
    Ad1986LineSurroundSwap,
    Ad1986Spread,
    Ad1986MicLineSwap,
    Alc655Route,
    Cm9761SpdifSource,
    Vt1617aSmart51,
    Vt1618AuxJack,
    /// A virtual master over the codec's follower controls.
    Master {
        switch: bool,
    },
}

/// A decibel scale (`DECLARE_TLV_DB_SCALE`), in hundredths of a decibel.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Db {
    pub min: i32,
    pub step: u32,
}

impl Db {
    pub const fn new(min: i32, step: u32) -> Self {
        Self { min, step }
    }
    /// The `SNDRV_CTL_TLVT_DB_SCALE` words.
    pub const fn words(self) -> [u32; 4] {
        [1, 8, self.min as u32, self.step & 0xffff]
    }
}

/// A control before it belongs to a codec.
pub type Template = (&'static str, Op);

/// The type and range of a control (`snd_ctl_elem_info`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    /// `0..=max`.
    Integer(i32),
    Switch,
    Enum(Items),
    /// IEC958 channel status.
    Status,
}

impl Shape {
    pub fn max(self) -> i32 {
        match self {
            Shape::Integer(max) => max,
            Shape::Switch => 1,
            Shape::Enum(items) => items.len() as i32 - 1,
            Shape::Status => 0,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Info {
    pub shape: Shape,
    /// One or two.
    pub channels: u8,
    pub read_only: bool,
}

/// What a control holds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// Left and right; both the same for one channel.
    Pair([i32; 2]),
    /// The first four IEC958 channel status bytes.
    Status([u8; 4]),
}

#[derive(Clone, Debug)]
pub struct Control {
    pub name: Cow<'static, str>,
    pub op: Op,
    pub db: Option<Db>,
    /// A change is copied to the headphone register (`bind_hp_volsw_put`).
    pub(crate) with_headphone: bool,
    /// The amplifier bit follows the mute as a LED (`master_mute_sw_put`).
    pub(crate) mute_led: bool,
    /// What the user set, below a virtual master.
    pub(crate) follower: Option<[i32; 2]>,
}

/// Values of the codec's virtual masters.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct Masters {
    pub volume: i32,
    pub volume_max: i32,
    pub switch: bool,
}

pub(crate) const JACK_MODES: Items = &["Shared", "Independent"];
pub(crate) const CHANNELS_4: Items = &["2ch", "4ch"];
pub(crate) const CHANNELS_6: Items = &["2ch", "4ch", "6ch"];
pub(crate) const CHANNELS_8: Items = &["2ch", "4ch", "6ch", "8ch"];
const YMF_SPEAKERS: Items = &["Standard", "Small", "Smaller"];
const YMF_PINS: Items = &["Disabled", "Pin 43", "Pin 48"];
const STAC_OUTPUTS: Items = &[
    "Input/Disabled",
    "Front Output",
    "Rear Output",
    "Center/LFE Output",
    "Mixer Output",
];
const AD_DOWNMIX: Items = &["Off", "6 -> 4", "6 -> 2"];
const AD_VREF: Items = &["High-Z", "3.7 V", "2.25 V", "0 V"];
const ALC655_ROUTES: Items = &["PCM", "Analog In", "IEC958 In"];
const ALC658_ROUTES: Items = &["PCM", "Analog1 In", "Analog2 In", "IEC958 In"];
const CM9761_SOURCES: Items = &["AC-Link", "ADC", "SPDIF-In"];
const SMART51: Items = &[
    "LineIn Mic1",
    "LineIn Mic1 Mic3",
    "Surr LFE/C Mic3",
    "LineIn LFE/C Mic3",
    "LineIn Mic2",
    "LineIn Mic2 Mic1",
    "Surr LFE Mic1",
    "Surr LFE Mic1 Mic2",
];
const VT1618_AUX: Items = &["Aux In", "Back Surr Out"];

/// IEC958 channel status bits (`include/sound/asoundef.h`).
pub(crate) mod iec958 {
    pub const PROFESSIONAL: u32 = 1 << 0;
    pub const NONAUDIO: u32 = 1 << 1;
    pub const PRO_EMPHASIS: u32 = 7 << 2;
    pub const PRO_EMPHASIS_5015: u32 = 3 << 2;
    pub const PRO_FS: u32 = 3 << 6;
    pub const PRO_FS_44100: u32 = 1 << 6;
    pub const PRO_FS_48000: u32 = 2 << 6;
    pub const PRO_FS_32000: u32 = 3 << 6;
    pub const CON_NOT_COPYRIGHT: u32 = 1 << 2;
    pub const CON_EMPHASIS: u32 = 7 << 3;
    pub const CON_EMPHASIS_5015: u32 = 1 << 3;
    /// Byte 1: category code and generation.
    pub const CON_CATEGORY: u32 = 0x7f;
    pub const CON_ORIGINAL: u32 = 0x80;
    /// Byte 3: sampling frequency.
    pub const CON_FS: u32 = 0x0f;
    pub const CON_FS_44100: u32 = 0;
    pub const CON_FS_48000: u32 = 2;
    pub const CON_FS_32000: u32 = 3;
    /// `SNDRV_PCM_DEFAULT_CON_SPDIF`: consumer, PCM, original, 48 kHz.
    pub const DEFAULT_CONSUMER: u32 = ((CON_ORIGINAL | 0x02) << 8) | (CON_FS_48000 << 24);
}

/// The smallest all-ones mask holding `n` values.
fn field_mask(n: usize) -> u16 {
    n.next_power_of_two() as u16 - 1
}

impl Codec {
    /// Add a control. One with the same name replaces nothing: the first
    /// stays, as the second `snd_ctl_add` would fail.
    pub(crate) fn add(&mut self, (name, op): Template) -> usize {
        if let Some(at) = self.find(name) {
            return at;
        }
        self.controls.push(Control {
            name: Cow::Borrowed(name),
            op,
            db: None,
            with_headphone: false,
            mute_led: false,
            follower: None,
        });
        self.controls.len() - 1
    }

    pub(crate) fn add_all(&mut self, list: &[Template]) {
        for t in list {
            let _ = self.add(*t);
        }
    }

    pub(crate) fn add_named(&mut self, name: alloc::string::String, op: Op, db: Option<Db>) {
        if self.find(&name).is_some() {
            return;
        }
        self.controls.push(Control {
            name: Cow::Owned(name),
            op,
            db,
            with_headphone: false,
            mute_led: false,
            follower: None,
        });
    }

    pub fn find(&self, name: &str) -> Option<usize> {
        self.controls.iter().position(|c| c.name == name)
    }

    pub(crate) fn find_mut(&mut self, name: &str) -> Option<&mut Control> {
        self.controls.iter_mut().find(|c| c.name == name)
    }

    pub(crate) fn remove(&mut self, name: &str) {
        self.controls.retain(|c| c.name != name);
    }

    fn rename(&mut self, from: &str, to: &str, suffix: &str) {
        let from = alloc::format!("{from} {suffix}");
        if let Some(c) = self.find_mut(&from) {
            c.name = Cow::Owned(alloc::format!("{to} {suffix}"));
        }
    }

    /// Rename a volume and its switch (`snd_ac97_rename_vol_ctl`).
    pub(crate) fn rename_pair(&mut self, from: &str, to: &str) {
        self.rename(from, to, "Switch");
        self.rename(from, to, "Volume");
    }

    /// Exchange two controls' names (`snd_ac97_swap_ctl`).
    pub(crate) fn swap(&mut self, a: &str, b: &str) -> bool {
        let (Some(x), Some(y)) = (self.find(a), self.find(b)) else {
            return false;
        };
        let name = core::mem::take(&mut self.controls[x].name);
        self.controls[x].name = core::mem::replace(&mut self.controls[y].name, name);
        true
    }

    /// Give a control that has a decibel scale another one (`reset_tlv`).
    pub(crate) fn rescale(&mut self, name: &str, db: Db) {
        if let Some(c) = self.find_mut(name) {
            if c.db.is_some() {
                c.db = Some(db);
            }
        }
    }

    pub fn controls(&self) -> &[Control] {
        &self.controls
    }

    pub fn control_info(&self, index: usize) -> Option<Info> {
        Some(self.op_info(self.controls.get(index)?.op))
    }

    fn op_info(&self, op: Op) -> Info {
        let field = |mask: u8, stereo: bool| Info {
            shape: if mask == 1 {
                Shape::Switch
            } else {
                Shape::Integer(i32::from(mask))
            },
            channels: 1 + u8::from(stereo),
            read_only: false,
        };
        let items = |items: Items| Info {
            shape: Shape::Enum(items),
            channels: 1,
            read_only: false,
        };
        let status = |read_only: bool| Info {
            shape: Shape::Status,
            channels: 1,
            read_only,
        };
        match op {
            Op::Bits(b) | Op::Spsa(b) => field(b.mask, b.stereo()),
            Op::Enum {
                shift,
                rshift,
                items: list,
                ..
            } => Info {
                channels: 1 + u8::from(shift != rshift),
                ..items(list)
            },
            Op::PagedEnum { items: list, .. } | Op::ChannelMode { items: list } => items(list),
            Op::SpdifConMask | Op::SpdifProMask => status(true),
            Op::SpdifDefault => status(false),
            Op::AdPcm {
                shift,
                rshift,
                mask,
                ..
            } => field(
                mask,
                shift != rshift && self.flags & flag::STEREO_MUTES != 0,
            ),
            Op::AdPcmVolume { .. } => field(31, true),
            Op::SurroundJackMode => items(JACK_MODES),
            Op::YmfSpeaker => items(YMF_SPEAKERS),
            Op::YmfSpdifPin => items(YMF_PINS),
            Op::StacOutputJack { .. } => items(STAC_OUTPUTS),
            Op::StacBias
            | Op::AdLineHeadphoneSwap
            | Op::Ad1986LineSurroundSwap
            | Op::Ad1986Spread
            | Op::Ad1986MicLineSwap => field(1, false),
            Op::AdDownmix => items(AD_DOWNMIX),
            Op::Ad1985Vref | Op::Ad1986Vref => items(AD_VREF),
            Op::Alc655Route => items(if self.dev_flags != 0 {
                ALC658_ROUTES
            } else {
                ALC655_ROUTES
            }),
            Op::Cm9761SpdifSource => items(CM9761_SOURCES),
            Op::Vt1617aSmart51 => items(SMART51),
            Op::Vt1618AuxJack => items(VT1618_AUX),
            Op::Master { switch: true } => field(1, false),
            Op::Master { switch: false } => field(self.masters.volume_max as u8, false),
        }
    }

    pub fn get_control(&mut self, index: usize) -> Result<Value, Error> {
        let c = self.controls.get(index).ok_or(Error::NoControl)?;
        if let Some(user) = c.follower {
            return Ok(Value::Pair(user));
        }
        let op = c.op;
        let status = |s: u32| Value::Status(s.to_le_bytes());
        Ok(match op {
            Op::SpdifConMask => status(
                iec958::PROFESSIONAL
                    | iec958::NONAUDIO
                    | iec958::CON_EMPHASIS_5015
                    | iec958::CON_NOT_COPYRIGHT
                    | (iec958::CON_CATEGORY | iec958::CON_ORIGINAL) << 8
                    | iec958::CON_FS << 24,
            ),
            Op::SpdifProMask => status(
                iec958::PROFESSIONAL
                    | iec958::NONAUDIO
                    | iec958::PRO_FS
                    | iec958::PRO_EMPHASIS_5015,
            ),
            Op::SpdifDefault => status(self.spdif_status),
            _ => {
                let info = self.op_info(op);
                let v = self.get_pair(op).map(|v| v.clamp(0, info.shape.max()));
                Value::Pair(if info.channels == 1 { [v[0]; 2] } else { v })
            }
        })
    }

    /// Write a control; whether anything changed.
    pub fn set_control(&mut self, index: usize, value: Value) -> Result<bool, Error> {
        let c = self.controls.get(index).ok_or(Error::NoControl)?;
        let (op, headphone, led, follower) =
            (c.op, c.with_headphone, c.mute_led, c.follower.is_some());
        let info = self.op_info(op);
        if info.read_only {
            return Err(Error::ReadOnly);
        }
        let pair = match (value, info.shape) {
            (Value::Status(s), Shape::Status) => {
                return Ok(self.set_spdif_default(s));
            }
            (Value::Pair(p), shape) if shape != Shape::Status => {
                let p = if info.channels == 1 { [p[0]; 2] } else { p };
                if p.iter().any(|v| !(0..=shape.max()).contains(v)) {
                    return Err(Error::Invalid);
                }
                p
            }
            _ => return Err(Error::Invalid),
        };
        if let Op::Master { switch } = op {
            return Ok(self.set_master(switch, pair[0]));
        }
        if follower {
            let changed = self.controls[index].follower != Some(pair);
            self.controls[index].follower = Some(pair);
            if changed {
                self.apply_follower(index);
            }
            return Ok(changed);
        }
        let changed = self.set_pair(op, pair);
        if changed && headphone {
            if let Op::Bits(b) = op {
                let _ = self.set_pair(
                    Op::Bits(Bits {
                        reg: regs::HEADPHONE,
                        ..b
                    }),
                    pair,
                );
            }
        }
        if changed && led {
            if let Op::Bits(b) = op {
                let mask = if b.stereo() {
                    regs::MUTE_MASK_STEREO
                } else {
                    regs::MUTE_MASK_MONO
                };
                let muted = self.cached(regs::MASTER) & mask == mask;
                let _ = self.update_bits(
                    regs::POWERDOWN,
                    regs::pd::EAPD,
                    if muted { regs::pd::EAPD } else { 0 },
                );
            }
        }
        Ok(changed)
    }

    fn get_pair(&mut self, op: Op) -> [i32; 2] {
        let one = |v: u16| [i32::from(v); 2];
        match op {
            Op::Bits(b) | Op::Spsa(b) => {
                let page = self.enter_page(b);
                let reg = self.read_cache(b.reg);
                self.leave_page(page);
                let field = |shift: u8| {
                    let v = i32::from(reg >> shift) & i32::from(b.mask);
                    if b.invert {
                        i32::from(b.mask) - v
                    } else {
                        v
                    }
                };
                [field(b.shift), field(b.rshift)]
            }
            Op::Enum {
                reg,
                shift,
                rshift,
                items,
            } => {
                let v = self.read_cache(reg);
                let mask = field_mask(items.len());
                [
                    i32::from((v >> shift) & mask),
                    i32::from((v >> rshift) & mask),
                ]
            }
            Op::PagedEnum {
                reg, shift, mask, ..
            } => {
                // The cache holds the vendor page.
                one((self.read_cache(reg) >> shift) & u16::from(mask))
            }
            Op::AdPcm {
                codec,
                shift,
                rshift,
                mask,
            } => {
                let (reg, mask) = (self.ad.pcmreg[usize::from(codec)], u16::from(mask));
                [
                    i32::from(mask - ((reg >> shift) & mask)),
                    i32::from(mask - ((reg >> rshift) & mask)),
                ]
            }
            Op::AdPcmVolume { codec } => {
                let reg = self.ad.pcmreg[usize::from(codec)];
                [31 - i32::from((reg >> 8) & 31), 31 - i32::from(reg & 31)]
            }
            Op::SurroundJackMode => one(u16::from(self.indep_surround)),
            Op::ChannelMode { .. } => one(u16::from(self.channel_mode)),
            // 0 is no valid speaker type; it reads as the first.
            Op::YmfSpeaker => {
                one(((self.cached(regs::YMF7X3_3D_MODE_SEL) >> 10) & 3).saturating_sub(1))
            }
            Op::YmfSpdifPin => {
                let v = self.cached(regs::YMF7X3_DIT_CTRL);
                one(if v & 0x08 != 0 {
                    2
                } else {
                    u16::from(v & 0x20 != 0)
                })
            }
            Op::StacOutputJack { shift } => {
                let v = self.cached(regs::SIGMATEL_OUTSEL) >> shift;
                one(if v & 4 == 0 { 0 } else { 1 + (v & 3) })
            }
            Op::StacBias => one((self.read_cache(regs::SIGMATEL_BIAS2) >> 4) & 1),
            Op::AdLineHeadphoneSwap => {
                let line = self.cached(regs::AD_MISC) & ad198x::LOSEL == 0;
                one(u16::from(line != self.ad.lo_as_master))
            }
            Op::AdDownmix => {
                let v = self.cached(regs::AD_MISC);
                one(if v & ad198x::DMIX1 == 0 {
                    0
                } else {
                    1 + ((v >> 8) & 1)
                })
            }
            Op::Ad1985Vref => {
                let v = (self.cached(regs::AD_MISC) & ad198x::VREF_MASK) >> ad198x::VREF_SHIFT;
                one([2, 0, 1, 3][usize::from(v)])
            }
            Op::Ad1986Vref => {
                let v = self.cached(regs::AD_MISC2);
                one(if v & ad1986::MVREF0 != 0 {
                    2
                } else if v & ad1986::MVREF1 != 0 {
                    3
                } else {
                    u16::from(v & ad1986::MVREF2 != 0)
                })
            }
            Op::Ad1986LineSurroundSwap => {
                one(u16::from(self.cached(regs::AD_MISC3) & ad1986::LOSEL != 0))
            }
            Op::Ad1986Spread => one(u16::from(self.cached(regs::AD_MISC) & ad1986::SPRD != 0)),
            Op::Ad1986MicLineSwap => one(u16::from(self.ad.swap_mic_linein)),
            Op::Alc655Route => {
                // 3 is the digital input on an ALC658 and reserved on an
                // ALC655. (Linux has it the other way round, and so never
                // shows the ALC658's.)
                let v = (self.cached(regs::ALC650_MULTICH) >> 12) & 3;
                one(if self.dev_flags == 0 && v == 3 { 0 } else { v })
            }
            Op::Cm9761SpdifSource => one(if self.cached(regs::CM9761_FUNC) & 1 != 0 {
                2
            } else {
                u16::from(self.cached(regs::CM9761_SPDIF_CTRL) & 2 != 0)
            }),
            // Bit 14 of 0x7a and bit 8 of 0x20 (table 6 of the data sheet).
            Op::Vt1617aSmart51 => {
                let smart = self.read(0x7a) >> 14;
                let select = (self.read(0x20) >> 8) & 1;
                one((smart << 1) + select)
            }
            Op::Vt1618AuxJack => one((self.read(0x5c) >> 3) & 1),
            Op::Master { switch: true } => one(u16::from(self.masters.switch)),
            Op::Master { switch: false } => [self.masters.volume; 2],
            Op::SpdifConMask | Op::SpdifProMask | Op::SpdifDefault => [0; 2],
        }
    }

    fn set_pair(&mut self, op: Op, v: [i32; 2]) -> bool {
        let first = v[0] as u16;
        match op {
            Op::Bits(b) => {
                let (mask, value) = Self::encode(b, v);
                let page = self.enter_page(b);
                let changed = self.update_bits(b.reg, mask, value);
                self.leave_page(page);
                changed
            }
            Op::Spsa(b) => {
                let (mask, value) = Self::encode(b, v);
                let old = self.read_cache(b.reg);
                if (old & mask) == value {
                    return false;
                }
                self.with_spdif_off(|c| c.update_bits(b.reg, mask, value))
            }
            Op::Enum {
                reg,
                shift,
                rshift,
                items,
            } => {
                let bits = field_mask(items.len());
                let mut mask = bits << shift;
                let mut value = first << shift;
                if shift != rshift {
                    mask |= bits << rshift;
                    value |= (v[1] as u16) << rshift;
                }
                self.update_bits(reg, mask, value)
            }
            Op::PagedEnum {
                reg, shift, mask, ..
            } => self.update_bits_page(
                reg,
                u16::from(mask) << shift,
                first << shift,
                regs::PAGE_VENDOR,
            ),
            Op::AdPcm {
                codec,
                shift,
                rshift,
                mask,
            } => {
                let mask = u16::from(mask);
                let mut bits = mask << shift;
                let mut value = (mask - (first & mask)) << shift;
                if shift != rshift && self.flags & flag::STEREO_MUTES != 0 {
                    bits |= mask << rshift;
                    value |= (mask - (v[1] as u16 & mask)) << rshift;
                }
                self.update_ad_pcm(codec, bits, value)
            }
            Op::AdPcmVolume { codec } => {
                let value = ((31 - (first & 31)) << 8) | (31 - (v[1] as u16 & 31));
                self.update_ad_pcm(codec, 0x1f1f, value)
            }
            Op::SurroundJackMode => {
                let indep = first != 0;
                let changed = core::mem::replace(&mut self.indep_surround, indep) != indep;
                self.jacks_changed(changed)
            }
            Op::ChannelMode { .. } => {
                let changed =
                    core::mem::replace(&mut self.channel_mode, first as u8) != first as u8;
                self.jacks_changed(changed)
            }
            Op::YmfSpeaker => self.update(regs::YMF7X3_3D_MODE_SEL, (first + 1) << 10),
            Op::YmfSpdifPin => self.update_bits(
                regs::YMF7X3_DIT_CTRL,
                0x28,
                [0, 0x20, 0x08][usize::from(first)],
            ),
            Op::StacOutputJack { shift } => {
                let value = if first == 0 { 0 } else { 4 | (first - 1) };
                self.update_bits_page(
                    regs::SIGMATEL_OUTSEL,
                    7 << shift,
                    value << shift,
                    regs::PAGE_VENDOR,
                )
            }
            Op::StacBias => {
                self.write(regs::SIGMATEL_BIAS1, 0xabba);
                let changed = self.update_bits(regs::SIGMATEL_BIAS2, 0x10, first << 4);
                self.write(regs::SIGMATEL_BIAS1, 0);
                changed
            }
            Op::AdLineHeadphoneSwap => {
                let swapped = (first == 0) != self.ad.lo_as_master;
                let bits = ad198x::LOSEL | ad198x::HPSEL;
                self.update_bits(regs::AD_MISC, bits, if swapped { bits } else { 0 })
            }
            Op::AdDownmix => {
                let value = if first == 0 {
                    0
                } else {
                    ad198x::DMIX1 | (first - 1) << 8
                };
                self.update_bits(regs::AD_MISC, ad198x::DMIX0 | ad198x::DMIX1, value)
            }
            Op::Ad1985Vref => self.update_bits(
                regs::AD_MISC,
                ad198x::VREF_MASK,
                [1u16, 2, 0, 3][usize::from(first)] << ad198x::VREF_SHIFT,
            ),
            Op::Ad1986Vref => {
                let (c, l, m) = [
                    (0, 0, 0),
                    (ad1986::CVREF2, ad1986::LVREF2, ad1986::MVREF2),
                    (ad1986::CVREF0, ad1986::LVREF0, ad1986::MVREF0),
                    (ad1986::CVREF1, ad1986::LVREF1, ad1986::MVREF1),
                ][usize::from(first)];
                let center = self.update_bits(regs::AD_MISC2, ad1986::CVREF_MASK, c);
                let line = self.update_bits(regs::AD_MISC3, ad1986::LVREF_MASK, l);
                let mic = self.update_bits(regs::AD_MISC2, ad1986::MVREF_MASK, m);
                center | line | mic
            }
            // The surround amplifiers take the front DAC when either the
            // exchange or the spread asks for it.
            Op::Ad1986LineSurroundSwap => {
                let spread = self.cached(regs::AD_MISC) & ad1986::SPRD != 0;
                let on = first != 0;
                let a = self.update_bits(
                    regs::AD_MISC3,
                    ad1986::LOSEL,
                    if on { ad1986::LOSEL } else { 0 },
                );
                let b = self.ad1986_surround_select(on || spread);
                a | b
            }
            Op::Ad1986Spread => {
                let swapped = self.cached(regs::AD_MISC3) & ad1986::LOSEL != 0;
                let on = first != 0;
                let a = self.update_bits(
                    regs::AD_MISC,
                    ad1986::SPRD,
                    if on { ad1986::SPRD } else { 0 },
                );
                let b = self.ad1986_surround_select(on || swapped);
                a | b
            }
            Op::Ad1986MicLineSwap => {
                let swap = first != 0;
                let changed = core::mem::replace(&mut self.ad.swap_mic_linein, swap) != swap;
                self.jacks_changed(changed)
            }
            Op::Alc655Route => self.update_bits_page(
                regs::ALC650_MULTICH,
                3 << 12,
                first << 12,
                regs::PAGE_VENDOR,
            ),
            Op::Cm9761SpdifSource => {
                let a = self.update_bits(regs::CM9761_FUNC, 1, u16::from(first == 2));
                if first == 2 {
                    return a;
                }
                a | self.update_bits(regs::CM9761_SPDIF_CTRL, 2, first << 1)
            }
            Op::Vt1617aSmart51 => {
                let smart = self.read(0x7a);
                let select = self.read(0x20);
                let new_smart = (smart & 0x3fff) | (first >> 1) << 14;
                let new_select = (select & 0xfeff) | (first & 1) << 8;
                self.write_cache(0x7a, new_smart);
                self.write_cache(0x20, new_select);
                smart != new_smart || select != new_select
            }
            // The rear surround DAC's power, then what the jack is.
            Op::Vt1618AuxJack => {
                let a = self.update_bits(0x5c, 0x08, first << 3);
                let b = self.update_bits(0x76, 0x08, first << 3);
                a | b
            }
            Op::Master { .. } | Op::SpdifConMask | Op::SpdifProMask | Op::SpdifDefault => false,
        }
    }

    /// The mask and value of a pair of fields.
    fn encode(b: Bits, v: [i32; 2]) -> (u16, u16) {
        let full = u16::from(b.mask);
        let field = |v: i32| {
            let v = v as u16 & full;
            if b.invert {
                full - v
            } else {
                v
            }
        };
        let (mut mask, mut value) = (full << b.shift, field(v[0]) << b.shift);
        if b.stereo() {
            mask |= full << b.rshift;
            value |= field(v[1]) << b.rshift;
        }
        (mask, value)
    }

    fn jacks_changed(&mut self, changed: bool) -> bool {
        if changed {
            if let Some(update) = self.build.update_jacks {
                update(self);
            }
        }
        changed
    }

    fn ad1986_surround_select(&mut self, front: bool) -> bool {
        self.update_bits(
            regs::AD_MISC,
            ad1986::SOSEL,
            if front { ad1986::SOSEL } else { 0 },
        )
    }

    /// Change one AD18xx codec's PCM volume. The three codecs share the
    /// register, so the other two are deselected for the write.
    fn update_ad_pcm(&mut self, codec: u8, mask: u16, value: u16) -> bool {
        let at = usize::from(codec);
        let old = self.ad.pcmreg[at];
        let new = (old & !mask) | (value & mask);
        if old == new {
            return false;
        }
        let cfg = self.read_cache(regs::AD_SERIAL_CFG);
        self.ad.pcmreg[at] = new;
        self.bus_write(
            regs::AD_SERIAL_CFG,
            (cfg & !0x7000) | self.ad.unchained[at] | self.ad.chained[at],
        );
        self.bus_write(regs::PCM, new);
        self.bus_write(regs::AD_SERIAL_CFG, cfg | 0x7000);
        true
    }

    /// Run `f` with the S/PDIF output disabled, then enable it again if it
    /// was on: the control register takes no change while it runs.
    pub(crate) fn with_spdif_off(&mut self, f: impl FnOnce(&mut Self) -> bool) -> bool {
        let on = self.read_cache(regs::EXTENDED_STATUS) & ea::SPDIF != 0;
        let _ = self.update_bits(regs::EXTENDED_STATUS, ea::SPDIF, 0);
        let changed = f(self);
        if on {
            let _ = self.update_bits(regs::EXTENDED_STATUS, ea::SPDIF, ea::SPDIF);
        }
        changed
    }

    /// Set the channel status and program it (`snd_ac97_spdif_default_put`).
    fn set_spdif_default(&mut self, s: [u8; 4]) -> bool {
        let s = u32::from_le_bytes(s);
        let mut new = s & (iec958::PROFESSIONAL | iec958::NONAUDIO);
        let mut val = new as u16;
        if s & iec958::PROFESSIONAL != 0 {
            new |= s & (iec958::PRO_FS | iec958::PRO_EMPHASIS_5015);
            val |= match new & iec958::PRO_FS {
                iec958::PRO_FS_44100 => 0,
                iec958::PRO_FS_48000 => 2 << 12,
                iec958::PRO_FS_32000 => 3 << 12,
                _ => 1 << 12,
            };
            if new & iec958::PRO_EMPHASIS == iec958::PRO_EMPHASIS_5015 {
                val |= sc::PRE;
            }
        } else {
            new |= s & (iec958::CON_EMPHASIS_5015 | iec958::CON_NOT_COPYRIGHT);
            new |= s & (iec958::CON_CATEGORY | iec958::CON_ORIGINAL) << 8;
            new |= s & iec958::CON_FS << 24;
            if new & iec958::CON_EMPHASIS == iec958::CON_EMPHASIS_5015 {
                val |= sc::PRE;
            }
            if new & iec958::CON_NOT_COPYRIGHT == 0 {
                val |= sc::COPY;
            }
            val |= (((new >> 8) & 0xff) as u16) << 4;
            val |= match (new >> 24) & 0xff {
                iec958::CON_FS_44100 => 0,
                iec958::CON_FS_48000 => 2 << 12,
                iec958::CON_FS_32000 => 3 << 12,
                _ => 1 << 12,
            };
        }
        let changed = core::mem::replace(&mut self.spdif_status, new) != new;
        let written = if self.flags & flag::CS_SPDIF != 0 {
            // Cirrus: 0 is 48 kHz and 1 is 44.1 kHz.
            let rate = u16::from(val & sc::SPSR_MASK == 0);
            self.update_bits(regs::CSR_SPDIF, 0x3fff, (val & 0xcfff) | rate << 12)
        } else if self.flags & flag::CX_SPDIF != 0 {
            let copyright = new & (iec958::CON_EMPHASIS_5015 | iec958::CON_NOT_COPYRIGHT) == 0;
            let mut v = if copyright { regs::CXR_COPYRGT } else { 0 };
            v |= if new & iec958::NONAUDIO != 0 {
                regs::CXR_SPDIF_AC3
            } else {
                regs::CXR_SPDIF_PCM
            };
            self.update_bits(
                regs::CXR_AUDIO_MISC,
                regs::CXR_SPDIF_MASK | regs::CXR_COPYRGT,
                v,
            )
        } else if self.id == regs::id::YMF743 {
            self.update_bits(
                regs::YMF7X3_DIT_CTRL,
                0xff38,
                ((val << 4) & 0xff00) | ((val << 2) & 0x0038),
            )
        } else {
            self.with_spdif_off(|c| c.update_bits(regs::SPDIF, 0x3fff, val))
        };
        changed | written
    }

    // ── virtual master ──────────────────────────────────────────────

    /// Create a master over `followers`, those that exist
    /// (`snd_ac97_add_vmaster`). It starts at its loudest, so adding it
    /// changes nothing.
    pub(crate) fn add_master(&mut self, name: &'static str, db: Option<Db>, followers: &[&str]) {
        let found: alloc::vec::Vec<usize> = followers.iter().filter_map(|n| self.find(n)).collect();
        let Some(&first) = found.first() else {
            return;
        };
        let shape = self.op_info(self.controls[first].op).shape;
        let switch = shape == Shape::Switch;
        if switch {
            self.masters.switch = true;
        } else {
            self.masters.volume_max = shape.max();
            self.masters.volume = shape.max();
        }
        for i in found {
            if let Ok(Value::Pair(v)) = self.get_control(i) {
                self.controls[i].follower = Some(v);
            }
        }
        let at = self.add((name, Op::Master { switch }));
        self.controls[at].db = db;
    }

    fn set_master(&mut self, switch: bool, value: i32) -> bool {
        let changed = if switch {
            core::mem::replace(&mut self.masters.switch, value != 0) != (value != 0)
        } else {
            core::mem::replace(&mut self.masters.volume, value) != value
        };
        if changed {
            for i in 0..self.controls.len() {
                if self.controls[i].follower.is_some() {
                    self.apply_follower(i);
                }
            }
        }
        changed
    }

    /// Program a follower: what the user set, lowered by the master.
    fn apply_follower(&mut self, index: usize) {
        let c = &self.controls[index];
        let (Some(user), op) = (c.follower, c.op) else {
            return;
        };
        let shape = self.op_info(op).shape;
        let v = if shape == Shape::Switch {
            user.map(|v| if self.masters.switch { v } else { 0 })
        } else {
            let less = self.masters.volume_max - self.masters.volume;
            user.map(|v| (v - less).clamp(0, shape.max()))
        };
        let _ = self.set_pair(op, v);
    }

    // ── the amplifier bit ───────────────────────────────────────────

    /// The amplifier bit is active high on this board (`set_inv_eapd`).
    pub(crate) fn invert_eapd(&mut self) -> bool {
        let Some(c) = self.find_mut("External Amplifier") else {
            return false;
        };
        c.op = Op::Bits(Bits::single(regs::POWERDOWN, 15, 1, false));
        let _ = self.update_bits(regs::POWERDOWN, regs::pd::EAPD, regs::pd::EAPD);
        self.scaps |= scap::INV_EAPD;
        true
    }
}
