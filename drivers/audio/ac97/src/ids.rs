// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/ac97/ac97_codec.c (snd_ac97_codec_id_vendors,
//   snd_ac97_codec_ids, snd_ac97_get_name) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ac97/ac97_codec.c
// Modified 2026-12-24: tables and name lookup translated to Rust.
// Linux kernel credits: see LICENSES.md.

//! Codec identification: the vendor and chip tables.

use alloc::string::String;
use core::fmt::Write as _;

use crate::codec::{flag, Codec};
use crate::patch;

#[derive(Copy, Clone, Debug)]
pub struct Entry {
    pub id: u32,
    /// The bits of an id that name the chip; the rest are its revision.
    pub mask: u32,
    pub name: &'static str,
    /// What the chip needs beyond the standard.
    pub(crate) patch: Option<fn(&mut Codec)>,
    pub flags: u32,
}

const fn entry(
    id: u32,
    mask: u32,
    name: &'static str,
    patch: Option<fn(&mut Codec)>,
    flags: u32,
) -> Entry {
    Entry {
        id,
        mask,
        name,
        patch,
        flags,
    }
}

/// Vendors by the first three bytes of the id.
const VENDORS: &[(u32, &str)] = &[
    (0x4144_5300, "Analog Devices"),
    (0x414b_4d00, "Asahi Kasei"),
    (0x414c_4300, "Realtek"),
    (0x414c_4700, "Realtek"),
    (0x415a_5400, "Aztech Labs (emulated)"),
    (0x434d_4900, "C-Media Electronics"),
    (0x4352_5900, "Cirrus Logic"),
    (0x4358_5400, "Conexant"),
    (0x4454_3000, "Diamond Technology"),
    (0x454d_4300, "eMicro"),
    (0x4583_8300, "ESS Technology"),
    (0x4852_5300, "Intersil"),
    (0x4943_4500, "ICEnsemble"),
    (0x4954_4500, "ITE Tech.Inc"),
    (0x4e53_4300, "National Semiconductor"),
    (0x5053_4300, "Philips"),
    (0x5349_4c00, "Silicon Laboratory"),
    (0x5354_4d00, "STMicroelectronics"),
    (0x5452_4100, "TriTech"),
    (0x5458_4e00, "Texas Instruments"),
    (0x5649_4100, "VIA Technologies"),
    (0x5745_4300, "Winbond"),
    (0x574d_4c00, "Wolfson"),
    (0x594d_4800, "Yamaha"),
    (0x8384_7600, "SigmaTel"),
];

#[rustfmt::skip]
pub(crate) const CODECS: &[Entry] = &[
    entry(0x4144_5303, 0xffff_ffff, "AD1819", Some(patch::ad1819), 0),
    entry(0x4144_5340, 0xffff_ffff, "AD1881", Some(patch::ad1881), 0),
    entry(0x4144_5348, 0xffff_ffff, "AD1881A", Some(patch::ad1881), 0),
    entry(0x4144_5360, 0xffff_ffff, "AD1885", Some(patch::ad1885), 0),
    entry(0x4144_5361, 0xffff_ffff, "AD1886", Some(patch::ad1886), 0),
    entry(0x4144_5362, 0xffff_ffff, "AD1887", Some(patch::ad1881), 0),
    entry(0x4144_5363, 0xffff_ffff, "AD1886A", Some(patch::ad1881), 0),
    entry(0x4144_5368, 0xffff_ffff, "AD1888", Some(patch::ad1888), 0),
    entry(0x4144_5370, 0xffff_ffff, "AD1980", Some(patch::ad1980), 0),
    entry(0x4144_5372, 0xffff_ffff, "AD1981A", Some(patch::ad1981a), 0),
    entry(0x4144_5374, 0xffff_ffff, "AD1981B", Some(patch::ad1981b), 0),
    entry(0x4144_5375, 0xffff_ffff, "AD1985", Some(patch::ad1985), 0),
    entry(0x4144_5378, 0xffff_ffff, "AD1986", Some(patch::ad1986), 0),
    entry(0x414b_4d00, 0xffff_ffff, "AK4540", None, 0),
    entry(0x414b_4d01, 0xffff_ffff, "AK4542", None, 0),
    entry(0x414b_4d02, 0xffff_ffff, "AK4543", None, 0),
    entry(0x414b_4d06, 0xffff_ffff, "AK4544A", None, 0),
    entry(0x414b_4d07, 0xffff_ffff, "AK4545", None, 0),
    entry(0x414c_4300, 0xffff_ff00, "ALC100,100P", None, 0),
    entry(0x414c_4710, 0xffff_fff0, "ALC200,200P", None, 0),
    entry(0x414c_4721, 0xffff_ffff, "ALC650D", None, 0),
    entry(0x414c_4722, 0xffff_ffff, "ALC650E", None, 0),
    entry(0x414c_4723, 0xffff_ffff, "ALC650F", None, 0),
    entry(0x414c_4720, 0xffff_fff0, "ALC650", Some(patch::alc650), 0),
    entry(0x414c_4730, 0xffff_ffff, "ALC101", None, 0),
    entry(0x414c_4740, 0xffff_fff0, "ALC202", None, 0),
    entry(0x414c_4750, 0xffff_fff0, "ALC250", None, 0),
    entry(0x414c_4760, 0xffff_fff0, "ALC655", Some(patch::alc655), 0),
    entry(0x414c_4770, 0xffff_fff0, "ALC203", Some(patch::alc203), 0),
    entry(0x414c_4781, 0xffff_ffff, "ALC658D", None, 0),
    entry(0x414c_4780, 0xffff_fff0, "ALC658", Some(patch::alc655), 0),
    entry(0x414c_4790, 0xffff_fff0, "ALC850", Some(patch::alc850), 0),
    entry(0x415a_5401, 0xffff_ffff, "AZF3328", Some(patch::aztech_azf3328), 0),
    entry(0x434d_4941, 0xffff_ffff, "CMI9738", Some(patch::cm9738), 0),
    entry(0x434d_4961, 0xffff_ffff, "CMI9739", Some(patch::cm9739), 0),
    entry(0x434d_4969, 0xffff_ffff, "CMI9780", Some(patch::cm9780), 0),
    entry(0x434d_4978, 0xffff_ffff, "CMI9761A", Some(patch::cm9761), 0),
    entry(0x434d_4982, 0xffff_ffff, "CMI9761B", Some(patch::cm9761), 0),
    entry(0x434d_4983, 0xffff_ffff, "CMI9761A+", Some(patch::cm9761), 0),
    entry(0x4352_5900, 0xffff_fff8, "CS4297", None, 0),
    entry(0x4352_5910, 0xffff_fff8, "CS4297A", Some(patch::cirrus_spdif), 0),
    entry(0x4352_5920, 0xffff_fff8, "CS4298", Some(patch::cirrus_spdif), 0),
    entry(0x4352_5928, 0xffff_fff8, "CS4294", None, 0),
    entry(0x4352_5930, 0xffff_fff8, "CS4299", Some(patch::cirrus_cs4299), 0),
    entry(0x4352_5948, 0xffff_fff8, "CS4201", None, 0),
    entry(0x4352_5958, 0xffff_fff8, "CS4205", Some(patch::cirrus_spdif), 0),
    entry(0x4352_5960, 0xffff_fff8, "CS4291", None, 0),
    entry(0x4352_5970, 0xffff_fff8, "CS4202", None, 0),
    entry(0x4358_5421, 0xffff_ffff, "HSD11246", None, 0),
    entry(0x4358_5428, 0xffff_fff8, "Cx20468", Some(patch::conexant), 0),
    entry(0x4358_5430, 0xffff_ffff, "Cx20468-31", Some(patch::conexant), 0),
    entry(0x4358_5431, 0xffff_ffff, "Cx20551", Some(patch::cx20551), 0),
    entry(0x4454_3031, 0xffff_fff0, "DT0398", None, 0),
    entry(0x454d_4328, 0xffff_ffff, "EM28028", None, 0),
    entry(0x4583_8308, 0xffff_ffff, "ESS1988", None, 0),
    entry(0x4852_5300, 0xffff_ff00, "HMP9701", None, 0),
    entry(0x4943_4501, 0xffff_ffff, "ICE1230", None, 0),
    entry(0x4943_4511, 0xffff_ffff, "ICE1232", None, 0),
    entry(0x4943_4514, 0xffff_ffff, "ICE1232A", None, 0),
    entry(0x4943_4551, 0xffff_ffff, "VT1616", Some(patch::vt1616), 0),
    entry(0x4943_4552, 0xffff_ffff, "VT1616i", Some(patch::vt1616), 0),
    entry(0x4954_4520, 0xffff_ffff, "IT2226E", None, 0),
    entry(0x4954_4561, 0xffff_ffff, "IT2646E", Some(patch::it2646), 0),
    entry(0x4e53_4300, 0xffff_ffff, "LM4540,43,45,46,48", None, 0),
    entry(0x4e53_4331, 0xffff_ffff, "LM4549", None, 0),
    entry(0x4e53_4350, 0xffff_ffff, "LM4550", Some(patch::lm4550), 0),
    entry(0x5349_4c20, 0xffff_ffe0, "Si3036,8", None, 0),
    entry(0x5354_4d02, 0xffff_ffff, "ST7597", None, 0),
    entry(0x5452_4102, 0xffff_ffff, "TR28022", None, 0),
    entry(0x5452_4103, 0xffff_ffff, "TR28023", None, 0),
    entry(0x5452_4106, 0xffff_ffff, "TR28026", None, 0),
    entry(0x5452_4108, 0xffff_ffff, "TR28028", Some(patch::tritech_tr28028), 0),
    entry(0x5452_4123, 0xffff_ffff, "TR28602", None, 0),
    entry(0x5458_4e03, 0xffff_ffff, "TLV320AIC27", None, 0),
    entry(0x5458_4e20, 0xffff_ffff, "TLC320AD9xC", None, 0),
    entry(0x5649_4120, 0xffff_fff0, "VIA1613", Some(patch::vt1613), 0),
    entry(0x5649_4161, 0xffff_ffff, "VIA1612A", None, 0),
    entry(0x5649_4170, 0xffff_ffff, "VIA1617A", Some(patch::vt1617a), 0),
    entry(0x5649_4182, 0xffff_ffff, "VIA1618", Some(patch::vt1618), 0),
    entry(0x5745_4301, 0xffff_ffff, "W83971D", None, 0),
    entry(0x574d_4c00, 0xffff_ffff, "WM9701,WM9701A", None, 0),
    entry(0x574d_4c03, 0xffff_ffff, "WM9703,WM9707,WM9708,WM9717", Some(patch::wolfson03), 0),
    entry(0x574d_4c04, 0xffff_ffff, "WM9704M,WM9704Q", Some(patch::wolfson04), 0),
    entry(0x574d_4c05, 0xffff_ffff, "WM9705,WM9710", Some(patch::wolfson05), 0),
    entry(0x574d_4c09, 0xffff_ffff, "WM9709", None, 0),
    entry(0x574d_4c12, 0xffff_ffff, "WM9711,WM9712,WM9715", Some(patch::wolfson11), 0),
    entry(0x574d_4c13, 0xffff_ffff, "WM9713,WM9714", Some(patch::wolfson13), flag::DEFAULT_POWER_OFF),
    entry(0x594d_4800, 0xffff_ffff, "YMF743", Some(patch::yamaha_ymf743), 0),
    entry(0x594d_4802, 0xffff_ffff, "YMF752", None, 0),
    entry(0x594d_4803, 0xffff_ffff, "YMF753", Some(patch::yamaha_ymf753), 0),
    entry(0x8384_7600, 0xffff_ffff, "STAC9700,83,84", Some(patch::sigmatel_stac9700), 0),
    entry(0x8384_7604, 0xffff_ffff, "STAC9701,3,4,5", None, 0),
    entry(0x8384_7605, 0xffff_ffff, "STAC9704", None, 0),
    entry(0x8384_7608, 0xffff_ffff, "STAC9708,11", Some(patch::sigmatel_stac9708), 0),
    entry(0x8384_7609, 0xffff_ffff, "STAC9721,23", Some(patch::sigmatel_stac9721), 0),
    entry(0x8384_7644, 0xffff_ffff, "STAC9744", Some(patch::sigmatel_stac9744), 0),
    entry(0x8384_7650, 0xffff_ffff, "STAC9750,51", None, 0),
    entry(0x8384_7652, 0xffff_ffff, "STAC9752,53", None, 0),
    entry(0x8384_7656, 0xffff_ffff, "STAC9756,57", Some(patch::sigmatel_stac9756), 0),
    entry(0x8384_7658, 0xffff_ffff, "STAC9758,59", Some(patch::sigmatel_stac9758), 0),
    entry(0x8384_7666, 0xffff_ffff, "STAC9766,67", None, 0),
];

/// The first entry matching `id`.
pub(crate) fn lookup(table: &'static [Entry], id: u32) -> Option<&'static Entry> {
    table.iter().find(|e| e.id == id & e.mask)
}

/// A byte of the vendor's PNP id: some vendors start after 'Z'.
fn printable(x: u32) -> char {
    match (x & 0xff) as u8 {
        x @ b' '..=0x70 => char::from(x),
        x @ 0x71..=0x89 => char::from(x - 0x71 + b'A'),
        _ => '?',
    }
}

/// The chip's name alone.
pub(crate) fn short_name(id: u32) -> &'static str {
    lookup(CODECS, id).map_or("unknown codec", |e| e.name)
}

/// Vendor and chip name, with the revision for a chip that has several.
pub(crate) fn name(id: u32) -> String {
    let Some((_, vendor)) = VENDORS.iter().find(|(v, _)| *v == id & 0xffff_ff00) else {
        return alloc::format!(
            "{id:#x} {}{}{}",
            printable(id >> 24),
            printable(id >> 16),
            printable(id >> 8)
        );
    };
    let mut out = String::from(*vendor);
    let _ = match lookup(CODECS, id) {
        Some(e) if e.mask != u32::MAX => write!(out, " {} rev {}", e.name, id & !e.mask),
        Some(e) => write!(out, " {}", e.name),
        None => write!(out, " id {:x}", id & 0xff),
    };
    out
}
