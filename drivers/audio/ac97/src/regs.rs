// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - include/sound/ac97/regs.h, include/sound/ac97_codec.h (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/include/sound/ac97/regs.h
// - sound/pci/ac97/ac97_patch.c (Analog Devices MISC bits) (GPL-2.0-or-later)
// Modified 2026-12-24: translated to Rust constants for NARF.
// Linux kernel credits: see LICENSES.md.

//! AC'97 registers and bits (Audio Codec '97 revision 2.3), plus the vendor
//! registers the codec patches use. Every register is 16 bits at an even
//! offset below 0x80.

pub const RESET: u8 = 0x00;
pub const MASTER: u8 = 0x02;
pub const HEADPHONE: u8 = 0x04;
pub const MASTER_MONO: u8 = 0x06;
pub const MASTER_TONE: u8 = 0x08;
pub const PC_BEEP: u8 = 0x0a;
pub const PHONE: u8 = 0x0c;
pub const MIC: u8 = 0x0e;
pub const LINE: u8 = 0x10;
pub const CD: u8 = 0x12;
pub const VIDEO: u8 = 0x14;
pub const AUX: u8 = 0x16;
pub const PCM: u8 = 0x18;
pub const REC_SEL: u8 = 0x1a;
pub const REC_GAIN: u8 = 0x1c;
pub const REC_GAIN_MIC: u8 = 0x1e;
pub const GENERAL_PURPOSE: u8 = 0x20;
pub const CONTROL_3D: u8 = 0x22;
pub const INT_PAGING: u8 = 0x24;
pub const POWERDOWN: u8 = 0x26;
pub const EXTENDED_ID: u8 = 0x28;
pub const EXTENDED_STATUS: u8 = 0x2a;
pub const PCM_FRONT_DAC_RATE: u8 = 0x2c;
pub const PCM_SURR_DAC_RATE: u8 = 0x2e;
pub const PCM_LFE_DAC_RATE: u8 = 0x30;
pub const PCM_LR_ADC_RATE: u8 = 0x32;
pub const PCM_MIC_ADC_RATE: u8 = 0x34;
pub const CENTER_LFE_MASTER: u8 = 0x36;
pub const SURROUND_MASTER: u8 = 0x38;
pub const SPDIF: u8 = 0x3a;
pub const EXTENDED_MID: u8 = 0x3c;
pub const EXTENDED_MSTATUS: u8 = 0x3e;
pub const VENDOR_ID1: u8 = 0x7c;
pub const VENDOR_ID2: u8 = 0x7e;

/// Page 1 of the revision 2.3 paged registers.
pub const CODEC_CLASS_REV: u8 = 0x60;
pub const PCI_SVID: u8 = 0x62;
pub const PCI_SID: u8 = 0x64;
pub const FUNC_SELECT: u8 = 0x66;
pub const FUNC_INFO: u8 = 0x68;
pub const SENSE_INFO: u8 = 0x6a;

pub const MUTE_MASK_MONO: u16 = 0x8000;
pub const MUTE_MASK_STEREO: u16 = 0x8080;

/// Capabilities, read from [`RESET`].
pub mod caps {
    pub const DEDICATED_MIC: u16 = 0x0001;
    pub const RESERVED1: u16 = 0x0002;
    pub const BASS_TREBLE: u16 = 0x0004;
    pub const SIM_STEREO: u16 = 0x0008;
    pub const HEADPHONE: u16 = 0x0010;
    pub const LOUDNESS: u16 = 0x0020;
    pub const DAC_18BIT: u16 = 0x0040;
    pub const DAC_20BIT: u16 = 0x0080;
    pub const DAC_MASK: u16 = 0x00c0;
    pub const ADC_18BIT: u16 = 0x0100;
    pub const ADC_20BIT: u16 = 0x0200;
    pub const ADC_MASK: u16 = 0x0300;
    pub const TECH_3D_MASK: u16 = 0x7c00;
}

/// [`GENERAL_PURPOSE`]: which slots carry the second half of a double rate.
pub const GP_DRSS_MASK: u16 = 0x0c00;
pub const GP_DRSS_78: u16 = 0x0400;

/// [`POWERDOWN`] bits.
pub mod pd {
    pub const PR0: u16 = 0x0100;
    pub const PR1: u16 = 0x0200;
    pub const PR2: u16 = 0x0400;
    pub const PR3: u16 = 0x0800;
    pub const PR6: u16 = 0x4000;
    pub const EAPD: u16 = 0x8000;
}

/// [`EXTENDED_ID`] bits.
pub mod ei {
    pub const VRA: u16 = 0x0001;
    pub const DRA: u16 = 0x0002;
    pub const SPDIF: u16 = 0x0004;
    pub const VRM: u16 = 0x0008;
    pub const DACS_SLOT_MASK: u16 = 0x0030;
    pub const DACS_SLOT_SHIFT: u16 = 4;
    pub const CDAC: u16 = 0x0040;
    pub const SDAC: u16 = 0x0080;
    pub const LDAC: u16 = 0x0100;
    pub const AMAP: u16 = 0x0200;
    pub const REV_MASK: u16 = 0x0c00;
    pub const REV_22: u16 = 0x0400;
    pub const REV_23: u16 = 0x0800;
    pub const REV_SHIFT: u16 = 10;
    pub const ADDR_SHIFT: u16 = 14;
}

/// [`EXTENDED_STATUS`] bits.
pub mod ea {
    pub const VRA: u16 = 0x0001;
    pub const DRA: u16 = 0x0002;
    pub const SPDIF: u16 = 0x0004;
    pub const VRM: u16 = 0x0008;
    pub const SPSA_SHIFT: u16 = 4;
    pub const SPSA_MASK: u16 = 0x0030;
    pub const CDAC: u16 = 0x0040;
    pub const SDAC: u16 = 0x0080;
    pub const LDAC: u16 = 0x0100;
    pub const MDAC: u16 = 0x0200;
    pub const SPCV: u16 = 0x0400;
    pub const PRI: u16 = 0x0800;
    pub const PRJ: u16 = 0x1000;
    pub const PRK: u16 = 0x2000;
    pub const PRL: u16 = 0x4000;
}

/// [`SPDIF`] control bits.
pub mod sc {
    pub const PRO: u16 = 0x0001;
    pub const NAUDIO: u16 = 0x0002;
    pub const COPY: u16 = 0x0004;
    pub const PRE: u16 = 0x0008;
    pub const CC_MASK: u16 = 0x07f0;
    pub const CC_SHIFT: u16 = 4;
    pub const L: u16 = 0x0800;
    pub const SPSR_MASK: u16 = 0x3000;
    pub const SPSR_SHIFT: u16 = 12;
    pub const SPSR_44K: u16 = 0x0000;
    pub const SPSR_48K: u16 = 0x2000;
    pub const SPSR_32K: u16 = 0x3000;
    pub const DRS: u16 = 0x4000;
    pub const V: u16 = 0x8000;
}

/// [`INT_PAGING`] page selector.
pub const PAGE_MASK: u16 = 0x000f;
pub const PAGE_VENDOR: u16 = 0;
pub const PAGE_1: u16 = 1;

/// AC-link slots, as bits of a slot mask.
pub mod slot {
    pub const PCM_LEFT: u16 = 1 << 3;
    pub const PCM_RIGHT: u16 = 1 << 4;
    pub const PCM_CENTER: u16 = 1 << 6;
    pub const MIC: u16 = 1 << 6;
    pub const PCM_SLEFT: u16 = 1 << 7;
    pub const PCM_SRIGHT: u16 = 1 << 8;
    pub const LFE: u16 = 1 << 9;
    pub const SPDIF_LEFT: u16 = 1 << 7;
    pub const SPDIF_RIGHT: u16 = 1 << 8;
    pub const SPDIF_LEFT1: u16 = 1 << 6;
    pub const SPDIF_RIGHT1: u16 = 1 << 9;
    pub const SPDIF_LEFT2: u16 = 1 << 10;
    pub const SPDIF_RIGHT2: u16 = 1 << 11;
}

// ── vendor registers ────────────────────────────────────────────────

pub const SIGMATEL_OUTSEL: u8 = 0x64;
pub const SIGMATEL_INSEL: u8 = 0x66;
pub const SIGMATEL_IOMISC: u8 = 0x68;
pub const SIGMATEL_ANALOG: u8 = 0x6c;
pub const SIGMATEL_DAC2INVERT: u8 = 0x6e;
pub const SIGMATEL_BIAS1: u8 = 0x70;
pub const SIGMATEL_BIAS2: u8 = 0x72;
pub const SIGMATEL_VARIOUS: u8 = 0x72;
pub const SIGMATEL_MULTICHN: u8 = 0x74;
pub const SIGMATEL_CIC1: u8 = 0x76;
pub const SIGMATEL_CIC2: u8 = 0x78;

pub const AD_TEST: u8 = 0x5a;
pub const AD_TEST2: u8 = 0x5c;
pub const AD_CODEC_CFG: u8 = 0x70;
pub const AD_JACK_SPDIF: u8 = 0x72;
pub const AD_SERIAL_CFG: u8 = 0x74;
pub const AD_MISC: u8 = 0x76;
/// AD1986.
pub const AD_MISC2: u8 = 0x70;
/// AD1986.
pub const AD_MISC3: u8 = 0x7a;

/// [`AD_MISC`] on AD1888, AD198x.
pub mod ad198x {
    pub const VREF_MASK: u16 = 0x000c;
    pub const VREF_SHIFT: u16 = 2;
    pub const LOSEL: u16 = 0x0020;
    pub const DMIX0: u16 = 0x0100;
    pub const DMIX1: u16 = 0x0200;
    pub const HPSEL: u16 = 0x0400;
    pub const CLDIS: u16 = 0x0800;
    pub const LODIS: u16 = 0x1000;
    pub const MSPLT: u16 = 0x2000;
    pub const AC97NC: u16 = 0x4000;
}

/// AD1986 [`AD_MISC`], [`AD_MISC2`], [`AD_MISC3`] and [`AD_SERIAL_CFG`].
pub mod ad1986 {
    pub const LISEL_MASK: u16 = 0x000c;
    pub const LISEL_SURR: u16 = 0x0004;
    pub const LISEL_MIC: u16 = 0x0008;
    pub const SOSEL: u16 = 0x0020;
    pub const SPRD: u16 = 0x0080;
    pub const CLDIS: u16 = 0x0800;
    pub const SODIS: u16 = 0x1000;
    pub const CVREF0: u16 = 0x0004;
    pub const CVREF1: u16 = 0x0008;
    pub const CVREF2: u16 = 0x0010;
    pub const CVREF_MASK: u16 = 0x001c;
    pub const MVREF0: u16 = 0x0400;
    pub const MVREF1: u16 = 0x0800;
    pub const MVREF2: u16 = 0x1000;
    pub const MVREF_MASK: u16 = 0x1c00;
    pub const LVREF0: u16 = 0x0100;
    pub const LVREF1: u16 = 0x0200;
    pub const LVREF2: u16 = 0x0400;
    pub const LVREF_MASK: u16 = 0x0700;
    pub const LOSEL: u16 = 0x1000;
    pub const OMS_MASK: u16 = 0x0700;
    pub const OMS_M: u16 = 0x0000;
    pub const OMS_L: u16 = 0x0100;
    pub const OMS_C: u16 = 0x0200;
}

pub const CSR_ACMODE: u8 = 0x5e;
pub const CSR_SPDIF: u8 = 0x68;

pub const CXR_AUDIO_MISC: u8 = 0x5c;
pub const CXR_SPDIFEN: u16 = 1 << 3;
pub const CXR_COPYRGT: u16 = 1 << 2;
pub const CXR_SPDIF_MASK: u16 = 3;
pub const CXR_SPDIF_PCM: u16 = 0;
pub const CXR_SPDIF_AC3: u16 = 2;

pub const ALC650_SPDIF_INPUT_STATUS1: u8 = 0x60;
pub const ALC650_SPDIF_INPUT_STATUS2: u8 = 0x62;
pub const ALC650_SURR_DAC_VOL: u8 = 0x64;
pub const ALC650_LFE_DAC_VOL: u8 = 0x66;
pub const ALC650_MULTICH: u8 = 0x6a;
pub const ALC650_REVISION: u8 = 0x6e;
pub const ALC650_MISC: u8 = 0x74;
pub const ALC650_GPIO_SETUP: u8 = 0x76;
pub const ALC650_GPIO_STATUS: u8 = 0x78;
pub const ALC650_CLOCK: u8 = 0x7a;
pub const ALC850_JACK_SELECT: u8 = 0x76;
pub const ALC850_MISC1: u8 = 0x7a;

pub const YMF7X3_DIT_CTRL: u8 = 0x66;
pub const YMF7X3_3D_MODE_SEL: u8 = 0x68;

pub const CM9738_VENDOR_CTRL: u8 = 0x5a;
pub const CM9739_MULTI_CHAN: u8 = 0x64;
pub const CM9739_SPDIF_CTRL: u8 = 0x6c;
pub const CM9761_MULTI_CHAN: u8 = 0x64;
pub const CM9761_FUNC: u8 = 0x66;
pub const CM9761_SPDIF_CTRL: u8 = 0x6c;
pub const CM9780_SIDE: u8 = 0x60;
pub const CM9780_MULTI_CHAN: u8 = 0x66;
pub const CM9780_SPDIF: u8 = 0x6c;

pub const WM9704_TEST: u8 = 0x5a;
pub const WM9704_RPCM_VOL: u8 = 0x70;
pub const WM97XX_FMIXER_VOL: u8 = 0x72;
pub const WM9704_RMIXER_VOL: u8 = 0x74;

// ── codec ids with special handling ─────────────────────────────────

pub mod id {
    pub const AK4540: u32 = 0x414b_4d00;
    pub const AK4542: u32 = 0x414b_4d01;
    pub const AD1819: u32 = 0x4144_5303;
    pub const AD1881: u32 = 0x4144_5340;
    pub const AD1881A: u32 = 0x4144_5348;
    pub const AD1885: u32 = 0x4144_5360;
    pub const AD1886: u32 = 0x4144_5361;
    pub const AD1887: u32 = 0x4144_5362;
    pub const AD1886A: u32 = 0x4144_5363;
    pub const STAC9700: u32 = 0x8384_7600;
    pub const STAC9704: u32 = 0x8384_7604;
    pub const STAC9705: u32 = 0x8384_7605;
    pub const STAC9708: u32 = 0x8384_7608;
    pub const STAC9721: u32 = 0x8384_7609;
    pub const STAC9744: u32 = 0x8384_7644;
    pub const STAC9756: u32 = 0x8384_7656;
    pub const CS4205: u32 = 0x4352_5958;
    /// Bits 0–2 of a Cirrus id are the revision.
    pub const CS_MASK: u32 = 0xffff_fff8;
    pub const ALC100: u32 = 0x414c_4300;
    pub const ALC650: u32 = 0x414c_4720;
    pub const ALC650D: u32 = 0x414c_4721;
    pub const ALC650E: u32 = 0x414c_4722;
    pub const ALC650F: u32 = 0x414c_4723;
    pub const ALC658: u32 = 0x414c_4780;
    pub const ALC658D: u32 = 0x414c_4781;
    pub const YMF743: u32 = 0x594d_4800;
    pub const YMF753: u32 = 0x594d_4803;
    pub const CM9739: u32 = 0x434d_4961;
    pub const CM9761_82: u32 = 0x434d_4982;
    pub const CM9761_83: u32 = 0x434d_4983;
    pub const ST7597: u32 = 0x5354_4d02;
    pub const ST_AC97_ID4: u32 = 0x5354_4d04;
}
