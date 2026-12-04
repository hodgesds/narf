// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.
// Original Linux B RF channel SHA256 ab6e92b44665aa87e12e0e5e0ad8f471795dfc57ba63be5442b0102fc969877a
pub(super) const CFGCH_BAND0_5G: u32 = 0x1;
pub(super) const CFGCH_BAND1_5G: u32 = 0x1;
pub(super) const CFGCH_BW_20M: u32 = 0x3;
pub(super) const CFGCH_BW_40M: u32 = 0x2;
pub(super) const CFGCH_BW_80M: u32 = 0x1;
pub(super) const INV_RF_DATA: u32 = 0xffffffff;
pub(super) const RFREG_MASK: u32 = 0xfffff;
pub(super) const RR_CFGCH: u32 = 0x18;
pub(super) const RR_CFGCH_BAND0: u32 = 0x300;
pub(super) const RR_CFGCH_BAND1: u32 = 0x30000;
pub(super) const RR_CFGCH_BCN: u32 = 0x2000;
pub(super) const RR_CFGCH_BW: u32 = 0xc00;
pub(super) const RR_CFGCH_BW2: u32 = 0x1000;
pub(super) const RR_CFGCH_CH: u32 = 0xff;
pub(super) const RR_CFGCH_POW_LCK: u32 = 0x8000;
pub(super) const RR_CFGCH_TRX_AH: u32 = 0x4000;
pub(super) const RR_CFGCH_V1: u32 = 0x10018;
pub(super) const RR_LCKST: u32 = 0xcf;
pub(super) const RR_LCKST_BIN: u32 = 0x1;
pub(super) const RR_LCK_TRG: u32 = 0xd3;
pub(super) const RR_LCK_TRGSEL: u32 = 0x100;
pub(super) const RR_LDO: u32 = 0xb1;
pub(super) const RR_LDO_SEL: u32 = 0x1c0;
pub(super) const RR_LPF: u32 = 0xb7;
pub(super) const RR_LPF_BUSY: u32 = 0x100;
pub(super) const RR_LUTWA: u32 = 0x33;
pub(super) const RR_LUTWA_M2: u32 = 0x1f;
pub(super) const RR_LUTWD0: u32 = 0x3f;
pub(super) const RR_LUTWD0_LB: u32 = 0x3f;
pub(super) const RR_LUTWE2: u32 = 0xee;
pub(super) const RR_LUTWE2_RTXBW: u32 = 0x4;
pub(super) const RR_MMD: u32 = 0xd5;
pub(super) const RR_MMD_RST_EN: u32 = 0x100;
pub(super) const RR_MMD_RST_SYN: u32 = 0x40;
pub(super) const RR_POW: u32 = 0xa0;
pub(super) const RR_POW_SYN: u32 = 0xc;
pub(super) const RR_SX: u32 = 0xaf;
pub(super) const RR_SYNFB: u32 = 0xc5;
pub(super) const RR_SYNFB_LK: u32 = 0x8000;
pub(super) const RR_SYNLUT: u32 = 0xdd;
pub(super) const RR_SYNLUT_MOD: u32 = 0x10;
pub(super) const RR_VCO: u32 = 0xb2;
