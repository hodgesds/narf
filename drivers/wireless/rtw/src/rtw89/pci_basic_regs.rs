// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.
// Frozen PCI basic-configuration constants from Linux rtw89/pci.h and reg.h.
pub const ADDR_SEL_PINOUT_DIS_VAL: u32 = 0x3c4;
pub const BAC_OOBS_SEL: u32 = 0x10;
pub const BAC_RX_TEST_EN: u32 = 0x40;
pub const B_AX_ASPM_CTRL_L1: u32 = 0x20000;
pub const B_AX_ASPM_CTRL_MASK: u32 = 0x30000;
pub const B_AX_CLK_REQ_N: u32 = 0x2;
pub const B_AX_CLK_REQ_SEL: u32 = 0x1;
pub const B_AX_CLK_REQ_SEL_OPT: u32 = 0x2;
pub const B_AX_L1SUB_DISABLE: u32 = 0x1;
pub const B_BAC_EQ_SEL: u32 = 0x20;
pub const B_PCIE_BIT_PINOUT_DIS: u32 = 0x8;
pub const B_PCIE_BIT_PSAVE: u32 = 0x8000;
pub const B_PCIE_BIT_RD_SEL: u32 = 0x4;
pub const FILTER_OUT_EQ_MASK: u32 = 0x7c00;
pub const MANUAL_LVL_MASK: u32 = 0x1e0;
pub const OFFSET_CAL_MASK: u32 = 0xf0;
pub const OFFSET_CAL_MODE: u32 = 0x2000;
pub const OOBS_LEVEL_MASK: u32 = 0x1f00;
pub const OOBS_SEN_MASK: u32 = 0x3e;
pub const PCIE_CLKDLY_HW_30US: u32 = 0x1;
pub const PCIE_L0SDLY_4US: u32 = 0x3;
pub const PCIE_L1DLY_16US: u32 = 0x4;
pub const RAC_ANA03: u32 = 0x3;
pub const RAC_ANA09: u32 = 0x9;
pub const RAC_ANA0A: u32 = 0xa;
pub const RAC_ANA0B: u32 = 0xb;
pub const RAC_ANA0C: u32 = 0xc;
pub const RAC_ANA0D: u32 = 0xd;
pub const RAC_ANA10: u32 = 0x10;
pub const RAC_ANA19: u32 = 0x19;
pub const RAC_ANA1F: u32 = 0x1f;
pub const RAC_ANA24: u32 = 0x24;
pub const REG_FILTER_OUT_MASK: u32 = 0x7c;
pub const RTW89_BCFG_LINK_SPEED_MASK: u32 = 0xf0000;
pub const RTW89_L0DLY_MASK: u32 = 0x7;
pub const RTW89_L1DLY_MASK: u32 = 0x38;
pub const RTW89_PCIE_ASPM_CTRL: u32 = 0x70f;
pub const RTW89_PCIE_BIT_ASPM_L11: u32 = 0x8;
pub const RTW89_PCIE_BIT_CLK: u32 = 0x10;
pub const RTW89_PCIE_BIT_L1: u32 = 0x8;
pub const RTW89_PCIE_BIT_L1SUB: u32 = 0x20;
pub const RTW89_PCIE_BIT_PCI_L11: u32 = 0x2;
pub const RTW89_PCIE_CLK_CTRL: u32 = 0x725;
pub const RTW89_PCIE_L1SS_STS_V1: u32 = 0x168;
pub const RTW89_PCIE_L1_CTRL: u32 = 0x719;
pub const RTW89_PCIE_L1_STS_V1: u32 = 0x80;
pub const RTW89_PCIE_TIMER_CTRL: u32 = 0x718;
pub const R_AX_L1_CLK_CTRL: u32 = 0x3010;
pub const R_AX_PCIE_LAT_CTRL: u32 = 0x3044;
pub const R_AX_PCIE_MIX_CFG_V1: u32 = 0x300c;
pub const R_RAC_DIRECT_OFFSET_G1: u32 = 0x3800;
pub const R_RAC_DIRECT_OFFSET_G2: u32 = 0x3880;
