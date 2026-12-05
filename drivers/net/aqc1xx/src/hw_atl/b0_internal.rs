// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2014-2019 aQuantia Corporation. All rights reserved
// Copyright (C) 2014-2019 aQuantia Corporation
// Copyright (C) 2019-2020 Marvell International Ltd.
// Linux sources for portions of this file:
// - drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_b0_internal.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_b0_internal.h
//   Original authors: aQuantia Corporation
// - drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_b0.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_b0.c
//   Original authors: aQuantia Corporation, Marvell International Ltd
// Modified for NARF. Attribution updated 2026-12-04.

//! Atlantic B0/B1 chip constants: a complete, mechanical port of Linux
//! 7.4-rc5 `atlantic/hw_atl/hw_atl_b0_internal.h`, plus the file-scope
//! SMBus transfer commands of `hw_atl_b0.c`. Names are the Linux names.

// Intentionally complete table (every Linux definition is kept); most
// entries have no caller yet and must not be trimmed.
#![allow(dead_code, non_snake_case)]

use crate::hw::{read_reg, RegIo};

// ---- atlantic/hw_atl/hw_atl_b0_internal.h ----------------------------------

pub(crate) const HW_ATL_B0_MTU_JUMBO: u32 = 16352;
pub(crate) const HW_ATL_B0_MTU: u32 = 1514;

pub(crate) const HW_ATL_B0_TX_RINGS: u32 = 4;
pub(crate) const HW_ATL_B0_RX_RINGS: u32 = 4;

pub(crate) const HW_ATL_B0_RINGS_MAX: u32 = 32;
pub(crate) const HW_ATL_B0_TXD_SIZE: u32 = 16;
pub(crate) const HW_ATL_B0_RXD_SIZE: u32 = 16;

pub(crate) const HW_ATL_B0_MAC: u32 = 0;
pub(crate) const HW_ATL_B0_MAC_MIN: u32 = 1;
pub(crate) const HW_ATL_B0_MAC_MAX: u32 = 33;

// UCAST/MCAST filters
pub(crate) const HW_ATL_B0_UCAST_FILTERS_MAX: u32 = 38;
pub(crate) const HW_ATL_B0_MCAST_FILTERS_MAX: u32 = 8;

// interrupts
pub(crate) const HW_ATL_B0_ERR_INT: u32 = 8;
pub(crate) const HW_ATL_B0_INT_MASK: u32 = 0xFFFFFFFF;

pub(crate) const HW_ATL_B0_TXD_CTL2_LEN: u32 = 0xFFFFC000;
pub(crate) const HW_ATL_B0_TXD_CTL2_CTX_EN: u32 = 0x00002000;
pub(crate) const HW_ATL_B0_TXD_CTL2_CTX_IDX: u32 = 0x00001000;

pub(crate) const HW_ATL_B0_TXD_CTL_DESC_TYPE_TXD: u32 = 0x00000001;
pub(crate) const HW_ATL_B0_TXD_CTL_DESC_TYPE_TXC: u32 = 0x00000002;
pub(crate) const HW_ATL_B0_TXD_CTL_BLEN: u32 = 0x000FFFF0;
pub(crate) const HW_ATL_B0_TXD_CTL_DD: u32 = 0x00100000;
pub(crate) const HW_ATL_B0_TXD_CTL_EOP: u32 = 0x00200000;

pub(crate) const HW_ATL_B0_TXD_CTL_CMD_X: u32 = 0x3FC00000;

pub(crate) const HW_ATL_B0_TXD_CTL_CMD_VLAN: u32 = 1 << 22;
pub(crate) const HW_ATL_B0_TXD_CTL_CMD_FCS: u32 = 1 << 23;
pub(crate) const HW_ATL_B0_TXD_CTL_CMD_IPCSO: u32 = 1 << 24;
pub(crate) const HW_ATL_B0_TXD_CTL_CMD_TUCSO: u32 = 1 << 25;
pub(crate) const HW_ATL_B0_TXD_CTL_CMD_LSO: u32 = 1 << 26;
pub(crate) const HW_ATL_B0_TXD_CTL_CMD_WB: u32 = 1 << 27;
pub(crate) const HW_ATL_B0_TXD_CTL_CMD_VXLAN: u32 = 1 << 28;

pub(crate) const HW_ATL_B0_TXD_CTL_CMD_IPV6: u32 = 1 << 21;
pub(crate) const HW_ATL_B0_TXD_CTL_CMD_TCP: u32 = 1 << 22;

pub(crate) const HW_ATL_B0_MPI_CONTROL_ADR: u32 = 0x0368;
pub(crate) const HW_ATL_B0_MPI_STATE_ADR: u32 = 0x036C;

pub(crate) const HW_ATL_B0_MPI_SPEED_MSK: u32 = 0xFFFF;
pub(crate) const HW_ATL_B0_MPI_SPEED_SHIFT: u32 = 16;

pub(crate) const HW_ATL_B0_TXBUF_MAX: u32 = 160;
pub(crate) const HW_ATL_B0_PTP_TXBUF_SIZE: u32 = 8;

pub(crate) const HW_ATL_B0_RXBUF_MAX: u32 = 320;
pub(crate) const HW_ATL_B0_PTP_RXBUF_SIZE: u32 = 16;

pub(crate) const HW_ATL_B0_RSS_REDIRECTION_MAX: u32 = 64;
pub(crate) const HW_ATL_B0_RSS_REDIRECTION_BITS: u32 = 3;
pub(crate) const HW_ATL_B0_RSS_HASHKEY_BITS: u32 = 320;

pub(crate) const HW_ATL_B0_TCRSS_4_8: u32 = 1;
pub(crate) const HW_ATL_B0_TC_MAX: u32 = 8;
pub(crate) const HW_ATL_B0_RSS_MAX: u32 = 8;

pub(crate) const HW_ATL_B0_LRO_RXD_MAX: u32 = 16;
pub(crate) const HW_ATL_B0_RS_SLIP_ENABLED: u32 = 0;

// (256k -1(max pay_len) - 54(header))
pub(crate) const HAL_ATL_B0_LSO_MAX_SEGMENT_SIZE: u32 = 262089;

// (256k -1(max pay_len) - 74(header))
pub(crate) const HAL_ATL_B0_LSO_IPV6_MAX_SEGMENT_SIZE: u32 = 262069;

pub(crate) const HW_ATL_B0_CHIP_REVISION_B0: u32 = 0xA0;
pub(crate) const HW_ATL_B0_CHIP_REVISION_UNKNOWN: u32 = 0xFF;

pub(crate) const HW_ATL_B0_FW_SEMA_RAM: u32 = 0x2;

pub(crate) const HW_ATL_B0_TXC_LEN_TUNLEN: u32 = 0x0000FF00;
pub(crate) const HW_ATL_B0_TXC_LEN_OUTLEN: u32 = 0xFFFF0000;

pub(crate) const HW_ATL_B0_TXC_CTL_DESC_TYPE: u32 = 0x00000007;
pub(crate) const HW_ATL_B0_TXC_CTL_CTX_ID: u32 = 0x00000008;
pub(crate) const HW_ATL_B0_TXC_CTL_VLAN: u32 = 0x000FFFF0;
pub(crate) const HW_ATL_B0_TXC_CTL_CMD: u32 = 0x00F00000;
pub(crate) const HW_ATL_B0_TXC_CTL_L2LEN: u32 = 0x7F000000;

pub(crate) const HW_ATL_B0_TXC_CTL_L3LEN: u32 = 0x80000000; // L3LEN lsb
pub(crate) const HW_ATL_B0_TXC_LEN2_L3LEN: u32 = 0x000000FF; // L3LE upper bits
pub(crate) const HW_ATL_B0_TXC_LEN2_L4LEN: u32 = 0x0000FF00;
pub(crate) const HW_ATL_B0_TXC_LEN2_MSSLEN: u32 = 0xFFFF0000;

pub(crate) const HW_ATL_B0_RXD_DD: u32 = 0x1;
pub(crate) const HW_ATL_B0_RXD_NCEA0: u32 = 0x1;

pub(crate) const HW_ATL_B0_RXD_WB_STAT_RSSTYPE: u32 = 0x0000000F;
pub(crate) const HW_ATL_B0_RXD_WB_STAT_RSSTYPE_SHIFT: u32 = 0x0;
pub(crate) const HW_ATL_B0_RXD_WB_STAT_PKTTYPE: u32 = 0x00000FF0;
pub(crate) const HW_ATL_B0_RXD_WB_STAT_PKTTYPE_SHIFT: u32 = 0x4;
pub(crate) const HW_ATL_B0_RXD_WB_STAT_RXCTRL: u32 = 0x00180000;
pub(crate) const HW_ATL_B0_RXD_WB_STAT_RXCTRL_SHIFT: u32 = 0x13;
pub(crate) const HW_ATL_B0_RXD_WB_STAT_SPLHDR: u32 = 0x00200000;
pub(crate) const HW_ATL_B0_RXD_WB_STAT_HDRLEN: u32 = 0xFFC00000;
pub(crate) const HW_ATL_B0_RXD_WB_STAT_HDRLEN_SHIFT: u32 = 0x16;

pub(crate) const HW_ATL_B0_RXD_WB_PKTTYPE_VLAN: u32 = 1 << 5;
pub(crate) const HW_ATL_B0_RXD_WB_PKTTYPE_VLAN_DOUBLE: u32 = 1 << 6;

pub(crate) const HW_ATL_B0_RXD_WB_STAT2_DD: u32 = 0x0001;
pub(crate) const HW_ATL_B0_RXD_WB_STAT2_EOP: u32 = 0x0002;
pub(crate) const HW_ATL_B0_RXD_WB_STAT2_RXSTAT: u32 = 0x003C;
pub(crate) const HW_ATL_B0_RXD_WB_STAT2_MACERR: u32 = 0x0004;
pub(crate) const HW_ATL_B0_RXD_WB_STAT2_IP4ERR: u32 = 0x0008;
pub(crate) const HW_ATL_B0_RXD_WB_STAT2_TCPUPDERR: u32 = 0x0010;
pub(crate) const HW_ATL_B0_RXD_WB_STAT2_RXESTAT: u32 = 0x0FC0;
pub(crate) const HW_ATL_B0_RXD_WB_STAT2_RSCCNT: u32 = 0xF000;

pub(crate) const L2_FILTER_ACTION_DISCARD: u32 = 0x0;
pub(crate) const L2_FILTER_ACTION_HOST: u32 = 0x1;

pub(crate) const HW_ATL_B0_UCP_0X370_REG: u32 = 0x370;

// Linux: `AQ_HW_READ_REG(self, 0x10)`. No `AQ_HW_READ_REG` exists in the
// 7.4-rc5 driver and the macro has no user; this is the
// `aq_hw_read_reg(self, 0x10)` read it names.
pub(crate) fn HW_ATL_B0_FLUSH<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, 0x10)
}

pub(crate) const HW_ATL_B0_FW_VER_EXPECTED: u32 = 0x01050006;

pub(crate) const HW_ATL_INTR_MODER_MAX: u32 = 0x1FF;
pub(crate) const HW_ATL_INTR_MODER_MIN: u32 = 0xFF;

pub(crate) const HW_ATL_B0_MIN_RXD: u32 = crate::defs::ALIGN(
    crate::defs::AQ_CFG_SKB_FRAGS_MAX + 1,
    crate::defs::AQ_HW_RXD_MULTIPLE,
);
pub(crate) const HW_ATL_B0_MIN_TXD: u32 = crate::defs::ALIGN(
    crate::defs::AQ_CFG_SKB_FRAGS_MAX + 1,
    crate::defs::AQ_HW_TXD_MULTIPLE,
);

pub(crate) const HW_ATL_B0_MAX_RXD: u32 = 8184;
pub(crate) const HW_ATL_B0_MAX_TXD: u32 = 8184;

pub(crate) const HW_ATL_RSS_DISABLED: u32 = 0x00000000;
pub(crate) const HW_ATL_RSS_ENABLED_8TCS_2INDEX_BITS: u32 = 0xA2222222;
pub(crate) const HW_ATL_RSS_ENABLED_4TCS_3INDEX_BITS: u32 = 0x80003333;

// HW layer capabilities

// ---- atlantic/hw_atl/hw_atl_b0.c: file-scope SMBus commands ----------------

pub(crate) const START_TRANSMIT: u32 = 0x5001;
pub(crate) const START_READ_TRANSMIT: u32 = 0x5101;
pub(crate) const STOP_TRANSMIT: u32 = 0x3001;
pub(crate) const REPEAT_TRANSMIT: u32 = 0x1001;
pub(crate) const REPEAT_NACK_TRANSMIT: u32 = 0x1011;
