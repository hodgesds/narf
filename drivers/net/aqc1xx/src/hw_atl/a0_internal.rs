// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2014-2017 aQuantia Corporation. All rights reserved
// Linux sources for portions of this file:
// - drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_a0_internal.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_a0_internal.h
//   Original authors: aQuantia Corporation
// Modified for NARF. Attribution updated 2026-12-04.

//! Atlantic A0 chip constants: a complete, mechanical port of Linux
//! 7.4-rc5 `atlantic/hw_atl/hw_atl_a0_internal.h`. Names are the Linux
//! names.

// Intentionally complete table (every Linux definition is kept); most
// entries have no caller yet and must not be trimmed.
#![allow(dead_code)]

// ---- atlantic/hw_atl/hw_atl_a0_internal.h ----------------------------------

pub(crate) const HW_ATL_A0_MTU_JUMBO: u32 = 9014;

pub(crate) const HW_ATL_A0_TX_RINGS: u32 = 4;
pub(crate) const HW_ATL_A0_RX_RINGS: u32 = 4;

pub(crate) const HW_ATL_A0_RINGS_MAX: u32 = 32;
pub(crate) const HW_ATL_A0_TXD_SIZE: u32 = 16;
pub(crate) const HW_ATL_A0_RXD_SIZE: u32 = 16;

pub(crate) const HW_ATL_A0_MAC: u32 = 0;
pub(crate) const HW_ATL_A0_MAC_MIN: u32 = 1;
pub(crate) const HW_ATL_A0_MAC_MAX: u32 = 33;

// interrupts
pub(crate) const HW_ATL_A0_ERR_INT: u32 = 8;
pub(crate) const HW_ATL_A0_INT_MASK: u32 = 0xFFFFFFFF;

pub(crate) const HW_ATL_A0_TXD_CTL2_LEN: u32 = 0xFFFFC000;
pub(crate) const HW_ATL_A0_TXD_CTL2_CTX_EN: u32 = 0x00002000;
pub(crate) const HW_ATL_A0_TXD_CTL2_CTX_IDX: u32 = 0x00001000;

pub(crate) const HW_ATL_A0_TXD_CTL_DESC_TYPE_TXD: u32 = 0x00000001;
pub(crate) const HW_ATL_A0_TXD_CTL_DESC_TYPE_TXC: u32 = 0x00000002;
pub(crate) const HW_ATL_A0_TXD_CTL_BLEN: u32 = 0x000FFFF0;
pub(crate) const HW_ATL_A0_TXD_CTL_DD: u32 = 0x00100000;
pub(crate) const HW_ATL_A0_TXD_CTL_EOP: u32 = 0x00200000;

pub(crate) const HW_ATL_A0_TXD_CTL_CMD_X: u32 = 0x3FC00000;

pub(crate) const HW_ATL_A0_TXD_CTL_CMD_VLAN: u32 = 1 << 22;
pub(crate) const HW_ATL_A0_TXD_CTL_CMD_FCS: u32 = 1 << 23;
pub(crate) const HW_ATL_A0_TXD_CTL_CMD_IPCSO: u32 = 1 << 24;
pub(crate) const HW_ATL_A0_TXD_CTL_CMD_TUCSO: u32 = 1 << 25;
pub(crate) const HW_ATL_A0_TXD_CTL_CMD_LSO: u32 = 1 << 26;
pub(crate) const HW_ATL_A0_TXD_CTL_CMD_WB: u32 = 1 << 27;
pub(crate) const HW_ATL_A0_TXD_CTL_CMD_VXLAN: u32 = 1 << 28;

pub(crate) const HW_ATL_A0_TXD_CTL_CMD_IPV6: u32 = 1 << 21;
pub(crate) const HW_ATL_A0_TXD_CTL_CMD_TCP: u32 = 1 << 22;

pub(crate) const HW_ATL_A0_MPI_CONTROL_ADR: u32 = 0x0368;
pub(crate) const HW_ATL_A0_MPI_STATE_ADR: u32 = 0x036C;

pub(crate) const HW_ATL_A0_MPI_SPEED_MSK: u32 = 0xFFFF;
pub(crate) const HW_ATL_A0_MPI_SPEED_SHIFT: u32 = 16;

pub(crate) const HW_ATL_A0_TXBUF_MAX: u32 = 160;
pub(crate) const HW_ATL_A0_RXBUF_MAX: u32 = 320;

pub(crate) const HW_ATL_A0_RSS_REDIRECTION_MAX: u32 = 64;
pub(crate) const HW_ATL_A0_RSS_REDIRECTION_BITS: u32 = 3;

pub(crate) const HW_ATL_A0_TC_MAX: u32 = 1;
pub(crate) const HW_ATL_A0_RSS_MAX: u32 = 8;

pub(crate) const HW_ATL_A0_FW_SEMA_RAM: u32 = 0x2;

pub(crate) const HW_ATL_A0_RXD_DD: u32 = 0x1;
pub(crate) const HW_ATL_A0_RXD_NCEA0: u32 = 0x1;

pub(crate) const HW_ATL_A0_RXD_WB_STAT2_EOP: u32 = 0x0002;

pub(crate) const HW_ATL_A0_UCP_0X370_REG: u32 = 0x370;

pub(crate) const HW_ATL_A0_FW_VER_EXPECTED: u32 = 0x01050006;

pub(crate) const HW_ATL_A0_MIN_RXD: u32 = crate::defs::ALIGN(
    crate::defs::AQ_CFG_SKB_FRAGS_MAX + 1,
    crate::defs::AQ_HW_RXD_MULTIPLE,
);
pub(crate) const HW_ATL_A0_MIN_TXD: u32 = crate::defs::ALIGN(
    crate::defs::AQ_CFG_SKB_FRAGS_MAX + 1,
    crate::defs::AQ_HW_TXD_MULTIPLE,
);

pub(crate) const HW_ATL_A0_MAX_RXD: u32 = 8184;
pub(crate) const HW_ATL_A0_MAX_TXD: u32 = 8184;
